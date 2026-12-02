"""Admission gate, running-operation registry and execution-boundary watcher.

Every extension MCP tool is wrapped by :func:`gated`. Per call (design sections 2.3 and 7):
1. the operation is registered first; then, under the registry lock, the sealed control state is read
   (fail closed) and the required modules (static + classified + parents) are checked;
2. risk classes ``destructive``/``elevated``/``security``/``unmediated``/``project_code`` and routine ops whose
   standing grant is off need a one-time operator approval bound to the parameters and the state ``epoch``;
   ``unmediated`` and ``project_code`` are refused outright unless every module is ON;
3. the generation (seq, epoch) is captured before the classifier runs and admission requires it unchanged
   (else one re-classification); after approval consumption and the admit audit, ``Gate.precall`` re-checks
   the state against that generation right before the tool runs (ADMISSION_STALE otherwise); tools call
   ``checkpoint()`` / ``Gate.checkpoint(op)`` (same strict generation check) before irreversible side effects;
4. the watcher (0.5 s) cancels every running operation whose modules were switched off, or all of them on
   Emergency Stop or an invalid/missing state. Cancellation callbacks are attached by the runners; a
   callback failure or timeout leaves the op cancelled and its callbacks are retried (``Op.cancel_state``).
"""
from __future__ import annotations

import contextlib
import contextvars
import functools
import inspect
import json
import os
import shutil
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from . import state_root, audit
from .control import ControlError, store
from .modules import KEYS, with_parents

from dc_v2.winops.common import approval_or_response

APPROVAL_RISKS = {"destructive", "elevated", "security", "unmediated"}
ALL_ON_RISKS = {"unmediated", "project_code"}
_CURRENT: contextvars.ContextVar["Op | None"] = contextvars.ContextVar("pdc_ext_op", default=None)


class Cancelled(RuntimeError):
    pass


class TreeUnverified(RuntimeError):
    """Raised by a background ``done_check`` whose process is terminal but whose tree is not verifiably gone
    (PM-S1-18-R3): the watcher cancels the op (stop callbacks are retried) instead of dropping it."""


def scopes_digest(scopes: Any) -> str:
    """Stable digest of the owner scopes of a control state (PM-S1-06-R3)."""
    import hashlib

    return hashlib.sha256(json.dumps(scopes, sort_keys=True, default=str, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


# Cancellation states of an operation (``Op.cancel_state``). The revocation latch (``Op.cancelled``) is set
# once and never cleared: a cancelled op stays refused; only its callbacks are retried until confirmed.
CANCEL_NONE = ""
CANCEL_REQUESTED = "REQUESTED"    # latch set, callbacks not started yet
CANCEL_PENDING = "PENDING"        # callbacks running (one attempt in progress)
CANCEL_FAILED = "FAILED"          # an attempt ended with a callback error or timeout: the sweep retries it
CANCEL_CONFIRMED = "CONFIRMED"    # every registered callback returned a verified stop result
CANCEL_FAILED_FINAL = "FAILED_FINAL"  # CANCEL_MAX_ATTEMPTS attempts failed: audited CANCEL_FAILED, watcher error
CANCEL_MAX_ATTEMPTS = 5
CANCEL_UNSETTLED = (CANCEL_REQUESTED, CANCEL_PENDING, CANCEL_FAILED)
CANCEL_OK_STATUSES = frozenset({"STOPPED", "ALREADY_EXITED"})

# PM-S1-14-R2: modules (static + parents) of the tool whose classifier is running in this context. A
# subprocess started by ``proc.run`` without a current op is registered as an inspection bound to them.
_CLASSIFYING: contextvars.ContextVar["frozenset[str] | None"] = contextvars.ContextVar("pdc_ext_classifying",
                                                                                      default=None)
# PM-S1-14-R3: modules a classifier declared dynamically (``GATE.check_state`` / :func:`inspect_modules` during
# classification); an inspection started by that classifier is bound to the union with the static modules.
_CLASSIFY_EXTRA: contextvars.ContextVar["set[str] | None"] = contextvars.ContextVar("pdc_ext_classify_extra",
                                                                                   default=None)

# PM-S1-14-R4: (seq, epoch, scopes digest) captured before the classifier runs; an inspection started by that
# classifier is bound to the epoch and the owner scopes it was classified under.
_CLASSIFY_GEN: contextvars.ContextVar["tuple[int, int, str] | None"] = contextvars.ContextVar(
    "pdc_ext_classify_gen", default=None)


def inspect_modules(*modules: str) -> None:
    """Declare (inside a classifier) modules an inspection subprocess depends on beyond the tool's static set."""
    acc = _CLASSIFY_EXTRA.get()
    if acc is not None:
        acc.update(with_parents(set(modules)))


def cancel_confirmed(result: Any) -> bool:
    """PM-S1-18-R2: a cancel callback is confirmed only by an explicit, verified stop result: ``True``; a dict
    with ``ok`` True or ``status`` in CANCEL_OK_STATUSES; or a raw process result that exited 0 without a
    timeout. Anything else (None, False, STOP_INCOMPLETE, a non-zero exit) is a failed attempt (retried)."""
    if result is True:
        return True
    if isinstance(result, dict):
        if result.get("ok") is True:
            return True
        st = result.get("status")
        if isinstance(st, str):
            return st.upper() in CANCEL_OK_STATUSES
        code = result.get("exit_code")
        return (isinstance(code, int) and not isinstance(code, bool) and code == 0
                and result.get("timed_out") is False)
    return False


@dataclass
class Op:
    id: str
    tool: str
    modules: frozenset[str]
    risk: str
    started: float
    cancellable: bool
    state: str = "running"
    reason: str = ""
    background: bool = False
    done_check: Callable[[], Any] | None = None  # bool, or a status / (done, result) - see _done_status
    cancel_errors: list[str] = field(default_factory=list)
    params: dict[str, Any] = field(default_factory=dict)  # admitted (approval-bound) params incl. classifier hashes
    generation: tuple[int, int] | None = None  # (seq, epoch) of the control state the op was admitted under
    grant: str | None = None   # standing grant the admission relied on (None: no grant needed)
    approved: bool = False     # admitted with a one-time operator approval (the grant was not relied on)
    scopes_digest: str | None = None  # PM-S1-06-R3: digest of the owner scopes the op was admitted under
    open_mode: bool = False    # admitted under open owner mode (no approval); fixed at admission
    cancel_state: str = CANCEL_NONE
    cancel_attempts: int = 0
    fail_error: str | None = None  # done_check failure waiting for a confirmed cancel before finishing
    # PM-S1-18-R2: finish() of a call whose cancel is not settled yet: (status, keep_status, details) kept
    # until the sweep sees CONFIRMED or FAILED_FINAL; the op stays registered (under the watcher) meanwhile.
    deferred_finish: tuple[str, bool, dict[str, Any]] | None = None
    _callbacks: list[Callable[[], Any]] = field(default_factory=list)
    _cb_ok: set[int] = field(default_factory=set)  # indexes of callbacks that completed without error
    _cb_threads: dict[int, threading.Thread] = field(default_factory=dict)
    _event: threading.Event = field(default_factory=threading.Event)

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def on_cancel(self, cb: Callable[[], Any]) -> None:
        """Register a cancel callback. It must return a verified stop result (see :func:`cancel_confirmed`);
        any other return or an exception leaves it unconfirmed and the sweep retries it."""
        with GATE.lock:
            self._callbacks.append(cb)
            index = len(self._callbacks) - 1
            run_now = self.cancelled
        if run_now:  # registered after the cancel: run it now; a failure is retried by the sweep
            try:
                ok = cancel_confirmed(cb())
                err = None if ok else "CANCEL_UNCONFIRMED: callback returned no verified stop result"
            except Exception as exc:
                ok, err = False, f"{type(exc).__name__}: {exc}"[:300]
            with GATE.lock:
                if ok:
                    self._cb_ok.add(index)
                else:
                    self.cancel_errors.append(err or "CANCEL_UNCONFIRMED")
                    if self.cancel_state not in (CANCEL_PENDING, CANCEL_FAILED_FINAL):
                        self.cancel_state = CANCEL_FAILED

    def checkpoint(self) -> None:
        """Raise if cancelled or if the state no longer allows this operation (before a side effect)."""
        GATE.checkpoint(self)

    def public(self) -> dict[str, Any]:
        out = {"id": self.id, "tool": self.tool, "modules": sorted(self.modules), "risk": self.risk,
               "state": self.state if not self.cancelled else "cancelled",
               "running_s": round(time.time() - self.started, 1), "cancellable": self.cancellable}
        if self.cancel_state:
            out["cancel_state"] = self.cancel_state
        return out


def _safe(cb: Callable[[], None]) -> None:
    try:
        cb()
    except Exception:
        pass


CANCEL_CALLBACK_JOIN_S = 2.0


def _start_cancel_callback(op: "Op", cb: Callable[[], Any], index: int | None = None) -> threading.Thread:
    """Start one cancel callback in its own daemon thread (a hung callback cannot stall the watcher or the
    other callbacks); errors are recorded on the op. Only a verified stop result (:func:`cancel_confirmed`)
    marks the callback confirmed; a normal return without one is a failed attempt (retried)."""
    def target() -> None:
        try:
            result = cb()
        except Exception as exc:
            op.cancel_errors.append(f"{type(exc).__name__}: {exc}"[:300])
            return
        if not cancel_confirmed(result):
            status = result.get("status") if isinstance(result, dict) else type(result).__name__
            op.cancel_errors.append(f"CANCEL_UNCONFIRMED: {status}"[:300])
            return
        if index is not None:
            with GATE.lock:
                op._cb_ok.add(index)

    t = threading.Thread(target=target, name=f"pdc-ext-cancel-{op.id}", daemon=True)
    if index is not None:
        op._cb_threads[index] = t
    t.start()
    return t


def _done_status(value: Any) -> str | None:
    """Interpret a ``done_check`` result: falsy -> still running; True -> OK; a dict (process result) or a
    ``(done, result)`` tuple -> the final status by :func:`_result_status`; a string -> that status."""
    if isinstance(value, tuple):
        if not value or not value[0]:
            return None
        value = value[1] if len(value) > 1 else True
    if value is None or value is False:
        return None
    if value is True:
        return "OK"
    if isinstance(value, dict):
        return _result_status(value)
    if isinstance(value, str):
        return value.upper() or "OK"
    return "OK" if value else None


def _result_status(result: Any) -> str:
    """Final status of a finished call: a raw process result with a timeout or non-zero exit is not OK."""
    if isinstance(result, dict):
        if result.get("timed_out") is True:
            return "TIMEOUT"
        code = result.get("exit_code")
        if isinstance(code, int) and not isinstance(code, bool) and code != 0:
            return "FAILED"
        st = result.get("status")
        if isinstance(st, str) and st.upper() in ("FAILED", "TIMEOUT", "REFUSED", "ERROR", "UNKNOWN", "UPSTREAM_DOWN",
                                            "UPSTREAM_ERROR", "UPSTREAM_BUSY", "UPSTREAM_OUTCOME_UNKNOWN"):
            return st.upper()
    return "OK"


def current_op() -> Op | None:
    return _CURRENT.get()


def checkpoint() -> None:
    op = current_op()
    if op is not None:
        op.checkpoint()


def file_sha256(path: Any) -> str:
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_bound_hash(key: str, path: Any) -> str:
    """Right before execution: the file still has the content the admission (and approval) was bound to."""
    op = current_op()
    expected = op.params.get(key) if op is not None else None
    actual = file_sha256(path)
    if expected is not None and expected != actual:
        raise PermissionError(f"CONTENT_CHANGED_SINCE_APPROVAL:{key}")
    return actual


@dataclass
class Inspection:
    """PM-S1-14-R2: a ``proc.run`` child started without a current op (a classifier probe such as aapt, adb
    device discovery or ``docker compose config``). ``modules`` is the classifying tool's module set (None
    when not started by a classifier: e.g. a cleanup run inside a cancel callback, which is tracked and
    audited but not killed by the sweep, so a stop action is never stopped itself)."""
    id: str
    argv0: str
    modules: frozenset[str] | None
    started: float
    terminate: Callable[[], Any]
    reason: str = ""
    attempts: int = 0
    confirmed: bool = False
    busy: bool = False  # a termination attempt is in flight (a hung one is never started twice)
    epoch: int | None = None  # PM-S1-14-R4: control epoch the classification ran under
    digest: str | None = None  # PM-S1-14-R4: owner scopes digest the classification ran under
    _event: threading.Event = field(default_factory=threading.Event)

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()


class Gate:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.ops: dict[str, Op] = {}
        self.inspections: dict[str, Inspection] = {}
        self.recent: list[dict[str, Any]] = []
        self._watcher: threading.Thread | None = None
        self._stop = threading.Event()
        self.started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.port: int | None = None
        self.watcher_errors = 0
        self.watcher_last_error: str | None = None

    # --------------------------------------------------------------- checks
    @staticmethod
    def _refusal(code: str, **extra: Any) -> dict[str, Any]:
        return {"status": "REFUSED", "code": code, **extra}

    def _read_state(self) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """One verified control-state snapshot, or (None, refusal) - fail closed."""
        try:
            return store().read(), None
        except ControlError as exc:
            return None, self._refusal(exc.code)
        except Exception:  # anything unexpected fails closed
            return None, self._refusal("CONTROL_STATE_INVALID")

    def check_state(self, modules: frozenset[str], risk: str) -> dict[str, Any] | None:
        acc = _CLASSIFY_EXTRA.get()
        if acc is not None:  # a classifier's admission helper: an inspection it starts depends on these modules
            acc.update(modules)
            if risk in ALL_ON_RISKS:
                acc.update(KEYS)
        s, refusal = self._read_state()
        if refusal is not None:
            return refusal
        return self._evaluate(s, modules, risk)

    def _evaluate(self, s: dict[str, Any], modules: frozenset[str], risk: str) -> dict[str, Any] | None:
        if s["emergency_stop"]:
            return self._refusal("EMERGENCY_STOP")
        off = sorted(k for k in modules if not s["modules"][k])
        if off:
            return self._refusal("MODULE_DISABLED:" + ",".join(off), modules_off=off)
        if risk in ALL_ON_RISKS:
            all_off = sorted(k for k in KEYS if not s["modules"][k])
            if all_off:
                return self._refusal("UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON:" + ",".join(all_off),
                                     modules_off=all_off)
        return None

    def recheck(self, op: Op, *, strict: bool = False) -> dict[str, Any] | None:
        """Re-run the admission decision for ``op`` against the current state: Emergency Stop, modules,
        all-ON rule, then the generation it was admitted under (epoch always; seq too when ``strict``), then
        the standing grant it relied on. Restriction codes win over ADMISSION_STALE."""
        s, refusal = self._read_state()
        if refusal is not None:
            return refusal
        refusal = self._evaluate(s, op.modules, op.risk)
        if refusal is not None:
            return refusal
        if op.scopes_digest is not None and scopes_digest(s.get("scopes")) != op.scopes_digest:
            # PM-S1-06-R3: only the owner scopes (not every unrelated seq bump) revoke a running operation
            return self._refusal("SCOPE_CHANGED")
        if op.generation is not None:
            seq, epoch = op.generation
            if s["epoch"] != epoch or (strict and s["seq"] != seq):
                return self._refusal("ADMISSION_STALE", admitted_generation=[seq, epoch],
                                     current_generation=[s["seq"], s["epoch"]])
        if op.open_mode and not s["open_mode"]:  # the owner (or Emergency Stop) ended open owner mode
            return self._refusal("OPEN_MODE_OFF")
        if op.grant is not None and not op.approved and not s["grants"].get(op.grant, False):
            return self._refusal(f"GRANT_OFF:{op.grant}")
        return None

    def checkpoint(self, op: Op) -> None:
        """Execution-boundary check for tools, right before an irreversible side effect: raises Cancelled if
        the op is cancelled or the current state no longer allows it (the op is then cancelled).

        PM-S1-06-R2: strict - any control-state change since the generation the op was classified and
        admitted under (seq or epoch) cancels it (ADMISSION_STALE), not only module switches and the epoch."""
        if op.cancelled:
            raise Cancelled(f"OPERATION_CANCELLED:{op.reason}")
        refusal = self.recheck(op, strict=True)
        if refusal:
            self.cancel(op, refusal["code"])
            raise Cancelled(f"OPERATION_CANCELLED:{refusal['code']}")

    def revalidate(self, op: Op) -> None:
        """Strict re-check right before a final publication (PM-S1-06-R3): same as :meth:`checkpoint` (state,
        modules, grant, generation and the owner-scopes digest); raises Cancelled and cancels the op."""
        self.checkpoint(op)

    def precall(self, op: Op) -> dict[str, Any] | None:
        """Final check after approval consumption and the admit audit, immediately before the tool runs:
        same generation (seq and epoch) as at admission, state/modules/grant still allow it, not cancelled.
        On refusal the op is finished as REFUSED and the tool is never called."""
        if op.cancelled:
            refusal = self._refusal(f"OPERATION_CANCELLED:{op.reason}")
        else:
            refusal = self.recheck(op, strict=True)
        if refusal is None:
            return None
        self.finish(op, "REFUSED", keep_status=True, code=refusal["code"], stage="precall")
        return {**refusal, "op": op.id}

    # ------------------------------------------------------------- admission
    def admit(self, tool: str, modules: set[str], risk: str, params: dict[str, Any],
              approval_id: str | None, grant: str | None, cancellable: bool, *,
              generation: tuple[int, int] | None = None) -> Op | dict[str, Any]:
        """``generation`` (PM-S1-06-R2): the (seq, epoch) the classification of ``modules``/``risk`` was
        derived from. If the state moved since, the admission is refused ADMISSION_STALE with
        ``stage="classification"`` (the caller re-classifies once); the op is bound to that generation, so
        precall()/checkpoint() detect any later change."""
        mods = with_parents(set(modules))
        op = Op(id="op-" + uuid.uuid4().hex[:12], tool=tool, modules=mods, risk=risk,
                started=time.time(), cancellable=cancellable)
        with self.lock:
            self.ops[op.id] = op  # registered before the state check: the watcher cannot miss it
            # One verified snapshot decides modules, epoch, grants and the generation of this admission.
            s, refusal = self._read_state()
            if refusal is None:
                refusal = self._evaluate(s, mods, risk)
            if refusal is None and generation is not None and tuple(generation) != (s["seq"], s["epoch"]):
                refusal = self._refusal("ADMISSION_STALE", stage="classification",
                                        admitted_generation=list(generation),
                                        current_generation=[s["seq"], s["epoch"]])
            if refusal is None:
                epoch = s["epoch"]
                grants = s["grants"]
                open_mode = bool(s["open_mode"])
                op.generation = (s["seq"], s["epoch"])
                op.scopes_digest = scopes_digest(s.get("scopes"))
        if refusal is not None:
            self._drop(op)
            self._audit_safe("refuse", refusal["code"], tool=tool, modules=sorted(mods),
                             stage=refusal.get("stage"))
            return refusal
        # Open owner mode: no approval prompt for any risk or grant. Module switches, Emergency Stop and the
        # per-tool hard denies (scope.py, mod_system.py, classify.py) are unchanged. The op relies on neither
        # an approval nor a grant, so ``approved`` is set to keep recheck() from reporting GRANT_OFF.
        needs_approval = not open_mode and (risk in APPROVAL_RISKS
                                            or (grant is not None and not grants.get(grant, False)))
        op.grant = grant
        op.open_mode = open_mode
        op.approved = needs_approval or open_mode
        clean = {k: v for k, v in params.items() if k != "approval_id"}
        op.params = dict(clean)

        def approval_check() -> dict[str, Any] | None:
            try:
                resp = approval_or_response(f"ext.{tool}", {"params": clean, "epoch": epoch, "risk": risk},
                                            approval_id, mode="elevated")
            except Exception as exc:  # PolicyError: denied, digest mismatch, replay, expired...
                resp = self._refusal(str(exc) or type(exc).__name__)
            if resp is not None:
                self._drop(op)
                if resp.get("status") == "APPROVAL_REQUIRED":
                    resp["how"] = ("Operator runs on the workstation: python -m pdc_ext.approve show "
                                   f"{resp['approval_id']} ; then python -m pdc_ext.approve grant "
                                   f"{resp['approval_id']} ; then repeat this call with approval_id set.")
                    resp["reason"] = (f"risk={risk}" if risk in APPROVAL_RISKS
                                      else f"standing grant '{grant}' is off")
                self._audit_safe("approval_required", resp.get("status", "?"), tool=tool, risk=risk,
                                 op=op.id, code=resp.get("code"))
            return resp

        if needs_approval and not approval_id:
            return approval_check()  # only registers a request: nothing is consumed
        # Audit the admission BEFORE an approval is consumed: an approval is never spent on an unaudited call.
        try:
            audit.record("admit", "OK", tool=tool, op=op.id, modules=sorted(mods), risk=risk,
                         params=clean, approval_id=approval_id if needs_approval else None,
                         generation=list(op.generation or ()), open_mode=op.open_mode)
        except audit.AuditError as exc:
            self._drop(op)
            return self._refusal(str(exc))
        if needs_approval:
            resp = approval_check()
            if resp is not None:
                return resp
        return op

    def _audit_safe(self, event: str, status: str, **details: Any) -> None:
        try:
            audit.record(event, status, **details)
        except audit.AuditError:
            pass

    def _drop(self, op: Op) -> None:
        with self.lock:
            self.ops.pop(op.id, None)

    def finish(self, op: Op, status: str, *, keep_status: bool = False, **details: Any) -> None:
        final = status if (keep_status or not op.cancelled) else "CANCELLED"
        with self.lock:
            # PM-S1-18-R2: a call whose cancellation is not settled (REQUESTED/PENDING/FAILED) stays registered
            # under the watcher, which retries its callbacks and finishes it on CONFIRMED or FAILED_FINAL.
            # (A background job is finished by its done_check, which itself verifies the job has ended.)
            if not op.background and op.cancelled and op.cancel_state in CANCEL_UNSETTLED \
                    and op.id in self.ops:
                op.deferred_finish = (status, keep_status, dict(details))
                return
            op.deferred_finish = None
            self.ops.pop(op.id, None)
            self.recent.insert(0, {**op.public(), "result": final,
                                   "ended": datetime.now(timezone.utc).isoformat(timespec="seconds")})
            del self.recent[50:]
        if final != status:  # cancellation replaced the tool's raw status (e.g. UPSTREAM_OUTCOME_UNKNOWN)
            details.setdefault("raw_status", status)
        if op.cancel_errors:
            details.setdefault("cancel_errors", list(op.cancel_errors))
        if op.cancel_state:
            details.setdefault("cancel_state", op.cancel_state)
        details.setdefault("open_mode", op.open_mode)
        self._audit_safe("done", final, tool=op.tool, op=op.id, reason=op.reason, **details)

    def cancel(self, op: Op, reason: str) -> None:
        """Set the revocation latch and run the callbacks. Callers must not hold ``self.lock`` (callbacks may
        block). Idempotent: an op already cancelled is left to the retry path of the sweep."""
        with self.lock:
            if op.cancelled:
                return
            op.reason = reason
            op._event.set()
            op.cancel_state = CANCEL_REQUESTED
            if not op.cancellable:
                op.state = "completing"
        self._run_cancel_callbacks(op, reason)

    def _run_cancel_callbacks(self, op: Op, status: str | None = None) -> str:
        """One attempt to run every not-yet-confirmed callback of a cancelled op (in parallel, bounded by
        CANCEL_CALLBACK_JOIN_S). Sets ``op.cancel_state`` to CONFIRMED, FAILED (the sweep retries) or, after
        CANCEL_MAX_ATTEMPTS attempts, FAILED_FINAL (audited CANCEL_FAILED, counted as a watcher error).
        The latch stays set in every outcome. ``status`` is the audit status of a first attempt (the reason);
        retries are audited CANCEL_RETRY_OK / CANCEL_RETRY_FAILED."""
        with self.lock:
            if op.cancel_state in (CANCEL_PENDING, CANCEL_CONFIRMED, CANCEL_FAILED_FINAL):
                return op.cancel_state
            op.cancel_state = CANCEL_PENDING
            op.cancel_attempts += 1
            attempt = op.cancel_attempts
            pending = [(i, cb) for i, cb in enumerate(op._callbacks) if i not in op._cb_ok]
        final = CANCEL_FAILED
        try:
            threads: list[tuple[int, threading.Thread]] = []
            for i, cb in pending:
                prev = op._cb_threads.get(i)
                if prev is not None and prev.is_alive():  # still running from an earlier attempt: wait, no 2nd copy
                    threads.append((i, prev))
                else:
                    threads.append((i, _start_cancel_callback(op, cb, i)))
            deadline = time.monotonic() + CANCEL_CALLBACK_JOIN_S
            for _, t in threads:
                t.join(max(0.0, deadline - time.monotonic()))
                if t.is_alive():
                    op.cancel_errors.append(
                        f"CANCEL_CALLBACK_TIMEOUT: still running after {CANCEL_CALLBACK_JOIN_S}s")
        finally:
            with self.lock:
                all_ok = all(i in op._cb_ok for i in range(len(op._callbacks)))
                if all_ok:
                    final = CANCEL_CONFIRMED
                elif op.cancel_attempts >= CANCEL_MAX_ATTEMPTS:
                    final = CANCEL_FAILED_FINAL
                    self.watcher_errors += 1
                    self.watcher_last_error = (f"cancel {op.id}: callbacks not confirmed after "
                                               f"{op.cancel_attempts} attempts")
                op.cancel_state = final
        if final == CANCEL_FAILED_FINAL:
            audit_status = "CANCEL_FAILED"
        elif attempt == 1 and status is not None:
            audit_status = status
        else:
            audit_status = "CANCEL_RETRY_OK" if final == CANCEL_CONFIRMED else "CANCEL_RETRY_FAILED"
        self._audit_safe("cancel", audit_status, tool=op.tool, op=op.id, reason=op.reason,
                         cancel_state=final, attempt=attempt, final=final == CANCEL_FAILED_FINAL or None,
                         callback_errors=list(op.cancel_errors) or None)
        return final

    # ---------------------------------------------------------- inspections
    def register_inspection(self, argv0: str, terminate: Callable[[], Any]) -> Inspection:
        """PM-S1-14-R2: register an op-less ``proc.run`` child (before it is resumed). Inside a classifier
        it is bound to the classifying tool's modules: if the state already refuses them it is cancelled at
        once; later the sweep terminates it on Emergency Stop, invalid state or module OFF."""
        bound_to = _CLASSIFYING.get()
        if bound_to is not None:  # PM-S1-14-R3: static modules plus those the classifier's admission declared
            bound_to = frozenset(bound_to | (_CLASSIFY_EXTRA.get() or set()))
        insp = Inspection(id="insp-" + uuid.uuid4().hex[:12], argv0=argv0, modules=bound_to,
                          started=time.time(), terminate=terminate)
        refusal = None
        with self.lock:
            self.inspections[insp.id] = insp
            if insp.modules is not None:
                s, refusal = self._read_state()
                if refusal is None:
                    gen = _CLASSIFY_GEN.get()  # fall back to the current state when no classify context
                    insp.epoch = gen[1] if gen else s["epoch"]
                    insp.digest = gen[2] if gen else scopes_digest(s.get("scopes"))
                    refusal = self._evaluate(s, insp.modules, "routine") or self.inspection_scope_refusal(insp, s)
        kind = "inspection" if insp.modules is not None else "unbound"
        if insp.modules is None:  # a cleanup run inside a cancel callback: a stop action is never blocked
            self._audit_safe("inspection", "START", id=insp.id, kind=kind, argv0=argv0, modules=None)
        else:  # PM-S1-14-R3: no successful START audit, no child: kill it (still suspended) and refuse
            try:
                audit.record("inspection", "START", id=insp.id, kind=kind, argv0=argv0,
                             modules=sorted(insp.modules))
            except audit.AuditError:
                self.cancel_inspection(insp, "AUDIT_UNAVAILABLE")
                with self.lock:
                    self.inspections.pop(insp.id, None)
                raise ValueError("AUDIT_UNAVAILABLE") from None
        if refusal is not None:
            self.cancel_inspection(insp, refusal["code"])
        return insp

    @staticmethod
    def inspection_scope_refusal(insp: Inspection, s: dict[str, Any]) -> dict[str, Any] | None:
        """PM-S1-14-R4: a bound inspection dies when the epoch or the owner scopes changed since its
        classification (unrelated seq bumps do not cancel it)."""
        if insp.epoch is not None and s["epoch"] != insp.epoch:
            return {"code": "SCOPE_CHANGED"}
        if insp.digest is not None and scopes_digest(s.get("scopes")) != insp.digest:
            return {"code": "SCOPE_CHANGED"}
        return None

    def inspection_still_valid(self, insp: Inspection) -> str | None:
        """Re-read the state now; return the refusal code when a bound inspection may no longer run."""
        if insp.modules is None:
            return None
        with self.lock:
            s, refusal = self._read_state()
            if refusal is None:
                refusal = self._evaluate(s, insp.modules, "routine") or self.inspection_scope_refusal(insp, s)
        return refusal["code"] if refusal else None

    def cancel_inspection(self, insp: Inspection, reason: str) -> bool:
        """Set the inspection's latch and terminate its process tree (one verified attempt)."""
        with self.lock:
            if insp.confirmed:
                return True
            if not insp.cancelled:
                insp.reason = reason
                insp._event.set()
            if insp.busy:
                return False
            insp.busy = True
            insp.attempts += 1
            attempt = insp.attempts
        try:
            ok = cancel_confirmed(insp.terminate())
            err = None if ok else "CANCEL_UNCONFIRMED"
        except Exception as exc:
            ok, err = False, f"{type(exc).__name__}: {exc}"[:300]
        with self.lock:
            insp.busy = False
            insp.confirmed = ok
            if not ok and attempt >= CANCEL_MAX_ATTEMPTS:
                self.watcher_errors += 1
                self.watcher_last_error = f"cancel {insp.id}: not confirmed after {attempt} attempts"
        self._audit_safe("inspection", "CANCELLED" if ok else "CANCEL_FAILED", id=insp.id, argv0=insp.argv0,
                         reason=insp.reason, attempt=attempt, error=err)
        return ok

    def unregister_inspection(self, insp: Inspection, status: str) -> None:
        with self.lock:
            self.inspections.pop(insp.id, None)
        self._audit_safe("inspection", status, id=insp.id, argv0=insp.argv0, reason=insp.reason or None)

    def adopt_background(self, parent: Op, label: str, cancel_cb: Callable[[], Any],
                         done_check: Callable[[], Any]) -> Op:
        """Keep a job that outlives its tool call (async command, session, recording) under the watcher."""
        op = Op(id="job-" + uuid.uuid4().hex[:12], tool=f"{parent.tool}:{label}", modules=parent.modules,
                risk=parent.risk, started=time.time(), cancellable=True, background=True,
                done_check=done_check, generation=parent.generation, grant=parent.grant,
                approved=parent.approved, scopes_digest=parent.scopes_digest,
                open_mode=parent.open_mode)
        op.on_cancel(cancel_cb)
        with self.lock:
            self.ops[op.id] = op
            refusal = self._refusal(f"OPERATION_CANCELLED:{parent.reason}") if parent.cancelled \
                else self.recheck(op)
        if refusal:
            self.cancel(op, refusal["code"])
        return op

    # --------------------------------------------------------------- watcher
    def sweep(self) -> int:
        """Cancel operations the current state no longer allows. Returns how many were cancelled.

        Decisions are taken under the lock; cancel callbacks (which may block) run outside it. Cancel workers
        (new cancels and retries of unconfirmed ones) start before completed jobs are finished and audited."""
        to_cancel: list[tuple[Op, str]] = []
        to_retry: list[Op] = []
        to_finish: list[tuple[Op, str]] = []
        to_fail: list[tuple[Op, str]] = []
        to_finish_failed: list[tuple[Op, str]] = []
        to_finish_deferred: list[Op] = []
        to_kill_insp: list[tuple[Inspection, str]] = []
        with self.lock:
            # PM-S1-14-R2: classifier inspections die with Emergency Stop, an invalid state or module OFF;
            # an unconfirmed kill is retried up to CANCEL_MAX_ATTEMPTS.
            bound = [i for i in self.inspections.values() if i.modules is not None and not i.confirmed]
            if bound:
                s, refusal = self._read_state()
                for insp in bound:
                    if insp.cancelled:
                        if insp.attempts < CANCEL_MAX_ATTEMPTS:
                            to_kill_insp.append((insp, insp.reason))
                        continue
                    code = refusal or self._evaluate(s, insp.modules, "routine") \
                        or self.inspection_scope_refusal(insp, s)
                    if code:
                        to_kill_insp.append((insp, code["code"]))
            for op in list(self.ops.values()):
                if op.background and op.done_check is not None:
                    try:
                        done = _done_status(op.done_check())
                    except Exception as exc:
                        err = f"{type(exc).__name__}: {exc}"[:300]
                        if not op.cancelled:
                            if isinstance(exc, TreeUnverified):  # PM-S1-18-R3: stop it (retried), never drop it
                                to_cancel.append((op, "TERMINATION_UNVERIFIED"))
                            else:
                                to_fail.append((op, err))
                        elif op.cancel_state == CANCEL_FAILED:
                            to_retry.append(op)
                        elif op.cancel_state in (CANCEL_CONFIRMED, CANCEL_FAILED_FINAL):
                            to_finish_failed.append((op, op.fail_error or err))
                        continue
                    if done is not None and not (op.cancelled and op.cancel_state in CANCEL_UNSETTLED):
                        to_finish.append((op, done))  # (an unsettled cancel keeps the op under the watcher)
                        continue
                if op.cancelled:
                    if op.cancel_state == CANCEL_FAILED:
                        to_retry.append(op)
                    elif op.fail_error is not None and op.cancel_state in (CANCEL_CONFIRMED,
                                                                          CANCEL_FAILED_FINAL):
                        to_finish_failed.append((op, op.fail_error))
                    elif op.deferred_finish is not None and op.cancel_state in (CANCEL_CONFIRMED,
                                                                               CANCEL_FAILED_FINAL):
                        to_finish_deferred.append(op)
                    continue
                refusal = self.recheck(op)
                if refusal:
                    to_cancel.append((op, refusal["code"]))

        def fail_job(op: Op, err: str) -> None:
            # A broken done_check must not leave a job running unobserved: stop it, then record FAILED once
            # the stop is confirmed (or finally failed); until then the sweep retries the callbacks.
            op.fail_error = err
            self.cancel(op, "DONE_CHECK_FAILED")
            if op.cancel_state in (CANCEL_CONFIRMED, CANCEL_FAILED_FINAL):
                self.finish(op, "FAILED", keep_status=True, error=err)

        # Cancel all affected operations at the same time: a slow callback of one op must not delay the others
        # (Emergency Stop has to reach every job within CANCEL_CALLBACK_JOIN_S, not N times that).
        jobs = [(op, self.cancel, (op, code)) for op, code in to_cancel] + \
               [(op, fail_job, (op, err)) for op, err in to_fail] + \
               [(op, self._run_cancel_callbacks, (op,)) for op in to_retry]
        workers = [threading.Thread(target=self._sweep_worker, args=job, name=f"pdc-ext-sweep-{job[0].id}",
                                    daemon=True) for job in jobs]
        for w in workers:
            w.start()
        # PM-S1-14-R3: inspections are cancelled in parallel (termination may wait for verification) and joined
        # under the same deadline as the op cancels below.
        def kill_insp(insp: Inspection, code: str) -> None:
            try:
                self.cancel_inspection(insp, code)
            except Exception as exc:
                with self.lock:
                    self.watcher_errors += 1
                    self.watcher_last_error = f"cancel {insp.id}: {type(exc).__name__}: {exc}"[:300]

        insp_workers = [threading.Thread(target=kill_insp, args=(insp, code), name=f"pdc-ext-insp-{insp.id}",
                                         daemon=True) for insp, code in to_kill_insp if not insp.busy]
        for w in insp_workers:
            w.start()
        workers.extend(insp_workers)
        # Lifecycle audits of completed jobs only after every cancel worker is running.
        for op, status in to_finish:
            self.finish(op, "CANCELLED" if op.cancelled else status)
        for op, err in to_finish_failed:
            self.finish(op, "FAILED", keep_status=True, error=err)
        for op in to_finish_deferred:
            deferred = op.deferred_finish
            if deferred is not None:
                status, keep_status, details = deferred
                self.finish(op, status, keep_status=keep_status, **details)
        deadline = time.monotonic() + CANCEL_CALLBACK_JOIN_S + 0.5
        for w in workers:
            w.join(max(0.0, deadline - time.monotonic()))
        return len(to_cancel)

    def _sweep_worker(self, op: Op, fn: Callable[..., None], args: tuple[Any, ...]) -> None:
        """Run one cancel (or callback retry) of a sweep. A failure is counted and audited; the revocation
        latch is never cleared (the op stays refused) - its callbacks are marked FAILED so the next sweep
        retries them, or the next sweep re-cancels it if the latch was never set."""
        try:
            fn(*args)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"[:300]
            with self.lock:
                self.watcher_errors += 1
                self.watcher_last_error = f"cancel {op.id}: {err}"
                if op.cancelled and op.cancel_state not in (CANCEL_CONFIRMED, CANCEL_FAILED_FINAL):
                    op.cancel_state = CANCEL_FAILED
            op.cancel_errors.append(f"CANCEL_FAILED: {err}")
            self._audit_safe("cancel", "CANCEL_FAILED", tool=op.tool, op=op.id, error=err,
                             cancel_state=op.cancel_state or None)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {"pid": os.getpid(), "port": self.port, "started_at": self.started_at,
                    "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "watcher_errors": self.watcher_errors, "watcher_last_error": self.watcher_last_error,
                    "control": store().status(),
                    "running": [o.public() for o in self.ops.values()], "recent": self.recent[:20],
                    "inspections": [{"id": i.id, "argv0": i.argv0, "cancelled": i.cancelled,
                                     "running_s": round(time.time() - i.started, 1)}
                                    for i in self.inspections.values()]}

    def _write_status(self) -> None:
        path = state_root() / "run" / "status.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.snapshot(), indent=1), encoding="utf-8")
        os.replace(tmp, path)

    @staticmethod
    def _purge_run_tmp() -> None:
        tmp = state_root() / "run" / "tmp"
        if tmp.is_dir():
            for child in tmp.iterdir():
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    with contextlib.suppress(OSError):
                        child.unlink()

    def start_watcher(self, interval: float = 0.5, write_status: bool = True) -> None:
        if self._watcher and self._watcher.is_alive():
            return

        def guarded(fn: Callable[[], Any], what: str) -> None:
            try:
                fn()
            except Exception as exc:
                self.watcher_errors += 1
                self.watcher_last_error = f"{what}: {type(exc).__name__}: {exc}"[:300]

        def loop() -> None:
            last_status = 0.0
            while not self._stop.wait(interval):
                guarded(self.sweep, "sweep")
                if write_status and time.monotonic() - last_status >= 1.0:
                    last_status = time.monotonic()
                    guarded(self._write_status, "status")

        if write_status:  # the server owns run/tmp: leftovers of a crashed run are purged at start
            guarded(self._purge_run_tmp, "purge")
        self._stop.clear()
        self._watcher = threading.Thread(target=loop, name="pdc-ext-watcher", daemon=True)
        self._watcher.start()

    def stop_watcher(self) -> None:
        self._stop.set()


GATE = Gate()


def gated(modules: set[str] | frozenset[str], risk: str = "routine", *, grant: str | None = None,
          classify: Callable[[dict[str, Any]], tuple[set[str], str]] | None = None,
          cancellable: bool = False, name: str | None = None) -> Callable[[Callable[..., Any]], Callable[..., dict]]:
    """Wrap a sync tool function with admission. ``classify(params)`` returns (extra modules, risk)."""
    for key in modules:
        if key not in KEYS:
            raise KeyError(key)

    def deco(fn: Callable[..., Any]) -> Callable[..., dict]:
        sig = inspect.signature(fn)
        tool = name or fn.__name__

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
            bound = sig.bind(*args, **kwargs)
            bound.apply_defaults()
            static = with_parents(set(modules))
            # PM-S1-06-R2: the classification and the admission are bound to one control generation. It is
            # captured BEFORE the classifier runs; if the state moved while it ran, admission refuses
            # ADMISSION_STALE(stage=classification) and the call is classified once more; a second move
            # refuses the call. The op keeps that generation, so precall()/checkpoint() see later changes.
            for attempt in range(2):
                params = dict(bound.arguments)
                extra, eff_risk = (set(), risk)
                # State, static modules and Emergency Stop first: a classifier never runs (touches files,
                # resolves executables) while the module is off or the state is invalid.
                s, pre = GATE._read_state()
                if pre is None:
                    pre = GATE._evaluate(s, static, risk if classify is None else "routine")
                if pre is not None:
                    GATE._audit_safe("refuse", pre["code"], tool=tool, modules=sorted(modules),
                                     stage="pre_classify")
                    return pre
                generation = (s["seq"], s["epoch"]) if classify is not None else None
                if classify is not None:
                    token = _CLASSIFYING.set(static)
                    extra_token = _CLASSIFY_EXTRA.set(set())
                    gen_token = _CLASSIFY_GEN.set((s["seq"], s["epoch"], scopes_digest(s.get("scopes"))))
                    try:
                        extra, eff_risk = classify(params)
                    except Exception as exc:
                        if isinstance(exc, ValueError) and str(exc):
                            code = str(exc)
                        elif type(exc).__name__ == "PolicyError" and str(exc) == "PROTECTED_WINDOWS_LOCATION":
                            code = "PROTECTED_WINDOWS_LOCATION"  # dc_v2's own protected-prefix refusal, stable code
                        else:
                            code = f"CLASSIFY_FAILED:{type(exc).__name__}"
                        GATE._audit_safe("refuse", code, tool=tool, modules=sorted(modules), stage="classify")
                        return {"status": "REFUSED", "code": code}
                    finally:
                        _CLASSIFY_GEN.reset(gen_token)
                        _CLASSIFY_EXTRA.reset(extra_token)
                        _CLASSIFYING.reset(token)
                admitted = GATE.admit(tool, set(modules) | set(extra), eff_risk, params,
                                      params.get("approval_id"), grant, cancellable, generation=generation)
                if (attempt == 0 and isinstance(admitted, dict) and admitted.get("code") == "ADMISSION_STALE"
                        and admitted.get("stage") == "classification"):
                    continue  # the state moved during classification: classify again against the new state
                break
            if isinstance(admitted, dict):
                return admitted
            op = admitted
            # Final checkpoint after approval consumption and the admit audit: an Emergency Stop, module OFF,
            # grant OFF or any state change since admission (generation seq/epoch) refuses before the tool runs.
            stale = GATE.precall(op)
            if stale is not None:
                return stale
            token = _CURRENT.set(op)
            try:
                result = fn(*bound.args, **bound.kwargs)
            except Cancelled as exc:
                GATE.finish(op, "CANCELLED")
                return {"status": "CANCELLED", "code": str(exc), "op": op.id}
            except Exception as exc:
                if op.cancelled:  # a side effect of the cancellation (killed child, closed pipe)
                    GATE.finish(op, "CANCELLED", error=f"{type(exc).__name__}: {exc}"[:300])
                    return {"status": "CANCELLED", "code": f"OPERATION_CANCELLED:{op.reason}", "op": op.id}
                GATE.finish(op, "ERROR", error=f"{type(exc).__name__}: {exc}"[:300])
                raise
            finally:
                _CURRENT.reset(token)
            GATE.finish(op, _result_status(result))
            if op.cancelled and isinstance(result, dict):
                result = {**result, "cancelled": True, "cancel_reason": op.reason}
            return result if isinstance(result, dict) else {"result": result}

        wrapper.__signature__ = sig.replace(return_annotation=dict[str, Any])  # type: ignore[attr-defined]
        wrapper.__annotations__ = {**getattr(fn, "__annotations__", {}), "return": dict[str, Any]}
        wrapper.pdc_ext_modules = frozenset(modules)  # type: ignore[attr-defined]
        wrapper.pdc_ext_risk = risk  # type: ignore[attr-defined]
        return wrapper

    return deco
