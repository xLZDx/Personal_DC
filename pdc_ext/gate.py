"""Admission gate, running-operation registry and execution-boundary watcher.

Every extension MCP tool is wrapped by :func:`gated`. Per call (design sections 2.3 and 7):
1. the operation is registered first; then, under the registry lock, the sealed control state is read
   (fail closed) and the required modules (static + classified + parents) are checked;
2. risk classes ``destructive``/``elevated``/``security``/``unmediated``/``project_code`` and routine ops whose
   standing grant is off need a one-time operator approval bound to the parameters and the state ``epoch``;
   ``unmediated`` and ``project_code`` are refused outright unless every module is ON;
3. the watcher (0.5 s) cancels every running operation whose modules were switched off, or all of them on
   Emergency Stop or an invalid/missing state. Cancellation callbacks are attached by the runners.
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
    _callbacks: list[Callable[[], None]] = field(default_factory=list)
    _event: threading.Event = field(default_factory=threading.Event)

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def on_cancel(self, cb: Callable[[], None]) -> None:
        self._callbacks.append(cb)
        if self.cancelled:
            _safe(cb)

    def checkpoint(self) -> None:
        """Raise if cancelled or if the state no longer allows this operation (before a side effect)."""
        if self.cancelled:
            raise Cancelled(f"OPERATION_CANCELLED:{self.reason}")
        refusal = GATE.check_state(self.modules, self.risk)
        if refusal:
            GATE.cancel(self, refusal["code"])
            raise Cancelled(f"OPERATION_CANCELLED:{refusal['code']}")

    def public(self) -> dict[str, Any]:
        return {"id": self.id, "tool": self.tool, "modules": sorted(self.modules), "risk": self.risk,
                "state": self.state if not self.cancelled else "cancelled",
                "running_s": round(time.time() - self.started, 1), "cancellable": self.cancellable}


def _safe(cb: Callable[[], None]) -> None:
    try:
        cb()
    except Exception:
        pass


CANCEL_CALLBACK_JOIN_S = 2.0


def _start_cancel_callback(op: "Op", cb: Callable[[], None]) -> threading.Thread:
    """Start one cancel callback in its own daemon thread (a hung callback cannot stall the watcher or the
    other callbacks); errors are recorded on the op."""
    def target() -> None:
        try:
            cb()
        except Exception as exc:
            op.cancel_errors.append(f"{type(exc).__name__}: {exc}"[:300])

    t = threading.Thread(target=target, name=f"pdc-ext-cancel-{op.id}", daemon=True)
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
        if isinstance(st, str) and st.upper() in ("FAILED", "TIMEOUT", "REFUSED", "ERROR", "UNKNOWN"):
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


class Gate:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.ops: dict[str, Op] = {}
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

    def check_state(self, modules: frozenset[str], risk: str) -> dict[str, Any] | None:
        try:
            s = store().read()
        except ControlError as exc:
            return self._refusal(exc.code)
        except Exception:  # anything unexpected fails closed
            return self._refusal("CONTROL_STATE_INVALID")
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

    # ------------------------------------------------------------- admission
    def admit(self, tool: str, modules: set[str], risk: str, params: dict[str, Any],
              approval_id: str | None, grant: str | None, cancellable: bool) -> Op | dict[str, Any]:
        mods = with_parents(set(modules))
        op = Op(id="op-" + uuid.uuid4().hex[:12], tool=tool, modules=mods, risk=risk,
                started=time.time(), cancellable=cancellable)
        with self.lock:
            self.ops[op.id] = op  # registered before the state check: the watcher cannot miss it
            refusal = self.check_state(mods, risk)
            if refusal is None:
                epoch = store().read()["epoch"]
                grants = store().read()["grants"]
        if refusal is not None:
            self._drop(op)
            self._audit_safe("refuse", refusal["code"], tool=tool, modules=sorted(mods))
            return refusal
        needs_approval = risk in APPROVAL_RISKS or (grant is not None and not grants.get(grant, False))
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
                         params=clean, approval_id=approval_id if needs_approval else None)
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
            self.ops.pop(op.id, None)
            self.recent.insert(0, {**op.public(), "result": final,
                                   "ended": datetime.now(timezone.utc).isoformat(timespec="seconds")})
            del self.recent[50:]
        if op.cancel_errors:
            details.setdefault("cancel_errors", list(op.cancel_errors))
        self._audit_safe("done", final, tool=op.tool, op=op.id, reason=op.reason, **details)

    def cancel(self, op: Op, reason: str) -> None:
        """Mark cancelled and run the callbacks. Callers must not hold ``self.lock`` (callbacks may block)."""
        with self.lock:
            if op.cancelled:
                return
            op.reason = reason
            op._event.set()
            if not op.cancellable:
                op.state = "completing"
            callbacks = list(op._callbacks)
        threads = [_start_cancel_callback(op, cb) for cb in callbacks]
        deadline = time.monotonic() + CANCEL_CALLBACK_JOIN_S
        for t in threads:
            t.join(max(0.0, deadline - time.monotonic()))
            if t.is_alive():
                op.cancel_errors.append(f"CANCEL_CALLBACK_TIMEOUT: still running after {CANCEL_CALLBACK_JOIN_S}s")
        self._audit_safe("cancel", reason, tool=op.tool, op=op.id,
                         callback_errors=list(op.cancel_errors) or None)

    def adopt_background(self, parent: Op, label: str, cancel_cb: Callable[[], None],
                         done_check: Callable[[], Any]) -> Op:
        """Keep a job that outlives its tool call (async command, session, recording) under the watcher."""
        op = Op(id="job-" + uuid.uuid4().hex[:12], tool=f"{parent.tool}:{label}", modules=parent.modules,
                risk=parent.risk, started=time.time(), cancellable=True, background=True,
                done_check=done_check)
        op.on_cancel(cancel_cb)
        with self.lock:
            self.ops[op.id] = op
            refusal = self.check_state(op.modules, op.risk)
        if refusal:
            self.cancel(op, refusal["code"])
        return op

    # --------------------------------------------------------------- watcher
    def sweep(self) -> int:
        """Cancel operations the current state no longer allows. Returns how many were cancelled.

        Decisions are taken under the lock; cancel callbacks (which may block) run outside it."""
        to_cancel: list[tuple[Op, str]] = []
        to_finish: list[tuple[Op, str]] = []
        to_fail: list[tuple[Op, str]] = []
        with self.lock:
            for op in list(self.ops.values()):
                if op.background and op.done_check is not None:
                    try:
                        done = _done_status(op.done_check())
                    except Exception as exc:
                        to_fail.append((op, f"{type(exc).__name__}: {exc}"[:300]))
                        continue
                    if done is not None:
                        to_finish.append((op, done))
                        continue
                if op.cancelled:
                    continue
                refusal = self.check_state(op.modules, op.risk)
                if refusal:
                    to_cancel.append((op, refusal["code"]))
        for op, status in to_finish:
            self.finish(op, "CANCELLED" if op.cancelled else status)
        def fail_job(op: Op, err: str) -> None:
            # A broken done_check must not leave a job running unobserved: stop it, then record FAILED.
            self.cancel(op, "DONE_CHECK_FAILED")
            self.finish(op, "FAILED", keep_status=True, error=err)

        # Cancel all affected operations at the same time: a slow callback of one op must not delay the others
        # (Emergency Stop has to reach every job within CANCEL_CALLBACK_JOIN_S, not N times that).
        jobs = [(op, self.cancel, (op, code)) for op, code in to_cancel] + \
               [(op, fail_job, (op, err)) for op, err in to_fail]
        workers = [threading.Thread(target=self._sweep_worker, args=job, name=f"pdc-ext-sweep-{job[0].id}",
                                    daemon=True) for job in jobs]
        for w in workers:
            w.start()
        deadline = time.monotonic() + CANCEL_CALLBACK_JOIN_S + 0.5
        for w in workers:
            w.join(max(0.0, deadline - time.monotonic()))
        return len(to_cancel)

    def _sweep_worker(self, op: Op, fn: Callable[..., None], args: tuple[Any, ...]) -> None:
        """Run one cancel of a sweep. A failure is counted and audited, and the op is re-armed so the next
        sweep retries it: an op must never look cancelled while its callbacks never ran."""
        try:
            fn(*args)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"[:300]
            with self.lock:
                self.watcher_errors += 1
                self.watcher_last_error = f"cancel {op.id}: {err}"
                op._event.clear()
                op.reason = ""
            op.cancel_errors.append(f"CANCEL_FAILED: {err}")
            self._audit_safe("cancel", "CANCEL_FAILED", tool=op.tool, op=op.id, error=err)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {"pid": os.getpid(), "port": self.port, "started_at": self.started_at,
                    "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "watcher_errors": self.watcher_errors, "watcher_last_error": self.watcher_last_error,
                    "control": store().status(),
                    "running": [o.public() for o in self.ops.values()], "recent": self.recent[:20]}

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
            params = dict(bound.arguments)
            extra, eff_risk = (set(), risk)
            # State, static modules and Emergency Stop first: a classifier never runs (touches files,
            # resolves executables) while the module is off or the state is invalid.
            pre = GATE.check_state(with_parents(set(modules)), risk if classify is None else "routine")
            if pre is not None:
                GATE._audit_safe("refuse", pre["code"], tool=tool, modules=sorted(modules), stage="pre_classify")
                return pre
            if classify is not None:
                try:
                    extra, eff_risk = classify(params)
                except Exception as exc:
                    code = str(exc) if isinstance(exc, ValueError) and str(exc) else \
                        f"CLASSIFY_FAILED:{type(exc).__name__}"
                    GATE._audit_safe("refuse", code, tool=tool, modules=sorted(modules), stage="classify")
                    return {"status": "REFUSED", "code": code}
            admitted = GATE.admit(tool, set(modules) | set(extra), eff_risk, params,
                                  params.get("approval_id"), grant, cancellable)
            if isinstance(admitted, dict):
                return admitted
            op = admitted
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
