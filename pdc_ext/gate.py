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

import contextvars
import functools
import inspect
import json
import os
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
    done_check: Callable[[], bool] | None = None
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


def current_op() -> Op | None:
    return _CURRENT.get()


def checkpoint() -> None:
    op = current_op()
    if op is not None:
        op.checkpoint()


class Gate:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.ops: dict[str, Op] = {}
        self.recent: list[dict[str, Any]] = []
        self._watcher: threading.Thread | None = None
        self._stop = threading.Event()
        self.started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.port: int | None = None

    # --------------------------------------------------------------- checks
    @staticmethod
    def _refusal(code: str, **extra: Any) -> dict[str, Any]:
        return {"status": "REFUSED", "code": code, **extra}

    def check_state(self, modules: frozenset[str], risk: str) -> dict[str, Any] | None:
        try:
            s = store().read()
        except ControlError as exc:
            return self._refusal(exc.code)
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
        if needs_approval:
            clean = {k: v for k, v in params.items() if k != "approval_id"}
            resp = approval_or_response(f"ext.{tool}", {"params": clean, "epoch": epoch, "risk": risk},
                                        approval_id, mode="elevated")
            if resp is not None:
                self._drop(op)
                if resp.get("status") == "APPROVAL_REQUIRED":
                    resp["how"] = ("Operator runs on the workstation: python -m pdc_ext.approve show "
                                   f"{resp['approval_id']} ; then python -m pdc_ext.approve grant "
                                   f"{resp['approval_id']} ; then repeat this call with approval_id set.")
                    resp["reason"] = (f"risk={risk}" if risk in APPROVAL_RISKS
                                      else f"standing grant '{grant}' is off")
                self._audit_safe("approval_required", resp.get("status", "?"), tool=tool, risk=risk)
                return resp
        try:
            audit.record("admit", "OK", tool=tool, op=op.id, modules=sorted(mods), risk=risk,
                         params={k: v for k, v in params.items() if k != "approval_id"})
        except audit.AuditError as exc:
            self._drop(op)
            return self._refusal(str(exc))
        return op

    def _audit_safe(self, event: str, status: str, **details: Any) -> None:
        try:
            audit.record(event, status, **details)
        except audit.AuditError:
            pass

    def _drop(self, op: Op) -> None:
        with self.lock:
            self.ops.pop(op.id, None)

    def finish(self, op: Op, status: str, **details: Any) -> None:
        with self.lock:
            self.ops.pop(op.id, None)
            self.recent.insert(0, {**op.public(), "result": status if not op.cancelled else "CANCELLED",
                                   "ended": datetime.now(timezone.utc).isoformat(timespec="seconds")})
            del self.recent[50:]
        self._audit_safe("done", status if not op.cancelled else "CANCELLED", tool=op.tool, op=op.id,
                         reason=op.reason, **details)

    def cancel(self, op: Op, reason: str) -> None:
        if op.cancelled:
            return
        op.reason = reason
        op._event.set()
        if not op.cancellable:
            op.state = "completing"
        for cb in list(op._callbacks):
            _safe(cb)
        self._audit_safe("cancel", reason, tool=op.tool, op=op.id)

    def adopt_background(self, parent: Op, label: str, cancel_cb: Callable[[], None],
                         done_check: Callable[[], bool]) -> Op:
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
        """Cancel operations the current state no longer allows. Returns how many were cancelled."""
        n = 0
        with self.lock:
            for op in list(self.ops.values()):
                if op.background and op.done_check is not None:
                    try:
                        done = op.done_check()
                    except Exception:
                        done = True
                    if done:
                        self.finish(op, "CANCELLED" if op.cancelled else "OK")
                        continue
                if op.cancelled:
                    continue
                refusal = self.check_state(op.modules, op.risk)
                if refusal:
                    self.cancel(op, refusal["code"])
                    n += 1
        return n

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {"pid": os.getpid(), "port": self.port, "started_at": self.started_at,
                    "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "control": store().status(),
                    "running": [o.public() for o in self.ops.values()], "recent": self.recent[:20]}

    def _write_status(self) -> None:
        path = state_root() / "run" / "status.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.snapshot(), indent=1), encoding="utf-8")
        os.replace(tmp, path)

    def start_watcher(self, interval: float = 0.5, write_status: bool = True) -> None:
        if self._watcher and self._watcher.is_alive():
            return

        def loop() -> None:
            last_status = 0.0
            while not self._stop.wait(interval):
                _safe(self.sweep)
                if write_status and time.monotonic() - last_status >= 1.0:
                    last_status = time.monotonic()
                    _safe(self._write_status)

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
            if classify is not None:
                try:
                    extra, eff_risk = classify(params)
                except ValueError as exc:
                    return {"status": "REFUSED", "code": str(exc)}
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
            GATE.finish(op, "OK")
            if op.cancelled and isinstance(result, dict):
                result = {**result, "cancelled": True, "cancel_reason": op.reason}
            return result if isinstance(result, dict) else {"result": result}

        wrapper.__signature__ = sig.replace(return_annotation=dict[str, Any])  # type: ignore[attr-defined]
        wrapper.__annotations__ = {**getattr(fn, "__annotations__", {}), "return": dict[str, Any]}
        wrapper.pdc_ext_modules = frozenset(modules)  # type: ignore[attr-defined]
        wrapper.pdc_ext_risk = risk  # type: ignore[attr-defined]
        return wrapper

    return deco
