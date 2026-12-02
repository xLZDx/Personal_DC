"""GPT-PM round 7 (request 7f2d9c14 on 1c5a974, finding PM-S1-18-R7): negative evidence for "durable registration
before EVERY evidence-destructive legacy operation" in pdc_ext/mod_terminal.py.

Written from the finding text (.harness/gptpm_round7.md), not from the implementation. Fake pids use a faked
identity-aware probe; real python sleepers are started (and always killed) by the tests. State lives in the conftest
temp roots only; the registry file is removed before and after every test.
"""
from __future__ import annotations

import ast
import inspect
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from pdc_ext import proc as proc_mod, state_root, unresolved
from pdc_ext import mod_terminal
from pdc_ext.gate import Cancelled

from dc_v2.winops import command_tools
from dc_v2.winops import process_tools as pt
from dc_v2.winops import procs
from dc_v2.winops.common import state_subdir

from tests_ext.test_ext16_gptpm_round2 import server_main  # noqa: F401  (fixture)
from tests_ext.test_ext17_gptpm_round3 import _record, _spawn_sleeper, _wait_until
from tests_ext.test_ext18_gptpm_round4 import _raw_dir, _store_record, made_records  # noqa: F401  (fixture)
from tests_ext.test_ext20_gptpm_round6 import _clean_registry, _legacy_drop, _reload, probe  # noqa: F401

PID, CREATED = 777101, 11


def _orphan_record(**kw):
    return _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None,
                   orphans=[{"pid": PID, "created": CREATED}], **kw)


def _unwritable(*a, **k):
    raise unresolved.RegistryError("REGISTRY_UNWRITABLE:OSError")


def _durable_orphans(mid):
    data = json.loads((state_subdir("procs") / mid / "meta.json").read_text(encoding="utf-8"))
    return data.get("orphans")


def _reg_keys(mid):
    return [(r[0], r[1]) for r in unresolved.entries(mid)]


# ============================================================ (1) the reviewer's combined regression
def test_r7_18_registry_failure_legacy_removal_and_retry_loses_nothing(made_records, monkeypatch, probe):
    meta = _orphan_record()
    _store_record(made_records, meta)
    probe[PID] = "access_denied"
    calls = []

    def erasing_stop(m, reason):
        calls.append(reason)
        return _legacy_drop(m, reason)

    monkeypatch.setattr(mod_terminal, "stop_managed", erasing_stop)
    managed = pt.Managed(meta)
    with monkeypatch.context() as m:  # attempt 1: persistence fails
        m.setattr(unresolved, "add", _unwritable)
        first = mod_terminal._stop_verified(managed, "emergency")
    assert first["status"] == "STOP_INCOMPLETE" and "REGISTRY_UNWRITABLE" in str(first.get("stop_incomplete")), first
    assert calls == [], "the legacy stop ran although the identity was neither registered nor proven gone"
    assert _durable_orphans(meta["id"]) == [{"pid": PID, "created": CREATED}], "legacy metadata lost the orphan"
    assert managed.meta["orphans"] == [{"pid": PID, "created": CREATED}]
    assert unresolved.entries(meta["id"]) == []

    # storage is writable again: the retry still sees the orphan (from legacy metadata) and registers it
    second = mod_terminal._stop_verified(_reload(meta["id"]), "retry")
    assert second["status"] == "STOP_INCOMPLETE", second
    assert _reg_keys(meta["id"]) == [(PID, CREATED)]
    assert calls == ["retry"]  # registered, so the legacy stop may now run (and does erase the legacy list)
    assert _durable_orphans(meta["id"]) == []

    third = mod_terminal._stop_verified(_reload(meta["id"]), "retry-2")  # evidence now only in the registry
    assert third["status"] == "STOP_INCOMPLETE", third
    probe[PID] = "exited"
    fourth = mod_terminal._stop_verified(_reload(meta["id"]), "retry-3")
    assert fourth["status"] == "STOPPED", fourth
    assert unresolved.entries(meta["id"]) == []


def test_r7_18_registry_failure_with_atomic_replace_failing_behaves_the_same(made_records, monkeypatch, probe):
    meta = _orphan_record()
    _store_record(made_records, meta)
    probe[PID] = "termination_failed"
    calls = []
    monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: calls.append(r) or {"status": "STOPPED"})
    with monkeypatch.context() as m:
        m.setattr(unresolved.os, "replace", lambda *a, **k: (_ for _ in ()).throw(OSError("denied")))
        res = mod_terminal._stop_verified(pt.Managed(meta), "emergency")
    assert res["status"] == "STOP_INCOMPLETE" and calls == [], (res, calls)
    assert _durable_orphans(meta["id"]) == [{"pid": PID, "created": CREATED}]


# ============================================================ (2) registry failure but everything already gone
@pytest.mark.parametrize("outcome", ["exited", "identity_changed"])
def test_r7_18_registry_failure_all_gone_legacy_cleanup_runs(made_records, monkeypatch, probe, outcome):
    meta = _orphan_record()
    _store_record(made_records, meta)
    probe[PID] = outcome
    calls = []
    monkeypatch.setattr(mod_terminal, "stop_managed",
                        lambda m, r: calls.append(r) or {"status": "STOPPED", "already_ended": False})
    with monkeypatch.context() as m:
        m.setattr(unresolved, "add", _unwritable)
        res = mod_terminal._stop_verified(pt.Managed(meta), "cleanup")
    assert calls == ["cleanup"], "legacy cleanup must run once every identity is proven gone"
    assert res["status"] in ("STOPPED", "ALREADY_EXITED"), res


# ============================================================ (3) registry failure + real root: terminate by identity
def test_r7_18_registry_failure_real_root_terminated_by_identity_before_any_legacy_stop(made_records, monkeypatch):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        meta = _record(state="exited_unknown", exit_code=None, pid=child.pid, created=created, job_name=None)
        _store_record(made_records, meta)
        seen = {}

        def spy_stop(m, reason):
            seen["probe_at_call"] = proc_mod.probe_outcome(child.pid, created)
            return {"status": "STOPPED"}

        monkeypatch.setattr(mod_terminal, "stop_managed", spy_stop)
        with monkeypatch.context() as m:
            m.setattr(unresolved, "add", _unwritable)
            res = mod_terminal._stop_verified(pt.Managed(meta), "emergency stop")
        assert _wait_until(lambda: child.poll() is not None, 10), "the root was not terminated by identity"
        assert seen.get("probe_at_call") == "exited", "legacy stop ran before the root was proven gone"
        assert res["status"] == "STOPPED", res
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(10)


def test_r7_18_registry_failure_unkillable_real_root_is_incomplete_and_legacy_never_called(made_records, monkeypatch):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        meta = _record(state="exited_unknown", exit_code=None, pid=child.pid, created=created, job_name=None)
        _store_record(made_records, meta)
        calls = []
        monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: calls.append(r) or {"status": "STOPPED"})
        monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: False)
        with monkeypatch.context() as m:
            m.setattr(unresolved, "add", _unwritable)
            res = mod_terminal._stop_verified(pt.Managed(meta), "emergency")
        assert res["status"] == "STOP_INCOMPLETE" and calls == [] and child.poll() is None, (res, calls)
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(10)


# ============================================================ (4) command_cancel through the verified stop
def _cancel_world(monkeypatch, meta, events, legacy=None):
    managed = pt.Managed(meta)
    monkeypatch.setattr(command_tools, "_command", lambda cid: managed)
    real_add, real_verified = unresolved.add, mod_terminal._stop_verified

    def add(mid, ids):
        events.append("add")
        return real_add(mid, ids)

    def verified(m, reason):
        events.append(f"verified:{reason}")
        return real_verified(m, reason)

    def stop(m, reason):
        events.append("stop_managed")
        return legacy(m, reason) if legacy else {"id": m.meta["id"], "state": m.meta["state"], "already_ended": True,
                                                 "orphans_stopped": []}

    monkeypatch.setattr(unresolved, "add", add)
    monkeypatch.setattr(mod_terminal, "_stop_verified", verified)
    monkeypatch.setattr(mod_terminal, "stop_managed", stop)
    return managed


def test_r7_18_command_cancel_goes_through_verified_stop_registers_first_keeps_shape(owner_store, made_records,
                                                                                     monkeypatch, probe):
    meta = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    _store_record(made_records, meta)
    events = []
    _cancel_world(monkeypatch, meta, events)
    res = mod_terminal.command_cancel(meta["id"])
    assert events[0] == "verified:stopped", events
    assert events.index("add") < events.index("stop_managed"), events  # registration before the legacy stop
    assert res["id"] == meta["id"] and res["state"] == "exited", res
    assert res.get("already_ended") is True and "orphans_stopped" in res, res
    assert res["status"] in ("STOPPED", "ALREADY_EXITED") and "stop_incomplete" not in res, res


def test_r7_18_command_cancel_incomplete_reports_stop_incomplete(owner_store, made_records, monkeypatch, probe):
    meta = _orphan_record()
    _store_record(made_records, meta)
    probe[PID] = "access_denied"
    events = []
    def realistic_drop(m, reason):  # legacy answer shape, after erasing the orphan from memory and disk
        _legacy_drop(m, reason)
        return {"id": m.meta["id"], "state": m.meta["state"], "already_ended": True, "orphans_stopped": []}

    _cancel_world(monkeypatch, meta, events, legacy=realistic_drop)
    res = mod_terminal.command_cancel(meta["id"])
    assert res["status"] == "STOP_INCOMPLETE" and res.get("stop_incomplete"), res
    assert res["id"] == meta["id"]
    assert _reg_keys(meta["id"]) == [(PID, CREATED)]


def test_r7_18_command_cancel_registry_down_does_not_call_legacy_cancel(owner_store, made_records, monkeypatch, probe):
    meta = _orphan_record()
    _store_record(made_records, meta)
    probe[PID] = "access_denied"
    events = []
    _cancel_world(monkeypatch, meta, events, legacy=_legacy_drop)
    monkeypatch.setattr(unresolved, "add", _unwritable)
    res = mod_terminal.command_cancel(meta["id"])
    assert res["status"] == "STOP_INCOMPLETE", res
    assert "stop_managed" not in events, events
    assert _durable_orphans(meta["id"]) == [{"pid": PID, "created": CREATED}]


# ============================================================ (5) command_execute branches; no bare stop_managed
class _Clock:
    """Replacement for ``mod_terminal.time``: every monotonic() jumps past any deadline; sleeping is a no-op."""

    def __init__(self):
        self.t = 0.0

    def monotonic(self):
        self.t += 1000.0
        return self.t

    def sleep(self, s):
        return None


def _execute_world(monkeypatch, stop_result, op=None):
    managed = SimpleNamespace(meta={"id": "prc-" + "e" * 12, "state": "running"})
    calls = []
    monkeypatch.setattr(mod_terminal, "_start", lambda *a, **k: managed)
    monkeypatch.setattr(mod_terminal, "wait_done", lambda m, t: False)
    monkeypatch.setattr(mod_terminal, "time", _Clock())
    monkeypatch.setattr(mod_terminal, "current_op", lambda: op)
    monkeypatch.setattr(command_tools, "_result", lambda m, mc: {"stdout": "", "exit_code": None})
    monkeypatch.setattr(mod_terminal, "_stop_verified", lambda m, reason: calls.append(reason) or dict(stop_result))
    monkeypatch.setattr(mod_terminal, "stop_managed",
                        lambda *a, **k: pytest.fail("bare stop_managed called from command_execute"))
    return calls


_RAW_EXECUTE = mod_terminal.command_execute.__wrapped__


def test_r7_18_command_execute_timeout_uses_verified_stop_and_reports_incomplete(monkeypatch):
    calls = _execute_world(monkeypatch, {"status": "STOP_INCOMPLETE", "stop_incomplete": "ROOT_STILL_ALIVE"})
    res = _RAW_EXECUTE(shell="exec", argv=["x"], timeout_s=1)
    assert calls == ["timed_out"], calls
    assert res["timed_out"] is True and res["stop_incomplete"] == "ROOT_STILL_ALIVE", res


def test_r7_18_command_execute_timeout_clean_stop_has_no_stop_incomplete(monkeypatch):
    calls = _execute_world(monkeypatch, {"status": "STOPPED"})
    res = _RAW_EXECUTE(shell="exec", argv=["x"], timeout_s=1)
    assert calls == ["timed_out"] and res["timed_out"] is True and "stop_incomplete" not in res, (calls, res)


def test_r7_18_command_execute_cancel_branch_uses_verified_stop(monkeypatch):
    op = SimpleNamespace(cancelled=True, reason="EMERGENCY", on_cancel=lambda fn: None)
    calls = _execute_world(monkeypatch, {"status": "STOPPED"}, op=op)
    with pytest.raises(Cancelled, match="OPERATION_CANCELLED:EMERGENCY"):
        _RAW_EXECUTE(shell="exec", argv=["x"], timeout_s=1)
    assert calls == ["cancelled_by_control_center"], calls


def test_r7_18_no_bare_stop_managed_call_outside_stop_verified():
    tree = ast.parse(inspect.getsource(mod_terminal))
    offenders, legacy_cancel = [], []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(fn):
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
            if name == "stop_managed" and fn.name != "_stop_verified":
                # a nested def inside _stop_verified is not expected; any other function is an offender
                offenders.append(fn.name)
            if name == "command_cancel" and isinstance(f, ast.Attribute):
                legacy_cancel.append(fn.name)
    # ast.walk visits nested functions twice (outer and inner); only the owning function name matters
    assert set(offenders) == set(), f"stop_managed called outside _stop_verified: {sorted(set(offenders))}"
    assert legacy_cancel == [], f"the bare legacy command_cancel is still called: {legacy_cancel}"
    assert any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "stop_managed"
               for n in ast.walk(next(f for f in ast.walk(tree)
                                      if isinstance(f, ast.FunctionDef) and f.name == "_stop_verified"))), \
        "_stop_verified no longer calls stop_managed at all (test would be vacuous)"


# ============================================================ (6) startup: registration before retention
@pytest.fixture
def spies(monkeypatch):
    events = []
    real_add = unresolved.add

    def add(mid, ids):
        events.append(("add", mid))
        return real_add(mid, ids)

    monkeypatch.setattr(unresolved, "add", add)
    monkeypatch.setattr(pt, "ensure_recovered", lambda: events.append(("ensure", None)))
    return events


def test_r7_18_startup_registers_store_identities_before_ensure_recovered(made_records, monkeypatch, probe, spies):
    running = _record(state="running", pid=PID, created=CREATED, job_name=None)
    with_orphan = _orphan_record()
    clean = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    for m in (running, with_orphan, clean):
        _store_record(made_records, m)
    probe[PID] = "access_denied"
    probe[999950] = "exited"
    res = mod_terminal.reconcile_orphans()
    names = [e for e in spies]
    ensure_at = names.index(("ensure", None))
    added = {mid for kind, mid in names[:ensure_at] if kind == "add"}
    assert {running["id"], with_orphan["id"]} <= added, names
    assert clean["id"] not in {mid for kind, mid in names if kind == "add"}, "a verified-clean record was registered"
    assert clean["id"] not in unresolved.snapshot()
    # unresolved ones are reported by id (and pid) only, never with command lines
    text = json.dumps(res)
    assert running["id"] in text and with_orphan["id"] in text


def test_r7_18_startup_registry_unwritable_skips_retention_lists_ids_and_refuses_start(made_records, monkeypatch,
                                                                                       probe, spies, server_main):
    running = _record(state="running", pid=PID, created=CREATED, job_name=None, command_line="SECRET-CMD-LINE")
    _store_record(made_records, running)
    probe[PID] = "termination_failed"
    monkeypatch.setattr(unresolved, "_save", _unwritable)  # the registry cannot be written
    res = mod_terminal.reconcile_orphans()
    assert ("ensure", None) not in spies, "retention/ensure_recovered ran although the sweep could not register"
    rows = [r for r in res["failed"] if r.get("id") == running["id"]]
    assert rows and set(rows[0]) <= {"id", "status", "error"}, res
    assert "SECRET-CMD-LINE" not in json.dumps(res)
    assert not [r for r in res["stopped"] if r.get("id") == running["id"]]
    with pytest.raises(SystemExit) as ei:
        server_main["server"].main()
    assert ei.value.code not in (0, None) and server_main["started"] == []
    assert ("ensure", None) not in spies


def test_r7_18_startup_registry_unwritable_but_identities_gone_still_proceeds(made_records, monkeypatch, probe,
                                                                             spies):
    rec = _orphan_record()
    _store_record(made_records, rec)
    probe[PID] = "exited"
    monkeypatch.setattr(unresolved, "_save", _unwritable)
    res = mod_terminal.reconcile_orphans()
    assert ("ensure", None) in spies, "nothing unresolved: the sweep must not block startup"
    assert not [r for r in res["failed"] if r.get("id") == rec["id"]], res


def test_r7_18_startup_corrupt_record_failed_by_name_and_never_pruned(made_records, probe, spies):
    secret = "SECRET-PAYLOAD-12345"
    name = _raw_dir(made_records, meta_text="{corrupt " + secret)
    res = mod_terminal.reconcile_orphans()
    rows = [r for r in res["failed"] if name in json.dumps(r)]
    assert rows, res
    assert secret not in json.dumps(res)
    assert ("ensure", None) not in spies, "retention must not run when a record could not be registered"
    assert (state_subdir("procs") / name / "meta.json").is_file(), "the corrupt record was pruned"
    assert (state_subdir("procs") / name / "meta.json").read_text(encoding="utf-8") == "{corrupt " + secret


def test_r7_18_register_store_direct_contract(made_records, probe):
    running = _record(state="running", pid=PID, created=CREATED, job_name=None)
    clean = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    _store_record(made_records, running)
    _store_record(made_records, clean)
    probe[PID] = "termination_failed"
    failed: list = []
    assert mod_terminal._register_store(failed) is True, failed
    assert _reg_keys(running["id"]) == [(PID, CREATED)]
    assert unresolved.entries(clean["id"]) == []
