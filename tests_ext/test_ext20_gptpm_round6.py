"""GPT-PM round 6 (request e4a97b32 on 81ade03, finding PM-S1-18-R6): negative evidence for the durable registry of
unresolved process identities (pdc_ext/unresolved.py) and its wiring in pdc_ext/mod_terminal.py.

Written from the finding text (.harness/gptpm_round6.md), not from the implementation. Fake pids are used with a
faked identity-aware probe; the registry-resolution test uses a real python sleeper started (and killed) by the test.
State lives in the conftest temp roots only (the registry file is removed before and after every test).
"""
from __future__ import annotations

import json
import os

import pytest

from pdc_ext import proc as proc_mod, state_root, unresolved
from pdc_ext import mod_terminal
from pdc_ext.gate import TreeUnverified

from dc_v2.winops import process_tools as pt
from dc_v2.winops import procs
from dc_v2.winops.common import state_subdir

from tests_ext.test_ext16_gptpm_round2 import server_main  # noqa: F401  (fixture)
from tests_ext.test_ext17_gptpm_round3 import _record, _spawn_sleeper, _wait_until
from tests_ext.test_ext18_gptpm_round4 import _store_record, made_records  # noqa: F401  (fixture)

FAKE_PID, FAKE_CREATED = 777001, 9


@pytest.fixture(autouse=True)
def _clean_registry():
    def wipe():
        run = state_root() / "run"
        if run.is_dir():
            for p in run.glob("*unresolved-procs*"):
                if p.is_file():
                    p.unlink()

    wipe()
    yield
    wipe()


def _file():
    return state_root() / "run" / "unresolved-procs.json"


@pytest.fixture
def probe(monkeypatch):
    """Identity-aware probe whose answer per pid the test changes between calls (default: exited)."""
    answers: dict = {}

    def fake(pid, created):
        v = answers.get(pid, "exited")
        if isinstance(v, BaseException):
            raise v
        return v

    monkeypatch.setattr(proc_mod, "probe_outcome", fake)
    monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: False)  # nothing can be terminated
    return answers


def _orphan_record(**kw):
    return _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None,
                   orphans=[{"pid": FAKE_PID, "created": FAKE_CREATED}], **kw)


def _legacy_drop(m, reason):  # legacy _stop_orphans: forgets the unqueryable orphan in memory AND on disk
    m.meta["orphans"] = []
    (state_subdir("procs") / m.meta["id"] / "meta.json").write_text(json.dumps(m.meta), encoding="utf-8")
    return {"status": "STOPPED"}


def _reload(meta_id):
    """A fresh Managed built from the durable record, as after a restart / durable reload."""
    data = json.loads((state_subdir("procs") / meta_id / "meta.json").read_text(encoding="utf-8"))
    return pt.Managed(data)


# ============================================================ (1) the reviewer's regression
def test_r6_18_two_successive_stops_after_legacy_orphan_removal_both_incomplete_until_verified(
        made_records, monkeypatch, probe):
    meta = _orphan_record()
    _store_record(made_records, meta)
    probe[FAKE_PID] = "access_denied"
    monkeypatch.setattr(mod_terminal, "stop_managed", _legacy_drop)

    first = mod_terminal._stop_verified(pt.Managed(meta), "cancel-1")
    assert first["status"] == "STOP_INCOMPLETE", first
    # the legacy stop removed the orphan from the durable record (reload between the attempts)
    reloaded = _reload(meta["id"])
    assert reloaded.meta["orphans"] == [], reloaded.meta

    second = mod_terminal._stop_verified(reloaded, "cancel-2")
    assert second["status"] == "STOP_INCOMPLETE", ("the second attempt lost the evidence", second)
    assert [(r[0], r[1]) for r in unresolved.entries(meta["id"])] == [(FAKE_PID, FAKE_CREATED)]

    probe[FAKE_PID] = "termination_failed"  # alive and killable-but-not-killed: still unresolved
    third = mod_terminal._stop_verified(_reload(meta["id"]), "cancel-3")
    assert third["status"] == "STOP_INCOMPLETE", third

    probe[FAKE_PID] = "exited"  # termination verified
    fourth = mod_terminal._stop_verified(_reload(meta["id"]), "cancel-4")
    assert fourth["status"] == "STOPPED", fourth
    assert unresolved.entries(meta["id"]) == []
    assert meta["id"] not in unresolved.snapshot()


def test_r6_18_identity_changed_also_resolves_and_leaves_registry(made_records, monkeypatch, probe):
    meta = _orphan_record()
    _store_record(made_records, meta)
    probe[FAKE_PID] = "access_denied"
    monkeypatch.setattr(mod_terminal, "stop_managed", _legacy_drop)
    assert mod_terminal._stop_verified(pt.Managed(meta), "r")["status"] == "STOP_INCOMPLETE"
    probe[FAKE_PID] = "identity_changed"
    assert mod_terminal._stop_verified(_reload(meta["id"]), "r")["status"] == "STOPPED"
    assert unresolved.entries(meta["id"]) == []


def test_r6_18_real_survivor_two_attempts_incomplete_then_terminated_by_identity(made_records, monkeypatch):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        meta = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None,
                       orphans=[{"pid": child.pid, "created": created}])
        _store_record(made_records, meta)
        monkeypatch.setattr(mod_terminal, "stop_managed", _legacy_drop)
        real_term = procs.terminate_exact
        monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: False)
        assert mod_terminal._stop_verified(pt.Managed(meta), "a")["status"] == "STOP_INCOMPLETE"
        assert mod_terminal._stop_verified(_reload(meta["id"]), "b")["status"] == "STOP_INCOMPLETE"
        assert child.poll() is None
        monkeypatch.setattr(procs, "terminate_exact", real_term)
        res = mod_terminal._stop_verified(_reload(meta["id"]), "c")
        assert _wait_until(lambda: child.poll() is not None, 10), "registered identity was not terminated"
        assert res["status"] == "STOPPED", res
        assert unresolved.entries(meta["id"]) == []
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(10)


# ============================================================ (6) removal only on exited / identity_changed
@pytest.mark.parametrize("outcome", ["access_denied", "termination_failed", OSError("query failed")])
def test_r6_18_identity_stays_registered_when_not_proven_gone(made_records, monkeypatch, probe, outcome):
    meta = _orphan_record()
    _store_record(made_records, meta)
    probe[FAKE_PID] = outcome
    monkeypatch.setattr(mod_terminal, "stop_managed", _legacy_drop)
    res = mod_terminal._stop_verified(pt.Managed(meta), "r")
    assert res["status"] == "STOP_INCOMPLETE", res
    assert [(r[0], r[1]) for r in unresolved.entries(meta["id"])] == [(FAKE_PID, FAKE_CREATED)]
    mod_terminal._settle(meta["id"], [(FAKE_PID, FAKE_CREATED, None, False)])  # direct: still not removed
    assert [(r[0], r[1]) for r in unresolved.entries(meta["id"])] == [(FAKE_PID, FAKE_CREATED)]


@pytest.mark.parametrize("outcome", ["exited", "identity_changed"])
def test_r6_18_settle_removes_only_proven_gone(probe, outcome):
    unresolved.add("m1", [(FAKE_PID, FAKE_CREATED, None, False), (FAKE_PID + 1, 3, None, False)])
    probe[FAKE_PID] = outcome
    probe[FAKE_PID + 1] = "access_denied"
    mod_terminal._settle("m1", [(FAKE_PID, FAKE_CREATED, None, False), (FAKE_PID + 1, 3, None, False)])
    assert [(r[0], r[1]) for r in unresolved.entries("m1")] == [(FAKE_PID + 1, 3)]


# ============================================================ (2) registry-only ids in reconcile
def test_r6_18_registry_only_alive_identity_reported_failed_and_refuses_start(probe, server_main, monkeypatch):
    unresolved.add("prc-purged000001", [(FAKE_PID, FAKE_CREATED, r"C:\secret\tool.exe", True)])
    probe[FAKE_PID] = "access_denied"
    res = mod_terminal.reconcile_orphans()
    rows = [r for r in res["failed"] if r.get("id") == "prc-purged000001"]
    assert rows and all(r.get("pid") == FAKE_PID and set(r) <= {"id", "pid", "status"} for r in rows), res
    assert "secret" not in json.dumps(res) and "tool.exe" not in json.dumps(res)
    assert not [r for r in res["stopped"] if r.get("id") == "prc-purged000001"]
    assert [(r[0], r[1]) for r in unresolved.entries("prc-purged000001")] == [(FAKE_PID, FAKE_CREATED)]
    # the same condition makes server.main refuse to start (real reconcile, nothing stubbed)
    with pytest.raises(SystemExit) as ei:
        server_main["server"].main()
    assert ei.value.code not in (0, None) and server_main["started"] == []


def test_r6_18_registry_only_real_survivor_terminated_by_identity_and_resolved():
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        unresolved.add("prc-registryonly1", [(child.pid, created, None, False)])
        res = mod_terminal.reconcile_orphans()
        assert _wait_until(lambda: child.poll() is not None, 10), "the registered survivor was not terminated"
        assert {"id": "prc-registryonly1", "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert not [r for r in res["failed"] if r.get("id") == "prc-registryonly1"], res
        assert unresolved.entries("prc-registryonly1") == []
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(10)


def test_r6_18_registry_entry_already_gone_is_resolved_and_removed(probe):
    unresolved.add("prc-gone00000001", [(FAKE_PID, FAKE_CREATED, None, False)])  # probe default: exited
    res = mod_terminal.reconcile_orphans()
    assert {"id": "prc-gone00000001", "status": "REGISTRY_RESOLVED"} in res["stopped"], res
    assert "prc-gone00000001" not in unresolved.snapshot()


# ============================================================ (3) corrupt / unwritable registry
@pytest.mark.parametrize("text", ["{not json", "null", "[1, 2]", json.dumps({"v": 2, "ids": {}}),
                                  json.dumps({"v": 1, "ids": {"m": [{"pid": "x", "created": 1}]}}),
                                  json.dumps({"v": 1, "ids": []})])
def test_r6_18_corrupt_registry_reconcile_failed_and_file_never_reset(text):
    f = _file()
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text, encoding="utf-8")
    res = mod_terminal.reconcile_orphans()
    assert any("REGISTRY_UNREADABLE" in json.dumps(r) for r in res["failed"]), res
    assert f.read_text(encoding="utf-8") == text, "the corrupt registry was silently reset"


def test_r6_18_corrupt_registry_stop_verified_is_incomplete(made_records, monkeypatch):
    meta = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    _store_record(made_records, meta)
    f = _file()
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("{garbage", encoding="utf-8")
    monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: {"status": "STOPPED"})
    res = mod_terminal._stop_verified(pt.Managed(meta), "r")
    assert res["status"] == "STOP_INCOMPLETE" and "REGISTRY_UNREADABLE" in str(res.get("stop_incomplete")), res
    assert f.read_text(encoding="utf-8") == "{garbage"


def test_r6_18_failed_atomic_replace_leaves_old_registry_intact(monkeypatch):
    unresolved.add("m1", [(FAKE_PID, FAKE_CREATED, None, False)])
    before = _file().read_bytes()

    def boom(*a, **k):
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(unresolved.os, "replace", boom)
        with pytest.raises(unresolved.RegistryError, match="REGISTRY_UNWRITABLE"):
            unresolved.add("m2", [(FAKE_PID + 5, 1, None, False)])
        with pytest.raises(unresolved.RegistryError, match="REGISTRY_UNWRITABLE"):
            unresolved.remove("m1", [(FAKE_PID, FAKE_CREATED)])
    assert _file().read_bytes() == before, "the registry was partially written"
    assert [p.name for p in _file().parent.iterdir() if p.name.endswith(".tmp") and "unresolved" in p.name] == []
    assert [(r[0], r[1]) for r in unresolved.entries("m1")] == [(FAKE_PID, FAKE_CREATED)]
    assert unresolved.entries("m2") == []


def test_r6_18_unwritable_registry_makes_stop_verified_incomplete(made_records, monkeypatch, probe):
    # PM-S1-18-R7: with every identity already gone the legacy cleanup may run (STOPPED); an unresolved one blocks it
    meta = _orphan_record()
    _store_record(made_records, meta)
    probe[FAKE_PID] = "access_denied"
    monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: {"status": "STOPPED"})
    with monkeypatch.context() as m:
        m.setattr(unresolved.os, "replace", lambda *a, **k: (_ for _ in ()).throw(OSError("denied")))
        res = mod_terminal._stop_verified(pt.Managed(meta), "r")
    assert res["status"] == "STOP_INCOMPLETE" and "REGISTRY_UNWRITABLE" in str(res.get("stop_incomplete")), res


# ============================================================ (4) add / remove semantics
def test_r6_18_add_never_drops_remove_only_passed_empty_id_disappears():
    a, b, c = (101, 1, None, False), (102, 2, r"C:\x.exe", True), (103, 3, None, False)
    unresolved.add("m", [a])
    merged = unresolved.add("m", [b])
    assert {(r[0], r[1]) for r in merged} == {(101, 1), (102, 2)}
    unresolved.add("m", [])  # an empty add drops nothing
    unresolved.add("m", [c])
    assert {(r[0], r[1]) for r in unresolved.entries("m")} == {(101, 1), (102, 2), (103, 3)}
    unresolved.add("other", [(201, 1, None, False)])
    unresolved.remove("m", [(102, 2)])
    assert {(r[0], r[1]) for r in unresolved.entries("m")} == {(101, 1), (103, 3)}
    unresolved.remove("m", [(999, 9)])  # unknown identity: nothing changes
    assert {(r[0], r[1]) for r in unresolved.entries("m")} == {(101, 1), (103, 3)}
    unresolved.remove("m", [(101, 1), (103, 3)])
    assert "m" not in unresolved.snapshot() and "m" not in json.loads(_file().read_text(encoding="utf-8"))["ids"]
    assert [(r[0], r[1]) for r in unresolved.entries("other")] == [(201, 1)]


def test_r6_18_add_keeps_known_exe_and_root_flag():
    unresolved.add("m", [(101, 1, r"C:\a.exe", True)])
    unresolved.add("m", [(101, 1, None, False)])  # same identity re-added without detail
    (row,) = unresolved.entries("m")
    assert row[2] == r"C:\a.exe" and row[3] is True


def test_r6_18_registry_survives_reload_from_disk():
    unresolved.add("m", [(101, 1, None, False)])
    assert json.loads(_file().read_text(encoding="utf-8"))["ids"]["m"][0]["pid"] == 101
    assert unresolved.snapshot() == {"m": [(101, 1, None, False)]}


# ============================================================ (5) _background_done consults the registry
def test_r6_18_background_done_clean_tree_but_registered_identity_is_not_done(probe):
    from types import SimpleNamespace

    meta = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    managed = SimpleNamespace(meta=meta)
    unresolved.add(meta["id"], [(FAKE_PID, FAKE_CREATED, None, False)])
    probe[FAKE_PID] = "access_denied"
    with pytest.raises(TreeUnverified, match="TERMINATION_UNVERIFIED"):
        mod_terminal._background_done(managed)
    probe[FAKE_PID] = "termination_failed"
    with pytest.raises(TreeUnverified):
        mod_terminal._background_done(managed)
    probe[FAKE_PID] = "exited"  # settled
    done, _ = mod_terminal._background_done(managed)
    assert done is True
    assert unresolved.entries(meta["id"]) == []


def test_r6_18_background_done_without_registry_entries_unchanged(probe):
    from types import SimpleNamespace

    done, _ = mod_terminal._background_done(SimpleNamespace(meta=_record(state="exited", exit_code=0, pid=999950,
                                                                        created=5, job_name=None)))
    assert done is True


def test_r6_18_background_done_corrupt_registry_is_unverified(probe):
    from types import SimpleNamespace

    f = _file()
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("{bad", encoding="utf-8")
    with pytest.raises(TreeUnverified, match="REGISTRY_UNREADABLE"):
        mod_terminal._background_done(SimpleNamespace(meta=_record(state="exited", exit_code=0, pid=999950,
                                                                  created=5, job_name=None)))
