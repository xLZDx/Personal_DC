"""GPT-PM round 10 (PM-S1-18-R10): the ownership guard also covers the DURABLE record read by _stop_verified and
pre-existing registry entries of ids whose store record is not owned (foreign owner / id differs from the folder).

Written from the finding text, not from the implementation. Real python sleepers (always killed) and the faked identity
probe; state lives in the conftest temp roots only.
"""
from __future__ import annotations

import json
import os

import pytest

from pdc_ext import unresolved
from pdc_ext import mod_terminal

from dc_v2.winops import process_tools as pt
from dc_v2.winops import procs

from tests_ext.test_ext16_gptpm_round2 import server_main  # noqa: F401  (fixture)
from tests_ext.test_ext17_gptpm_round3 import _record, _spawn_sleeper, _wait_until
from tests_ext.test_ext18_gptpm_round4 import _raw_dir, _store_record, made_records  # noqa: F401  (fixture)
from tests_ext.test_ext20_gptpm_round6 import _clean_registry, _file, probe  # noqa: F401
from tests_ext.test_ext21_gptpm_round7 import spies  # noqa: F401  (fixture)

PID, CREATED = 777501, 41
FOREIGN = "OTHERDOMAIN-someone-else"


def _rows(items, name):
    return [r for r in items if name in json.dumps(r)]


def _kill(*children):
    for c in children:
        if c.poll() is None:
            c.kill()
        c.wait(10)


@pytest.fixture
def spy_terminate(monkeypatch):
    """Records every terminate_exact call and still performs the real one (for real sleepers)."""
    calls = []
    real = procs.terminate_exact

    def spy(pid, created, *a, **k):
        calls.append(pid)
        return real(pid, created, *a, **k)

    monkeypatch.setattr(procs, "terminate_exact", spy)
    return calls


# ============================================================ 1. durable record with a foreign / missing owner
@pytest.mark.parametrize("label,edit,code", [
    ("foreign", lambda r: {**r, "owner": FOREIGN}, "PROCESS_OWNER_MISMATCH"),
    ("missing", lambda r: {k: v for k, v in r.items() if k != "owner"}, "PROCESS_OWNER_MISSING"),
    ("none", lambda r: {**r, "owner": None}, "PROCESS_OWNER_MISSING"),
])
def test_r10_18_durable_owner_problem_stops_before_registration_termination_or_legacy(
        made_records, probe, monkeypatch, label, edit, code):
    mem = _record(state="running", pid=PID, created=CREATED, job_name=None)  # in memory: the right owner
    assert mem["owner"] == procs.current_user()
    durable = edit(dict(mem))
    folder = _store_record(made_records, durable)
    before = (folder / "meta.json").read_bytes()
    probe[PID] = "termination_failed"  # a live identity
    terminated, legacy, adds = [], [], []
    monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: terminated.append(a) or True)
    monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: legacy.append(r) or {"status": "STOPPED"})
    monkeypatch.setattr(unresolved, "add", lambda *a, **k: adds.append(a) or [])
    res = mod_terminal._stop_verified(pt.Managed(mem), "emergency")
    assert res == {"id": mem["id"], "state": "running", "status": "STOP_INCOMPLETE", "stop_incomplete": code}, res
    assert terminated == [] and legacy == [] and adds == []
    assert unresolved.snapshot() == {}
    assert (folder / "meta.json").read_bytes() == before


def test_r10_18_durable_foreign_owner_real_sleeper_is_neither_killed_nor_registered(made_records, spy_terminate,
                                                                                   monkeypatch):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        mem = _record(state="exited_unknown", exit_code=None, pid=child.pid, created=created, job_name=None)
        folder = _store_record(made_records, {**mem, "owner": FOREIGN})
        before = (folder / "meta.json").read_bytes()
        legacy = []
        monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: legacy.append(r) or {"status": "STOPPED"})
        res = mod_terminal._stop_verified(pt.Managed(mem), "emergency")
        assert res["status"] == "STOP_INCOMPLETE" and res["stop_incomplete"] == "PROCESS_OWNER_MISMATCH", res
        assert spy_terminate == [] and legacy == [] and unresolved.snapshot() == {}
        assert child.poll() is None, "a process of a foreign-owner record was terminated"
        assert (folder / "meta.json").read_bytes() == before
    finally:
        _kill(child)


def test_r10_18_durable_own_owner_still_works_and_unreadable_durable_is_not_an_owner_verdict(made_records, probe,
                                                                                          monkeypatch):
    rec = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    _store_record(made_records, rec)
    legacy = []
    monkeypatch.setattr(mod_terminal, "stop_managed",
                        lambda m, r: legacy.append(r) or {"status": "STOPPED", "already_ended": True})
    assert mod_terminal._stop_verified(pt.Managed(rec), "r")["status"] in ("STOPPED", "ALREADY_EXITED")
    assert legacy == ["r"]


# ============================================================ 2. registry entry + foreign-owner store record
def _registry_world(made_records, rec_edit, dirname=None):
    """A record X in the store (edited), a live real sleeper registered for X; returns (child, folder, id, bytes)."""
    child = _spawn_sleeper()
    created = procs.creation_time(child.pid)
    rec = _record(state="running", pid=child.pid, created=created, job_name=None)
    stored = rec_edit(rec)
    if dirname is None:
        folder = _store_record(made_records, stored)
        name = stored["id"]
    else:
        name = _raw_dir(made_records, dirname, meta_text=json.dumps(stored))
        folder = None
    unresolved.add(name, [(child.pid, created, None, False)])
    return child, folder, name, _file().read_bytes()


def test_r10_18_registry_entry_of_foreign_owner_record_is_not_terminated_start_refused(made_records, spy_terminate,
                                                                                      spies, server_main):
    child, folder, name, reg_before = _registry_world(made_records, lambda r: {**r, "owner": FOREIGN,
                                                                               "command_line": "SECRET-CMD"})
    try:
        res = mod_terminal.reconcile_orphans()
        assert child.pid not in spy_terminate and child.poll() is None, "a not-owned identity was terminated"
        assert {"id": name, "status": "UNVERIFIABLE", "error": "REGISTRY_ENTRY_NOT_OWNED"} in res["failed"], res
        assert "SECRET-CMD" not in json.dumps(res)
        assert not [r for r in res["stopped"] if r.get("id") == name]
        assert _file().read_bytes() == reg_before, "the registry entry was changed"
        assert ("ensure", None) not in spies
        with pytest.raises(SystemExit) as ei:
            server_main["server"].main()
        assert ei.value.code not in (0, None) and server_main["started"] == []
        assert spy_terminate == []
    finally:
        _kill(child)


def test_r10_18_registry_entry_of_missing_owner_record_is_not_terminated(made_records, spy_terminate, spies):
    child, folder, name, reg_before = _registry_world(
        made_records, lambda r: {k: v for k, v in r.items() if k != "owner"})
    try:
        res = mod_terminal.reconcile_orphans()
        assert spy_terminate == [] and child.poll() is None
        assert {"id": name, "status": "UNVERIFIABLE", "error": "REGISTRY_ENTRY_NOT_OWNED"} in res["failed"], res
        assert _file().read_bytes() == reg_before and ("ensure", None) not in spies
    finally:
        _kill(child)


# ============================================================ 3. the same with an id-mismatch record
def test_r10_18_registry_entry_of_id_mismatch_record_is_not_terminated_start_refused(made_records, spy_terminate,
                                                                                    spies, server_main):
    dirname = "prc-" + "f" * 12
    child, _folder, name, reg_before = _registry_world(
        made_records, lambda r: r, dirname=dirname)  # the id inside differs from the folder name
    try:
        assert name == dirname
        res = mod_terminal.reconcile_orphans()
        assert spy_terminate == [] and child.poll() is None, "a not-owned identity was terminated"
        assert {"id": dirname, "status": "UNVERIFIABLE", "error": "REGISTRY_ENTRY_NOT_OWNED"} in res["failed"], res
        assert any(r.get("error") == "SWEEP_ID_MISMATCH" for r in _rows(res["failed"], dirname)), res
        assert _file().read_bytes() == reg_before and ("ensure", None) not in spies
        with pytest.raises(SystemExit) as ei:
            server_main["server"].main()
        assert ei.value.code not in (0, None) and server_main["started"] == []
    finally:
        _kill(child)


# ============================================================ 4. regression: owned ids and other ids still processed
def test_r10_18_owned_registry_entry_is_still_terminated_and_resolved(made_records, spy_terminate, spies):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        rec = _record(state="exited_unknown", exit_code=None, pid=child.pid, created=created, job_name=None)
        _store_record(made_records, rec)
        unresolved.add(rec["id"], [(child.pid, created, None, False)])
        res = mod_terminal.reconcile_orphans()
        assert _wait_until(lambda: child.poll() is not None, 10), "the owned identity was not terminated"
        assert {"id": rec["id"], "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert not [r for r in res["failed"] if r.get("error") == "REGISTRY_ENTRY_NOT_OWNED"]
        assert unresolved.entries(rec["id"]) == []
        assert ("ensure", None) in spies
    finally:
        _kill(child)


def test_r10_18_other_registry_ids_are_processed_while_one_id_is_rejected(made_records, spy_terminate, spies):
    rejected_child, _f, bad, _b = _registry_world(made_records, lambda r: {**r, "owner": FOREIGN})
    other = _spawn_sleeper()  # registry-only id (no store record): processed as before
    try:
        ocreated = procs.creation_time(other.pid)
        unresolved.add("prc-registryonly2", [(other.pid, ocreated, None, False)])
        res = mod_terminal.reconcile_orphans()
        assert _wait_until(lambda: other.poll() is not None, 10), "an unrelated registry id was skipped"
        assert {"id": "prc-registryonly2", "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert rejected_child.poll() is None and rejected_child.pid not in spy_terminate
        assert {"id": bad, "status": "UNVERIFIABLE", "error": "REGISTRY_ENTRY_NOT_OWNED"} in res["failed"], res
        assert [(r[0], r[1]) for r in unresolved.entries(bad)] == [(rejected_child.pid,
                                                                   procs.creation_time(rejected_child.pid))]
        assert ("ensure", None) not in spies  # the sweep failed: retention skipped
    finally:
        _kill(rejected_child, other)


# ============================================================ 5. positional compatibility of the signatures
def test_r10_18_register_store_and_reconcile_registry_keep_their_positional_forms(made_records, probe):
    rec = _record(state="running", pid=PID, created=CREATED, job_name=None)
    _store_record(made_records, rec)
    probe[PID] = "termination_failed"
    failed: list = []
    assert mod_terminal._register_store(failed) is True, failed  # old call form, no rejected set
    stopped: list = []
    mod_terminal._reconcile_registry(stopped, failed)  # old call form, no rejected set
    assert any(r.get("id") == rec["id"] for r in failed), failed  # alive identity, reported as before
    rejected: set = set()
    bad = _record(state="running", pid=PID + 1, created=CREATED, job_name=None, owner=FOREIGN)
    _store_record(made_records, bad)
    failed2: list = []
    assert mod_terminal._register_store(failed2, rejected) is False
    assert rejected == {bad["id"]}, rejected  # only the not-owned id; the owned running record is not rejected
