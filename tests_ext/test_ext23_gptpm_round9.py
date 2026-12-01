"""GPT-PM round 9 (PM-S1-18-R9): the extension must not import, register or terminate identities of a process record
whose Windows owner is missing, unverifiable or foreign (the legacy stop_managed ownership guard).

Written from the finding text, not from the implementation. Fake pids with a faked identity probe; state in the
conftest temp roots only.
"""
from __future__ import annotations

import json

import pytest

from pdc_ext import unresolved
from pdc_ext import mod_terminal

from dc_v2.winops import process_tools as pt
from dc_v2.winops import procs

from tests_ext.test_ext16_gptpm_round2 import server_main  # noqa: F401  (fixture)
from tests_ext.test_ext17_gptpm_round3 import _record
from tests_ext.test_ext18_gptpm_round4 import _store_record, made_records  # noqa: F401  (fixture)
from tests_ext.test_ext20_gptpm_round6 import _clean_registry, probe  # noqa: F401
from tests_ext.test_ext21_gptpm_round7 import spies  # noqa: F401  (fixture)

PID, CREATED = 777401, 31
OWNER_BAD = [
    ("foreign", lambda r: {**r, "owner": r"OTHERDOMAIN\someone-else"}, "PROCESS_OWNER_MISMATCH"),
    ("missing", lambda r: {k: v for k, v in r.items() if k != "owner"}, "PROCESS_OWNER_MISSING"),
    ("none", lambda r: {**r, "owner": None}, "PROCESS_OWNER_MISSING"),
    ("empty", lambda r: {**r, "owner": ""}, "PROCESS_OWNER_MISSING"),
    ("int", lambda r: {**r, "owner": 12345}, "PROCESS_OWNER_MISSING"),
    ("list", lambda r: {**r, "owner": ["x"]}, "PROCESS_OWNER_MISSING"),
]


def _live_record(edit=None, **kw):
    rec = _record(state="running", pid=PID, created=CREATED, job_name=None, **kw)
    return edit(rec) if edit else rec


def _rows_for(failed, name):
    return [r for r in failed if name in json.dumps(r)]


@pytest.fixture
def no_terminate(monkeypatch):
    calls = []
    monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: calls.append(a) or True)
    return calls


# ============================================================ _register_store
@pytest.mark.parametrize("label,edit,code", OWNER_BAD)
def test_r9_18_register_store_bad_owner_fails_sweep_registers_nothing(made_records, probe, no_terminate, label, edit,
                                                                      code):
    rec = _live_record(edit)
    folder = _store_record(made_records, rec)
    before = (folder / "meta.json").read_bytes()
    probe[PID] = "termination_failed"  # a live identity
    failed: list = []
    assert mod_terminal._register_store(failed) is False
    rows = _rows_for(failed, rec["id"])
    assert rows and any(r.get("error") == code for r in rows), (label, failed)
    assert all(set(r) <= {"record", "id", "status", "error"} for r in rows), rows
    assert unresolved.entries(rec["id"]) == [] and rec["id"] not in unresolved.snapshot()
    assert no_terminate == []
    assert (folder / "meta.json").read_bytes() == before


def test_r9_18_register_store_current_user_raising_is_unverifiable(made_records, probe, no_terminate, monkeypatch):
    rec = _live_record()  # an own-owner record, but the current user cannot be determined
    _store_record(made_records, rec)
    probe[PID] = "termination_failed"

    def boom():
        raise OSError("no token")

    monkeypatch.setattr(procs, "current_user", boom)
    failed: list = []
    assert mod_terminal._register_store(failed) is False
    assert any(r.get("error") == "PROCESS_OWNER_UNVERIFIABLE" for r in _rows_for(failed, rec["id"])), failed
    assert unresolved.entries(rec["id"]) == [] and no_terminate == []


def test_r9_18_register_store_own_owner_registers_and_succeeds(made_records, probe):
    rec = _live_record()
    assert rec["owner"] == procs.current_user()
    _store_record(made_records, rec)
    probe[PID] = "termination_failed"
    failed: list = []
    assert mod_terminal._register_store(failed) is True, failed
    assert [(r[0], r[1]) for r in unresolved.entries(rec["id"])] == [(PID, CREATED)]


def test_r9_18_foreign_owner_verified_clean_terminal_record_is_skipped_not_registered(made_records, probe):
    """Observed behaviour (reported to the coordinator): a verified-clean terminal record is skipped BEFORE the owner
    check, so a foreign-owner one neither fails the sweep nor registers anything (nothing alive to protect)."""
    rec = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None, owner="OTHERDOMAIN-someone-else")
    _store_record(made_records, rec)
    failed: list = []
    assert mod_terminal._register_store(failed) is True, failed
    assert unresolved.entries(rec["id"]) == []


# ============================================================ _stop_verified
@pytest.mark.parametrize("label,edit,code", OWNER_BAD)
def test_r9_18_stop_verified_bad_owner_does_nothing(made_records, probe, no_terminate, monkeypatch, label, edit, code):
    rec = _live_record(edit, orphans=[{"pid": PID + 1, "created": 7}])
    _store_record(made_records, rec)
    probe[PID] = "termination_failed"
    legacy, adds = [], []
    monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: legacy.append(r) or {"status": "STOPPED"})
    monkeypatch.setattr(unresolved, "add", lambda *a, **k: adds.append(a) or [])
    res = mod_terminal._stop_verified(pt.Managed(rec), "emergency")
    assert res == {"id": rec["id"], "state": "running", "status": "STOP_INCOMPLETE", "stop_incomplete": code}, res
    assert legacy == [] and adds == [] and no_terminate == []
    assert unresolved.snapshot() == {}


def test_r9_18_stop_verified_current_user_raising_does_nothing(made_records, probe, no_terminate, monkeypatch):
    rec = _live_record()
    _store_record(made_records, rec)
    legacy = []
    monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: legacy.append(r) or {"status": "STOPPED"})

    def boom():
        raise RuntimeError("unavailable")

    monkeypatch.setattr(procs, "current_user", boom)
    res = mod_terminal._stop_verified(pt.Managed(rec), "emergency")
    assert res["status"] == "STOP_INCOMPLETE" and res["stop_incomplete"] == "PROCESS_OWNER_UNVERIFIABLE", res
    assert legacy == [] and no_terminate == [] and unresolved.snapshot() == {}


def test_r9_18_stop_verified_own_owner_unchanged(made_records, probe, monkeypatch):
    rec = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    _store_record(made_records, rec)
    legacy = []
    monkeypatch.setattr(mod_terminal, "stop_managed",
                        lambda m, r: legacy.append(r) or {"status": "STOPPED", "already_ended": True})
    res = mod_terminal._stop_verified(pt.Managed(rec), "r")
    assert legacy == ["r"] and res["status"] in ("STOPPED", "ALREADY_EXITED"), res


# ============================================================ startup
def test_r9_18_startup_foreign_owner_record_fails_refuses_start_bytes_unchanged(made_records, probe, spies,
                                                                              no_terminate, server_main):
    rec = _live_record(lambda r: {**r, "owner": r"OTHERDOMAIN\someone-else", "command_line": "SECRET-CMD-LINE"})
    folder = _store_record(made_records, rec)
    before = (folder / "meta.json").read_bytes()
    probe[PID] = "termination_failed"
    res = mod_terminal.reconcile_orphans()
    assert any(r.get("error") == "PROCESS_OWNER_MISMATCH" for r in _rows_for(res["failed"], rec["id"])), res
    assert "SECRET-CMD-LINE" not in json.dumps(res)
    assert ("ensure", None) not in spies, "retention ran although a record is not owned by the current user"
    assert no_terminate == [] and rec["id"] not in unresolved.snapshot()
    with pytest.raises(SystemExit) as ei:
        server_main["server"].main()
    assert ei.value.code not in (0, None) and server_main["started"] == []
    assert (folder / "meta.json").read_bytes() == before


def test_r9_18_startup_own_owner_records_proceed(made_records, probe, spies):
    rec = _record(state="exited_unknown", exit_code=None, pid=PID, created=CREATED, job_name=None)
    _store_record(made_records, rec)
    probe[PID] = "exited"
    res = mod_terminal.reconcile_orphans()
    assert ("ensure", None) in spies
    assert not _rows_for(res["failed"], rec["id"]), res
