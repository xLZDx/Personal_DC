"""GPT-PM round 8 (PM-S1-18-R8): the startup sweep ``_register_store`` must FAIL (not partially register) for a record
with a schema problem or whose id differs from its directory name, so retention is skipped and startup is refused.

Written from the finding text (.harness/gptpm_round8.md). Fake pids with a faked identity probe; state in the conftest
temp roots only.
"""
from __future__ import annotations

import json

import pytest

from pdc_ext import unresolved
from pdc_ext import mod_terminal

from dc_v2.winops import procs
from dc_v2.winops.common import state_subdir

from tests_ext.test_ext16_gptpm_round2 import server_main  # noqa: F401  (fixture)
from tests_ext.test_ext17_gptpm_round3 import _record
from tests_ext.test_ext18_gptpm_round4 import _raw_dir, _store_record, made_records  # noqa: F401  (fixture)
from tests_ext.test_ext20_gptpm_round6 import _clean_registry, probe  # noqa: F401
from tests_ext.test_ext21_gptpm_round7 import spies  # noqa: F401  (fixture)

PID, CREATED = 777301, 21
SECRET_EXE = r"C:\secret-dir\private-tool.exe"
SECRET_CMD = "SECRET-COMMAND-LINE"


def _rows_for(failed, name):
    return [r for r in failed if name in json.dumps(r)]


def _assert_no_content(res):
    text = json.dumps(res)
    assert "private-tool" not in text and SECRET_CMD not in text, text


# ============================================================ (1) the reviewer's scenario
def test_r8_18_terminal_record_with_valid_root_and_string_created_orphan_fails_sweep(made_records, probe, spies,
                                                                                    server_main):
    rec = _record(state="exited", exit_code=0, pid=PID, created=CREATED, job_name=None, exe=SECRET_EXE,
                  command_line=SECRET_CMD, orphans=[{"pid": PID + 1, "created": "134406374425807453"}])
    folder = _store_record(made_records, rec)
    before = (folder / "meta.json").read_bytes()
    probe[PID] = "exited"  # the valid root identity is a terminated one
    failed: list = []
    assert mod_terminal._register_store(failed) is False
    rows = _rows_for(failed, rec["id"])
    assert rows and any(r.get("error") == "SWEEP_RECORD_INVALID" for r in rows), failed
    assert all(set(r) <= {"record", "id", "status", "error"} for r in rows), rows
    _assert_no_content({"failed": failed})

    res = mod_terminal.reconcile_orphans()
    assert ("ensure", None) not in spies, "retention/ensure_recovered ran although the sweep failed"
    assert any(r.get("error") == "SWEEP_RECORD_INVALID" for r in _rows_for(res["failed"], rec["id"])), res
    _assert_no_content(res)
    with pytest.raises(SystemExit) as ei:
        server_main["server"].main()
    assert ei.value.code not in (0, None) and server_main["started"] == []
    assert ("ensure", None) not in spies
    assert folder.is_dir() and (folder / "meta.json").read_bytes() == before, "the record was touched or pruned"


# ============================================================ (2) id differs from the directory name
def test_r8_18_id_mismatch_with_live_identity_not_imported_nothing_terminated(made_records, probe, spies, monkeypatch):
    rec = _record(state="running", pid=PID, created=CREATED, job_name=None, exe=SECRET_EXE)
    dirname = "prc-" + "d" * 12
    assert rec["id"] != dirname
    _raw_dir(made_records, dirname, meta_text=json.dumps(rec))
    probe[PID] = "termination_failed"  # alive
    terminated = []
    monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: terminated.append(a) or False)
    failed: list = []
    assert mod_terminal._register_store(failed) is False
    rows = _rows_for(failed, dirname)
    assert rows and any(r.get("error") == "SWEEP_ID_MISMATCH" for r in rows), failed
    _assert_no_content({"failed": failed})
    snap = unresolved.snapshot()
    assert dirname not in snap and rec["id"] not in snap, snap
    assert terminated == []

    res = mod_terminal.reconcile_orphans()
    assert terminated == [], "an identity of a foreign-id record was terminated"
    assert ("ensure", None) not in spies
    assert any(r.get("error") == "SWEEP_ID_MISMATCH" for r in _rows_for(res["failed"], dirname)), res
    assert dirname not in unresolved.snapshot() and rec["id"] not in unresolved.snapshot()
    assert (state_subdir("procs") / dirname / "meta.json").is_file()
    _assert_no_content(res)


def test_r8_18_id_mismatch_terminal_clean_looking_record_still_fails(made_records, probe):
    rec = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    dirname = "prc-" + "e" * 12
    _raw_dir(made_records, dirname, meta_text=json.dumps(rec))
    failed: list = []
    assert mod_terminal._register_store(failed) is False
    assert any(r.get("error") == "SWEEP_ID_MISMATCH" for r in _rows_for(failed, dirname)), failed


# ============================================================ (3) no regression for valid records
def test_r8_18_valid_clean_terminal_skipped_and_valid_running_registers_without_failing(made_records, probe):
    clean = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    running = _record(state="running", pid=PID, created=CREATED, job_name=None)
    _store_record(made_records, clean)
    _store_record(made_records, running)
    probe[PID] = "termination_failed"
    failed: list = []
    assert mod_terminal._register_store(failed) is True, failed
    assert not _rows_for(failed, clean["id"]) and not _rows_for(failed, running["id"])
    assert unresolved.entries(clean["id"]) == []
    assert [(r[0], r[1]) for r in unresolved.entries(running["id"])] == [(PID, CREATED)]


def test_r8_18_startup_proceeds_when_every_record_is_valid(made_records, probe, spies):
    clean = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    running = _record(state="exited_unknown", exit_code=None, pid=PID, created=CREATED, job_name=None)
    _store_record(made_records, clean)
    _store_record(made_records, running)  # not verified clean: registered by the sweep
    probe[PID] = "exited"  # terminated by now: the registry pass resolves it
    res = mod_terminal.reconcile_orphans()
    assert ("ensure", None) in spies, "a valid store must not block retention/startup"
    assert not _rows_for(res["failed"], clean["id"]) and not _rows_for(res["failed"], running["id"]), res


# ============================================================ (4) schema problem, no parseable identity
@pytest.mark.parametrize("label,edit", [
    ("terminal_without_identity", lambda r: {k: v for k, v in r.items() if k not in ("pid", "created")}),
    ("created_is_string", lambda r: {**r, "created": "12345"}),
    ("pid_is_bool", lambda r: {**r, "pid": True}),
    ("missing_state", lambda r: {k: v for k, v in r.items() if k != "state"}),
])
def test_r8_18_schema_problem_without_parseable_identity_is_record_invalid(made_records, probe, spies, label, edit):
    rec = edit(_record(state="exited", exit_code=0, pid=PID, created=CREATED, job_name=None, exe=SECRET_EXE,
                       command_line=SECRET_CMD))
    folder = _store_record(made_records, rec)
    before = (folder / "meta.json").read_bytes()
    failed: list = []
    assert mod_terminal._register_store(failed) is False
    rows = _rows_for(failed, rec["id"])
    assert rows and any(r.get("error") == "SWEEP_RECORD_INVALID" for r in rows), (label, failed)
    assert not any(r.get("error") == "SWEEP_NO_IDENTITY" for r in failed)
    _assert_no_content({"failed": failed})
    if label != "missing_state":  # (a record with a parseable identity may still be registered; it must fail)
        assert unresolved.entries(rec["id"]) == []
    res = mod_terminal.reconcile_orphans()
    assert ("ensure", None) not in spies
    _assert_no_content(res)
    assert (folder / "meta.json").read_bytes() == before
