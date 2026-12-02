"""GPT-PM round 16 (PM-S1-18-R15): when the store sweep RAISES (``_register_store`` aborts, so the ``rejected`` set may
be incomplete), the registry pass terminates NOTHING:
- every registry id not already rejected gets {"id", "status": "UNVERIFIABLE", "error": "SWEEP_ABORTED_NO_TERMINATION"};
- ids already rejected still get REGISTRY_ENTRY_NOT_OWNED;
- the pass returns False, retention (ensure_recovered) is skipped, startup is refused.
A sweep that merely RETURNS False (completed, one bad record) still lets the registry pass terminate owned ids.

Real python sleepers (always killed); isolated temp state; real dc_v2 retention through the test_ext28 harness.
"""
from __future__ import annotations

import errno
import json
import pathlib

import pytest

from pdc_ext import mod_terminal
from pdc_ext import unresolved

from dc_v2.winops import process_tools as pt
from dc_v2.winops.common import state_subdir

from tests_ext.test_ext16_gptpm_round2 import server_main  # noqa: F401  (fixture)
from tests_ext.test_ext17_gptpm_round3 import _record
from tests_ext.test_ext18_gptpm_round4 import _store_record, made_records  # noqa: F401  (fixture)
from tests_ext.test_ext20_gptpm_round6 import _clean_registry, _file  # noqa: F401
from tests_ext.test_ext21_gptpm_round7 import spies  # noqa: F401  (fixture)
from tests_ext.test_ext25_gptpm_round10 import _kill, spy_terminate  # noqa: F401  (fixture)
from tests_ext.test_ext26_gptpm_round11 import FOREIGN, NOT_OWNED, _clean_record, _register_live_orphan
from tests_ext.test_ext28_gptpm_round13 import _expired_record, real_retention  # noqa: F401  (fixture)

ABORTED = "SWEEP_ABORTED_NO_TERMINATION"


def _abort_sweep(monkeypatch, how):
    """Make the real or replaced store sweep raise."""
    if how == "register_store_oserror":
        def boom(failed, rejected=None):
            raise OSError(errno.EIO, "I/O error")
        monkeypatch.setattr(mod_terminal, "_register_store", boom)
        return "OSError"
    if how == "register_store_permission":
        def boom(failed, rejected=None):
            raise PermissionError(errno.EACCES, "denied")
        monkeypatch.setattr(mod_terminal, "_register_store", boom)
        return "PermissionError"
    assert how == "iterdir"  # the REAL sweep fails while listing the store
    procs_dir = str(state_subdir("procs"))
    real = pathlib.Path.iterdir

    def iterdir(self):
        if str(self) == procs_dir:
            raise PermissionError(errno.EACCES, "denied")
        return real(self)

    monkeypatch.setattr(pathlib.Path, "iterdir", iterdir)
    return "PermissionError"


HOWS = ["register_store_oserror", "register_store_permission", "iterdir"]


# ============================================================ 1. foreign-owner id, sweep aborted
@pytest.mark.parametrize("how", HOWS)
def test_r16_18_aborted_sweep_terminates_nothing_for_foreign_owner_id_and_refuses_startup(
        made_records, spy_terminate, spies, server_main, monkeypatch, how):
    rec = _clean_record(owner=FOREIGN)
    folder = _store_record(made_records, rec)
    child, _c = _register_live_orphan(rec["id"])
    try:
        reg_before = _file().read_bytes()
        meta_before = (folder / "meta.json").read_bytes()
        exc_name = _abort_sweep(monkeypatch, how)
        res = mod_terminal.reconcile_orphans()
        assert {"record": "procs", "status": "UNVERIFIABLE", "error": f"SWEEP_FAILED:{exc_name}"} in res["failed"], res
        assert {"id": rec["id"], "status": "UNVERIFIABLE", "error": ABORTED} in res["failed"], res
        assert spy_terminate == [] and child.poll() is None, "the orphan was terminated although the sweep aborted"
        assert not [r for r in res["stopped"] if r.get("id") == rec["id"]], res
        assert _file().read_bytes() == reg_before, "the registry changed"
        assert (folder / "meta.json").read_bytes() == meta_before
        assert ("ensure", None) not in spies, "retention ran although the sweep aborted"
        with pytest.raises(SystemExit) as ei:
            server_main["server"].main()
        assert ei.value.code not in (0, None) and server_main["started"] == []
        assert ("ensure", None) not in spies
    finally:
        _kill(child)


def test_r16_18_aborted_sweep_blocks_the_real_retention_of_an_expired_foreign_record(
        made_records, spy_terminate, real_retention, server_main, monkeypatch):
    rec, folder = _expired_record(made_records, owner=FOREIGN)
    child, _c = _register_live_orphan(rec["id"])
    try:
        meta_before = (folder / "meta.json").read_bytes()
        reg_before = _file().read_bytes()
        with monkeypatch.context() as m:
            _abort_sweep(m, "register_store_oserror")
            res = mod_terminal.reconcile_orphans()
            assert {"id": rec["id"], "status": "UNVERIFIABLE", "error": ABORTED} in res["failed"], res
            assert pt._RECOVERED is False, "the real dc_v2 retention ran although the sweep aborted"
            assert folder.is_dir() and (folder / "meta.json").read_bytes() == meta_before
            assert spy_terminate == [] and child.poll() is None
        # healthy restart: the foreign record is now seen and rejected, still nothing is terminated
        res2 = mod_terminal.reconcile_orphans()
        assert {"id": rec["id"], "status": "UNVERIFIABLE", "error": NOT_OWNED} in res2["failed"], res2
        assert spy_terminate == [] and child.poll() is None and _file().read_bytes() == reg_before
        assert pt._RECOVERED is False and (folder / "meta.json").read_bytes() == meta_before
        with pytest.raises(SystemExit):
            server_main["server"].main()
    finally:
        _kill(child)


# ============================================================ 2. owned id is NOT terminated either (conservative)
def test_r16_18_aborted_sweep_does_not_terminate_an_owned_id_either(made_records, spy_terminate, spies, monkeypatch):
    foreign = _clean_record(owner=FOREIGN)
    owned = _clean_record()
    _store_record(made_records, foreign)
    _store_record(made_records, owned)
    assert foreign["id"] != owned["id"]
    cx, _ = _register_live_orphan(foreign["id"])
    cy, _ = _register_live_orphan(owned["id"])
    try:
        reg_before = _file().read_bytes()
        _abort_sweep(monkeypatch, "register_store_oserror")
        res = mod_terminal.reconcile_orphans()
        for rec in (foreign, owned):
            assert {"id": rec["id"], "status": "UNVERIFIABLE", "error": ABORTED} in res["failed"], res
        assert spy_terminate == [], spy_terminate
        assert cx.poll() is None and cy.poll() is None
        assert not [r for r in res["stopped"] if r.get("status") == "REGISTRY_RESOLVED"], res
        assert _file().read_bytes() == reg_before
        assert ("ensure", None) not in spies
    finally:
        _kill(cx, cy)


def test_r16_18_aborted_sweep_keeps_rejected_ids_as_not_owned_and_the_rest_as_aborted(spy_terminate, monkeypatch):
    child_r, _ = _register_live_orphan("rejected-id")
    child_o, _ = _register_live_orphan("other-id")
    try:
        def partial(failed, rejected=None):  # saw (and rejected) one id, then died
            rejected.add("rejected-id")
            raise OSError(errno.EIO, "I/O error")

        monkeypatch.setattr(mod_terminal, "_register_store", partial)
        res = mod_terminal.reconcile_orphans()
        assert {"id": "rejected-id", "status": "UNVERIFIABLE", "error": NOT_OWNED} in res["failed"], res
        assert {"id": "other-id", "status": "UNVERIFIABLE", "error": ABORTED} in res["failed"], res
        assert spy_terminate == [] and child_r.poll() is None and child_o.poll() is None
    finally:
        _kill(child_r, child_o)


# ============================================================ 3. regression: a COMPLETED sweep returning False
def test_r16_18_completed_sweep_with_one_invalid_record_still_terminates_the_owned_orphan(
        made_records, spy_terminate, spies, monkeypatch):
    bad = _record(state="exited", exit_code=0, pid=999951, created=7, job_name=None,
                  orphans=[{"pid": 999952, "created": "134406374425807453"}])  # string "created": schema violation
    _store_record(made_records, bad)
    owned = _clean_record()  # valid, own owner, clean terminal
    _store_record(made_records, owned)
    child, _c = _register_live_orphan(owned["id"])
    try:
        failed: list = []
        assert mod_terminal._register_store(failed, set()) is False  # precondition: the sweep returns False
        assert any(r.get("error") == "SWEEP_RECORD_INVALID" and bad["id"] in json.dumps(r) for r in failed), failed

        res = mod_terminal.reconcile_orphans()
        assert any(r.get("error") == "SWEEP_RECORD_INVALID" for r in res["failed"]), res
        assert not any(r.get("error") in (ABORTED, NOT_OWNED) and r.get("id") == owned["id"]
                       for r in res["failed"]), res
        assert {"id": owned["id"], "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert child.wait(10) is not None, "the registry orphan of the owned, valid id was not terminated"
        assert spy_terminate == [child.pid]  # exactly the owned id's orphan was terminated
        assert unresolved.entries(owned["id"]) == []
        assert ("ensure", None) not in spies  # sweep False: retention still skipped
    finally:
        _kill(child)


# ============================================================ 4. _reconcile_registry unit
def test_r16_18_reconcile_registry_terminate_false_unit(spy_terminate):
    ca, _ = _register_live_orphan("id-a")
    cb, _ = _register_live_orphan("id-b")
    try:
        reg_before = _file().read_bytes()
        stopped: list = []
        failed: list = []
        assert mod_terminal._reconcile_registry(stopped, failed, {"id-b"}, terminate=False) is False
        assert sorted(failed, key=lambda r: r["id"]) == [
            {"id": "id-a", "status": "UNVERIFIABLE", "error": ABORTED},
            {"id": "id-b", "status": "UNVERIFIABLE", "error": NOT_OWNED}], failed
        assert stopped == [] and spy_terminate == []
        assert ca.poll() is None and cb.poll() is None
        assert _file().read_bytes() == reg_before
    finally:
        _kill(ca, cb)


def test_r16_18_reconcile_registry_terminate_false_with_empty_registry_produces_no_rows():
    # an empty registry has nothing to refuse: no rows are produced
    failed: list = []
    stopped: list = []
    mod_terminal._reconcile_registry(stopped, failed, set(), terminate=False)
    assert failed == [] and stopped == []


def test_r16_18_reconcile_registry_default_terminates_as_before(spy_terminate):
    ca, _ = _register_live_orphan("id-a")
    cb, _ = _register_live_orphan("id-b")
    try:
        stopped: list = []
        failed: list = []
        assert mod_terminal._reconcile_registry(stopped, failed, {"id-b"}) is True
        assert failed == [{"id": "id-b", "status": "UNVERIFIABLE", "error": NOT_OWNED}], failed
        assert stopped == [{"id": "id-a", "status": "REGISTRY_RESOLVED"}], stopped
        assert ca.wait(10) is not None, "the owned id was not terminated by default"
        assert cb.poll() is None, "the rejected id was terminated"
        assert len(spy_terminate) == 1 and unresolved.entries("id-a") == []
    finally:
        _kill(ca, cb)
