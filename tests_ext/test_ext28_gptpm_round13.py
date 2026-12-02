"""GPT-PM round 13 (PM-S1-18-R12 follow-up): an ownership-rejected record that still has registry entries must survive
startup, i.e. reconcile_orphans returns BEFORE dc_v2 ensure_recovered / retention runs.

Spy-based tests AND tests of the REAL dc_v2 retention (process_tools.ensure_recovered -> _prune_old) in the isolated
conftest state dir: an expired record is made old with os.utime on its meta.json (the real expiry criterion, see
process_tools._prune_old). Real python sleepers (always killed); nothing outside the temp state is touched.
"""
from __future__ import annotations

import os
import time

import pytest

from pdc_ext import unresolved
from pdc_ext import mod_terminal

from dc_v2.winops import process_tools as pt

from tests_ext.test_ext16_gptpm_round2 import server_main  # noqa: F401  (fixture)
from tests_ext.test_ext17_gptpm_round3 import _wait_until
from tests_ext.test_ext18_gptpm_round4 import _store_record, made_records  # noqa: F401  (fixture)
from tests_ext.test_ext20_gptpm_round6 import _clean_registry, _file  # noqa: F401
from tests_ext.test_ext21_gptpm_round7 import spies  # noqa: F401  (fixture)
from tests_ext.test_ext25_gptpm_round10 import _kill, spy_terminate  # noqa: F401  (fixture)
from tests_ext.test_ext26_gptpm_round11 import FOREIGN, NOT_OWNED, _clean_record, _register_live_orphan

TEN_YEARS = 3650 * 86400


def _expire(folder) -> None:
    old = time.time() - TEN_YEARS
    os.utime(folder / "meta.json", (old, old))


def _expired_record(made_records, **kw):
    rec = _clean_record(**kw)
    folder = _store_record(made_records, rec)
    _expire(folder)
    return rec, folder


@pytest.fixture
def real_retention(monkeypatch):
    """Let the REAL dc_v2 ensure_recovered run again (it is a once-per-process latch)."""
    monkeypatch.setattr(pt, "_RECOVERED", False)
    return pt


# ============================================================ spy-based reviewer scenario
def test_r13_18_expired_foreign_record_with_registry_orphan_survives_two_startups(made_records, spy_terminate, spies,
                                                                                server_main):
    rec, folder = _expired_record(made_records, owner=FOREIGN)
    child, _c = _register_live_orphan(rec["id"])
    try:
        meta_before = (folder / "meta.json").read_bytes()
        reg_before = _file().read_bytes()
        for attempt in (1, 2):  # the second call simulates the next start
            res = mod_terminal.reconcile_orphans()
            assert {"id": rec["id"], "status": "UNVERIFIABLE", "error": NOT_OWNED} in res["failed"], (attempt, res)
            assert spy_terminate == [] and child.poll() is None, attempt
            assert ("ensure", None) not in spies, f"retention ran on attempt {attempt}"
            assert folder.is_dir() and (folder / "meta.json").read_bytes() == meta_before
            assert _file().read_bytes() == reg_before
        with pytest.raises(SystemExit) as ei:
            server_main["server"].main()
        assert ei.value.code not in (0, None) and server_main["started"] == []
        assert ("ensure", None) not in spies
    finally:
        _kill(child)


def test_r13_18_clean_foreign_record_without_registry_entry_still_lets_retention_run(made_records, spies):
    rec, folder = _expired_record(made_records, owner=FOREIGN)
    res = mod_terminal.reconcile_orphans()
    assert not [r for r in res["failed"] if r.get("error") == NOT_OWNED], res
    assert ("ensure", None) in spies, "nothing to protect: retention must still run"


def test_r13_18_owned_id_with_registry_orphan_is_resolved_and_retention_still_runs(made_records, spy_terminate, spies):
    rec, folder = _expired_record(made_records)
    child, _c = _register_live_orphan(rec["id"])
    try:
        res = mod_terminal.reconcile_orphans()
        assert _wait_until(lambda: child.poll() is not None, 10)
        assert {"id": rec["id"], "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert ("ensure", None) in spies
    finally:
        _kill(child)


# ============================================================ REAL dc_v2 retention
def test_r13_18_real_retention_does_not_delete_expired_foreign_record_with_registry_orphan(
        made_records, spy_terminate, real_retention):
    rec, folder = _expired_record(made_records, owner=FOREIGN)
    child, _c = _register_live_orphan(rec["id"])
    try:
        meta_before = (folder / "meta.json").read_bytes()
        reg_before = _file().read_bytes()
        for attempt in (1, 2):
            pt._RECOVERED = False
            res = mod_terminal.reconcile_orphans()
            assert {"id": rec["id"], "status": "UNVERIFIABLE", "error": NOT_OWNED} in res["failed"], (attempt, res)
            assert pt._RECOVERED is False, "the real dc_v2 recovery/retention ran"
            assert folder.is_dir() and (folder / "meta.json").read_bytes() == meta_before, "the record was pruned"
            assert child.poll() is None and spy_terminate == []
            assert _file().read_bytes() == reg_before
    finally:
        _kill(child)


def test_r13_18_contrast_real_retention_deletes_expired_records_when_nothing_blocks_it(made_records, real_retention):
    """Without a registry entry to protect, the real retention prunes an expired clean terminal record."""
    own, own_folder = _expired_record(made_records)
    foreign, foreign_folder = _expired_record(made_records, owner=FOREIGN)  # no registry entry: nothing to protect
    fresh = _clean_record()
    fresh_folder = _store_record(made_records, fresh)  # inside the retention window
    res = mod_terminal.reconcile_orphans()
    assert pt._RECOVERED is True, "the real recovery/retention did not run"
    assert not own_folder.exists(), "real retention should delete an expired clean own-owner record"
    assert not foreign_folder.exists(), "real retention should delete an expired record that has nothing to protect"
    assert fresh_folder.is_dir(), "a record inside the retention window must stay"
    assert not [r for r in res["failed"] if r.get("error") == NOT_OWNED]


def test_r13_18_contrast_without_the_guard_real_retention_would_delete_the_rejected_record(
        made_records, spy_terminate, real_retention, monkeypatch):
    rec, folder = _expired_record(made_records, owner=FOREIGN)
    child, _c = _register_live_orphan(rec["id"])
    try:
        # remove the guard trigger: the registry pass no longer reports REGISTRY_ENTRY_NOT_OWNED
        monkeypatch.setattr(mod_terminal, "_reconcile_registry", lambda *a, **k: True)  # R14: only True counts as inspected
        mod_terminal.reconcile_orphans()
        assert pt._RECOVERED is True, "the real retention did not run"
        assert not folder.exists(), "the contrast failed: real retention did not prune the expired record"
        assert child.poll() is None  # the orphan lived on and its only record is gone: what the guard prevents
    finally:
        _kill(child)


def test_r13_18_real_startup_owned_id_with_registry_orphan_resolved_then_retention_prunes(
        made_records, spy_terminate, real_retention):
    rec, folder = _expired_record(made_records)
    child, _c = _register_live_orphan(rec["id"])
    try:
        res = mod_terminal.reconcile_orphans()
        assert _wait_until(lambda: child.poll() is not None, 10), "the owned orphan was not terminated"
        assert {"id": rec["id"], "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert pt._RECOVERED is True and not folder.exists()  # resolved first, then the real retention pruned it
        assert unresolved.entries(rec["id"]) == []
    finally:
        _kill(child)
