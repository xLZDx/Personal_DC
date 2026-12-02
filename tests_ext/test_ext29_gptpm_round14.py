"""GPT-PM round 14 (PM-S1-18-R13): legacy retention (dc_v2 ensure_recovered) must not run unless the registry pass
INSPECTED the registry completely. _reconcile_registry returns False for an unreadable registry or an id whose
processing raised; reconcile_orphans then returns before ensure_recovered.

Real dc_v2 retention is exercised through the test_ext28 harness (expiry by os.utime on meta.json, isolated temp
state). Real python sleepers (always killed); nothing outside the temp state is touched.
"""
from __future__ import annotations

import json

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
from tests_ext.test_ext28_gptpm_round13 import _expired_record, real_retention  # noqa: F401  (fixture)

UNREADABLE = "REGISTRY_UNREADABLE:ValueError"


def _unreadable_snapshot():
    raise unresolved.RegistryError(UNREADABLE)


# ============================================================ the reviewer scenario
@pytest.mark.parametrize("how", ["snapshot_raises", "corrupt_file"])
def test_r14_18_unreadable_registry_blocks_real_retention_then_next_start_still_rejects(
        made_records, spy_terminate, real_retention, server_main, monkeypatch, how):
    rec, folder = _expired_record(made_records, owner=FOREIGN)
    child, _c = _register_live_orphan(rec["id"])
    try:
        meta_before = (folder / "meta.json").read_bytes()
        good_reg = _file().read_bytes()
        real_snapshot = unresolved.snapshot
        if how == "corrupt_file":
            _file().write_bytes(b"{ garbage")
        else:
            monkeypatch.setattr(unresolved, "snapshot", _unreadable_snapshot)
        reg_during = _file().read_bytes()

        res = mod_terminal.reconcile_orphans()
        assert any(str(r.get("error", "")).startswith("REGISTRY_UNREADABLE") for r in res["failed"]), res
        assert pt._RECOVERED is False, "the real dc_v2 retention ran although the registry was not inspected"
        assert folder.is_dir() and (folder / "meta.json").read_bytes() == meta_before, "the record was pruned"
        assert spy_terminate == [] and child.poll() is None
        assert _file().read_bytes() == reg_during
        with pytest.raises(SystemExit) as ei:
            server_main["server"].main()
        assert ei.value.code not in (0, None) and server_main["started"] == []
        assert pt._RECOVERED is False and folder.is_dir()

        # the next start: the registry is readable again
        if how == "corrupt_file":
            _file().write_bytes(good_reg)
        else:  # restore ONLY the snapshot (monkeypatch.undo() would also undo the real_retention latch reset)
            monkeypatch.setattr(unresolved, "snapshot", real_snapshot)
        res2 = mod_terminal.reconcile_orphans()
        assert {"id": rec["id"], "status": "UNVERIFIABLE", "error": NOT_OWNED} in res2["failed"], res2
        assert pt._RECOVERED is False, "retention ran on the next start"
        assert folder.is_dir() and (folder / "meta.json").read_bytes() == meta_before
        assert spy_terminate == [] and child.poll() is None and _file().read_bytes() == good_reg
    finally:
        _kill(child)


def test_r14_18_unreadable_registry_skips_ensure_recovered_spy(made_records, spies, monkeypatch):
    rec, folder = _expired_record(made_records, owner=FOREIGN)
    monkeypatch.setattr(unresolved, "snapshot", _unreadable_snapshot)
    res = mod_terminal.reconcile_orphans()
    assert any(str(r.get("error", "")).startswith("REGISTRY_UNREADABLE") for r in res["failed"]), res
    assert ("ensure", None) not in spies and folder.is_dir()


# ============================================================ _reconcile_registry return value
def test_r14_18_reconcile_registry_returns_false_for_unreadable_registry(monkeypatch):
    monkeypatch.setattr(unresolved, "snapshot", _unreadable_snapshot)
    stopped, failed = [], []
    assert mod_terminal._reconcile_registry(stopped, failed) is False
    assert failed == [{"record": "unresolved-procs.json", "status": "UNVERIFIABLE", "error": UNREADABLE}]


def test_r14_18_reconcile_registry_returns_true_for_empty_or_absent_registry():
    assert not _file().exists()
    assert mod_terminal._reconcile_registry([], []) is True  # absent file
    _file().parent.mkdir(parents=True, exist_ok=True)
    _file().write_text(json.dumps({"v": 1, "ids": {}}), encoding="utf-8")  # present, no entries
    assert mod_terminal._reconcile_registry([], []) is True


@pytest.mark.parametrize("patched", ["probe", "remove"])
def test_r14_18_exception_for_one_id_goes_to_failed_returns_false_and_other_ids_continue(
        made_records, real_retention, monkeypatch, patched):
    rec, folder = _expired_record(made_records)  # an expired own-owner record retention WOULD prune
    unresolved.add("prc-brokenid00001", [(777601, 5, None, False)])
    if patched == "probe":
        real_probe = mod_terminal._probe

        def probe(pid, created):
            if pid == 777601:
                raise RuntimeError("boom")
            return real_probe(pid, created)

        monkeypatch.setattr(mod_terminal, "_probe", probe)
    else:
        real_remove = unresolved.remove

        def remove(mid, keys):
            if mid == "prc-brokenid00001":
                raise OSError("boom")
            return real_remove(mid, keys)

        monkeypatch.setattr(unresolved, "remove", remove)
    unresolved.add("prc-goodid000002", [(777602, 5, None, False)])  # gone identity: resolves normally
    stopped, failed = [], []
    assert mod_terminal._reconcile_registry(stopped, failed) is False
    assert [r for r in failed if r.get("id") == "prc-brokenid00001"], failed
    assert {"id": "prc-goodid000002", "status": "REGISTRY_RESOLVED"} in stopped, stopped
    # through the real startup: retention is skipped because the inspection was incomplete
    res = mod_terminal.reconcile_orphans()
    assert [r for r in res["failed"] if r.get("id") == "prc-brokenid00001"], res
    assert pt._RECOVERED is False and folder.is_dir(), "retention ran after an incomplete registry inspection"


def test_r14_18_unwritable_registry_during_the_registry_pass_skips_retention(made_records, real_retention):
    rec, folder = _expired_record(made_records)
    unresolved.add("prc-unwritable0001", [(777611, 5, None, False)])  # gone: removing it needs a write
    before = _file().read_bytes()
    with pytest.MonkeyPatch.context() as m:
        m.setattr(unresolved.os, "replace", lambda *a, **k: (_ for _ in ()).throw(OSError("denied")))
        res = mod_terminal.reconcile_orphans()
    assert [r for r in res["failed"] if r.get("id") == "prc-unwritable0001"], res
    assert pt._RECOVERED is False and folder.is_dir()
    assert _file().read_bytes() == before, "the registry was partially written"


# ============================================================ regressions: retention still runs when it may
def test_r14_18_readable_registry_without_rejected_ids_lets_real_retention_run(made_records, real_retention):
    rec, folder = _expired_record(made_records)  # clean own-owner expired record, registry empty
    res = mod_terminal.reconcile_orphans()
    assert pt._RECOVERED is True and not folder.exists()
    assert not [r for r in res["failed"] if r.get("id") == rec["id"]]


def test_r14_18_own_owner_orphan_resolves_and_then_real_retention_runs(made_records, spy_terminate, real_retention):
    rec, folder = _expired_record(made_records)
    child, _c = _register_live_orphan(rec["id"])
    try:
        res = mod_terminal.reconcile_orphans()
        assert _wait_until(lambda: child.poll() is not None, 10)
        assert {"id": rec["id"], "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert pt._RECOVERED is True and not folder.exists()
    finally:
        _kill(child)


def test_r14_18_absent_or_empty_registry_file_lets_retention_run(made_records, spies):
    assert not _file().exists()
    mod_terminal.reconcile_orphans()
    assert ("ensure", None) in spies
    spies.clear()
    _file().parent.mkdir(parents=True, exist_ok=True)
    _file().write_text(json.dumps({"v": 1, "ids": {}}), encoding="utf-8")
    mod_terminal.reconcile_orphans()
    assert ("ensure", None) in spies


@pytest.mark.parametrize("returned", [True])  # R14/R15: None no longer counts as inspected (see test_ext30)
def test_r14_18_stubbed_registry_pass_returning_none_or_true_counts_as_inspected(spies, monkeypatch, returned):
    monkeypatch.setattr(mod_terminal, "_reconcile_registry", lambda *a, **k: returned)
    mod_terminal.reconcile_orphans()
    assert ("ensure", None) in spies


def test_r14_18_stubbed_registry_pass_returning_false_or_raising_blocks_retention(spies, monkeypatch):
    monkeypatch.setattr(mod_terminal, "_reconcile_registry", lambda *a, **k: False)
    res = mod_terminal.reconcile_orphans()
    assert ("ensure", None) not in spies

    def boom(*a, **k):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(mod_terminal, "_reconcile_registry", boom)
    res = mod_terminal.reconcile_orphans()
    assert ("ensure", None) not in spies
    assert any(str(r.get("error", "")).startswith("REGISTRY_FAILED") for r in res["failed"]), res
