"""GPT-PM round 11 (PM-S1-18-R11): a registry entry is refused (REGISTRY_ENTRY_NOT_OWNED, nothing terminated) also when
the store record of its id is a verified-clean terminal record with a foreign / missing owner, is unreadable, or is
not a JSON object. Own-owner clean records and registry-only ids keep their earlier behaviour.

Written from the finding text, not from the implementation. Real python sleepers (always killed); state lives in the
conftest temp roots only.
"""
from __future__ import annotations

import json
import shutil

import pytest

from pdc_ext import unresolved
from pdc_ext import mod_terminal

from dc_v2.winops import procs
from dc_v2.winops.common import state_subdir

from tests_ext.test_ext16_gptpm_round2 import server_main  # noqa: F401  (fixture)
from tests_ext.test_ext17_gptpm_round3 import _record, _spawn_sleeper, _wait_until
from tests_ext.test_ext18_gptpm_round4 import _raw_dir, _store_record, made_records  # noqa: F401  (fixture)
from tests_ext.test_ext20_gptpm_round6 import _clean_registry, _file  # noqa: F401
from tests_ext.test_ext21_gptpm_round7 import spies  # noqa: F401  (fixture)
from tests_ext.test_ext25_gptpm_round10 import _kill, spy_terminate  # noqa: F401  (fixture)

FOREIGN = "OTHERDOMAIN-someone-else"
NOT_OWNED = "REGISTRY_ENTRY_NOT_OWNED"


def _clean_record(**kw):
    """A verified-clean TERMINAL record: terminal state, dead root, no orphans, no job."""
    return _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None, **kw)


def _register_live_orphan(name):
    child = _spawn_sleeper()
    created = procs.creation_time(child.pid)
    unresolved.add(name, [(child.pid, created, None, False)])
    return child, created


def _assert_refused_untouched(res, name, child, spy_terminate, reg_before, spies=None):
    assert {"id": name, "status": "UNVERIFIABLE", "error": NOT_OWNED} in res["failed"], res
    assert spy_terminate == [] and child.poll() is None, "the orphan of a not-owned record was terminated"
    assert not [r for r in res["stopped"] if r.get("id") == name], res
    assert _file().read_bytes() == reg_before, "the registry entry was changed"


# ============================================================ the reviewer scenario
@pytest.mark.parametrize("label,edit", [
    ("foreign", lambda r: {**r, "owner": FOREIGN}),
    ("missing", lambda r: {k: v for k, v in r.items() if k != "owner"}),
    ("none", lambda r: {**r, "owner": None}),
])
def test_r11_18_clean_terminal_record_with_bad_owner_does_not_release_its_registry_orphan(
        made_records, spy_terminate, server_main, label, edit):
    rec = edit(_clean_record(command_line="SECRET-CMD"))
    folder = _store_record(made_records, rec)
    before = (folder / "meta.json").read_bytes()
    child, _created = _register_live_orphan(rec["id"])
    try:
        reg_before = _file().read_bytes()
        failed: list = []
        rejected: set = set()
        assert mod_terminal._register_store(failed, rejected) is True, "a clean record alone must not fail the sweep"
        assert failed == [] and rejected == {rec["id"]}, (failed, rejected)

        res = mod_terminal.reconcile_orphans()
        _assert_refused_untouched(res, rec["id"], child, spy_terminate, reg_before)
        assert "SECRET-CMD" not in json.dumps(res)
        assert (folder / "meta.json").read_bytes() == before
        with pytest.raises(SystemExit) as ei:
            server_main["server"].main()
        assert ei.value.code not in (0, None) and server_main["started"] == []
        assert spy_terminate == [] and child.poll() is None
    finally:
        _kill(child)


def test_r11_18_clean_terminal_record_with_bad_owner_and_no_registry_entry_is_harmless(made_records, spies):
    rec = _clean_record(owner=FOREIGN)
    _store_record(made_records, rec)
    res = mod_terminal.reconcile_orphans()
    assert not [r for r in res["failed"] if rec["id"] in json.dumps(r)], res
    assert ("ensure", None) in spies


# ============================================================ unreadable record
def test_r11_18_unreadable_record_does_not_release_its_registry_orphan(made_records, spy_terminate, spies,
                                                                       monkeypatch, server_main):
    rec = _clean_record()
    folder = _store_record(made_records, rec)
    child, _created = _register_live_orphan(rec["id"])
    try:
        reg_before = _file().read_bytes()
        import dc_v2.winops.common as common
        real_read = common.read_json

        def failing(path, default=None, *a, **k):
            if rec["id"] in str(path):
                raise OSError("device error")
            return real_read(path, default, *a, **k)

        monkeypatch.setattr(common, "read_json", failing)
        failed: list = []
        rejected: set = set()
        assert mod_terminal._register_store(failed, rejected) is False
        assert rec["id"] in rejected
        assert any(r.get("error", "").startswith("SWEEP_UNREADABLE") for r in failed), failed

        res = mod_terminal.reconcile_orphans()
        _assert_refused_untouched(res, rec["id"], child, spy_terminate, reg_before)
        assert ("ensure", None) not in spies
        with pytest.raises(SystemExit) as ei:
            server_main["server"].main()
        assert ei.value.code not in (0, None)
        assert (folder / "meta.json").is_file()
    finally:
        _kill(child)


# ============================================================ unparseable record
@pytest.mark.parametrize("text", ["null", "[1, 2]", '"string"', "{not json"])
def test_r11_18_unparseable_record_does_not_release_its_registry_orphan(made_records, spy_terminate, spies, text,
                                                                        server_main):
    name = _raw_dir(made_records, meta_text=text)
    child, _created = _register_live_orphan(name)
    try:
        reg_before = _file().read_bytes()
        failed: list = []
        rejected: set = set()
        assert mod_terminal._register_store(failed, rejected) is False
        assert name in rejected and any(str(r.get("error")).startswith(("SWEEP_UNPARSEABLE", "SWEEP_UNREADABLE")) for r in failed), (failed, rejected)

        res = mod_terminal.reconcile_orphans()
        _assert_refused_untouched(res, name, child, spy_terminate, reg_before)
        assert ("ensure", None) not in spies
        assert (state_subdir("procs") / name / "meta.json").read_text(encoding="utf-8") == text
        with pytest.raises(SystemExit) as ei:
            server_main["server"].main()
        assert ei.value.code not in (0, None) and server_main["started"] == []
    finally:
        _kill(child)


# ============================================================ regressions
def test_r11_18_clean_terminal_record_with_own_owner_orphan_is_terminated_and_resolved(made_records, spy_terminate,
                                                                                      spies):
    rec = _clean_record()
    assert rec["owner"] == procs.current_user()
    _store_record(made_records, rec)
    child, created = _register_live_orphan(rec["id"])
    try:
        res = mod_terminal.reconcile_orphans()
        assert _wait_until(lambda: child.poll() is not None, 10), "the owned orphan was not terminated"
        assert child.pid in spy_terminate
        assert {"id": rec["id"], "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert not [r for r in res["failed"] if r.get("error") == NOT_OWNED]
        assert unresolved.entries(rec["id"]) == []
    finally:
        _kill(child)


def test_r11_18_registry_id_without_any_store_record_is_still_terminated_and_resolved(spy_terminate):
    name = "prc-norecord00001"
    assert not (state_subdir("procs") / name).exists()
    child, _created = _register_live_orphan(name)
    try:
        res = mod_terminal.reconcile_orphans()
        assert _wait_until(lambda: child.poll() is not None, 10), "a registry-only identity was not terminated"
        assert {"id": name, "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert not [r for r in res["failed"] if r.get("error") == NOT_OWNED]
        assert unresolved.entries(name) == []
    finally:
        _kill(child)


def test_r11_18_bad_owner_clean_record_does_not_block_other_registry_ids(made_records, spy_terminate):
    bad = _clean_record(owner=FOREIGN)
    _store_record(made_records, bad)
    bad_child, _c = _register_live_orphan(bad["id"])
    other_child, _c2 = _register_live_orphan("prc-otherregistry1")
    try:
        res = mod_terminal.reconcile_orphans()
        assert _wait_until(lambda: other_child.poll() is not None, 10)
        assert {"id": "prc-otherregistry1", "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert bad_child.poll() is None and bad_child.pid not in spy_terminate
        assert {"id": bad["id"], "status": "UNVERIFIABLE", "error": NOT_OWNED} in res["failed"], res
    finally:
        _kill(bad_child, other_child)
