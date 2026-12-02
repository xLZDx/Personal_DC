"""GPT-PM round 12 (PM-S1-18-R12): a store directory that exists but has no meta.json has an unverifiable owner, so a
registry entry of that id is never terminated automatically (REGISTRY_ENTRY_NOT_OWNED, start refused).

Real python sleepers (always killed); state lives in the conftest temp roots only.
"""
from __future__ import annotations

import json
import uuid

import pytest

from pdc_ext import unresolved
from pdc_ext import mod_terminal

from dc_v2.winops import procs
from dc_v2.winops.common import state_subdir

from tests_ext.test_ext16_gptpm_round2 import server_main  # noqa: F401  (fixture)
from tests_ext.test_ext17_gptpm_round3 import _spawn_sleeper, _wait_until
from tests_ext.test_ext18_gptpm_round4 import _raw_dir, made_records  # noqa: F401  (fixture)
from tests_ext.test_ext20_gptpm_round6 import _clean_registry, _file  # noqa: F401
from tests_ext.test_ext21_gptpm_round7 import spies  # noqa: F401  (fixture)
from tests_ext.test_ext25_gptpm_round10 import _kill, spy_terminate  # noqa: F401  (fixture)

NOT_OWNED = "REGISTRY_ENTRY_NOT_OWNED"


def _live_registered(name):
    child = _spawn_sleeper()
    unresolved.add(name, [(child.pid, procs.creation_time(child.pid), None, False)])
    return child


@pytest.mark.parametrize("label,files", [
    ("empty_dir", None),
    ("other_files", {"stdout.txt": "SECRET-OUTPUT", "notes.txt": "x"}),
])
def test_r12_18_directory_without_meta_json_does_not_release_its_registry_orphan(
        made_records, spy_terminate, spies, server_main, label, files):
    name = _raw_dir(made_records, files=files)  # the directory exists, meta.json does not
    folder = state_subdir("procs") / name
    assert folder.is_dir() and not (folder / "meta.json").exists()
    child = _live_registered(name)
    try:
        reg_before = _file().read_bytes()
        listing_before = sorted(p.name for p in folder.iterdir())
        failed: list = []
        rejected: set = set()
        mod_terminal._register_store(failed, rejected)
        assert name in rejected, rejected

        res = mod_terminal.reconcile_orphans()
        assert {"id": name, "status": "UNVERIFIABLE", "error": NOT_OWNED} in res["failed"], res
        assert spy_terminate == [] and child.poll() is None, "an identity without a verifiable owner was terminated"
        assert not [r for r in res["stopped"] if r.get("id") == name], res
        assert "SECRET-OUTPUT" not in json.dumps(res)
        assert _file().read_bytes() == reg_before, "the registry entry was changed"
        assert sorted(p.name for p in folder.iterdir()) == listing_before
        with pytest.raises(SystemExit) as ei:
            server_main["server"].main()
        assert ei.value.code not in (0, None) and server_main["started"] == []
        assert spy_terminate == [] and child.poll() is None
    finally:
        _kill(child)


def test_r12_18_directory_without_meta_json_does_not_change_the_sweep_result(made_records):
    name = _raw_dir(made_records)
    failed: list = []
    assert mod_terminal._register_store(failed, set()) is True, failed
    assert not [r for r in failed if name in json.dumps(r)], failed


def test_r12_18_registry_id_without_any_directory_is_still_terminated_and_resolved(spy_terminate):
    name = "prc-" + uuid.uuid4().hex[:12]
    assert not (state_subdir("procs") / name).exists()
    child = _live_registered(name)
    try:
        res = mod_terminal.reconcile_orphans()
        assert _wait_until(lambda: child.poll() is not None, 10), "a registry-only identity was not terminated"
        assert child.pid in spy_terminate
        assert {"id": name, "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert not [r for r in res["failed"] if r.get("error") == NOT_OWNED]
        assert unresolved.entries(name) == []
    finally:
        _kill(child)


def test_r12_18_empty_directory_without_registry_entry_changes_nothing(made_records, spies):
    name = _raw_dir(made_records)
    res = mod_terminal.reconcile_orphans()
    assert not [r for r in res["failed"] if name in json.dumps(r)], res
    assert not [r for r in res["stopped"] if name in json.dumps(r)], res
    assert ("ensure", None) in spies
    assert (state_subdir("procs") / name).is_dir()


def test_r12_18_other_registry_ids_are_still_processed_next_to_a_metaless_directory(made_records, spy_terminate):
    bad = _raw_dir(made_records)
    bad_child = _live_registered(bad)
    other = "prc-" + uuid.uuid4().hex[:12]
    other_child = _live_registered(other)
    try:
        res = mod_terminal.reconcile_orphans()
        assert _wait_until(lambda: other_child.poll() is not None, 10)
        assert {"id": other, "status": "REGISTRY_RESOLVED"} in res["stopped"], res
        assert bad_child.poll() is None and bad_child.pid not in spy_terminate
        assert {"id": bad, "status": "UNVERIFIABLE", "error": NOT_OWNED} in res["failed"], res
    finally:
        _kill(bad_child, other_child)
