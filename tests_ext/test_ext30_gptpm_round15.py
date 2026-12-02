"""GPT-PM round 15 (PM-S1-18-R14): an access error is never "absent".
- unresolved._load: only FileNotFoundError is an empty registry; any other OSError is REGISTRY_UNREADABLE:<Exc>.
- reconcile_orphans: only an explicit True from _reconcile_registry counts as inspected.
- _register_store: _exists_strict; an access error on a record directory / meta.json makes the record UNREADABLE
  (sweep False, id rejected) instead of "no record".

Real dc_v2 retention through the test_ext28 harness. Real python sleepers (always killed); isolated temp state.
"""
from __future__ import annotations

import errno
import json
import os
import pathlib
from pathlib import Path

import pytest

from pdc_ext import unresolved
from pdc_ext import mod_terminal

from dc_v2.winops import process_tools as pt
from dc_v2.winops.common import state_subdir

from tests_ext.test_ext16_gptpm_round2 import server_main  # noqa: F401  (fixture)
from tests_ext.test_ext18_gptpm_round4 import _store_record, made_records  # noqa: F401  (fixture)
from tests_ext.test_ext20_gptpm_round6 import _clean_registry, _file  # noqa: F401
from tests_ext.test_ext21_gptpm_round7 import spies  # noqa: F401  (fixture)
from tests_ext.test_ext25_gptpm_round10 import _kill, spy_terminate  # noqa: F401  (fixture)
from tests_ext.test_ext26_gptpm_round11 import FOREIGN, NOT_OWNED, _clean_record, _register_live_orphan
from tests_ext.test_ext28_gptpm_round13 import _expired_record, real_retention  # noqa: F401  (fixture)

ERRORS = [PermissionError(errno.EACCES, "denied"), OSError(errno.EIO, "I/O error"), NotADirectoryError(20, "nad")]


def _deny_registry_read(monkeypatch, exc):
    real = pathlib.Path.read_text
    target = str(_file())

    def read_text(self, *a, **k):
        if str(self) == target:
            raise exc
        return real(self, *a, **k)

    monkeypatch.setattr(pathlib.Path, "read_text", read_text)


# ============================================================ unresolved._load
@pytest.mark.parametrize("exc", ERRORS, ids=lambda e: type(e).__name__)
def test_r15_18_registry_access_error_is_unreadable_not_empty(monkeypatch, exc):
    unresolved.add("m", [(101, 1, None, False)])
    _deny_registry_read(monkeypatch, exc)
    with pytest.raises(unresolved.RegistryError) as ei:
        unresolved.snapshot()
    assert str(ei.value) == f"REGISTRY_UNREADABLE:{type(exc).__name__}"
    with pytest.raises(unresolved.RegistryError):
        unresolved.entries("m")
    with pytest.raises(unresolved.RegistryError):  # a writer must not overwrite what it could not read
        unresolved.add("n", [(102, 2, None, False)])


def test_r15_18_absent_registry_file_is_an_empty_registry_and_retention_runs(spies):
    assert not _file().exists()
    assert unresolved.snapshot() == {} and unresolved.entries("x") == []
    assert mod_terminal._reconcile_registry([], []) is True
    mod_terminal.reconcile_orphans()
    assert ("ensure", None) in spies


def test_r15_18_lexists_returning_false_no_longer_hides_the_registry(monkeypatch):
    unresolved.add("m", [(101, 1, None, False)])
    monkeypatch.setattr(os.path, "lexists", lambda p: False)
    assert [(r[0], r[1]) for r in unresolved.entries("m")] == [(101, 1)]


# ============================================================ the reviewer scenario
@pytest.mark.parametrize("exc", ERRORS, ids=lambda e: type(e).__name__)
def test_r15_18_transient_registry_access_error_blocks_real_retention_then_healthy_restart_still_rejects(
        made_records, spy_terminate, real_retention, server_main, monkeypatch, exc):
    rec, folder = _expired_record(made_records, owner=FOREIGN)
    child, _c = _register_live_orphan(rec["id"])
    try:
        meta_before = (folder / "meta.json").read_bytes()
        reg_before = _file().read_bytes()
        with monkeypatch.context() as m:
            _deny_registry_read(m, exc)
            res = mod_terminal.reconcile_orphans()
            assert any(str(r.get("error", "")).startswith("REGISTRY_UNREADABLE") for r in res["failed"]), res
            assert pt._RECOVERED is False, "the real dc_v2 retention ran although the registry was unreadable"
            assert folder.is_dir() and (folder / "meta.json").read_bytes() == meta_before
            assert spy_terminate == [] and child.poll() is None
            with pytest.raises(SystemExit) as ei:
                server_main["server"].main()
            assert ei.value.code not in (0, None) and server_main["started"] == []
        assert _file().read_bytes() == reg_before and pt._RECOVERED is False

        res2 = mod_terminal.reconcile_orphans()  # the filesystem is healthy again: the next start
        assert {"id": rec["id"], "status": "UNVERIFIABLE", "error": NOT_OWNED} in res2["failed"], res2
        assert pt._RECOVERED is False and folder.is_dir() and (folder / "meta.json").read_bytes() == meta_before
        assert spy_terminate == [] and child.poll() is None and _file().read_bytes() == reg_before
    finally:
        _kill(child)


# ============================================================ _exists_strict
def test_r15_18_exists_strict_unit(workdir, monkeypatch):
    f = workdir / "f.txt"
    f.write_text("x", encoding="utf-8")
    d = workdir / "d"
    d.mkdir()
    es = mod_terminal._exists_strict
    assert es(workdir / "absent") is False and es(workdir / "absent", want_dir=True) is False
    assert es(workdir / "f.txt" / "child") is False  # NotADirectoryError
    assert es(f) is True and es(d) is True
    assert es(d, want_dir=True) is True
    assert es(f, want_dir=True) is False  # a file is not a directory
    for api, kwargs in (("lstat", {}), ("stat", {"want_dir": True})):
        real = getattr(os, api)

        def denied(path, *a, _real=real, **k):
            if str(path) == str(f):
                raise PermissionError(errno.EACCES, "denied")
            return _real(path, *a, **k)

        monkeypatch.setattr(os, api, denied)
        with pytest.raises(PermissionError):
            es(f, **kwargs)
        monkeypatch.undo()


# ============================================================ sweep: access error on a record
def _deny(monkeypatch, api, match):
    real = getattr(os, api)

    def denied(path, *a, **k):
        if match(str(path)):
            raise PermissionError(errno.EACCES, "denied")
        return real(path, *a, **k)

    monkeypatch.setattr(os, api, denied)


@pytest.mark.parametrize("where", ["record_directory", "meta_json"])
def test_r15_18_access_error_on_one_record_is_unreadable_rejected_and_blocks_retention(
        made_records, spy_terminate, spies, monkeypatch, where):
    rec = _clean_record()
    folder = _store_record(made_records, rec)
    child, _c = _register_live_orphan(rec["id"])
    try:
        reg_before = _file().read_bytes()
        folder_s = str(folder)
        if where == "record_directory":
            _deny(monkeypatch, "stat", lambda p: p == folder_s)
        else:
            _deny(monkeypatch, "lstat", lambda p: p == str(folder / "meta.json"))
        failed: list = []
        rejected: set = set()
        assert mod_terminal._register_store(failed, rejected) is False
        assert rec["id"] in rejected, rejected
        assert any(r.get("error", "").startswith("SWEEP_UNREADABLE") and rec["id"] in r.get("record", "")
                   for r in failed), failed

        res = mod_terminal.reconcile_orphans()
        assert {"id": rec["id"], "status": "UNVERIFIABLE", "error": NOT_OWNED} in res["failed"], res
        assert spy_terminate == [] and child.poll() is None, "the orphan of an unreadable record was terminated"
        assert ("ensure", None) not in spies, "retention ran although a record could not be read"
        assert _file().read_bytes() == reg_before
    finally:
        _kill(child)


def test_r15_18_access_error_on_a_record_without_registry_entry_still_blocks_retention(made_records, spies,
                                                                                    monkeypatch):
    rec = _clean_record()
    folder = _store_record(made_records, rec)
    _deny(monkeypatch, "lstat", lambda p: p == str(folder / "meta.json"))
    res = mod_terminal.reconcile_orphans()
    assert any(rec["id"] in json.dumps(r) and "SWEEP_UNREADABLE" in json.dumps(r) for r in res["failed"]), res
    assert ("ensure", None) not in spies


# ============================================================ only an explicit True counts as inspected
@pytest.mark.parametrize("value", [None, 1, "yes", [True], False])
def test_r15_18_registry_pass_result_other_than_true_blocks_retention(spies, monkeypatch, value):
    monkeypatch.setattr(mod_terminal, "_reconcile_registry", lambda *a, **k: value)
    mod_terminal.reconcile_orphans()
    assert ("ensure", None) not in spies


def test_r15_18_registry_pass_result_true_lets_retention_run(spies, monkeypatch):
    monkeypatch.setattr(mod_terminal, "_reconcile_registry", lambda *a, **k: True)
    mod_terminal.reconcile_orphans()
    assert ("ensure", None) in spies


# ============================================================ non-record entries in procs/ are still skipped
def test_r15_18_plain_file_and_file_symlink_in_procs_are_not_records(made_records):
    procs_dir = state_subdir("procs")
    plain = procs_dir / "stray-note.txt"
    plain.write_text("not a record", encoding="utf-8")
    link = procs_dir / "stray-link"
    made = [plain]
    try:
        try:
            os.symlink(plain, link)
            made.append(link)
        except (OSError, NotImplementedError):
            pass  # symlinks need a privilege on Windows: the plain file case still runs
        failed: list = []
        rejected: set = set()
        assert mod_terminal._register_store(failed, rejected) is True, failed
        assert not [r for r in failed if "stray" in json.dumps(r)], failed
        assert not [i for i in rejected if "stray" in str(i)], rejected
    finally:
        for p in made:
            try:
                p.unlink()
            except OSError:
                pass
