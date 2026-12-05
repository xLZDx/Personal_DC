"""EXT-06 file system: scope refusal (F2), zip-slip (F4), delete needs approval (F5).

All files live in a per-test temp work folder; nothing real is deleted and no approval is granted.
"""
from __future__ import annotations

import os
import zipfile
from pathlib import Path

import pytest

from pdc_ext import state_root
from pdc_ext.mod_fs import fs_archive_extract, fs_delete, read_text_file
from pdc_ext.scope import fs_path

REFUSAL = (ValueError, PermissionError, Exception)


def _narrow_roots(store, root: Path) -> None:
    store.set_scope("fs_roots", [str(root)], actor="tray")  # narrowing needs no passphrase


# ------------------------------------------------------------------ F2 scope
def test_f2_path_outside_fs_roots_refused(owner_store, workdir):
    _narrow_roots(owner_store, workdir)
    inside = workdir / "ok.txt"
    inside.write_text("x", encoding="utf-8")
    assert fs_path(str(inside)) == inside.resolve()
    with pytest.raises(ValueError) as ei:
        fs_path(str(workdir.parent / "elsewhere.txt"))
    assert "OUTSIDE" in str(ei.value)


def test_f2_default_scope_refuses_system_drive_paths(owner_store):
    win = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "win.ini"
    with pytest.raises(REFUSAL) as ei:
        fs_path(str(win), write=True)  # resolve only: nothing is written
    assert "PROTECTED_WINDOWS_LOCATION" in str(ei.value)


def test_f2_path_in_extension_state_refused(owner_store):
    target = owner_store.state_path
    assert str(target).startswith(str(state_root())) and target.exists()
    with pytest.raises(REFUSAL) as ei:
        fs_path(str(target))
    assert "PROTECTED" in str(ei.value)


def test_f2_owner_record_in_extension_state_refused_via_tool(owner_store):
    target = owner_store.owner_path  # not a credential suffix: only the state-dir deny can refuse it
    assert target.exists()
    with pytest.raises(REFUSAL) as ei:
        read_text_file(str(target))
    assert "PROTECTED" in str(ei.value) or "OUTSIDE" in str(ei.value)


def test_f2_dotdot_escape_refused(owner_store, workdir):
    _narrow_roots(owner_store, workdir)
    with pytest.raises(ValueError):
        fs_path(str(workdir) + "\\..\\escape.txt")


# ------------------------------------------------------------------ F4 zip-slip
def _zip(path: Path, entries: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, text in entries.items():
            zf.writestr(zipfile.ZipInfo(name), text)
    return path


def test_f4_extract_normal_archive(owner_store, workdir):
    z = _zip(workdir / "good.zip", {"a.txt": "A", "sub/b.txt": "B"})
    dest = workdir / "out"
    res = fs_archive_extract(str(z), str(dest))
    assert res["entries"] == 2
    assert (dest / "a.txt").read_text() == "A"
    assert (dest / "sub" / "b.txt").read_text() == "B"


@pytest.mark.parametrize("evil", ["../evil.txt", "..\\evil.txt", "sub/../../evil.txt", "/abs_evil.txt"])
def test_f4_zip_slip_refused_and_nothing_written(owner_store, workdir, evil):
    z = _zip(workdir / "bad.zip", {"first_ok.txt": "fine", evil: "pwned"})
    dest = workdir / "out"
    with pytest.raises(ValueError) as ei:
        fs_archive_extract(str(z), str(dest))
    assert "ZIP_SLIP" in str(ei.value)
    assert not dest.exists()                       # not even the safe first entry was written
    assert not (workdir / "evil.txt").exists()
    assert not (workdir.parent / "evil.txt").exists()
    assert not Path("/abs_evil.txt").exists()


# ------------------------------------------------------------------ F5 delete
def test_f5_delete_needs_approval_and_deletes_nothing(owner_store, workdir):
    victim = workdir / "keep" / "victim.txt"
    victim.parent.mkdir()
    victim.write_text("still here", encoding="utf-8")
    res = fs_delete(str(victim))
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert res["approval_id"].startswith("req-")
    assert victim.read_text(encoding="utf-8") == "still here"


def test_f5_delete_refused_when_file_deletion_off(owner_store, workdir):
    victim = workdir / "keep" / "victim.txt"
    victim.parent.mkdir()
    victim.write_text("x", encoding="utf-8")
    owner_store.set_module("file_deletion", False, actor="tray")
    res = fs_delete(str(victim))
    assert res["status"] == "REFUSED"
    assert res["code"] == "MODULE_DISABLED:file_deletion"
    assert victim.exists()


def test_f5_delete_refused_when_parent_filesystem_off(owner_store, workdir):
    victim = workdir / "keep" / "victim.txt"
    victim.parent.mkdir()
    victim.write_text("x", encoding="utf-8")
    owner_store.set_module("filesystem", False, actor="tray")
    res = fs_delete(str(victim))
    assert res["status"] == "REFUSED"
    assert "filesystem" in res["code"]
    assert victim.exists()


def test_f5_delete_with_unknown_approval_id_deletes_nothing(owner_store, workdir):
    victim = workdir / "keep" / "victim.txt"
    victim.parent.mkdir()
    victim.write_text("x", encoding="utf-8")
    try:
        res = fs_delete(str(victim), approval_id="req-000000000000")
    except Exception as exc:  # noqa: BLE001  (PolicyError APPROVAL_NOT_GRANTED is a refusal)
        res = {"status": "RAISED", "code": str(exc)}
    assert res.get("deleted_to") is None, res
    assert victim.exists()
