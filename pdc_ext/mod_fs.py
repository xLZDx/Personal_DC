"""File System module (and the File Deletion sub-switch).

Reuses the production file tools from ``personal_dc.server`` and chunked binary transfer from
``dc_v2.binary_transfer``; every path is first checked against the owner's scopes (``scope.fs_path``).
Deletion goes to the Recycle Bin (recoverable) and always needs an operator approval.
"""
from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import os
import secrets
import shutil
import stat
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .gate import checkpoint, current_op, gated
from .scope import (NAMESPACE_LOCK, _on_c_drive, copy_file_new, deny_c_delete, entry_ok, existing_dest_classify,
                    fs_path, is_link, lstat_identity, open_verified, _pre_publish, publish, publish_new, read_path,
                    rename_new, scoped_walk, temp_beside, write_bytes_new, write_reservation)

import personal_dc.server as v1
from personal_dc.policy import (AGENT_DIR_COMPONENTS, CREDENTIAL_SUFFIXES, Policy, PolicyError, batch_checks,
                                extension_mediated, moving_folder_entries, refuse_sensitive_read)
from dc_v2 import binary_transfer as bt

MAX_SEARCH = 2000
MAX_ARCHIVE_BYTES = 2 * 1024 ** 3
MAX_ARCHIVE_ENTRIES = 20000
UNKNOWN_BIN_TREE_CAP = 1024 ** 3  # 1 GiB: largest tree recycled when the bin capacity is not known
SEARCH_SKIP = (".git", "node_modules", "__pycache__")
# Inside a repository's .git these hold git's own data, named by hashes, branches and tags.
GIT_DATA_DIRS = ("objects", "refs", "logs")


def _replace_ok(overwrite: bool) -> bool:
    """Replacing existing content is allowed only on the approved destructive path: the classifier saw the
    destination existing and the gate admitted the call as ``destructive`` (approval consumed). A destination
    that appeared after a routine admission is never overwritten (DESTINATION_EXISTS)."""
    op = current_op()
    return bool(overwrite) and op is not None and op.risk == "destructive"


def _inside(child: Path, parent: Path) -> bool:
    try:
        return os.path.commonpath([os.path.normcase(str(child)), os.path.normcase(str(parent))]) == \
            os.path.normcase(str(parent))
    except ValueError:
        return False


@gated({"filesystem"})
def list_directory(path: str, limit: int = 250) -> dict[str, Any]:
    """List a directory inside the owner's file-system scope."""
    fs_path(path)
    return {"entries": v1.list_directory(path, limit)}


@gated({"filesystem"})
def read_text_file(path: str, max_chars: int = 30000) -> dict[str, Any]:
    """Read a UTF-8 text file (max 10 MiB) with a bounded response."""
    fs_path(path)
    return v1.read_text_file(path, max_chars)


@gated({"filesystem"}, classify=existing_dest_classify("path"))
def write_text_file(path: str, content: str, overwrite: bool = False,
                    approval_id: str | None = None) -> dict[str, Any]:
    """Create a text file, or replace one only when overwrite=true (replacing needs an operator approval and
    the File Deletion switch)."""
    p = fs_path(path, write=True)
    replace = _replace_ok(overwrite)
    if os.path.lexists(p) and not (replace and p.is_file() and not is_link(p)):
        raise ValueError("DESTINATION_EXISTS")
    checkpoint()
    # Same bytes as the v1 text write (newline translation), published atomically without overwrite unless
    # the replacement was approved.
    write_bytes_new(p, content.replace("\n", os.linesep).encode("utf-8"), replace=replace)
    return {"ok": True, "path": str(p), "chars": len(content)}


@gated({"filesystem"}, classify=existing_dest_classify("path", flag=None))
def replace_text(path: str, old: str, new: str, expected_replacements: int = 1,
                 approval_id: str | None = None) -> dict[str, Any]:
    """Replace exact text in a UTF-8 file only when the match count equals expected_replacements. Changes an
    existing file, so it needs an operator approval and the File Deletion switch."""
    p = fs_path(path, write=True)
    if not _replace_ok(True):  # the file did not exist at classification: no routine modification
        raise ValueError("NOT_FOUND_AT_ADMISSION")
    deny_c_delete(p)  # open owner mode: an in-place edit destroys the old content
    with write_reservation(p):  # PM-S1-08-R4: held through the in-place modification
        _pre_publish(p)
        with extension_mediated():  # owner scope and approval already decided above
            return v1.replace_text(path, old, new, expected_replacements)


@gated({"filesystem"})
def create_directory(path: str) -> dict[str, Any]:
    """Create a directory (and parents) inside the owner's scope."""
    p = fs_path(path, write=True)
    with write_reservation(p):  # PM-S1-08-R4: held through the creation
        _pre_publish(p)
        with extension_mediated():
            return v1.create_directory(path)


@gated({"filesystem"})
def fs_stat(path: str) -> dict[str, Any]:
    """Metadata: type, size, timestamps (UTC), attributes, read-only flag."""
    p = fs_path(path)
    st = p.stat()
    ts = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")  # noqa: E731
    return {"path": str(p), "type": "directory" if p.is_dir() else "file", "size": st.st_size,
            "modified": ts(st.st_mtime), "created": ts(st.st_ctime), "accessed": ts(st.st_atime),
            "read_only": not bool(st.st_mode & stat.S_IWRITE),
            "attributes": getattr(st, "st_file_attributes", None)}


@gated({"filesystem"}, cancellable=True)
def fs_checksum(path: str, algorithm: str = "sha256") -> dict[str, Any]:
    """Hash a file (sha256, sha1, md5, sha512); works for large files in 1 MiB chunks."""
    if algorithm not in ("sha256", "sha1", "md5", "sha512"):
        raise ValueError("UNSUPPORTED_ALGORITHM")
    p = read_path(path)
    h = hashlib.new(algorithm)
    with open(p, "rb") as fh:
        for i, chunk in enumerate(iter(lambda: fh.read(1 << 20), b"")):
            if i % 64 == 0:
                checkpoint()
            h.update(chunk)
    return {"path": str(p), "algorithm": algorithm, "digest": h.hexdigest(), "size": p.stat().st_size}


@gated({"filesystem"}, cancellable=True)
def fs_search(root: str, name_pattern: str = "*", contains: str = "", max_results: int = 200,
              max_depth: int = 8) -> dict[str, Any]:
    """Find files under ``root`` by glob name pattern and optional text content (files <= 5 MiB). Every
    folder and file is checked with the owner's scope and the secret/credential denylist; links (symlinks,
    junctions, any reparse point) are never followed. ``skipped`` counts refused entries."""
    base = read_path(root)
    limit = max(1, min(int(max_results), MAX_SEARCH))
    found, scanned, skipped = [], 0, 0
    needle = contains.casefold()
    for _dir, files, refused in scoped_walk(base, max_depth=int(max_depth), skip_names=SEARCH_SKIP,
                                            read=True):
        skipped += refused
        checkpoint()
        for full in files:
            scanned += 1
            if scanned % 500 == 0:
                checkpoint()
            if not fnmatch.fnmatch(full.name.casefold(), name_pattern.casefold()):
                continue
            if needle:
                try:
                    if full.stat().st_size > 5 * 1024 * 1024:
                        continue
                    if needle not in full.read_text(encoding="utf-8", errors="ignore").casefold():
                        continue
                except OSError:
                    continue
            found.append(str(full))
            if len(found) >= limit:
                return {"root": str(base), "results": found, "truncated": True, "scanned": scanned,
                        "skipped": skipped}
    return {"root": str(base), "results": found, "truncated": False, "scanned": scanned, "skipped": skipped}


_overwrite_classify = existing_dest_classify("destination")


@gated({"filesystem"}, classify=_overwrite_classify, cancellable=True)
def fs_copy(source: str, destination: str, overwrite: bool = False, approval_id: str | None = None) -> dict[str, Any]:
    """Copy a file or directory tree inside the scope. Replacing an existing destination needs an approval.
    A tree copy checks every source entry (scope, secret denylist, no links) and every destination entry
    (write scope); refused source entries are skipped and counted in ``skipped``."""
    with NAMESPACE_LOCK:
        src = read_path(source)
        dst = fs_path(destination, write=True)
        with write_reservation(dst):  # PM-S1-08-R4: parent creation, temp files and publication
            replace = _replace_ok(overwrite)
            if os.path.lexists(dst) and (not replace or is_link(dst)):
                raise ValueError("DESTINATION_EXISTS")
            checkpoint()
            if src.is_dir():
                if _inside(dst, src):
                    raise ValueError("DESTINATION_INSIDE_SOURCE")
                skipped = _copy_tree(src, dst, replace)
                return {"source": str(src), "destination": str(dst), "skipped": skipped}
            if replace and not dst.is_file():
                raise ValueError("DESTINATION_IS_NOT_A_FILE")
            ident = lstat_identity(src)
            fs_path(source)  # validated after the identity snapshot: the opened file is the validated one
            dst.parent.mkdir(parents=True, exist_ok=True)
            copy_file_new(src, dst, replace=replace, checkpoint=checkpoint, src_identity=ident)
            return {"source": str(src), "destination": str(dst)}


def _copy_tree(src: Path, dst: Path, replace: bool) -> int:
    """Walk ``src`` without following links; create each folder exclusively (or reuse it only on the
    approved replace path) and publish each file without overwrite unless ``replace``."""
    skipped = 0
    if replace:
        deny_c_delete(dst)  # open owner mode: refuse a replacing tree copy onto C: before any file is copied
    dst.parent.mkdir(parents=True, exist_ok=True)
    identities: dict[Path, os.stat_result] = {}
    for directory, files, refused in scoped_walk(src, identities=identities, read=True):
        skipped += refused
        checkpoint()
        target_dir = dst / directory.relative_to(src)
        fs_path(str(target_dir), write=True)
        try:
            os.mkdir(target_dir)
        except FileExistsError:
            if not replace or is_link(target_dir) or not target_dir.is_dir():
                raise ValueError(f"DESTINATION_EXISTS:{target_dir}") from None
        for item in files:
            target = fs_path(str(target_dir / item.name), write=True)
            if is_link(target):
                raise ValueError(f"DESTINATION_IS_LINK:{target}")
            copy_file_new(item, target, replace=replace and os.path.lexists(target), checkpoint=checkpoint,
                          src_identity=identities.pop(item))
    return skipped


@gated({"filesystem"}, classify=_overwrite_classify)
def fs_move(source: str, destination: str, overwrite: bool = False, approval_id: str | None = None) -> dict[str, Any]:
    """Move or rename a file or directory inside the scope. Replacing an existing destination needs an approval.
    A directory is moved only when every entry inside it passes the write policy (no protected entry, no link
    or reparse point anywhere in the tree), else MOVE_REFUSED_PROTECTED_OR_LINK. Every resulting destination
    path must pass the write policy too, and a secret file may not move to a name or place where it is readable."""
    with NAMESPACE_LOCK:
        src = fs_path(source, write=True)
        dst = fs_path(destination, write=True)
        with write_reservation(src, dst):  # PM-S1-08-R4: held from the checks through the move
            replace = _replace_ok(overwrite)
            if replace:
                deny_c_delete(dst)  # open owner mode: replacing a file on C: destroys it
            if not _on_c_drive(dst):
                deny_c_delete(src)  # open owner mode: a move that leaves C: removes the data from C:
            checkpoint()
            _check_moved(src, dst)
            if src.is_dir() and not is_link(src):
                # PM-S1-03-R2: a directory move carries every descendant; refuse when the walk skipped anything.
                with moving_folder_entries():
                    for directory, files, refused in scoped_walk(src, write=True):
                        checkpoint()
                        if refused:
                            raise ValueError("MOVE_REFUSED_PROTECTED_OR_LINK")
                        for item in (directory, *files):
                            _check_moved(item, dst / item.relative_to(src))
            dst.parent.mkdir(parents=True, exist_ok=True)
            if os.path.lexists(dst):
                if not replace:
                    raise ValueError("DESTINATION_EXISTS")
                if is_link(dst) or not dst.is_file() or src.is_dir():
                    raise ValueError("REPLACE_ONLY_FILE_WITH_FILE")
                _pre_publish(src, dst)
                os.replace(src, dst)  # approved replacement
                return {"source": str(src), "destination": str(dst)}
            try:
                _pre_publish(src, dst)
                os.rename(src, dst)  # Windows: fails when the destination exists, so never overwrites
            except FileExistsError:
                raise ValueError("DESTINATION_EXISTS") from None
            except OSError as exc:
                if getattr(exc, "winerror", None) != 17:  # ERROR_NOT_SAME_DEVICE
                    raise
                if src.is_dir():
                    raise ValueError("CROSS_VOLUME_DIRECTORY_MOVE_REFUSED") from None
                copy_file_new(src, dst, checkpoint=checkpoint, src_identity=lstat_identity(src))
                os.unlink(src)
            return {"source": str(src), "destination": str(dst)}


def _check_moved(source: Path, target: Path) -> None:
    """One entry of a move: the path it ends up at must be writable, and a file that may not be read where it
    is may not become readable there (a rename or a new folder would otherwise declassify it)."""
    fs_path(str(target), write=True)
    try:
        refuse_sensitive_read(source)
    except PolicyError as exc:
        try:
            refuse_sensitive_read(target)
        except PolicyError:
            return
        raise PolicyError(f"{exc}: {source}") from None


def _protected_in_git(policy: Policy, name: str) -> bool:
    """A secret file, credential folder or agent settings folder by name, found inside a ``.git``."""
    return (policy.is_protected_name(name) or Path(name).suffix in CREDENTIAL_SUFFIXES
            or name in AGENT_DIR_COMPONENTS or name in policy.protected_components - {".git"})


def _is_git_dir(directory: Path) -> bool:
    """``.git`` itself or a submodule folder directly in ``.git/modules``: the places of git's data folders."""
    names = [part.casefold() for part in directory.parts[-3:]]
    return names[-1:] == [".git"] or names[:2] == [".git", "modules"]


@batch_checks()
def _refuse_protected_below(root: Path) -> None:
    """Before a folder is deleted: no entry below it may be protected. A link is judged by its own name (the
    link is removed, not what it points to) and never followed. An unreadable folder cannot be verified.
    A ``.git`` below the folder does not block (a repository stays deletable); inside it only the names are
    checked, outside git's own data folders (no hard-link walk: removing a name leaves the other names)."""
    policy = Policy()
    refused: list[str] = []
    stack = [(root, False)]
    while stack and len(refused) < 10:
        directory, in_git = stack.pop()
        checkpoint()
        try:
            with os.scandir(directory) as it:
                entries = list(it)
        except OSError:
            refused.append(str(directory))
            continue
        for entry in entries:
            child = Path(entry.path)
            name = entry.name.casefold()
            try:
                if in_git or name == ".git":
                    policy.refuse_protected_location(child)  # a credential store may be relocated into .git
                    if in_git and (_protected_in_git(policy, name)
                                   or (name.endswith(".env") and not entry.is_dir(follow_symlinks=False))):
                        refused.append(str(child))
                    elif not is_link(child) and entry.is_dir(follow_symlinks=False)                             and not (name in GIT_DATA_DIRS and _is_git_dir(directory)):
                        stack.append((child, True))
                    continue
                if is_link(child):
                    policy.refuse_protected(child, write=True, requested=child)
                    continue
                fs_path(str(child), write=True)
                if entry.is_dir(follow_symlinks=False):
                    stack.append((child, False))
            except (ValueError, PermissionError, OSError):
                refused.append(str(child))
    if refused:
        raise ValueError("DELETE_REFUSED_PROTECTED_BELOW:" + "; ".join(refused[:10]))


@gated({"filesystem"}, classify=existing_dest_classify("zip_path"), cancellable=True)
def fs_archive_create(paths: list[str], zip_path: str, overwrite: bool = False,
                      approval_id: str | None = None) -> dict[str, Any]:
    """Create a ZIP from files/folders inside the scope (deflate). Replacing an existing ZIP needs an approval.
    Folder contents are checked entry by entry (scope, secret denylist, no links); refused entries are
    skipped and counted in ``skipped``. The ZIP is published atomically and never overwrites unless approved."""
    with NAMESPACE_LOCK:
        target = fs_path(zip_path, write=True)
        with write_reservation(target):  # PM-S1-08-R4: temp ZIP and publication
            replace = _replace_ok(overwrite)
            if os.path.lexists(target) and (not replace or is_link(target) or not target.is_file()):
                raise ValueError("DESTINATION_EXISTS")
            sources = [read_path(p) for p in paths][:500]
            count, skipped = 0, 0
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp, fh = temp_beside(target)
            try:
                with fh, zipfile.ZipFile(fh, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for src in sources:
                        identities: dict[Path, os.stat_result] = {}
                        if src.is_file():
                            identities[src] = lstat_identity(src)
                            fs_path(str(src))  # validated after the identity snapshot
                            walk = [(src.parent, [src], 0)]
                        else:
                            walk = scoped_walk(src, identities=identities, read=True)
                        for _dir, files, refused in walk:
                            skipped += refused
                            for item in files:
                                ident = identities.pop(item)
                                if item == tmp:
                                    continue
                                if count % 200 == 0:
                                    checkpoint()
                                _zip_add(zf, item, item.relative_to(src.parent).as_posix(), ident)
                                count += 1
                                if count > MAX_ARCHIVE_ENTRIES:
                                    raise ValueError("TOO_MANY_FILES")
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                raise
            publish(tmp, target, replace=replace)
            return {"zip_path": str(target), "entries": count, "skipped": skipped, "bytes": target.stat().st_size}


def _zip_add(zf: zipfile.ZipFile, item: Path, arcname: str, ident: os.stat_result) -> None:
    """Add one walked file from a handle proven to be the validated file (``open_verified``); the entry
    metadata comes from that handle, never from a second lookup by name."""
    with open_verified(item, ident) as inp:
        st = os.fstat(inp.fileno())
        date_time = time.localtime(max(st.st_mtime, 315619200))[:6]  # ZIP dates start in 1980 (+1 day: any timezone)
        info = zipfile.ZipInfo(arcname, date_time=date_time)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = (st.st_mode & 0xFFFF) << 16
        with zf.open(info, "w", force_zip64=st.st_size > 0x7FFFFFFF) as out:
            for block in iter(lambda: inp.read(1 << 20), b""):
                out.write(block)


@gated({"filesystem"}, cancellable=True)
def fs_archive_extract(zip_path: str, destination: str) -> dict[str, Any]:
    """Extract a ZIP into a new or empty folder inside the scope. Entries escaping the folder (zip-slip),
    absolute paths, more than 20 000 entries or 2 GiB uncompressed are refused before anything is written.
    PM-S1-10-R2: the archive is extracted into a fresh staging folder and published with no-replace renames,
    so nothing that appears at the destination meanwhile is ever overwritten (DESTINATION_EXISTS)."""
    with NAMESPACE_LOCK:
        src = read_path(zip_path)
        dest = fs_path(destination, write=True)
        with write_reservation(dest):  # PM-S1-08-R4: staging (beside or inside dest) and publication
            existed = os.path.lexists(dest)
            if existed and (is_link(dest) or not dest.is_dir()):
                raise ValueError("DESTINATION_EXISTS")
            if existed and any(dest.iterdir()):
                raise ValueError("DESTINATION_NOT_EMPTY")
            with zipfile.ZipFile(src) as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ARCHIVE_ENTRIES or sum(i.file_size for i in infos) > MAX_ARCHIVE_BYTES:
                    raise ValueError("ARCHIVE_TOO_LARGE")
                plan = _zip_plan(infos, dest)
                # A new destination is staged beside it (published by one directory rename); an existing empty
                # destination gets the staging folder inside it (its parent may lie outside the owner's scope).
                staging = _make_staging(dest if existed else dest.parent)
                try:
                    for i, (info, parts) in enumerate(plan):
                        if i % 200 == 0:
                            checkpoint()
                        _zip_write(zf, info, parts, staging)
                    checkpoint()
                    if existed:
                        _publish_entries(staging, dest)
                    else:
                        rename_new(staging, dest)
                except BaseException:
                    _discard_staging(staging)
                    raise
            return {"destination": str(dest), "entries": len(infos)}


def _zip_plan(infos: list[zipfile.ZipInfo], final_root: Path) -> list[tuple[zipfile.ZipInfo, tuple[str, ...]]]:
    """PM-S1-03-R3: validate every member name ourselves (``ZipFile.extract`` sanitizes names on its own, so
    the validated and the written path could differ). Returns (info, components); any bad member refuses the
    whole archive."""
    seen: set[tuple[str, ...]] = set()
    plan: list[tuple[zipfile.ZipInfo, tuple[str, ...]]] = []
    for info in infos:
        name = info.filename
        bad = (not name or "\\" in name or "\x00" in name or ":" in name or name.startswith("/"))
        parts = tuple(name[:-1].split("/") if name.endswith("/") else name.split("/")) if not bad else ()
        if bad or not parts or any(c in ("", ".", "..") or c != c.rstrip(" .") for c in parts):
            raise ValueError(f"ZIP_SLIP_REFUSED:{name[:120]}")
        if stat.S_ISLNK((info.external_attr >> 16) & 0xFFFF):
            raise ValueError(f"ARCHIVE_ENTRY_REFUSED:{name[:120]}")
        key = tuple(c.casefold() for c in parts)
        if key in seen:
            raise ValueError(f"ARCHIVE_DUPLICATE_ENTRY:{name[:120]}")
        seen.add(key)
        if not entry_ok(final_root.joinpath(*parts), write=True):
            # protected names (.env, keys, .ssh ...), protected code or state: refused before any write
            raise ValueError(f"ARCHIVE_ENTRY_REFUSED:{name[:120]}")
        plan.append((info, parts))
    return plan


def _zip_write(zf: zipfile.ZipFile, info: zipfile.ZipInfo, parts: tuple[str, ...], staging: Path) -> None:
    """Write one validated member into the staging folder: exclusive create, streamed, size-bounded."""
    target = staging.joinpath(*parts)
    root = os.path.normcase(os.path.abspath(staging))
    if not os.path.normcase(os.path.abspath(target)).startswith(root + os.sep):
        raise ValueError(f"ZIP_SLIP_REFUSED:{info.filename[:120]}")
    if info.is_dir():
        os.makedirs(target, exist_ok=True)
        return
    os.makedirs(target.parent, exist_ok=True)
    written = 0
    with zf.open(info) as src, open(target, "xb") as out:
        for block in iter(lambda: src.read(1 << 20), b""):
            written += len(block)
            if written > info.file_size:
                raise ValueError("ARCHIVE_TOO_LARGE")
            out.write(block)


def _make_staging(parent: Path) -> Path:
    """A fresh, exclusively created staging folder in ``parent`` (checked against the write scope)."""
    parent.mkdir(parents=True, exist_ok=True)
    for _ in range(8):
        staging = parent / f".pdcext-{secrets.token_hex(6)}.extract"
        fs_path(str(staging), write=True)
        try:
            os.mkdir(staging)
        except FileExistsError:
            continue
        return staging
    raise OSError("TEMP_NAME_COLLISION")


def _publish_entries(staging: Path, dest: Path) -> None:
    """Move each top-level staged entry into ``dest`` with a no-replace rename; on any failure the entries
    already published are moved back into the staging folder (the caller then discards it)."""
    done: list[str] = []
    try:
        for name in sorted(os.listdir(staging)):
            rename_new(staging / name, dest / name)
            done.append(name)
        os.rmdir(staging)
    except BaseException:
        for name in reversed(done):
            with contextlib.suppress(OSError, ValueError):
                rename_new(dest / name, staging / name, recheck=False)
        raise


def _discard_staging(staging: Path) -> None:
    """Remove our own staging folder (never a link; created exclusively by ``_make_staging``)."""
    if os.path.lexists(staging) and not is_link(staging):
        shutil.rmtree(staging, ignore_errors=True)


def _tree_size(path: Path, cap: int) -> int:
    if path.is_file():
        return path.stat().st_size
    total = 0
    for dirpath, _, filenames in os.walk(path):
        for name in filenames:
            try:
                total += (Path(dirpath) / name).stat().st_size
            except OSError:
                continue
            if total > cap:
                return total
    return total


def _recycle_available(path: Path) -> str | None:
    """Return a refusal code when the Recycle Bin would not keep ``path`` (SHFileOperation then deletes
    permanently even with FOF_ALLOWUNDO), else None."""
    import ctypes
    import winreg
    from ctypes import wintypes

    drive = os.path.splitdrive(str(path))[0]
    if not drive or drive.startswith(("\\\\", "//")) or not drive.endswith(":"):
        return "RECYCLE_BIN_UNAVAILABLE:NOT_A_LOCAL_DRIVE"
    root = drive + "\\"
    if ctypes.windll.kernel32.GetDriveTypeW(root) != 3:  # DRIVE_FIXED
        return "RECYCLE_BIN_UNAVAILABLE:DRIVE_TYPE"

    class SHQUERYRBINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("i64Size", ctypes.c_longlong), ("i64NumItems", ctypes.c_longlong)]

    policy = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(hive, policy) as k:
                if int(winreg.QueryValueEx(k, "NoRecycleFiles")[0]) == 1:
                    return "RECYCLE_BIN_UNAVAILABLE:POLICY_NO_RECYCLE_FILES"
        except (OSError, ValueError, TypeError):
            pass

    info = SHQUERYRBINFO(cbSize=ctypes.sizeof(SHQUERYRBINFO))
    if ctypes.windll.shell32.SHQueryRecycleBinW(root, ctypes.byref(info)) != 0:
        return "RECYCLE_BIN_UNAVAILABLE:NO_BIN"
    buf = ctypes.create_unicode_buffer(64)
    if not ctypes.windll.kernel32.GetVolumeNameForVolumeMountPointW(root, buf, 64):
        return "RECYCLE_BIN_UNAVAILABLE:VOLUME"
    guid = buf.value.rstrip("\\").rsplit("\\", 1)[-1].replace("Volume", "", 1)
    key = r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume" + "\\" + guid
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
            try:
                if int(winreg.QueryValueEx(k, "NukeOnDelete")[0]) == 1:
                    return "RECYCLE_BIN_UNAVAILABLE:NUKE_ON_DELETE"
            except OSError:
                pass
            try:
                cap = int(winreg.QueryValueEx(k, "MaxCapacity")[0]) * 1024 * 1024
            except OSError:
                cap = 0
    except OSError:
        cap = 0  # no per-volume settings: Windows defaults (recycle on, capacity unknown)
    if cap and _tree_size(path, cap) > cap:
        return "RECYCLE_BIN_UNAVAILABLE:LARGER_THAN_BIN"
    if not cap and _tree_size(path, UNKNOWN_BIN_TREE_CAP) > UNKNOWN_BIN_TREE_CAP:
        # capacity unknown: a large file or tree might not fit and would then be deleted permanently
        return "RECYCLE_BIN_UNAVAILABLE:TREE_TOO_LARGE_FOR_UNKNOWN_BIN"
    return None


def _recycle(path: Path) -> None:
    from win32com.shell import shell, shellcon  # pywin32

    flags = shellcon.FOF_ALLOWUNDO | shellcon.FOF_NOCONFIRMATION | shellcon.FOF_SILENT | shellcon.FOF_NOERRORUI
    code, aborted = shell.SHFileOperation((0, shellcon.FO_DELETE, str(path), None, flags, None, None))
    if code != 0 or aborted:
        raise OSError(f"RECYCLE_FAILED:{code}")


@gated({"filesystem", "file_deletion"}, risk="destructive")
def fs_delete(path: str, approval_id: str | None = None) -> dict[str, Any]:
    """Move a file or folder inside the scope to the Recycle Bin. Always needs an operator approval and the
    File Deletion switch. Drive roots and the owner's scope roots themselves are refused, and so is a folder
    with anything protected below it, whatever was approved."""
    with NAMESPACE_LOCK:
        p = fs_path(path, write=True)
        deny_c_delete(p)  # open owner mode: no deletion on drive C: (allowed on D:)
        if p.parent == p or len(p.parts) <= 2:
            raise ValueError("REFUSED_SHALLOW_PATH")
        if not p.exists():
            raise ValueError("NOT_FOUND")
        if p.is_dir() and not is_link(p):
            _refuse_protected_below(p)
        refusal = _recycle_available(p)
        if refusal:  # never a permanent delete
            raise ValueError(refusal)
        with write_reservation(p):  # PM-S1-08-R4: held through the actual removal
            _pre_publish(p)
            _recycle(p)
            if p.exists():
                return {"status": "FAILED", "path": str(p), "code": "RECYCLE_DID_NOT_REMOVE_PATH",
                        "exists_after": True}
            return {"path": str(p), "deleted_to": "recycle_bin", "exists_after": False}


# ---------------------------------------------------------------- binary transfer (reused)
@gated({"filesystem"})
def binary_upload_begin(path: str, total_bytes: int, sha256: str) -> dict[str, Any]:
    """Start a chunked binary upload (max 1 GiB) to a path in the scope; finish verifies SHA-256."""
    fs_path(path, write=True)
    with extension_mediated():
        return bt.binary_upload_begin(path, total_bytes, sha256)


@gated({"filesystem"})
def binary_upload_chunk(upload_id: str, offset: int, data_base64: str) -> dict[str, Any]:
    """Send one base64 chunk (max 64 KiB decoded) at the given offset."""
    return bt.binary_upload_chunk(upload_id, offset, data_base64)


@gated({"filesystem"})
def binary_upload_status(upload_id: str) -> dict[str, Any]:
    """Bytes received so far (resume support)."""
    return bt.binary_upload_status(upload_id)


@gated({"filesystem"})
def binary_upload_finish(upload_id: str) -> dict[str, Any]:
    """Verify the SHA-256 and publish the uploaded file. The destination is checked again against the
    owner's current scope (it may have been narrowed since begin); publication never overwrites.
    PM-S1-06-R4: the legacy finish (long copy + hash) writes a PRIVATE temp name beside the destination; the
    verified temp is then published with ``publish_new`` (checkpoint + scope + busy re-check under the write
    reservation), so the final rename always follows a fresh extension check.
    PM-S1-08-R5: a refusal after the legacy finish completed (CHANGED_AFTER_VERIFICATION, DESTINATION_EXISTS,
    scope or busy refusal at publication) CONSUMES the upload: the legacy call already removed its metadata and
    data, so the client must upload again from the beginning."""
    dest = bt.binary_upload_status(upload_id)["path"]
    final = fs_path(dest, write=True)
    if is_link(dest):
        raise ValueError("DESTINATION_IS_LINK")
    if os.path.lexists(final):
        raise FileExistsError("TARGET_EXISTS_NO_OVERWRITE")
    checkpoint()
    # The legacy finish takes the destination from the upload metadata and allows only listed extensions, so
    # the temp name keeps the real extension last: ``.<stem>.<hex>.pdc-bin<ext>``.
    tmp = final.with_name(f".{final.stem}.{secrets.token_hex(6)}.pdc-bin{final.suffix}")
    fs_path(str(tmp), write=True)
    meta, _part = bt._paths(upload_id)
    # PM-S1-08-R5 / PM-S1-06-R5: ONE reservation on the destination and the staging name from BEFORE the legacy
    # finish creates and writes the temp, through verification, publication and cleanup. No execution can start
    # and no other mediated writer can touch the staging object meanwhile.
    with write_reservation(final, tmp):
        with bt._LOCK:  # same lock the legacy finish takes: the metadata swap cannot interleave with a chunk/abort
            data = bt._load_meta(meta)
            if data.get("published") or data["dest"] != dest:
                raise ValueError("UPLOAD_STATE_CHANGED")
            declared = data.get("sha256")
            bt.atomic_write_json(meta, {**data, "dest": str(tmp)})
            try:
                with extension_mediated():
                    res = bt.binary_upload_finish(upload_id)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                with contextlib.suppress(OSError, ValueError):  # keep the upload resumable towards the real name
                    if meta.is_file():
                        bt.atomic_write_json(meta, {**bt._load_meta(meta), "dest": dest})
                raise
            if meta.is_file():  # legacy cleanup failed: never leave metadata that points at the temp name
                bt._cleanup(meta, _part)
        try:
            # Bind the verified bytes to the published file: re-open the staged temp by identity, re-hash it and
            # compare with the digest and size the legacy call verified (or, lacking one, the declared digest).
            want = res.get("sha256") or declared
            want_size = res.get("bytes")
            st = lstat_identity(tmp)
            digest = hashlib.sha256()
            with open_verified(tmp, st) as fh:
                size = 0
                for block in iter(lambda: fh.read(1 << 20), b""):
                    digest.update(block)
                    size += len(block)
                if os.fstat(fh.fileno()).st_size != size:
                    raise ValueError("CHANGED_AFTER_VERIFICATION")
            if (not want or digest.hexdigest() != want or size != st.st_size
                    or (want_size is not None and size != want_size)):
                raise ValueError("CHANGED_AFTER_VERIFICATION")
            publish_new(tmp, final)  # re-entrant: checkpoint/scope/busy re-check; unlinks tmp
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    return {**res, "path": str(final)}


@gated({"filesystem"})
def binary_upload_abort(upload_id: str) -> dict[str, Any]:
    """Abort an upload and discard its partial data."""
    return bt.binary_upload_abort(upload_id)


@gated({"filesystem"})
def binary_download_chunk(path: str, offset: int = 0, length: int = 65536,
                          expected_sha256: str = "") -> dict[str, Any]:
    """Read one base64 chunk of a file in the scope. Pass the first chunk's sha256 as ``expected_sha256`` on
    every later chunk: the call fails when the file changed in between."""
    fs_path(path)
    return bt.binary_download_chunk(path, offset, length, expected_sha256)


TOOLS = [list_directory, read_text_file, write_text_file, replace_text, create_directory, fs_stat, fs_checksum,
         fs_search, fs_copy, fs_move, fs_archive_create, fs_archive_extract, fs_delete, binary_upload_begin,
         binary_upload_chunk, binary_upload_status, binary_upload_finish, binary_upload_abort,
         binary_download_chunk]
