"""File System module (and the File Deletion sub-switch).

Reuses the production file tools from ``personal_dc.server`` and chunked binary transfer from
``dc_v2.binary_transfer``; every path is first checked against the owner's scopes (``scope.fs_path``).
Deletion goes to the Recycle Bin (recoverable) and always needs an operator approval.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import shutil
import stat
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .gate import checkpoint, gated
from .scope import existing_dest_classify, fs_path

import personal_dc.server as v1
from dc_v2 import binary_transfer as bt

MAX_SEARCH = 2000
MAX_ARCHIVE_BYTES = 2 * 1024 ** 3
MAX_ARCHIVE_ENTRIES = 20000
UNKNOWN_BIN_TREE_CAP = 1024 ** 3  # 1 GiB: largest tree recycled when the bin capacity is not known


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
    fs_path(path, write=True)
    return v1.write_text_file(path, content, overwrite)


@gated({"filesystem"}, classify=existing_dest_classify("path", flag=None))
def replace_text(path: str, old: str, new: str, expected_replacements: int = 1,
                 approval_id: str | None = None) -> dict[str, Any]:
    """Replace exact text in a UTF-8 file only when the match count equals expected_replacements. Changes an
    existing file, so it needs an operator approval and the File Deletion switch."""
    fs_path(path, write=True)
    return v1.replace_text(path, old, new, expected_replacements)


@gated({"filesystem"})
def create_directory(path: str) -> dict[str, Any]:
    """Create a directory (and parents) inside the owner's scope."""
    fs_path(path, write=True)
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
    p = fs_path(path)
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
    """Find files under ``root`` by glob name pattern and optional text content (files <= 5 MiB)."""
    base = fs_path(root)
    limit = max(1, min(int(max_results), MAX_SEARCH))
    found, scanned = [], 0
    needle = contains.casefold()
    for dirpath, dirnames, filenames in os.walk(base):
        depth = len(Path(dirpath).relative_to(base).parts)
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__")
                       and depth < max_depth]
        for name in filenames:
            scanned += 1
            if scanned % 500 == 0:
                checkpoint()
            if not fnmatch.fnmatch(name.casefold(), name_pattern.casefold()):
                continue
            full = Path(dirpath) / name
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
                return {"root": str(base), "results": found, "truncated": True, "scanned": scanned}
    return {"root": str(base), "results": found, "truncated": False, "scanned": scanned}


_overwrite_classify = existing_dest_classify("destination")


@gated({"filesystem"}, classify=_overwrite_classify, cancellable=True)
def fs_copy(source: str, destination: str, overwrite: bool = False, approval_id: str | None = None) -> dict[str, Any]:
    """Copy a file or directory tree inside the scope. Replacing an existing destination needs an approval."""
    src = fs_path(source)
    dst = fs_path(destination, write=True)
    checkpoint()
    if src.is_dir():
        shutil.copytree(src, dst, dirs_exist_ok=overwrite)
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return {"source": str(src), "destination": str(dst)}


@gated({"filesystem"}, classify=_overwrite_classify)
def fs_move(source: str, destination: str, overwrite: bool = False, approval_id: str | None = None) -> dict[str, Any]:
    """Move or rename a file or directory inside the scope. Replacing an existing destination needs an approval."""
    src = fs_path(source, write=True)
    dst = fs_path(destination, write=True)
    checkpoint()
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() and overwrite and dst.is_file():
        os.replace(src, dst)
    else:
        shutil.move(str(src), str(dst))
    return {"source": str(src), "destination": str(dst)}


@gated({"filesystem"}, classify=existing_dest_classify("zip_path"), cancellable=True)
def fs_archive_create(paths: list[str], zip_path: str, overwrite: bool = False,
                      approval_id: str | None = None) -> dict[str, Any]:
    """Create a ZIP from files/folders inside the scope (deflate). Replacing an existing ZIP needs an approval."""
    target = fs_path(zip_path, write=True)
    if target.exists() and not overwrite:
        raise ValueError("DESTINATION_EXISTS")
    sources = [fs_path(p) for p in paths][:500]
    count = 0
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for src in sources:
            items = [src] if src.is_file() else [p for p in src.rglob("*") if p.is_file()]
            for item in items:
                if count % 200 == 0:
                    checkpoint()
                arc = item.relative_to(src.parent)
                zf.write(item, arc.as_posix())
                count += 1
                if count > MAX_ARCHIVE_ENTRIES:
                    raise ValueError("TOO_MANY_FILES")
    return {"zip_path": str(target), "entries": count, "bytes": target.stat().st_size}


@gated({"filesystem"}, cancellable=True)
def fs_archive_extract(zip_path: str, destination: str) -> dict[str, Any]:
    """Extract a ZIP into a new or empty folder inside the scope. Entries escaping the folder (zip-slip),
    absolute paths, more than 20 000 entries or 2 GiB uncompressed are refused before anything is written."""
    src = fs_path(zip_path)
    dest = fs_path(destination, write=True)
    if dest.exists() and any(dest.iterdir()):
        raise ValueError("DESTINATION_NOT_EMPTY")
    with zipfile.ZipFile(src) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES or sum(i.file_size for i in infos) > MAX_ARCHIVE_BYTES:
            raise ValueError("ARCHIVE_TOO_LARGE")
        root = os.path.normcase(os.path.abspath(dest))
        for info in infos:
            name = info.filename
            target = os.path.normcase(os.path.abspath(os.path.join(dest, name)))
            if name.startswith(("/", "\\")) or ":" in name or not (target == root or target.startswith(root + os.sep)):
                raise ValueError(f"ZIP_SLIP_REFUSED:{name[:120]}")
        dest.mkdir(parents=True, exist_ok=True)
        for i, info in enumerate(infos):
            if i % 200 == 0:
                checkpoint()
            zf.extract(info, dest)
    return {"destination": str(dest), "entries": len(infos)}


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
    if not cap and path.is_dir() and _tree_size(path, UNKNOWN_BIN_TREE_CAP) > UNKNOWN_BIN_TREE_CAP:
        # capacity unknown: a large tree might not fit and would then be deleted permanently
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
    File Deletion switch. Drive roots and the owner's scope roots themselves are refused."""
    p = fs_path(path, write=True)
    if p.parent == p or len(p.parts) <= 2:
        raise ValueError("REFUSED_SHALLOW_PATH")
    if not p.exists():
        raise ValueError("NOT_FOUND")
    refusal = _recycle_available(p)
    if refusal:  # never a permanent delete
        raise ValueError(refusal)
    checkpoint()
    _recycle(p)
    if p.exists():
        return {"status": "FAILED", "path": str(p), "code": "RECYCLE_DID_NOT_REMOVE_PATH", "exists_after": True}
    return {"path": str(p), "deleted_to": "recycle_bin", "exists_after": False}


# ---------------------------------------------------------------- binary transfer (reused)
@gated({"filesystem"})
def binary_upload_begin(path: str, total_bytes: int, sha256: str) -> dict[str, Any]:
    """Start a chunked binary upload (max 1 GiB) to a path in the scope; finish verifies SHA-256."""
    fs_path(path, write=True)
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
    """Verify the SHA-256 and publish the uploaded file."""
    return bt.binary_upload_finish(upload_id)


@gated({"filesystem"})
def binary_upload_abort(upload_id: str) -> dict[str, Any]:
    """Abort an upload and discard its partial data."""
    return bt.binary_upload_abort(upload_id)


@gated({"filesystem"})
def binary_download_chunk(path: str, offset: int = 0, length: int = 65536) -> dict[str, Any]:
    """Read one base64 chunk of a file in the scope."""
    fs_path(path)
    return bt.binary_download_chunk(path, offset, length)


TOOLS = [list_directory, read_text_file, write_text_file, replace_text, create_directory, fs_stat, fs_checksum,
         fs_search, fs_copy, fs_move, fs_archive_create, fs_archive_extract, fs_delete, binary_upload_begin,
         binary_upload_chunk, binary_upload_status, binary_upload_finish, binary_upload_abort,
         binary_download_chunk]
