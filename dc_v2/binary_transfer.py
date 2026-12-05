"""Bounded, integrity-checked binary upload/download for the trusted personal v2 MCP.

Data travels in base64 chunks; only final SHA256-verified bytes are committed.
No extraction, execution, deletion, external URLs or arbitrary target paths.

Hardening (v2.1): every path goes through the reparse-point aware
``winops.common.safe_path`` (junction/symlink/mount-point components are refused),
publication is an atomic same-directory rename that can never overwrite, stale
uploads expire, uploads are resumable (``binary_upload_status``), and every
operation lands in the hash-chained audit log.
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO, Iterator

from mcp.types import ToolAnnotations
from personal_dc.policy import PolicyError, check_file_destination, refuse_sensitive_read

from .winops.common import audit as chain_audit
from .winops.common import atomic_write_json, limit, read_json, safe_path, state_subdir, threaded

_WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                         idempotentHint=False, openWorldHint=False)
_READ = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
_LOCK = threading.RLock()
_MAX_SIZE = 1024 * 1024 * 1024
_MIN_FREE_AFTER_UPLOAD = 256 * 1024 * 1024
_MAX_CHUNK = 64 * 1024
_MAX_DOWNLOAD_CHUNK = 192 * 1024
_MAX_OPEN_UPLOADS = 16
_UPLOAD_TTL_S = 24 * 3600
_EXTRA_ROOTS = ["D:/Downloads"]
_ALLOWED_EXT = {".zip", ".pdf", ".png", ".jpg", ".jpeg", ".webp", ".txt", ".md",
                ".json", ".csv", ".xlsx", ".docx", ".pptx", ".mp4", ".bin"}
_HEX = re.compile(r"^[a-f0-9]{64}$")
_ID = re.compile(r"^[a-f0-9]{32}$")
_HASH_CACHE: dict[tuple[Any, ...], tuple[str, tuple[bytes, ...]]] = {}
_HASH_BLOCK = 256 * 1024


def _root() -> Path:
    path = state_subdir("run") / "uploads"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _audit(action: str, status: str, **details: Any) -> None:
    chain_audit(action, status, **details)


def _target(path: str) -> Path:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise PolicyError("INVALID_TARGET")
    safe = safe_path(path, write=True, extra_roots=_EXTRA_ROOTS)
    check_file_destination(safe)
    if safe.suffix.lower() not in _ALLOWED_EXT:
        raise PolicyError("BINARY_EXTENSION_NOT_ALLOWED")
    return safe


def _paths(upload_id: str) -> tuple[Path, Path]:
    if not _ID.fullmatch(upload_id):
        raise PolicyError("INVALID_UPLOAD_ID")
    root = _root()
    return root / (upload_id + ".json"), root / (upload_id + ".part")


def _load_meta(meta: Path) -> dict[str, Any]:
    data = read_json(meta)
    if not isinstance(data, dict) or not {"dest", "size", "sha256", "written"} <= set(data):
        raise PolicyError("UPLOAD_NOT_FOUND")
    return data


def _purge_stale() -> None:
    now = time.time()
    root = _root()
    for meta in root.glob("*.json"):
        try:
            if now - meta.stat().st_mtime > _UPLOAD_TTL_S:
                meta.with_suffix(".part").unlink(missing_ok=True)
                meta.unlink(missing_ok=True)
        except OSError:
            continue
    for part in root.glob("*.part"):      # orphan staging file whose metadata is gone
        try:
            if not part.with_suffix(".json").exists() and now - part.stat().st_mtime > 3600:
                part.unlink(missing_ok=True)
        except OSError:
            continue


def _shares_staging_volume(dest: Path) -> bool:
    """True when the destination lies on the staging volume. An undeterminable volume counts as shared."""
    probe = dest.parent
    while not os.path.exists(probe) and probe != probe.parent:
        probe = probe.parent
    try:
        return os.stat(probe).st_dev == os.stat(_root()).st_dev
    except OSError:
        return True


def binary_upload_begin(path: str, total_bytes: int, sha256: str) -> dict[str, Any]:
    """Begin a bounded private file transfer; no data is published yet.

    Supports an inert .zip/.pdf/image or office file. Maximum 1 GiB.
    Use binary_upload_chunk and binary_upload_finish to complete.
    """
    dest = _target(path)
    if not isinstance(total_bytes, int) or type(total_bytes) is bool or not (1 <= total_bytes <= _MAX_SIZE):
        raise PolicyError("INVALID_UPLOAD_SIZE")
    if not isinstance(sha256, str) or not _HEX.fullmatch(sha256):
        raise PolicyError("INVALID_SHA256")
    with _LOCK:
        if dest.exists():
            raise FileExistsError("TARGET_EXISTS_NO_OVERWRITE")
        _purge_stale()
        open_uploads = list(_root().glob("*.json"))
        if len(open_uploads) >= _MAX_OPEN_UPLOADS:
            raise PolicyError("TOO_MANY_OPEN_UPLOADS")
        # Reserve capacity for this and existing incomplete uploads in the staging volume.
        # This is advisory against concurrent non-DC disk writes; every chunk still checks free space.
        # finish() copies the staged bytes beside the destination while the staging file still exists. Finishes
        # are serialized, so on a shared volume the largest such copy is the extra peak.
        pending = 0
        copy_peak = total_bytes if _shares_staging_volume(dest) else 0
        for existing in open_uploads:
            try:
                item = _load_meta(existing)
                pending += max(0, int(item["size"]) - int(item["written"]))
                if _shares_staging_volume(Path(item["dest"])):
                    copy_peak = max(copy_peak, int(item["size"]))
            except (OSError, ValueError, TypeError, PolicyError):
                raise PolicyError("UPLOAD_METADATA_INVALID:" + existing.stem) from None
        if shutil.disk_usage(_root()).free - pending - total_bytes - copy_peak < _MIN_FREE_AFTER_UPLOAD:
            raise PolicyError("INSUFFICIENT_STAGING_SPACE")
        uid = secrets.token_hex(16)
        meta, part = _paths(uid)
        payload = {"dest": str(dest), "size": total_bytes, "sha256": sha256, "written": 0}
        with part.open("xb"):
            pass
        atomic_write_json(meta, payload)
        _audit("binary.begin", "OK", path=str(dest), size=total_bytes)
        return {"upload_id": uid, "max_chunk_bytes": _MAX_CHUNK,
                "remaining_bytes": total_bytes}


def binary_upload_chunk(upload_id: str, offset: int, data_base64: str) -> dict[str, Any]:
    """Append one base64 chunk, at most 64 KiB, with strict sequential offset."""
    if not isinstance(data_base64, str) or len(data_base64) > 88000:
        raise PolicyError("CHUNK_TOO_LARGE")
    try:
        chunk = base64.b64decode(data_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PolicyError("INVALID_BASE64") from exc
    if not chunk or len(chunk) > _MAX_CHUNK:
        raise PolicyError("INVALID_CHUNK_SIZE")
    with _LOCK:
        meta, part = _paths(upload_id)
        data = _load_meta(meta)
        current = part.stat().st_size
        if type(offset) is not int or offset != current or offset != data["written"]:
            raise PolicyError("UPLOAD_OFFSET_MISMATCH")
        if current + len(chunk) > data["size"]:
            raise PolicyError("UPLOAD_SIZE_OVERFLOW")
        if shutil.disk_usage(_root()).free - len(chunk) < _MIN_FREE_AFTER_UPLOAD:
            raise PolicyError("INSUFFICIENT_STAGING_SPACE")
        with part.open("ab") as f:
            f.write(chunk)
            f.flush()
            os.fsync(f.fileno())
        data["written"] = current + len(chunk)
        atomic_write_json(meta, data)
        return {"upload_id": upload_id, "received_bytes": data["written"],
                "remaining_bytes": data["size"] - data["written"]}


def binary_upload_status(upload_id: str) -> dict[str, Any]:
    """Resume helper: how many verified-sequential bytes the server holds and the next offset to send."""
    with _LOCK:
        meta, part = _paths(upload_id)
        if not meta.is_file():
            raise PolicyError("UPLOAD_NOT_FOUND")
        data = _load_meta(meta)
        size_on_disk = part.stat().st_size if part.exists() else 0
        if size_on_disk != data["written"]:
            # A crash between the chunk write and the metadata update: trust the bytes on disk.
            data["written"] = size_on_disk
            atomic_write_json(meta, data)
        return {"upload_id": upload_id, "path": data["dest"], "total_bytes": data["size"],
                "received_bytes": data["written"], "next_offset": data["written"],
                "remaining_bytes": data["size"] - data["written"], "max_chunk_bytes": _MAX_CHUNK}


def binary_upload_abort(upload_id: str) -> dict[str, Any]:
    """Discard an unfinished upload (staging files only; never touches published files)."""
    with _LOCK:
        meta, part = _paths(upload_id)
        existed = meta.is_file()
        part.unlink(missing_ok=True)
        meta.unlink(missing_ok=True)
    _audit("binary.abort", "OK", upload_id=upload_id, existed=existed)
    return {"ok": True, "aborted": existed}


def binary_upload_finish(upload_id: str) -> dict[str, Any]:
    """Publish a completed file only when exact size and SHA256 match (idempotent after success)."""
    with _LOCK:
        meta, part = _paths(upload_id)
        data = _load_meta(meta)
        dest = _target(data["dest"])
        if data.get("published"):                       # retry after a cleanup failure
            if dest.is_file() and _current_sha256(dest) == data["sha256"]:
                _cleanup(meta, part)
                return {"ok": True, "path": str(dest), "bytes": data["size"], "sha256": data["sha256"],
                        "already_published": True}
            raise PolicyError("PUBLISHED_TARGET_CHANGED")
        if dest.exists():
            raise FileExistsError("TARGET_EXISTS_NO_OVERWRITE")
        if part.stat().st_size != data["size"] or data["written"] != data["size"]:
            raise PolicyError("UPLOAD_INCOMPLETE")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if shutil.disk_usage(dest.parent).free - data["size"] < _MIN_FREE_AFTER_UPLOAD:
            raise PolicyError("INSUFFICIENT_DESTINATION_SPACE")
        _target(str(dest))                              # re-check the parent chain just before publication
        tmp = dest.with_name("." + dest.name + "." + secrets.token_hex(4) + ".pdc-part")
        digest = hashlib.sha256()
        try:
            # Hash the exact bytes that land in the destination directory (no verify/copy gap).
            with tmp.open("xb") as out, part.open("rb") as inp:
                for block in iter(lambda: inp.read(131072), b""):
                    digest.update(block)
                    out.write(block)
                out.flush()
                os.fsync(out.fileno())
            if digest.hexdigest() != data["sha256"]:
                tmp.unlink(missing_ok=True)
                _audit("binary.finish", "DENIED", reason="SHA256_MISMATCH", upload_id=upload_id)
                raise PolicyError("SHA256_MISMATCH")
            os.rename(tmp, dest)                        # fails if dest exists: never overwrites
        except FileExistsError:
            tmp.unlink(missing_ok=True)
            raise FileExistsError("TARGET_EXISTS_NO_OVERWRITE") from None
        except OSError:
            tmp.unlink(missing_ok=True)
            raise
        data["published"] = True
        with contextlib.suppress(OSError, PolicyError):
            atomic_write_json(meta, data)
        _cleanup(meta, part)
        _audit("binary.finish", "OK", path=str(dest), size=data["size"], sha256=data["sha256"])
        return {"ok": True, "path": str(dest), "bytes": data["size"], "sha256": data["sha256"]}


def _cleanup(meta: Path, part: Path) -> None:
    for item in (part, meta):
        with contextlib.suppress(OSError):
            item.unlink(missing_ok=True)


def _change_time(fd: int) -> int | None:
    """File-system change time: unlike the modification time, restoring timestamps does not bring it back."""
    if os.name != "nt":
        return os.fstat(fd).st_ctime_ns
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _BasicInfo(ctypes.Structure):
        _fields_ = [("created", ctypes.c_longlong), ("accessed", ctypes.c_longlong),
                    ("written", ctypes.c_longlong), ("changed", ctypes.c_longlong),
                    ("attributes", wintypes.DWORD)]

    query = ctypes.WinDLL("kernel32", use_last_error=True).GetFileInformationByHandleEx
    query.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    query.restype = wintypes.BOOL
    info = _BasicInfo()
    if not query(msvcrt.get_osfhandle(fd), 0, ctypes.byref(info), ctypes.sizeof(info)):
        return None
    return info.changed or None


def _identity(handle: BinaryIO) -> tuple[int, int, int, int, int | None]:
    st = os.fstat(handle.fileno())
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, _change_time(handle.fileno())


@contextlib.contextmanager
def _open_for_digest(path: Path) -> Iterator[tuple[BinaryIO, bool]]:
    """Open for reading and report whether writers are shut out for as long as the handle lives.

    A writer that keeps the file open need not move any timestamp, so while one exists nothing is cached and
    the file is hashed again on every call.
    """
    if os.name != "nt":
        with path.open("rb") as handle:
            yield handle, True
        return
    import ctypes
    import msvcrt
    from ctypes import wintypes

    create = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                       wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    # GENERIC_READ, share read only, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL.
    native = create(str(path), 0x80000000, 0x1, None, 3, 0x80, None)
    if native == wintypes.HANDLE(-1).value:
        if ctypes.get_last_error() != 32:               # ERROR_SHARING_VIOLATION: a writer holds the file
            raise ctypes.WinError(ctypes.get_last_error())
        with path.open("rb") as handle:
            yield handle, False
        return
    with os.fdopen(msvcrt.open_osfhandle(native, os.O_RDONLY | os.O_BINARY), "rb") as handle:
        yield handle, True


def _file_sha256(path: Path, handle: BinaryIO, cacheable: bool, *, fresh: bool = False,
                 blocks: list[bytes] | None = None) -> str:
    """Digest of the open file, cached by file identity only while writers are shut out.

    ``fresh`` always hashes the bytes: a writer may have frozen the timestamps, which no cache key can see.
    ``blocks`` receives the SHA-256 of every ``_HASH_BLOCK`` of exactly the bytes that produced the digest.
    """
    identity = _identity(handle)
    key = (str(path), *identity)
    cacheable = cacheable and identity[-1] is not None
    cached = _HASH_CACHE.get(key)
    if cacheable and cached and not fresh:
        if blocks is not None:
            blocks.extend(cached[1])
        return cached[0]
    digest = hashlib.sha256()
    hashed: list[bytes] = []
    handle.seek(0)
    for block in iter(lambda: handle.read(_HASH_BLOCK), b""):
        digest.update(block)
        hashed.append(hashlib.sha256(block).digest())
    if _identity(handle) != identity:
        raise PolicyError("FILE_CHANGED_DURING_TRANSFER")
    if cacheable:
        if len(_HASH_CACHE) > 64:
            _HASH_CACHE.clear()
        _HASH_CACHE[key] = (digest.hexdigest(), tuple(hashed))
    if blocks is not None:
        blocks.extend(hashed)
    return digest.hexdigest()


def _verified_read(handle: BinaryIO, offset: int, length: int, size: int, blocks: list[bytes]) -> bytes:
    """Bytes ``offset .. offset+length`` taken only from blocks equal to the hashed ones, so they are part of the
    content the reported digest describes even when a writer shares the file."""
    end = min(offset + length, size)
    if end <= offset:
        return b""
    first = offset // _HASH_BLOCK
    parts: list[bytes] = []
    for index in range(first, (end - 1) // _HASH_BLOCK + 1):
        handle.seek(index * _HASH_BLOCK)
        block = handle.read(_HASH_BLOCK)
        if index >= len(blocks) or hashlib.sha256(block).digest() != blocks[index]:
            _HASH_CACHE.clear()  # a cached digest that no longer matches the bytes is never served again
            raise PolicyError("FILE_CHANGED_DURING_TRANSFER")
        parts.append(block)
    start = offset - first * _HASH_BLOCK
    return b"".join(parts)[start:start + end - offset]


def _current_sha256(path: Path) -> str:
    """Digest of the bytes now on disk (never answered from the cache)."""
    with _open_for_digest(path) as (handle, cacheable):
        return _file_sha256(path, handle, cacheable, fresh=True)


def _readable(path: str) -> Path:
    safe = safe_path(path)          # shared Policy blocks credential suffixes/names for reads as well
    refuse_sensitive_read(safe)
    if not safe.is_file():
        raise FileNotFoundError(str(safe))
    return safe


def file_info(path: str) -> dict[str, Any]:
    """Size, mtime and SHA-256 (files up to the download limit) of a file in an allowed root."""
    safe = _readable(path)
    with _open_for_digest(safe) as (handle, cacheable):
        st = os.fstat(handle.fileno())
        out: dict[str, Any] = {"path": str(safe), "size": st.st_size, "mtime_ns": st.st_mtime_ns}
        if st.st_size <= limit("max_download_bytes"):
            out["sha256"] = _file_sha256(safe, handle, cacheable, fresh=True)
    return out


def binary_download_chunk(path: str, offset: int = 0, length: int = 65536,
                          expected_sha256: str = "") -> dict[str, Any]:
    """Read one base64 chunk (<=192 KiB) of a file; returns total size, full-file SHA-256 and EOF flag.

    The chunk is always part of the content that has the returned sha256. To verify a whole transfer the
    client passes the first sha256 as ``expected_sha256`` on every later chunk and checks the SHA-256 of the
    reassembled bytes against it. Files above the configured download limit are refused. If the file changes
    mid-transfer the call fails with FILE_CHANGED_DURING_TRANSFER.
    """
    safe = _readable(path)
    # One handle for the identity, the digest and the bytes: they always describe the same file.
    with _open_for_digest(safe) as (handle, cacheable):
        identity = _identity(handle)
        st = os.fstat(handle.fileno())
        if st.st_size > limit("max_download_bytes"):
            raise PolicyError("FILE_TOO_LARGE_FOR_DOWNLOAD")
        if type(offset) is not int or offset < 0 or offset > st.st_size:
            raise PolicyError("INVALID_OFFSET")
        length = max(1, min(int(length), _MAX_DOWNLOAD_CHUNK))
        blocks: list[bytes] = []
        sha = _file_sha256(safe, handle, cacheable, blocks=blocks)
        if expected_sha256 and expected_sha256.lower() != sha:
            raise PolicyError("FILE_CHANGED_DURING_TRANSFER")
        data = _verified_read(handle, offset, length, st.st_size, blocks)
        # The last chunk closes the transfer: the whole file is hashed once more, whatever the cache says.
        if offset + len(data) >= st.st_size and _file_sha256(safe, handle, cacheable, fresh=True) != sha:
            raise PolicyError("FILE_CHANGED_DURING_TRANSFER")
        if _identity(handle) != identity:
            raise PolicyError("FILE_CHANGED_DURING_TRANSFER")
    if offset == 0:
        _audit("binary.download", "OK", path=str(safe), size=st.st_size, sha256=sha)
    end = offset + len(data)
    return {"path": str(safe), "offset": offset, "length": len(data), "next_offset": end,
            "total_bytes": st.st_size, "sha256": sha, "eof": end >= st.st_size,
            "data_base64": base64.b64encode(data).decode("ascii")}


def register_binary_tools(server: Any) -> None:
    server.tool(annotations=_WRITE)(threaded(binary_upload_begin))
    server.tool(annotations=_WRITE)(threaded(binary_upload_chunk))
    server.tool(annotations=_WRITE)(threaded(binary_upload_finish))
    server.tool(annotations=_READ)(threaded(binary_upload_status))
    server.tool(annotations=_WRITE)(threaded(binary_upload_abort))
    server.tool(annotations=_READ)(threaded(binary_download_chunk))
    server.tool(annotations=_READ)(threaded(file_info))
