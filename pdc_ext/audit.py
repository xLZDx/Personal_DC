"""Hash-chained, redacted audit log of the extension (``<ext>/audit/ext-audit.jsonl``)."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from . import state_root

from dc_v2.winops.common import redact  # reuse the dc_v2 key/argv/text redaction

_LOCK = threading.Lock()
MAX_FIELD = 2000
MAX_ITEMS = 60
MAX_RECORD = 16 * 1024      # hard cap on one serialized record (bytes, UTF-8, without the newline)
TAIL_WINDOW = 64 * 1024     # first read window of the chain head; always larger than MAX_RECORD
# Successively tighter clipping (field length, items per dict/list) until a record fits MAX_RECORD.
_CLIP_TIERS = ((MAX_FIELD, MAX_ITEMS), (500, 20), (100, 10), (40, 5))
ZERO_HASH = "0" * 64


class AuditError(RuntimeError):
    pass


def audit_file() -> Path:
    path = state_root() / "audit" / "ext-audit.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _clip(value: Any, depth: int = 0, max_field: int = MAX_FIELD, max_items: int = MAX_ITEMS) -> Any:
    if depth > 6:
        return "<nested>"
    if isinstance(value, str):
        return value if len(value) <= max_field else value[:max_field] + f"...<+{len(value) - max_field}>"
    if isinstance(value, dict):
        return {str(k)[:100]: _clip(v, depth + 1, max_field, max_items)
                for k, v in list(value.items())[:max_items]}
    if isinstance(value, (list, tuple)):
        return [_clip(v, depth + 1, max_field, max_items) for v in list(value)[:max_items]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _clip(str(value), depth, max_field, max_items)


def _serialize(entry: dict[str, Any], details: Any) -> str:
    """Serialize ``entry`` with ``details`` clipped until the line fits MAX_RECORD; as a last resort the
    details are replaced by ``{"clipped": true}``."""
    for max_field, max_items in _CLIP_TIERS:
        line = json.dumps({**entry, "details": _clip(details, 0, max_field, max_items)},
                          ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if len(line.encode("utf-8")) <= MAX_RECORD:
            return line
    line = json.dumps({**entry, "details": {"clipped": True}}, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))
    if len(line.encode("utf-8")) > MAX_RECORD:  # only event/status/actor left: never write an oversize line
        raise AuditError("AUDIT_RECORD_TOO_LARGE")
    return line


def _tail_lines(path: Path, count: int = 2) -> list[bytes]:
    """The last ``count`` complete non-empty lines (stripped). The read window grows until it holds them,
    so a record larger than the window (written before the size cap) is never hashed in part."""
    if not path.is_file():
        return []
    size = path.stat().st_size
    if size == 0:
        return []
    window = TAIL_WINDOW
    with path.open("rb") as fh:
        while True:
            start = max(0, size - window)
            fh.seek(start)
            parts = fh.read(size - start).split(b"\n")
            if start > 0:
                parts = parts[1:]  # the first piece may be the end of an earlier line
            full = [p.strip() for p in parts if p.strip()]
            if len(full) >= count or start == 0:
                return full[-count:]
            window *= 4


def _last_hash(path: Path) -> str:
    lines = _tail_lines(path, 1)
    return hashlib.sha256(lines[-1]).hexdigest() if lines else ZERO_HASH


def _verified_head(path: Path) -> str:
    """Hash of the chain head after a cheap integrity check of the head: the last line parses as a record
    and its ``prev`` is the hash of the line before it (or the zero hash for the first record). Raises
    AuditError("AUDIT_CHAIN_CORRUPT") otherwise: nothing is appended to a broken chain (callers fail closed;
    the owner repairs it with ``python -m pdc_ext.owner audit-rotate``)."""
    lines = _tail_lines(path, 2)
    if not lines:
        return ZERO_HASH
    last = lines[-1]
    try:
        entry = json.loads(last)
    except ValueError:
        raise AuditError("AUDIT_CHAIN_CORRUPT") from None
    expected = hashlib.sha256(lines[-2]).hexdigest() if len(lines) == 2 else ZERO_HASH
    if not isinstance(entry, dict) or entry.get("prev") != expected:
        raise AuditError("AUDIT_CHAIN_CORRUPT")
    return hashlib.sha256(last).hexdigest()


LOCK_TIMEOUT_S = 5.0


def _terminate_torn_tail(path: Path) -> None:
    """A crash mid-write can leave a last line without its newline: end it so the next record stays whole."""
    if not path.is_file():
        return
    size = path.stat().st_size
    if size == 0:
        return
    with path.open("rb") as fh:
        fh.seek(size - 1)
        last = fh.read(1)
    if last != b"\n":
        with path.open("ab") as fh:
            fh.write(b"\n")
            fh.flush()
            os.fsync(fh.fileno())


@contextlib.contextmanager
def _process_lock(path: Path) -> Iterator[None]:
    """Cross-process byte lock on ``<audit>.lock`` so two servers/panels never fork the chain."""
    import msvcrt

    lock_path = path.with_suffix(path.suffix + ".lock")
    fh = open(lock_path, "a+b")
    try:
        deadline = time.monotonic() + LOCK_TIMEOUT_S
        while True:
            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise AuditError("AUDIT_LOCK_TIMEOUT") from None
                time.sleep(0.02)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
    finally:
        fh.close()


def record(event: str, status: str, actor: str = "mcp", **details: Any) -> None:
    """Append one event. Raises AuditError if it cannot be written or the chain head is corrupt
    (AUDIT_CHAIN_CORRUPT); callers fail closed. One serialized record never exceeds MAX_RECORD bytes."""
    try:
        with _LOCK:
            path = audit_file()
            with _process_lock(path):
                _terminate_torn_tail(path)
                entry = {
                    "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    "event": str(event)[:100],
                    "status": str(status)[:300],
                    "actor": str(actor)[:100],
                    "prev": _verified_head(path),
                }
                line = _serialize(entry, redact(details))
                with path.open("ab") as fh:
                    fh.write((line + "\n").encode("utf-8"))
                    fh.flush()
                    os.fsync(fh.fileno())
    except OSError as exc:
        raise AuditError(f"AUDIT_WRITE_FAILED:{type(exc).__name__}") from exc


def head_ok() -> bool:
    """True when the chain head passes the integrity check that :func:`record` applies."""
    try:
        _verified_head(audit_file())
        return True
    except (AuditError, OSError):
        return False


def rotate_corrupt(actor: str = "owner-console") -> dict[str, Any]:
    """Owner recovery for AUDIT_CHAIN_CORRUPT: the broken log is renamed (kept, never deleted) to
    ``ext-audit.corrupt-<UTC>.jsonl`` and a new chain starts with an ``audit.rotated`` record that names it
    and carries the old file's last-line hash. Refused while the head is intact."""
    with _LOCK:
        path = audit_file()
        with _process_lock(path):
            try:
                _verified_head(path)
                raise AuditError("AUDIT_CHAIN_INTACT")
            except AuditError as exc:
                if str(exc) != "AUDIT_CHAIN_CORRUPT":
                    raise
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            target = path.with_name(f"ext-audit.corrupt-{stamp}.jsonl")
            old_last = _tail_lines(path, 1)
            old_hash = hashlib.sha256(old_last[-1]).hexdigest() if old_last else ZERO_HASH
            os.replace(path, target)
            entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                     "event": "audit.rotated", "status": "OK", "actor": actor, "prev": ZERO_HASH}
            line = _serialize(entry, {"rotated_to": target.name, "old_last_hash": old_hash})
            with path.open("ab") as fh:
                fh.write((line + "\n").encode("utf-8"))
                fh.flush()
                os.fsync(fh.fileno())
    return {"rotated_to": str(target), "old_last_hash": old_hash}


def max_control_epoch() -> int:
    """Highest ``details.epoch`` of any ``control.*`` record in the audit log (0 if none or unreadable).
    Used by recovery so a restored epoch never regresses below one that was ever in effect."""
    best = 0
    try:
        path = audit_file()
        if not path.is_file():
            return 0
        with path.open("rb") as fh:
            for raw in fh:
                if b'"control.' not in raw or b'"epoch"' not in raw:
                    continue
                try:
                    entry = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(entry, dict) or not str(entry.get("event", "")).startswith("control."):
                    continue
                details = entry.get("details")
                ep = details.get("epoch") if isinstance(details, dict) else None
                if isinstance(ep, int) and not isinstance(ep, bool) and ep > best:
                    best = ep
    except OSError:
        return best
    return best


def tail(limit: int = 50) -> list[dict[str, Any]]:
    path = audit_file()
    if not path.is_file():
        return []
    limit = max(1, min(int(limit), 500))
    with path.open("rb") as fh:
        size = path.stat().st_size
        fh.seek(max(0, size - 512 * 1024))
        lines = fh.read().splitlines()
    out = []
    for line in lines[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            out.append({"event": "unreadable_line"})
    return out


def verify_chain() -> dict[str, Any]:
    path = audit_file()
    prev = "0" * 64
    count = 0
    if path.is_file():
        for raw in path.read_bytes().splitlines():
            if not raw.strip():
                continue
            try:
                entry = json.loads(raw)
            except ValueError:
                return {"ok": False, "reason": "unparsable_line", "broken_at": count}
            if not isinstance(entry, dict):
                return {"ok": False, "reason": "unparsable_line", "broken_at": count}
            if entry.get("prev") != prev:
                return {"ok": False, "broken_at": count}
            prev = hashlib.sha256(raw.strip()).hexdigest()
            count += 1
    return {"ok": True, "events": count}
