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


def _intent_file(path: Path) -> Path:
    """Durable rotation intent (PM-S1-25-R2): written and fsynced before the corrupt log is renamed."""
    return path.with_name(path.stem + ".rotation-intent.json")


def _genesis_file(path: Path) -> Path:
    """Evidence that a chain existed at this path: a missing/empty log is then never a silent new chain."""
    return path.with_name(path.stem + ".genesis")


def _write_synced(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


# In-memory verified checkpoint per log path (PM-S1-25-R2): the whole chain is verified once per process
# (and again whenever the file identity changes or it shrinks below the checkpoint); afterwards only the
# bytes appended after the checkpoint are verified. Guarded by _LOCK.
#   path -> (identity, offset after the last verified complete line, its hash, start offset of that line)
_CHECKPOINT: dict[str, tuple[tuple[int, int], int, str, int]] = {}
# (st_size, st_mtime_ns) the file had after this process's own last verification/append (PM-S1-25-R3): any other
# value means somebody else touched the file (an in-place edit of an earlier record keeps size and identity), so
# the whole chain is re-verified from byte 0 instead of trusting the checkpoint. Guarded by _LOCK.
_LAST_STAT: dict[str, tuple[int, int]] = {}


def _note_stat(path: Path) -> None:
    """Remember the file state our own write left (caller holds the locks)."""
    try:
        st = path.stat()
    except OSError:
        _LAST_STAT.pop(str(path), None)
        return
    _LAST_STAT[str(path)] = (st.st_size, st.st_mtime_ns)


def _scan(path: Path, offset: int, prev: str, last_start: int) -> tuple[int, str, int, str]:
    """Verify every record from byte ``offset`` on, ``prev`` being the hash of the record before it. Returns
    (checkpoint offset, checkpoint hash, checkpoint line start, head hash); a torn last line that still
    parses counts for the head but never moves the checkpoint. Raises AUDIT_CHAIN_CORRUPT."""
    cp_offset, cp_hash, cp_start = offset, prev, last_start
    pos = offset
    with path.open("rb") as fh:
        fh.seek(offset)
        for raw in fh:
            start = pos
            pos += len(raw)
            complete = raw.endswith(b"\n")
            line = raw.strip()
            if line:
                try:
                    entry = json.loads(line)
                except ValueError:
                    raise AuditError("AUDIT_CHAIN_CORRUPT") from None
                if not isinstance(entry, dict) or entry.get("prev") != prev:
                    raise AuditError("AUDIT_CHAIN_CORRUPT")
                prev = hashlib.sha256(line).hexdigest()
                if complete:
                    cp_start = start
            if complete:
                cp_offset, cp_hash = pos, prev
    return cp_offset, cp_hash, cp_start, prev


def _verified_head(path: Path) -> str:
    """Hash of the chain head after verifying the WHOLE chain (incrementally from the in-memory checkpoint
    after the first full pass). Raises AuditError("AUDIT_CHAIN_CORRUPT") on any broken link, on a pending
    rotation that cannot be finished, and on a missing/empty log where a chain existed before: nothing is
    appended to a broken chain (callers fail closed; the owner repairs it with
    ``python -m pdc_ext.owner audit-rotate``)."""
    _finish_rotation(path)
    key = str(path)
    try:
        st = path.stat()
    except FileNotFoundError:
        _CHECKPOINT.pop(key, None)
        _LAST_STAT.pop(key, None)
        if _genesis_file(path).exists():
            raise AuditError("AUDIT_CHAIN_CORRUPT") from None
        return ZERO_HASH
    if st.st_size == 0:
        _CHECKPOINT.pop(key, None)
        _LAST_STAT.pop(key, None)
        if _genesis_file(path).exists():
            raise AuditError("AUDIT_CHAIN_CORRUPT")
        return ZERO_HASH
    ident = (st.st_dev, st.st_ino)
    cp = _CHECKPOINT.get(key)
    if cp is not None and cp[0] == ident and st.st_size < cp[1]:
        # The log is append-only: the same file shrinking below verified bytes is a truncation. The checkpoint
        # is kept, so every later call in this process stays refused until the owner rotates the log.
        raise AuditError("AUDIT_CHAIN_CORRUPT")
    foreign = _LAST_STAT.get(key) != (st.st_size, st.st_mtime_ns)  # not the state our last write/verify left
    if cp is not None and cp[0] == ident and not foreign:
        _, offset, prev, last_start = cp
        if offset > last_start >= 0 and prev != ZERO_HASH:  # the checkpoint line itself is still intact
            with path.open("rb") as fh:
                fh.seek(last_start)
                if hashlib.sha256(fh.read(offset - last_start).strip()).hexdigest() != prev:
                    _CHECKPOINT.pop(key, None)
                    raise AuditError("AUDIT_CHAIN_CORRUPT")
    else:
        offset, prev, last_start = 0, ZERO_HASH, -1
    try:
        cp_offset, cp_hash, cp_start, head = _scan(path, offset, prev, last_start)
    except AuditError:
        _CHECKPOINT.pop(key, None)
        _LAST_STAT.pop(key, None)
        raise
    _CHECKPOINT[key] = (ident, cp_offset, cp_hash, cp_start)
    _LAST_STAT[key] = (st.st_size, st.st_mtime_ns)
    return head


def _first_record(path: Path) -> dict[str, Any] | None:
    try:
        with path.open("rb") as fh:
            for raw in fh:
                if raw.strip():
                    entry = json.loads(raw)
                    return entry if isinstance(entry, dict) else None
    except (OSError, ValueError):
        return None
    return None


def _append_line(path: Path, line: str) -> None:
    with path.open("ab") as fh:
        fh.write((line + "\n").encode("utf-8"))
        fh.flush()
        os.fsync(fh.fileno())


def _rotated_line(actor: str, rotated_to: str | None, old_hash: str, **extra: Any) -> str:
    entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
             "event": "audit.rotated", "status": "OK", "actor": actor, "prev": ZERO_HASH}
    return _serialize(entry, {"rotated_to": rotated_to, "old_last_hash": old_hash, **extra})


def _finish_rotation(path: Path) -> None:
    """Crash recovery of :func:`rotate_corrupt` (caller holds the locks). With an intent file present:
    renamed but no new chain yet -> write the ``audit.rotated`` record now; rename never happened -> drop
    the stale intent; anything inconsistent -> AUDIT_CHAIN_CORRUPT."""
    intent_path = _intent_file(path)
    if not intent_path.exists():
        return
    try:
        intent = json.loads(intent_path.read_bytes())
        target = path.with_name(str(intent["rotated_to"])) if intent.get("rotated_to") else None
        old_hash = str(intent["old_last_hash"])
        actor = str(intent.get("actor") or "owner-console")
    except (OSError, ValueError, KeyError, TypeError):
        raise AuditError("AUDIT_CHAIN_CORRUPT") from None
    active = path.is_file() and path.stat().st_size > 0
    renamed = target is None or target.exists()
    if not active:
        if not renamed:
            raise AuditError("AUDIT_CHAIN_CORRUPT")  # neither the old log nor the new chain: evidence lost
        _CHECKPOINT.pop(str(path), None)
        _LAST_STAT.pop(str(path), None)
        _append_line(path, _rotated_line(actor, target.name if target else None, old_hash, completed="recovery"))
    elif renamed:
        first = _first_record(path)
        if not (first and first.get("event") == "audit.rotated"
                and isinstance(first.get("details"), dict)
                and first["details"].get("old_last_hash") == old_hash):
            raise AuditError("AUDIT_CHAIN_CORRUPT")
    # else: the rename never happened; the corrupt log is still in place and the intent is stale.
    intent_path.unlink()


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
        before = path.stat()
        ours = _LAST_STAT.get(str(path)) == (before.st_size, before.st_mtime_ns)
        with path.open("ab") as fh:
            fh.write(b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        if ours:
            _note_stat(path)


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
                _append_line(path, line)
                _note_stat(path)
                if not _genesis_file(path).exists():
                    with contextlib.suppress(OSError):  # the record is written; the marker is retried next time
                        _write_synced(_genesis_file(path), b"chain\n")
    except OSError as exc:
        raise AuditError(f"AUDIT_WRITE_FAILED:{type(exc).__name__}") from exc


def head_ok() -> bool:
    """True when the whole chain passes the integrity check that :func:`record` applies."""
    try:
        with _LOCK:
            path = audit_file()
            with _process_lock(path):
                _verified_head(path)
        return True
    except (AuditError, OSError):
        return False


def rotate_corrupt(actor: str = "owner-console") -> dict[str, Any]:
    """Owner recovery for AUDIT_CHAIN_CORRUPT (any broken link in the whole chain, or a missing/empty log
    where a chain existed): the broken log is renamed (kept, never deleted) to
    ``ext-audit.corrupt-<UTC>.jsonl`` and a new chain starts with an ``audit.rotated`` record that names it
    and carries the old file's last-line hash. A durable intent file written before the rename lets a crash
    half-way be finished on the next use instead of starting a silent new chain. Refused while the chain is
    intact."""
    with _LOCK:
        path = audit_file()
        with _process_lock(path):
            try:
                _verified_head(path)
                raise AuditError("AUDIT_CHAIN_INTACT")
            except AuditError as exc:
                if str(exc) != "AUDIT_CHAIN_CORRUPT":
                    raise
            _CHECKPOINT.pop(str(path), None)
            _LAST_STAT.pop(str(path), None)
            intent_path = _intent_file(path)
            if intent_path.exists():  # an unfinishable earlier intent: keep it as evidence beside the log
                os.replace(intent_path, intent_path.with_name(
                    intent_path.name + f".stale-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}"))
            exists = path.is_file() and path.stat().st_size > 0
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            target = path.with_name(f"ext-audit.corrupt-{stamp}.jsonl") if exists else None
            old_last = _tail_lines(path, 1) if exists else []
            old_hash = hashlib.sha256(old_last[-1]).hexdigest() if old_last else ZERO_HASH
            _write_synced(intent_path, json.dumps(
                {"rotated_to": target.name if target else None, "old_last_hash": old_hash,
                 "actor": str(actor)[:100]}, sort_keys=True).encode("utf-8"))
            if target is not None:
                os.replace(path, target)
            elif path.exists():
                os.replace(path, path.with_name(f"ext-audit.empty-{stamp}.jsonl"))
            _append_line(path, _rotated_line(actor, target.name if target else None, old_hash,
                                             **({} if exists else {"reason": "active_log_missing_or_empty"})))
            intent_path.unlink()
            if not _genesis_file(path).exists():
                _write_synced(_genesis_file(path), b"chain\n")
    return {"rotated_to": str(target) if target else None, "old_last_hash": old_hash}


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
