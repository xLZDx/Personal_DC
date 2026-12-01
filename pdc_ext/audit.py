"""Hash-chained, redacted audit log of the extension (``<ext>/audit/ext-audit.jsonl``)."""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import state_root

from dc_v2.winops.common import redact  # reuse the dc_v2 key/argv/text redaction

_LOCK = threading.Lock()
MAX_FIELD = 2000


class AuditError(RuntimeError):
    pass


def audit_file() -> Path:
    path = state_root() / "audit" / "ext-audit.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _clip(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "<nested>"
    if isinstance(value, str):
        return value if len(value) <= MAX_FIELD else value[:MAX_FIELD] + f"...<+{len(value) - MAX_FIELD}>"
    if isinstance(value, dict):
        return {str(k)[:100]: _clip(v, depth + 1) for k, v in list(value.items())[:60]}
    if isinstance(value, (list, tuple)):
        return [_clip(v, depth + 1) for v in list(value)[:60]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _clip(str(value), depth)


def _last_hash(path: Path) -> str:
    if not path.is_file() or path.stat().st_size == 0:
        return "0" * 64
    with path.open("rb") as fh:
        fh.seek(max(0, path.stat().st_size - 65536))
        lines = fh.read().splitlines()
    for line in reversed(lines):
        if line.strip():
            return hashlib.sha256(line.strip()).hexdigest()
    return "0" * 64


def record(event: str, status: str, actor: str = "mcp", **details: Any) -> None:
    """Append one event. Raises AuditError if it cannot be written (callers fail closed)."""
    try:
        with _LOCK:
            path = audit_file()
            entry = {
                "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "event": event,
                "status": status,
                "actor": actor,
                "details": _clip(redact(details)),
                "prev": _last_hash(path),
            }
            line = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            with path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(line + "\n")
    except OSError as exc:
        raise AuditError(f"AUDIT_WRITE_FAILED:{type(exc).__name__}") from exc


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
            entry = json.loads(raw)
            if entry.get("prev") != prev:
                return {"ok": False, "broken_at": count}
            prev = hashlib.sha256(raw.strip()).hexdigest()
            count += 1
    return {"ok": True, "events": count}
