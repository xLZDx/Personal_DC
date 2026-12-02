"""PM-S1-18-R6: extension-owned DURABLE registry of process identities that are not yet proven gone.

Independent of dc_v2's metadata (legacy orphan stop / retention may drop identities there). An identity
``(pid, creation time)`` is added before a stop is attempted and removed only by the caller after the
identity-aware probe confirmed exit or identity change. A corrupt or unwritable registry is itself an
unverifiable condition (``RegistryError``), never silently reset."""
from __future__ import annotations

import json
import os
import threading
import uuid
from pathlib import Path
from typing import Any

from . import state_root

Ident = tuple[int, int, "str | None", bool]  # pid, created, exe, is_root
_LOCK = threading.RLock()


class RegistryError(Exception):
    pass


def _file() -> Path:
    return state_root() / "run" / "unresolved-procs.json"


def _load() -> dict[str, list[Ident]]:
    path = _file()
    try:
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:  # PM-S1-18-R14: only a CONFIRMED absence is an empty registry; any other
            return {}              # filesystem error (access denied, I/O error, ...) is unverifiable
        data = json.loads(raw)
        ids = data["ids"]
        if data.get("v") != 1 or not isinstance(ids, dict):
            raise ValueError("schema")
        out: dict[str, list[Ident]] = {}
        for mid, items in ids.items():
            rows: list[Ident] = []
            for it in items:
                pid, created, exe = it["pid"], it["created"], it.get("exe")
                if any(not isinstance(v, int) or isinstance(v, bool) for v in (pid, created)) \
                        or not (exe is None or isinstance(exe, str)):
                    raise ValueError("item")
                rows.append((pid, created, exe, bool(it.get("root"))))
            out[str(mid)] = rows
        return out
    except Exception as exc:
        raise RegistryError(f"REGISTRY_UNREADABLE:{type(exc).__name__}") from None


def _save(data: dict[str, list[Ident]]) -> None:
    path = _file()
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    body = {"v": 1, "ids": {m: [{"pid": p, "created": c, "exe": e, "root": r} for p, c, e, r in rows]
                            for m, rows in data.items() if rows}}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(body, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise RegistryError(f"REGISTRY_UNWRITABLE:{type(exc).__name__}") from None


def snapshot() -> dict[str, list[Ident]]:
    with _LOCK:
        return _load()


def entries(mid: Any) -> list[Ident]:
    return snapshot().get(str(mid), [])


def add(mid: Any, ids: list[Ident]) -> list[Ident]:
    """Merge identities under ``mid`` (existing ones are kept) and return all registered for it."""
    with _LOCK:
        data = _load()
        rows = {(p, c): (p, c, e, r) for p, c, e, r in data.get(str(mid), [])}
        for p, c, e, r in ids:
            prev = rows.get((p, c))
            rows[(p, c)] = (p, c, e or (prev[2] if prev else None), r or bool(prev and prev[3]))
        merged = list(rows.values())
        if merged != data.get(str(mid), []):
            data[str(mid)] = merged
            _save(data)
        return merged


def remove(mid: Any, keys: list[tuple[int, int]]) -> None:
    """Drop resolved identities (caller verified exit / identity change); an emptied id disappears."""
    if not keys:
        return
    with _LOCK:
        data = _load()
        rows = data.get(str(mid), [])
        left = [r for r in rows if (r[0], r[1]) not in set(keys)]
        if len(left) != len(rows):
            data[str(mid)] = left
            _save(data)
