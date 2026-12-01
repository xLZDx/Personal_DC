"""Owner scopes: every local path goes through dc_v2 ``safe_path`` and the owner's ``fs_roots``."""
from __future__ import annotations

import os
from pathlib import Path

from . import state_root
from .control import store, _under

from dc_v2.winops.common import safe_path


def fs_path(raw: str, *, write: bool = False) -> Path:
    """Resolve ``raw`` safely; refuse anything outside the owner's roots or inside extension state."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("PATH_REQUIRED")
    path = safe_path(raw, write=write)
    roots = store().read()["scopes"]["fs_roots"]
    if not _under(str(path), roots):
        raise ValueError("PATH_OUTSIDE_OWNER_SCOPE")
    if _under(str(path), [str(state_root())]):
        raise ValueError("PATH_IN_PROTECTED_CONTROL_STATE")
    return path


def mentions_protected_state(text: str) -> bool:
    """Best-effort text check: scripts naming the control state are refused (not a security boundary)."""
    low = text.casefold()
    root = str(state_root()).casefold()
    return root in low or "personal_dc_ext" in low or "pdc_ext.owner" in low or "control-key" in low


def device_path_ok(path: str) -> bool:
    if not isinstance(path, str) or not path.startswith("/") or ".." in path.split("/") or "\x00" in path:
        return False
    roots = store().read()["scopes"]["android_device_dirs"]
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots)


def test_package_ok(package: str) -> bool:
    prefixes = store().read()["scopes"]["android_test_packages"]
    return any(package.startswith(p) for p in prefixes)


def apk_path_ok(path: Path) -> bool:
    return _under(str(path), store().read()["scopes"]["apk_dirs"])


def trusted_project(path: Path) -> bool:
    return _under(str(path), store().read()["scopes"]["trusted_projects"])


def ensure_dir(path: Path) -> Path:
    os.makedirs(path, exist_ok=True)
    return path
