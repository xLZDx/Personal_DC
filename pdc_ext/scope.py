"""Owner scopes: every local path goes through dc_v2 ``safe_path`` and the owner's ``fs_roots``."""
from __future__ import annotations

import contextlib
import os
import re
import site
import sys
from pathlib import Path

from . import state_root
from .control import store, _under

from dc_v2.winops.common import safe_path


REPO_ROOT = Path(__file__).resolve().parents[1]
CODE_PACKAGES = ("pdc_ext", "dc_v2", "personal_dc")


def _interpreter_roots() -> list[str]:
    roots = {sys.prefix, sys.base_prefix, getattr(sys, "exec_prefix", sys.prefix)}
    with contextlib.suppress(Exception):
        roots.update(site.getsitepackages())
    with contextlib.suppress(Exception):
        roots.add(site.getusersitepackages())
    return [r for r in roots if r]


def write_protected(path: Path) -> bool:
    """Code the backend imports: its packages, anything directly in the repo root (the repo root is on
    sys.path, so a new ``json.py`` or package folder there would shadow a module), and the interpreter."""
    p = str(path)
    if _under(p, [str(REPO_ROOT / pkg) for pkg in CODE_PACKAGES]):
        return True
    norm = os.path.normcase(os.path.abspath(p)).rstrip("\\/")
    repo = os.path.normcase(str(REPO_ROOT)).rstrip("\\/")
    if norm == repo or os.path.dirname(norm) == repo:
        return True
    if _under(repo, [p]):  # moving/deleting an ancestor of the code
        return True
    # Trusted tool folders: an executable planted there would be a catalog command (classify.py).
    tools = _tool_roots()
    if _under(p, tools) or any(_under(t, [p]) for t in tools):
        return True
    return _under(p, _interpreter_roots())


def _tool_roots() -> list[str]:
    from .classify import ANDROID_SDK, FLUTTER_ROOT, TOOL_DIRS

    return [*TOOL_DIRS, FLUTTER_ROOT, ANDROID_SDK]


def fs_path(raw: str, *, write: bool = False) -> Path:
    """Resolve ``raw`` safely; refuse anything outside the owner's roots or inside extension state.

    ``write=True`` (write/create/copy target/move/delete/archive/transfer/pull/capture) additionally refuses
    the backend's own code and the Python installation."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("PATH_REQUIRED")
    path = safe_path(raw, write=write)
    roots = store().read()["scopes"]["fs_roots"]
    if not _under(str(path), roots):
        raise ValueError("PATH_OUTSIDE_OWNER_SCOPE")
    if _under(str(path), [str(state_root())]):
        raise ValueError("PATH_IN_PROTECTED_CONTROL_STATE")
    if write and (write_protected(path) or _under(str(state_root()), [str(path)])):
        raise ValueError("PATH_IN_PROTECTED_CODE")
    return path


def existing_dest_classify(key: str, flag: str | None = "overwrite"):
    """Gate classifier: writing over an existing ``params[key]`` loses its old content -> File Deletion +
    destructive (operator approval). With ``flag`` set, an existing target without that flag is refused."""
    def classify(params: dict) -> tuple[set[str], str]:
        dst = fs_path(params.get(key) or "", write=True)
        if dst.exists():
            if flag is not None and not params.get(flag):
                raise ValueError("DESTINATION_EXISTS")
            return {"file_deletion"}, "destructive"
        return set(), "routine"
    return classify


def mentions_protected_state(text: str) -> bool:
    """Best-effort text check: scripts naming the control state are refused (not a security boundary)."""
    low = text.casefold()
    root = str(state_root()).casefold()
    return root in low or "personal_dc_ext" in low or "pdc_ext.owner" in low or "control-key" in low


DEVICE_PATH_RE = re.compile(r"^[A-Za-z0-9_./\-]+$")


def device_path_ok(path: str) -> bool:
    if not isinstance(path, str) or not path.startswith("/") or not DEVICE_PATH_RE.match(path) \
            or ".." in path.split("/"):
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
