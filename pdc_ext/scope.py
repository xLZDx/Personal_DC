"""Owner scopes: every local path goes through dc_v2 ``safe_path`` and the owner's ``fs_roots``."""
from __future__ import annotations

import contextlib
import os
import re
import secrets
import shutil
import site
import stat
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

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


FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def is_link(path: Path | str) -> bool:
    """True for any reparse point (symlink, junction, mount point, cloud placeholder) or a POSIX symlink.
    Fails CLOSED: an lstat error other than "not found" counts as a link."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def entry_ok(path: Path | str, *, write: bool = False) -> bool:
    """One entry met during a recursive walk: never a link, and allowed by the full shared policy
    (``fs_path``: owner roots, extension state, v1 secret/credential denylist, reparse chain, and for
    ``write`` the protected code). A broken control state still raises (fail closed for the whole call)."""
    if is_link(path):
        return False
    try:
        fs_path(str(path), write=write)
    except (ValueError, PermissionError, OSError):
        return False
    return True


def scoped_walk(base: Path, *, max_depth: int | None = None, skip_names: tuple[str, ...] = ()):
    """Walk ``base`` (already checked with ``fs_path``) without following links. Yields
    ``(directory, files, refused)`` where every listed file and every descended directory passed
    :func:`entry_ok`; ``refused`` counts the entries skipped by the policy or because they are links."""
    stack: list[tuple[Path, int]] = [(Path(base), 0)]
    while stack:
        directory, depth = stack.pop()
        files: list[Path] = []
        subdirs: list[Path] = []
        refused = 0
        try:
            with os.scandir(directory) as it:
                entries = list(it)
        except OSError:
            yield directory, files, 1
            continue
        for e in entries:
            p = Path(e.path)
            if e.name in skip_names:
                continue
            if not entry_ok(p):
                refused += 1
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    if max_depth is None or depth < max_depth:
                        subdirs.append(p)
                elif e.is_file(follow_symlinks=False):
                    files.append(p)
                else:
                    refused += 1
            except OSError:
                refused += 1
        yield directory, files, refused
        stack.extend((d, depth + 1) for d in reversed(subdirs))


# ---------------------------------------------------------------- no-overwrite publication
def temp_beside(dest: Path) -> tuple[Path, Any]:
    """Create (exclusively) a hidden temp file in the destination's own folder; returns (path, binary fh)."""
    for _ in range(8):
        tmp = dest.with_name(f".{dest.name}.{secrets.token_hex(6)}.pdc-tmp")
        try:
            return tmp, open(tmp, "xb")
        except FileExistsError:
            continue
    raise OSError("TEMP_NAME_COLLISION")


def publish_new(tmp: Path, dest: Path) -> None:
    """Atomically publish ``tmp`` as ``dest`` only when ``dest`` does not exist (routine writes never
    overwrite). ``os.link`` fails if the name exists; without hard links an exclusive placeholder reserves
    the name first. ``tmp`` is gone afterwards in every outcome."""
    try:
        try:
            os.link(tmp, dest)
        except FileExistsError:
            raise ValueError("DESTINATION_EXISTS") from None
        except OSError:
            try:
                fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0))
            except FileExistsError:
                raise ValueError("DESTINATION_EXISTS") from None
            os.close(fd)
            os.replace(tmp, dest)  # replaces only our own empty placeholder
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def publish(tmp: Path, dest: Path, *, replace: bool) -> None:
    """``replace=True`` only on the approved destructive path (atomic replacement); otherwise no overwrite."""
    if replace:
        try:
            os.replace(tmp, dest)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    else:
        publish_new(tmp, dest)


def write_bytes_new(dest: Path, data: bytes, *, replace: bool = False) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp, fh = temp_beside(dest)
    try:
        with fh:
            fh.write(data)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    publish(tmp, dest, replace=replace)


def copy_file_new(src: Path, dest: Path, *, replace: bool = False, checkpoint: Any = None) -> None:
    """Copy ``src`` to ``dest`` via a temp file in the destination folder; never overwrites unless
    ``replace`` (approved destructive path)."""
    tmp, fh = temp_beside(dest)
    try:
        with fh, open(src, "rb") as inp:
            for i, block in enumerate(iter(lambda: inp.read(1 << 20), b"")):
                if checkpoint is not None and i % 64 == 0:
                    checkpoint()
                fh.write(block)
        with contextlib.suppress(OSError):
            shutil.copystat(src, tmp)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    publish(tmp, dest, replace=replace)


def unique_name(prefix: str, suffix: str) -> str:
    """Capture default names: timestamp with milliseconds plus a random suffix (published exclusively)."""
    now = datetime.now()
    return f"{prefix}_{now:%Y%m%d-%H%M%S}-{now.microsecond // 1000:03d}_{secrets.token_hex(3)}{suffix}"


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
    return device_root_for(path) is not None


def device_roots() -> list[str]:
    return [r.rstrip("/") or "/" for r in store().read()["scopes"]["android_device_dirs"]]


def device_root_for(path: str) -> str | None:
    """The longest configured device root that lexically contains ``path`` (canonical containment on the
    device itself is checked by mod_android before every transfer)."""
    hits = [r for r in device_roots() if path == r or path.startswith(r.rstrip("/") + "/")]
    return max(hits, key=len) if hits else None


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
