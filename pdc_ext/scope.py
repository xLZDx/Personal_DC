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
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from . import state_root
from .control import store, _under

from dc_v2.winops.common import safe_path
from personal_dc.policy import batch_checks, link_names, refuse_sensitive_read


REPO_ROOT = Path(__file__).resolve().parents[1]
CODE_PACKAGES = ("pdc_ext", "dc_v2", "personal_dc")

# Windows system locations that no write tool may touch (fs_path write=True). dc_v2 already refuses the
# first, fifth, sixth and seventh through ``protected_write_prefixes``; Boot, Recovery and System Volume
# Information are added here so open owner mode does not depend on the dc_v2 defaults.
SYSTEM_WRITE_PREFIXES = ("C:\\Windows", "C:\\Boot", "C:\\Recovery", "C:\\System Volume Information",
                         "C:\\Program Files", "C:\\Program Files (x86)", "C:\\ProgramData")


def _install_open_policy_overlay() -> None:
    """Open owner mode: the reused v1/dc_v2 ``Policy`` (``safe_path``) only knows the production
    ``allowed_roots``. In THIS process (the extension backend) the owner's ``fs_roots`` are added to them
    while ``open_mode`` is ON. Production policy files are not touched; the protected components, names,
    credential suffixes, control state and gateway control folders stay refused by ``Policy`` itself. An
    unreadable state or ``open_mode`` OFF leaves the production roots exactly as they were."""
    import personal_dc.policy as v1policy

    original = v1policy.policy_config
    if getattr(original, "pdc_ext_open_overlay", False):
        return

    def policy_config() -> dict[str, Any]:
        cfg = original()
        try:
            state = store().read()
            if state.get("open_mode"):
                cfg = {**cfg, "allowed_roots": [*cfg["allowed_roots"], *state["scopes"]["fs_roots"]]}
        except Exception:  # fail closed: production roots only
            pass
        return cfg

    policy_config.pdc_ext_open_overlay = True  # type: ignore[attr-defined]
    v1policy.policy_config = policy_config


_install_open_policy_overlay()


def op_open_mode() -> bool:
    """True when the running operation was admitted under open owner mode (the flag is fixed at admission)."""
    from .gate import current_op

    op = current_op()
    return bool(op is not None and op.open_mode)


def _on_c_drive(path: Path | str) -> bool:
    return os.path.splitdrive(os.path.normcase(os.path.abspath(os.fspath(path))))[0] == "c:"


def deny_c_delete(*paths: Path | str) -> None:
    """Open owner mode hard deny: no dedicated file tool may delete or destroy data on drive C: (delete,
    the source of a move that leaves C:, replacement of an existing file). Deletion on D: stays allowed.
    Outside open mode the existing approval flow decides, unchanged. NOT enforceable for terminal commands."""
    if op_open_mode() and any(_on_c_drive(p) for p in paths):
        raise ValueError("DELETE_ON_C_DENIED")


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


# PM-S1-08-R4: ONE reservation mechanism (one Condition). Lock order: NAMESPACE_LOCK first, then a reservation;
# every wait on the Condition is bounded (PROJECT_BUSY), so no ordering can block forever.
#   _BUSY    : active executions, normalized realpath root -> [owner thread id, re-entry depth]
#   _WRITERS : active writers, [owner thread id, normalized realpath path, re-entry depth]
_BUSY: dict[str, list[int]] = {}
_WRITERS: list[list[Any]] = []
_BUSY_CV = threading.Condition()


def _busy_norm(p: Path | str) -> str:
    return os.path.normcase(os.path.realpath(os.fspath(p))).rstrip(chr(92) + "/")


def _overlap(a: str, b: str) -> bool:
    """Equal, ancestor or descendant."""
    return a == b or a.startswith(b + os.sep) or b.startswith(a + os.sep)


@contextlib.contextmanager
def exec_guard(project: Path | str, *, timeout: float = 5.0):
    """Mark ``project`` busy for the duration of an execution. Re-entrant for the same thread. Before it
    registers it waits (at most ``timeout`` seconds, then PROJECT_BUSY) until no OTHER execution overlaps
    (equal, parent or child project) and no writer holds a reservation overlapping the project; once registered,
    new writers wait/are refused, so none can start after the caller's manifest verification."""
    key, me = _busy_norm(project), threading.get_ident()
    deadline = time.monotonic() + timeout
    with _BUSY_CV:
        while True:
            ent = _BUSY.get(key)
            if ent is not None and ent[0] == me:
                ent[1] += 1
                break
            if (not any(o[0] != me and _overlap(k, key) for k, o in _BUSY.items())
                    and not any(_overlap(w[1], key) for w in _WRITERS)):
                _BUSY[key] = [me, 1]
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PermissionError("PROJECT_BUSY")
            _BUSY_CV.wait(remaining)
    try:
        yield
    finally:
        with _BUSY_CV:
            ent = _BUSY[key]
            ent[1] -= 1
            if ent[1] <= 0:
                del _BUSY[key]
            _BUSY_CV.notify_all()


@contextlib.contextmanager
def write_reservation(*paths: Path | str, timeout: float = 5.0):
    """Hold a write reservation on ``paths`` from before the pre-publication checks through the ACTUAL mutation
    (final link/rename/replace/delete/move). Waits (bounded, then PROJECT_BUSY) until no active execution root
    overlaps any path; while held, :func:`exec_guard` cannot register over them. Re-entrant per thread."""
    me = threading.get_ident()
    keys = list(dict.fromkeys(_busy_norm(p) for p in paths))
    deadline = time.monotonic() + timeout
    mine: list[list[Any]] = []
    with _BUSY_CV:
        while True:
            held = {w[1] for w in _WRITERS if w[0] == me}
            # PM-S1-06-R5: writers are mutually exclusive on overlapping paths (equal, ancestor, descendant); all
            # of this call's paths are checked and taken together under the one Condition (all-or-nothing), so two
            # multi-path calls in opposite order cannot deadlock (a wait is bounded and releases the Condition).
            if (not any(_overlap(k, r) for k in keys if k not in held for r in _BUSY)
                    and not any(w[0] != me and _overlap(k, w[1]) for k in keys for w in _WRITERS)):
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PermissionError("PROJECT_BUSY")
            _BUSY_CV.wait(remaining)
        for k in keys:
            ent = next((w for w in _WRITERS if w[0] == me and w[1] == k), None)
            if ent is None:
                ent = [me, k, 0]
                _WRITERS.append(ent)
            ent[2] += 1
            mine.append(ent)
    try:
        yield
    finally:
        with _BUSY_CV:
            for ent in mine:
                ent[2] -= 1
                if ent[2] <= 0 and ent in _WRITERS:
                    _WRITERS.remove(ent)
            _BUSY_CV.notify_all()


def _busy_check(path: Path | str) -> None:
    """Early refusal (PROJECT_BUSY) of a path inside a busy project root, or an ancestor of one. Only the fast
    path: the authoritative exclusion is :func:`write_reservation`."""
    with _BUSY_CV:
        roots = list(_BUSY)
    if not roots:
        return
    p = _busy_norm(path)
    for r in roots:
        if _overlap(p, r):
            raise PermissionError("PROJECT_BUSY")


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
    for item in (path, *link_names(path)):  # a hard link carries the rules of every name of the file
        if _under(str(item), [str(state_root())]):
            raise ValueError("PATH_IN_PROTECTED_CONTROL_STATE")
        if write and (write_protected(item) or _under(str(state_root()), [str(item)])):
            raise ValueError("PATH_IN_PROTECTED_CODE")
        if write and _under(str(item), list(SYSTEM_WRITE_PREFIXES)):
            raise ValueError("PROTECTED_WINDOWS_LOCATION")
    if write:
        _busy_check(path)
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


def read_path(raw: str) -> Path:
    """``fs_path`` for a tool that reads the file's contents: secrets and credential stores are refused."""
    path = fs_path(raw)
    refuse_sensitive_read(path)
    return path


def entry_ok(path: Path | str, *, write: bool = False, read: bool = False) -> bool:
    """One entry met during a recursive walk: never a link, and allowed by the full shared policy
    (``fs_path``: owner roots, extension state, v1 secret/credential denylist, reparse chain, and for
    ``write`` the protected code). A broken control state still raises (fail closed for the whole call)."""
    if is_link(path):
        return False
    try:
        resolved = fs_path(str(path), write=write)
        if read:
            refuse_sensitive_read(resolved)
    except (ValueError, PermissionError, OSError):
        return False
    return True


# PM-S1-03-R2: one process-wide lock serializes the extension's own filesystem namespace mutations (move,
# rename, copy, archive create/extract, delete) so two extension operations cannot swap names under each other.
NAMESPACE_LOCK = threading.RLock()


def scoped_walk(base: Path, *, max_depth: int | None = None, skip_names: tuple[str, ...] = (),
                write: bool = False, read: bool = False, identities: dict[Path, os.stat_result] | None = None):
    """Walk ``base`` (already checked with ``fs_path``) without following links. Yields
    ``(directory, files, refused)`` where every listed file and every descended directory passed
    :func:`entry_ok` (with ``write`` for a move/delete source); ``refused`` counts the entries skipped by the
    policy or because they are links. With ``read`` (contents will be read) secrets are refused too. ``identities`` (optional) receives each listed file's ``os.lstat`` taken
    BEFORE its validation, so a consumer can prove with :func:`open_verified` that it opens the same file."""
    roots: dict[str, Path] = {}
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
            try:
                pre = os.lstat(p)
            except OSError:
                refused += 1
                continue
            with batch_checks(roots):
                allowed = entry_ok(p, write=write, read=read)
            if not allowed:
                refused += 1
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    if max_depth is None or depth < max_depth:
                        subdirs.append(p)
                elif e.is_file(follow_symlinks=False):
                    files.append(p)
                    if identities is not None:
                        identities[p] = pre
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


def private_stage(prefix: str = "stage-") -> Path:
    """PM-S1-08-R5: a private, exclusively created, owner-only staging file under the extension state
    (``run/tmp``), OUTSIDE every user project: long transfers write here and need no project reservation;
    the result is published with :func:`copy_file_new`. The caller always deletes it in ``finally``."""
    work = state_root() / "run" / "tmp"
    work.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=prefix, suffix=".stage", dir=str(work))
    os.close(fd)
    return Path(name)


def _pre_publish(*paths: Path | str) -> None:
    """PM-S1-06-R3: right before the final publication step: busy project, the operation is still allowed
    (checkpoint is a no-op outside an operation) and the destination is still in scope (``fs_path`` write)."""
    from .gate import checkpoint

    for p in paths:
        _busy_check(p)
    checkpoint()
    for p in paths:
        fs_path(str(p), write=True)


def rename_new(src: Path | str, dest: Path | str, *, recheck: bool = True) -> None:
    """No-replace rename (file or directory): Windows ``os.rename`` is MoveFileEx without
    MOVEFILE_REPLACE_EXISTING and fails when ``dest`` exists -> ``DESTINATION_EXISTS``. Refused on other
    platforms, where ``os.rename`` silently replaces (fail closed). The reservation covers check -> rename."""
    if os.name != "nt":
        raise OSError("NO_REPLACE_RENAME_UNAVAILABLE")
    with write_reservation(dest):
        if recheck:
            _pre_publish(dest)
        try:
            os.rename(src, dest)
        except FileExistsError:
            raise ValueError("DESTINATION_EXISTS") from None


def publish_new(tmp: Path, dest: Path) -> None:
    """Atomically publish ``tmp`` as ``dest`` only when ``dest`` does not exist (routine writes never
    overwrite). ``os.link`` fails if the name exists; without hard links (PM-S1-10-R2) a no-replace rename
    publishes it, which also fails if the name exists. ``tmp`` is gone afterwards in every outcome."""
    try:
        with write_reservation(dest):
            _pre_publish(dest)
            try:
                os.link(tmp, dest)
            except FileExistsError:
                raise ValueError("DESTINATION_EXISTS") from None
            except OSError:
                rename_new(tmp, dest, recheck=False)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def publish(tmp: Path, dest: Path, *, replace: bool) -> None:
    """``replace=True`` only on the approved destructive path (atomic replacement); otherwise no overwrite."""
    if replace:
        try:
            with write_reservation(dest):
                _pre_publish(dest)
                deny_c_delete(dest)  # overwriting destroys the old content
                os.replace(tmp, dest)
        except BaseException:  # PM-S1-06-R3: scope/state/busy refusals (not only OSError) must not leave the temp file
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    else:
        publish_new(tmp, dest)


def write_bytes_new(dest: Path, data: bytes, *, replace: bool = False) -> None:
    with write_reservation(dest):  # covers the parent creation, the temp file and the publication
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


def _is_plain_file(st: os.stat_result) -> bool:
    return stat.S_ISREG(st.st_mode) and not (getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def lstat_identity(path: Path | str) -> os.stat_result:
    """``os.lstat`` of a validated source file; refuses a link/reparse point or a non-regular file."""
    st = os.lstat(path)
    if not _is_plain_file(st):
        raise ValueError(f"CHANGED_DURING_OPERATION:{path}")
    return st


def open_verified(path: Path | str, expected: os.stat_result):
    """PM-S1-03-R2: open a file that was validated earlier and prove it is still the same object: the opened
    handle's identity (st_ino, st_dev) must equal the ``os.lstat`` taken at validation, and the name must not
    have become a link. An unverifiable identity (st_ino 0) is refused too. Returns a binary file object."""
    fh = open(path, "rb")
    try:
        got = os.fstat(fh.fileno())
        if (not _is_plain_file(expected) or not expected.st_ino or is_link(path)
                or (got.st_ino, got.st_dev) != (expected.st_ino, expected.st_dev)):
            raise ValueError(f"CHANGED_DURING_OPERATION:{path}")
    except BaseException:
        fh.close()
        raise
    return fh


def copy_file_new(src: Path, dest: Path, *, replace: bool = False, checkpoint: Any = None,
                  src_identity: os.stat_result | None = None) -> None:
    """Copy ``src`` to ``dest`` via a temp file in the destination folder; never overwrites unless
    ``replace`` (approved destructive path). With ``src_identity`` the source is opened by
    :func:`open_verified` (same file as validated, else CHANGED_DURING_OPERATION)."""
    with write_reservation(dest):  # temp file and publication under one reservation
        inp = open_verified(src, src_identity) if src_identity is not None else open(src, "rb")
        try:
            tmp, fh = temp_beside(dest)
        except BaseException:
            inp.close()
            raise
        try:
            with fh, inp:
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
