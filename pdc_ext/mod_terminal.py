"""Windows Terminal module.

Reuses ``dc_v2.winops.command_tools`` / ``process_tools`` (Job objects, paged output, timeouts, cancel) and
adds module classification, the unmediated-path rule and interactive sessions.
"""
from __future__ import annotations

import contextlib
import os
import stat
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .classify import classify_argv, classify_shell, trusted_tool
from .gate import GATE, Cancelled, TreeUnverified, current_op, file_sha256, gated
from .scope import fs_path, mentions_protected_state
from . import proc as proc_mod
from . import unresolved
from .proc import child_env

from dc_v2.winops import command_tools, procs
from dc_v2.winops.common import WORKSPACE_WRITE, limit
from dc_v2.winops.process_tools import get_managed, read_output, stop_managed, wait_done, TERMINAL

SESSION_MAX_S = 1800
SESSION_BUFFER = 1_000_000
SESSION_KEEP_CLOSED_S = 600  # a closed session stays readable (final output, exit status) this long
_SESSIONS: dict[str, "Session"] = {}
_SLOCK = threading.Lock()


MAX_BOUND_FILES = 16
SEND_TIMEOUT_S = 10.0


def _bound_files(argv: list[str], exe: str, cwd: str) -> dict[str, str]:
    """SHA-256 of the executable and of every argument that names an existing file (scripts, inputs)."""
    out = {exe: file_sha256(exe)}
    for a in argv[1:]:
        if len(out) >= MAX_BOUND_FILES or not a or a.startswith("-") or len(a) > 1000:
            continue
        try:
            p = Path(a) if Path(a).is_absolute() else Path(cwd) / a
            if p.is_file():
                out[str(p.resolve())] = file_sha256(p)
        except (OSError, ValueError):
            continue
    return out


def _verify_bound(argv: list[str], exe: str, cwd: str) -> None:
    """Right before the process starts: the approved executable/script content is unchanged."""
    op = current_op()
    if op is not None and op.open_mode:
        return  # open owner mode: nothing was approved, so there is no approved content to compare with
    expected = op.params.get("bound_files_sha256") if op is not None else None
    if expected is not None and expected != _bound_files(argv, exe, cwd):
        raise PermissionError("CONTENT_CHANGED_SINCE_APPROVAL:bound_files_sha256")


def _classify(params: dict[str, Any]) -> tuple[set[str], str]:
    shell = params.get("shell") or "exec"
    if shell == "exec":
        argv = params.get("argv") or []
        mods, risk, exe = classify_argv(argv)
        if "git" in mods:
            # PM-S1-02-R3: git run through the terminal catalog has neither the hardened environment
            # (GIT_CONFIG_GLOBAL/NOSYSTEM, pinned git) nor a config check that trusts nothing: never routine.
            # The dedicated project_git_status / project_git_log / project_git_diff tools (mod_dev) are the routine path.
            risk = "unmediated"
        if risk != "routine":  # the approval digest covers the exact executable and script content
            params["bound_files_sha256"] = _bound_files(argv, exe, _cwd(params.get("cwd", "")))
        return mods, risk
    text = params.get("command") or ""
    if mentions_protected_state(text):
        raise ValueError("SCRIPT_TOUCHES_PROTECTED_CONTROL_STATE")
    return classify_shell(shell)


def git_read_risk(cwd: Path) -> str | None:
    """dc_v2's git config/containment check, except that hooks are ignored: read subcommands
    (status, log, diff, show...) never run hooks, while fsmonitor, pagers, diff drivers and textconv still count."""
    import subprocess as sp
    from dc_v2.winops.process_tools import (_git_containment_risk, build_env, config_risk_from_listing,
                                            resolve_exe, trusted_config_origins)
    env = build_env(None)
    try:
        pinned = trusted_tool("git")  # PM-S1-05: the pinned git.exe the catalog runs, never a PATH look-up
        if not pinned:
            return "TOOL_NOT_PINNED:git"
        exe = resolve_exe(pinned, env)
        done = sp.run([str(exe), "config", "--list", "--show-scope", "--show-origin"], cwd=str(cwd), env=env,
                      stdin=sp.DEVNULL, capture_output=True, timeout=10, check=False,
                      creationflags=sp.CREATE_NO_WINDOW)
    except Exception:
        return "GIT_CONFIG_UNAVAILABLE"
    if done.returncode != 0:
        return "GIT_CONFIG_UNREADABLE"
    listing = "\n".join(line for line in done.stdout.decode("utf-8", errors="replace").splitlines()
                         if "core.hookspath=" not in line.casefold())
    return config_risk_from_listing(listing, trusted_config_origins(env, exe)) or _git_containment_risk(exe, cwd, env)


_GONE = ("exited", "identity_changed")


def _probe(pid: Any, created: Any) -> str:
    """PM-S1-18-R5: identity-aware probe. exited / identity_changed = gone; termination_failed = alive;
    access_denied (or any query failure) = unverifiable. Never the boolean ``procs.is_alive``."""
    try:
        return proc_mod.probe_outcome(int(pid), int(created))
    except Exception:
        return "access_denied"


def _identity_problem(pid: Any, created: Any, root: bool) -> str | None:
    outcome = _probe(pid, created)
    if outcome in _GONE:
        return None
    if outcome == "termination_failed":
        return "ROOT_STILL_ALIVE" if root else "ORPHAN_ALIVE"
    return "ROOT_UNVERIFIED" if root else "ORPHAN_UNVERIFIED"


def _identities(meta: Any) -> list[tuple[int, int, str | None, bool]]:
    """Recorded (pid, created, exe, is_root) identities of a record; tolerant of invalid shapes (orphans first)."""
    out: list[tuple[int, int, str | None, bool]] = []
    if not isinstance(meta, dict):
        return out

    def ok(pid: Any, created: Any) -> bool:
        return all(isinstance(v, int) and not isinstance(v, bool) for v in (pid, created))

    orphans = meta.get("orphans")
    for item in orphans if isinstance(orphans, list) else []:
        if isinstance(item, dict) and ok(item.get("pid"), item.get("created")):
            out.append((item["pid"], item["created"], None, False))
    if ok(meta.get("pid"), meta.get("created")):
        exe = meta.get("exe")
        out.append((meta["pid"], meta["created"], exe if isinstance(exe, str) and exe else None, True))
    return out


def _union(*groups: list[tuple[int, int, str | None, bool]]) -> list[tuple[int, int, str | None, bool]]:
    seen: dict[tuple[int, int], tuple[int, int, str | None, bool]] = {}
    for group in groups:
        for pid, created, exe, root in group:
            key = (pid, created)
            prev = seen.get(key)
            seen[key] = (pid, created, exe or (prev[2] if prev else None), root or bool(prev and prev[3]))
    items = list(seen.values())
    return [i for i in items if not i[3]] + [i for i in items if i[3]]  # root last


def _identities_problem(ids: list[tuple[int, int, str | None, bool]]) -> str | None:
    for pid, created, _exe, root in ids:
        problem = _identity_problem(pid, created, root)
        if problem:
            return problem
    return None


def _owner_problem(meta: Any) -> str | None:
    """PM-S1-18-R9: the legacy ownership guard (dc_v2 process_tools.stop_managed): the record's Windows owner must
    be the current user. A missing, unreadable or foreign owner means no identity of that record is imported,
    registered or terminated by the extension."""
    owner = meta.get("owner") if isinstance(meta, dict) else None
    if not isinstance(owner, str) or not owner:
        return "PROCESS_OWNER_MISSING"
    try:
        me = procs.current_user()
    except Exception:
        return "PROCESS_OWNER_UNVERIFIABLE"
    return None if owner == me else "PROCESS_OWNER_MISMATCH"


def _stop_verified(managed: Any, reason: str) -> dict[str, Any]:
    """PM-S1-18-R2 cancel callback: stop_managed with an explicit verified result. STOPPED / ALREADY_EXITED
    only when the managed process reached a terminal state and dc_v2 reported no incomplete stop; otherwise
    status STOP_INCOMPLETE (the gate counts it as a failed attempt and retries).

    PM-S1-18-R5: the recorded identities (in-memory AND durable) are snapshotted before the legacy stop, and
    the final verification probes the union of that snapshot and the re-read durable record, so a stop that
    drops or rewrites an identity cannot hide a survivor; an unreadable durable record is never a success."""
    mid = managed.meta.get("id")
    owner_problem = _owner_problem(managed.meta)
    if owner_problem is not None:  # PM-S1-18-R9: before any registration, termination or legacy call
        return {"id": mid, "state": managed.meta.get("state"), "status": "STOP_INCOMPLETE",
                "stop_incomplete": owner_problem}
    durable0 = _reread_meta(managed)
    if durable0 is not None:  # PM-S1-18-R10: the durable record is a second identity source; same owner guard
        owner_problem = _owner_problem(durable0)
        if owner_problem is not None:
            return {"id": mid, "state": managed.meta.get("state"), "status": "STOP_INCOMPLETE",
                    "stop_incomplete": owner_problem}
    snapshot = _union(_identities(managed.meta), _identities(durable0))
    # PM-S1-18-R6: identities go into the extension-owned durable registry BEFORE the legacy stop (which may
    # drop an unqueryable orphan from dc_v2's metadata) and leave it only when the probe proves them gone.
    reg_error: str | None = None
    try:
        snapshot = _union(snapshot, unresolved.add(mid, snapshot))
    except unresolved.RegistryError as exc:
        reg_error = str(exc)
        # PM-S1-18-R7: the identities could not be made durable, so the legacy stop (which may erase them from
        # dc_v2's metadata) must not run unless they are proven gone. Terminate by identity (never the legacy stop).
        _terminate_identities(snapshot)
        if any(_probe(p, c) not in _GONE for p, c, _e, _r in snapshot):
            return {"id": mid, "state": managed.meta.get("state"), "status": "STOP_INCOMPLETE",
                    "stop_incomplete": reg_error}
        reg_error = None  # every identity is proven gone: nothing left to lose, the legacy cleanup is safe
    res = stop_managed(managed, reason)
    if res.get("status") == "STOP_INCOMPLETE":
        return res
    if managed.meta.get("state") not in TERMINAL:
        return {**res, "status": "STOP_INCOMPLETE", "stop_incomplete": "STILL_RUNNING"}
    # PM-S1-18-R4: stop_managed on a terminal record may leave the original root (or recorded orphans) alive.
    # Terminate them by verified identity, then verify the re-read record again; only a clean tree is a success.
    durable = _reread_meta(managed)
    ids = _union(snapshot, _identities(managed.meta), _identities(durable))
    if _tree_problem(managed.meta) is not None or _identities_problem(ids) is not None:
        _terminate_identities(ids)
        durable = _reread_meta(managed)
        ids = _union(ids, _identities(durable))
    if durable is None:
        return {**res, "status": "STOP_INCOMPLETE", "stop_incomplete": "METADATA_UNREADABLE"}
    problem = _tree_problem(durable) or _identities_problem(ids)
    if problem is None:
        problem = reg_error or _registry_problem(mid)  # the registry may hold more than the records list
    if problem is not None:
        with contextlib.suppress(unresolved.RegistryError):
            _settle(mid, ids)  # keep unresolved ones registered, drop the proven-gone ones
        return {**res, "status": "STOP_INCOMPLETE", "stop_incomplete": problem}
    return {**res, "status": "ALREADY_EXITED" if res.get("already_ended") else "STOPPED"}


def _settle(mid: Any, ids: list[tuple[int, int, str | None, bool]]) -> None:
    """Remove from the registry exactly the identities the probe proves exited / identity_changed."""
    unresolved.remove(mid, [(p, c) for p, c, _e, _r in ids if _probe(p, c) in _GONE])


def _registry_problem(mid: Any) -> str | None:
    """PM-S1-18-R6: why the registered identities of ``mid`` are not all proven gone, or None. Proven-gone
    ones are dropped (and an emptied id disappears); an unreadable or unwritable registry is unverifiable."""
    try:
        rows = unresolved.entries(mid)
        if not rows:
            return None
        problem = _identities_problem(rows)
        _settle(mid, rows)
        return problem
    except unresolved.RegistryError as exc:
        return str(exc)


def _reread_meta(managed: Any) -> dict[str, Any] | None:
    """PM-S1-17-R5: the DURABLE metadata of a managed record, or None when the file cannot be read, is not a
    valid record (schema) or belongs to another id. There is no fallback to the in-memory copy: that copy is
    diagnostics / identity snapshot only, never verification evidence."""
    from dc_v2.winops.common import read_json, state_subdir

    try:
        data = read_json(state_subdir("procs") / str(managed.meta.get("id")) / "meta.json", None)
    except Exception:
        return None
    if not isinstance(data, dict) or data.get("id") != managed.meta.get("id") or _record_problem(data) is not None:
        return None
    return data


def _terminate_recorded(meta: dict[str, Any]) -> None:
    """Terminate the recorded root and orphans of one record (see ``_terminate_identities``)."""
    _terminate_identities(_union(_identities(meta)))


def _terminate_identities(ids: list[tuple[int, int, str | None, bool]]) -> None:
    """Terminate each identity only if (pid, creation time) still match; a root also only if its image path
    (when readable) is the recorded executable. Anything not provably gone is attempted (access_denied too).
    Waits briefly for the exits."""
    for pid, created, exe, is_root in ids:
        try:
            if _probe(pid, created) in _GONE:
                continue
            if is_root and exe:
                image = procs.image_path(pid)
                if image and os.path.normcase(os.path.abspath(image)) != os.path.normcase(os.path.abspath(exe)):
                    continue  # identity doubt: fail closed, leave it to the final verification
            procs.terminate_exact(pid, created)
        except Exception:
            continue
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if all(_probe(p, c) in _GONE for p, c, _e, _r in ids):
            break
        time.sleep(0.05)


def _record_problem(meta: Any) -> str | None:
    """PM-S1-17-R4: the required schema of a process record (what process_tools writes); names only, no values."""
    def ident(pid: Any, created: Any) -> bool:
        return all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in (pid, created))

    if not isinstance(meta, dict):
        return "NOT_A_RECORD"
    if not isinstance(meta.get("id"), str) or not meta.get("id") or not isinstance(meta.get("state"), str):
        return "MISSING_KEYS:id/state"
    pid, created = meta.get("pid"), meta.get("created")
    if pid is None and created is None:
        if meta["state"] in TERMINAL and meta["state"] != "failed_to_start":
            return "IDENTITY_MISSING:pid/created"
    elif not ident(pid, created):
        return "IDENTITY_INVALID:pid/created"
    elif "job_name" not in meta and not meta.get("job_clean"):
        return "MISSING_KEYS:job_name"
    elif meta.get("job_name") is not None and not isinstance(meta.get("job_name"), str):
        return "IDENTITY_INVALID:job_name"
    orphans = meta.get("orphans", [])
    if not isinstance(orphans, list) or not all(isinstance(o, dict) and ident(o.get("pid"), o.get("created"))
                                                for o in orphans):
        return "IDENTITY_INVALID:orphans"
    return None


def _cwd(raw: str) -> str:
    return str(fs_path(raw)) if raw else r"D:\Temp"


def _start(shell: str, command: str, argv: list[str] | None, cwd: str, timeout_s: int) -> Any:
    if shell == "exec":
        _, _, exe = classify_argv(argv or [])
        workdir = _cwd(cwd)
        _verify_bound(list(argv or []), exe, workdir)
        argv = [exe] + list((argv or [])[1:])
        managed = command_tools._start("exec", "", argv, workdir, timeout_s, WORKSPACE_WRITE, None, None, "exec")
    else:
        workdir = _cwd(cwd)
        managed = command_tools._start(shell, command, None, workdir, timeout_s, WORKSPACE_WRITE, None, None, shell)
    if isinstance(managed, dict):  # dc_v2 refused (deletion policy etc.)
        return managed
    return managed


@gated({"terminal"}, classify=_classify, grant="terminal_catalog", cancellable=True)
def command_execute(shell: str = "exec", argv: list[str] | None = None, command: str = "", cwd: str = "",
                    timeout_s: int = 60, max_chars: int = 30000, approval_id: str | None = None) -> dict[str, Any]:
    """Run a command to completion with bounded output and its exit code.

    shell: exec (argument vector in ``argv``, no shell), powershell or cmd (free text in ``command``).
    Catalog commands (System32 diagnostics, adb devices, docker/compose read, flutter/wsl info,
    tool --version) run under the owner's standing grant. git is NOT in the routine catalog: use the project_git_status,
    project_git_log and project_git_diff tools. Any other executable, any git command,
    PowerShell/CMD text and any interpreter is *unmediated*: it needs a one-time operator approval
    (returned as APPROVAL_REQUIRED with approval_id) and is refused while any module is OFF.
    Disabled modules and Emergency Stop cancel the process tree.
    """
    managed = _start(shell, command, argv, cwd, timeout_s)
    if isinstance(managed, dict):
        return managed
    op = current_op()
    if op is not None:
        op.on_cancel(lambda: _stop_verified(managed, "cancelled_by_control_center"))
    deadline = time.monotonic() + max(1, min(int(timeout_s), limit("max_timeout_s"))) + 15
    timed_out = False
    stop: dict[str, Any] = {}
    while not wait_done(managed, 0.25):
        if op is not None and op.cancelled:
            _stop_verified(managed, "cancelled_by_control_center")  # PM-S1-18-R7: registration-first verified stop
            raise Cancelled(f"OPERATION_CANCELLED:{op.reason}")
        if time.monotonic() > deadline:
            # never leave a process running after the call returned
            stop = _stop_verified(managed, "timed_out")  # PM-S1-18-R7: registration-first verified stop
            wait_done(managed, 5)
            timed_out = True
            break
    result = command_tools._result(managed, max_chars)
    if timed_out and isinstance(result, dict):
        result = {**result, "timed_out": True}
        if stop.get("status") == "STOP_INCOMPLETE":
            result["stop_incomplete"] = stop.get("stop_incomplete")
    return result


@gated({"terminal"}, classify=_classify, grant="terminal_catalog", cancellable=True)
def command_start(shell: str = "exec", argv: list[str] | None = None, command: str = "", cwd: str = "",
                  timeout_s: int = 600, approval_id: str | None = None) -> dict[str, Any]:
    """Start a command in the background (same rules as command_execute); poll command_status/output."""
    managed = _start(shell, command, argv, cwd, timeout_s)
    if isinstance(managed, dict):
        return managed
    with contextlib.suppress(unresolved.RegistryError):  # best effort; _stop_verified registers again (fail closed)
        unresolved.add(managed.meta.get("id"), _identities(managed.meta))
    op = current_op()
    if op is not None:
        GATE.adopt_background(op, managed.meta["id"],
                              lambda: _stop_verified(managed, "cancelled_by_control_center"),
                              lambda: _background_done(managed))
    return {"status": "STARTED", **command_tools.public_meta(managed.meta)}


def _tree_problem(meta: dict[str, Any]) -> str | None:
    """PM-S1-18-R3 / PM-S1-17-R3: why the process tree of a TERMINAL record is not verifiably gone, or None.
    Checked: an unfinished stop, the root and every recorded descendant by (pid, creation time) identity, and
    the named Job (members; unreachable without a clean marker counts as unverifiable)."""
    from dc_v2.winops import process_tools as pt

    bad = _record_problem(meta)
    if bad:
        return f"RECORD_INVALID:{bad}"
    if meta.get("stop_incomplete"):
        return f"STOP_INCOMPLETE:{meta.get('stop_incomplete')}"
    pid, created = meta.get("pid"), meta.get("created")
    if pid and created:
        problem = _identity_problem(pid, created, True)
        if problem:
            return problem
    for item in meta.get("orphans") or []:
        if not isinstance(item, dict):
            return "ORPHAN_UNVERIFIED"
        problem = _identity_problem(item.get("pid"), item.get("created"), False)
        if problem:
            return problem
    if meta.get("job_name") and not pt._holder_clean(meta):
        job = pt._open_owned_job(meta)
        if job is None:
            return "JOB_UNREACHABLE"
        try:
            if [p for p in job.pids() if not pt._is_root(meta, p)] or not job.query_ok:
                return "JOB_MEMBERS_ALIVE"
        finally:
            job.close()
    return None


def _background_done(managed: Any) -> Any:
    """Watcher done_check of command_start: (done, result) so a non-zero exit is finished FAILED.

    PM-S1-18-R3: a terminal state counts as done only when the process tree is verifiably gone; otherwise
    TreeUnverified makes the watcher cancel the op (the stop is retried up to CANCEL_MAX_ATTEMPTS) and keep it
    registered until that cancellation is settled."""
    state = managed.meta["state"]
    if state not in TERMINAL:
        return False
    problem = _tree_problem(managed.meta) or _registry_problem(managed.meta.get("id"))
    if problem:
        raise TreeUnverified(f"TERMINATION_UNVERIFIED:{problem}")
    if state == "stopped":  # command_cancel or a stop by the owner
        return True, "STOPPED"
    result: dict[str, Any] = {"exit_code": managed.meta.get("exit_code"), "timed_out": state == "timed_out"}
    if state in ("failed_to_start", "output_limit"):
        result["status"] = "FAILED"
    elif result["exit_code"] is None and not result["timed_out"]:
        result["status"] = "UNKNOWN"  # exit code lost (exited_unknown): never reported as OK
    return True, result


@gated({"terminal"})
def command_status(command_id: str) -> dict[str, Any]:
    """State, exit code and timing of a command started with command_start."""
    return command_tools.command_status(command_id)


@gated({"terminal"})
def command_output(command_id: str, stream: str = "stdout", offset: int = 0, max_bytes: int = 16384) -> dict[str, Any]:
    """Paginated output (byte-offset cursors) of a background command."""
    return read_output(get_managed(command_id, "command"), stream, offset, max_bytes)


@gated({"terminal"})
def command_cancel(command_id: str) -> dict[str, Any]:
    """Cancel a background command and terminate its process tree."""
    # PM-S1-18-R7: the same registration-first verified stop as Emergency Stop (never the bare legacy cancel)
    return _stop_verified(command_tools._command(command_id), "stopped")


@gated({"terminal"})
def command_history(limit_rows: int = 30, state: str = "") -> dict[str, Any]:
    """Recent managed commands (newest first) with redacted summaries."""
    return command_tools.command_history(limit_rows, state)


# ---------------------------------------------------------------- interactive sessions
class Session:
    def __init__(self, sid: str, argv: list[str], cwd: str) -> None:
        self.id = sid
        self.argv = argv
        self.buf = bytearray()
        self.base = 0  # byte offset of buf[0] (older output is dropped)
        self.lock = threading.Lock()
        self.closed = False
        self.closed_at: float | None = None
        self._writer: threading.Thread | None = None
        self.job = procs.Job(kill_on_close=True)
        flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP | procs.CREATE_SUSPENDED
        self.proc = subprocess.Popen(argv, cwd=cwd, env=child_env(), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=flags)
        if not self.job.assign(int(self.proc._handle)):
            self.proc.kill()
            raise RuntimeError("JOB_ASSIGNMENT_FAILED")
        procs.resume_process(int(self.proc._handle))
        self.started = time.monotonic()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        assert self.proc.stdout is not None
        while True:
            chunk = self.proc.stdout.read1(65536) if hasattr(self.proc.stdout, "read1") else self.proc.stdout.read(4096)
            if not chunk:
                break
            with self.lock:
                self.buf += chunk
                if len(self.buf) > SESSION_BUFFER:
                    drop = len(self.buf) - SESSION_BUFFER
                    del self.buf[:drop]
                    self.base += drop
            if time.monotonic() - self.started > SESSION_MAX_S:
                self.close()

    def expired(self) -> bool:
        return time.monotonic() - self.started > SESSION_MAX_S

    def done(self) -> bool:
        """Watcher done_check: also enforces the session lifetime when the program is idle (no output).

        PM-S1-16: the session is done only when its Job holds no process. When the root program has exited,
        descendants it left in the Job are terminated here; until the Job is verified empty the session stays
        running (and under the watcher), so a surviving child is never outside the module switches."""
        if self.proc.poll() is None:
            if self.expired() and not self.closed:
                # closing may wait; the watcher calls this under the gate lock, so close in the background
                threading.Thread(target=self.close, name=f"close-{self.id}", daemon=True).start()
            return False
        job = self.job
        if job.handle is None:  # closed: close() terminated the whole Job
            return True
        members = job.pids()
        if members or not job.query_ok:
            job.terminate()  # quick kernel call: the root is gone, its leftovers go with it
            members = job.pids()
            if members or not job.query_ok:
                return False
        return True

    def close(self) -> None:
        with self.lock:
            if self.closed:
                return
            self.closed = True
        try:
            self.job.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        finally:
            self.job.close()
            # Kept in _SESSIONS (readable: final output and end status) until _purge_closed removes it.
            self.closed_at = time.monotonic()

    def stop_verified(self) -> dict[str, Any]:
        """PM-S1-18-R2 cancel callback: close, then report STOPPED only when the root program has exited
        (its kill-on-close Job is closed, so the tree went with it); otherwise STOP_INCOMPLETE (retried)."""
        self.close()
        if self.proc.poll() is None:
            try:
                self.proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    self.proc.kill()
                return {"status": "STOP_INCOMPLETE", "stop_incomplete": "SESSION_STILL_RUNNING", "id": self.id}
        return {"status": "STOPPED", "id": self.id, "exit_code": self.proc.returncode}

    def send(self, data: bytes, timeout: float = SEND_TIMEOUT_S) -> bool:
        """Write with a deadline: a child that stops reading stdin cannot block the caller forever.
        Returns False on timeout (the stuck writer thread ends when the session is closed)."""
        errors: list[BaseException] = []

        def write() -> None:
            try:
                assert self.proc.stdin is not None
                self.proc.stdin.write(data)
                self.proc.stdin.flush()
            except BaseException as exc:  # broken pipe after close
                errors.append(exc)

        with self.lock:  # busy check and writer start are one step: two concurrent sends never interleave
            if self.closed:
                raise RuntimeError("SESSION_CLOSED")
            if self._writer is not None and self._writer.is_alive():
                raise RuntimeError("SESSION_SEND_BUSY")
            writer = threading.Thread(target=write, daemon=True)
            self._writer = writer
            writer.start()
        writer.join(timeout)
        if writer.is_alive():
            return False
        if errors:
            raise errors[0]
        return True


def _session_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    argv = params.get("argv") or []
    mods, _risk, exe = classify_argv(argv)
    params["bound_files_sha256"] = _bound_files(argv, exe, _cwd(params.get("cwd", "")))
    return mods, "unmediated"  # interactive input to any program cannot be mediated


@gated({"terminal"}, classify=_session_classify, cancellable=True)
def terminal_session_start(argv: list[str], cwd: str = "", approval_id: str | None = None) -> dict[str, Any]:
    """Start an interactive program (e.g. ["powershell","-NoLogo"], ["python","-i"], ["wsl"]) with stdin/stdout.

    Always needs an operator approval: approving a shell or interpreter approves any input for the session
    lifetime (max 30 min). Output is buffered (last 1 MB); read it with terminal_session_read.
    """
    _, _, exe = classify_argv(argv)
    workdir = _cwd(cwd)
    _verify_bound(list(argv), exe, workdir)
    sid = "ses-" + uuid.uuid4().hex[:12]
    session = Session(sid, [exe] + list(argv[1:]), workdir)
    with _SLOCK:
        _purge_closed()
        _SESSIONS[sid] = session
    op = current_op()
    if op is not None:
        GATE.adopt_background(op, sid, session.stop_verified, session.done)
    return {"status": "STARTED", "session_id": sid, "pid": session.proc.pid}


def reconcile_orphans() -> dict[str, Any]:
    """PM-S1-17: call once at server startup, before the MCP endpoint accepts calls.

    Managed processes started by ``command_start`` survive a backend restart and dc_v2 re-adopts them into its
    registry, outside this gate (no op, no module check, no watcher). Their authorization (approval epoch,
    modules at admission) is not persisted, so it cannot be verified: every recovered running process of the
    extension state is terminated (verified by creation time / Job) and audited. Interactive sessions and
    ``proc.run`` children use kill-on-close Jobs and die with the old backend, so they need nothing here.
    Returns ``{"stopped": [...], "failed": [...]}``; never raises."""
    from dc_v2.winops import process_tools

    stopped: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    sweep_aborted = False
    rejected: set[Any] = set()  # ids whose record failed the ownership / id validation (PM-S1-18-R10)
    try:  # PM-S1-18-R7: register every unresolved store record BEFORE dc_v2 recovery / retention can prune it
        swept = _register_store(failed, rejected)
    except Exception as exc:
        swept = False
        sweep_aborted = True  # `rejected` may be incomplete: the registry pass must not terminate anything
        failed.append({"record": "procs", "status": "UNVERIFIABLE", "error": f"SWEEP_FAILED:{type(exc).__name__}"})
    inspected = False  # PM-S1-18-R13: retention requires a COMPLETE, successful inspection of the registry
    try:  # PM-S1-18-R6: registered identities first, even when dc_v2 no longer lists them or the record is gone
        inspected = _reconcile_registry(stopped, failed, rejected, terminate=not sweep_aborted) is True  # explicit success only (R14 hardening)
    except Exception as exc:
        failed.append({"record": "unresolved-procs.json", "status": "UNVERIFIABLE",
                       "error": f"REGISTRY_FAILED:{type(exc).__name__}"})
    # PM-S1-18-R12: a record rejected for ownership that still has registry entries is evidence: legacy retention
    # (ensure_recovered) must not delete it, or the next start would see a registry-only identity and kill it.
    owner_blocked = any(f.get("error") == "REGISTRY_ENTRY_NOT_OWNED" for f in failed)
    if not swept or owner_blocked or not inspected:  # retention (and every get_managed) would prune records whose identities are not registered
        GATE._audit_safe("reconcile", "FAILED", stopped=stopped, failed=failed)
        return {"stopped": stopped, "failed": failed}
    try:
        process_tools.ensure_recovered()
        with process_tools._REG_LOCK:
            survivors = [m for m in process_tools._REGISTRY.values()
                         if m.meta.get("recovered") and m.meta.get("state") not in TERMINAL]
    except Exception as exc:
        GATE._audit_safe("reconcile", "FAILED", error=f"{type(exc).__name__}: {exc}"[:300])
        return {"stopped": stopped, "failed": [{"error": f"{type(exc).__name__}: {exc}"[:300]}]}
    verified_ids: set[Any] = set()  # PM-S1-17-R4: skipped by the store walk only after a clean re-verification
    for managed in survivors:
        pid_id = managed.meta.get("id")
        try:
            res = _stop_verified(managed, "pdc_ext_restart_authorization_unverifiable")
            # PM-S1-17-R5: only a successful durable read + schema validation + clean tree is evidence
            durable = _reread_meta(managed)
            ok = (res.get("status") in ("STOPPED", "ALREADY_EXITED") and durable is not None
                  and _tree_problem(durable) is None)
            row = {"id": pid_id, "pid": managed.meta.get("pid"), "state": managed.meta.get("state"),
                   "status": res.get("status") if ok else "STOP_INCOMPLETE"}
            if durable is None:
                row["problem"] = "METADATA_UNREADABLE"
            if ok:
                verified_ids.add(pid_id)
            (stopped if ok else failed).append(row)
        except Exception as exc:
            failed.append({"id": pid_id, "error": f"{type(exc).__name__}: {exc}"[:300]})
    # PM-S1-17-R3: inventory EVERY record of the managed store, not only the re-adopted running ones: a root
    # that exited before the restart (exited_unknown) may have left surviving Job members, and a corrupt
    # record cannot be proven clean. Anything unverifiable is reported in ``failed`` (startup is refused).
    try:
        _reconcile_store(verified_ids, stopped, failed)
    except Exception as exc:
        failed.append({"error": f"INVENTORY_FAILED:{type(exc).__name__}: {exc}"[:300]})
    GATE._audit_safe("reconcile", "FAILED" if failed else "OK", stopped=stopped, failed=failed)
    return {"stopped": stopped, "failed": failed}


def _exists_strict(path: Path, want_dir: bool = False) -> bool:
    """PM-S1-18-R14: True when ``path`` exists (a directory when ``want_dir``), False ONLY for a confirmed
    FileNotFoundError / NotADirectoryError / a non-directory; any other filesystem error propagates so the
    caller treats the record as unreadable instead of absent (``os.path.lexists`` / ``is_dir`` swallow them)."""
    try:
        st = os.stat(path) if want_dir else os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return stat.S_ISDIR(st.st_mode) if want_dir else True


def _register_store(failed: list[dict[str, Any]], rejected: set[Any] | None = None) -> bool:
    """PM-S1-18-R7: registration-first sweep over the managed-process store (read directly from disk, same walk
    as ``_reconcile_store``). Every record that is not a verified-clean terminal record has its identities (root,
    recorded orphans) put into the durable registry before dc_v2's recovery or retention can discard them.
    Returns False when something not proven gone could not be registered (unreadable record, unwritable
    registry); the caller then skips retention and startup is refused. Names/codes only in ``failed``."""
    from dc_v2.winops.common import read_json, state_subdir

    ok = True
    for directory in sorted(state_subdir("procs").iterdir()):
        try:
            if not _exists_strict(directory, want_dir=True):  # PM-S1-18-R14: access errors are not absence
                continue
            meta_file = directory / "meta.json"
            if not _exists_strict(meta_file):
                if rejected is not None:  # PM-S1-18-R12: the owner of this id cannot be verified; its registry
                    rejected.add(directory.name)  # entries are never terminated automatically
                continue  # nothing recorded; retention ignores a directory without meta.json
            meta = read_json(meta_file, None) if meta_file.is_file() else None
        except Exception as exc:
            ok = False
            if rejected is not None:  # PM-S1-18-R11: an unreadable record never clears its registry entries
                rejected.add(directory.name)
            failed.append({"record": f"{directory.name}/meta.json", "status": "UNVERIFIABLE",
                           "error": f"SWEEP_UNREADABLE:{type(exc).__name__}"})
            continue
        if not isinstance(meta, dict):
            ok = False
            if rejected is not None:
                rejected.add(directory.name)
            failed.append({"record": f"{directory.name}/meta.json", "status": "UNVERIFIABLE",
                           "error": "SWEEP_UNPARSEABLE"})
            continue
        try:
            clean = (meta.get("state") in TERMINAL and _record_problem(meta) is None
                     and meta.get("id") == directory.name and _tree_problem(meta) is None)
        except Exception:
            clean = False
        if clean:
            # PM-S1-18-R11: a clean terminal record may still own registry entries (an unresolved orphan the
            # record no longer lists); its owner is validated before the registry pass may terminate them.
            if rejected is not None and (_owner_problem(meta) is not None):
                rejected.add(directory.name)
            continue
        # PM-S1-18-R8: a record that fails the schema or does not belong to its directory is never "handled" by
        # partial registration: the sweep FAILS (retention is skipped, startup refused) so the record stays on
        # disk for the owner. Ownership is checked first: identities of a record whose id differs from its
        # directory name are NOT imported for automatic termination.
        try:
            problem = _record_problem(meta)
        except Exception as exc:
            problem = f"RECORD_CHECK_FAILED:{type(exc).__name__}"
        owned = meta.get("id") == directory.name
        owner_problem = _owner_problem(meta) if owned else None  # PM-S1-18-R9: the legacy Windows-owner guard
        if owner_problem is not None:
            owned = False
        if not owned and rejected is not None:  # PM-S1-18-R10: no registry-based termination for this id
            rejected.add(directory.name)
        if problem is not None or not owned:
            ok = False
            failed.append({"record": f"{directory.name}/meta.json", "status": "UNVERIFIABLE",
                           "error": (owner_problem or "SWEEP_ID_MISMATCH") if not owned else "SWEEP_RECORD_INVALID"})
        ids = _identities(meta) if owned else []
        if not ids:
            if problem is None and owned:
                pass  # valid record with no identity left to register (nothing alive is recorded)
            continue
        try:
            unresolved.add(directory.name, ids)
        except unresolved.RegistryError as exc:
            if any(_probe(p, c) not in _GONE for p, c, _e, _r in ids):
                ok = False
                failed.append({"id": directory.name, "status": "UNVERIFIABLE", "error": str(exc)})
    return ok


def _reconcile_registry(stopped: list[dict[str, Any]], failed: list[dict[str, Any]],
                        rejected: set[Any] | None = None, terminate: bool = True) -> bool:
    """Terminate by identity every registered identity not proven gone, re-probe, and drop the proven ones.
    Unresolved ones (id and pid only) and a corrupt registry go to ``failed`` (startup is refused).
    Returns False when the registry could not be inspected completely (unreadable registry, or an id whose
    processing raised); the caller then skips legacy retention (PM-S1-18-R13)."""
    complete = True
    try:
        data = unresolved.snapshot()
    except unresolved.RegistryError as exc:
        failed.append({"record": "unresolved-procs.json", "status": "UNVERIFIABLE", "error": str(exc)})
        return False
    for mid, rows in data.items():
        if rejected and mid in rejected:  # PM-S1-18-R10: ownership rejected: never terminate automatically
            failed.append({"id": mid, "status": "UNVERIFIABLE", "error": "REGISTRY_ENTRY_NOT_OWNED"})
            continue
        if not terminate:  # PM-S1-18-R15: the sweep aborted, ownership of this id is unknown: no termination
            failed.append({"id": mid, "status": "UNVERIFIABLE", "error": "SWEEP_ABORTED_NO_TERMINATION"})
            complete = False
            continue
        try:
            if any(_probe(p, c) not in _GONE for p, c, _e, _r in rows):
                _terminate_identities(_union(rows))
            left = [r for r in rows if _probe(r[0], r[1]) not in _GONE]
            unresolved.remove(mid, [(p, c) for p, c, _e, _r in rows if (p, c, _e, _r) not in left])
        except Exception as exc:
            failed.append({"id": mid, "status": "UNVERIFIABLE", "error": type(exc).__name__})
            complete = False
            continue
        if left:
            failed.extend({"id": mid, "pid": r[0], "status": "STOP_INCOMPLETE"} for r in left)
        else:
            stopped.append({"id": mid, "status": "REGISTRY_RESOLVED"})
    return complete


def _reconcile_store(skip_ids: set[Any], stopped: list[dict[str, Any]], failed: list[dict[str, Any]]) -> None:
    """Walk the managed-process store directly (production helpers): terminate and verify every record whose
    tree is not verifiably gone; a corrupt/unreadable record is unverifiable (listed by file name only)."""
    from dc_v2.winops import process_tools as pt
    from dc_v2.winops.common import PolicyError, read_json, state_subdir, valid_id

    for directory in sorted(state_subdir("procs").iterdir()):
        if not directory.is_dir() or not valid_id(directory.name) or directory.name in skip_ids:
            continue
        meta_file = directory / "meta.json"
        record = f"{directory.name}/{meta_file.name}"
        try:
            if not os.path.lexists(meta_file):
                # ABSENT metadata: only an entirely empty directory is provably "nothing was ever recorded"
                if any(directory.iterdir()):
                    failed.append({"record": record, "status": "UNVERIFIABLE", "error": "METADATA_ABSENT_WITH_FILES"})
                continue
            if not meta_file.is_file():
                failed.append({"record": record, "status": "UNVERIFIABLE", "error": "NOT_A_FILE"})
                continue
            meta = read_json(meta_file, None)
        except (PolicyError, OSError) as exc:
            failed.append({"record": record, "status": "UNVERIFIABLE", "error": type(exc).__name__})
            continue
        # INVALID existing metadata (JSON null, non-dict, missing/invalid identity keys) is never skipped
        bad = _record_problem(meta)
        if bad is None and meta.get("id") != directory.name:
            bad = "ID_MISMATCH"
        if bad is not None:
            failed.append({"record": record, "status": "UNVERIFIABLE", "error": "INVALID_RECORD:" + bad})
            continue
        try:
            problem = _tree_problem(meta) if meta.get("state") in TERMINAL else "NOT_TERMINAL:" + str(meta.get("state"))
            if problem is None:
                continue
            managed = pt.get_managed(directory.name)  # registry entry, or the historical record from disk
            if managed.meta.get("state") not in TERMINAL:
                row = {"id": directory.name, "state": managed.meta.get("state"), "status": "STOP_INCOMPLETE",
                       "problem": problem}
                failed.append(row)
                continue
            res = _stop_verified(managed, "pdc_ext_restart_authorization_unverifiable")
            durable = _reread_meta(managed)  # PM-S1-17-R5: durable evidence only, never the in-memory copy
            after = _tree_problem(durable) if durable is not None else "METADATA_UNREADABLE"
            row = {"id": directory.name, "pid": managed.meta.get("pid"), "state": managed.meta.get("state"),
                   "status": res.get("status") if after is None else "STOP_INCOMPLETE", "problem": problem}
            if after is None and res.get("status") in ("STOPPED", "ALREADY_EXITED"):
                stopped.append(row)
            else:
                row["after"] = after
                failed.append(row)
        except Exception as exc:
            failed.append({"id": directory.name, "error": f"{type(exc).__name__}: {exc}"[:300]})


def _purge_closed() -> None:
    """Drop sessions closed more than SESSION_KEEP_CLOSED_S ago. Caller holds _SLOCK."""
    now = time.monotonic()
    for sid, s in list(_SESSIONS.items()):
        if s.closed_at is not None and now - s.closed_at > SESSION_KEEP_CLOSED_S:
            _SESSIONS.pop(sid, None)


def _session(sid: str) -> Session:
    with _SLOCK:
        _purge_closed()
        s = _SESSIONS.get(sid)
    if s is None:
        raise ValueError("SESSION_NOT_FOUND")
    return s


@gated({"terminal"})
def terminal_session_send(session_id: str, text: str, newline: bool = True) -> dict[str, Any]:
    """Write text (UTF-8) to the session's stdin."""
    s = _session(session_id)
    if getattr(s, "closed", False):
        return {"status": "REFUSED", "code": "SESSION_CLOSED", "exit_code": s.proc.returncode}
    if s.done():
        return {"status": "ENDED", "exit_code": s.proc.returncode}
    if len(text) > 20000:
        raise ValueError("INPUT_TOO_LARGE")
    try:
        sent = s.send((text + ("\r\n" if newline else "")).encode("utf-8"))
    except (RuntimeError, OSError, ValueError) as exc:  # closed between the check above and/or during the write
        if not (getattr(s, "closed", False) or "SESSION_CLOSED" in str(exc)):
            raise
        return {"status": "REFUSED", "code": "SESSION_CLOSED", "exit_code": s.proc.returncode}
    if not sent:
        return {"status": "TIMEOUT", "code": "SESSION_STDIN_BLOCKED", "timed_out": True}
    return {"status": "SENT", "bytes": len(text)}


@gated({"terminal"})
def terminal_session_read(session_id: str, offset: int = 0, max_bytes: int = 16384, wait_ms: int = 500) -> dict[str, Any]:
    """Read session output from a byte offset; waits up to wait_ms for new output."""
    s = _session(session_id)
    end = time.monotonic() + max(0, min(int(wait_ms), 10000)) / 1000
    while True:
        with s.lock:
            total = s.base + len(s.buf)
        if total > offset or s.done() or time.monotonic() >= end:
            break
        time.sleep(0.05)
    with s.lock:
        start = max(int(offset), s.base)
        rel = start - s.base
        data = bytes(s.buf[rel: rel + max(1, min(int(max_bytes), 262144))])
        total = s.base + len(s.buf)
    return {"text": data.decode("utf-8", errors="replace"), "offset": start, "next_offset": start + len(data),
            "available_until": total, "dropped_before": s.base, "ended": s.done(),
            "exit_code": s.proc.returncode, "closed": s.closed}


@gated({"terminal"})
def terminal_session_close(session_id: str) -> dict[str, Any]:
    """Terminate the session's process tree. Its final output stays readable for 10 minutes."""
    s = _session(session_id)
    s.close()
    if s.proc.poll() is None:  # the tree did not end within the close timeout
        return {"status": "CLOSE_PENDING", "exit_code": None}
    return {"status": "CLOSED", "exit_code": s.proc.returncode}


TOOLS = [command_execute, command_start, command_status, command_output, command_cancel, command_history,
         terminal_session_start, terminal_session_send, terminal_session_read, terminal_session_close]
