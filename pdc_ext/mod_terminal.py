"""Windows Terminal module.

Reuses ``dc_v2.winops.command_tools`` / ``process_tools`` (Job objects, paged output, timeouts, cancel) and
adds module classification, the unmediated-path rule and interactive sessions.
"""
from __future__ import annotations

import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .classify import classify_argv, classify_shell
from .gate import GATE, Cancelled, current_op, gated
from .scope import fs_path, mentions_protected_state
from .proc import child_env

from dc_v2.winops import command_tools, procs
from dc_v2.winops.common import WORKSPACE_WRITE, limit
from dc_v2.winops.process_tools import get_managed, read_output, stop_managed, wait_done, TERMINAL

SESSION_MAX_S = 1800
SESSION_BUFFER = 1_000_000
_SESSIONS: dict[str, "Session"] = {}
_SLOCK = threading.Lock()


def _classify(params: dict[str, Any]) -> tuple[set[str], str]:
    shell = params.get("shell") or "exec"
    if shell == "exec":
        argv = params.get("argv") or []
        mods, risk, _ = classify_argv(argv)
        if "git" in mods and risk == "routine":
            cwd = Path(_cwd(params.get("cwd", "")))
            if git_read_risk(cwd):
                risk = "unmediated"  # repository config can launch programs from a read command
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
        exe = resolve_exe("git.exe", env)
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


def _cwd(raw: str) -> str:
    return str(fs_path(raw)) if raw else r"D:\Temp"


def _start(shell: str, command: str, argv: list[str] | None, cwd: str, timeout_s: int) -> Any:
    if shell == "exec":
        _, _, exe = classify_argv(argv or [])
        argv = [exe] + list((argv or [])[1:])
        workdir = _cwd(cwd)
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
    Catalog commands (System32 diagnostics, git read subcommands, adb devices, docker/compose read,
    flutter/wsl info, tool --version) run under the owner's standing grant. Any other executable, any
    PowerShell/CMD text and any interpreter is *unmediated*: it needs a one-time operator approval
    (returned as APPROVAL_REQUIRED with approval_id) and is refused while any module is OFF.
    Disabled modules and Emergency Stop cancel the process tree.
    """
    managed = _start(shell, command, argv, cwd, timeout_s)
    if isinstance(managed, dict):
        return managed
    op = current_op()
    if op is not None:
        op.on_cancel(lambda: stop_managed(managed, "cancelled_by_control_center"))
    deadline = time.monotonic() + max(1, min(int(timeout_s), limit("max_timeout_s"))) + 15
    while not wait_done(managed, 0.25):
        if op is not None and op.cancelled:
            stop_managed(managed, "cancelled_by_control_center")
            raise Cancelled(f"OPERATION_CANCELLED:{op.reason}")
        if time.monotonic() > deadline:
            break
    return command_tools._result(managed, max_chars)


@gated({"terminal"}, classify=_classify, grant="terminal_catalog", cancellable=True)
def command_start(shell: str = "exec", argv: list[str] | None = None, command: str = "", cwd: str = "",
                  timeout_s: int = 600, approval_id: str | None = None) -> dict[str, Any]:
    """Start a command in the background (same rules as command_execute); poll command_status/output."""
    managed = _start(shell, command, argv, cwd, timeout_s)
    if isinstance(managed, dict):
        return managed
    op = current_op()
    if op is not None:
        GATE.adopt_background(op, managed.meta["id"],
                              lambda: stop_managed(managed, "cancelled_by_control_center"),
                              lambda: managed.meta["state"] in TERMINAL)
    return {"status": "STARTED", **command_tools.public_meta(managed.meta)}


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
    return command_tools.command_cancel(command_id)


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

    def done(self) -> bool:
        return self.proc.poll() is not None

    def close(self) -> None:
        self.job.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def _session_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    mods, _risk, _ = classify_argv(params.get("argv") or [])
    return mods, "unmediated"  # interactive input to any program cannot be mediated


@gated({"terminal"}, classify=_session_classify, cancellable=True)
def terminal_session_start(argv: list[str], cwd: str = "", approval_id: str | None = None) -> dict[str, Any]:
    """Start an interactive program (e.g. ["powershell","-NoLogo"], ["python","-i"], ["wsl"]) with stdin/stdout.

    Always needs an operator approval: approving a shell or interpreter approves any input for the session
    lifetime (max 30 min). Output is buffered (last 1 MB); read it with terminal_session_read.
    """
    _, _, exe = classify_argv(argv)
    sid = "ses-" + uuid.uuid4().hex[:12]
    session = Session(sid, [exe] + list(argv[1:]), _cwd(cwd))
    with _SLOCK:
        _SESSIONS[sid] = session
    op = current_op()
    if op is not None:
        GATE.adopt_background(op, sid, session.close, session.done)
    return {"status": "STARTED", "session_id": sid, "pid": session.proc.pid}


def _session(sid: str) -> Session:
    with _SLOCK:
        s = _SESSIONS.get(sid)
    if s is None:
        raise ValueError("SESSION_NOT_FOUND")
    return s


@gated({"terminal"})
def terminal_session_send(session_id: str, text: str, newline: bool = True) -> dict[str, Any]:
    """Write text (UTF-8) to the session's stdin."""
    s = _session(session_id)
    if s.done():
        return {"status": "ENDED", "exit_code": s.proc.returncode}
    if len(text) > 20000:
        raise ValueError("INPUT_TOO_LARGE")
    assert s.proc.stdin is not None
    s.proc.stdin.write((text + ("\r\n" if newline else "")).encode("utf-8"))
    s.proc.stdin.flush()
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
            "exit_code": s.proc.returncode}


@gated({"terminal"})
def terminal_session_close(session_id: str) -> dict[str, Any]:
    """Terminate the session's process tree."""
    s = _session(session_id)
    s.close()
    with _SLOCK:
        _SESSIONS.pop(session_id, None)
    return {"status": "CLOSED", "exit_code": s.proc.returncode}


TOOLS = [command_execute, command_start, command_status, command_output, command_cancel, command_history,
         terminal_session_start, terminal_session_send, terminal_session_read, terminal_session_close]
