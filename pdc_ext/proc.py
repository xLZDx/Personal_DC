"""Bounded, cancellable subprocess runner for tool binaries (adb, flutter, docker, git, schtasks...).

Each child starts suspended, is assigned to a kill-on-close Job object, then resumed, so the whole tree
dies on cancel, on timeout and when the backend exits. Output goes to temp files (no pipe deadlock) and is
returned bounded. The current gated operation (if any) gets a cancel callback, and the state is re-checked
right before the process starts (execution-boundary checkpoint). A child started without an operation (a
classifier probe) is registered as a gate inspection that Emergency Stop / module OFF terminates.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from . import state_root
from .gate import GATE, Cancelled, checkpoint, current_op

from dc_v2.winops import procs

MAX_OUT = 200_000
_SECRET_ENV = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")


def child_env(extra: dict[str, str] | None = None, drop_prefixes: tuple[str, ...] = ()) -> dict[str, str]:
    """Inherited environment without secrets; ``drop_prefixes`` removes whole families (e.g. ``GIT_``)."""
    drop = ("PDC_", "CONTROL_PLANE_", "OPENAI_") + tuple(p.upper() for p in drop_prefixes)
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(drop)
           and not any(m in k.upper() for m in _SECRET_ENV)}
    env.update(extra or {})
    return env


def which(name: str, extra_dirs: list[str] | None = None, *, path_fallback: bool = False) -> str | None:
    """Find ``name`` in ``extra_dirs``. The PATH search is OFF by default (PM-S1-05): dedicated tools resolve
    only pinned executables (``classify.trusted_tool``); only terminal classification asks for the PATH
    fallback, and a file found that way is never a catalog match (it is unmediated)."""
    for d in extra_dirs or []:
        for ext in (".exe", ".bat", ".cmd", ""):  # extension-less files are often POSIX scripts
            p = Path(d) / (name + ext)
            if p.is_file():
                return str(p)
    return shutil.which(name) if path_fallback else None


def terminate_job_verified(job: Any, settle_s: float = 1.0) -> bool:
    """Cancel callback of a kill-on-close Job (PM-S1-18-R2): True only when the Job is verified empty, or
    already closed (closing a kill-on-close Job ended its tree). False (retried) otherwise."""
    if job.handle is None:
        return True
    job.terminate()
    deadline = time.monotonic() + settle_s
    while True:
        if job.handle is None:
            return True
        members = job.pids()
        if not members and job.query_ok:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def _snapshot_create_time(pid: int) -> int | None:
    """BL-24: creation time (FILETIME, 100 ns since 1601) of ``pid`` from the system process list
    (NtQuerySystemInformation, class SystemProcessInformation). Unlike OpenProcess it needs no access to the
    process, so it also answers for a process of another account (a VPN service, for example). Returns None
    when the list cannot be read, the layout is not the known 64-bit one, or the pid is not listed."""
    import ctypes
    import struct
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        return None
    try:
        nt = ctypes.WinDLL("ntdll", use_last_error=True)
        query = nt.NtQuerySystemInformation
        query.restype = ctypes.c_long
        query.argtypes = [ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
        size = 1 << 20
        for _ in range(8):
            buf = ctypes.create_string_buffer(size)
            need = ctypes.c_ulong(0)
            status = query(5, buf, size, ctypes.byref(need))
            if status == 0:
                break
            if (status & 0xFFFFFFFF) != 0xC0000004:  # STATUS_INFO_LENGTH_MISMATCH: grow and retry
                return None
            size = max(size * 2, int(need.value) + (1 << 16))
        else:
            return None
        data = buf.raw
        offset = 0
        while offset + 88 <= len(data):
            next_off = struct.unpack_from("<I", data, offset)[0]
            create = struct.unpack_from("<q", data, offset + 32)[0]
            unique_pid = struct.unpack_from("<Q", data, offset + 80)[0]
            if unique_pid == int(pid):
                return int(create)
            if next_off == 0:
                return None
            offset += next_off
    except Exception:
        return None
    return None


_SNAPSHOT_TRUSTED: bool | None = None  # None until the self-check below has run once


def _snapshot_trusted() -> bool:
    """The system-list reader is used only when it returns, for this very process, exactly the creation time
    GetProcessTimes gives. A different Windows layout therefore disables the fallback instead of misreading it."""
    global _SNAPSHOT_TRUSTED
    if _SNAPSHOT_TRUSTED is not None:
        return _SNAPSHOT_TRUSTED
    try:
        own = procs.creation_time(os.getpid())
        seen = _snapshot_create_time(os.getpid())
    except Exception:
        return False  # a temporary failure is not cached: the next probe tries again
    if not own or seen is None:
        return False  # a value could not be read: not cached either
    _SNAPSHOT_TRUSTED = seen == own  # cached only when both were read: a real match, or a real layout mismatch
    return _SNAPSHOT_TRUSTED


def _unreadable_outcome(pid: int, created: int) -> str:
    """The process could not be opened or queried. A different creation time in the system process list proves
    the recorded process is gone and its pid was reused (identity_changed). An equal or unlisted time, an
    invalid recorded time or an untrusted reader proves nothing, so the outcome stays access_denied."""
    if int(created) <= 0 or not _snapshot_trusted():
        return "access_denied"
    seen = _snapshot_create_time(pid)
    now = time.time_ns() // 100 + 116444736000000000  # current time as FILETIME (100 ns since 1601)
    if seen is not None and 0 < seen <= now and seen != int(created):
        return "identity_changed"
    return "access_denied"


def probe_outcome(pid: int, created: int) -> str:
    """Verified, identity-aware classification of a process: exited | identity_changed |
    termination_failed (alive, same identity) | access_denied (cannot verify; treated as alive).
    Unlike ``procs.is_alive`` an unopenable or unqueryable process is never reported as gone, unless the
    system process list shows a different creation time for its pid (BL-24: the pid was reused)."""
    import ctypes
    from ctypes import wintypes
    k = procs.k32()
    handle = k.OpenProcess(procs.PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        err = ctypes.get_last_error()
        if err == 87:  # ERROR_INVALID_PARAMETER: no such process
            return "exited"
        return _unreadable_outcome(pid, created)  # ERROR_ACCESS_DENIED or anything else: never "gone" unless identity differs
    try:
        c, e, kt, ut = procs._FILETIME(), procs._FILETIME(), procs._FILETIME(), procs._FILETIME()
        if not k.GetProcessTimes(handle, c, e, kt, ut):
            return _unreadable_outcome(pid, created)
        if c.value() != created:
            return "identity_changed"
        code = wintypes.DWORD(0)
        if not k.GetExitCodeProcess(handle, ctypes.byref(code)):
            return "access_denied"
        return "termination_failed" if code.value == procs.STILL_ACTIVE else "exited"
    finally:
        k.CloseHandle(handle)


def _read_bounded(path: Path, limit: int) -> tuple[str, bool, int]:
    size = path.stat().st_size if path.exists() else 0
    with open(path, "rb") as fh:
        data = fh.read(limit + 1)
    text = data[:limit].decode("utf-8", errors="replace")
    return text, size > limit, size


def run(argv: list[str], *, timeout: float = 60, cwd: str | None = None, env: dict[str, str] | None = None,
        max_out: int = 60_000, stdin_bytes: bytes | None = None, binary_stdout: bool = False,
        max_binary: int | None = None, memory_mb: int | None = None,
        env_drop_prefixes: tuple[str, ...] = ()) -> dict[str, Any]:
    """Run ``argv`` (no shell). Returns exit code, bounded stdout/stderr, timing; raises Cancelled. A
    ``binary_stdout`` output above ``max_binary`` bytes is not read: stdout is empty, ``stdout_over_limit`` set."""
    if not argv:
        raise ValueError("EMPTY_ARGV")
    checkpoint()
    max_out = max(1000, min(int(max_out), MAX_OUT))
    work = state_root() / "run" / "tmp"
    work.mkdir(parents=True, exist_ok=True)
    tag = uuid.uuid4().hex[:10]
    out_path, err_path = work / f"{tag}.out", work / f"{tag}.err"
    job = procs.Job(memory_limit_bytes=(memory_mb * 1024 * 1024) if memory_mb else None, kill_on_close=True)
    proc = None
    timed_out = False
    started = time.monotonic()
    op = current_op()
    insp = None  # PM-S1-14-R2: an op-less child (classifier probe) is registered as a gate inspection
    insp_status = "ERROR"
    try:
        flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP | procs.CREATE_SUSPENDED
        with open(out_path, "wb") as so, open(err_path, "wb") as se:
            proc = subprocess.Popen(argv, cwd=cwd, env=child_env(env, env_drop_prefixes), stdout=so, stderr=se,
                                    stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
                                    shell=False, creationflags=flags)
        if not job.assign(int(proc._handle)):
            proc.kill()
            raise RuntimeError("JOB_ASSIGNMENT_FAILED")
        if op is not None:
            op.on_cancel(lambda: terminate_job_verified(job))
        else:
            insp = GATE.register_inspection(Path(argv[0]).name, lambda: terminate_job_verified(job))
            if insp.cancelled:  # the state already refuses the classifying tool's modules: never resumed
                insp_status = "CANCELLED"
                raise Cancelled(f"INSPECTION_CANCELLED:{insp.reason}")
            # PM-S1-14-R4: re-read the state right before resuming; a changed scope/epoch/module never resumes.
            stale = GATE.inspection_still_valid(insp)
            if stale is not None:
                GATE.cancel_inspection(insp, "SCOPE_CHANGED" if stale == "SCOPE_CHANGED" else stale)
                insp_status = "CANCELLED"
                raise Cancelled(f"INSPECTION_CANCELLED:{insp.reason}")
        procs.resume_process(int(proc._handle))
        if stdin_bytes is not None and proc.stdin:
            try:
                proc.stdin.write(stdin_bytes)
                proc.stdin.close()
            except OSError:
                pass
        deadline = started + max(1.0, float(timeout))
        while proc.poll() is None:
            if op is not None and op.cancelled:
                job.terminate()
                proc.wait(timeout=10)
                raise Cancelled(f"OPERATION_CANCELLED:{op.reason}")
            if insp is not None and insp.cancelled:
                insp_status = "CANCELLED"
                job.terminate()
                proc.wait(timeout=10)
                raise Cancelled(f"INSPECTION_CANCELLED:{insp.reason}")
            if time.monotonic() > deadline:
                timed_out = True
                job.terminate()
                proc.wait(timeout=10)
                break
            time.sleep(0.05)
        if op is not None and op.cancelled:  # killed by the cancel callback before the loop saw the flag
            raise Cancelled(f"OPERATION_CANCELLED:{op.reason}")
        if insp is not None and insp.cancelled:
            insp_status = "CANCELLED"
            raise Cancelled(f"INSPECTION_CANCELLED:{insp.reason}")
        insp_status = "TIMEOUT" if timed_out else "DONE"
        over_limit = False
        if binary_stdout:
            out_size = out_path.stat().st_size
            over_limit = max_binary is not None and out_size > max_binary
            stdout: Any = b"" if over_limit else out_path.read_bytes()
            out_cut = over_limit
        else:
            stdout, out_cut, out_size = _read_bounded(out_path, max_out)
        stderr, err_cut, _ = _read_bounded(err_path, 20_000)
        return {"argv0": Path(argv[0]).name, "exit_code": proc.returncode, "timed_out": timed_out,
                "stdout": stdout, "stderr": stderr, "stdout_truncated": out_cut, "stderr_truncated": err_cut,
                "stdout_bytes": out_size, "duration_s": round(time.monotonic() - started, 3),
                **({"stdout_over_limit": True} if over_limit else {})}
    finally:
        if proc is not None and proc.poll() is None:
            job.terminate()
        job.close()
        if insp is not None:  # the Job is closed (kill-on-close): the child tree has ended
            GATE.unregister_inspection(insp, insp_status)
        for p in (out_path, err_path):
            try:
                p.unlink()
            except OSError:
                pass


def tempdir() -> Path:
    path = Path(tempfile.mkdtemp(prefix="pdc_ext_", dir=str(state_root() / "run")))
    return path
