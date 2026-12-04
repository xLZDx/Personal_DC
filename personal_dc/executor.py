from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from .audit import record
from .policy import Policy

MAX_CAPTURE = 40000


_SECRET_ENV_MARKERS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")


def _child_env() -> dict[str, str]:
    """Environment for policy-run children: no gateway/tunnel/API secrets are inherited."""
    return {k: v for k, v in os.environ.items()
            if not k.upper().startswith(("PDC_", "CONTROL_PLANE_", "OPENAI_"))
            and not any(m in k.upper() for m in _SECRET_ENV_MARKERS)}


_SSH_OPTIONS = (
    "-o", "BatchMode=yes",              # never prompt: a prompt would hang until the timeout
    "-o", "IdentitiesOnly=yes",         # offer only the configured key (the wrong key may be tried first otherwise)
    "-o", "StrictHostKeyChecking=yes",  # unknown or changed host keys are refused, never auto-accepted
    "-o", "ConnectTimeout=15",
    "-o", "ClearAllForwardings=yes",    # no port/agent/X11 tunnels through the model-facing tool
    "-o", "PermitLocalCommand=no",
    "-o", "ServerAliveInterval=15",
)
_REMOTE_PATH = re.compile(r"[A-Za-z0-9._/~@:+=,-]{1,500}")


def _run_ssh_family(argv: list[str], timeout: int, record_args: dict[str, Any]) -> dict[str, Any]:
    timeout = max(1, min(int(timeout), 1800))
    started = time.monotonic()
    record("ssh", "START", timeout=timeout, **record_args)
    try:
        proc = subprocess.run(
            argv,
            env=_child_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            shell=False,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        record("ssh", "OK" if proc.returncode == 0 else "ERROR", exit_code=proc.returncode, **record_args)
        return {
            "exit_code": proc.returncode,
            "stdout": proc.stdout[-MAX_CAPTURE:],
            "stderr": proc.stderr[-MAX_CAPTURE:],
            "duration_s": round(time.monotonic() - started, 3),
        }
    except subprocess.TimeoutExpired as exc:
        record("ssh", "TIMEOUT", timeout=timeout, **record_args)
        return {
            "exit_code": None,
            "stdout": (exc.stdout or "")[-MAX_CAPTURE:] if isinstance(exc.stdout, str) else "",
            "stderr": (exc.stderr or "")[-MAX_CAPTURE:] if isinstance(exc.stderr, str) else "",
            "duration_s": round(time.monotonic() - started, 3),
            "timeout": True,
        }


def check_remote_path(remote_path: str) -> str:
    if not _REMOTE_PATH.fullmatch(remote_path) or remote_path.startswith("-") or ".." in remote_path.split("/"):
        raise ValueError("Invalid remote path.")
    return remote_path


def run_ssh(alias: str, command: str, timeout: int = 120) -> dict[str, Any]:
    """Run one remote command on an allowlisted host. Host, key and options come only from policy.json."""
    policy = Policy()
    target = policy.ssh_target(alias)
    remote = policy.validate_remote_command(command)
    argv = [
        "ssh", "-i", target["key"], "-p", str(target["port"]), *_SSH_OPTIONS,
        f"{target['user']}@{target['host']}", remote,
    ]
    return _run_ssh_family(argv, timeout, {"alias": alias, "command": remote})


def run_scp(alias: str, local: Path, remote_path: str, upload: bool = True, timeout: int = 600) -> dict[str, Any]:
    """Copy one file to (upload) or from (download) an allowlisted host. `local` must already be policy-resolved."""
    policy = Policy()
    target = policy.ssh_target(alias)
    check_remote_path(remote_path)
    remote = f"{target['user']}@{target['host']}:{remote_path}"
    pair = [str(local), remote] if upload else [remote, str(local)]
    argv = ["scp", "-i", target["key"], "-P", str(target["port"]), *_SSH_OPTIONS, "--", *pair]
    return _run_ssh_family(argv, timeout, {"alias": alias, "direction": "upload" if upload else "download",
                                           "local": str(local), "remote": remote_path})


def run(executable: str, args: list[str], cwd: str | Path, timeout: int = 120,
        *, literal_pathspecs: bool = False, stdin_text: str | None = None,
        full_output: bool = False) -> dict[str, Any]:
    """Run an allowlisted executable. ``literal_pathspecs`` (git only) makes git take every path argument as a
    plain name, for callers that check each path before git sees it. ``full_output`` returns untruncated stdout
    (read as UTF-8 without newline translation, so NUL-separated file names stay exact); ``stdin_text`` is sent
    as UTF-8."""
    policy = Policy()
    safe_cwd = policy.resolve_path(cwd)
    exe, safe_args = policy.validate_command(executable, args)
    if Path(exe).name.casefold() in {"git", "git.exe"}:
        literal = ["--literal-pathspecs"] if literal_pathspecs else []
        safe_args = [*literal, "-c", "core.fsmonitor=false", *safe_args]
    timeout = max(1, min(int(timeout), 1800))
    started = time.monotonic()
    record("command", "START", executable=exe, args=safe_args, cwd=str(safe_cwd), timeout=timeout)
    try:
        proc = subprocess.run(
            [exe, *safe_args],
            cwd=str(safe_cwd),
            env=_child_env(),
            **({"input": stdin_text.encode("utf-8") if full_output else stdin_text} if stdin_text is not None
               else {"stdin": subprocess.DEVNULL}),
            **({} if full_output else {"text": True, "errors": "replace",
                                      **({"encoding": "utf-8"} if stdin_text is not None else {})}),
            capture_output=True,
            timeout=timeout,
            shell=False,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        stdout, stderr = ((item.decode("utf-8", errors="replace") if full_output else item)
                          for item in (proc.stdout, proc.stderr))
        result = {
            "exit_code": proc.returncode,
            "stdout": stdout if full_output else stdout[-MAX_CAPTURE:],
            "stderr": stderr[-MAX_CAPTURE:],
            "duration_s": round(time.monotonic() - started, 3),
        }
        record(
            "command",
            "OK" if proc.returncode == 0 else "ERROR",
            executable=exe,
            args=safe_args,
            cwd=str(safe_cwd),
            exit_code=proc.returncode,
        )
        return result
    except subprocess.TimeoutExpired as exc:
        record("command", "TIMEOUT", executable=exe, args=safe_args, cwd=str(safe_cwd), timeout=timeout)
        stdout, stderr = ((item.decode("utf-8", errors="replace") if full_output and isinstance(item, bytes)
                           else item if isinstance(item, str) else "")
                          for item in (exc.stdout, exc.stderr))
        return {
            "exit_code": None,
            "stdout": stdout[-MAX_CAPTURE:],  # partial after a timeout, so never needed in full
            "stderr": stderr[-MAX_CAPTURE:],
            "duration_s": round(time.monotonic() - started, 3),
            "timeout": True,
        }


def query(executable: str, args: list[str], cwd: str | Path, timeout: int = 60,
          *, literal_pathspecs: bool = False) -> dict[str, Any]:
    """``run`` with complete output, for the checks a tool makes before or after its actual command."""
    return run(executable, args, cwd, timeout, literal_pathspecs=literal_pathspecs, full_output=True)


def feed(executable: str, args: list[str], cwd: str | Path, stdin_text: str, timeout: int = 60) -> dict[str, Any]:
    """``run`` with ``stdin_text`` as the command's input (a pathspec list too long for a command line)."""
    return run(executable, args, cwd, timeout, stdin_text=stdin_text)
