"""Network Management module (and the SSH sub-switch). SSH reuses the production allowlisted tools."""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
from pathlib import Path
from typing import Any

from . import proc
from .gate import checkpoint, file_sha256, gated, verify_bound_hash
from .scope import existing_dest_classify, fs_path

import personal_dc.server as v1

HOST_RE = re.compile(r"^[A-Za-z0-9.\-:]{1,253}$")


def _sys32(exe: str) -> str:
    return str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / exe)


@gated({"network"}, grant="network_diag")
def net_diagnostics(kind: str, target: str = "", port: int = 0, timeout_s: int = 5) -> dict[str, Any]:
    """Network diagnostics. kind: ipconfig | routes | listening_ports | dns (target host) | tcp (target, port:
    TCP connect test with latency) | ping (target, 4 echoes) | tracert (target, max 15 hops)."""
    t = max(1, min(int(timeout_s), 30))
    if kind in ("dns", "tcp", "ping", "tracert") and not HOST_RE.match(target or ""):
        raise ValueError("INVALID_TARGET")
    if kind == "ipconfig":
        return proc.run([_sys32("ipconfig.exe"), "/all"], timeout=20)
    if kind == "routes":
        return proc.run([_sys32("route.exe"), "print"], timeout=20)
    if kind == "listening_ports":
        res = proc.run([_sys32("netstat.exe"), "-ano", "-p", "tcp"], timeout=20)
        rows = []
        for line in res["stdout"].splitlines():
            parts = line.split()
            if len(parts) == 5 and parts[3] == "LISTENING":
                rows.append({"local": parts[1], "pid": int(parts[4])})
        return {"listening": rows, "count": len(rows)}
    if kind == "dns":
        start = time.monotonic()
        infos = socket.getaddrinfo(target, None)
        return {"target": target, "addresses": sorted({i[4][0] for i in infos}),
                "ms": round((time.monotonic() - start) * 1000, 1)}
    if kind == "tcp":
        if not 1 <= int(port) <= 65535:
            raise ValueError("INVALID_PORT")
        start = time.monotonic()
        try:
            with socket.create_connection((target, int(port)), timeout=t):
                ok, err = True, None
        except OSError as exc:
            ok, err = False, type(exc).__name__
        return {"target": target, "port": port, "open": ok, "error": err,
                "ms": round((time.monotonic() - start) * 1000, 1)}
    if kind == "ping":
        return proc.run([_sys32("ping.exe"), "-n", "4", "-w", str(t * 1000), target], timeout=t * 5 + 5)
    if kind == "tracert":
        return proc.run([_sys32("tracert.exe"), "-d", "-h", "15", "-w", "1000", target], timeout=60)
    raise ValueError("UNKNOWN_KIND")


@gated({"network", "ssh"})
def ssh_hosts_list() -> dict[str, Any]:
    """SSH host aliases this gateway may reach (alias, host, user, port). Keys are never returned."""
    return {"hosts": v1.ssh_hosts_list()}


# PM-S1-01: the only remote commands that run without an approval. Exact argument vectors, whole tokens,
# no shell metacharacters (the command text must consist of [A-Za-z0-9 ._@-] only, single spaces).
SSH_DIAG_EXACT = {("uptime",), ("df", "-h"), ("free", "-m"), ("uname", "-a"), ("hostname",), ("whoami",)}
SSH_SAFE_TEXT = re.compile(r"^[A-Za-z0-9._@\-]+( [A-Za-z0-9._@\-]+)*\Z")
SYSTEMD_UNIT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@\-]{0,99}$")


def ssh_diagnostic(command: str) -> bool:
    """True only for an allowlisted read-only diagnostic: the exact forms in SSH_DIAG_EXACT or
    ``systemctl status <unit> --no-pager``."""
    if not isinstance(command, str) or len(command) > 200 or not SSH_SAFE_TEXT.match(command):
        return False
    argv = tuple(command.split(" "))
    if argv in SSH_DIAG_EXACT:
        return True
    return (len(argv) == 4 and argv[0] == "systemctl" and argv[1] == "status" and argv[3] == "--no-pager"
            and bool(SYSTEMD_UNIT.match(argv[2])))


def _ssh_run_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    """An arbitrary remote command is unmediated (command filtering is no sandbox; remote accounts may be
    privileged): operator approval bound to host + exact command, and every module ON."""
    if not isinstance(params.get("host"), str) or not params["host"]:
        raise ValueError("HOST_REQUIRED")
    return set(), "routine" if ssh_diagnostic(params.get("command") or "") else "unmediated"


@gated({"network", "ssh"}, classify=_ssh_run_classify, cancellable=False)
def ssh_run(host: str, command: str, timeout: int = 120, approval_id: str | None = None) -> dict[str, Any]:
    """Run one command on an allowlisted SSH host (key auth, no forwarding, strict host keys, destructive
    commands refused). Approval-free only for fixed read-only diagnostics (uptime, df -h, free -m, uname -a,
    hostname, whoami, systemctl status <unit> --no-pager); any other command needs an operator approval and
    every module ON. A command already sent cannot be halted by the Control Center."""
    checkpoint()
    return v1.ssh_run(host, command, timeout)


def _ssh_upload_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    """PM-S1-26: overwrite=True may replace a remote file -> destructive, approval bound to host + remote path
    (+ the local file's SHA-256). Without overwrite the production tool refuses an existing remote path."""
    local = fs_path(params.get("local_path") or "")
    if not local.is_file():
        raise ValueError("LOCAL_FILE_NOT_FOUND")
    if not isinstance(params.get("remote_path"), str) or not params["remote_path"]:
        raise ValueError("REMOTE_PATH_REQUIRED")
    if params.get("overwrite"):
        params["local_sha256"] = file_sha256(local)
        return {"file_deletion"}, "destructive"
    return set(), "routine"


@gated({"network", "ssh", "filesystem"}, classify=_ssh_upload_classify)
def ssh_upload(host: str, local_path: str, remote_path: str, overwrite: bool = False, timeout: int = 600,
               approval_id: str | None = None) -> dict[str, Any]:
    """Copy one local file (owner scope) to an allowlisted SSH host. Replacing an existing remote file
    (overwrite=true) is destructive: it needs an operator approval bound to host, remote path and file content."""
    local = fs_path(local_path)
    if overwrite:
        verify_bound_hash("local_sha256", local)
    checkpoint()
    return v1.ssh_upload(host, str(local), remote_path, overwrite, timeout)


@gated({"network", "ssh", "filesystem"}, classify=existing_dest_classify("local_path"))
def ssh_download(host: str, remote_path: str, local_path: str, overwrite: bool = False, timeout: int = 600,
                 approval_id: str | None = None) -> dict[str, Any]:
    """Copy one file from an allowlisted SSH host into the owner's scope. Replacing an existing local file
    (overwrite=true) needs an operator approval and the File Deletion switch."""
    from .scope import fs_path
    fs_path(local_path, write=True)
    return v1.ssh_download(host, remote_path, local_path, overwrite, timeout)


TOOLS = [net_diagnostics, ssh_hosts_list, ssh_run, ssh_upload, ssh_download]
