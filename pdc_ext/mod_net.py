"""Network Management module (and the SSH sub-switch). SSH reuses the production policy (allowlisted host
aliases, keys, remote-command denylist, remote-path check, ssh options) but runs the pinned OpenSSH
executables through the extension's bounded, cancellable runner (PM-S1-05-R2)."""
from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import hashlib
import socket
import tempfile
import time
from pathlib import Path
from typing import Any

from . import proc
from .classify import trusted_tool
from .gate import checkpoint, current_op, file_sha256, gated, verify_bound_hash
from . import state_root
from .scope import (existing_dest_classify, fs_path, is_link, lstat_identity, open_verified, copy_file_new,
                    private_stage, read_path, write_reservation)

import personal_dc.server as v1
from personal_dc.audit import record as v1_record
from personal_dc.executor import MAX_CAPTURE, _SSH_OPTIONS, check_remote_path
from personal_dc.policy import Policy

HOST_RE = re.compile(r"^[A-Za-z0-9.\-:]{1,253}$")


def _sys32(exe: str) -> str:
    return str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / exe)


# ---------------------------------------------------------------- pinned ssh / scp runner (PM-S1-05-R2)
def _pinned(name: str) -> str:
    """Absolute ssh.exe / scp.exe from the pinned OpenSSH folders only (classify.trusted_tool: no PATH)."""
    path = trusted_tool(name)
    if not path or not Path(path).is_file():
        raise ValueError(f"TOOL_NOT_PINNED:{name}")
    return path


def _run_ssh_family(argv: list[str], timeout: int, record_args: dict[str, Any]) -> dict[str, Any]:
    """Same audit records and result keys as ``personal_dc.executor._run_ssh_family``, but through
    ``proc.run`` (Job object: bounded, killed on cancel, timeout and backend exit)."""
    timeout = max(1, min(int(timeout), 1800))
    v1_record("ssh", "START", timeout=timeout, **record_args)
    res = proc.run(argv, timeout=timeout, max_out=MAX_CAPTURE)
    if res["timed_out"]:
        v1_record("ssh", "TIMEOUT", timeout=timeout, **record_args)
        return {"exit_code": None, "stdout": res["stdout"], "stderr": res["stderr"],
                "duration_s": res["duration_s"], "timeout": True}
    v1_record("ssh", "OK" if res["exit_code"] == 0 else "ERROR", exit_code=res["exit_code"], **record_args)
    return {"exit_code": res["exit_code"], "stdout": res["stdout"], "stderr": res["stderr"],
            "duration_s": res["duration_s"]}


def _run_ssh(alias: str, command: str, timeout: int = 120) -> dict[str, Any]:
    """``executor.run_ssh`` with the pinned ssh.exe."""
    policy = Policy()
    target = policy.ssh_target(alias)
    remote = policy.validate_remote_command(command)
    argv = [_pinned("ssh"), "-i", target["key"], "-p", str(target["port"]), *_SSH_OPTIONS,
            f"{target['user']}@{target['host']}", remote]
    return _run_ssh_family(argv, timeout, {"alias": alias, "command": remote})


def _run_scp(alias: str, local: Path, remote_path: str, upload: bool = True, timeout: int = 600) -> dict[str, Any]:
    """``executor.run_scp`` with the pinned scp.exe. ``local`` must already be scope-checked."""
    policy = Policy()
    target = policy.ssh_target(alias)
    check_remote_path(remote_path)
    remote = f"{target['user']}@{target['host']}:{remote_path}"
    pair = [str(local), remote] if upload else [remote, str(local)]
    argv = [_pinned("scp"), "-i", target["key"], "-P", str(target["port"]), *_SSH_OPTIONS, "--", *pair]
    return _run_ssh_family(argv, timeout, {"alias": alias, "direction": "upload" if upload else "download",
                                           "local": str(local), "remote": remote_path})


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
    _pinned("ssh")
    return set(), "routine" if ssh_diagnostic(params.get("command") or "") else "unmediated"


@gated({"network", "ssh"}, classify=_ssh_run_classify, cancellable=False)
def ssh_run(host: str, command: str, timeout: int = 120, approval_id: str | None = None) -> dict[str, Any]:
    """Run one command on an allowlisted SSH host (key auth, no forwarding, strict host keys, destructive
    commands refused). Approval-free only for fixed read-only diagnostics (uptime, df -h, free -m, uname -a,
    hostname, whoami, systemctl status <unit> --no-pager); any other command needs an operator approval and
    every module ON. A command already sent cannot be halted by the Control Center."""
    checkpoint()
    return _run_ssh(host, command, timeout)


def _ssh_upload_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    """PM-S1-26-R2: EVERY upload is destructive (operator approval bound to host + remote path + overwrite +
    the local file's SHA-256, and the File Deletion switch). A remote no-replace publish needs a cleanup
    command (``ln`` then ``rm -f`` of the staging name) that the production remote-command denylist refuses
    (``rm``/``unlink``), so the existence check and the copy cannot be made atomic: two concurrent uploads
    with overwrite=false could both pass the check, and the later one may replace the earlier file."""
    local = read_path(params.get("local_path") or "")
    if not local.is_file():
        raise ValueError("LOCAL_FILE_NOT_FOUND")
    if not isinstance(params.get("remote_path"), str) or not params["remote_path"]:
        raise ValueError("REMOTE_PATH_REQUIRED")
    check_remote_path(params["remote_path"])
    _pinned("ssh")
    _pinned("scp")
    params["local_sha256"] = file_sha256(local)
    return {"file_deletion"}, "destructive"


@gated({"network", "ssh", "filesystem"}, classify=_ssh_upload_classify, cancellable=True)
def ssh_upload(host: str, local_path: str, remote_path: str, overwrite: bool = False, timeout: int = 600,
               approval_id: str | None = None) -> dict[str, Any]:
    """Copy one local file (owner scope) to an allowlisted SSH host. Every upload needs an operator approval
    bound to host, remote path and file content and the File Deletion switch (a remote write cannot be made
    no-replace atomically). Without overwrite an existing remote path is refused (best-effort check)."""
    local = read_path(local_path)
    if not local.is_file():
        raise ValueError("LOCAL_FILE_NOT_FOUND")
    check_remote_path(remote_path)
    # PM-S1-26-R3: the bytes that are hashed are the bytes that are sent: copy the validated source into a
    # private staging file, hash THAT file against the approved digest and hand only it to scp.
    staged = _stage_upload_source(local)
    try:
        checkpoint()
        if not overwrite:
            probe = _run_ssh(host, f"test ! -e {remote_path}", 30)
            if probe.get("exit_code") != 0:
                raise ValueError("Remote path already exists or cannot be checked; pass overwrite=true to replace it.")
        return _run_scp(host, staged, remote_path, upload=True, timeout=timeout)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(staged)


def _stage_upload_source(local: Path) -> Path:
    """Copy ``local`` (same file as validated) into a private file under the extension's run/tmp folder and
    verify the staged content against the approved ``local_sha256`` (CONTENT_CHANGED_SINCE_APPROVAL)."""
    ident = lstat_identity(local)
    fs_path(str(local))  # validated after the identity snapshot
    work = state_root() / "run" / "tmp"
    work.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix="upload-", suffix=".stage", dir=str(work))  # exclusive, owner-only
    staged = Path(name)
    try:
        h = hashlib.sha256()
        with os.fdopen(fd, "wb") as out, open_verified(local, ident) as inp:
            for block in iter(lambda: inp.read(1 << 20), b""):
                h.update(block)
                out.write(block)
        op = current_op()
        expected = op.params.get("local_sha256") if op is not None else None
        if expected is not None and expected != h.hexdigest():
            raise PermissionError("CONTENT_CHANGED_SINCE_APPROVAL:local_sha256")
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(staged)
        raise
    return staged


_download_dest_classify = existing_dest_classify("local_path")


def _ssh_download_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    _pinned("scp")
    return _download_dest_classify(params)


class _DownloadFailed(Exception):
    def __init__(self, result: dict[str, Any]) -> None:
        super().__init__("DOWNLOAD_FAILED")
        self.result = result


@gated({"network", "ssh", "filesystem"}, classify=_ssh_download_classify, cancellable=True)
def ssh_download(host: str, remote_path: str, local_path: str, overwrite: bool = False, timeout: int = 600,
                 approval_id: str | None = None) -> dict[str, Any]:
    """Copy one file from an allowlisted SSH host into the owner's scope. Replacing an existing local file
    (overwrite=true) needs an operator approval and the File Deletion switch. PM-S1-10-R2: the file is
    downloaded into a private staging file outside every project and published (R5) without overwrite unless the
    replacement was approved (a destination that appears meanwhile -> DESTINATION_EXISTS)."""
    dest = fs_path(local_path, write=True)
    check_remote_path(remote_path)
    op = current_op()
    replace = bool(overwrite) and op is not None and op.risk == "destructive"
    if os.path.lexists(dest) and not (replace and dest.is_file() and not is_link(dest)):
        raise ValueError("DESTINATION_EXISTS")
    # PM-S1-08-R5: the long scp transfer lands in a private staging file OUTSIDE every project (no reservation
    # needed); it is published by the identity-checked copy, which holds the write reservation, re-validates
    # scope/checkpoint and never overwrites unless the replacement was approved.
    tmp = private_stage("download-")
    try:
        checkpoint()
        res = _run_scp(host, tmp, remote_path, upload=False, timeout=timeout)
        if res.get("exit_code") != 0:
            return res
        ident = lstat_identity(tmp)  # raises CHANGED_DURING_OPERATION for a link / non-regular file
        checkpoint()
        with write_reservation(dest):
            dest.parent.mkdir(parents=True, exist_ok=True)
            copy_file_new(tmp, dest, replace=replace, checkpoint=checkpoint, src_identity=ident)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
    return {**res, "local_path": str(dest)}


TOOLS = [net_diagnostics, ssh_hosts_list, ssh_run, ssh_upload, ssh_download]
