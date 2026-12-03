"""Experimental authenticated MCP server of the Personal DC v2.2 extension.

    python -m pdc_ext.server            # 127.0.0.1:18790 (PDC_EXT_PORT), never 18765

Auth: every ``/mcp`` request must come from 127.0.0.1 and carry ``Authorization: Bearer <token>``; the
64-hex token is DPAPI-protected in ``<ext>\\secrets\\client-token.dpapi`` (created on first start, printed
never). ``GET /healthz`` answers without a token and returns no data beyond liveness.
Production (``personal_dc.server`` on 18765, tunnel DC_MCP2) is not imported as a server and not touched.
"""
from __future__ import annotations

import asyncio
import collections
import contextlib
import functools
import hmac
import inspect
import json
import os
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

import pdc_ext
from pdc_ext import DEFAULT_PORT, PRODUCTION_PORT, PRODUCT, PROFILE, VERSION, state_root

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from dc_v2.winops.common import dpapi_protect, dpapi_unprotect, init_approval_key

from . import audit
from .control import store
from .gate import GATE
from .modules import MODULES

PORT = int(os.environ.get("PDC_EXT_PORT", str(DEFAULT_PORT)))
if PORT == PRODUCTION_PORT:
    raise SystemExit("REFUSED: the experimental profile never binds the production port 18765")

RO = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
DESTRUCTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)
OPEN = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)

mcp = FastMCP(
    PRODUCT,
    instructions=(
        f"{PRODUCT} {VERSION} extended workstation profile ({PROFILE}). Every tool belongs to an owner "
        "switch in the local Module Control Center; a REFUSED result with MODULE_DISABLED or EMERGENCY_STOP "
        "is the owner's decision, do not try other tools to get around it. APPROVAL_REQUIRED means the "
        "operator must grant the approval_id on the workstation; then repeat the call with approval_id. "
        "With several Android devices always pass serial (see adb_devices)."
    ),
    host="127.0.0.1",
    port=PORT,
    stateless_http=True,
    json_response=True,
)

REGISTERED: dict[str, dict[str, Any]] = {}


def _register(fn: Callable[..., Any], annotations: ToolAnnotations) -> None:
    if fn.__name__ in REGISTERED:  # a bridged or new tool must never shadow an existing one
        raise RuntimeError(f"TOOL_NAME_COLLISION:{fn.__name__}")
    @functools.wraps(fn)
    async def threaded(*args: Any, **kwargs: Any) -> Any:
        return await asyncio.to_thread(fn, *args, **kwargs)

    threaded.__signature__ = inspect.signature(fn)  # type: ignore[attr-defined]
    mcp.tool(annotations=annotations)(threaded)
    REGISTERED[fn.__name__] = {"modules": sorted(getattr(fn, "pdc_ext_modules", [])),
                               "risk": getattr(fn, "pdc_ext_risk", "n/a"),
                               "read_only": bool(annotations.readOnlyHint)}


def control_status() -> dict[str, Any]:
    """Module Control Center state as the backend sees it: modules ON/OFF, Emergency Stop, grants, scopes,
    running operations and which execution paths are not mediated. Always available, read-only; there is
    no MCP tool that changes this state (only the local owner can, from the tray or the owner console)."""
    snap = GATE.snapshot()
    return {
        "product": PRODUCT, "version": VERSION, "profile": PROFILE, "port": PORT,
        "control": snap["control"], "running": snap["running"], "recent": snap["recent"][:10],
        "modules": [{"key": m.key, "name": m.name, "parent": m.parent, "description": m.description}
                    for m in MODULES],
        "not_mediated": {
            "paths": ["command_execute/command_start with shell=powershell|cmd", "exec of git (use project_git_status/project_git_log/project_git_diff)", "exec of interpreters "
                      "(python, node, pwsh, cmd, wscript...) or of any executable outside the catalog",
                      "terminal_session_*", "wsl_exec",
                      "desktop_mouse/desktop_keyboard into an app outside scopes.desktop_input_apps"],
            "rule": "outside open owner mode each call needs an operator approval; every call is refused while "
                    "any module is OFF (in open owner mode there are no approvals, see the open_mode note)",
            "notes": ["desktop input (desktop_mouse, desktop_keyboard) is routine only into apps whose process "
                      "the owner listed in scopes.desktop_input_apps (default empty); input into any other "
                      "window is unmediated: one operator approval per call, bound to the foreground window "
                      "and process (re-checked before every event, FOREGROUND_CHANGED otherwise), refused "
                      "while any module is OFF",
                      "always refused, even with an approval: Windows-key chords, ctrl+shift+esc, ctrl+alt+del, "
                      "shell/terminal windows, the Run dialog, Explorer/desktop/taskbar, Start, Search, Task "
                      "Manager, the tray panel and UAC/credential windows",
                      "what a listed GUI application does with routine input is not mediated by the Module "
                      "Control Center",
                      "control.open_mode=true (owner-set, Emergency Stop clears it and refuses turning it on "
                      "again while set): there are NO approvals for any risk class, including security tools "
                      "such as h3_receipt_issue (it signs with the owner's key), aeve_tools_call and "
                      "run_project_tests. The hard denies (DELETE_ON_C_DENIED, Windows system write prefixes, "
                      "control state and secrets, protected pids) are enforced only by the dedicated "
                      "file/process tools, NOT for PowerShell/cmd/interpreters, wsl, desktop input, flutter, "
                      "git or the bridged production tools: terminal commands run as the owner's Windows user "
                      "and can read or change anything that user can, including the extension's own state. "
                      "replace_text on drive C: is refused in open mode",
                      "rollback: an older extension version keeps open_mode in the sealed state, so run "
                      "`python -m pdc_ext.owner open-mode off` BEFORE a rollback"],
        },
        "not_haltable": ["remote ssh commands already sent", "containers left running by docker_compose_up",
                         "work inside WSL after the wsl.exe client is killed",
                         "bridged production tool calls already sent keep running on the production side "
                         "after Emergency Stop"],
        "trust_boundary": "control state is tamper-evident (HMAC, fail closed), not an OS boundary, while the "
                          "backend runs as the owner's Windows user; the production profile on 18765 is a "
                          "separate, more permissive endpoint not governed by these switches "
                          "(see control.guarantees)",
    }


def _load_modules() -> None:
    from . import mod_terminal, mod_android
    groups: list[tuple[list[Callable[..., Any]], dict[str, ToolAnnotations]]] = [
        (mod_terminal.TOOLS, {}), (mod_android.TOOLS, {}),
    ]
    for name in ("mod_fs", "mod_desktop", "mod_system", "mod_dev", "mod_net", "mod_prod"):
        try:
            mod = __import__(f"pdc_ext.{name}", fromlist=["TOOLS"])
        except ModuleNotFoundError as exc:
            if exc.name != f"pdc_ext.{name}":
                raise
            continue
        groups.append((mod.TOOLS, getattr(mod, "ANNOTATIONS", {})))
    read_names = {
        "command_status", "command_output", "command_history", "terminal_session_read",
        "adb_devices", "adb_device_info", "adb_metrics", "adb_logcat", "adb_perf_sample",
        "list_directory", "read_text_file", "fs_stat", "fs_checksum", "fs_search", "binary_upload_status",
        "binary_download_chunk", "desktop_windows", "desktop_ui_tree", "clipboard_read", "process_list",
        "process_inspect", "service_list", "service_inspect", "registry_read", "scheduled_tasks_list",
        "startup_items", "hardware_inventory", "system_diagnostics", "software_inspect", "installer_verify",
        "deployment_status", "net_diagnostics", "ssh_hosts_list", "dev_toolchain_versions",
        "project_git_status", "project_git_diff", "project_git_log", "docker_ps", "docker_images",
        "docker_logs", "docker_compose_ps", "wsl_list", "flutter_doctor", "flutter_devices"}
    destructive = {"adb_uninstall", "adb_shell", "command_execute", "command_start", "terminal_session_start",
                   "fs_delete", "fs_move", "fs_copy", "process_kill", "service_start", "service_stop",
                   "service_restart", "deployment_apply", "docker_compose_up", "docker_compose_down", "wsl_exec",
                   "desktop_app_launch", "flutter_test", "flutter_integration_test", "flutter_build_apk",
                   "write_text_file", "replace_text"}
    open_world = {"ssh_run", "ssh_upload", "ssh_download", "git_push"}
    for tools, ann in groups:
        for fn in tools:
            a = ann.get(fn.__name__)
            if a is None:
                a = (RO if fn.__name__ in read_names else OPEN if fn.__name__ in open_world
                     else DESTRUCTIVE if fn.__name__ in destructive else WRITE)
            _register(fn, a)


_register(control_status, RO)
_load_modules()


# ------------------------------------------------------------------ auth guard
class BearerGuard:
    """Loopback-only bearer-token guard (modelled on dc_v2.showcase_mcp.LocalHopGuard)."""

    def __init__(self, delegate: Any, token: str) -> None:
        self._delegate = delegate
        self._token = token.encode("ascii")
        self._lock = threading.Lock()
        self._history: collections.deque[float] = collections.deque()
        self._active = 0
        self._denials: collections.deque[float] = collections.deque()
        self._suppressed = 0
        self._unauth_history: collections.deque[float] = collections.deque()

    DENIAL_AUDITS_PER_MIN = 20
    UNAUTH_PER_MIN = 600

    @staticmethod
    async def _send(send: Any, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"), (b"cache-control", b"no-store"),
                                (b"content-length", str(len(raw)).encode())]})
        await send({"type": "http.response.body", "body": raw})

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            await self._delegate(scope, receive, send)
            return
        if scope["type"] != "http":
            return
        client = scope.get("client") or ("", 0)
        if client[0] != "127.0.0.1":
            await self._send(send, 403, {"error": "LOOPBACK_ONLY"})
            return
        path = scope.get("path")
        if path == "/healthz" and scope.get("method") == "GET":
            await self._send(send, 200, {"ok": True, "product": PRODUCT, "version": VERSION, "profile": PROFILE})
            return
        if path != "/mcp":
            await self._send(send, 404, {"error": "NOT_FOUND"})
            return
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        now = time.monotonic()
        auth = headers.get(b"authorization", b"")
        if not auth.startswith(b"Bearer ") or not hmac.compare_digest(auth[7:].strip(), self._token):
            # Own counter for unauthenticated requests: a flood of bad tokens can neither exhaust the
            # authenticated window nor turn into a flood of audit writes.
            with self._lock:
                while self._unauth_history and self._unauth_history[0] <= now - 60:
                    self._unauth_history.popleft()
                limited = len(self._unauth_history) >= self.UNAUTH_PER_MIN
                if not limited:
                    self._unauth_history.append(now)
                    while self._denials and self._denials[0] <= now - 60:
                        self._denials.popleft()
                    write_audit = len(self._denials) < self.DENIAL_AUDITS_PER_MIN
                    if write_audit:
                        self._denials.append(now)
                        suppressed, self._suppressed = self._suppressed, 0
                    else:
                        self._suppressed += 1
                else:
                    self._suppressed += 1
            if limited:
                await self._send(send, 429, {"error": "RATE_LIMITED"})
                return
            if write_audit:
                try:
                    audit.record("auth", "DENIED", actor="http", reason="bad_or_missing_token",
                                 suppressed_since_last=suppressed)
                except audit.AuditError:
                    pass
            await self._send(send, 401, {"error": "UNAUTHORIZED"})
            return
        # The authenticated window counts only requests that passed the token check.
        with self._lock:
            while self._history and self._history[0] <= now - 60:
                self._history.popleft()
            allowed = len(self._history) < 600 and self._active < 16
            if allowed:
                self._history.append(now)
                self._active += 1
        if not allowed:
            await self._send(send, 429, {"error": "RATE_LIMITED"})
            return
        try:
            keep = (b"accept", b"content-type", b"content-length", b"mcp-protocol-version", b"mcp-session-id",
                    b"last-event-id")
            clean = [(b"host", f"127.0.0.1:{PORT}".encode())] + [(k, headers[k]) for k in keep if k in headers]
            await self._delegate({**scope, "headers": clean}, receive, send)
        finally:
            with self._lock:
                self._active -= 1


def token_path() -> Path:
    return state_root() / "secrets" / "client-token.dpapi"


def load_or_create_token() -> str:
    path = token_path()
    if path.is_file():
        return dpapi_unprotect(path.read_bytes()).decode("ascii")
    path.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(32)
    with open(path, "xb") as fh:
        fh.write(dpapi_protect(token.encode("ascii")))
    return token


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def create_app(token: str) -> BearerGuard:
    return BearerGuard(mcp.streamable_http_app(), token)


def main() -> None:
    import logging

    import uvicorn

    from . import runlog

    runlog.ensure_std_streams()  # pythonw: no stdout/stderr, print(flush=True) and uvicorn logging would crash
    try:
        runlog.setup_file_log(("uvicorn", "uvicorn.error"), state_root() / "run" / "server.log", "_pdc_server_file",
                              logging.WARNING)
    except Exception as exc:
        runlog.write_startup_error("server", f"LOG_SETUP_FAILED {type(exc).__name__}: {exc}")
        raise SystemExit(f"REFUSED: LOG_SETUP_FAILED {type(exc).__name__}")
    logging.getLogger("uvicorn.error").propagate = False  # same handler is on "uvicorn": avoid duplicate lines

    if os.name != "nt":
        raise SystemExit("Windows only")
    if not _port_free(PORT):
        raise SystemExit(f"REFUSED: port {PORT} is in use")
    token = load_or_create_token()
    init_approval_key()
    GATE.port = PORT
    # PM-S1-17: managed processes that survived a restart are outside the gate (their authorization is not
    # persisted): terminate them before the watcher starts and before the endpoint accepts any call.
    from .mod_terminal import reconcile_orphans

    # PM-S1-17-R2: an orphan that could not be stopped (or a failed reconciliation) refuses normal startup.
    try:
        reconciled = reconcile_orphans()
        unreconciled = len(reconciled.get("failed", []))
        reason = f"{unreconciled} orphan(s) not stopped" if unreconciled else None
    except Exception as exc:
        reconciled, reason = {}, f"{type(exc).__name__}: {exc}"[:300]
    if reason is not None:
        with contextlib.suppress(Exception):
            audit.record("server.start", "FAILED", actor="system", port=PORT, code="ORPHANS_UNRECONCILED",
                         reason=reason, failed=reconciled.get("failed"))
        print(json.dumps({"status": "REFUSED", "code": "ORPHANS_UNRECONCILED", "reason": reason}), flush=True)
        raise SystemExit(2)
    GATE.start_watcher()
    # Child processes started by bare name must not find look-alikes in the repo root (Windows searches
    # the cwd): run from the extension's own run directory once every module is imported.
    run_dir = state_root() / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    os.chdir(run_dir)
    audit.record("server.start", "OK", actor="system", port=PORT, tools=len(REGISTERED),
                 control=store().status().get("state"), orphans_stopped=len(reconciled.get("stopped", [])),
                 orphans_failed=len(reconciled.get("failed", [])))
    print(json.dumps({"listening": f"http://127.0.0.1:{PORT}/mcp", "tools": len(REGISTERED),
                      "control": store().status().get("state"),
                      "orphans": {"stopped": len(reconciled.get("stopped", [])),
                                  "failed": len(reconciled.get("failed", []))}}), flush=True)
    uvicorn.run(create_app(token), host="127.0.0.1", port=PORT, log_level="warning", limit_concurrency=32,
                log_config=None)  # log_config=None keeps the file handler (uvicorn's dictConfig would drop it)


if __name__ == "__main__":
    main()
