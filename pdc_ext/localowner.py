"""Local-presence checks for owner commands (console tools and the tray).

These checks guard only the owner CLI and the tray. They are not an OS boundary: code running as the same
Windows user can call the control and approval functions directly (see ``control.GUARANTEES``).
"""
from __future__ import annotations

import ctypes
import json
import os
import sys

from . import state_root


def backend_pid() -> int | None:
    try:
        data = json.loads((state_root() / "run" / "status.json").read_text(encoding="utf-8"))
        return int(data.get("pid"))
    except (OSError, ValueError, TypeError):
        return None


def ancestor_is_backend() -> bool:
    """True when this process descends from the running extension backend (agent-launched)."""
    pid = backend_pid()
    if not pid:
        return False
    from dc_v2.winops import procs

    parents = {row["pid"]: row["ppid"] for row in procs.snapshot()}
    cur, hops = os.getpid(), 0
    while cur and hops < 64:
        if cur == pid:
            return True
        cur = parents.get(cur, 0)
        hops += 1
    return False


def interactive_console() -> bool:
    if os.name != "nt":
        return False
    try:
        has_window = bool(ctypes.windll.kernel32.GetConsoleWindow())
    except OSError:
        has_window = False
    return has_window and sys.stdin is not None and sys.stdin.isatty()


def require_local_owner_console() -> None:
    if ancestor_is_backend():
        raise SystemExit("REFUSED: owner commands cannot run under the Personal DC backend.")
    if not interactive_console():
        raise SystemExit("REFUSED: owner commands need an interactive console on this workstation.")
