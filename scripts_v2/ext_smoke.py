"""Live smoke run of the experimental extension through an authorized MCP client.

    python scripts_v2/ext_smoke.py [case ...]      # writes docs/v2_2_ext/evidence/smoke-<stamp>.json

Each case is (tool, arguments, expectation). Expectations: "ok" (no error, not REFUSED/APPROVAL_REQUIRED),
"approval" (APPROVAL_REQUIRED), "refused" (REFUSED), "error" (tool error). Exit code 1 if any case fails.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ext_mcp_client as c  # noqa: E402

REPO = "D:/Repo/Personal_DC"
CASES = {
    "terminal_catalog": ("command_execute", {"argv": ["whoami"]}, "ok"),
    "terminal_git_needs_approval": ("command_execute", {"argv": ["git", "log", "-1", "--oneline"], "cwd": REPO}, "approval"),
    "terminal_powershell_needs_approval": ("command_execute", {"shell": "powershell", "command": "Get-Date"}, "approval"),
    "terminal_adb_reboot_needs_approval": ("command_execute", {"argv": ["adb", "shell", "reboot"]}, "approval"),
    "terminal_python_needs_approval": ("command_execute", {"argv": ["python", "-c", "print(1)"]}, "approval"),
    "fs_stat": ("fs_stat", {"path": f"{REPO}/README.md"}, "ok"),
    "fs_search": ("fs_search", {"root": f"{REPO}/pdc_ext", "name_pattern": "mod_*.py"}, "ok"),
    "fs_checksum": ("fs_checksum", {"path": f"{REPO}/README.md"}, "ok"),
    "fs_outside_scope": ("read_text_file", {"path": "C:/Windows/win.ini"}, "error"),
    "fs_control_state_protected": ("read_text_file", {"path": "D:/tmp/pdc_ext_live/control/state.json"}, "error"),
    "desktop_windows": ("desktop_windows", {"limit": 5}, "ok"),
    "desktop_screenshot": ("desktop_screenshot", {}, "ok"),
    "clipboard_read": ("clipboard_read", {"max_chars": 200}, "ok"),
    "hardware_inventory": ("hardware_inventory", {}, "ok"),
    "registry_read": ("registry_read", {"key": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                                        "value": "ProductName"}, "ok"),
    "registry_sam_refused": ("registry_read", {"key": "HKLM\\SAM\\SAM"}, "error"),
    "scheduled_tasks": ("scheduled_tasks_list", {"name_contains": "Personal_DC"}, "ok"),
    "startup_items": ("startup_items", {}, "ok"),
    "process_kill_unknown_pid_refused": ("process_kill", {"pid": 999999}, "refused"),
    "process_kill_needs_approval": ("process_kill", {"pid": os.getpid()}, "approval"),  # never granted
    "net_tcp": ("net_diagnostics", {"kind": "tcp", "target": "127.0.0.1", "port": 18790}, "ok"),
    "net_dns": ("net_diagnostics", {"kind": "dns", "target": "localhost"}, "ok"),
    "ssh_hosts": ("ssh_hosts_list", {}, "ok"),
    "toolchain": ("dev_toolchain_versions", {}, "ok"),
    "git_log": ("project_git_log", {"project": REPO, "limit": 2}, "ok"),
    "git_push_needs_approval": ("git_push", {"project": REPO}, "approval"),
    "docker_ps": ("docker_ps", {}, "ok"),
    "wsl_list": ("wsl_list", {}, "ok"),
    "wsl_exec_needs_approval": ("wsl_exec", {"argv": ["uname", "-a"]}, "approval"),
    "flutter_devices": ("flutter_devices", {}, "ok"),
    "control_status": ("control_status", {}, "ok"),
}


def verdict(res: dict, expect: str) -> tuple[bool, str]:
    body = res["result"]
    status = body.get("status") if isinstance(body, dict) else None
    if res["isError"]:
        got = "error"
    elif status == "APPROVAL_REQUIRED":
        got = "approval"
    elif status == "REFUSED":
        got = "refused"
    else:
        got = "ok"
    return got == expect, got


async def main(names: list[str]) -> int:
    selected = {k: v for k, v in CASES.items() if not names or k in names}
    out, failed = {}, 0

    async def run_all(session):
        nonlocal failed
        for name, (tool, args, expect) in selected.items():
            t0 = time.monotonic()
            r = await session.call_tool(tool, args)
            body = r.structuredContent if r.structuredContent is not None else [getattr(x, "text", "") for x in r.content]
            res = {"isError": r.isError, "result": body}
            ok, got = verdict(res, expect)
            failed += 0 if ok else 1
            out[name] = {"tool": tool, "args": args, "expect": expect, "got": got, "pass": ok,
                         "seconds": round(time.monotonic() - t0, 2),
                         "result": json.loads(json.dumps(body, default=str))}
            text = json.dumps(body, ensure_ascii=False, default=str)
            print(f"{'PASS' if ok else 'FAIL'} {name:38s} expect={expect:8s} got={got:8s} {text[:150]}")

    await c.session_call(run_all)
    ev = Path(REPO) / "docs" / "v2_2_ext" / "evidence" / f"smoke-{datetime.now():%Y%m%d-%H%M%S}.json"
    ev.write_text(json.dumps(out, indent=1, ensure_ascii=False)[:2_000_000], encoding="utf-8")
    print(f"{len(out) - failed}/{len(out)} passed; evidence {ev}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1:])))
