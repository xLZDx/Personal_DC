from __future__ import annotations

import asyncio
import functools
import inspect
import os
import re
import platform
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from . import __version__
from .aeve_bridge import (
    aeve_tools_call as aeve_tools_call_impl,
    aeve_tools_list as aeve_tools_list_impl,
)
from .audit import recent, record
from .executor import check_remote_path, run, run_scp, run_ssh
from .policy import Policy
from .projects import describe_projects, project_path

mcp = FastMCP(
    "Personal DC",
    instructions=(
        "Private Windows workstation gateway. Respect policy errors. "
        "Deletion is intentionally unavailable. Prefer read-only tools before write tools."
    ),
    host="127.0.0.1",
    port=int(os.environ.get("PERSONAL_DC_PORT", "18765")),
    stateless_http=True,
    json_response=True,
)

READ_ONLY = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
LOCAL_WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)
LOCAL_ADDITIVE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)
OPEN_WORLD_WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)
AEVE_BRIDGE_CALL = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)


def _tool(annotations: ToolAnnotations):
    """Register an MCP tool. Sync tools run in a worker thread.

    FastMCP calls a sync tool inline on the event loop, so one slow git/ssh/file call froze the health probe;
    the supervisor then restarted the backend AND the tunnel and every client saw errors (rate-limited retries).
    The returned function stays the plain sync one so direct callers and tests are unchanged.
    """
    def decorate(fn):
        if inspect.iscoroutinefunction(fn):
            mcp.tool(annotations=annotations)(fn)
            return fn

        @functools.wraps(fn)
        async def threaded(*args, **kwargs):
            return await asyncio.to_thread(fn, *args, **kwargs)

        mcp.tool(annotations=annotations)(threaded)
        return fn

    return decorate


def _bounded(value: str, limit: int, maximum: int = 100000) -> str:
    safe_limit = max(100, min(int(limit), maximum))
    return value[:safe_limit]


@_tool(READ_ONLY)
def health() -> dict[str, Any]:
    """Return Personal DC health and version information."""
    return {
        "ok": True,
        "name": "Personal DC",
        "version": os.environ.get("PERSONAL_DC_PRODUCT_VERSION", __version__),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "deletion_tool_exposed": False,
    }


@_tool(READ_ONLY)
def list_projects() -> list[dict[str, Any]]:
    """List configured project aliases and whether each project exists."""
    return describe_projects()


@_tool(READ_ONLY)
def list_directory(path: str, limit: int = 250) -> list[dict[str, Any]]:
    """List a directory inside allowed roots. Protected paths are rejected."""
    policy = Policy()
    safe = policy.resolve_path(path)
    if not safe.is_dir():
        raise NotADirectoryError(str(safe))
    result: list[dict[str, Any]] = []
    for child in sorted(safe.iterdir(), key=lambda p: (not p.is_dir(), p.name.casefold())):
        folded = child.name.casefold()
        if folded in policy.protected_components or folded in policy.protected_names or folded.startswith(".env"):
            continue
        try:
            is_dir = child.is_dir()
            size = child.stat().st_size if child.is_file() else None
        except OSError:
            continue  # dangling link / access error: skip the entry, keep listing the rest
        result.append(
            {
                "name": child.name,
                "path": str(child),
                "type": "directory" if is_dir else "file",
                "size": size,
            }
        )
        if len(result) >= max(1, min(int(limit), 1000)):
            break
    record("fs.list", "OK", path=str(safe), count=len(result))
    return result


@_tool(READ_ONLY)
def read_text_file(path: str, max_chars: int = 30000) -> dict[str, Any]:
    """Read a UTF-8 text file inside allowed roots with a bounded response."""
    safe = Policy().resolve_path(path)
    if not safe.is_file():
        raise FileNotFoundError(str(safe))
    if safe.stat().st_size > 10 * 1024 * 1024:
        raise ValueError("File is larger than the 10 MiB read limit.")
    data = safe.read_text(encoding="utf-8", errors="replace")
    content = _bounded(data, max_chars)
    record("fs.read", "OK", path=str(safe), size=len(data))
    return {"path": str(safe), "content": content, "truncated": len(content) < len(data)}


@_tool(READ_ONLY)
def project_git_status(project: str) -> dict[str, Any]:
    """Return git status for a configured project alias or allowed path."""
    return run("git", ["status", "--short", "--branch"], project_path(project), 30)


@_tool(READ_ONLY)
def project_git_diff(project: str, staged: bool = False, max_chars: int = 40000) -> dict[str, Any]:
    """Return a bounded git diff for a configured project."""
    args = ["diff", "--cached"] if staged else ["diff"]
    result = run("git", args, project_path(project), 60)
    result["stdout"] = _bounded(result.get("stdout", ""), max_chars)
    result["stderr"] = _bounded(result.get("stderr", ""), 10000)
    return result


@_tool(READ_ONLY)
def project_git_log(project: str, limit: int = 20) -> dict[str, Any]:
    """Return recent git history for a configured project."""
    count = max(1, min(int(limit), 100))
    return run(
        "git",
        ["log", f"-{count}", "--date=iso", "--pretty=format:%h%x09%ad%x09%an%x09%s"],
        project_path(project),
        30,
    )


@_tool(READ_ONLY)
def recent_audit_log(limit: int = 50) -> list[dict[str, Any]]:
    """Read recent Personal DC audit events with secret-looking fields redacted."""
    return recent(limit)


@_tool(READ_ONLY)
def aeve_tools_list() -> dict[str, Any]:
    """First step for an AEVE task: return the exact schemas and safety annotations available now.

    Use only tools in this result. For a task, call aeve.routes.list, match the request to a route,
    then call aeve.profiles.compose with its primary role and applicable skill conditions. AEVE
    supplies profile/skill instructions and evidence plumbing; the connected model performs the
    reasoning. Source, analyzer, and global-memory tools are hidden in the current configuration
    pending provider-host authentication. Tool visibility or composition is not a behavior pass.
    """
    result = aeve_tools_list_impl()
    record(
        "aeve.tools.list",
        "OK" if result.get("status") == "COMPLETE" else "BLOCKED",
        count=len(result.get("tools", [])) if isinstance(result.get("tools"), list) else 0,
    )
    return result


@_tool(AEVE_BRIDGE_CALL)
async def aeve_tools_call(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Call one exact tool returned by aeve_tools_list for the fixed AEVE project.

    Use aeve.routes.list → aeve.profiles.compose → aeve.task.begin → aeve.project.snapshot, then
    finish and retain the ledger. Read source only when an appropriate source tool appears in the
    live catalog. In the current local configuration source and analyzer tools are hidden, so this
    route cannot establish a source-based review; global memory is hidden too. Do not claim this
    tool or a profile is a separate AI agent. No shell or arbitrary commands are accepted.
    """
    result = await asyncio.to_thread(aeve_tools_call_impl, tool_name, arguments)
    logged_tool_name = result.get("tool_name")
    if not isinstance(logged_tool_name, str):
        logged_tool_name = "<not-invoked>"
    record(
        "aeve.tools.call",
        "OK" if result.get("status") == "COMPLETE" else result.get("status", "ERROR"),
        tool_name=logged_tool_name,
    )
    return result


@_tool(LOCAL_WRITE)
def write_text_file(path: str, content: str, overwrite: bool = False) -> dict[str, Any]:
    """Create a text file, or replace one only when overwrite=true."""
    safe = Policy().resolve_path(path, write=True)
    if safe.exists() and not overwrite:
        raise FileExistsError("File exists; pass overwrite=true to replace it.")
    safe.parent.mkdir(parents=True, exist_ok=True)
    safe.write_text(content, encoding="utf-8")
    record("fs.write", "OK", path=str(safe), chars=len(content), overwrite=overwrite)
    return {"ok": True, "path": str(safe), "chars": len(content)}


@_tool(LOCAL_WRITE)
def replace_text(path: str, old: str, new: str, expected_replacements: int = 1) -> dict[str, Any]:
    """Replace exact text in a UTF-8 file, only when the expected match count agrees."""
    if not old:
        raise ValueError("old must not be empty.")
    expected = max(1, min(int(expected_replacements), 1000))
    safe = Policy().resolve_path(path, write=True)
    if not safe.is_file():
        raise FileNotFoundError(str(safe))
    if safe.stat().st_size > 10 * 1024 * 1024:
        raise ValueError("File is larger than the 10 MiB edit limit.")
    data = safe.read_text(encoding="utf-8", errors="strict")
    actual = data.count(old)
    if actual != expected:
        raise ValueError(f"Expected {expected} matches, found {actual}.")
    updated = data.replace(old, new)
    safe.write_text(updated, encoding="utf-8")
    record("fs.replace", "OK", path=str(safe), replacements=actual)
    return {"ok": True, "path": str(safe), "replacements": actual}


@_tool(LOCAL_ADDITIVE)
def create_directory(path: str) -> dict[str, Any]:
    """Create a directory inside allowed roots. Existing directories remain intact."""
    safe = Policy().resolve_path(path, write=True)
    safe.mkdir(parents=True, exist_ok=True)
    record("fs.mkdir", "OK", path=str(safe))
    return {"ok": True, "path": str(safe)}


@_tool(LOCAL_ADDITIVE)
def git_create_branch(project: str, branch: str) -> dict[str, Any]:
    """Create and switch to a new git branch. No branch is deleted."""
    if not branch or any(ch in branch for ch in (" ", "..", "~", "^", ":", "?", "*", "[", "\\")):
        raise ValueError("Invalid branch name.")
    return run("git", ["switch", "-c", branch], project_path(project), 30)


@_tool(LOCAL_ADDITIVE)
def git_stage_paths(project: str, paths: list[str]) -> dict[str, Any]:
    """Stage selected files inside a configured git project."""
    if not paths or len(paths) > 200:
        raise ValueError("Provide between 1 and 200 paths.")
    cwd = project_path(project)
    policy = Policy()
    relative_paths: list[str] = []
    for raw in paths:
        candidate = Path(raw) if Path(raw).is_absolute() else cwd / raw
        safe = policy.resolve_path(candidate, write=True)
        try:
            relative = safe.relative_to(cwd)
        except ValueError as exc:
            raise ValueError(f"Stage path must be inside project: {raw}") from exc
        relative_paths.append(str(relative))
    return run("git", ["add", "--", *relative_paths], cwd, 60)


@_tool(LOCAL_ADDITIVE)
def git_commit(project: str, message: str) -> dict[str, Any]:
    """Commit changes that are already staged by the user or another approved workflow."""
    if not message.strip():
        raise ValueError("Commit message must not be empty.")
    return run("git", ["commit", "-m", message], project_path(project), 120)


@_tool(OPEN_WORLD_WRITE)
def git_push(project: str, remote: str = "origin", branch: str = "HEAD") -> dict[str, Any]:
    """Perform a normal git push. This tool does not expose force options."""
    cwd = project_path(project)
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,60}", remote) or (branch != "HEAD" and not re.fullmatch(r"[A-Za-z0-9._/-]{1,120}", branch)):
        raise ValueError("Invalid remote or branch.")
    if branch.startswith("-") or branch.startswith("/") or ".." in branch:
        raise ValueError("Invalid remote or branch.")
    # Only a remote NAME configured in the repository is accepted (never a URL or path), and the
    # push is always a plain `<remote> <branch>`: no refspec deletes (`:x`) and no force (`+x`).
    names = run("git", ["remote"], cwd, 30).get("stdout", "").split()
    if remote not in names:
        raise ValueError("Remote is not configured in this project.")
    return run("git", ["push", remote, branch], cwd, 300)


@_tool(LOCAL_WRITE)
def run_project_tests(project: str, runner: str = "pytest", timeout: int = 600) -> dict[str, Any]:
    """Run a bounded predefined test command in a configured project.

    The pytest runner is disabled in the production backend (operator 2026-10-28): the suite ran inside this
    process on a worker that blocked the health probe, the supervisor killed the backend, and the suite's own
    test server (which inherits PERSONAL_DC_TRANSPORT/PORT) then took port 18765 and kept it, so the backend
    could no longer bind and the tunnel flapped for the rest of the day (see core/LESSONS_LOG.md).
    """
    cwd = project_path(project)
    if runner == "pytest":
        raise ValueError(
            "pytest is disabled in the production backend: running the suite here blocks the MCP health probe "
            "and leaves a test server on the production port. Run tests outside this process."
        )
    if runner == "npm_test":
        return run("npm.cmd", ["test"], cwd, timeout)
    raise ValueError("runner must be 'pytest' or 'npm_test'")


@_tool(READ_ONLY)
def ssh_hosts_list() -> list[dict[str, Any]]:
    """List the SSH host aliases this gateway may reach (alias, host, user, port). Keys are never returned."""
    policy = Policy()
    return [
        {"alias": alias, "host": e.get("host"), "user": e.get("user"), "port": int(e.get("port", 22))}
        for alias, e in sorted(policy.ssh_hosts.items())
    ]


@_tool(OPEN_WORLD_WRITE)
def ssh_run(host: str, command: str, timeout: int = 120) -> dict[str, Any]:
    """Run one command on an allowlisted SSH host (see ssh_hosts_list).

    Key authentication only, no prompts, no port forwarding, strict host-key checking. Destructive commands
    (rm, dd, mkfs, shutdown/reboot, docker prune/rm, git clean/reset --hard, DROP/TRUNCATE) are refused.
    """
    return run_ssh(host, command, timeout)


@_tool(OPEN_WORLD_WRITE)
def ssh_upload(host: str, local_path: str, remote_path: str, overwrite: bool = False, timeout: int = 600) -> dict[str, Any]:
    """Copy one local file (inside the allowed roots) to an allowlisted SSH host with scp."""
    policy = Policy()
    local = policy.resolve_path(local_path)
    if not local.is_file():
        raise ValueError("local_path must be an existing file.")
    check_remote_path(remote_path)
    if not overwrite:
        probe = run_ssh(host, f"test ! -e {remote_path}", 30)
        if probe.get("exit_code") != 0:
            raise ValueError("Remote path already exists or cannot be checked; pass overwrite=true to replace it.")
    return run_scp(host, local, remote_path, upload=True, timeout=timeout)


@_tool(OPEN_WORLD_WRITE)
def ssh_download(host: str, remote_path: str, local_path: str, overwrite: bool = False, timeout: int = 600) -> dict[str, Any]:
    """Copy one file from an allowlisted SSH host into the allowed local roots with scp."""
    policy = Policy()
    local = policy.resolve_path(local_path, write=True)
    if local.exists() and not overwrite:
        raise ValueError("local_path already exists; pass overwrite=true to replace it.")
    return run_scp(host, local, remote_path, upload=False, timeout=timeout)


def main() -> None:
    transport = os.environ.get("PERSONAL_DC_TRANSPORT", "stdio").strip().lower()
    if transport not in {"stdio", "streamable-http", "sse"}:
        raise SystemExit(f"Unsupported PERSONAL_DC_TRANSPORT={transport!r}")
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
