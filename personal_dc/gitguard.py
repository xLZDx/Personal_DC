"""Checks for the dedicated git tools: what ``git add`` would stage and what ``git diff`` would print.

Callers run git themselves (each server has its own hardened runner) and pass the output here.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .policy import AGENT_DIR_COMPONENTS, Policy, PolicyError, batch_checks, link_names, syntactic_check

_SHOWN = 20
# ``git diff`` has no pathspec file, and a Windows command line holds 32767 characters.
_MAX_EXCLUDE_CHARS = 28000
# Credential and settings files of agent clients inside their folders, with every copy named after them.
_AGENT_PRIVATE = re.compile(r"auth\.json|(oauth|settings).*\.json")
# Settings that keep diff output complete and free of repository-chosen formats.
DIFF_FLAGS = ("--no-ext-diff", "--no-textconv", "--no-relative", "--submodule=short", "-M")


def _client_settings(path: Path) -> bool:
    """Agent client settings and credential files. Other files in agent folders (agents, commands) may be staged."""
    parts = [part.casefold() for part in path.parts]
    name = parts[-1] if parts else ""
    if name.startswith((".claude.json", ".credentials")):
        return True
    agents = AGENT_DIR_COMPONENTS & set(parts[:-1])
    if not agents:
        return False
    return bool(_AGENT_PRIVATE.match(name)) or (".codex" in agents and name.startswith("config.toml"))


def _refuse_content_to_stage(policy: Policy, requested: Path) -> None:
    """Staging copies a file's content into the repository: the read rules, the allowed roots and client settings
    decide. Where the file may be written is irrelevant."""
    resolved = policy.resolve_path(requested)
    policy.refuse_content(requested)
    for item in (Path(os.path.abspath(requested)), resolved, *link_names(resolved)):
        if _client_settings(item):
            raise PolicyError("AGENT_OR_STARTUP_LOCATION_PROTECTED")


def check_stage_request(requested: Path) -> Path:
    """One path a caller named for staging; returns it resolved. A path that no longer exists can only stage a
    removal, which carries no content, so only its syntax and the allowed roots are checked."""
    policy = Policy()
    if os.path.lexists(requested):
        _refuse_content_to_stage(policy, requested)
        return policy.resolve_path(requested)
    syntactic_check(requested)
    resolved = requested.resolve(strict=False)
    if not any(policy._inside(resolved, root) for root in policy.allowed_roots):
        raise PolicyError(f"Path is outside allowed roots: {resolved}")
    return resolved


def add_listing(output: str) -> list[tuple[str, bool]]:
    """(repository-relative name, is removal) from ``git add --dry-run`` lines ``add 'x'`` / ``remove 'x'``."""
    entries: list[tuple[str, bool]] = []
    for line in output.split("\n"):
        line = line.rstrip("\r")
        if not line:
            continue
        first, last = line.find("'"), line.rfind("'")
        verb = line[:first].strip() if first > 0 else ""
        if verb not in ("add", "remove") or last <= first + 1:
            raise PolicyError("GIT_STAGE_SET_UNVERIFIABLE")
        entries.append((line[first + 1:last], verb == "remove"))
    return entries


def status_entries(output: str) -> list[tuple[str, str, str]]:
    """(index letter, worktree letter, repository-relative name) from ``--porcelain -z`` status output."""
    if output and not output.endswith("\0"):
        raise PolicyError("GIT_STAGE_SET_UNVERIFIABLE")
    fields = iter(output.split("\0")[:-1])
    entries: list[tuple[str, str, str]] = []
    for field in fields:
        if len(field) < 4 or field[2] != " " or field[0] not in " MTADRCU?!" or field[1] not in " MTADRCU?!":
            raise PolicyError("GIT_STAGE_SET_UNVERIFIABLE")
        entries.append((field[0], field[1], field[3:]))
        if "R" in field[:2] or "C" in field[:2]:
            next(fields, None)  # the original name
    return entries


@batch_checks()
def refuse_staging(top: Path, names: list[str]) -> None:
    """Refuse the whole call, naming the offenders, when git would stage the content of a secret file. Removals
    are not passed in."""
    policy = Policy()
    refused: list[str] = []
    for name in names:
        try:
            _refuse_content_to_stage(policy, top / name)
        except PermissionError as exc:
            refused.append(f"{name} ({exc})")
    if refused:
        more = f"; and {len(refused) - _SHOWN} more" if len(refused) > _SHOWN else ""
        raise PolicyError("GIT_STAGE_PROTECTED_PATHS: " + "; ".join(refused[:_SHOWN]) + more)


@batch_checks()
def diff_exclusions(top: Path, name_status: str) -> tuple[list[str], list[str]]:
    """(exclude pathspecs, names) for ``git diff --name-status -z`` output. Both sides of a rename or copy are
    excluded when either is refused: excluding only one side would print the other as a whole new file."""
    policy = Policy()
    fields = iter(name_status.split("\0"))
    refused: dict[str, None] = {}
    for status in fields:
        if not status:
            continue
        names = [next(fields, "") for _ in range(2 if status[0] in "RC" else 1)]
        try:
            for name in names:
                policy.refuse_content(top / name)
        except PermissionError:
            refused.update(dict.fromkeys(names))
    excludes = [f":(top,exclude,literal){name}" for name in refused]
    if sum(len(item) + 3 for item in excludes) > _MAX_EXCLUDE_CHARS:
        raise PolicyError(f"GIT_DIFF_TOO_MANY_PROTECTED_FILES: {len(excludes)} files would have to be left out")
    return excludes, list(refused)
