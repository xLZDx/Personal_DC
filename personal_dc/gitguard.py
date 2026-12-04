"""Checks for the dedicated git tools: what ``git add`` would stage and what ``git diff`` would print.

Callers run git themselves (each server has its own hardened runner) and pass the output here.
"""
from __future__ import annotations

import os
from pathlib import Path

from .policy import Policy, PolicyError, batch_checks, is_client_settings, link_names, syntactic_check

_SHOWN = 20
# ``git diff`` has no pathspec file, and a Windows command line holds 32767 characters.
_MAX_EXCLUDE_CHARS = 28000
# Settings that keep diff output complete and free of repository-chosen formats.
# The fixed prefixes and no colour keep every patch header in the one form ``verify_diff`` accepts.
DIFF_FLAGS = ("--no-ext-diff", "--no-textconv", "--no-relative", "--submodule=short", "-M", "--no-color",
              "--src-prefix=a/", "--dst-prefix=b/")
# Lines of ``git diff`` output that start the content of a file. No line of file content starts like this.
_PATCH_HEADERS = ("diff --", "* Unmerged path ")
_C_ESCAPES = {7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r", 34: '\\"', 92: "\\\\"}


def _exact(name: str) -> str:
    """A listed name that was not decoded exactly would be checked as a different file."""
    if "\ufffd" in name:
        raise PolicyError("GIT_NAME_UNDECODABLE")
    return name


def _quoted(name: str, quote_high: bool) -> str:
    """``name`` as git writes it in a patch header (``quote_high``: core.quotepath)."""
    out: list[str] = []
    changed = False
    for char in name:
        code = ord(char)
        if code in _C_ESCAPES:
            out.append(_C_ESCAPES[code])
        elif code < 32 or code == 127 or (code > 127 and quote_high):
            out.append("".join(f"\\{byte:03o}" for byte in char.encode("utf-8")))
        else:
            out.append(char)
            continue
        changed = True
    return f'"{"".join(out)}"' if changed else name


def _headers(old: str, new: str) -> set[str]:
    found = {f"* Unmerged path {new}"}
    for high in (True, False):
        found.add(f"diff --git {_quoted('a/' + old, high)} {_quoted('b/' + new, high)}")
        found.update(f"diff --{kind} {_quoted(new, high)}" for kind in ("cc", "combined"))
    return found


def _refuse_content_to_stage(policy: Policy, requested: Path) -> None:
    """Staging copies a file's content into the repository: the read rules, the allowed roots and client settings
    decide. Where the file may be written is irrelevant."""
    resolved = policy.resolve_path(requested)
    for item in (Path(os.path.abspath(requested)), resolved, *link_names(resolved)):
        if is_client_settings(item):
            raise PolicyError("AGENT_OR_STARTUP_LOCATION_PROTECTED")
    policy.refuse_content(requested)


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
        entries.append((_exact(line[first + 1:last]), verb == "remove"))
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
        entries.append((field[0], field[1], _exact(field[3:])))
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
def diff_exclusions(top: Path, name_status: str) -> tuple[list[str], list[str], set[str]]:
    """(exclude pathspecs, refused names, patch headers the diff may print) for ``git diff --name-status -z``
    output. Both sides of a rename or copy are refused when either is: leaving out only one side would print the
    other as a whole new file. No allowed header means that there is nothing to run a diff for."""
    policy = Policy()
    fields = iter(name_status.split("\0"))
    entries: list[list[str]] = []
    refused: dict[str, None] = {}
    for status in fields:
        if not status:
            continue
        names = [_exact(next(fields, "")) for _ in range(2 if status[0] in "RC" else 1)]
        entries.append(names)
        try:
            for name in names:
                policy.refuse_content(top / name, as_file=True)
        except PermissionError:
            refused.update(dict.fromkeys(names))
    excludes = [f":(top,exclude,literal){name}" for name in refused]
    if sum(len(item) + 3 for item in excludes) > _MAX_EXCLUDE_CHARS:
        raise PolicyError(f"GIT_DIFF_TOO_MANY_PROTECTED_FILES: {len(excludes)} files would have to be left out")
    allowed: set[str] = set()
    for names in entries:
        if not any(name in refused for name in names):
            allowed |= _headers(names[0], names[-1])
    return excludes, list(refused), allowed


def verify_diff(output: str, allowed: set[str]) -> None:
    """The exclude pathspecs are not trusted: the complete ``git diff`` output is returned only when every file
    in it was listed and allowed."""
    lines = output.split("\n")
    if output and not lines[0].startswith(_PATCH_HEADERS):
        raise PolicyError("GIT_DIFF_OUTPUT_UNVERIFIABLE")
    if any(line.startswith(_PATCH_HEADERS) and line not in allowed for line in lines):
        raise PolicyError("GIT_DIFF_OUTPUT_UNVERIFIABLE")
