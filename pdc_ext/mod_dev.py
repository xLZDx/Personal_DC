"""Development Tools module and its sub-switches Git, Docker, WSL and Flutter.

Every tool executable is the owner-pinned one (``classify.trusted_tool``); there is no PATH fallback.
Git runs through one hardened policy (``classify.git_hardened``): no global/system config, no hooks, fsmonitor,
external diff, pager or credential helper, and a repository whose config can launch programs is refused.
git_commit and git_push need an operator approval.

Project-authored code (Flutter tests, integration tests, Gradle builds) is not mediated: EVERY run needs an
operator approval and every module ON (PM-S1-08-R2: there is no approval-free project code, trusted project or
not). The approval binds the content manifest of ALL project files (ignored, untracked and build output
included; only ``.git`` skipped), the validated test target and, for integration tests, the concrete device;
the manifest is re-checked right before the process starts. Docker compose up/down are unmediated: approval +
every module ON; the effective configuration is validated (no privileged/host access, no named volumes and no
networks other than the implicit default one, binds inside scope with no protected path below them, no ``build:`` for up) and the exact approved
configuration is what runs.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import proc, state_root
from .classify import git_credential_manager, git_hardened, require_tool, trusted_tool
from .control import _under, store
from .gate import GATE, checkpoint, current_op, file_sha256, gated, verify_bound_hash
from .modules import with_parents
from .scope import entry_ok, fs_path, is_link, trusted_project

from personal_dc.gitguard import (DIFF_FLAGS, add_listing, check_stage_request, diff_exclusions, refuse_staging,
                                  verify_diff)
from personal_dc.policy import Policy
from personal_dc.projects import project_path, project_spelling

NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")


def _exe(name: str) -> str:
    return require_tool(name)


def _project(project: str) -> Path:
    path = project_path(project)
    return fs_path(str(path))  # must be inside the owner's scope as well


def _writable_project(project: str) -> Path:
    """Project folder for a tool that changes it: the v1 write check sees the configured spelling (a
    ``.claude`` junction keeps its name there), the extension's write check sees the resolved folder (an
    ordinary junction keeps working, as in v1)."""
    resolved = Policy().resolve_path(project_spelling(project), write=True)
    return fs_path(str(resolved), write=True)


def _admit_all_on(modules: set[str]) -> None:
    """Pure admission check run by classifiers BEFORE any inspection subprocess (PM-S1-14): Emergency Stop,
    the tool's modules and the every-module-ON rule of unmediated/project-code paths."""
    refusal = GATE.check_state(with_parents(modules), "unmediated")
    if refusal is not None:
        raise ValueError(refusal["code"])


# --------------------------------------------------------------------- toolchain
TOOL_SWITCH = {"git": "git", "docker": "docker", "adb": "android", "flutter": "flutter", "wsl": "wsl"}


@gated({"devtools"})
def dev_toolchain_versions() -> dict[str, Any]:
    """Versions of the pinned git, docker, flutter, adb and wsl (each only while its own switch is ON; otherwise
    MODULE_DISABLED), plus the backend's Python. node/java have no pinned folder and are not run."""
    switches = store().read()["modules"]
    out: dict[str, Any] = {"python": {"path": sys.executable, "output": f"Python {platform.python_version()}",
                                      "source": "backend_interpreter"},
                           "node": {"status": "NOT_PINNED"}, "java": {"status": "NOT_PINNED"}}
    for name, args in (("git", ["--version"]), ("docker", ["--version"]), ("adb", ["version"]),
                       ("flutter", ["--version", "--machine"]), ("wsl", ["--version"])):
        off = sorted(k for k in with_parents({TOOL_SWITCH[name]}) if not switches.get(k))
        if off:
            out[name] = {"status": "MODULE_DISABLED", "modules_off": off}
            continue
        exe = trusted_tool(name)
        if not exe:
            out[name] = {"status": "TOOL_NOT_PINNED"}
            continue
        res = proc.run([exe] + args, timeout=90)
        text = (res["stdout"] or res["stderr"]).replace("\x00", "").strip()
        out[name] = {"path": exe, "output": text[:400], "exit_code": res["exit_code"]}
    return out


# --------------------------------------------------------------------------- git
def _git_classify(risk: str, *, network: bool = False, write: bool = False):
    """Refuse before admission when the repository config can run programs (PM-S1-02); with ``write`` also when
    the project may not be changed, so no approval is requested for a call that would be refused."""
    def classify(params: dict[str, Any]) -> tuple[set[str], str]:
        resolve = _writable_project if write else _project
        git_hardened(resolve(params.get("project") or ""), network=network)
        return set(), risk
    return classify


def _git(p: Path, args: list[str], *, timeout: float = 60, network: bool = False,
         max_out: int = 60_000, **io: Any) -> dict[str, Any]:
    """Run hardened git in project ``p`` (policy re-checked right before the process starts)."""
    try:
        prefix, env = git_hardened(p, network=network)
    except ValueError as exc:
        return {"status": "REFUSED", "code": str(exc)}
    checkpoint()
    return proc.run(prefix + args, cwd=str(p), env=env, timeout=timeout, max_out=max_out,
                    env_drop_prefixes=("GIT_",), **io)


# Largest git output that is loaded into memory to be checked.
MAX_GIT_OUTPUT = 32 * 1024 * 1024


def _within_limit(res: dict[str, Any]) -> None:
    if res.get("stdout_over_limit"):
        raise ValueError(f"GIT_OUTPUT_TOO_LARGE: {res['stdout_bytes']} bytes, limit {MAX_GIT_OUTPUT}")


def _git_names(p: Path, args: list[str]) -> tuple[dict[str, Any], str]:
    """A git listing with complete output: (result with the usual bounded text stdout, the whole text)."""
    res = _git(p, args, binary_stdout=True, max_binary=MAX_GIT_OUTPUT)
    _within_limit(res)
    raw = res.get("stdout", b"")
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    if "stdout" in res:
        res["stdout"] = text[:60_000]
    return res, text


@gated({"devtools", "git"}, classify=_git_classify("routine"))
def project_git_status(project: str) -> dict[str, Any]:
    """git status --short --branch for a configured project alias or a path in scope."""
    return _git(_project(project), ["status", "--short", "--branch"], timeout=30)


@gated({"devtools", "git"}, classify=_git_classify("routine"))
def project_git_diff(project: str, staged: bool = False, max_chars: int = 40000) -> dict[str, Any]:
    """Bounded git diff (working tree or staged); never an external diff driver or textconv. Protected and
    secret files are left out and named in ``excluded_protected_paths``."""
    args = ["diff", *DIFF_FLAGS] + (["--cached"] if staged else [])
    p = _project(project)
    res, top = _git_names(p, ["rev-parse", "--show-toplevel"])
    if res.get("exit_code") != 0:
        return res
    res, listing = _git_names(p, [*args, "--name-status", "-z"])
    if res.get("exit_code") != 0:
        return res
    excludes, excluded, allowed = diff_exclusions(Path(top.strip()), listing)
    if excluded and not allowed:
        result = {**res, "stdout": "", "stdout_bytes": 0}
    else:
        result = _git(p, [*args, "--", *excludes] if excludes else args, binary_stdout=True,
                      max_binary=MAX_GIT_OUTPUT)
        if result.get("timed_out") or result.get("exit_code", 0) != 0:  # incomplete: nothing is returned
            result.update(stdout="", stdout_bytes=0)
        elif "stdout" in result:  # verified complete, then bounded
            _within_limit(result)
            data, limit = result["stdout"], max(1000, min(int(max_chars), 200_000))
            verify_diff(data.decode("utf-8", errors="replace"), allowed)
            result["stdout"] = data[:limit].decode("utf-8", errors="replace")
            result["stdout_truncated"] = len(data) > limit
    if excluded:
        result["excluded_protected_paths"] = excluded
    return result


@gated({"devtools", "git"}, classify=_git_classify("routine"))
def project_git_log(project: str, limit: int = 20) -> dict[str, Any]:
    """Recent commits (hash, date, author, subject)."""
    count = max(1, min(int(limit), 100))
    return _git(_project(project), ["log", f"-{count}", "--no-ext-diff", "--no-textconv", "--date=iso",
                                    "--pretty=format:%h%x09%ad%x09%an%x09%s"], timeout=30)


BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,119}$")


@gated({"devtools", "git"}, classify=_git_classify("routine", write=True))
def git_create_branch(project: str, branch: str) -> dict[str, Any]:
    """Create and switch to a new branch (no branch is deleted)."""
    if not BRANCH_RE.match(branch or "") or ".." in branch or branch.endswith((".lock", "/", ".")):
        raise ValueError("INVALID_BRANCH")
    return _git(_writable_project(project), ["switch", "-c", branch], timeout=30)


@gated({"devtools", "git", "filesystem"}, classify=_git_classify("routine", write=True))
def git_stage_paths(project: str, paths: list[str]) -> dict[str, Any]:
    """Stage selected files of the project (each path in scope and inside the project). The call is
    refused, naming the files, when git would stage a protected or secret file (also one below a directory)."""
    p = _writable_project(project)
    base = Path(project_spelling(project)).expanduser()
    if not paths or len(paths) > 200:
        raise ValueError("PATHS_COUNT_1_TO_200")
    rel: list[str] = []
    for raw in paths:
        spelled = base / raw  # an absolute ``raw`` replaces ``base``
        check_stage_request(spelled)  # secret and client-settings check on the requested spelling
        # Below the resolved folder a link is still refused by ``fs_path``; only the project's own spelling is not.
        cand = p / spelled.relative_to(base) if spelled.is_relative_to(base) else spelled
        # A path that is gone stages a removal: its folder is scoped, the vanished name carries no content.
        safe = fs_path(str(cand)) if os.path.lexists(cand) or cand == p else fs_path(str(cand.parent)) / cand.name
        try:
            rel.append(str(safe.relative_to(p)))
        except ValueError:
            raise ValueError(f"PATH_OUTSIDE_PROJECT:{raw}"[:200]) from None
    # Literal pathspecs: git must not expand "[.]env" or ".en?" into a file the checks above would refuse.
    res, listing = _git_names(p, ["--literal-pathspecs", "add", "--dry-run", "--", *rel])
    # 1: an ignored path was named, the others are still listed. A killed process also exits 1: its listing is partial.
    if res.get("timed_out") or res.get("exit_code") not in (0, 1):
        return res
    entries = add_listing(listing)
    names = [name for name, _removed in entries]
    added = [name for name, removed in entries if not removed]
    if added:
        top_res, top = _git_names(p, ["rev-parse", "--show-toplevel"])
        if top_res.get("exit_code") != 0:
            return top_res
        refuse_staging(Path(top.strip()), added)
    files = [item for item in rel if (p / item).is_file()]
    if len(files) == len(rel):
        return _git(p, ["--literal-pathspecs", "add", "--", *rel])
    # A directory would let git pick up files that appeared after the check: stage exactly the checked names.
    specs = [f":(literal){item}" for item in files] + [f":(top,literal){name}" for name in names]
    if not specs:
        return res
    return _git(p, ["add", "--pathspec-from-file=-", "--pathspec-file-nul"],
                stdin_bytes="\0".join(specs).encode("utf-8"))


@gated({"devtools", "git"}, risk="elevated", classify=_git_classify("elevated", write=True))
def git_commit(project: str, message: str, approval_id: str | None = None) -> dict[str, Any]:
    """Commit what is staged; needs an operator approval (bound to project and message). Hooks never run."""
    if not isinstance(message, str) or not message.strip():
        raise ValueError("EMPTY_MESSAGE")
    return _git(_writable_project(project), ["commit", "-m", message], timeout=120)


REMOTE_RE = re.compile(r"^[A-Za-z0-9._\-]{1,60}$")


@gated({"devtools", "git", "network"}, risk="elevated",
       classify=_git_classify("elevated", network=True, write=True))
def git_push(project: str, remote: str = "origin", branch: str = "HEAD", approval_id: str | None = None) -> dict[str, Any]:
    """Normal git push of a configured remote name (no force, no deletes); always needs an operator approval.
    Credentials come only from the pinned Git Credential Manager (``credential_helper`` in the result); without
    it the helper is blank and an authenticated push fails."""
    if not REMOTE_RE.match(remote or "") or (branch != "HEAD" and (
            not re.fullmatch(r"[A-Za-z0-9._/\-]{1,120}", branch or "") or branch.startswith(("-", "/"))
            or ".." in branch)):
        raise ValueError("INVALID_REMOTE_OR_BRANCH")
    p = _writable_project(project)
    names = _git(p, ["remote"], timeout=30, network=True)
    if names.get("status") == "REFUSED":
        return names
    if remote not in (names.get("stdout") or "").split():
        raise ValueError("REMOTE_NOT_CONFIGURED")
    res = _git(p, ["push", remote, branch], timeout=300, network=True)
    if isinstance(res, dict) and res.get("status") != "REFUSED":
        res["credential_helper"] = git_credential_manager() or "NONE_BLANK_HELPER"
    return res


# ------------------------------------------------------------------------ docker
def _docker(args: list[str], timeout: float = 60, cwd: str | None = None) -> dict[str, Any]:
    return proc.run([_exe("docker")] + args, timeout=timeout, cwd=cwd)


@gated({"devtools", "docker"})
def docker_ps(all_containers: bool = False) -> dict[str, Any]:
    """Containers (docker ps, JSON lines)."""
    res = _docker(["ps", "--format", "{{json .}}"] + (["-a"] if all_containers else []), timeout=30)
    rows = [json.loads(l) for l in res["stdout"].splitlines() if l.startswith("{")]
    return {"containers": rows, "exit_code": res["exit_code"], "stderr": res["stderr"][:500]}


@gated({"devtools", "docker"})
def docker_images() -> dict[str, Any]:
    """Local images."""
    res = _docker(["images", "--format", "{{json .}}"], timeout=30)
    return {"images": [json.loads(l) for l in res["stdout"].splitlines() if l.startswith("{")],
            "exit_code": res["exit_code"], "stderr": res["stderr"][:500]}


@gated({"devtools", "docker"})
def docker_logs(container: str, tail: int = 200) -> dict[str, Any]:
    """Last log lines of a container (bounded)."""
    if not NAME_RE.match(container):
        raise ValueError("INVALID_CONTAINER")
    return _docker(["logs", "--tail", str(max(1, min(int(tail), 5000))), container], timeout=30)


@gated({"devtools", "docker"})
def docker_compose_ps(project_dir: str) -> dict[str, Any]:
    """docker compose ps for a compose project folder in scope."""
    d = fs_path(project_dir)
    return _docker(["compose", "ps", "--format", "json"], timeout=60, cwd=str(d))


COMPOSE_MODULES = {"devtools", "docker", "filesystem"}
_WIN_ABS = re.compile(r"^[A-Za-z]:[\\/]")
_HOST_KEYS = ("network_mode", "pid", "ipc", "uts", "userns_mode", "cgroup")
_REFUSED_SERVICE_KEYS = ("privileged", "devices", "device_cgroup_rules", "cap_add", "security_opt", "volumes_from",
                         "cgroup_parent", "gpus")


def _scoped(raw: Any, *, write: bool) -> str | None:
    """None when ``raw`` is a Windows absolute path inside the owner's scope, else the refusal reason. A
    Linux-style path (e.g. /var/run/docker.sock) names the Docker VM, never a scoped folder."""
    if not isinstance(raw, str) or not _WIN_ABS.match(raw):
        return "NOT_A_WINDOWS_PATH"
    try:
        fs_path(raw, write=write)
    except (ValueError, PermissionError) as exc:  # PolicyError (protected path) is a PermissionError
        return str(exc) or type(exc).__name__
    return None


BIND_MAX_ENTRIES = 5000


def _protected_roots() -> list[str]:
    """Locations no bind may contain: the extension state, the v2 state / ~/.claude / ~/.ssh / v1 state."""
    from dc_v2.winops.common import _state_protected

    return [str(state_root()), *(str(x) for x in _state_protected())]


def _bind_problem(raw: Any, *, write: bool) -> str | None:
    """PM-S1-07-R2: None when the bind source is in scope AND nothing below it is protected (extension state,
    secrets/credentials of the v1 denylist, links, and for writable binds the protected code). A folder is
    walked entry by entry (no links followed); a walk that cannot finish within ``BIND_MAX_ENTRIES`` refuses."""
    why = _scoped(raw, write=write)
    if why:
        return why
    try:
        root = fs_path(raw, write=write)
        if any(_under(prot, [str(root)]) for prot in _protected_roots()):
            return "PROTECTED_PATH_BELOW"
        if not root.is_dir():
            return None  # a file (checked by fs_path) or a folder Docker creates empty
        stack, seen = [root], 0
        while stack:
            with os.scandir(stack.pop()) as it:
                for entry in it:
                    seen += 1
                    if seen > BIND_MAX_ENTRIES:
                        return "BIND_SOURCE_TOO_LARGE_TO_VERIFY"
                    child = Path(entry.path)
                    if not entry_ok(child, write=write):
                        return "PROTECTED_PATH_BELOW:" + str(child.relative_to(root))[:120]
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(child)
    except Exception as exc:  # cannot determine -> refuse
        return f"BIND_UNVERIFIABLE:{type(exc).__name__}"
    return None


def compose_config_problems(cfg: dict[str, Any], *, allow_build: bool = False) -> list[str]:
    """Validate the effective ``docker compose config`` output (PM-S1-07). Empty list = acceptable.
    ``build:`` is refused unless ``allow_build`` (compose down only: nothing is built)."""
    bad: list[str] = []
    services = cfg.get("services")
    if not isinstance(services, dict) or not services:
        return ["NO_SERVICES"]
    named_volumes = cfg.get("volumes") or {}
    for name, svc in services.items():
        if not isinstance(svc, dict):
            bad.append(f"{name}:INVALID")
            continue
        for key in _REFUSED_SERVICE_KEYS:
            if svc.get(key):
                bad.append(f"{name}:{key}")
        for key in _HOST_KEYS:
            val = str(svc.get(key) or "")
            if val == "host" or val.startswith("container:"):
                bad.append(f"{name}:{key}={val}")
        snets = svc.get("networks")
        if snets:
            snames = list(snets) if isinstance(snets, (dict, list)) else ["?"]
            for sn in snames:
                if sn != "default":
                    bad.append(f"{name}:network:{sn}:NAMED_NETWORK")
        for vol in svc.get("volumes") or []:
            if not isinstance(vol, dict):
                bad.append(f"{name}:volume:UNPARSED")
                continue
            kind = vol.get("type")
            if kind == "bind":
                why = _bind_problem(vol.get("source"), write=not vol.get("read_only"))
                if why:
                    bad.append(f"{name}:bind:{vol.get('source')}:{why}")
            elif kind == "volume":
                if vol.get("source"):  # anonymous volumes (no source) stay allowed
                    bad.append(f"{name}:volume:{vol.get('source')}:NAMED_VOLUME")
            elif kind != "tmpfs":
                bad.append(f"{name}:volume_type:{kind}")
        build = svc.get("build")
        if build is not None and not allow_build:
            bad.append(f"{name}:build:BUILD_INPUTS_NOT_BOUND")
        elif build is not None:
            if not isinstance(build, dict):
                bad.append(f"{name}:build:UNPARSED")
            else:
                why = _scoped(build.get("context"), write=False)
                if why:
                    bad.append(f"{name}:build_context:{build.get('context')}:{why}")
                for key in ("additional_contexts", "ssh", "secrets", "entitlements", "privileged"):
                    if build.get(key):
                        bad.append(f"{name}:build:{key}")
                if str(build.get("network") or "") == "host":
                    bad.append(f"{name}:build:network=host")
                df = build.get("dockerfile")
                if isinstance(df, str) and (os.path.isabs(df) or _WIN_ABS.match(df)) and _scoped(df, write=False):
                    bad.append(f"{name}:build:dockerfile_outside_scope")
    # PM-S1-07-R3 (temporary prohibition): a named volume that matches an existing Docker volume is reused
    # unchecked, so ANY top-level volume is refused. Anonymous volumes stay allowed.
    for vname in (named_volumes if isinstance(named_volumes, dict) else {"?": None}):
        bad.append(f"volume:{vname}:NAMED_VOLUME")
    # Only the implicit project default network is accepted (its shape is checked exactly).
    nets = cfg.get("networks") or {}
    if not isinstance(nets, dict):
        bad.append("network:UNPARSED")
        nets = {}
    for nname, net in nets.items():
        if nname != "default":
            bad.append(f"network:{nname}:NAMED_NETWORK")
            continue
        if net is None:
            continue
        if not isinstance(net, dict):
            bad.append("network:default:UNPARSED")
            continue
        ipam = net.get("ipam")
        if (set(net) - {"name", "driver", "ipam"}
                or net.get("name") not in (None, "", f"{cfg.get('name')}_default")
                or net.get("driver") not in (None, "", "bridge")
                or (ipam is not None and (not isinstance(ipam, dict)
                                          or set(ipam) - {"driver"} or ipam.get("driver") not in (None, "", "default")))):
            bad.append("network:default:NOT_IMPLICIT_DEFAULT")
    for section in ("configs", "secrets"):
        for cname, item in (cfg.get(section) or {}).items():
            if isinstance(item, dict) and item.get("file") is not None:
                why = _scoped(item.get("file"), write=False)
                if why:
                    bad.append(f"{section}:{cname}:{why}")
    return bad


def _compose_store() -> Path:
    path = state_root() / "compose"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _compose_classifier(*, allow_build: bool):
    def classify(params: dict[str, Any]) -> tuple[set[str], str]:
        return _compose_classify(params, allow_build=allow_build)
    return classify


def _compose_classify(params: dict[str, Any], *, allow_build: bool = False) -> tuple[set[str], str]:
    """Admission first (pure), then the effective config: validated, written to a private file under the
    extension state, and bound by SHA-256 into the approval digest."""
    _admit_all_on(COMPOSE_MODULES)
    d = fs_path(params.get("project_dir") or "")
    res = _docker(["compose", "config", "--format", "json"], timeout=60, cwd=str(d))
    if res["exit_code"] != 0 or res["stdout_truncated"]:
        raise ValueError("COMPOSE_CONFIG_FAILED")
    try:
        cfg = json.loads(res["stdout"])
    except ValueError:
        raise ValueError("COMPOSE_CONFIG_FAILED") from None
    if not isinstance(cfg, dict):
        raise ValueError("COMPOSE_CONFIG_FAILED")
    bad = compose_config_problems(cfg, allow_build=allow_build)
    if bad:
        raise ValueError("COMPOSE_CONFIG_REFUSED:" + ";".join(bad)[:400])
    name = str(cfg.get("name") or "")
    if not NAME_RE.match(name):
        raise ValueError("COMPOSE_PROJECT_NAME_INVALID")
    data = json.dumps(cfg, sort_keys=True, indent=1).encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    target = _compose_store() / f"{digest}.json"
    tmp = target.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, target)
    params["compose_project"] = name
    params["compose_config_sha256"] = digest
    return {"filesystem"}, "unmediated"


def _compose_run(project_dir: str, action: list[str], timeout: float) -> dict[str, Any]:
    fs_path(project_dir)
    op = current_op()
    digest = op.params.get("compose_config_sha256") if op is not None else None
    name = op.params.get("compose_project") if op is not None else None
    if not digest or not name:
        raise PermissionError("COMPOSE_CONFIG_NOT_BOUND")
    store_dir = _compose_store()
    path = store_dir / f"{digest}.json"
    verify_bound_hash("compose_config_sha256", path)
    checkpoint()
    # The project directory is the private store (no .env there): nothing but the approved file is read.
    return _docker(["compose", "-p", name, "-f", str(path), "--project-directory", str(store_dir)] + action,
                   timeout=timeout, cwd=str(store_dir))


@gated({"devtools", "docker"}, classify=_compose_classifier(allow_build=False))
def docker_compose_up(project_dir: str, approval_id: str | None = None) -> dict[str, Any]:
    """docker compose up -d --no-build. Unmediated: operator approval bound to the SHA-256 of the validated
    effective configuration, every module ON; exactly that configuration runs. Privileged/host-namespace
    services, devices, added capabilities, services with ``build:`` (images only), binds outside scope and
    binds with a protected path below them are refused. Named volumes and custom/external networks are NOT
    supported (refused: NAMED_VOLUME / NAMED_NETWORK); bind mounts inside scope, anonymous volumes and the
    implicit default network are. Containers keep running after an Emergency Stop until docker_compose_down."""
    return _compose_run(project_dir, ["up", "-d", "--no-build"], 900)


@gated({"devtools", "docker"}, classify=_compose_classifier(allow_build=True))
def docker_compose_down(project_dir: str, approval_id: str | None = None) -> dict[str, Any]:
    """docker compose down for a project folder (same approval rule as up; the same configuration limits apply: no named volumes, no custom networks;
    anonymous volumes are kept)."""
    return _compose_run(project_dir, ["down"], 600)


# ----------------------------------------------------------- project trust manifests (PM-S1-08)
# PM-S1-08-R2: ALL files are hashed - git-ignored, untracked, caches and build output included (a planted
# ignored test, a .dart_tool redirect or a cached kernel would otherwise run unbound). Only the git metadata
# folder is skipped: project tools never execute from it (hooks are off for every hardened git call).
MANIFEST_SKIP_DIRS = {".git"}
MANIFEST_MAX_FILES = 50_000
MANIFEST_MAX_BYTES = 2 * 1024 * 1024 * 1024


def _hash_file(h: Any, root: Path, rel: str, budget: list[int]) -> bool:
    path = root / rel
    try:
        if is_link(path):
            return False  # a linked file's content can change outside the project: no manifest
        if not path.is_file():
            return False  # a device, pipe or a file that vanished mid-walk: no manifest
        size = path.stat().st_size
        budget[0] -= 1
        budget[1] -= size
        if budget[0] < 0 or budget[1] < 0:
            return False
        digest = file_sha256(path)
    except OSError:
        return False
    h.update(rel.replace("\\", "/").encode("utf-8", "replace") + b"\0" + digest.encode() + b"\0")
    return True


def project_manifest(p: Path) -> str | None:
    """Content manifest of a project: SHA-256 over the relative path and content of EVERY file below ``p``
    (ignored/untracked/build output included, only ``.git`` skipped, no links followed). None - and so a
    refusal - when a link/junction is met, a folder cannot be read, or the count/size limit is exceeded."""
    h = hashlib.sha256()
    h.update(b"all\0")
    budget = [MANIFEST_MAX_FILES, MANIFEST_MAX_BYTES]
    errors: list[OSError] = []
    rels: list[str] = []
    for dirpath, dirnames, filenames in os.walk(p, followlinks=False, onerror=errors.append):
        here = Path(dirpath)
        keep = []
        for dname in dirnames:
            if is_link(here / dname):
                return None  # a linked folder can change content outside the project
            if dname not in MANIFEST_SKIP_DIRS:
                keep.append(dname)
        dirnames[:] = sorted(keep)
        for fname in filenames:
            rels.append(str((here / fname).relative_to(p)))
            if len(rels) > MANIFEST_MAX_FILES:
                return None
    if errors:
        return None  # an unreadable folder would hide its content
    for rel in sorted(rels):
        if not _hash_file(h, p, rel, budget):
            return None
    return "all:" + h.hexdigest()


def _trust_db() -> Path:
    return state_root() / "trust" / "manifests.json"


def _trust_key(p: Path | str) -> str:
    return os.path.normcase(os.path.abspath(str(p))).rstrip("\\/")


def record_trust_manifest(project: str) -> dict[str, Any]:
    """OWNER SIDE ONLY (tray / owner console), right after the owner adds ``project`` to
    ``scopes.trusted_projects``: records the project's current content manifest for the owner's records. Since
    PM-S1-08-R2 the record grants nothing: project code of every project, trusted or not, needs an operator
    approval bound to the manifest computed at call time. Not an MCP tool."""
    p = Path(_trust_key(project))
    if not trusted_project(p):
        raise ValueError("PROJECT_NOT_TRUSTED")
    manifest = project_manifest(p)
    if not manifest:
        raise ValueError("PROJECT_MANIFEST_UNAVAILABLE")
    path = _trust_db()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        db = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(db, dict):
            db = {}
    except (OSError, ValueError):
        db = {}
    db[_trust_key(p)] = {"manifest": manifest,
                         "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(db, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)
    GATE._audit_safe("trust_manifest", "OK", project=str(p), manifest=manifest)
    return {"project": str(p), "manifest": manifest}


def _verify_manifest(p: Path) -> None:
    """Right before project code starts: the content is still what was approved. No bound manifest (no
    admitted op, or none recorded in its params) refuses: project code never runs unverified."""
    op = current_op()
    expected = op.params.get("project_manifest") if op is not None else None
    if not expected:
        raise PermissionError("CONTENT_UNVERIFIED")
    if project_manifest(p) != expected:
        raise PermissionError("CONTENT_CHANGED_SINCE_APPROVAL:project_manifest")
    checkpoint()


_EXEC_LOCKS: dict[str, threading.Lock] = {}
_EXEC_LOCKS_GUARD = threading.Lock()
EXEC_WAIT_S = 5.0


@contextmanager
def _project_exec(p: Path):
    """PM-S1-08-R3: execution-lifetime write exclusion. One project-code run per project at a time (waits up
    to EXEC_WAIT_S, then PROJECT_BUSY); while it runs, other extension writes into the project are refused
    (``scope.exec_guard``). Use as guard first, manifest verification second, run third."""
    from .scope import exec_guard

    key = os.path.normcase(str(p))
    with _EXEC_LOCKS_GUARD:
        lock = _EXEC_LOCKS.setdefault(key, threading.Lock())
    if not lock.acquire(timeout=EXEC_WAIT_S):
        raise PermissionError("PROJECT_BUSY")
    try:
        with exec_guard(p):
            yield
    finally:
        lock.release()


def _bound_param(key: str) -> Any:
    """A value the classifier validated and bound into the approval digest (never the raw call argument)."""
    op = current_op()
    if op is None or key not in op.params:
        raise PermissionError(f"PARAM_NOT_BOUND:{key}")
    return op.params[key]


# --------------------------------------------------------------------------- wsl
@gated({"devtools", "wsl"})
def wsl_list() -> dict[str, Any]:
    """WSL distributions with state and version."""
    res = proc.run([_exe("wsl"), "-l", "-v"], timeout=30)
    text = res["stdout"].replace("\x00", "")
    return {"text": text.strip(), "exit_code": res["exit_code"]}


@gated({"devtools", "wsl", "terminal"}, risk="unmediated", cancellable=True)
def wsl_exec(argv: list[str], distro: str = "", timeout_s: int = 120, approval_id: str | None = None) -> dict[str, Any]:
    """Run a command inside WSL (argument list). Unmediated: needs an operator approval per call and every
    module ON. Cancelling kills the wsl.exe client; work inside the VM may continue."""
    if distro and not NAME_RE.match(distro):
        raise ValueError("INVALID_DISTRO")
    args = (["-d", distro] if distro else []) + ["--"] + list(argv)
    return proc.run([_exe("wsl")] + args, timeout=max(1, min(int(timeout_s), 3600)))


# ----------------------------------------------------------------------- flutter
def _flutter(args: list[str], cwd: str | None = None, timeout: float = 600) -> dict[str, Any]:
    return proc.run([_exe("flutter")] + args, cwd=cwd, timeout=timeout, max_out=150_000)


@gated({"devtools", "flutter"})
def flutter_doctor() -> dict[str, Any]:
    """flutter doctor -v (bounded)."""
    return _flutter(["doctor", "-v"], timeout=300)


@gated({"devtools", "flutter"})
def flutter_devices() -> dict[str, Any]:
    """Devices Flutter can target (machine-readable)."""
    res = _flutter(["devices", "--machine"], timeout=120)
    try:
        devices = json.loads(res["stdout"][res["stdout"].index("["):])
    except ValueError:
        devices = None
    return {"devices": devices, "exit_code": res["exit_code"], "stderr": res["stderr"][:1000]}


TARGET_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./\-]{0,199}$")


def _bind_target(p: Path, raw: Any, *, allow_dir: bool) -> str:
    """The test target as a project-relative POSIX path: an existing file (or, for integration tests, a folder)
    inside the project, checked with ``fs_path``. Empty stays empty (Flutter's default ``test`` folder, which
    the manifest covers)."""
    if raw in (None, ""):
        return ""
    if not isinstance(raw, str) or "\x00" in raw or len(raw) > 400:
        raise ValueError("INVALID_TARGET")
    cand = Path(raw) if Path(raw).is_absolute() else p / raw
    safe = fs_path(str(cand))
    try:
        rel = safe.relative_to(p)
    except ValueError:
        raise ValueError("TARGET_OUTSIDE_PROJECT") from None
    if not rel.parts or is_link(safe):
        raise ValueError("INVALID_TARGET")
    if not (safe.is_file() or (allow_dir and safe.is_dir())):
        raise ValueError("TARGET_NOT_A_FILE" if not allow_dir else "TARGET_NOT_FOUND")
    text = rel.as_posix()
    if not TARGET_RE.match(text) or ".." in rel.parts:
        raise ValueError("INVALID_TARGET")
    return text


def _project_code_classify(params: dict[str, Any], extra: frozenset[str] = frozenset(), *,
                           target_dir_ok: bool = False) -> tuple[set[str], str]:
    """Admission (every module ON) first, then the bound inputs. PM-S1-08-R2: project code ALWAYS needs an
    operator approval (``unmediated``; trusted projects included); the approval digest binds the validated
    target and the all-files content manifest. No computable manifest refuses."""
    p = fs_path(params.get("project") or "")
    _admit_all_on({"devtools", "flutter", "filesystem"} | set(extra))
    if "target" in params:
        params["target"] = _bind_target(p, params.get("target"), allow_dir=target_dir_ok)
    manifest = project_manifest(p)
    if not manifest:
        raise ValueError("PROJECT_MANIFEST_UNAVAILABLE")
    params["project_manifest"] = manifest
    return set(extra), "unmediated"


@gated({"devtools", "flutter", "filesystem"}, classify=_project_code_classify, cancellable=True)
def flutter_test(project: str, target: str = "", timeout_s: int = 900, approval_id: str | None = None) -> dict[str, Any]:
    """flutter test in a project folder. Project code runs: every call needs an operator approval (every module
    ON) bound to the content manifest of all project files and to ``target`` (empty, or a test file inside the
    project). While it runs, other extension writes into the project are refused (PROJECT_BUSY); approved
    terminal programs are not covered (unmediated, approved by the owner)."""
    p = fs_path(project)
    bound_target = _bound_param("target")
    args = ["test", "--reporter", "expanded"] + ([bound_target] if bound_target else [])
    with _project_exec(p):
        _verify_manifest(p)
        return _flutter(args, cwd=str(p), timeout=max(30, min(int(timeout_s), 3600)))


def _it_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    """Project-code classification, then the concrete device (serial + model, PM-S1-13-R2) bound into the
    approval digest; ``mod_android._serial`` re-checks it at execution (DEVICE_CHANGED_SINCE_ADMISSION)."""
    from .mod_android import _bind_device

    extra, risk = _project_code_classify(params, frozenset({"android"}), target_dir_ok=True)
    _bind_device(params)  # no device / several without a serial -> refused
    if not params.get("serial") or not params.get("device_model"):
        raise ValueError("DEVICE_IDENTITY_UNAVAILABLE")
    return extra, risk


@gated({"devtools", "flutter", "android", "filesystem"}, classify=_it_classify, cancellable=True)
def flutter_integration_test(project: str, serial: str, target: str = "integration_test",
                             timeout_s: int = 1800, approval_id: str | None = None) -> dict[str, Any]:
    """Run Flutter integration tests on one Android device (``serial`` from adb_devices). Needs devtools +
    flutter + android, every module ON and an operator approval per call bound to the device (serial + model),
    the target (file or folder inside the project) and the all-files content manifest. While it runs, other
    extension writes into the project are refused (PROJECT_BUSY); approved terminal programs are not covered."""
    from .mod_android import _serial, adb_exe

    s = _serial(serial)
    p = fs_path(project)
    target = _bound_param("target")
    if not target:
        raise ValueError("INVALID_TARGET")
    op = current_op()
    pkg = None
    manifest = p / "android" / "app" / "build.gradle"
    for gradle in (manifest, p / "android" / "app" / "build.gradle.kts"):
        if gradle.is_file():
            m = re.search(r"applicationId\s*=?\s*[\"']([\w.]+)[\"']", gradle.read_text(encoding="utf-8", errors="ignore"))
            pkg = m.group(1) if m else None
            break
    if op is not None and pkg:
        op.on_cancel(lambda: proc.run([adb_exe(), "-s", s, "shell", "am", "force-stop", pkg], timeout=15))
    with _project_exec(p):
        _verify_manifest(p)
        res = _flutter(["test", target, "-d", s, "--reporter", "expanded"], cwd=str(p),
                       timeout=max(60, min(int(timeout_s), 7200)))
    passed = re.findall(r"\+(\d+)(?: ~\d+)?(?: -(\d+))?: All tests passed", res["stdout"])
    return {"serial": s, "project": str(p), "package": pkg, "exit_code": res["exit_code"],
            "all_passed": bool(passed) and res["exit_code"] == 0, "stdout": res["stdout"][-20000:],
            "stderr": res["stderr"][-5000:], "timed_out": res["timed_out"]}


@gated({"devtools", "flutter", "filesystem"}, classify=_project_code_classify, cancellable=True)
def flutter_build_apk(project: str, mode: str = "debug", timeout_s: int = 1800,
                      approval_id: str | None = None) -> dict[str, Any]:
    """flutter build apk (--debug or --release) in a project folder; returns the APK path(s). Project code runs
    (Gradle): every call needs an operator approval bound to the all-files content manifest, every module ON.
    While it runs, other extension writes into the project are refused (PROJECT_BUSY); approved terminal
    programs are not covered (unmediated, approved by the owner)."""
    if mode not in ("debug", "release", "profile"):
        raise ValueError("INVALID_MODE")
    p = fs_path(project)
    with _project_exec(p):
        _verify_manifest(p)
        started = time.time() - 2  # small allowance for file-system timestamp granularity
        res = _flutter(["build", "apk", f"--{mode}"], cwd=str(p), timeout=max(60, min(int(timeout_s), 7200)))
    apks: list[str] = []
    if res["exit_code"] == 0 and not res["timed_out"]:  # never report a stale APK from an earlier build
        apks = [str(x) for x in (p / "build" / "app" / "outputs" / "flutter-apk").glob("*.apk")
                if x.stat().st_mtime >= started]
    return {"exit_code": res["exit_code"], "apks": apks, "stdout_tail": res["stdout"][-4000:],
            "stderr_tail": res["stderr"][-4000:], "timed_out": res["timed_out"]}


TOOLS = [dev_toolchain_versions, project_git_status, project_git_diff, project_git_log, git_create_branch,
         git_stage_paths, git_commit, git_push, docker_ps, docker_images, docker_logs, docker_compose_ps,
         docker_compose_up, docker_compose_down, wsl_list, wsl_exec, flutter_doctor, flutter_devices,
         flutter_test, flutter_integration_test, flutter_build_apk]
