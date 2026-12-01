"""Development Tools module and its sub-switches Git, Docker, WSL and Flutter.

Every tool executable is the owner-pinned one (``classify.trusted_tool``); there is no PATH fallback.
Git runs through one hardened policy (``classify.git_hardened``): no hooks, fsmonitor, external diff, pager or
credential helper, and a repository whose config can launch programs is refused. git_commit and git_push need an
operator approval.

Project-authored code (Flutter tests, integration tests, Gradle builds) is not mediated: it runs without a
per-call approval only for an owner-trusted project (``scopes.trusted_projects``) whose current content manifest
matches the one recorded when the owner trusted it (``record_trust_manifest``), and only while every module is
ON; anything else needs an operator approval bound to the content manifest. Docker compose up/down are
unmediated: approval + every module ON; the effective configuration is validated (no privileged/host access,
binds and build contexts inside scope) and the exact approved configuration is what runs.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import proc, state_root
from .classify import git_hardened, require_tool, trusted_tool
from .control import store
from .gate import GATE, checkpoint, current_op, file_sha256, gated, verify_bound_hash
from .modules import with_parents
from .scope import fs_path, trusted_project

from personal_dc.projects import project_path

NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")


def _exe(name: str) -> str:
    return require_tool(name)


def _project(project: str) -> Path:
    path = project_path(project)
    return fs_path(str(path))  # must be inside the owner's scope as well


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
def _git_classify(risk: str, *, network: bool = False):
    """Refuse before admission when the repository config can run programs (PM-S1-02)."""
    def classify(params: dict[str, Any]) -> tuple[set[str], str]:
        git_hardened(_project(params.get("project") or ""), network=network)
        return set(), risk
    return classify


def _git(p: Path, args: list[str], *, timeout: float = 60, network: bool = False,
         max_out: int = 60_000) -> dict[str, Any]:
    """Run hardened git in project ``p`` (policy re-checked right before the process starts)."""
    try:
        prefix, env = git_hardened(p, network=network)
    except ValueError as exc:
        return {"status": "REFUSED", "code": str(exc)}
    checkpoint()
    return proc.run(prefix + args, cwd=str(p), env=env, timeout=timeout, max_out=max_out,
                    env_drop_prefixes=("GIT_",))


@gated({"devtools", "git"}, classify=_git_classify("routine"))
def project_git_status(project: str) -> dict[str, Any]:
    """git status --short --branch for a configured project alias or a path in scope."""
    return _git(_project(project), ["status", "--short", "--branch"], timeout=30)


@gated({"devtools", "git"}, classify=_git_classify("routine"))
def project_git_diff(project: str, staged: bool = False, max_chars: int = 40000) -> dict[str, Any]:
    """Bounded git diff (working tree or staged); never an external diff driver or textconv."""
    args = ["diff", "--no-ext-diff", "--no-textconv"] + (["--cached"] if staged else [])
    return _git(_project(project), args, max_out=max(1000, min(int(max_chars), 200_000)))


@gated({"devtools", "git"}, classify=_git_classify("routine"))
def project_git_log(project: str, limit: int = 20) -> dict[str, Any]:
    """Recent commits (hash, date, author, subject)."""
    count = max(1, min(int(limit), 100))
    return _git(_project(project), ["log", f"-{count}", "--no-ext-diff", "--no-textconv", "--date=iso",
                                    "--pretty=format:%h%x09%ad%x09%an%x09%s"], timeout=30)


BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,119}$")


@gated({"devtools", "git"}, classify=_git_classify("routine"))
def git_create_branch(project: str, branch: str) -> dict[str, Any]:
    """Create and switch to a new branch (no branch is deleted)."""
    if not BRANCH_RE.match(branch or "") or ".." in branch or branch.endswith((".lock", "/", ".")):
        raise ValueError("INVALID_BRANCH")
    return _git(_project(project), ["switch", "-c", branch], timeout=30)


@gated({"devtools", "git", "filesystem"}, classify=_git_classify("routine"))
def git_stage_paths(project: str, paths: list[str]) -> dict[str, Any]:
    """Stage selected files of the project (each path in scope and inside the project)."""
    p = _project(project)
    if not paths or len(paths) > 200:
        raise ValueError("PATHS_COUNT_1_TO_200")
    rel: list[str] = []
    for raw in paths:
        cand = Path(raw) if Path(raw).is_absolute() else p / raw
        safe = fs_path(str(cand))
        try:
            rel.append(str(safe.relative_to(p)))
        except ValueError:
            raise ValueError(f"PATH_OUTSIDE_PROJECT:{raw}"[:200]) from None
    return _git(p, ["add", "--", *rel])


@gated({"devtools", "git"}, risk="elevated", classify=_git_classify("elevated"))
def git_commit(project: str, message: str, approval_id: str | None = None) -> dict[str, Any]:
    """Commit what is staged; needs an operator approval (bound to project and message). Hooks never run."""
    if not isinstance(message, str) or not message.strip():
        raise ValueError("EMPTY_MESSAGE")
    return _git(_project(project), ["commit", "-m", message], timeout=120)


REMOTE_RE = re.compile(r"^[A-Za-z0-9._\-]{1,60}$")


@gated({"devtools", "git", "network"}, risk="elevated", classify=_git_classify("elevated", network=True))
def git_push(project: str, remote: str = "origin", branch: str = "HEAD", approval_id: str | None = None) -> dict[str, Any]:
    """Normal git push of a configured remote name (no force, no deletes); always needs an operator approval."""
    if not REMOTE_RE.match(remote or "") or (branch != "HEAD" and (
            not re.fullmatch(r"[A-Za-z0-9._/\-]{1,120}", branch or "") or branch.startswith(("-", "/"))
            or ".." in branch)):
        raise ValueError("INVALID_REMOTE_OR_BRANCH")
    p = _project(project)
    names = _git(p, ["remote"], timeout=30, network=True)
    if names.get("status") == "REFUSED":
        return names
    if remote not in (names.get("stdout") or "").split():
        raise ValueError("REMOTE_NOT_CONFIGURED")
    return _git(p, ["push", remote, branch], timeout=300, network=True)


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


def compose_config_problems(cfg: dict[str, Any]) -> list[str]:
    """Validate the effective ``docker compose config`` output (PM-S1-07). Empty list = acceptable."""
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
        for vol in svc.get("volumes") or []:
            if not isinstance(vol, dict):
                bad.append(f"{name}:volume:UNPARSED")
                continue
            kind = vol.get("type")
            if kind == "bind":
                why = _scoped(vol.get("source"), write=not vol.get("read_only"))
                if why:
                    bad.append(f"{name}:bind:{vol.get('source')}:{why}")
            elif kind == "volume":
                src = vol.get("source")
                if src and src not in named_volumes:
                    bad.append(f"{name}:volume:{src}:UNDECLARED")
            elif kind != "tmpfs":
                bad.append(f"{name}:volume_type:{kind}")
        build = svc.get("build")
        if build is not None:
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
    for vname, vol in named_volumes.items():
        if isinstance(vol, dict) and ((vol.get("driver") not in (None, "", "local")) or vol.get("driver_opts")):
            bad.append(f"volume:{vname}:driver")
    for nname, net in (cfg.get("networks") or {}).items():
        if isinstance(net, dict) and net.get("driver") not in (None, "", "bridge"):
            bad.append(f"network:{nname}:driver={net.get('driver')}")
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


def _compose_classify(params: dict[str, Any]) -> tuple[set[str], str]:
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
    bad = compose_config_problems(cfg)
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


@gated({"devtools", "docker"}, classify=_compose_classify)
def docker_compose_up(project_dir: str, approval_id: str | None = None) -> dict[str, Any]:
    """docker compose up -d. Unmediated: operator approval bound to the SHA-256 of the validated effective
    configuration, every module ON; exactly that configuration runs. Privileged/host-namespace services,
    devices, added capabilities and binds or build contexts outside scope are refused. Containers keep running
    after an Emergency Stop until docker_compose_down."""
    return _compose_run(project_dir, ["up", "-d"], 900)


@gated({"devtools", "docker"}, classify=_compose_classify)
def docker_compose_down(project_dir: str, approval_id: str | None = None) -> dict[str, Any]:
    """docker compose down for a project folder (same approval rule as up; volumes are kept)."""
    return _compose_run(project_dir, ["down"], 600)


# ----------------------------------------------------------- project trust manifests (PM-S1-08)
MANIFEST_SKIP_DIRS = {".git", "build", ".dart_tool", "node_modules", ".gradle", ".idea", ".vs", ".pub-cache"}
# Ignored-by-git files that redirect what a build loads; hashed even when git ignores them.
MANIFEST_REDIRECT_FILES = (".dart_tool/package_config.json", "android/local.properties", "local.properties",
                           ".packages", "pubspec.lock", "android/gradle.properties", "gradle.properties")
MANIFEST_MAX_FILES = 20_000
MANIFEST_MAX_BYTES = 512 * 1024 * 1024


def _hash_file(h: Any, root: Path, rel: str, budget: list[int]) -> bool:
    path = root / rel
    try:
        if path.is_symlink():
            return False  # a linked file's content can change outside the project: no manifest
        if not path.is_file():
            return True
        size = path.stat().st_size
    except OSError:
        return False
    budget[0] -= 1
    budget[1] -= size
    if budget[0] < 0 or budget[1] < 0:
        return False
    h.update(rel.replace("\\", "/").encode("utf-8", "replace") + b"\0" + file_sha256(path).encode() + b"\0")
    return True


def project_manifest(p: Path) -> str | None:
    """Content manifest of a project, or None when it cannot be computed safely/within bounds.

    git work tree: HEAD + ``status --porcelain`` (untracked included) + content of every changed/untracked file
    + the build-redirecting ignored files above (hardened git; a repository whose config runs programs has no
    manifest). Otherwise: SHA-256 over every file outside the build/output folders (no links followed)."""
    h = hashlib.sha256()
    budget = [MANIFEST_MAX_FILES, MANIFEST_MAX_BYTES]
    if (p / ".git").exists():
        try:
            prefix, env = git_hardened(p)
        except ValueError:
            return None
        head = proc.run(prefix + ["rev-parse", "--verify", "HEAD"], cwd=str(p), env=env, timeout=30,
                        env_drop_prefixes=("GIT_",))
        status = proc.run(prefix + ["status", "--porcelain=v1", "-z", "--untracked-files=all"], cwd=str(p),
                          env=env, timeout=120, max_out=200_000, env_drop_prefixes=("GIT_",))
        if head["exit_code"] != 0 or status["exit_code"] != 0 or status["stdout_truncated"]:
            return None
        h.update(b"git\0" + head["stdout"].strip().encode() + b"\0" + status["stdout"].encode("utf-8", "replace"))
        for token in status["stdout"].split("\0"):
            rel = token[3:] if len(token) > 3 and token[2] == " " else token
            if rel and not _hash_file(h, p, rel, budget):
                return None
        for rel in MANIFEST_REDIRECT_FILES:
            if not _hash_file(h, p, rel, budget):
                return None
        return "git:" + h.hexdigest()
    h.update(b"tree\0")
    rels: list[str] = []
    for dirpath, dirnames, filenames in os.walk(p, followlinks=False):
        here = Path(dirpath)
        keep = []
        for dname in dirnames:
            full = here / dname
            if full.is_symlink() or getattr(os.path, "isjunction", lambda _x: False)(full):
                return None  # a linked folder can change content outside the project
            if dname not in MANIFEST_SKIP_DIRS:
                keep.append(dname)
        dirnames[:] = sorted(keep)
        for fname in filenames:
            rels.append(str((here / fname).relative_to(p)))
            if len(rels) > MANIFEST_MAX_FILES:
                return None
    for rel in sorted(rels) + [r for r in MANIFEST_REDIRECT_FILES if r.split("/")[0] in MANIFEST_SKIP_DIRS]:
        if not _hash_file(h, p, rel, budget):
            return None
    return "tree:" + h.hexdigest()


def _trust_db() -> Path:
    return state_root() / "trust" / "manifests.json"


def _trust_key(p: Path | str) -> str:
    return os.path.normcase(os.path.abspath(str(p))).rstrip("\\/")


def _recorded_manifest(p: Path) -> str | None:
    try:
        db = json.loads(_trust_db().read_text(encoding="utf-8"))
        return (db.get(_trust_key(p)) or {}).get("manifest")
    except (OSError, ValueError, AttributeError):
        return None


def record_trust_manifest(project: str) -> dict[str, Any]:
    """OWNER SIDE ONLY (tray / owner console), right after the owner adds ``project`` to
    ``scopes.trusted_projects``: records the project's current content manifest. Without a record, or when the
    content changed since, project code of that project needs an operator approval again. Not an MCP tool."""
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
    """Right before project code starts: the content is still what was trusted / approved."""
    op = current_op()
    expected = op.params.get("project_manifest") if op is not None else None
    if expected is not None and project_manifest(p) != expected:
        raise PermissionError("CONTENT_CHANGED_SINCE_APPROVAL:project_manifest")
    checkpoint()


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


def _project_code_classify(params: dict[str, Any], extra: frozenset[str] = frozenset()) -> tuple[set[str], str]:
    """Admission (every module ON) first, then the content manifest: routine project code only for a trusted
    project whose manifest equals the one recorded at trust time; otherwise an approval bound to the manifest."""
    p = fs_path(params.get("project") or "")
    _admit_all_on({"devtools", "flutter", "filesystem"} | set(extra))
    manifest = project_manifest(p)
    params["project_manifest"] = manifest
    if trusted_project(p) and manifest is not None and _recorded_manifest(p) == manifest:
        return set(extra), "project_code"
    return set(extra), "unmediated"


@gated({"devtools", "flutter", "filesystem"}, classify=_project_code_classify, cancellable=True)
def flutter_test(project: str, target: str = "", timeout_s: int = 900, approval_id: str | None = None) -> dict[str, Any]:
    """flutter test in a project folder (project code runs: trusted project with unchanged content manifest +
    every module ON, otherwise an approval)."""
    p = fs_path(project)
    args = ["test", "--reporter", "expanded"] + ([target] if target else [])
    _verify_manifest(p)
    return _flutter(args, cwd=str(p), timeout=max(30, min(int(timeout_s), 3600)))


def _it_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    return _project_code_classify(params, frozenset({"android"}))


@gated({"devtools", "flutter", "android", "filesystem"}, classify=_it_classify, cancellable=True)
def flutter_integration_test(project: str, serial: str, target: str = "integration_test",
                             timeout_s: int = 1800, approval_id: str | None = None) -> dict[str, Any]:
    """Run Flutter integration tests on one explicitly selected Android device (``serial`` from adb_devices).
    Needs devtools + flutter + android; trusted project + every module ON, otherwise an approval."""
    from .mod_android import _serial, adb_exe

    s = _serial(serial)
    p = fs_path(project)
    if not re.match(r"^[A-Za-z0-9_./\-]{1,200}$", target) or ".." in target:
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
    """flutter build apk (--debug or --release) in a project folder; returns the APK path(s)."""
    if mode not in ("debug", "release", "profile"):
        raise ValueError("INVALID_MODE")
    p = fs_path(project)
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
