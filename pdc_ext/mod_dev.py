"""Development Tools module and its sub-switches Git, Docker, WSL and Flutter.

Project-authored code (Flutter tests, integration tests, Gradle builds) is not mediated: it runs without a
per-call approval only for an owner-trusted project (``scopes.trusted_projects``) and only while every module
is ON; any other project needs an operator approval. Docker compose up/down always need an approval and the
compose file's bind mounts must lie inside the owner's file-system roots.
"""
from __future__ import annotations

import json
import re
import time
import uuid
from pathlib import Path
from typing import Any

from . import proc
from .classify import resolve
from .control import store, _under
from .gate import GATE, current_op, file_sha256, gated
from .scope import fs_path, trusted_project

import personal_dc.server as v1
from personal_dc.projects import project_path

NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")


def _exe(name: str) -> str:
    path = resolve(name)
    if not path:
        raise RuntimeError(f"{name.upper()}_NOT_FOUND")
    return path


def _project(project: str) -> Path:
    path = project_path(project)
    fs_path(str(path))  # must be inside the owner's scope as well
    return path


# --------------------------------------------------------------------- toolchain
@gated({"devtools"})
def dev_toolchain_versions() -> dict[str, Any]:
    """Versions of git, python, node, java, docker, flutter, adb and wsl found on this workstation."""
    out = {}
    for name, args in (("git", ["--version"]), ("python", ["--version"]), ("node", ["--version"]),
                       ("java", ["-version"]), ("docker", ["--version"]), ("adb", ["version"]),
                       ("flutter", ["--version", "--machine"]), ("wsl", ["--version"])):
        exe = resolve(name)
        if not exe:
            out[name] = None
            continue
        res = proc.run([exe] + args, timeout=90)
        text = (res["stdout"] or res["stderr"]).replace("\x00", "").strip()
        out[name] = {"path": exe, "output": text[:400], "exit_code": res["exit_code"]}
    return out


# --------------------------------------------------------------------------- git
@gated({"devtools", "git"})
def project_git_status(project: str) -> dict[str, Any]:
    """git status --short --branch for a configured project alias or a path in scope."""
    _project(project)
    return v1.project_git_status(project)


@gated({"devtools", "git"})
def project_git_diff(project: str, staged: bool = False, max_chars: int = 40000) -> dict[str, Any]:
    """Bounded git diff (working tree or staged)."""
    _project(project)
    return v1.project_git_diff(project, staged, max_chars)


@gated({"devtools", "git"})
def project_git_log(project: str, limit: int = 20) -> dict[str, Any]:
    """Recent commits (hash, date, author, subject)."""
    _project(project)
    return v1.project_git_log(project, limit)


@gated({"devtools", "git"})
def git_create_branch(project: str, branch: str) -> dict[str, Any]:
    """Create and switch to a new branch (no branch is deleted)."""
    _project(project)
    return v1.git_create_branch(project, branch)


@gated({"devtools", "git", "filesystem"})
def git_stage_paths(project: str, paths: list[str]) -> dict[str, Any]:
    """Stage selected files of the project."""
    _project(project)
    return v1.git_stage_paths(project, paths)


@gated({"devtools", "git"})
def git_commit(project: str, message: str) -> dict[str, Any]:
    """Commit what is staged."""
    _project(project)
    return v1.git_commit(project, message)


@gated({"devtools", "git", "network"}, risk="elevated")
def git_push(project: str, remote: str = "origin", branch: str = "HEAD", approval_id: str | None = None) -> dict[str, Any]:
    """Normal git push (no force, no deletes); always needs an operator approval."""
    _project(project)
    return v1.git_push(project, remote, branch)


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


def _compose_mounts(d: Path) -> list[str]:
    res = _docker(["compose", "config", "--format", "json"], timeout=60, cwd=str(d))
    if res["exit_code"] != 0:
        raise ValueError("COMPOSE_CONFIG_FAILED")
    cfg = json.loads(res["stdout"])
    mounts = []
    for svc in (cfg.get("services") or {}).values():
        for vol in svc.get("volumes") or []:
            if isinstance(vol, dict) and vol.get("type") == "bind":
                mounts.append(vol.get("source", ""))
    return mounts


COMPOSE_FILES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml",
                 "compose.override.yaml", "compose.override.yml", "docker-compose.override.yaml",
                 "docker-compose.override.yml", ".env")


def _compose_hashes(d: Path) -> dict[str, str]:
    """SHA-256 of every file ``docker compose`` reads by default in ``d``."""
    return {n: file_sha256(d / n) for n in COMPOSE_FILES if (d / n).is_file()}


def _compose_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    d = fs_path(params.get("project_dir") or "")
    hashes = _compose_hashes(d)
    if not hashes:
        raise ValueError("COMPOSE_FILE_NOT_FOUND")
    roots = store().read()["scopes"]["fs_roots"]
    bad = [m for m in _compose_mounts(d) if not _under(m, roots)]
    if bad:
        raise ValueError("COMPOSE_BIND_MOUNT_OUTSIDE_SCOPE:" + ",".join(bad)[:300])
    params["resolved_bind_mounts"] = _compose_mounts(d)  # part of the approval digest
    params["compose_files_sha256"] = hashes  # the approval covers the exact compose content
    return {"filesystem"}, "elevated"


@gated({"devtools", "docker"}, classify=_compose_classify)
def docker_compose_up(project_dir: str, approval_id: str | None = None) -> dict[str, Any]:
    """docker compose up -d (needs an approval bound to the compose files' SHA-256; bind mounts must be inside
    scope). Containers keep running after an Emergency Stop until docker_compose_down."""
    d = fs_path(project_dir)
    op = current_op()
    if op is not None and op.params.get("compose_files_sha256") != _compose_hashes(d):
        raise PermissionError("CONTENT_CHANGED_SINCE_APPROVAL:compose_files_sha256")
    return _docker(["compose", "up", "-d"], timeout=900, cwd=str(d))


@gated({"devtools", "docker"}, risk="elevated")
def docker_compose_down(project_dir: str, approval_id: str | None = None) -> dict[str, Any]:
    """docker compose down for a project folder (needs an approval; volumes are kept)."""
    d = fs_path(project_dir)
    return _docker(["compose", "down"], timeout=600, cwd=str(d))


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


def _project_code_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    p = fs_path(params.get("project") or "")
    return set(), "project_code" if trusted_project(p) else "unmediated"


@gated({"devtools", "flutter", "filesystem"}, classify=_project_code_classify, cancellable=True)
def flutter_test(project: str, target: str = "", timeout_s: int = 900, approval_id: str | None = None) -> dict[str, Any]:
    """flutter test in a project folder (project code runs: trusted project + every module ON, otherwise an
    approval)."""
    p = fs_path(project)
    args = ["test", "--reporter", "expanded"] + ([target] if target else [])
    return _flutter(args, cwd=str(p), timeout=max(30, min(int(timeout_s), 3600)))


def _it_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    mods, risk = _project_code_classify(params)
    return mods | {"android"}, risk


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
