"""PDC-PROD-01: the extension git tools that change a project (create branch, stage, commit, push).

Contract: they refuse a project spelled through a junction named ``.claude`` and a project in an agent
settings location, and ``git_stage_paths`` refuses a protected path; the read tools keep working there and an
ordinary project still succeeds. Outcomes are observed with a separate plain git call.

Safety: all repositories (the push remote included) live in the per-test temp folder; the gateway home with
``policy.json`` / ``projects.json`` is a temp folder; the control store is the isolated one from conftest.
"""
from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import types
from pathlib import Path

import pytest

from dc_v2.winops.common import approvals_dir, grant_approval
from pdc_ext import classify as cls
from pdc_ext import mod_dev

from tests_ext.conftest import PASSPHRASE

REPO = Path(__file__).resolve().parent.parent
GIT = cls.trusted_tool("git")
pytestmark = pytest.mark.skipif(not GIT, reason="pinned git.exe not present")


def _git(repo: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    done = subprocess.run([GIT, *args], cwd=str(repo), env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, (args, done.stderr)
    return done.stdout


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    """One repository with a bare remote, built once; every test works on its own copy."""
    root = tmp_path_factory.mktemp("git_template")
    repo, remote = root / "repo", root / "remote.git"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "user.email", "t@example.invalid")
    (repo / "a.txt").write_text("one\n", encoding="utf-8")
    _git(repo, "add", "a.txt")
    _git(repo, "commit", "-q", "-m", "init")
    remote.mkdir()
    _git(remote, "init", "-q", "--bare")
    (repo / "b.txt").write_text("staged\n", encoding="utf-8")      # something a commit could take
    _git(repo, "add", "b.txt")
    (repo / "c.txt").write_text("unstaged\n", encoding="utf-8")    # something a stage could take
    return repo, remote


def _make_repo(template: tuple[Path, Path], repo: Path, remote: Path) -> Path:
    shutil.copytree(template[0], repo)
    shutil.copytree(template[1], remote)
    _git(repo, "remote", "add", "origin", str(remote))
    return repo


def _snapshot(repo: Path, remote: Path) -> dict:
    """Every byte of the working tree, the git folder and the push remote."""
    return {str(p): p.read_bytes() for base in (repo, remote) for p in base.rglob("*") if p.is_file()}


@pytest.fixture
def env(owner_store, workdir, monkeypatch, template):
    home = workdir / "home"
    (home / "config").mkdir(parents=True)
    (home / "logs").mkdir()
    shutil.copyfile(REPO / "config" / "policy.json", home / "config" / "policy.json")
    monkeypatch.setenv("PERSONAL_DC_HOME", str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    links: list[Path] = []

    def junction(link: Path, target: Path) -> Path:
        link.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
        links.append(link)
        return link

    def projects(**aliases: Path) -> None:
        (home / "config" / "projects.json").write_text(
            json.dumps({"projects": {k: str(v) for k, v in aliases.items()}}), encoding="utf-8")

    projects()
    yield types.SimpleNamespace(store=owner_store, work=workdir, junction=junction, projects=projects,
                                repo=lambda repo, remote: _make_repo(template, repo, remote))
    for link in links:
        with contextlib.suppress(OSError):
            os.rmdir(link)


WRITE_TOOLS = {
    "create_branch": lambda p: mod_dev.git_create_branch(p, "feature-x"),
    "stage": lambda p: mod_dev.git_stage_paths(p, ["c.txt"]),
    "commit": lambda p: mod_dev.git_commit(p, "forged message"),
    "push": lambda p: mod_dev.git_push(p, "origin", "main"),
}


def _protected_project(env, monkeypatch, kind: str):
    """Returns (spelling given to the tools, real repository, bare remote)."""
    remote = env.work / "remote.git"
    if kind.startswith("junction"):
        repo = env.repo(env.work / "ordinary", remote)
        link = env.junction(env.work / "holder" / ".claude", repo)
        env.projects(AgentRepo=link)
        spelled = {"junction-path": str(link), "junction-upper": str(link).upper(),
                   "junction-alias": "agentrepo"}[kind]
        return spelled, repo, remote
    if kind == "relocated-claude-config-dir":
        repo = env.repo(env.work / "agent-settings", remote)
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(repo))
    else:                                                  # a real folder .claude / .codex / .gemini
        repo = env.repo(env.work / "holder" / kind / "repo", remote)
    env.projects(AgentRepo=repo)
    return str(repo), repo, remote


KINDS = ["junction-path", "junction-upper", "junction-alias", ".claude", ".codex", ".gemini",
         "relocated-claude-config-dir"]


REFUSAL_CASES = [(kind, True) for kind in KINDS] + [("junction-path", False), (".claude", False)]


@pytest.mark.parametrize("tool", list(WRITE_TOOLS))
@pytest.mark.parametrize("kind,open_mode", REFUSAL_CASES,
                         ids=[f"{k}-{'open' if o else 'approval'}-mode" for k, o in REFUSAL_CASES])
def test_git_write_tools_refuse_agent_spelled_and_agent_settings_projects(env, monkeypatch, kind, open_mode, tool):
    project, repo, remote = _protected_project(env, monkeypatch, kind)
    if open_mode:                                          # nothing but the path rule stands in the way
        env.store.set_open_mode(True, "test", PASSPHRASE)
    before = _snapshot(repo, remote)
    pending = set(approvals_dir().glob("req-*.json"))
    result = WRITE_TOOLS[tool](project)
    assert result["status"] == "REFUSED", result           # not APPROVAL_REQUIRED either
    assert result["code"] == "CLASSIFY_FAILED:PolicyError", result
    assert set(approvals_dir().glob("req-*.json")) == pending
    assert _snapshot(repo, remote) == before
    with pytest.raises(PermissionError, match="AGENT_OR_STARTUP_LOCATION_PROTECTED"):
        mod_dev._writable_project(project)                 # the reason behind the generic gate code


@pytest.mark.parametrize("kind", KINDS)
def test_git_read_tools_still_work_on_those_projects(env, monkeypatch, kind):
    project, _repo, _remote = _protected_project(env, monkeypatch, kind)
    status = mod_dev.project_git_status(project)
    assert status.get("exit_code") == 0 and "b.txt" in status["stdout"], status
    diff = mod_dev.project_git_diff(project, staged=True)
    assert diff.get("exit_code") == 0 and "+staged" in diff["stdout"], diff
    log = mod_dev.project_git_log(project)
    assert log.get("exit_code") == 0 and log["stdout"].endswith("init"), log


def _approved(call):
    """Run an elevated tool; grant the approval it asks for and run it again."""
    first = call(None)
    assert first["status"] == "APPROVAL_REQUIRED", first
    grant_approval(first["approval_id"], 900, grantor="test")
    return call(first["approval_id"])


@pytest.mark.parametrize("kind", ["path", "alias", "junction-path", "junction-alias"])
def test_git_write_tools_succeed_on_an_ordinary_project(env, kind):
    remote = env.work / "remote.git"
    repo = env.repo(env.work / "ordinary", remote)
    # an ordinary junction (not named like an agent folder) keeps working, as in the v1 server
    spelled = env.junction(env.work / "holder" / "shortcut", repo) if kind.startswith("junction") else repo
    env.projects(Ordinary=spelled)
    project = "ordinary" if kind.endswith("alias") else str(spelled)
    result = mod_dev.git_create_branch(project, "feature-x")
    assert result.get("exit_code") == 0, result
    assert _git(repo, "symbolic-ref", "--short", "HEAD").strip() == "feature-x"
    staged = mod_dev.git_stage_paths(project, ["c.txt"])
    assert staged.get("exit_code") == 0, staged
    assert _git(repo, "diff", "--cached", "--name-only").split() == ["b.txt", "c.txt"]
    committed = _approved(lambda a: mod_dev.git_commit(project, "change", approval_id=a))
    assert committed.get("exit_code") == 0, committed
    assert _git(repo, "log", "-1", "--format=%s").strip() == "change"
    pushed = _approved(lambda a: mod_dev.git_push(project, "origin", "feature-x", approval_id=a))
    assert pushed.get("exit_code") == 0, pushed
    assert _git(remote, "rev-parse", "refs/heads/feature-x") == _git(repo, "rev-parse", "HEAD")


PROTECTED_PATHS = [".env", ".env.local", "id_rsa", "cert.pem", ".claude.json.backup", ".CREDENTIALS.JSON.bak",
                   ".claude/settings.json", "sub/.codex/config.toml", ".gemini/settings.json", ".git/config"]
REFUSED_PATH = ("Protected file|Protected path component|Credential material is blocked|"
                "AGENT_OR_STARTUP_LOCATION_PROTECTED")


def _assert_stage_refused(project: str, paths: list[str], expected: str = REFUSED_PATH) -> None:
    with pytest.raises(PermissionError, match=expected):
        mod_dev.git_stage_paths(project, paths)


STAGE_CASES = [(path, "relative") for path in PROTECTED_PATHS] + [
    (path, form) for path in (".env", ".claude/settings.json") for form in ("absolute", "after-an-ordinary-file")]


@pytest.mark.parametrize("path,form", STAGE_CASES)
def test_stage_refuses_a_protected_path_and_stages_nothing(env, path, form):
    remote = env.work / "remote.git"
    repo = env.repo(env.work / "ordinary", remote)
    target = repo / path
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("secret-material\n", encoding="utf-8")
    before = _snapshot(repo, remote)
    paths = {"relative": [path], "absolute": [str(target)], "after-an-ordinary-file": ["c.txt", path]}[form]
    _assert_stage_refused(str(repo), paths)
    assert _snapshot(repo, remote) == before
    allowed = mod_dev.git_stage_paths(str(repo), ["c.txt"])        # control: the project itself is stageable
    assert allowed.get("exit_code") == 0, allowed
    assert _git(repo, "diff", "--cached", "--name-only").split() == ["b.txt", "c.txt"]


def test_stage_refuses_an_absolute_file_path_through_a_claude_junction(env):
    remote = env.work / "remote.git"
    repo = env.repo(env.work / "ordinary", remote)
    link = env.junction(env.work / "holder" / ".claude", repo)
    before = _snapshot(repo, remote)
    _assert_stage_refused(str(repo), [str(link / "c.txt")],
                          "AGENT_OR_STARTUP_LOCATION_PROTECTED|REPARSE_POINT_IN_PATH")
    assert _snapshot(repo, remote) == before


# --------------------------------------------------------------------------- requested paths are literal names

PROTECTED_UNTRACKED = [".env", ".claude/settings.local.json"]
GLOB_INPUTS = ["[.]env", ".en?", ".claud?/settings.local.json", "*"]


def _cached(repo: Path) -> list[str]:
    return sorted(filter(None, _git(repo, "diff", "--cached", "--no-renames", "--name-only", "-z").split("\0")))


def _write(repo: Path, relative: str, text: str = "content\n") -> None:
    (repo / relative).parent.mkdir(parents=True, exist_ok=True)
    (repo / relative).write_text(text, encoding="utf-8")


def _literal_repo(env) -> Path:
    repo = env.repo(env.work / "ordinary", env.work / "remote.git")
    # No machine-wide ignore file may hide the protected files from the git under test.
    _git(repo, "config", "core.excludesFile", str(env.work / "no-excludes"))
    return repo


@pytest.mark.parametrize("form", ["relative", "absolute", "after-an-ordinary-file"])
@pytest.mark.parametrize("pattern", GLOB_INPUTS)
def test_stage_takes_a_pattern_literally_and_stages_no_protected_file(env, pattern, form):
    repo = _literal_repo(env)
    for relative in PROTECTED_UNTRACKED:
        _write(repo, relative, "secret-material\n")
    untracked = _git(repo, "ls-files", "--others", "--exclude-standard").split()
    assert set(PROTECTED_UNTRACKED) <= set(untracked)                  # untracked and not ignored
    # control: read as a glob, this input does reach a protected file
    expanded = _git(repo, "add", "--dry-run", "--", pattern)
    assert any(f"add '{p}'" in expanded for p in PROTECTED_UNTRACKED), expanded
    before = _cached(repo)
    assert before == ["b.txt"]
    spelled = str(repo) + os.sep + pattern.replace("/", os.sep) if form == "absolute" else pattern
    paths = ["c.txt", spelled] if form == "after-an-ordinary-file" else [spelled]
    try:
        result = mod_dev.git_stage_paths(str(repo), paths)
    except (PermissionError, ValueError, OSError):
        pass                                                            # refused before git ran
    else:
        assert result.get("exit_code") not in (0, None), result
        assert "did not match any files" in result["stderr"] or "Invalid" in result["stderr"], result
    assert _cached(repo) == before
    allowed = mod_dev.git_stage_paths(str(repo), ["c.txt"])             # control: the project is stageable
    assert allowed.get("exit_code") == 0, allowed
    assert _cached(repo) == ["b.txt", "c.txt"]


# requested paths -> exactly the names that become staged; "ABS:" marks a path given in absolute form
LITERAL_CASES = {
    "bracket-file": (["[id].tsx"], ["[id].tsx"]),
    "bracket-file-absolute": (["ABS:[id].tsx"], ["[id].tsx"]),
    "bracket-directory": (["[slug]"], ["[slug]/page.tsx"]),
    "file-in-bracket-directory": (["[slug]/page.tsx"], ["[slug]/page.tsx"]),
    "ordinary-file": (["plain.txt"], ["plain.txt"]),
    "ordinary-directory": (["folder"], ["folder/one.txt", "folder/sub/two.txt"]),
    "ordinary-directory-absolute": (["ABS:folder"], ["folder/one.txt", "folder/sub/two.txt"]),
    "ordinary-file-absolute": (["ABS:plain.txt"], ["plain.txt"]),
    "deletion": (["gone.txt"], ["gone.txt"]),
    "deletion-absolute": (["ABS:gone.txt"], ["gone.txt"]),
    "bracket-deletion": (["[old].txt"], ["[old].txt"]),
    "several": (["[id].tsx", "plain.txt", "gone.txt"], ["[id].tsx", "gone.txt", "plain.txt"]),
}


@pytest.mark.parametrize("case", list(LITERAL_CASES))
def test_stage_stages_exactly_what_was_named(env, case):
    repo = _literal_repo(env)
    for relative in ("gone.txt", "[old].txt", "o.txt"):
        _write(repo, relative)
    _git(repo, "--literal-pathspecs", "add", "--", "gone.txt", "[old].txt", "o.txt")
    _git(repo, "commit", "-q", "-m", "tracked")
    (repo / "gone.txt").unlink()
    (repo / "[old].txt").unlink()
    _write(repo, "o.txt", "changed\n")                  # what "[old].txt" would also match as a glob
    # "i.tsx", "d.tsx" and "s/page.tsx" are what the bracket names would match as globs
    for relative in ("[id].tsx", "i.tsx", "d.tsx", "[slug]/page.tsx", "s/page.tsx", "plain.txt",
                     "folder/one.txt", "folder/sub/two.txt", *PROTECTED_UNTRACKED):
        _write(repo, relative)
    assert _cached(repo) == []
    requested, expected = LITERAL_CASES[case]
    paths = [str(repo / p[4:]) if p.startswith("ABS:") else p for p in requested]
    result = mod_dev.git_stage_paths(str(repo), paths)
    assert result.get("exit_code") == 0, result
    assert _cached(repo) == expected
