"""PDC-PROD-01 round 3: acceptance tests for the protected-file contract of the dedicated tools.

A. checksum / search / copy / archive create / extract / move / ssh upload refuse or skip (and report)
   credential files, in recursion and in relocated credential folders; ordinary files keep working.
B. a move may not create a PowerShell profile; a delete may not remove protected files below a folder;
   ordinary folders and git repositories stay deletable.
C. the dedicated git tools (v1 and extension) neither stage nor print protected content.
D. an NTFS hard link to a protected file is neither readable nor writable; ordinary hard links work.
E. (extension part) ``expected_sha256`` is honoured on later download chunks.

Safety: every file, repository and "profile" lives in a temp folder; USERPROFILE, APPDATA, LOCALAPPDATA and
every credential relocation variable point into it; ssh/scp and the Recycle Bin are replaced by recorders.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import shutil
import subprocess
import types
import uuid
import zipfile
from pathlib import Path

import pytest

from dc_v2 import binary_transfer as bt
from dc_v2.winops.common import grant_approval
from pdc_ext import classify as cls
from pdc_ext import mod_dev, mod_fs, mod_net
from personal_dc import server as v1

from tests_ext.conftest import PASSPHRASE

REPO = Path(__file__).resolve().parent.parent
GIT = cls.trusted_tool("git")
MARK = "SECRETMARK-7f3a"
REFUSALS = (PermissionError, ValueError, OSError)

DIR_VARS = {"CLAUDE_CONFIG_DIR": "settings.json", "CODEX_HOME": "config.toml", "GH_CONFIG_DIR": "config.yml",
            "DOCKER_CONFIG": "config.json", "AZURE_CONFIG_DIR": "profile.json", "CLOUDSDK_CONFIG": "properties",
            "GNUPGHOME": "trustdb.gpg"}
FILE_VARS = {"AWS_SHARED_CREDENTIALS_FILE": "aws-shared.ini", "AWS_CONFIG_FILE": "aws-conf.ini",
             "KUBECONFIG": "kube.yaml", "GOOGLE_APPLICATION_CREDENTIALS": "service-account.json",
             "AWS_WEB_IDENTITY_TOKEN_FILE": "web-identity"}
ALL_VARS = [*DIR_VARS, *FILE_VARS]

SECRET_FILES = ["sub/.env", "sub/.env.local", "sub/prod.env", "sub/deeper/id_rsa", "sub/deeper/cert.pem",
                "sub/deeper/.credentials.json", "sub/deeper/Login Data", "sub/deeper/logins.json",
                ".claude.json.backup"]
ORDINARY_FILES = ["ok.txt", "sub/notes.md", "sub/deeper/data.csv"]


# --------------------------------------------------------------------------- fixtures and helpers

def _write(path: Path, text: str = "content\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


@pytest.fixture
def env(owner_store, workdir, monkeypatch):
    """Fake user profile, fake gateway home, no inherited credential relocation variables."""
    home = workdir / "gwhome"
    (home / "config").mkdir(parents=True)
    (home / "logs").mkdir()
    shutil.copyfile(REPO / "config" / "policy.json", home / "config" / "policy.json")
    (home / "config" / "projects.json").write_text('{"projects": {}}', encoding="utf-8")
    monkeypatch.setenv("PERSONAL_DC_HOME", str(home))
    prof = workdir / "profbase" / "prof"
    for sub in ("AppData/Local", "AppData/Roaming", "Documents"):
        (prof / sub).mkdir(parents=True)
    monkeypatch.setenv("USERPROFILE", str(prof))
    monkeypatch.setenv("HOME", str(prof))
    monkeypatch.setenv("LOCALAPPDATA", str(prof / "AppData" / "Local"))
    monkeypatch.setenv("APPDATA", str(prof / "AppData" / "Roaming"))
    for var in [*ALL_VARS, "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL"]:
        monkeypatch.delenv(var, raising=False)
    assert Path.home() == prof

    bin_dir = workdir / "fake-recycle-bin"
    bin_dir.mkdir()
    recycled: list[Path] = []

    def recycle(path: Path) -> None:
        recycled.append(Path(path))
        os.rename(path, bin_dir / uuid.uuid4().hex)

    monkeypatch.setattr(mod_fs, "_recycle", recycle)
    monkeypatch.setattr(mod_fs, "_recycle_available", lambda path: None)

    scp: list[tuple[str, bytes]] = []
    monkeypatch.setattr(mod_net, "_pinned", lambda name: rf"C:\pinned\{name}.exe")
    monkeypatch.setattr(mod_net, "_run_ssh", lambda *a, **k: {"exit_code": 0})
    monkeypatch.setattr(mod_net, "_run_scp",
                        lambda host, local, remote, *a, **k: scp.append((remote, Path(local).read_bytes()))
                        or {"exit_code": 0})
    junctions: list[Path] = []

    def junction(link: Path, target: Path) -> Path:
        link.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
        junctions.append(link)
        return link

    work = workdir / "w"
    work.mkdir()
    yield types.SimpleNamespace(store=owner_store, work=work, prof=prof, home=home, recycled=recycled, scp=scp,
                                junction=junction, mp=monkeypatch)
    for link in junctions:
        with contextlib.suppress(OSError):
            os.rmdir(link)


def _approved(call):
    result = call(None)
    if isinstance(result, dict) and result.get("status") == "APPROVAL_REQUIRED":
        grant_approval(result["approval_id"], 900, grantor="test")
        result = call(result["approval_id"])
    return result


def _refused(call) -> str:
    """The call is refused: it raises a policy error or answers REFUSED. Asking for approval is NOT refusal."""
    try:
        result = call()
    except REFUSALS as exc:
        return str(exc)
    assert isinstance(result, dict) and result.get("status") == "REFUSED", result
    return str(result.get("code"))


def _ok(result: dict) -> dict:
    assert result.get("status") in (None, "OK"), result
    assert result.get("exit_code") in (None, 0), result
    return result


def _tree(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _secret_tree(root: Path) -> Path:
    for rel in SECRET_FILES:
        _write(root / rel, f"{MARK} {rel}\n")
    for rel in ORDINARY_FILES:
        _write(root / rel, f"ORDINARY {rel}\n")
    return root


def _relocate(env, var: str) -> tuple[Path, Path]:
    """A credential location moved by ``var`` below an ordinary folder; returns (holder folder, secret file)."""
    holder = env.work / "holder"
    _write(holder / "readme.txt", "ORDINARY\n")
    if var in DIR_VARS:
        secret = _write(holder / "relocated" / DIR_VARS[var], f"{MARK}\n")
        env.mp.setenv(var, str(secret.parent))
    else:
        secret = _write(holder / "relocated" / FILE_VARS[var], f"{MARK}\n")
        env.mp.setenv(var, str(secret))
    return holder, secret


# --------------------------------------------------------------------------- A: single files

@pytest.mark.parametrize("rel", SECRET_FILES)
def test_a_single_credential_file_is_refused_by_every_reading_tool(env, rel):
    secret = _write(env.work / "src" / rel, f"{MARK}\n")
    out = env.work / "out"
    out.mkdir()
    _refused(lambda: mod_fs.fs_checksum(str(secret)))
    _refused(lambda: mod_fs.fs_copy(str(secret), str(out / "readable.txt")))
    _refused(lambda: mod_fs.fs_archive_create([str(secret)], str(out / "a.zip")))
    _refused(lambda: mod_fs.fs_move(str(secret), str(out / "moved.txt")))
    _refused(lambda: _approved(lambda a: mod_net.ssh_upload("h", str(secret), "/tmp/x", approval_id=a)))
    assert env.scp == []
    assert list(out.iterdir()) == []
    assert secret.read_text(encoding="utf-8") == f"{MARK}\n"


@pytest.mark.parametrize("var", ALL_VARS)
def test_a_relocated_credential_location_is_refused_and_skipped(env, var):
    holder, secret = _relocate(env, var)
    out = env.work / "out"
    out.mkdir()
    _refused(lambda: mod_fs.fs_checksum(str(secret)))
    _refused(lambda: mod_fs.fs_copy(str(secret), str(out / "readable.txt")))
    _refused(lambda: _approved(lambda a: mod_net.ssh_upload("h", str(secret), "/tmp/x", approval_id=a)))
    assert env.scp == []

    found = mod_fs.fs_search(str(holder), contains=MARK)
    assert MARK not in json.dumps(found) and secret.name not in json.dumps(found), found
    assert found["skipped"] >= 1, found

    copied = _ok(mod_fs.fs_copy(str(holder), str(out / "copy")))
    assert (out / "copy" / "readme.txt").read_text(encoding="utf-8") == "ORDINARY\n"
    assert not any(MARK.encode() in data for data in _tree(out / "copy").values())
    assert copied["skipped"] >= 1, copied

    zipped = _ok(mod_fs.fs_archive_create([str(holder)], str(out / "h.zip")))
    with zipfile.ZipFile(out / "h.zip") as zf:
        assert any(n.endswith("readme.txt") for n in zf.namelist())
        assert not any(MARK.encode() in zf.read(n) for n in zf.namelist())
    assert zipped["skipped"] >= 1, zipped


@pytest.mark.parametrize("what", ["file", "folder-holding-it"])
@pytest.mark.parametrize("var", ALL_VARS)
def test_a_move_cannot_make_a_relocated_credential_readable(env, var, what):
    holder, secret = _relocate(env, var)
    source = secret if what == "file" else holder
    destination = env.work / ("moved.txt" if what == "file" else "elsewhere")
    before = _tree(env.work)
    _refused(lambda: mod_fs.fs_move(str(source), str(destination)))
    assert _tree(env.work) == before


@pytest.mark.parametrize("rel", [".docker/config.json", ".kube/config", ".aws/anything.txt",
                                 ".config/gh/config.yml", "AppData/Roaming/GitHub CLI/state.yml",
                                 "AppData/Roaming/Claude/settings.json",
                                 "AppData/Local/Packages/Claude_x/settings.json",
                                 "AppData/Local/Microsoft/Credentials/blob"])
def test_a_moving_the_folder_above_a_profile_credential_store_is_refused(env, rel):
    secret = _write(env.prof / rel, f"{MARK}\n")
    base = env.prof.parent
    _refused(lambda: mod_fs.fs_checksum(str(secret)))
    before = _tree(base)
    _refused(lambda: mod_fs.fs_move(str(env.prof), str(base / "renamed-profile")))
    assert _tree(base) == before and not (base / "renamed-profile").exists()


@pytest.mark.parametrize("source,target", [("prod.env", "prod.txt"), ("Login Data", "history.db"),
                                           ("logins.json", "list.json"), ("cookies.sqlite", "c.bin")])
def test_a_rename_cannot_make_a_secret_store_readable(env, source, target):
    secret = _write(env.work / "s" / source, f"{MARK}\n")
    before = _tree(env.work)
    _refused(lambda: mod_fs.fs_move(str(secret), str(env.work / "s" / target)))
    assert _tree(env.work) == before


def test_a_moving_a_folder_keeps_its_secret_unreadable_or_is_refused(env):
    _write(env.work / "app" / "prod.env", f"{MARK}\n")
    with contextlib.suppress(*REFUSALS):
        mod_fs.fs_move(str(env.work / "app"), str(env.work / "app2"))
    where = [p for p in env.work.rglob("prod.env")]
    assert len(where) == 1
    _refused(lambda: mod_fs.fs_checksum(str(where[0])))


# --------------------------------------------------------------------------- A: recursion

def test_a_search_skips_credential_files_and_reports_them(env):
    root = _secret_tree(env.work / "tree")
    by_name = mod_fs.fs_search(str(root))
    text = json.dumps(by_name)
    for rel in SECRET_FILES:
        assert json.dumps(Path(rel).name)[1:-1] + '"' not in text, (rel, by_name)
    for rel in ORDINARY_FILES:
        assert Path(rel).name in text, (rel, by_name)
    assert by_name["skipped"] == len(SECRET_FILES), by_name
    by_content = mod_fs.fs_search(str(root), contains=MARK)
    assert not any(Path(rel).name in json.dumps(by_content) for rel in SECRET_FILES), by_content
    assert by_content["skipped"] == len(SECRET_FILES), by_content


def test_a_tree_copy_skips_credential_files_and_reports_them(env):
    root = _secret_tree(env.work / "tree")
    result = _ok(mod_fs.fs_copy(str(root), str(env.work / "copy")))
    assert sorted(_tree(env.work / "copy")) == sorted(ORDINARY_FILES)
    assert result["skipped"] == len(SECRET_FILES), result


def test_a_archive_create_skips_credential_files_and_reports_them(env):
    root = _secret_tree(env.work / "tree")
    result = _ok(mod_fs.fs_archive_create([str(root)], str(env.work / "t.zip")))
    with zipfile.ZipFile(env.work / "t.zip") as zf:
        names = [n for n in zf.namelist() if not n.endswith("/")]
        assert not any(MARK.encode() in zf.read(n) for n in names), names
    assert len(names) == len(ORDINARY_FILES), names
    assert result["skipped"] == len(SECRET_FILES), result


@pytest.mark.parametrize("entry", [".env", "sub/.env.local", "sub/cert.pem", "id_rsa",
                                   "x/.credentials.json", "p/.claude/settings.json"])
def test_a_extract_does_not_write_a_credential_or_settings_entry(env, entry):
    archive = env.work / "in.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("ordinary.txt", "ORDINARY")
        zf.writestr(entry, MARK)
    dest = env.work / "dest"
    try:
        result = mod_fs.fs_archive_extract(str(archive), str(dest))
    except REFUSALS:
        pass
    else:
        assert result.get("status") == "REFUSED" or result.get("skipped", 0) >= 1, result
    assert not (dest / entry).exists()


def test_a_extract_refuses_an_archive_inside_a_relocated_credential_folder(env):
    holder, secret = _relocate(env, "CLAUDE_CONFIG_DIR")
    archive = secret.parent / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("note.txt", MARK)
    _refused(lambda: mod_fs.fs_archive_extract(str(archive), str(env.work / "dest")))
    assert not (env.work / "dest" / "note.txt").exists()


def test_a_ordinary_files_still_work_in_every_tool(env):
    data = b"ORDINARY payload\n"
    src = env.work / "src"
    src.mkdir()
    (src / "a.txt").write_bytes(data)
    assert hashlib.sha256(data).hexdigest() in json.dumps(mod_fs.fs_checksum(str(src / "a.txt")))
    assert "a.txt" in json.dumps(mod_fs.fs_search(str(src), contains="payload"))
    _ok(mod_fs.fs_copy(str(src / "a.txt"), str(env.work / "b.txt")))
    _ok(mod_fs.fs_copy(str(src), str(env.work / "tree-copy")))
    _ok(mod_fs.fs_archive_create([str(src)], str(env.work / "o.zip")))
    _ok(mod_fs.fs_archive_extract(str(env.work / "o.zip"), str(env.work / "x")))
    assert [v for v in _tree(env.work / "x").values()] == [data]
    _ok(mod_fs.fs_move(str(env.work / "b.txt"), str(env.work / "c.txt")))
    _ok(mod_fs.fs_move(str(env.work / "tree-copy"), str(env.work / "tree-moved")))
    assert (env.work / "c.txt").read_bytes() == data and (env.work / "tree-moved" / "a.txt").read_bytes() == data
    _ok(_approved(lambda a: mod_net.ssh_upload("h", str(src / "a.txt"), "/tmp/x", approval_id=a)))
    assert env.scp == [("/tmp/x", data)]


# --------------------------------------------------------------------------- B: PowerShell profiles

@pytest.mark.parametrize("profile", ["profile.ps1", "Microsoft.PowerShell_profile.ps1", "PROFILE.PS1"])
@pytest.mark.parametrize("folder", ["PowerShell", "WindowsPowerShell", "powershell"])
def test_b_moving_a_folder_with_a_profile_onto_a_powershell_folder_is_refused(env, folder, profile):
    _write(env.work / "scripts" / profile, "Write-Output hi\n")
    _write(env.work / "scripts" / "other.txt")
    (env.work / "Documents").mkdir()
    before = _tree(env.work)
    _refused(lambda: mod_fs.fs_move(str(env.work / "scripts"), str(env.work / "Documents" / folder)))
    assert _tree(env.work) == before and not (env.work / "Documents" / folder).exists()


def test_b_moving_a_profile_file_into_a_powershell_folder_is_refused(env):
    src = _write(env.work / "scripts" / "profile.ps1")
    (env.work / "PowerShell").mkdir()
    before = _tree(env.work)
    _refused(lambda: mod_fs.fs_move(str(src), str(env.work / "PowerShell" / "profile.ps1")))
    assert _tree(env.work) == before


def test_b_the_same_folder_moves_to_an_ordinary_name(env):
    _write(env.work / "scripts" / "profile.ps1")
    _ok(mod_fs.fs_move(str(env.work / "scripts"), str(env.work / "tools")))
    assert (env.work / "tools" / "profile.ps1").is_file() and not (env.work / "scripts").exists()


# --------------------------------------------------------------------------- B: delete

BELOW = [".env", "b/c/.env", "b/.env.local", ".claude/settings.json", "b/c/d/.claude/settings.local.json",
         "b/.codex/config.toml", "vendor/nested/.env", "b/.git/.env"]


def _mode(env, mode: str) -> None:
    if mode == "open":
        env.store.set_open_mode(True, "test", PASSPHRASE)


@pytest.mark.parametrize("mode", ["approved", "open"])
@pytest.mark.parametrize("rel", BELOW)
def test_b_delete_is_refused_when_a_protected_file_is_below(env, rel, mode):
    victim = env.work / "victim"
    _write(victim / "ordinary.txt")
    _write(victim / rel, f"{MARK}\n")
    _mode(env, mode)
    before = _tree(env.work)
    _refused(lambda: _approved(lambda a: mod_fs.fs_delete(str(victim), approval_id=a)))
    assert env.recycled == [] and _tree(env.work) == before


@pytest.mark.parametrize("mode", ["approved", "open"])
@pytest.mark.parametrize("kind", ["relocated-claude-dir", "claude-junction"])
def test_b_delete_is_refused_above_relocated_or_junctioned_settings(env, kind, mode):
    victim = env.work / "victim"
    _write(victim / "ordinary.txt")
    if kind == "relocated-claude-dir":
        _write(victim / "deep" / "cfg" / "settings.json", f"{MARK}\n")
        env.mp.setenv("CLAUDE_CONFIG_DIR", str(victim / "deep" / "cfg"))
    else:
        _write(env.work / "real-settings" / "settings.json", f"{MARK}\n")
        env.junction(victim / ".claude", env.work / "real-settings")
    _mode(env, mode)
    _refused(lambda: _approved(lambda a: mod_fs.fs_delete(str(victim), approval_id=a)))
    assert env.recycled == [] and (victim / "ordinary.txt").is_file()


def _git(repo: Path, *args: str) -> str:
    environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    environment.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    done = subprocess.run([GIT, *args], cwd=str(repo), env=environment, capture_output=True, timeout=60)
    assert done.returncode == 0, (args, done.stderr)
    return done.stdout.decode("utf-8")


def _init(repo: Path) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q", "-b", "main")
    for key, value in (("user.name", "t"), ("user.email", "t@example.invalid"), ("core.autocrlf", "false"),
                       ("core.excludesFile", str(repo.parent / "no-excludes"))):
        _git(repo, "config", key, value)
    return repo


def _commit(repo: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        _write(repo / rel, text)
    _git(repo, "--literal-pathspecs", "add", "-f", "--", *files)
    _git(repo, "commit", "-q", "-m", "c")


needs_git = pytest.mark.skipif(not GIT, reason="pinned git.exe not present")


@needs_git
@pytest.mark.parametrize("mode", ["approved", "open"])
@pytest.mark.parametrize("kind", ["plain-folder", "repository", "packed-repository", "local-clone"])
def test_b_ordinary_folders_and_repositories_stay_deletable(env, kind, mode):
    victim = env.work / "victim"
    if kind == "plain-folder":
        _write(victim / "a" / "b" / "c.txt")
        _write(victim / "credentials-notes.md")
    else:
        origin = victim if kind != "local-clone" else env.work / "origin"
        _init(origin)
        _commit(origin, {"a.txt": "one\n"})
        for branch in ("credentials", "feature/credentials", "id_rsa"):
            _git(origin, "branch", branch)
        if kind == "local-clone":
            _git(env.work, "clone", "-q", str(origin), str(victim))     # objects are hard links
            _git(victim, "branch", "credentials", "origin/credentials")
        nested = _init(victim / "vendor" / "nested")
        _commit(nested, {"n.txt": "n\n"})
        _git(nested, "checkout", "-q", "-b", "credentials")
        if kind == "packed-repository":
            _git(victim, "gc", "-q")
    _mode(env, mode)
    result = _ok(_approved(lambda a: mod_fs.fs_delete(str(victim), approval_id=a)))
    assert result.get("exists_after") is False and not victim.exists(), result
    assert env.recycled == [victim.resolve()]


# --------------------------------------------------------------------------- C: git staging

STAGERS = {"v1": v1.git_stage_paths, "extension": mod_dev.git_stage_paths}
DIFFS = {"v1": v1.project_git_diff, "extension": mod_dev.project_git_diff}


@pytest.fixture
def repo(env):
    r = _init(env.work / "repo")
    _commit(r, {"base.txt": "base\n", "sub/keep.txt": "keep\n"})
    return r


def _staged(repo: Path) -> list[str]:
    return sorted(filter(None, _git(repo, "diff", "--cached", "--no-renames", "--name-only", "-z").split("\0")))


PROTECTED_IN_FOLDER = ["sub/.env", "sub/deep/.env.local", "sub/prod.env", "sub/.claude/settings.json",
                       "sub/.codex/config.toml", "sub/.gemini/settings.json", "sub/deep/id_rsa", "sub/key.pem",
                       "sub/.credentials.json", "sub/Login Data"]


@needs_git
@pytest.mark.parametrize("spelling", [".", "sub", "absolute-sub"])
@pytest.mark.parametrize("protected", PROTECTED_IN_FOLDER)
@pytest.mark.parametrize("server", list(STAGERS))
def test_c_staging_a_folder_with_a_protected_file_stages_nothing(env, repo, server, protected, spelling):
    _write(repo / "sub" / "new.txt")
    _write(repo / "top.txt")
    _write(repo / protected, f"{MARK}\n")
    assert protected in _git(repo, "ls-files", "--others", "--exclude-standard", "-z").split("\0")
    path = str(repo / "sub") if spelling == "absolute-sub" else spelling
    reason = _refused(lambda: STAGERS[server](str(repo), [path]))
    assert MARK not in reason
    assert _staged(repo) == []


@needs_git
@pytest.mark.parametrize("server", list(STAGERS))
def test_c_a_modified_tracked_env_blocks_the_folder(env, repo, server):
    _commit(repo, {"sub/.env": "old\n"})
    _write(repo / "sub" / ".env", f"{MARK}\n")
    _write(repo / "sub" / "new.txt")
    _refused(lambda: STAGERS[server](str(repo), ["sub"]))
    assert _staged(repo) == []


@needs_git
@pytest.mark.parametrize("server", list(STAGERS))
def test_c_relocated_agent_settings_inside_the_repository_block_dot(env, repo, server):
    _write(repo / "cfg" / "settings.json", f"{MARK}\n")
    env.mp.setenv("CLAUDE_CONFIG_DIR", str(repo / "cfg"))
    _write(repo / "new.txt")
    _refused(lambda: STAGERS[server](str(repo), ["."]))
    assert _staged(repo) == []


@needs_git
@pytest.mark.parametrize("server", list(STAGERS))
def test_c_a_listing_longer_than_the_output_cap_is_still_fully_checked_and_staged(env, repo, server):
    names = [f"many/{i:05d}-{'n' * 90}.txt" for i in range(1200)]          # more than 100k characters
    for name in names:
        _write(repo / name)
    secret = _write(repo / "many" / ".env", f"{MARK}\n")                   # listed first
    _refused(lambda: STAGERS[server](str(repo), ["many"]))
    assert _staged(repo) == []
    secret.unlink()
    last = _write(repo / "many" / "zzz.env", f"{MARK}\n")                  # listed last
    _refused(lambda: STAGERS[server](str(repo), ["many"]))
    assert _staged(repo) == []
    last.unlink()
    _ok(STAGERS[server](str(repo), ["many"]))
    assert _staged(repo) == names


@needs_git
@pytest.mark.parametrize("server", list(STAGERS))
def test_c_ordinary_folders_deletions_renames_and_non_ascii_names_stage(env, repo, server):
    _commit(repo, {"gone.txt": "g\n", "old-name.txt": "rename me\n" * 10, "folder/del.txt": "d\n"})
    (repo / "gone.txt").unlink()
    (repo / "folder" / "del.txt").unlink()
    (repo / "old-name.txt").rename(repo / "new-name.txt")
    fresh = ["folder/it's here.txt", "folder/документ.txt", "folder/ü näme.md", "folder/файлы/ёж.md"]
    for name in fresh:
        _write(repo / name)
    _write(repo / ".gitignore", ".env\n")
    _write(repo / "folder" / ".env", f"{MARK}\n")                          # ignored: git would not stage it
    _ok(STAGERS[server](str(repo), ["folder"]))
    assert _staged(repo) == sorted(["folder/del.txt", *fresh])
    _ok(STAGERS[server](str(repo), ["gone.txt", "old-name.txt", "new-name.txt"]))
    assert _staged(repo) == sorted(["folder/del.txt", *fresh, "gone.txt", "old-name.txt", "new-name.txt"])
    _ok(STAGERS[server](str(repo), ["."]))
    assert ".gitignore" in _staged(repo) and "folder/.env" not in _staged(repo)


@needs_git
@pytest.mark.parametrize("server", list(STAGERS))
def test_c_a_project_subfolder_stages_dot_without_touching_the_rest(env, repo, server):
    _write(repo / "sub" / "new.txt")
    _write(repo / "outside.txt")
    _write(repo / ".env", f"{MARK}\n")
    _ok(STAGERS[server](str(repo / "sub"), ["."]))
    assert _staged(repo) == ["sub/new.txt"]


# --------------------------------------------------------------------------- C: git diff

TRACKED_SECRETS = [".env", "prod.env", "sub/id_rsa", "sub/секрет.env"]


@needs_git
@pytest.mark.parametrize("staged", [False, True], ids=["unstaged", "staged"])
@pytest.mark.parametrize("only_secrets", [False, True], ids=["mixed", "only-secrets"])
@pytest.mark.parametrize("server", list(DIFFS))
def test_c_diff_never_prints_protected_content(env, repo, server, only_secrets, staged):
    _commit(repo, {name: f"{MARK}-old\n" for name in TRACKED_SECRETS})
    for name in TRACKED_SECRETS:
        _write(repo / name, f"{MARK}-new\n")
    if not only_secrets:
        _write(repo / "base.txt", "VISIBLE-CHANGE\n")
    if staged:
        _git(repo, "add", "-f", "-A")
    result = _ok(DIFFS[server](str(repo), staged=staged))
    assert MARK not in result["stdout"], result
    assert ("VISIBLE-CHANGE" in result["stdout"]) is (not only_secrets), result


@needs_git
@pytest.mark.parametrize("how", ["staged", "intent-to-add"])
@pytest.mark.parametrize("server", list(DIFFS))
def test_c_diff_of_a_renamed_secret_does_not_print_it(env, repo, server, how):
    body = "".join(f"{MARK} line {i}\n" for i in range(30))
    _commit(repo, {"prod.env": body})
    (repo / "prod.env").rename(repo / "plain.txt")
    _write(repo / "plain.txt", body + "one more\n")
    if how == "staged":
        _git(repo, "add", "-A")
    else:
        _git(repo, "add", "-N", "plain.txt")
    result = _ok(DIFFS[server](str(repo), staged=how == "staged"))
    assert MARK not in result["stdout"], result


@needs_git
@pytest.mark.parametrize("server", list(DIFFS))
def test_c_diff_with_relative_diffs_configured_still_hides_secrets(env, repo, server):
    """A repository setting (diff.relative) must not make the exclusion miss the file."""
    _commit(repo, {"sub/prod.env": "old\n"})
    _write(repo / "sub" / "prod.env", f"{MARK}\n")
    _git(repo, "config", "diff.relative", "true")
    result = DIFFS[server](str(repo / "sub"))
    assert MARK not in result.get("stdout", ""), result


@needs_git
@pytest.mark.parametrize("path", [".", ".claude", ".claude/settings.local.json"])
@pytest.mark.parametrize("server", list(STAGERS))
def test_c_local_agent_settings_stay_unstageable(env, repo, server, path):
    _write(repo / ".claude" / "settings.local.json", f"{MARK}\n")
    _refused(lambda: STAGERS[server](str(repo), [path]))
    assert _staged(repo) == []


@needs_git
@pytest.mark.parametrize("staged", [False, True], ids=["unstaged", "staged"])
@pytest.mark.parametrize("server", list(DIFFS))
def test_c_diff_with_submodule_diffs_configured_does_not_print_secrets(env, repo, server, staged):
    inner = _init(repo / "sm")
    _commit(inner, {"prod.env": "old\n"})
    _git(repo, "add", "sm")
    _git(repo, "commit", "-q", "-m", "gitlink")
    _write(inner / "prod.env", f"{MARK}\n")
    if staged:
        _commit(inner, {"prod.env": f"{MARK}\n"})
        _git(repo, "add", "sm")
    _git(repo, "config", "diff.submodule", "diff")
    control = _git(repo, "diff", *(["--cached"] if staged else []))
    assert MARK in control                                  # plain git would print it
    result = DIFFS[server](str(repo), staged=staged)
    assert MARK not in result.get("stdout", ""), result


# --------------------------------------------------------------------------- C: files in agent folders

AGENT_PRIVATE = [".codex/auth.json", ".gemini/oauth_creds.json", ".claude/settings.local.json.bak"]


@needs_git
@pytest.mark.parametrize("spelling", ["dot", "explicit"])
@pytest.mark.parametrize("private", AGENT_PRIVATE)
@pytest.mark.parametrize("server", list(STAGERS))
def test_c_agent_credentials_and_settings_copies_are_not_stageable(env, repo, server, private, spelling):
    _write(repo / private, f"{MARK}\n")
    _refused(lambda: STAGERS[server](str(repo), ["." if spelling == "dot" else private]))
    assert _staged(repo) == []


@needs_git
@pytest.mark.parametrize("path", [".", ".claude/agents/x.md"])
@pytest.mark.parametrize("server", list(STAGERS))
def test_c_agent_documents_are_stageable(env, repo, server, path):
    _write(repo / ".claude" / "agents" / "x.md", "doc\n")
    _ok(STAGERS[server](str(repo), [path]))
    assert _staged(repo) == [".claude/agents/x.md"]


@needs_git
@pytest.mark.parametrize("staged", [False, True], ids=["unstaged", "staged"])
@pytest.mark.parametrize("server", list(DIFFS))
def test_c_diff_does_not_print_project_agent_settings(env, repo, server, staged):
    _commit(repo, {".claude/settings.json": "old"})
    _write(repo / ".claude" / "settings.json", MARK)
    if staged:
        _git(repo, "add", "-f", "-A")
    result = _ok(DIFFS[server](str(repo), staged=staged))
    assert MARK not in result["stdout"], result


# --------------------------------------------------------------------------- D: hard links

def _protected_target(env, kind: str) -> Path:
    path = {"env": env.work / "vault" / ".env", "prod-env": env.work / "vault" / "prod.env",
            "client-settings": env.prof / ".claude" / "settings.json",
            "client-state": env.prof / ".claude.json",
            "ssh": env.prof / ".ssh" / "config"}[kind]
    return _write(path, f"{MARK}\n")


KINDS = ["env", "prod-env", "client-settings", "client-state", "ssh"]


@pytest.mark.parametrize("name", ["innocent.txt", "table.csv"])
@pytest.mark.parametrize("kind", KINDS)
def test_d_a_hard_link_to_a_protected_file_cannot_be_read(env, kind, name):
    target = _protected_target(env, kind)
    plain = env.work / "plain"
    plain.mkdir()
    link = plain / name
    os.link(target, link)
    out = env.work / "out"
    out.mkdir()
    for call in (lambda: v1.read_text_file(str(link)),
                 lambda: mod_fs.read_text_file(str(link)),
                 lambda: mod_fs.fs_checksum(str(link)),
                 lambda: mod_fs.fs_copy(str(link), str(out / "c.txt")),
                 lambda: mod_fs.fs_archive_create([str(link)], str(out / "a.zip")),
                 lambda: mod_fs.fs_move(str(link), str(out / "m.txt")) if kind == "prod-env"
                 else mod_fs.fs_checksum(str(link)),
                 lambda: mod_fs.binary_download_chunk(str(link)),
                 lambda: bt.binary_download_chunk(str(link)),
                 lambda: bt.file_info(str(link)),
                 lambda: _approved(lambda a: mod_net.ssh_upload("h", str(link), "/tmp/x", approval_id=a))):
        _refused(call)
    if name.endswith(".csv"):
        _refused(lambda: v1.h3_evidence_freeze([str(link)]))
    assert env.scp == [] and list(out.iterdir()) == []

    found = mod_fs.fs_search(str(plain), contains=MARK)
    assert name not in json.dumps(found) and found["skipped"] == 1, found
    copied = _ok(mod_fs.fs_copy(str(plain), str(out / "tree")))
    assert _tree(out / "tree") == {} and copied["skipped"] == 1, copied
    zipped = _ok(mod_fs.fs_archive_create([str(plain)], str(out / "t.zip")))
    with zipfile.ZipFile(out / "t.zip") as zf:
        assert not any(MARK.encode() in zf.read(n) for n in zf.namelist())
    assert zipped["skipped"] == 1, zipped


# "prod.env" is refused for reading only (the direct name may be written), so it is not an overwrite case.
@pytest.mark.parametrize("kind", [k for k in KINDS if k != "prod-env"])
def test_d_a_hard_link_to_a_protected_file_cannot_be_overwritten(env, kind):
    target = _protected_target(env, kind)
    link = env.work / "innocent.txt"
    os.link(target, link)
    other = _write(env.work / "other.txt", "OVERWRITE\n")
    data = b"OVERWRITE"
    for call in (lambda: v1.write_text_file(str(link), "OVERWRITE", overwrite=True),
                 lambda: v1.replace_text(str(link), MARK, "OVERWRITE"),
                 lambda: _approved(lambda a: mod_fs.write_text_file(str(link), "OVERWRITE", overwrite=True,
                                                                    approval_id=a)),
                 lambda: _approved(lambda a: mod_fs.replace_text(str(link), MARK, "OVERWRITE", approval_id=a)),
                 lambda: _approved(lambda a: mod_fs.fs_copy(str(other), str(link), overwrite=True, approval_id=a)),
                 lambda: _approved(lambda a: mod_fs.fs_move(str(other), str(link), overwrite=True, approval_id=a)),
                 lambda: bt.binary_upload_begin(str(link), len(data), hashlib.sha256(data).hexdigest())):
        _refused(call)
        assert target.read_text(encoding="utf-8") == f"{MARK}\n"
        assert link.read_text(encoding="utf-8") == f"{MARK}\n" and os.path.samefile(link, target)
    assert other.read_text(encoding="utf-8") == "OVERWRITE\n"


def test_d_prod_env_by_its_own_name_is_writable_so_its_link_is_no_overwrite_case(env):
    target = _protected_target(env, "prod-env")
    v1.write_text_file(str(target), "changed", overwrite=True)
    assert target.read_text(encoding="utf-8") == "changed"


def test_d_a_hard_link_between_ordinary_files_works(env):
    first = _write(env.work / "first.txt", "alpha\n")
    second = env.work / "second.txt"
    os.link(first, second)
    out = env.work / "out"
    out.mkdir()
    assert "alpha" in json.dumps(v1.read_text_file(str(second)))
    assert "alpha" in json.dumps(mod_fs.read_text_file(str(second)))
    digest = hashlib.sha256(b"alpha\n").hexdigest()
    assert digest in json.dumps(mod_fs.fs_checksum(str(second)))
    assert bt.file_info(str(second))["sha256"] == digest
    assert base64.b64decode(mod_fs.binary_download_chunk(str(second))["data_base64"]) == b"alpha\n"
    assert "second.txt" in json.dumps(mod_fs.fs_search(str(env.work), contains="alpha"))
    _ok(mod_fs.fs_copy(str(second), str(out / "copy.txt")))
    assert (out / "copy.txt").read_bytes() == b"alpha\n"
    v1.replace_text(str(second), "alpha", "beta")
    assert first.read_text(encoding="utf-8") == "beta\n"
    v1.write_text_file(str(second), "gamma", overwrite=True)
    assert first.read_text(encoding="utf-8") == "gamma"
    _ok(_approved(lambda a: mod_fs.replace_text(str(second), "gamma", "delta", approval_id=a)))
    assert first.read_text(encoding="utf-8") == "delta"


# --------------------------------------------------------------------------- E: extension download

def test_e_extension_download_honours_expected_sha256_on_later_chunks(env):
    data = bytes(range(256)) * 40
    path = env.work / "d.bin"
    path.write_bytes(data)
    first = mod_fs.binary_download_chunk(str(path), 0, 4096)
    assert first["sha256"] == hashlib.sha256(data).hexdigest()
    later = _ok(mod_fs.binary_download_chunk(str(path), 4096, 4096, expected_sha256=first["sha256"]))
    assert base64.b64decode(later["data_base64"]) == data[4096:8192]
    path.write_bytes(data[::-1])
    _refused(lambda: mod_fs.binary_download_chunk(str(path), 8192, 4096, expected_sha256=first["sha256"]))
