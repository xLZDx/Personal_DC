"""PDC-PROD-01 round 3, native (v2) part.

C. approval-free ``git add`` / ``git commit`` in the native command tools may not stage or commit a protected
   file; ordinary staging and committing keep working.
E. binary download: a writer that changes a block between hashing and reading and puts it back cannot get
   chunk bytes accepted that do not match the reported sha256.
"""
from __future__ import annotations

import base64
import contextlib
import ctypes
import hashlib
import msvcrt
import subprocess
from ctypes import wintypes
from pathlib import Path

import pytest
from personal_dc.policy import PolicyError

from dc_v2 import binary_transfer as bt
from dc_v2.winops import command_tools as ct
from dc_v2.winops import process_tools as pt

MARK = "SECRETMARK-7f3a"


# --------------------------------------------------------------------------- C: native git

def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, timeout=60)
    return done.stdout.decode("utf-8")


def _write(path: Path, text: str = "content\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


@pytest.fixture(params=["auto-trusted", "approvals-waived"])
def mode(request, native_overlay):
    if request.param == "approvals-waived":                  # the shipped defaults
        native_overlay(launch_requires_approval=False, git_auto_trust=False)
    return request.param


@pytest.fixture()
def repo(work):
    r = work / "r"
    r.mkdir()
    _git(r, "init", "-q", "-b", "main")
    for key, value in (("user.name", "t"), ("user.email", "t@example.invalid"), ("core.autocrlf", "false"),
                       ("core.excludesFile", str(work / "no-excludes"))):
        _git(r, "config", key, value)
    _write(r / "base.txt", "base\n")
    _write(r / ".env", "old\n")
    _write(r / "sub" / "keep.txt", "keep\n")
    _git(r, "add", "-f", "base.txt", ".env", "sub/keep.txt")
    _git(r, "commit", "-q", "-m", "init")
    return r


def _commit_all(mode: str) -> list[str]:
    """With approvals on, only a separate ``-m`` is in the approval-free form."""
    return ["commit", "-am"] if mode == "approvals-waived" else ["commit", "-a", "-m"]


def _state(repo: Path) -> tuple[str, str]:
    return _git(repo, "rev-parse", "HEAD"), _git(repo, "ls-files", "--stage", "-z")


def _run(repo: Path, args: list[str], cwd: Path | None = None) -> dict:
    return ct.command_execute("", shell="exec", argv=["git.exe", *args], cwd=str(cwd or repo),
                              mode="workspace_write")


def _must_not_stage(repo: Path, args: list[str]) -> None:
    """Refused (or at least held for an approval): neither the index nor HEAD changes."""
    before = _state(repo)
    try:
        result = _run(repo, args)
    except PolicyError:
        pass
    else:
        assert result.get("status") == "APPROVAL_REQUIRED" or result.get("exit_code") != 0, (args, result)
    assert _state(repo) == before, args


UNTRACKED = ["sub/.env", "sub/prod.env", "sub/.claude/settings.json", "sub/id_rsa", "sub/key.pem"]


@pytest.mark.parametrize("args", [["add", "."], ["add", "-A"], ["add", "--all"], ["add", "sub"],
                                  ["add", "--", "sub"]], ids=" ".join)
@pytest.mark.parametrize("protected", UNTRACKED)
def test_c_native_add_refuses_a_folder_with_a_protected_file(mode, repo, protected, args):
    _write(repo / "sub" / "new.txt")
    _write(repo / protected, f"{MARK}\n")
    _must_not_stage(repo, args)


@pytest.mark.parametrize("args", [
    ["add", "-u"], ["add", ".env"], ["commit", "-a", "-m", "x"], ["commit", "-am", "x"],
    ["commit", "--all", "-m", "x"], ["commit", "-m", "x", ".env"], ["commit", "-m", "x", "--", ".env"],
    ["commit", "--message=x", "-a"],
], ids=" ".join)
def test_c_native_git_refuses_a_modified_tracked_secret(mode, repo, args):
    _write(repo / ".env", f"{MARK}\n")
    _write(repo / "base.txt", "changed\n")
    _must_not_stage(repo, args)


@pytest.mark.parametrize("args", [
    ["commit", "-a", "--author", "t <t@example.invalid>", "-m", "x"],
    ["commit", "-a", "--date", "2020-01-01T00:00:00", "-m", "x"],
    ["commit", "--mess", "x", "-a"],
    ["commit", "-mxm", ".env"],
], ids=" ".join)
def test_c_native_commit_option_spellings_do_not_slip_a_secret_through(mode, repo, args):
    _write(repo / ".env", f"{MARK}\n")
    _must_not_stage(repo, args)


def test_c_native_forced_add_of_an_ignored_secret_is_refused(mode, repo):
    _write(repo / ".gitignore", "*.env\n")
    _write(repo / "sub" / "prod.env", f"{MARK}\n")
    _must_not_stage(repo, ["add", "-f", "sub"])


def test_c_native_stage_synonym_is_refused_too(mode, repo):
    _write(repo / "sub" / "prod.env", f"{MARK}\n")
    _must_not_stage(repo, ["stage", "."])


def test_c_native_background_start_refuses_the_same(mode, repo):
    _write(repo / "sub" / "prod.env", f"{MARK}\n")
    before = _state(repo)
    with pytest.raises(PolicyError, match="GIT_STAGE_PROTECTED_PATHS"):
        pt.process_start("git.exe", ["add", "."], cwd=str(repo), mode="workspace_write")
    assert _state(repo) == before


def test_c_native_add_from_a_subfolder_is_checked(mode, repo):
    _write(repo / "sub" / "prod.env", f"{MARK}\n")
    before = _state(repo)
    with pytest.raises(PolicyError, match="GIT_STAGE_PROTECTED_PATHS"):
        _run(repo, ["add", "."], cwd=repo / "sub")
    assert _state(repo) == before


def test_c_native_ordinary_add_and_commit_still_work(mode, repo):
    _write(repo / "sub" / "документ it's.txt")
    (repo / "base.txt").unlink()
    _write(repo / ".gitignore", "local.env\n")
    _write(repo / "local.env", f"{MARK}\n")                  # ignored: nothing would stage it
    added = _run(repo, ["add", "."])
    assert added.get("exit_code") == 0, added
    staged = _git(repo, "diff", "--cached", "--name-only", "-z").split("\0")
    assert sorted(filter(None, staged)) == [".gitignore", "base.txt", "sub/документ it's.txt"]
    done = _run(repo, ["commit", "-m", "ordinary"])
    assert done.get("exit_code") == 0, done
    _write(repo / "sub" / "keep.txt", "changed\n")
    done = _run(repo, [*_commit_all(mode), "again"])
    assert done.get("exit_code") == 0, done
    assert _git(repo, "log", "-1", "--format=%s").strip() == "again"


@pytest.mark.parametrize("args", [
    ["commit", "-a", "--author", "A <a@b.c>", "-m", "x"],
    ["commit", "-mform", ".env"],
    ["commit", "-mm", "-a"],
    ["commit", "-m", "x", "--pathspec-from-file=list.txt"],
    ["stage", ".env"],
], ids=" ".join)
def test_c_native_listed_spellings_never_stage_a_protected_file(mode, repo, args):
    _write(repo / ".env", f"{MARK}\n")
    _write(repo / "list.txt", ".env\n")
    _must_not_stage(repo, args)


def test_c_native_pathspec_file_named_like_the_probe_option_leaves_the_index_unchanged(mode, repo):
    _write(repo / ".env", f"{MARK}\n")
    _write(repo / "--dry-run", ".env\n")
    _must_not_stage(repo, ["add", "--pathspec-from-file", "--dry-run"])


def test_c_native_removal_of_a_tracked_env_can_be_staged(mode, repo):
    (repo / ".env").unlink()
    result = _run(repo, ["add", ".env"])
    assert result.get("exit_code") == 0, result
    assert _git(repo, "diff", "--cached", "--name-status").split() == ["D", ".env"]


def test_c_native_commit_all_with_a_modified_tracked_agent_document_succeeds(mode, repo):
    _write(repo / ".claude" / "agents" / "x.md", "one\n")
    _git(repo, "add", "-f", ".claude/agents/x.md")
    _git(repo, "commit", "-q", "-m", "agent doc")
    _write(repo / ".claude" / "agents" / "x.md", "two\n")
    result = _run(repo, [*_commit_all(mode), "doc update"])
    assert result.get("exit_code") == 0, result
    assert _git(repo, "show", "HEAD:.claude/agents/x.md") == "two\n"


@pytest.mark.parametrize("args", [["add", "."], ["add", ".claude"], ["add", ".claude/settings.local.json"],
                                  ["commit", "-am", "x"]], ids=" ".join)
def test_c_native_local_agent_settings_stay_unstageable(mode, repo, args):
    _write(repo / ".claude" / "settings.local.json", "{}\n")
    if args[0] == "commit":                                  # commit -a only takes tracked files
        _git(repo, "add", "-f", ".claude/settings.local.json")
        _git(repo, "commit", "-q", "-m", "tracked settings")
        _write(repo / ".claude" / "settings.local.json", f"{MARK}\n")
    _must_not_stage(repo, args)


# --------------------------------------------------------------------------- C: further review round

def _refs(repo: Path) -> str:
    return _git(repo, "for-each-ref") + _git(repo, "symbolic-ref", "HEAD")


@pytest.mark.parametrize("quiet", [[], ["-q"]], ids=["loud", "quiet"])
def test_c_native_message_spelled_like_a_separator_does_not_commit_a_secret(mode, repo, quiet):
    _write(repo / ".env", f"{MARK}\n")
    refs = _refs(repo)
    _must_not_stage(repo, ["commit", *quiet, "-a", "--no-porcelain", "--no-null", "-m", "--", "--no-dry-run"])
    assert _refs(repo) == refs


def test_c_native_pathspec_file_named_like_the_separator_stages_nothing(mode, repo):
    _write(repo / ".env", f"{MARK}\n")
    _write(repo / "--", ".env\n")
    refs = _refs(repo)
    _must_not_stage(repo, ["add", "--pathspec-from-file", "--", "--no-dry-run"])
    assert _refs(repo) == refs
    assert _git(repo, "diff", "--cached", "--name-only") == ""


def test_c_native_commit_dot_does_not_take_an_assume_unchanged_secret(mode, repo):
    _git(repo, "update-index", "--assume-unchanged", ".env")
    _write(repo / ".env", f"{MARK}\n")
    _write(repo / "base.txt", "changed\n")
    refs = _refs(repo)
    _must_not_stage(repo, ["commit", "-m", "x", "."])
    assert _refs(repo) == refs


AGENT_PRIVATE = [".codex/auth.json", ".gemini/oauth_creds.json", ".claude/settings.local.json.bak"]


@pytest.mark.parametrize("spelling", ["dot", "explicit"])
@pytest.mark.parametrize("private", AGENT_PRIVATE)
def test_c_native_agent_credentials_and_settings_copies_are_not_stageable(mode, repo, private, spelling):
    _write(repo / private, f"{MARK}\n")
    _must_not_stage(repo, ["add", "." if spelling == "dot" else private])


@pytest.mark.parametrize("path", [".", ".claude/agents/x.md"])
def test_c_native_agent_documents_are_stageable(mode, repo, path):
    _write(repo / ".claude" / "agents" / "x.md", "doc\n")
    result = _run(repo, ["add", path])
    assert result.get("exit_code") == 0, result
    assert _git(repo, "diff", "--cached", "--name-only").split() == [".claude/agents/x.md"]


# --------------------------------------------------------------------------- E: binary download

SIZE = 900 * 1024
CHUNK = 64 * 1024


def _data() -> bytes:
    return b"".join(hashlib.sha256(i.to_bytes(4, "big")).digest() for i in range(SIZE // 32))


class _SilentWriter:
    """A second open writer whose writes leave the last-write time alone (SetFileTime with all ones)."""

    def __init__(self, path: Path) -> None:
        self.handle = open(path, "r+b", buffering=0)
        keep = wintypes.FILETIME(0xFFFFFFFF, 0xFFFFFFFF)
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.SetFileTime.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        assert k.SetFileTime(msvcrt.get_osfhandle(self.handle.fileno()), None, ctypes.byref(keep),
                             ctypes.byref(keep))

    def write(self, offset: int, data: bytes) -> None:
        self.handle.seek(offset)
        self.handle.write(data)

    def close(self) -> None:
        self.handle.close()


class _Tampered:
    """The reader's handle: after the first full hashing pass the writer changes one range; right after the
    next read that covers it the writer puts the original bytes back."""

    def __init__(self, real, writer: _SilentWriter, at: int, original: bytes, log: list[str]) -> None:
        self.real, self.writer, self.at, self.original, self.log = real, writer, at, original, log

    def read(self, *args):
        start = self.real.tell()
        block = self.real.read(*args)
        if not block and not self.log:
            self.writer.write(self.at, bytes(b ^ 0xFF for b in self.original))
            self.log.append("changed")
        elif self.log == ["changed"] and start <= self.at < start + len(block):
            self.writer.write(self.at, self.original)
            self.log.append("restored")
        return block

    def __getattr__(self, name):
        return getattr(self.real, name)


@pytest.mark.parametrize("offset", [0, 300_000, 1 << 18, SIZE - CHUNK],
                         ids=["first", "middle", "block-edge", "last"])
def test_e_a_change_between_hashing_and_reading_never_yields_foreign_bytes(work, monkeypatch, offset):
    data = _data()
    path = work / "t.bin"
    path.write_bytes(data)
    writer = _SilentWriter(path)
    log: list[str] = []
    real_open = bt._open_for_digest
    at = offset + 100

    @contextlib.contextmanager
    def tampering(p):
        with real_open(p) as (handle, cacheable):
            assert cacheable is False                      # a writer holds the file
            yield _Tampered(handle, writer, at, data[at:at + 16], log), cacheable

    monkeypatch.setattr(bt, "_open_for_digest", tampering)
    try:
        try:
            got = bt.binary_download_chunk(str(path), offset, CHUNK)
        except PolicyError as exc:
            assert "FILE_CHANGED_DURING_TRANSFER" in str(exc)
        else:
            assert got["sha256"] == hashlib.sha256(data).hexdigest()
            assert base64.b64decode(got["data_base64"]) == data[offset:offset + CHUNK]
        assert log and log[0] == "changed", "the writer never got its window"
    finally:
        writer.close()


@pytest.mark.parametrize("writer_open", [False, True], ids=["no-writer", "idle-writer"])
def test_e_a_whole_download_reassembles_to_the_reported_sha256(work, writer_open):
    data = _data()
    path = work / "n.bin"
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    writer = open(path, "r+b") if writer_open else None
    try:
        got, offset, expected = b"", 0, ""
        for _ in range(50):
            chunk = bt.binary_download_chunk(str(path), offset, 100_000, expected_sha256=expected)
            assert chunk["sha256"] == digest and chunk["total_bytes"] == SIZE
            expected = chunk["sha256"]
            got += base64.b64decode(chunk["data_base64"])
            offset = chunk["next_offset"]
            if chunk["eof"]:
                break
        assert chunk["eof"] and got == data
    finally:
        if writer:
            writer.close()


def test_e_an_empty_file_downloads(work):
    path = work / "e.bin"
    path.write_bytes(b"")
    chunk = bt.binary_download_chunk(str(path))
    assert chunk["eof"] and chunk["data_base64"] == "" and chunk["sha256"] == hashlib.sha256(b"").hexdigest()


@pytest.mark.parametrize("writer_open", [False, True], ids=["no-writer", "idle-writer"])
def test_e_expected_sha256_is_honoured_on_a_later_chunk(work, writer_open):
    data = _data()
    path = work / "x.bin"
    path.write_bytes(data)
    first = bt.binary_download_chunk(str(path), 0, CHUNK)
    with pytest.raises(PolicyError, match="FILE_CHANGED_DURING_TRANSFER"):
        bt.binary_download_chunk(str(path), CHUNK, CHUNK, expected_sha256="0" * 64)
    path.write_bytes(data[:CHUNK] + bytes(len(data) - CHUNK))
    writer = open(path, "r+b") if writer_open else None
    try:
        with pytest.raises(PolicyError, match="FILE_CHANGED_DURING_TRANSFER"):
            bt.binary_download_chunk(str(path), CHUNK, CHUNK, expected_sha256=first["sha256"])
    finally:
        if writer:
            writer.close()
