"""PDC-PROD-01 acceptance tests for the criteria the other new test files do not cover.

Expected values are literals taken from the acceptance criteria (30 sources, 1 GiB, 256 MiB reserve,
C: and D:) or computed independently with hashlib. All state lives below ``tmp_path`` (see conftest).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import types
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from dc_v2 import binary_transfer as bt
from dc_v2.winops.common import safe_path
from personal_dc import policy as policy_module
from personal_dc import server
from personal_dc.policy import Policy, PolicyError

REPO = Path(__file__).resolve().parent.parent
MIB = 1024 * 1024
GIB = 1024 * MIB
RESERVE = 256 * MIB
Usage = namedtuple("Usage", "total used free")
C_TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp"      # captured before any test redirects LOCALAPPDATA


@pytest.fixture()
def cdir():
    """A private scratch folder on drive C: (the only real C: location these tests write to)."""
    path = Path(tempfile.mkdtemp(prefix="pdc-s9-c-", dir=C_TEMP)).resolve()
    assert path.drive.casefold() == "c:"
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture()
def shipped_policy(tmp_path):
    """The checkout's real config/policy.json, installed in the private gateway home."""
    target = tmp_path / "home" / "config" / "policy.json"
    shutil.copyfile(REPO / "config" / "policy.json", target)
    return tmp_path / "home"


@pytest.fixture()
def h3(tmp_path, monkeypatch, isolated_state, shipped_policy):
    """Real policy, real DPAPI-protected keys, private state."""
    monkeypatch.setattr(server, "_H3_STATE", isolated_state / "h3")
    _set_issue_flag(shipped_policy, True)      # the owner's opt-in; issue is disabled by default
    sources = tmp_path / "work" / "sources"
    sources.mkdir()
    paths = []
    for index in range(30):
        path = sources / f"s{index:02d}.csv"
        path.write_bytes(f"id,amount\nINV-{index:02d},{index}\n".encode())
        paths.append(path)
    return paths


_ABSENT = object()


def _set_issue_flag(home: Path, value) -> None:
    """Rewrite the PRIVATE copy of policy.json; the checkout's own file is never touched."""
    target = home / "config" / "policy.json"
    cfg = json.loads(target.read_text(encoding="utf-8"))
    cfg.pop("h3_receipt_issue_enabled", None)
    if value is not _ABSENT:
        cfg["h3_receipt_issue_enabled"] = value
    target.write_text(json.dumps(cfg), encoding="utf-8")


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _freeze(paths):
    return server.h3_evidence_freeze([str(p) for p in paths])


def _runs(paths):
    return [[_digest(p), f"run-{i:02d}"] for i, p in enumerate(paths)]


def _receipts(state: Path):
    return list((state / "h3" / "receipts").glob("*"))


# --------------------------------------------------------------------------- criterion 2: freeze and read

def test_freeze_refuses_31_sources_and_writes_nothing(h3, isolated_state):
    extra = h3[0].with_name("extra.csv")
    extra.write_bytes(b"extra")
    with pytest.raises(ValueError, match="H3_REQUIRES_EXACTLY_30_UNIQUE_SOURCES"):
        _freeze([*h3, extra])
    assert not list((isolated_state / "h3").glob("*.json"))


@pytest.mark.parametrize("name,content,error", [
    ("bad.txt", b"text", "UNSUPPORTED_H3_SOURCE_FILE"),
    ("bad.docx", b"doc", "UNSUPPORTED_H3_SOURCE_FILE"),
    ("empty.csv", b"", "H3_SOURCE_SIZE_OUT_OF_RANGE"),
])
def test_freeze_refuses_unsupported_or_empty_source(h3, isolated_state, name, content, error):
    bad = h3[0].with_name(name)
    bad.write_bytes(content)
    with pytest.raises(ValueError, match=error):
        _freeze([*h3[:29], bad])
    assert not list((isolated_state / "h3").glob("*.json"))


def test_freeze_refuses_identical_content_under_two_names(h3):
    twin = h3[0].with_name("twin.csv")
    twin.write_bytes(h3[0].read_bytes())
    with pytest.raises(ValueError, match="H3_DUPLICATE_SOURCE"):
        _freeze([*h3[:29], twin])


def test_csv_read_refuses_unfrozen_file_and_pdf_reader_refuses_csv(h3):
    frozen = _freeze(h3)
    outsider = h3[0].with_name("outsider.csv")
    outsider.write_bytes(b"not,frozen\n")
    with pytest.raises(ValueError, match="SOURCE_NOT_IN_H3_RUN"):
        server.h3_csv_read(frozen["run_id"], _digest(outsider))
    with pytest.raises(ValueError, match="SOURCE_IS_NOT_PDF"):
        server.h3_pdf_read(frozen["run_id"], _digest(h3[0]))


def test_csv_reader_refuses_a_frozen_non_csv_source(h3):
    image = h3[0].with_name("scan.png")
    image.write_bytes(b"png-bytes")
    frozen = _freeze([*h3[:29], image])
    with pytest.raises(ValueError, match="SOURCE_IS_NOT_CSV"):
        server.h3_csv_read(frozen["run_id"], _digest(image))


def test_encrypted_pdf_is_refused_by_the_isolated_parser(h3):
    from pypdf import PdfWriter

    secret = h3[0].with_name("locked.pdf")
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    writer.encrypt("pw", algorithm="RC4-128")
    with secret.open("wb") as stream:
        writer.write(stream)
    frozen = _freeze([*h3[:29], secret])
    with pytest.raises(RuntimeError, match="PDF_PARSER_FAILED"):
        server.h3_pdf_read(frozen["run_id"], _digest(secret))


# --------------------------------------------------------------------------- criterion 2: receipt

@pytest.mark.parametrize("decision", ["accepted", "ACCEPTED ", "", "REJECTED", "MODIFY"])
def test_receipt_is_only_issued_for_exactly_accepted(h3, isolated_state, decision):
    frozen = _freeze(h3)
    with pytest.raises(ValueError, match="H3_RECEIPT_REQUIRES_ACCEPTED_REVIEW"):
        server.h3_receipt_issue(frozen["run_id"], _runs(h3), "a" * 64, decision)
    assert _receipts(isolated_state) == []


@pytest.mark.parametrize("mutate", [
    lambda r: r[:29],
    lambda r: [*r[:29], ["f" * 64, "run-x"]],
    lambda r: [*r[:29], [r[0][0], "run-x"]],
    lambda r: [*r[:29], [r[29][0], ""]],
], ids=["29-pairs", "foreign-hash", "duplicate-hash", "empty-lane-run"])
def test_receipt_refuses_source_runs_that_do_not_cover_the_frozen_set(h3, isolated_state, mutate):
    frozen = _freeze(h3)
    with pytest.raises(ValueError, match="H3_SOURCE_RUN_PAIRS_INVALID"):
        server.h3_receipt_issue(frozen["run_id"], mutate(_runs(h3)), "a" * 64, "ACCEPTED")
    assert _receipts(isolated_state) == []


@pytest.mark.parametrize("change", ["modified", "removed"])
def test_receipt_refused_when_the_last_frozen_file_changed(h3, isolated_state, change):
    frozen = _freeze(h3)
    runs = _runs(h3)
    if change == "modified":
        h3[29].write_bytes(b"id,amount\nINV-29,9999\n")
        expected = (ValueError, "FROZEN_SOURCE_HASH_MISMATCH")
    else:
        h3[29].rename(h3[29].with_name("moved.csv"))
        expected = (ValueError, "UNSUPPORTED_H3_SOURCE_FILE")
    with pytest.raises(expected[0], match=expected[1]):
        server.h3_receipt_issue(frozen["run_id"], runs, "a" * 64, "ACCEPTED")
    assert _receipts(isolated_state) == []


def test_receipt_verifies_with_real_protected_key_and_tampered_receipt_is_refused(h3, isolated_state):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    frozen = _freeze(h3)
    receipt = server.h3_receipt_issue(frozen["run_id"], _runs(h3), "a" * 64, "ACCEPTED")
    public = server.h3_receipt_signer_public_key()
    body = {k: v for k, v in receipt.items() if k != "signature_ed25519_base64"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")
    Ed25519PublicKey.from_public_bytes(base64.b64decode(public["public_key_base64"])).verify(
        base64.b64decode(receipt["signature_ed25519_base64"]), canonical)
    assert body["review_decision"] == "ACCEPTED"
    assert body["evidence_sha256"] == "a" * 64
    key_file = isolated_state / "secrets" / "h3-gpt-reviewer-ed25519.dpapi"
    assert len(key_file.read_bytes()) > 32      # a DPAPI blob, not the raw 32-byte private key

    stored = _receipts(isolated_state)[0]
    forged = json.loads(stored.read_bytes())
    forged["issued_at"] = "2001-01-01T00:00:00Z"
    stored.write_text(json.dumps(forged), encoding="ascii")
    with pytest.raises(ValueError, match="H3_RECEIPT_RECOVERY_FAILED"):
        server.h3_receipt_issue(frozen["run_id"], _runs(h3), "a" * 64, "ACCEPTED")


def test_concurrent_identical_issues_return_one_receipt(h3, isolated_state):
    frozen = _freeze(h3)
    runs = _runs(h3)
    server.h3_receipt_signer_public_key()
    start = threading.Barrier(4)

    def issue(_):
        start.wait(timeout=10)
        return server.h3_receipt_issue(frozen["run_id"], runs, "b" * 64, "ACCEPTED")

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(issue, range(4)))
    assert all(item == results[0] for item in results)
    assert len(_receipts(isolated_state)) == 1


# --------------------------------------------------------------------------- criterion 3

def _free(monkeypatch, value):
    monkeypatch.setattr(bt.shutil, "disk_usage", lambda _p: Usage(10 * GIB, 0, value))


def test_begin_boundary_counts_the_destination_copy_on_a_shared_volume(work, monkeypatch):
    need = RESERVE + 1000 + 1000        # reserve + staged bytes + the copy beside the destination
    _free(monkeypatch, need - 1)
    with pytest.raises(PolicyError, match="INSUFFICIENT_STAGING_SPACE"):
        bt.binary_upload_begin(str(work / "a.zip"), 1000, "0" * 64)
    _free(monkeypatch, need)
    assert bt.binary_upload_begin(str(work / "a.zip"), 1000, "0" * 64)["upload_id"]


def test_begin_counts_pending_bytes_and_the_largest_open_copy(work, monkeypatch):
    _free(monkeypatch, 5 * GIB)
    bt.binary_upload_begin(str(work / "big.zip"), 5000, "0" * 64)
    need = RESERVE + 5000 + 1000 + max(5000, 1000)      # reserve + pending + new + largest copy
    _free(monkeypatch, need - 1)
    with pytest.raises(PolicyError, match="INSUFFICIENT_STAGING_SPACE"):
        bt.binary_upload_begin(str(work / "small.zip"), 1000, "0" * 64)
    _free(monkeypatch, need)
    assert bt.binary_upload_begin(str(work / "small.zip"), 1000, "0" * 64)["upload_id"]


def test_begin_does_not_count_a_copy_for_a_destination_on_another_volume(cdir, set_policy, monkeypatch):
    if os.stat(cdir).st_dev == os.stat(os.environ["PDC_V2_STATE_DIR"]).st_dev:
        pytest.skip("NOT_RUN: TEMP is on C:, no second volume for the destination")
    set_policy(cdir)
    _free(monkeypatch, RESERVE + 1000 - 1)
    with pytest.raises(PolicyError, match="INSUFFICIENT_STAGING_SPACE"):
        bt.binary_upload_begin(str(cdir / "a.zip"), 1000, "0" * 64)
    _free(monkeypatch, RESERVE + 1000)
    assert bt.binary_upload_begin(str(cdir / "a.zip"), 1000, "0" * 64)["upload_id"]
    assert list(cdir.iterdir()) == []


def test_upload_metadata_error_names_the_broken_upload(work):
    uid = bt.binary_upload_begin(str(work / "a.zip"), 10, "0" * 64)["upload_id"]
    meta, _part = bt._paths(uid)
    meta.write_text("{broken", encoding="utf-8")
    with pytest.raises(PolicyError, match="UPLOAD_METADATA_INVALID:" + uid):
        bt.binary_upload_begin(str(work / "b.zip"), 10, "0" * 64)
    bt.binary_upload_abort(uid)                         # the named id is enough to recover
    assert bt.binary_upload_begin(str(work / "b.zip"), 10, "0" * 64)["upload_id"]


def test_chunk_and_finish_boundaries_are_exactly_the_256_mib_reserve(work, monkeypatch):
    data = b"x" * 1000
    dest = work / "b.zip"
    uid = bt.binary_upload_begin(str(dest), 1000, hashlib.sha256(data).hexdigest())["upload_id"]
    encoded = base64.b64encode(data).decode()
    _free(monkeypatch, RESERVE + 999)
    with pytest.raises(PolicyError, match="INSUFFICIENT_STAGING_SPACE"):
        bt.binary_upload_chunk(uid, 0, encoded)
    _free(monkeypatch, RESERVE + 1000)
    assert bt.binary_upload_chunk(uid, 0, encoded)["received_bytes"] == 1000
    _free(monkeypatch, RESERVE + 999)
    with pytest.raises(PolicyError, match="INSUFFICIENT_DESTINATION_SPACE"):
        bt.binary_upload_finish(uid)
    assert not dest.exists()
    _free(monkeypatch, RESERVE + 1000)
    assert bt.binary_upload_finish(uid)["bytes"] == 1000
    assert dest.read_bytes() == data


def _sparse(path: Path, size: int) -> None:
    path.write_bytes(b"")
    subprocess.run(["fsutil", "sparse", "setflag", str(path)], check=True, capture_output=True)
    with path.open("r+b") as stream:
        stream.truncate(size)


def test_download_serves_a_file_above_the_old_100_mib_limit(work):
    path = work / "mid.bin"
    _sparse(path, 100 * MIB + 1)
    out = bt.binary_download_chunk(str(path), offset=100 * MIB, length=16)
    assert out["total_bytes"] == 100 * MIB + 1
    assert base64.b64decode(out["data_base64"]) == b"\0"
    assert out["eof"] is True


def test_download_limit_is_exactly_1_gib(work):
    path = work / "big.bin"
    _sparse(path, GIB)
    expected = hashlib.sha256()
    for _ in range(1024):
        expected.update(bytes(MIB))
    out = bt.binary_download_chunk(str(path), offset=GIB - 4, length=16)
    assert out["sha256"] == expected.hexdigest()
    assert out["eof"] is True
    over = work / "over.bin"
    _sparse(over, GIB + 1)
    with pytest.raises(PolicyError, match="FILE_TOO_LARGE_FOR_DOWNLOAD"):
        bt.binary_download_chunk(str(over))


# --------------------------------------------------------------------------- criterion 4

@pytest.mark.parametrize("raw", [
    "C:\\Users\\Public\\pdc-probe.txt", "C:\\pdc-probe\\a.txt", "D:\\pdc-probe.txt",
    "D:\\anything\\deep\\a.txt",
])
def test_shipped_policy_accepts_c_and_d(shipped_policy, raw):
    assert str(Policy().resolve_path(raw)).casefold() == raw.casefold()
    assert str(Policy().resolve_path(raw, write=True)).casefold() == raw.casefold()


@pytest.mark.parametrize("raw", ["Q:\\a.txt", "\\\\server\\share\\a.txt"])
def test_shipped_policy_refuses_other_drives_and_unc(shipped_policy, raw):
    with pytest.raises(PolicyError):
        Policy().resolve_path(raw)


@pytest.mark.parametrize("drive", ["C:\\", "D:\\"])
@pytest.mark.parametrize("name", [
    ".env", ".env.local", "id_rsa", "id_ed25519", "credentials", "credentials.json", "secrets.json",
    ".credentials.json", ".claude.json", "hosts.yml", "HOSTS.YML", ".npmrc", "server.pem", "k.dpapi",
])
def test_protected_names_stay_refused(shipped_policy, drive, name):
    with pytest.raises(PolicyError, match="Protected file|Credential material"):
        Policy().resolve_path(drive + "pdc-probe\\" + name)


@pytest.mark.parametrize("drive", ["C:\\", "D:\\"])
@pytest.mark.parametrize("component", [".git", ".ssh", ".aws", ".azure", ".gnupg", ".SSH"])
def test_protected_components_stay_refused(shipped_policy, drive, component):
    with pytest.raises(PolicyError, match="Protected path component"):
        Policy().resolve_path(f"{drive}pdc-probe\\{component}\\file.txt")


@pytest.mark.parametrize("relative", ["config\\policy.json", "config\\new.json", "logs\\audit.jsonl",
                                      "CONFIG\\Policy.json", "x\\..\\config\\policy.json"])
def test_gateway_control_paths_refuse_writes(shipped_policy, relative):
    target = str(shipped_policy) + "\\" + relative
    with pytest.raises(PolicyError, match="GATEWAY_CONTROL_PATH_PROTECTED"):
        Policy().resolve_path(target, write=True)


@pytest.mark.parametrize("relative", ["h3", "h3\\run.json", "H3\\receipts\\r.json", "x\\..\\h3\\run.json"])
@pytest.mark.parametrize("write", [False, True])
def test_h3_state_is_refused_for_read_and_write(shipped_policy, isolated_state, relative, write):
    with pytest.raises(PolicyError, match="PERSONAL_DC_INTERNAL_STATE_PROTECTED"):
        Policy().resolve_path(str(isolated_state) + "\\" + relative, write=write)


def test_h3_state_default_location_is_refused(shipped_policy, monkeypatch, tmp_path):
    monkeypatch.delenv("PDC_V2_STATE_DIR")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    with pytest.raises(PolicyError, match="PERSONAL_DC_INTERNAL_STATE_PROTECTED"):
        Policy().resolve_path(tmp_path / "local" / "Personal_DC_V2" / "h3" / "run.json")


def test_h3_state_is_refused_through_tools_junction_and_hidden_in_listing(
        shipped_policy, isolated_state, work, make_junction):
    (isolated_state / "h3").mkdir()
    manifest = isolated_state / "h3" / "run.json"
    manifest.write_text("{}", encoding="utf-8")
    link = work / "alias"
    make_junction(link, isolated_state / "h3")
    for target in (manifest, link / "run.json"):
        with pytest.raises(PolicyError):
            server.read_text_file(str(target))
        with pytest.raises(PolicyError):
            server.write_text_file(str(target), "forged", overwrite=True)
        with pytest.raises(PolicyError):
            safe_path(target)
    assert manifest.read_text(encoding="utf-8") == "{}"
    with pytest.raises(PolicyError, match="SENSITIVE_LOCATION_READ_REFUSED"):
        server.list_directory(str(isolated_state))


@pytest.mark.parametrize("relative", ["config\\native.json", "approvals\\req-x.grant.json"])
def test_v1_write_tool_cannot_change_gateway_v2_control_files(shipped_policy, isolated_state, relative):
    """native.json widens the gateway's own limits and approvals are its grants: both are control paths.

    Before C:/D: became allowed roots the real state folder was unreachable for the v1 file tools.
    """
    target = isolated_state / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('{"original": true}', encoding="utf-8")
    with pytest.raises(PermissionError):
        server.write_text_file(str(target), '{"launch_requires_approval": false}', overwrite=True)
    assert target.read_text(encoding="utf-8") == '{"original": true}'


# --------------------------------------------------------------------------- criterion 5: protected write locations

PROTECTED = ["v2_override", "v2_default", "v1_appdata", "ext_state", "ext_override", "claude", "ssh",
             "ext_runtime", "home_config", "home_logs"]


@pytest.fixture()
def locations(tmp_path, monkeypatch, isolated_state, shipped_policy):
    """Every protected folder, redirected below tmp_path so a broken refusal cannot touch a real one."""
    from personal_dc import policy as policy_module

    local, user = tmp_path / "local", tmp_path / "user"
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setenv("USERPROFILE", str(user))
    monkeypatch.setenv("PDC_EXT_STATE_DIR", str(tmp_path / "ext_override_state"))
    monkeypatch.setattr(policy_module, "EXTENSION_RUNTIME", tmp_path / "Personal_DC_Ext_runtime")
    assert Path.home() == user
    (shipped_policy / "config" / "projects.json").write_text('{"projects": {}}', encoding="utf-8")
    folders = {
        "v2_override": isolated_state, "v2_default": local / "Personal_DC_V2",
        "v1_appdata": local / "Personal_DC", "ext_state": local / "Personal_DC_Ext",
        "ext_override": tmp_path / "ext_override_state", "claude": user / ".claude", "ssh": user / ".ssh",
        "ext_runtime": tmp_path / "Personal_DC_Ext_runtime",
        "home_config": shipped_policy / "config", "home_logs": shipped_policy / "logs",
    }
    for folder in folders.values():
        (folder / "inner").mkdir(parents=True, exist_ok=True)
        (folder / "inner" / "keep.txt").write_text("original", encoding="utf-8")
    return folders


def _short_name(path: Path) -> str | None:
    import ctypes

    buffer = ctypes.create_unicode_buffer(1024)
    if not ctypes.windll.kernel32.GetShortPathNameW(str(path), buffer, 1024):
        return None
    return buffer.value if buffer.value.casefold() != str(path).casefold() else None


def _variant(kind, folder: Path, work: Path, make_junction, monkeypatch) -> str:
    if kind == "direct":
        return str(folder / "inner")
    if kind == "upper":
        return str(folder / "inner").upper()
    if kind == "dotdot":
        return str(folder) + "\\nowhere\\..\\inner"
    if kind == "relative":
        monkeypatch.chdir(folder)
        return "inner"
    if kind == "junction":
        link = work / "alias"
        make_junction(link, folder)
        return str(link / "inner")
    short = _short_name(folder / "inner")
    if short is None:
        pytest.skip("NOT_RUN: the volume gives no distinct 8.3 name")
    return short


@pytest.mark.parametrize("kind", ["direct", "upper", "dotdot", "relative", "junction", "short83"])
@pytest.mark.parametrize("name", PROTECTED)
def test_every_v1_write_tool_refuses_every_protected_location(
        locations, work, make_junction, monkeypatch, name, kind):
    real = locations[name] / "inner"
    base = _variant(kind, locations[name], work, make_junction, monkeypatch)
    keep, new = base + "\\keep.txt", base + "\\new.txt"
    attempts = {
        "overwrite": lambda: server.write_text_file(keep, "forged", overwrite=True),
        "create": lambda: server.write_text_file(new, "forged"),
        "replace": lambda: server.replace_text(keep, "original", "forged"),
        "mkdir": lambda: server.create_directory(base + "\\newdir"),
        "upload": lambda: bt.binary_upload_begin(new, 3, hashlib.sha256(b"abc").hexdigest()),
        "safe_path": lambda: safe_path(new, write=True),
    }
    for label, attempt in attempts.items():
        with pytest.raises(PolicyError):
            attempt()
            pytest.fail(label + " was accepted")
    assert (real / "keep.txt").read_text(encoding="utf-8") == "original"
    assert sorted(p.name for p in real.iterdir()) == ["keep.txt"]


@pytest.mark.parametrize("name", PROTECTED)
def test_ssh_download_never_starts_scp_towards_a_protected_location(locations, monkeypatch, name):
    started = []
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: started.append(a))
    folder = locations[name]
    calls = [
        ("r/new.txt", folder / "inner" / "new.txt", False),
        ("r/keep.txt", folder / "inner" / "keep.txt", True),
        ("r/new.txt", folder / "inner", True),                 # folder destination
        ("r/" + folder.name, folder.parent, True),             # remote name lands on the protected folder
    ]
    for remote, local, overwrite in calls:
        with pytest.raises(PolicyError):
            server.ssh_download("any", remote, str(local), overwrite=overwrite)
    assert started == []


@pytest.mark.parametrize("name", PROTECTED)
def test_project_tools_that_change_a_project_refuse_a_protected_folder(locations, monkeypatch, name):
    started = []
    monkeypatch.setattr(server, "run", lambda *a, **k: started.append(a))
    project = str(locations[name] / "inner")
    for attempt in (lambda: server.git_create_branch(project, "b"),
                    lambda: server.git_commit(project, "m"),
                    lambda: server.run_project_tests(project, "npm_test"),
                    lambda: server.git_stage_paths(project, ["keep.txt"])):
        with pytest.raises(PolicyError):
            attempt()
    assert started == []


@pytest.mark.parametrize("name", PROTECTED)
def test_upload_finish_rechecks_a_destination_redirected_after_begin(locations, work, make_junction, name):
    later = work / "later"
    uid = bt.binary_upload_begin(str(later / "new.txt"), 3, hashlib.sha256(b"abc").hexdigest())["upload_id"]
    bt.binary_upload_chunk(uid, 0, base64.b64encode(b"abc").decode())
    make_junction(later, locations[name] / "inner")
    with pytest.raises(PolicyError):
        bt.binary_upload_finish(uid)
    assert not (locations[name] / "inner" / "new.txt").exists()


@pytest.mark.parametrize("sibling", [
    "local\\Personal_DC_V2x", "local\\Personal_DC_Extra", "local\\Other", "user\\.claude-notes",
    "user\\Documents", "Personal_DC_Ext_runtime_old", "home\\configs", "plain",
])
def test_neighbouring_paths_stay_writable(locations, tmp_path, sibling):
    target = tmp_path / sibling / "a.txt"
    server.write_text_file(str(target), "ok")
    assert target.read_text(encoding="utf-8") == "ok"
    assert safe_path(target, write=True) == target.resolve()


@pytest.mark.parametrize("raw", [
    "D:\\Personal_DC_Ext_runtime\\pdc_ext\\server.py", "d:\\PERSONAL_DC_EXT_RUNTIME\\new.txt",
    "D:\\x\\..\\Personal_DC_Ext_runtime",
])
def test_real_deployed_runtime_path_is_refused_by_resolution(shipped_policy, raw):
    with pytest.raises(PolicyError, match="PROTECTED_LOCATION"):
        Policy().resolve_path(raw, write=True)


@pytest.mark.parametrize("name", ["v2_override", "v1_appdata", "claude"])
def test_v2_safe_path_still_refuses_reads_of_its_private_locations(locations, name):
    with pytest.raises(PolicyError, match="PROTECTED_LOCATION"):
        safe_path(locations[name] / "inner" / "keep.txt")


@pytest.mark.parametrize("name", ["ext_runtime", "home_config", "home_logs"])
def test_v1_reads_of_write_protected_locations_still_work(locations, name):
    assert server.read_text_file(str(locations[name] / "inner" / "keep.txt"))["content"] == "original"


# --------------------------------------------------------------------------- Windows folder, default H3, production home

@pytest.mark.parametrize("raw", [
    "C:\\Windows\\win.ini", "c:\\WINDOWS\\WIN.INI", "C:\\Users\\..\\Windows\\pdc-probe-new.txt", "C:\\Windows",
])
def test_real_windows_folder_resolves_for_read_and_is_refused_for_v1_write(shipped_policy, raw):
    assert str(Policy().resolve_path(raw)).casefold().startswith("c:\\windows")
    with pytest.raises(PolicyError, match="PROTECTED_WINDOWS_LOCATION"):
        Policy().resolve_path(raw, write=True)          # resolve only: nothing is written


def test_v1_write_tools_refuse_the_system_root_while_reads_work(
        shipped_policy, work, tmp_path, monkeypatch, make_junction):
    """SystemRoot is redirected below tmp_path, so a broken refusal cannot touch the real Windows folder."""
    system = tmp_path / "fake_windows"
    system.mkdir()
    keep = system / "keep.txt"
    keep.write_text("original", encoding="utf-8")
    link = work / "winalias"
    make_junction(link, system)                         # before SystemRoot moves: cmd.exe needs the real one
    monkeypatch.setenv("SystemRoot", str(system))
    for base in (str(system), str(system).upper(), str(link)):
        assert server.read_text_file(base + "\\keep.txt")["content"] == "original"
        for attempt in (
                lambda: server.write_text_file(base + "\\keep.txt", "forged", overwrite=True),
                lambda: server.write_text_file(base + "\\new.txt", "forged"),
                lambda: server.replace_text(base + "\\keep.txt", "original", "forged"),
                lambda: server.create_directory(base + "\\newdir"),
                lambda: bt.binary_upload_begin(base + "\\new.txt", 3, hashlib.sha256(b"abc").hexdigest())):
            with pytest.raises(PolicyError, match="PROTECTED_WINDOWS_LOCATION"):
                attempt()
    assert keep.read_text(encoding="utf-8") == "original"
    assert sorted(p.name for p in system.iterdir()) == ["keep.txt"]


@pytest.mark.parametrize("relative", ["h3", "h3\\run.json", "H3\\receipts\\r.json", "x\\..\\h3\\run.json"])
@pytest.mark.parametrize("write", [False, True])
def test_default_h3_stays_refused_when_the_state_override_points_elsewhere(
        shipped_policy, isolated_state, tmp_path, monkeypatch, relative, write):
    local = tmp_path / "local"
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    assert str(isolated_state).casefold() != str(local / "Personal_DC_V2").casefold()
    with pytest.raises(PolicyError, match="PERSONAL_DC_INTERNAL_STATE_PROTECTED"):
        Policy().resolve_path(str(local / "Personal_DC_V2") + "\\" + relative, write=write)


def test_default_h3_is_refused_through_tools_when_the_state_override_points_elsewhere(
        shipped_policy, tmp_path, monkeypatch, work, make_junction):
    local = tmp_path / "local"
    h3_dir = local / "Personal_DC_V2" / "h3"
    h3_dir.mkdir(parents=True)
    manifest = h3_dir / "run.json"
    manifest.write_text("{}", encoding="utf-8")
    link = work / "h3alias"
    make_junction(link, h3_dir)
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    for target in (manifest, link / "run.json"):
        for attempt in (lambda: server.read_text_file(str(target)),
                        lambda: server.write_text_file(str(target), "forged", overwrite=True),
                        lambda: safe_path(target),
                        lambda: safe_path(target, write=True)):
            with pytest.raises(PolicyError, match="PERSONAL_DC_INTERNAL_STATE_PROTECTED"):
                attempt()
    assert manifest.read_text(encoding="utf-8") == "{}"
    with pytest.raises(PolicyError, match="SENSITIVE_LOCATION_READ_REFUSED"):
        server.list_directory(str(h3_dir.parent))


@pytest.mark.parametrize("write", [False, True])
def test_real_default_h3_location_is_refused_by_resolution(shipped_policy, isolated_state, write):
    import os

    real = os.environ["LOCALAPPDATA"] + "\\Personal_DC_V2\\h3\\pdc-probe.json"
    with pytest.raises(PolicyError, match="PERSONAL_DC_INTERNAL_STATE_PROTECTED"):
        Policy().resolve_path(real, write=write)        # resolve only


@pytest.mark.parametrize("raw", [
    "D:\\Repo\\Personal_DC\\config", "D:\\Repo\\Personal_DC\\config\\policy.json",
    "d:\\REPO\\PERSONAL_DC\\CONFIG\\Policy.json", "D:\\Repo\\Personal_DC\\logs\\audit.jsonl",
    "D:\\Repo\\Personal_DC\\x\\..\\logs\\pdc-probe-new.jsonl",
])
def test_production_config_and_logs_refuse_writes_when_the_running_home_is_elsewhere(shipped_policy, raw):
    assert str(shipped_policy).casefold() != "d:\\repo\\personal_dc"
    Policy().resolve_path(raw)                          # resolve only: reads are not refused by v1
    for attempt in (lambda: Policy().resolve_path(raw, write=True), lambda: safe_path(raw, write=True)):
        with pytest.raises(PolicyError, match="PROTECTED_LOCATION"):
            attempt()


# =========================================================================== S9 review fixes

def _tree(root: Path) -> dict:
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


# --------------------------------------------------------------------------- 1: receipt issue is opt-in

@pytest.mark.parametrize("value", [_ABSENT, "true", 1, False, None, "yes", [True]],
                         ids=["missing", "string-true", "one", "false", "null", "yes", "list"])
def test_receipt_issue_is_disabled_unless_policy_holds_boolean_true(h3, isolated_state, shipped_policy, value):
    frozen = _freeze(h3)
    _set_issue_flag(shipped_policy, value)
    before = _tree(isolated_state)
    with pytest.raises(PolicyError, match="H3_RECEIPT_ISSUE_DISABLED"):
        server.h3_receipt_issue(frozen["run_id"], _runs(h3), "a" * 64, "ACCEPTED")
    assert _tree(isolated_state) == before
    assert not (isolated_state / "secrets" / "h3-gpt-reviewer-ed25519.dpapi").exists()
    assert not (isolated_state / "h3" / "receipts").exists()


def test_disabled_issue_leaves_a_blank_key_leftover_alone_and_gives_no_replay(h3, isolated_state, shipped_policy):
    frozen = _freeze(h3)
    server.h3_receipt_issue(frozen["run_id"], _runs(h3), "a" * 64, "ACCEPTED")
    key = isolated_state / "secrets" / "h3-gpt-reviewer-ed25519.dpapi"
    key.write_bytes(b"")
    _set_issue_flag(shipped_policy, _ABSENT)
    before = _tree(isolated_state)
    with pytest.raises(PolicyError, match="H3_RECEIPT_ISSUE_DISABLED"):
        server.h3_receipt_issue(frozen["run_id"], _runs(h3), "a" * 64, "ACCEPTED")
    assert _tree(isolated_state) == before


def test_checkout_policy_does_not_enable_receipt_issue():
    cfg = json.loads((REPO / "config" / "policy.json").read_text(encoding="utf-8"))
    assert cfg.get("h3_receipt_issue_enabled") is not True


# --------------------------------------------------------------------------- 2: v1 destinations

@pytest.fixture()
def fake_user(tmp_path, monkeypatch, shipped_policy):
    """Profile, AppData and ProgramData all below tmp_path; relocation variables cleared."""
    user, local, roaming = tmp_path / "user", tmp_path / "local", tmp_path / "roaming"
    programdata = tmp_path / "programdata"
    for folder in (user, local, roaming, programdata):
        folder.mkdir()
    for name in ("CODEX_HOME", "CLAUDE_CONFIG_DIR", "CLOUDSDK_CONFIG", "DOCKER_CONFIG", "GH_CONFIG_DIR",
                 "GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME", "PDC_EXT_STATE_DIR", "AZURE_CONFIG_DIR",
                 "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "GNUPGHOME", "KUBECONFIG"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("USERPROFILE", str(user))
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setenv("APPDATA", str(roaming))
    monkeypatch.setenv("ProgramData", str(programdata))
    assert Path.home() == user
    return types.SimpleNamespace(user=user, local=local, roaming=roaming, programdata=programdata)


PREFIXES = ["prefix", "base_prefix", "exec_prefix", "base_exec_prefix"]
GUARDED = ["production", "local_python", "roaming_python", *PREFIXES]


@pytest.fixture()
def guarded(tmp_path, monkeypatch, fake_user):
    """Stand-ins for the production checkout and each kind of Python installation folder."""
    prefixes = {name: tmp_path / ("py_" + name) for name in PREFIXES}
    monkeypatch.setattr(policy_module, "sys", types.SimpleNamespace(**{k: str(v) for k, v in prefixes.items()}))
    monkeypatch.setattr(policy_module, "PRODUCTION_HOME", tmp_path / "production")
    folders = {"production": tmp_path / "production",
               "local_python": fake_user.local / "Programs" / "Python",
               "roaming_python": fake_user.roaming / "Python", **prefixes}
    for folder in folders.values():
        (folder / "inner").mkdir(parents=True)
        (folder / "inner" / "keep.txt").write_text("original", encoding="utf-8")
    return folders


@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
@pytest.mark.parametrize("name", GUARDED)
def test_v1_write_tools_refuse_production_checkout_and_python(guarded, work, make_junction, monkeypatch,
                                                             name, alias):
    started = []
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: started.append(a))
    real = guarded[name] / "inner"
    base = str(real)
    if alias == "upper":
        base = base.upper()
    elif alias == "junction":
        make_junction(work / "alias", guarded[name])
        base = str(work / "alias" / "inner")
    keep, new = base + "\\keep.txt", base + "\\new.txt"
    code = "PRODUCTION_CHECKOUT_PROTECTED" if name == "production" else "PYTHON_INSTALLATION_PROTECTED"
    upload_code = code + "|REPARSE_POINT_IN_PATH" if alias == "junction" else code
    with pytest.raises(PolicyError, match=upload_code):
        bt.binary_upload_begin(new, 3, hashlib.sha256(b"abc").hexdigest())
    for attempt in (
            lambda: server.write_text_file(keep, "forged", overwrite=True),
            lambda: server.write_text_file(new, "forged"),
            lambda: server.replace_text(keep, "original", "forged"),
            lambda: server.create_directory(base + "\\newdir"),
            lambda: server.ssh_download("any", "r/new.txt", new),
            lambda: server.ssh_download("any", "r/keep.txt", keep, overwrite=True),
            lambda: server.ssh_download("any", "r/keep.txt", base, overwrite=True)):
        with pytest.raises(PolicyError, match=code):
            attempt()
    assert started == []
    assert sorted(p.name for p in real.iterdir()) == ["keep.txt"]
    assert (real / "keep.txt").read_text(encoding="utf-8") == "original"
    assert server.read_text_file(keep)["content"] == "original"


@pytest.mark.parametrize("name", ["production", "prefix"])
def test_upload_finish_refuses_a_destination_redirected_into_a_guarded_folder(guarded, work, make_junction, name):
    later = work / "later"
    uid = bt.binary_upload_begin(str(later / "new.txt"), 3, hashlib.sha256(b"abc").hexdigest())["upload_id"]
    bt.binary_upload_chunk(uid, 0, base64.b64encode(b"abc").decode())
    make_junction(later, guarded[name] / "inner")
    with pytest.raises(PolicyError, match="_PROTECTED|REPARSE_POINT_IN_PATH"):
        bt.binary_upload_finish(uid)
    assert not (guarded[name] / "inner" / "new.txt").exists()


@pytest.mark.parametrize("raw,code", [
    ("D:\\Repo\\Personal_DC\\personal_dc\\server.py", "PRODUCTION_CHECKOUT_PROTECTED"),
    ("d:\\REPO\\personal_dc\\pdc-probe-new.txt", "PRODUCTION_CHECKOUT_PROTECTED"),
    ("C:\\Python314\\Lib\\pdc-probe.py", "PYTHON_INSTALLATION_PROTECTED"),
    (sys.prefix + "\\pdc-probe.py", "PYTHON_INSTALLATION_PROTECTED"),
    (sys.base_prefix + "\\Lib\\os.py", "PYTHON_INSTALLATION_PROTECTED"),
    (os.environ["LOCALAPPDATA"] + "\\Programs\\Python\\pdc-probe.py", "PYTHON_INSTALLATION_PROTECTED"),
    (os.environ["APPDATA"] + "\\Python\\pdc-probe.pth", "PYTHON_INSTALLATION_PROTECTED"),
])
def test_real_production_and_python_paths_are_refused_by_the_destination_rule(shipped_policy, raw, code):
    resolved = Policy().resolve_path(raw)                   # resolve only: nothing is written
    with pytest.raises(PolicyError, match=code):
        policy_module.check_file_destination(resolved)


@pytest.fixture()
def c_files(cdir, work, set_policy, monkeypatch):
    set_policy(cdir, work)
    keep = cdir / "keep.txt"
    keep.write_text("original", encoding="utf-8")
    started = []
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: started.append(a) or {"ok": True})
    return types.SimpleNamespace(root=cdir, keep=keep, scp=started)


@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
def test_v1_refuses_to_modify_an_existing_file_on_c(c_files, work, make_junction, alias):
    base = str(c_files.root)
    if alias == "upper":
        base = base.upper()
    elif alias == "junction":                               # a D: alias still resolves to the C: file
        make_junction(work / "calias", c_files.root)
        base = str(work / "calias")
    keep = base + "\\keep.txt"
    for attempt in (
            lambda: server.write_text_file(keep, "forged", overwrite=True),
            lambda: server.replace_text(keep, "original", "forged"),
            lambda: server.ssh_download("any", "r/other.txt", keep, overwrite=True),
            lambda: server.ssh_download("any", "r/keep.txt", base, overwrite=True)):
        with pytest.raises(PolicyError, match="EXISTING_C_FILE_PROTECTED"):
            attempt()
    with pytest.raises(FileExistsError):
        server.write_text_file(keep, "forged")
    refusal = (PolicyError, "REPARSE_POINT_IN_PATH") if alias == "junction" else (
        FileExistsError, "TARGET_EXISTS_NO_OVERWRITE")
    with pytest.raises(refusal[0], match=refusal[1]):
        bt.binary_upload_begin(keep, 3, hashlib.sha256(b"abc").hexdigest())
    assert c_files.scp == []
    assert c_files.keep.read_text(encoding="utf-8") == "original"


def test_v1_still_creates_new_files_and_folders_on_c(c_files):
    server.write_text_file(str(c_files.root / "new.txt"), "fresh")
    server.write_text_file(str(c_files.root / "new2.txt"), "fresh2", overwrite=True)
    server.create_directory(str(c_files.root / "sub" / "deeper"))
    server.create_directory(str(c_files.root / "sub"))                  # existing folder stays allowed
    dest = c_files.root / "up.txt"
    uid = bt.binary_upload_begin(str(dest), 3, hashlib.sha256(b"abc").hexdigest())["upload_id"]
    bt.binary_upload_chunk(uid, 0, base64.b64encode(b"abc").decode())
    bt.binary_upload_finish(uid)
    server.ssh_download("any", "r/dl.txt", str(c_files.root / "dl.txt"))
    server.ssh_download("any", "r/dl2.txt", str(c_files.root), overwrite=True)
    assert len(c_files.scp) == 2
    assert (c_files.root / "new.txt").read_text(encoding="utf-8") == "fresh"
    assert (c_files.root / "new2.txt").read_text(encoding="utf-8") == "fresh2"
    assert (c_files.root / "sub" / "deeper").is_dir()
    assert dest.read_bytes() == b"abc"


def test_v1_edits_on_d_still_work(work):
    if work.resolve().drive.casefold() != "d:":
        pytest.skip("NOT_RUN: TEMP is not on D:")
    target = work / "d.txt"
    server.write_text_file(str(target), "one")
    server.write_text_file(str(target), "two", overwrite=True)
    server.replace_text(str(target), "two", "three")
    assert target.read_text(encoding="utf-8") == "three"


def test_create_without_overwrite_never_replaces_a_file_that_appears_meanwhile(work, monkeypatch):
    target = work / "race.txt"
    original = server.check_file_modification

    def appear(path):
        original(path)
        target.write_text("other writer", encoding="utf-8")     # between the existence check and the open

    monkeypatch.setattr(server, "check_file_modification", appear)
    with pytest.raises(FileExistsError):
        server.write_text_file(str(target), "mine")
    assert target.read_text(encoding="utf-8") == "other writer"


def test_extension_exemption_ends_with_its_block_and_does_not_leak_to_other_threads(guarded):
    target = guarded["production"] / "inner" / "new.txt"
    with pytest.raises(RuntimeError, match="boom"):
        with policy_module.extension_mediated():
            policy_module.check_file_destination(target)
            with ThreadPoolExecutor(max_workers=1) as pool:
                with pytest.raises(PolicyError, match="PRODUCTION_CHECKOUT_PROTECTED"):
                    pool.submit(policy_module.check_file_destination, target).result(timeout=10)
            raise RuntimeError("boom")
    with pytest.raises(PolicyError, match="PRODUCTION_CHECKOUT_PROTECTED"):
        server.write_text_file(str(target), "forged")
    assert not target.exists()


# --------------------------------------------------------------------------- 3: sensitive reads

BINARY_READ_REFUSALS = "SENSITIVE_(LOCATION|FILE)_READ_REFUSED|PROTECTED_LOCATION|REPARSE_POINT_IN_PATH|Protected path"


def _assert_binary_reads_refused(target) -> None:
    """Binary download goes through the v2 path layer first, which has its own refusal codes."""
    for attempt in (bt.binary_download_chunk, bt.file_info):
        with pytest.raises(PolicyError, match=BINARY_READ_REFUSALS):
            attempt(str(target))


SENSITIVE_FOLDERS = [
    ("local", "Personal_DC"), ("local", "Personal_DC_V2"), ("local", "Personal_DC_Ext"),
    ("user", ".claude"), ("user", ".codex"), ("user", ".gemini"), ("user", ".ssh"), ("user", ".docker"),
    ("user", ".kube"), ("user", ".aws"), ("user", ".azure"), ("user", ".config\\gcloud"), ("roaming", "gcloud"),
    ("user", ".config\\gh"), ("roaming", "GitHub CLI"),
]


@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
@pytest.mark.parametrize("base,relative", SENSITIVE_FOLDERS, ids=[f"{b}-{r}" for b, r in SENSITIVE_FOLDERS])
def test_v1_read_list_and_download_refuse_sensitive_folders(fake_user, work, make_junction, base, relative, alias):
    folder = getattr(fake_user, base) / relative
    (folder / "inner").mkdir(parents=True)
    (folder / "inner" / "config").write_text("secret-material", encoding="utf-8")
    seen = str(folder)
    if alias == "upper":
        seen = seen.upper()
    elif alias == "junction":
        make_junction(work / "alias", folder)
        seen = str(work / "alias")
    _assert_binary_reads_refused(seen + "\\inner\\config")
    for attempt in (lambda: server.read_text_file(seen + "\\inner\\config"),
                    lambda: server.list_directory(seen),
                    lambda: server.list_directory(seen + "\\inner")):
        with pytest.raises(PolicyError, match="SENSITIVE_LOCATION_READ_REFUSED|Protected path component"):
            attempt()


@pytest.mark.parametrize("variable", ["PDC_V2_STATE_DIR", "PDC_EXT_STATE_DIR", "CODEX_HOME", "CLAUDE_CONFIG_DIR",
                                      "CLOUDSDK_CONFIG", "DOCKER_CONFIG", "GH_CONFIG_DIR"])
def test_v1_reads_refuse_relocated_state_and_credential_folders(fake_user, tmp_path, monkeypatch, variable):
    folder = tmp_path / "relocated"
    folder.mkdir()
    (folder / "data.txt").write_text("secret-material", encoding="utf-8")
    assert server.read_text_file(str(folder / "data.txt"))["content"] == "secret-material"
    monkeypatch.setenv(variable, str(folder))
    _assert_binary_reads_refused(folder / "data.txt")
    for attempt in (lambda: server.read_text_file(str(folder / "data.txt")),
                    lambda: server.list_directory(str(folder))):
        with pytest.raises(PolicyError, match="SENSITIVE_LOCATION_READ_REFUSED"):
            attempt()


@pytest.mark.parametrize("relative", [
    "Google\\Chrome\\User Data\\Default\\Login Data", "Google\\Chrome\\User Data\\Default\\Login Data For Account",
    "Google\\Chrome\\User Data\\Default\\Login Data-journal", "Google\\Chrome\\User Data\\Default\\Network\\Cookies",
    "Google\\Chrome\\User Data\\Default\\Network\\Cookies-wal", "Google\\Chrome\\User Data\\Default\\Web Data",
    "Google\\Chrome\\User Data\\Local State", "Mozilla\\Firefox\\Profiles\\a.default\\logins.json",
    "Mozilla\\Firefox\\Profiles\\a.default\\logins-backup.json", "Mozilla\\Firefox\\Profiles\\a.default\\key4.db",
    "Mozilla\\Firefox\\Profiles\\a.default\\key3.db", "Mozilla\\Firefox\\Profiles\\a.default\\COOKIES.SQLITE",
    "Mozilla\\Firefox\\Profiles\\a.default\\cookies.sqlite-wal", "app\\prod.env", "app\\SERVICE.ENV",
])
def test_v1_read_and_download_refuse_credential_stores_and_env_files(fake_user, monkeypatch, relative):
    started = []
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: started.append(a))
    target = fake_user.local / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("secret-material", encoding="utf-8")
    _assert_binary_reads_refused(target)
    for attempt in (lambda: server.read_text_file(str(target)),
                    lambda: server.ssh_upload("any", str(target), "/srv/x")):
        with pytest.raises(PolicyError, match="SENSITIVE_FILE_READ_REFUSED"):
            attempt()
    assert started == []


@pytest.mark.parametrize("relative", [
    "notes.txt", "environment.txt", "env.md", "cookies.txt", "Local State notes.txt",
    ".claude-notes\\a.txt", "project\\CLAUDE.md", "folder.env\\a.txt",
])
def test_v1_ordinary_reads_still_work(fake_user, work, relative):
    target = work / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("plain", encoding="utf-8")
    assert server.read_text_file(str(target))["content"] == "plain"
    assert base64.b64decode(bt.binary_download_chunk(str(target))["data_base64"]) == b"plain"
    assert target.name in {row["name"] for row in server.list_directory(str(target.parent))}


def test_v1_ordinary_reads_on_c_still_work(cdir, set_policy):
    set_policy(cdir)
    (cdir / "a.txt").write_text("plain", encoding="utf-8")
    assert server.read_text_file(str(cdir / "a.txt"))["content"] == "plain"
    assert base64.b64decode(bt.binary_download_chunk(str(cdir / "a.txt"))["data_base64"]) == b"plain"
    assert [row["name"] for row in server.list_directory(str(cdir))] == ["a.txt"]


# --------------------------------------------------------------------------- 4: agent, git, startup, boot writes

AGENT_TARGETS = [
    ("work", "project\\.claude\\settings.json"), ("work", "project\\.CODEX\\config.toml"),
    ("work", "project\\.gemini\\settings.json"), ("user", ".claude\\CLAUDE.md"), ("user", ".codex\\AGENTS.md"),
    ("user", ".gemini\\settings.json"), ("roaming", "Claude\\claude_desktop_config.json"),
    ("user", ".gitconfig"), ("user", ".config\\git\\config"),
    ("roaming", "Microsoft\\Windows\\Start Menu\\Programs\\Startup\\run.txt"),
    ("user", "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\run.txt"),
    ("programdata", "Microsoft\\Windows\\Start Menu\\Programs\\Startup\\run.txt"),
]
WRITE_REFUSALS = "AGENT_OR_STARTUP_LOCATION_PROTECTED|PROTECTED_LOCATION"


def _assert_v1_writes_refused(target: Path, started: list) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("original", encoding="utf-8")
    attempts = [
        lambda: server.write_text_file(str(target), "forged", overwrite=True),
        lambda: server.replace_text(str(target), "original", "forged"),
        lambda: server.create_directory(str(target) + "\\d"),
        lambda: safe_path(target, write=True),
        lambda: server.ssh_download("any", "r/x.txt", str(target), overwrite=True),
    ]
    if target.parent.name.casefold() in (".claude", ".codex", ".gemini", "claude", "git", "startup", "codexhome"):
        new = str(target.parent / "new.txt")                    # the whole folder is protected, not one file
        attempts += [lambda: server.write_text_file(new, "forged"),
                     lambda: bt.binary_upload_begin(new, 3, hashlib.sha256(b"abc").hexdigest())]
    for attempt in attempts:
        with pytest.raises(PolicyError, match=WRITE_REFUSALS):
            attempt()
    assert started == []
    assert target.read_text(encoding="utf-8") == "original"
    assert [p.name for p in target.parent.iterdir()] == [target.name]


@pytest.mark.parametrize("base,relative", AGENT_TARGETS, ids=[f"{b}-{r}" for b, r in AGENT_TARGETS])
def test_v1_writes_refuse_agent_git_and_startup_targets(fake_user, work, monkeypatch, base, relative):
    started = []
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: started.append(a))
    root = work if base == "work" else getattr(fake_user, base)
    _assert_v1_writes_refused(root / relative, started)


@pytest.mark.parametrize("variable,value,relative", [
    ("GIT_CONFIG_GLOBAL", "elsewhere\\my.gitconfig", "elsewhere\\my.gitconfig"),
    ("XDG_CONFIG_HOME", "xdg", "xdg\\git\\config"),
    ("CODEX_HOME", "codexhome", "codexhome\\config.toml"),
])
def test_v1_writes_refuse_relocated_git_and_agent_settings(fake_user, tmp_path, monkeypatch, variable, value,
                                                           relative):
    started = []
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: started.append(a))
    monkeypatch.setenv(variable, str(tmp_path / value))
    _assert_v1_writes_refused(tmp_path / relative, started)


@pytest.mark.parametrize("raw", [
    "C:\\Boot\\pdc-probe.txt", "c:\\BOOT", "C:\\Recovery\\pdc-probe.txt",
    "C:\\System Volume Information\\pdc-probe.txt", "D:\\System Volume Information\\pdc-probe.txt",
])
def test_boot_recovery_and_volume_information_refuse_writes(shipped_policy, raw):
    for attempt in (lambda: Policy().resolve_path(raw, write=True), lambda: safe_path(raw, write=True)):
        with pytest.raises(PolicyError, match="PROTECTED_WINDOWS_LOCATION"):
            attempt()                                           # resolve only: nothing is written


def test_extra_download_root_still_refuses_agent_folders(work):
    with pytest.raises(PolicyError, match="AGENT_OR_STARTUP_LOCATION_PROTECTED"):
        bt.binary_upload_begin("D:/Downloads/pdc-probe/.claude/a.txt", 3, hashlib.sha256(b"abc").hexdigest())


@pytest.mark.parametrize("name", ["CLAUDE.md", "AGENTS.md"])
@pytest.mark.parametrize("folder", ["project", "project\\sub"])
def test_project_agent_instruction_files_stay_writable(fake_user, work, name, folder):
    target = work / folder / name
    server.write_text_file(str(target), "one")
    server.write_text_file(str(target), "two", overwrite=True)
    server.replace_text(str(target), "two", "three")
    assert target.read_text(encoding="utf-8") == "three"
    assert safe_path(target, write=True) == target.resolve()


# --------------------------------------------------------------------------- 5: PDF through the real worker

def _pdf(path: Path, pages: list[str]) -> None:
    """A PDF whose pages carry exactly the given text, mapped through a ToUnicode CMap (any BMP character)."""
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    chars = sorted(set("".join(pages)))
    codes = {ch: index + 33 for index, ch in enumerate(chars)}
    assert max(codes.values()) <= 255
    cmap = ("/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CMapName /T def /CMapType 2 def\n"
            "1 begincodespacerange <00> <FF> endcodespacerange\n"
            f"{len(chars)} beginbfchar\n" + "".join(f"<{codes[c]:02X}> <{ord(c):04X}>\n" for c in chars)
            + "endbfchar endcmap CMapName currentdict /CMap defineresource pop end end")
    writer = PdfWriter()
    for text in pages:
        page = writer.add_blank_page(width=612, height=792)
        to_unicode = DecodedStreamObject()
        to_unicode.set_data(cmap.encode("ascii"))
        font = DictionaryObject({
            NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
            NameObject("/ToUnicode"): writer._add_object(to_unicode)})
        page[NameObject("/Resources")] = DictionaryObject({
            NameObject("/Font"): DictionaryObject({NameObject("/F1"): writer._add_object(font)})})
        content = DecodedStreamObject()
        content.set_data(("BT /F1 12 Tf 10 700 Td <" + "".join(f"{codes[c]:02X}" for c in text)
                          + "> Tj ET").encode("ascii"))
        page[NameObject("/Contents")] = writer._add_object(content)
    with path.open("wb") as stream:
        writer.write(stream)


def _frozen_pdf(h3, pages):
    doc = h3[0].with_name("doc.pdf")
    _pdf(doc, pages)
    return _freeze([*h3[:29], doc])["run_id"], _digest(doc)


@pytest.mark.parametrize("code_page", ["cp1251", "cp1252", None])
def test_non_ascii_pdf_text_survives_the_real_worker(h3, monkeypatch, code_page):
    text = "\u0421\u0447\u0451\u0442 \u2116 42 \u2014 Caf\u00e9 d\u00e9j\u00e0 vu \u017dofia"
    if code_page:
        monkeypatch.setenv("PYTHONIOENCODING", code_page)
    run_id, digest = _frozen_pdf(h3, [text])
    out = server.h3_pdf_read(run_id, digest)
    assert out["pages"][0]["text"].strip() == text
    assert out["omitted_pages"] == [] and out["truncated"] is False


def test_character_budget_reports_the_omitted_pages(h3):
    run_id, digest = _frozen_pdf(h3, [letter * 60 for letter in "ABCD"])
    out = server.h3_pdf_read(run_id, digest, max_chars=100)     # 60 + 40, then nothing is left
    assert [(p["page"], p["text"], p["truncated"]) for p in out["pages"]] == [
        (1, "A" * 60, False), (2, "B" * 40, True)]
    assert out["omitted_pages"] == [3, 4]
    assert out["truncated"] is True and out["page_count"] == 4


def test_budget_ending_exactly_on_a_page_still_reports_the_rest(h3):
    run_id, digest = _frozen_pdf(h3, ["A" * 50, "B" * 50, "C" * 50])
    out = server.h3_pdf_read(run_id, digest, max_chars=100)
    assert [p["truncated"] for p in out["pages"]] == [False, False]
    assert out["omitted_pages"] == [3] and out["truncated"] is True


def test_requested_window_is_not_reported_as_omitted(h3):
    run_id, digest = _frozen_pdf(h3, [letter * 10 for letter in "ABCDE"])
    out = server.h3_pdf_read(run_id, digest, first_page=2, page_count=2)
    assert [p["page"] for p in out["pages"]] == [2, 3]
    assert out["omitted_pages"] == [] and out["truncated"] is False


# --------------------------------------------------------------------------- 6: key and receipt leftovers

KEYS = {"h3-manifest-key": lambda: server._h3_manifest_key(),
        "h3-gpt-reviewer-ed25519": lambda: server.h3_receipt_signer_public_key()["public_key_base64"]}


def _key_file(state: Path, name: str) -> Path:
    path = state / "secrets" / (name + ".dpapi")
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


@pytest.mark.parametrize("leftover", [b"", bytes(200)], ids=["empty", "all-zero"])
@pytest.mark.parametrize("name", ["h3-manifest-key"])      # the signing key contract changed: see the S9 round 2 block
def test_blank_key_leftover_is_kept_aside_and_a_key_is_created(isolated_state, name, leftover):
    path = _key_file(isolated_state, name)
    path.write_bytes(leftover)
    first = KEYS[name]()
    created = path.read_bytes()
    assert created.strip(b"\0") and KEYS[name]() == first and path.read_bytes() == created
    assert [p.read_bytes() for p in path.parent.glob("*.corrupt-*")] == [leftover]
    assert not list(path.parent.glob("*.tmp"))


@pytest.mark.parametrize("damage", [lambda b: b[: len(b) // 2], lambda b: b"garbage-not-a-blob"],
                         ids=["truncated", "garbage"])
@pytest.mark.parametrize("name", list(KEYS))
def test_unreadable_non_blank_key_is_never_replaced(isolated_state, name, damage):
    KEYS[name]()
    path = _key_file(isolated_state, name)
    broken = damage(path.read_bytes())
    path.write_bytes(broken)
    for _ in range(2):
        with pytest.raises((OSError, PolicyError)):
            KEYS[name]()
    assert path.read_bytes() == broken
    assert not list(path.parent.glob("*.corrupt-*")) and not list(path.parent.glob("*.tmp"))


@pytest.mark.parametrize("name", list(KEYS))
def test_valid_key_survives_a_transient_unprotect_failure(isolated_state, monkeypatch, name):
    first = KEYS[name]()
    path = _key_file(isolated_state, name)
    stored = path.read_bytes()
    with monkeypatch.context() as patch:
        def fail(_blob):
            raise OSError("DPAPI unavailable")
        patch.setattr(server, "dpapi_unprotect", fail)
        with pytest.raises(OSError, match="DPAPI unavailable"):
            KEYS[name]()
    assert path.read_bytes() == stored and KEYS[name]() == first


def test_key_of_the_wrong_length_is_reported_and_kept(isolated_state):
    path = _key_file(isolated_state, "h3-manifest-key")
    path.write_bytes(server.dpapi_protect(b"k" * 16))
    stored = path.read_bytes()
    with pytest.raises(RuntimeError, match="H3_MANIFEST_KEY_INVALID"):
        server._h3_manifest_key()
    assert path.read_bytes() == stored


@pytest.mark.parametrize("step", ["fsync", "rename"])
@pytest.mark.parametrize("name", list(KEYS))
def test_failed_key_publication_leaves_no_key_and_no_temp_file(isolated_state, monkeypatch, name, step):
    path = _key_file(isolated_state, name)
    with monkeypatch.context() as patch:
        def fail(*_a):
            raise PermissionError("injected " + step)
        patch.setattr(server.os, step, fail)
        with pytest.raises(PermissionError, match="injected"):
            KEYS[name]()
    assert not path.exists()
    assert not list(path.parent.glob("*.tmp"))
    assert KEYS[name]()
    assert path.read_bytes()


def test_concurrent_first_use_creates_one_key(isolated_state):
    start = threading.Barrier(4)

    def load(_):
        start.wait(timeout=10)
        return server._h3_manifest_key()

    with ThreadPoolExecutor(max_workers=4) as pool:
        keys = list(pool.map(load, range(4)))
    assert len(set(keys)) == 1 and len(keys[0]) == 32
    assert server._h3_manifest_key() == keys[0]
    assert not list((isolated_state / "secrets").glob("*.tmp"))


def _verify(receipt) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    public = base64.b64decode(server.h3_receipt_signer_public_key()["public_key_base64"])
    body = {k: v for k, v in receipt.items() if k != "signature_ed25519_base64"}
    Ed25519PublicKey.from_public_bytes(public).verify(
        base64.b64decode(receipt["signature_ed25519_base64"]),
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii"))


@pytest.mark.parametrize("damage", [lambda b: b"", lambda b: b[: len(b) // 2], lambda b: b[:-1],
                                    lambda b: bytes(len(b))], ids=["empty", "half", "last-byte", "zeros"])
def test_empty_or_truncated_receipt_is_kept_aside_and_issued_again(h3, isolated_state, damage):
    frozen = _freeze(h3)
    server.h3_receipt_issue(frozen["run_id"], _runs(h3), "a" * 64, "ACCEPTED")
    target = _receipts(isolated_state)[0]
    broken = damage(target.read_bytes())
    target.write_bytes(broken)
    again = server.h3_receipt_issue(frozen["run_id"], _runs(h3), "a" * 64, "ACCEPTED")
    _verify(again)
    assert json.loads(target.read_bytes()) == again
    others = [p for p in _receipts(isolated_state) if p != target]
    assert [(".corrupt-" in p.name, p.read_bytes()) for p in others] == [(True, broken)]


def test_truncated_receipt_is_not_reissued_for_a_changed_source(h3, isolated_state):
    frozen = _freeze(h3)
    runs = _runs(h3)
    server.h3_receipt_issue(frozen["run_id"], runs, "a" * 64, "ACCEPTED")
    target = _receipts(isolated_state)[0]
    target.write_bytes(target.read_bytes()[:10])
    h3[3].write_bytes(b"id,amount\nINV-03,9999\n")
    with pytest.raises(ValueError, match="FROZEN_SOURCE_HASH_MISMATCH"):
        server.h3_receipt_issue(frozen["run_id"], runs, "a" * 64, "ACCEPTED")
    assert not target.exists()


@pytest.mark.parametrize("step", ["fsync", "rename"])
def test_failed_receipt_publication_leaves_nothing_and_a_retry_succeeds(h3, isolated_state, monkeypatch, step):
    frozen = _freeze(h3)
    runs = _runs(h3)
    server.h3_receipt_signer_public_key()
    with monkeypatch.context() as patch:
        def fail(*_a):
            raise PermissionError("injected " + step)
        patch.setattr(server.os, step, fail)
        with pytest.raises(PermissionError, match="injected"):
            server.h3_receipt_issue(frozen["run_id"], runs, "a" * 64, "ACCEPTED")
    assert _receipts(isolated_state) == []
    _verify(server.h3_receipt_issue(frozen["run_id"], runs, "a" * 64, "ACCEPTED"))
    assert len(_receipts(isolated_state)) == 1


def test_failed_freeze_publication_leaves_no_manifest_and_no_temp_file(h3, isolated_state, monkeypatch):
    server._h3_manifest_key()
    with monkeypatch.context() as patch:
        def fail(*_a):
            raise PermissionError("injected rename")
        patch.setattr(server.os, "rename", fail)
        with pytest.raises(PermissionError, match="injected"):
            _freeze(h3)
    assert [p for p in (isolated_state / "h3").rglob("*") if p.is_file()] == []


# =========================================================================== S9 review round 2

# --------------------------------------------------------------------------- 1: Claude / tunnel-client reads

CLAUDE_READ_FOLDERS = [
    ("roaming", "Claude"), ("roaming", "tunnel-client"),
    ("local", "Packages\\Claude_pzs8sxrjxfjjc"), ("local", "Packages\\Claude_x"),
]


@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
@pytest.mark.parametrize("filename", ["claude_desktop_config.json", "LocalCache\\Roaming\\Claude\\deep\\notes.txt"])
@pytest.mark.parametrize("base,relative", CLAUDE_READ_FOLDERS, ids=[f"{b}-{r}" for b, r in CLAUDE_READ_FOLDERS])
def test_claude_and_tunnel_settings_refuse_v1_read_and_binary_download(
        fake_user, work, make_junction, base, relative, filename, alias):
    folder = getattr(fake_user, base) / relative
    target = folder / filename
    target.parent.mkdir(parents=True)
    target.write_text("secret-material", encoding="utf-8")
    seen = str(target)
    if alias == "upper":
        seen = seen.upper()
    elif alias == "junction":
        make_junction(work / "alias", folder)
        seen = str(work / "alias" / filename)
    with pytest.raises(PolicyError, match="SENSITIVE_LOCATION_READ_REFUSED"):
        server.read_text_file(seen)
    with pytest.raises(PolicyError, match=BINARY_READ_REFUSALS):
        bt.binary_download_chunk(seen)


@pytest.mark.parametrize("base,relative", [
    ("local", "Packages\\Other_x"), ("local", "Packages\\NotClaude_x"), ("local", "Packages\\Other_x\\Claude_x"),
    ("local", "Claude_x"), ("roaming", "Claude-notes"), ("roaming", "tunnel-client-notes"),
])
def test_siblings_of_claude_and_tunnel_settings_stay_readable(fake_user, base, relative):
    target = getattr(fake_user, base) / relative / "a.txt"
    target.parent.mkdir(parents=True)
    target.write_text("plain", encoding="utf-8")
    assert server.read_text_file(str(target))["content"] == "plain"
    assert base64.b64decode(bt.binary_download_chunk(str(target))["data_base64"]) == b"plain"


# --------------------------------------------------------------------------- 2: packaged Claude and PowerShell writes

@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
@pytest.mark.parametrize("package", ["Claude_pzs8sxrjxfjjc", "Claude_x", "CLAUDE_Y"])
def test_v1_write_tools_refuse_packaged_claude(fake_user, work, make_junction, monkeypatch, package, alias):
    started = []
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: started.append(a))
    real = fake_user.local / "Packages" / package / "inner"
    real.mkdir(parents=True)
    keep = real / "keep.txt"
    keep.write_text("original", encoding="utf-8")
    base = str(real)
    if alias == "upper":
        base = base.upper()
    elif alias == "junction":
        make_junction(work / "alias", real.parent)
        base = str(work / "alias" / "inner")
    for attempt in (
            lambda: server.write_text_file(base + "\\keep.txt", "forged", overwrite=True),
            lambda: server.write_text_file(base + "\\new.txt", "forged"),
            lambda: server.replace_text(base + "\\keep.txt", "original", "forged"),
            lambda: server.create_directory(base + "\\newdir"),
            lambda: server.ssh_download("any", "r/new.txt", base + "\\new.txt")):
        with pytest.raises(PolicyError, match=WRITE_REFUSALS):
            attempt()
    assert started == []
    assert keep.read_text(encoding="utf-8") == "original"
    assert [p.name for p in real.iterdir()] == ["keep.txt"]


def test_v1_cannot_create_a_packaged_claude_folder_that_does_not_exist_yet(fake_user):
    target = fake_user.local / "Packages" / "Claude_new"
    for attempt in (lambda: server.create_directory(str(target)),
                    lambda: server.write_text_file(str(target / "a.txt"), "forged")):
        with pytest.raises(PolicyError, match=WRITE_REFUSALS):
            attempt()
    assert not target.exists()


def test_v1_writes_in_a_sibling_package_stay_allowed(fake_user):
    target = fake_user.local / "Packages" / "Other_x" / "a.txt"
    server.write_text_file(str(target), "ok")
    assert target.read_text(encoding="utf-8") == "ok"


PROFILE_CASES = [
    ("PowerShell", "profile.ps1"), ("WindowsPowerShell", "profile.ps1"),
    ("PowerShell", "Microsoft.PowerShell_profile.ps1"), ("WindowsPowerShell", "Microsoft.VSCode_profile.ps1"),
    ("POWERSHELL", "PROFILE.PS1"), ("windowspowershell", "Profile.Ps1"), ("pOwErShElL", "myprofile.PS1"),
]


@pytest.mark.parametrize("where", ["work", "documents", "c"])
@pytest.mark.parametrize("folder,name", PROFILE_CASES, ids=[f"{f}-{n}" for f, n in PROFILE_CASES])
def test_v1_refuses_creating_a_powershell_profile_anywhere(
        fake_user, work, cdir, monkeypatch, folder, name, where):
    started = []
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: started.append(a))
    root = {"work": work, "documents": fake_user.user / "Documents", "c": cdir}[where]
    parent = root / "deep" / folder
    parent.mkdir(parents=True)
    target = str(parent / name)
    for attempt in (lambda: server.write_text_file(target, "forged"),
                    lambda: server.write_text_file(target, "forged", overwrite=True),
                    lambda: server.ssh_download("any", "r/" + name, target),
                    lambda: server.ssh_download("any", "r/" + name, str(parent), overwrite=True)):
        with pytest.raises(PolicyError, match=WRITE_REFUSALS):
            attempt()
    assert started == []
    assert list(parent.iterdir()) == []


def test_v1_refuses_a_powershell_profile_whose_folder_does_not_exist_yet(fake_user, work):
    target = work / "fresh" / "PowerShell" / "profile.ps1"
    with pytest.raises(PolicyError, match=WRITE_REFUSALS):
        server.write_text_file(str(target), "forged")
    assert not target.exists()


def test_v1_refuses_a_powershell_profile_reached_through_a_junction(fake_user, work, make_junction):
    real = work / "PowerShell"
    real.mkdir()
    make_junction(work / "alias", real)
    with pytest.raises(PolicyError, match=WRITE_REFUSALS):
        server.write_text_file(str(work / "alias" / "profile.ps1"), "forged")
    assert list(real.iterdir()) == []


@pytest.mark.parametrize("relative", [
    "side docs\\profile.ps1", "PowerShell\\script.ps1", "WindowsPowerShell\\script.ps1",
    "PowerShell\\Scripts\\profile.ps1", "PowerShellx\\profile.ps1", "My PowerShell\\profile.ps1",
    "PowerShell\\profile.ps1.txt", "PowerShell\\profile.psm1",
])
def test_v1_other_scripts_are_not_refused_by_the_profile_rule(fake_user, work, relative):
    target = work / relative
    server.write_text_file(str(target), "ok")
    assert target.read_text(encoding="utf-8") == "ok"


# --------------------------------------------------------------------------- 3: size limits of what gets published

LIMIT = 64 * 1024       # "larger than 64 KiB" is refused


def _padded_runs(paths, extra: int):
    """Lane run ids with ``extra`` more ASCII characters, each of which adds exactly one byte to the JSON."""
    runs = _runs(paths)
    runs[0][1] += "x" * extra
    return runs


def test_receipt_size_limit_is_exactly_64_kib_and_an_oversize_one_publishes_nothing(h3, isolated_state):
    frozen = _freeze(h3)
    server.h3_receipt_issue(frozen["run_id"], _runs(h3), "a" * 64, "ACCEPTED")
    first = _receipts(isolated_state)[0]
    room = LIMIT - first.stat().st_size
    before = _tree(isolated_state / "h3")

    for _ in range(2):                                  # a retry gets the same refusal, not a replay conflict
        with pytest.raises(ValueError, match="H3_RECEIPT_TOO_LARGE"):
            server.h3_receipt_issue(frozen["run_id"], _padded_runs(h3, room + 1), "b" * 64, "ACCEPTED")
        assert _receipts(isolated_state) == [first]     # no receipt and no temporary file
        after = _tree(isolated_state / "h3")
        after.pop("receipts.lock", None)
        assert after == {k: v for k, v in before.items() if k != "receipts.lock"}

    exact = _padded_runs(h3, room)
    issued = server.h3_receipt_issue(frozen["run_id"], exact, "b" * 64, "ACCEPTED")
    assert (isolated_state / "h3" / "receipts" / f"{frozen['run_id']}-{'b' * 64}.json").stat().st_size == LIMIT
    assert server.h3_receipt_issue(frozen["run_id"], exact, "b" * 64, "ACCEPTED") == issued


def test_far_oversize_first_receipt_is_refused_and_no_file_is_published(h3, isolated_state):
    frozen = _freeze(h3)
    with pytest.raises(ValueError, match="H3_RECEIPT_TOO_LARGE"):
        server.h3_receipt_issue(frozen["run_id"], _padded_runs(h3, 4 * LIMIT), "a" * 64, "ACCEPTED")
    assert _receipts(isolated_state) == []


def _manifests(state: Path):
    folder = state / "h3"
    return sorted(p.name for p in folder.iterdir() if p.is_file()) if folder.exists() else []


def _pad_first_source_path(monkeypatch, first: Path, extra: int):
    """Lengthen only the recorded path of one source; hashing and policy checks stay real."""
    real = server._stable_source_bytes

    def padded(raw):
        safe, data, digest, file_format = real(raw)
        if safe.name == first.name:
            safe = Path(str(safe) + "x" * extra)
        return safe, data, digest, file_format

    monkeypatch.setattr(server, "_stable_source_bytes", padded)


def test_manifest_size_limit_is_exactly_64_kib(h3, isolated_state, monkeypatch):
    base = _freeze(h3)
    room = LIMIT - (isolated_state / "h3" / f"{base['run_id']}.json").stat().st_size
    published = _manifests(isolated_state)

    with monkeypatch.context() as patch:
        _pad_first_source_path(patch, h3[0], room + 1)
        with pytest.raises(ValueError, match="H3_FREEZE_MANIFEST_TOO_LARGE"):
            _freeze(h3)
    assert _manifests(isolated_state) == published      # no manifest and no temporary file

    with monkeypatch.context() as patch:
        _pad_first_source_path(patch, h3[0], room)
        exact = _freeze(h3)
    assert (isolated_state / "h3" / f"{exact['run_id']}.json").stat().st_size == LIMIT
    assert server.h3_csv_read(exact["run_id"], _digest(h3[1]))["content"].startswith("id,amount")


def test_oversize_manifest_from_real_long_paths_is_refused_and_not_published(h3, isolated_state, work):
    # 30 real paths of more than 2400 UTF-8 bytes each exceed 64 KiB (30 * 2400 = 72000 > 65536).
    deep = work / "long"
    for level in range(4):
        deep = deep / (chr(0x6587 + level) * 200)
    try:
        deep.mkdir(parents=True)
        paths = []
        for index, source in enumerate(h3):
            path = deep / source.name
            path.write_bytes(source.read_bytes())
            paths.append(path)
    except OSError as exc:
        pytest.skip(f"NOT_RUN: long paths unavailable on this volume ({exc.winerror})")
    assert sum(len(str(p).encode("utf-8")) for p in paths) > LIMIT
    with pytest.raises(ValueError, match="H3_FREEZE_MANIFEST_TOO_LARGE"):
        _freeze(paths)
    assert _manifests(isolated_state) == []


# --------------------------------------------------------------------------- 4: a blank signing key is the owner's call

SIGNING_KEY = "h3-gpt-reviewer-ed25519"


@pytest.mark.parametrize("leftover", [b"", b"\0", bytes(200)], ids=["empty", "one-zero", "all-zero"])
def test_blank_signing_key_is_not_replaced(isolated_state, leftover):
    path = _key_file(isolated_state, SIGNING_KEY)
    path.write_bytes(leftover)
    for _ in range(2):
        with pytest.raises(RuntimeError, match="H3_SIGNING_KEY_INVALID"):
            server.h3_receipt_signer_public_key()
        assert path.read_bytes() == leftover
    assert [p.name for p in path.parent.iterdir() if p.suffix != ".lock"] == [path.name]


@pytest.mark.parametrize("leftover", [b"", bytes(200)], ids=["empty", "all-zero"])
def test_issue_with_a_blank_signing_key_fails_and_publishes_no_receipt(h3, isolated_state, leftover):
    frozen = _freeze(h3)
    path = _key_file(isolated_state, SIGNING_KEY)
    path.write_bytes(leftover)
    with pytest.raises(RuntimeError, match="H3_SIGNING_KEY_INVALID"):
        server.h3_receipt_issue(frozen["run_id"], _runs(h3), "a" * 64, "ACCEPTED")
    assert path.read_bytes() == leftover
    assert _receipts(isolated_state) == []
    path.rename(path.with_name("moved-by-owner"))           # the owner's decision restores signing
    _verify(server.h3_receipt_issue(frozen["run_id"], _runs(h3), "a" * 64, "ACCEPTED"))


# --------------------------------------------------------------------------- 5: parser dependency versus bad input

def _wrap_worker(tmp_path, monkeypatch, *, block_pypdf: bool) -> None:
    """Start the REAL worker file in the real child, optionally with ``import pypdf`` made to fail there."""
    real = str(Path(server.__file__).with_name("pdf_worker.py"))
    fake = tmp_path / "wrapped" / "personal_dc"
    fake.mkdir(parents=True)
    lines = ["import runpy, sys"]
    if block_pypdf:
        lines.append("sys.modules['pypdf'] = None")
    lines.append(f"runpy.run_path({real!r}, run_name='__main__')")
    (fake / "pdf_worker.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    monkeypatch.setattr(server, "__file__", str(fake / "server.py"))


def test_missing_pypdf_in_the_child_is_reported_as_a_missing_dependency(h3, tmp_path, monkeypatch):
    run_id, digest = _frozen_pdf(h3, ["Invoice 42"])
    with monkeypatch.context() as patch:
        _wrap_worker(tmp_path, patch, block_pypdf=True)
        for _ in range(2):                              # the parser slot is released after the failure
            with pytest.raises(RuntimeError, match="^PDF_PARSER_DEPENDENCY_MISSING$"):
                server.h3_pdf_read(run_id, digest)
    assert server.h3_pdf_read(run_id, digest)["pages"][0]["text"].strip() == "Invoice 42"


def test_the_worker_wrapper_itself_does_not_break_parsing(h3, tmp_path, monkeypatch):
    run_id, digest = _frozen_pdf(h3, ["Invoice 42"])
    _wrap_worker(tmp_path, monkeypatch, block_pypdf=False)
    assert server.h3_pdf_read(run_id, digest)["pages"][0]["text"].strip() == "Invoice 42"


@pytest.mark.parametrize("content", [b"%PDF-1.7\ngarbage", b"not a pdf at all"], ids=["broken-body", "no-header"])
def test_corrupt_pdf_is_still_a_parser_failure(h3, content):
    bad = h3[0].with_name("bad.pdf")
    bad.write_bytes(content)
    frozen = _freeze([*h3[:29], bad])
    with pytest.raises(RuntimeError, match="^PDF_PARSER_FAILED$"):
        server.h3_pdf_read(frozen["run_id"], _digest(bad))


# --------------------------------------------------------------------------- 2b: junctioned PowerShell folders

@pytest.mark.parametrize("folder", ["PowerShell", "WindowsPowerShell", "POWERSHELL"])
def test_junction_named_powershell_to_another_folder_refuses_profiles(fake_user, work, make_junction, folder):
    real = work / "dotfiles"
    real.mkdir()
    keep = real / "Microsoft.PowerShell_profile.ps1"
    keep.write_text("original", encoding="utf-8")
    make_junction(work / folder, real)
    link = str(work / folder)
    for attempt in (
            lambda: server.write_text_file(link + "\\profile.ps1", "forged"),
            lambda: server.write_text_file(link + "\\" + keep.name, "forged", overwrite=True),
            lambda: server.replace_text(link + "\\" + keep.name, "original", "forged"),
            lambda: server.create_directory(link + "\\profile.ps1")):
        with pytest.raises(PolicyError, match="AGENT_OR_STARTUP_LOCATION_PROTECTED"):
            attempt()
    assert keep.read_text(encoding="utf-8") == "original"
    assert [p.name for p in real.iterdir()] == [keep.name]


DEFAULT_PROFILE_FOLDERS = [(documents, folder) for documents in ("Documents", "OneDrive\\Documents")
                           for folder in ("PowerShell", "WindowsPowerShell")]


def _redirected_profile_folder(fake_user, work, make_junction, documents, folder) -> Path:
    """<isolated home>\\<documents>\\<folder> is a junction to a differently named folder."""
    real = work / "dotfiles"
    real.mkdir()
    parent = fake_user.user / documents
    parent.mkdir(parents=True)
    make_junction(parent / folder, real)
    return real


@pytest.mark.parametrize("alias", ["direct", "upper"])
@pytest.mark.parametrize("documents,folder", DEFAULT_PROFILE_FOLDERS)
def test_profile_in_the_target_of_a_default_folder_junction_is_refused_by_target_path(
        fake_user, work, make_junction, documents, folder, alias):
    real = _redirected_profile_folder(fake_user, work, make_junction, documents, folder)
    keep = real / "profile.ps1"
    keep.write_text("original", encoding="utf-8")
    base = str(real).upper() if alias == "upper" else str(real)
    new = base + "\\Microsoft.PowerShell_profile.ps1"
    for attempt in (
            lambda: server.write_text_file(base + "\\profile.ps1", "forged", overwrite=True),
            lambda: server.replace_text(base + "\\profile.ps1", "original", "forged"),
            lambda: server.write_text_file(new, "forged"),
            lambda: server.create_directory(new)):
        with pytest.raises(PolicyError, match="AGENT_OR_STARTUP_LOCATION_PROTECTED"):
            attempt()
    assert keep.read_text(encoding="utf-8") == "original"
    assert [p.name for p in real.iterdir()] == ["profile.ps1"]


@pytest.mark.parametrize("documents,folder", DEFAULT_PROFILE_FOLDERS)
def test_ordinary_files_in_the_target_of_a_default_folder_junction_stay_writable(
        fake_user, work, make_junction, documents, folder):
    real = _redirected_profile_folder(fake_user, work, make_junction, documents, folder)
    for relative in ("script.ps1", "notes.txt", "profile.ps1.txt", "Modules\\profile.ps1"):
        target = real / relative
        server.write_text_file(str(target), "one")
        server.replace_text(str(target), "one", "two")
        server.write_text_file(str(target), "three", overwrite=True)
        assert target.read_text(encoding="utf-8") == "three"
    server.create_directory(str(real / "newdir"))
    assert (real / "newdir").is_dir()
    beside = work / "dotfiles-old" / "profile.ps1"         # a sibling of the target is not the target
    server.write_text_file(str(beside), "ok")
    assert beside.read_text(encoding="utf-8") == "ok"


# =========================================================================== S9 review round 3

# --------------------------------------------------------------------------- 1: scp into a junctioned PowerShell folder

def _recorded_scp(monkeypatch) -> list:
    started = []
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: started.append((a, k)) or {"ok": True})
    return started


@pytest.mark.parametrize("remote", ["r/profile.ps1", "r/Microsoft.PowerShell_profile.ps1", "/srv/x/PROFILE.PS1"])
@pytest.mark.parametrize("folder", ["PowerShell", "WindowsPowerShell", "pOwErShElL"])
def test_ssh_download_into_a_junction_named_powershell_refuses_a_profile_name(
        fake_user, work, make_junction, monkeypatch, folder, remote):
    started = _recorded_scp(monkeypatch)
    real = work / "dotfiles"
    real.mkdir()
    make_junction(work / folder, real)                      # outside the default Documents folders
    link = str(work / folder)
    for spelled in (link, link + "\\", link.replace("\\", "/")):
        with pytest.raises(PolicyError, match="AGENT_OR_STARTUP_LOCATION_PROTECTED"):
            server.ssh_download("any", remote, spelled, overwrite=True)
    assert started == []
    assert list(real.iterdir()) == []


def test_ssh_download_into_a_junction_named_powershell_keeps_an_existing_profile(
        fake_user, work, make_junction, monkeypatch):
    started = _recorded_scp(monkeypatch)
    real = work / "dotfiles"
    real.mkdir()
    keep = real / "profile.ps1"
    keep.write_text("original", encoding="utf-8")
    make_junction(work / "PowerShell", real)
    with pytest.raises(PolicyError, match="AGENT_OR_STARTUP_LOCATION_PROTECTED"):
        server.ssh_download("any", "r/profile.ps1", str(work / "PowerShell"), overwrite=True)
    assert started == []
    assert keep.read_text(encoding="utf-8") == "original"


@pytest.mark.parametrize("folder,junction,name", [
    ("downloads", False, "data.txt"),                       # ordinary folder, ordinary name
    ("downloads", False, "profile.ps1"),                    # a profile name outside any PowerShell folder
    ("alias", True, "profile.ps1"),                         # a junction that is not named PowerShell
    ("PowerShell", True, "script.ps1"),                     # PowerShell junction, not a profile name
])
def test_ssh_download_into_an_ordinary_directory_passes_the_policy(
        fake_user, work, make_junction, monkeypatch, folder, junction, name):
    started = _recorded_scp(monkeypatch)
    real = work / ("target" if junction else folder)
    real.mkdir()
    if junction:
        make_junction(work / folder, real)
    server.ssh_download("any", "r/" + name, str(work / folder), overwrite=True)
    assert len(started) == 1
    args = started[0][0]
    assert os.path.samefile(Path(args[1]).parent, real)     # run_scp(host, local, remote, ...)
    assert Path(args[1]).name == name
    assert args[2] == "r/" + name
    assert started[0][1]["upload"] is False


# --------------------------------------------------------------------------- 2: tunnel-client settings writes

@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
def test_v1_and_v2_writes_refuse_tunnel_client_settings(fake_user, work, make_junction, monkeypatch, alias):
    started = _recorded_scp(monkeypatch)
    real = fake_user.roaming / "tunnel-client"
    (real / "inner").mkdir(parents=True)
    keep_file = real / "inner" / "keep.txt"
    keep_file.write_text("original", encoding="utf-8")
    base = str(real / "inner")
    if alias == "upper":
        base = base.upper()
    elif alias == "junction":
        make_junction(work / "alias", real)
        base = str(work / "alias" / "inner")
    keep, new = base + "\\keep.txt", base + "\\new.txt"
    digest = hashlib.sha256(b"abc").hexdigest()
    attempts = {
        "v1 overwrite": lambda: server.write_text_file(keep, "forged", overwrite=True),
        "v1 create": lambda: server.write_text_file(new, "forged"),
        "v1 replace": lambda: server.replace_text(keep, "original", "forged"),
        "v1 mkdir": lambda: server.create_directory(base + "\\newdir"),
        "v1 download new": lambda: server.ssh_download("any", "r/new.txt", new),
        "v1 download over": lambda: server.ssh_download("any", "r/keep.txt", keep, overwrite=True),
        "v1 download dir": lambda: server.ssh_download("any", "r/keep.txt", base, overwrite=True),
        "v2 upload new": lambda: bt.binary_upload_begin(new, 3, digest),
        "v2 upload existing": lambda: bt.binary_upload_begin(keep, 3, digest),
        "v2 safe_path": lambda: safe_path(new, write=True),
    }
    for label, attempt in attempts.items():
        with pytest.raises(PolicyError, match=WRITE_REFUSALS):
            attempt()
            pytest.fail(label + " was accepted")
    assert started == []
    assert keep_file.read_text(encoding="utf-8") == "original"
    assert [p.name for p in (real / "inner").iterdir()] == ["keep.txt"]
    assert [p.name for p in real.iterdir()] == ["inner"]


def test_a_tunnel_client_folder_that_does_not_exist_yet_cannot_be_created(fake_user):
    target = fake_user.roaming / "tunnel-client"
    for attempt in (lambda: server.create_directory(str(target)),
                    lambda: server.write_text_file(str(target / "a.yaml"), "forged"),
                    lambda: bt.binary_upload_begin(str(target / "a.yaml"), 3, hashlib.sha256(b"abc").hexdigest()),
                    lambda: safe_path(str(target / "a.yaml"), write=True)):
        with pytest.raises(PolicyError, match=WRITE_REFUSALS):
            attempt()
    assert not target.exists()


def test_v1_and_v2_writes_beside_tunnel_client_settings_stay_allowed(fake_user):
    folder = fake_user.roaming / "tunnel-client-notes"
    folder.mkdir()
    server.write_text_file(str(folder / "a.txt"), "ok")
    assert (folder / "a.txt").read_text(encoding="utf-8") == "ok"
    assert safe_path(str(folder / "b.txt"), write=True) == (folder / "b.txt").resolve(strict=False)
    assert bt.binary_upload_begin(str(folder / "c.bin"), 3, hashlib.sha256(b"abc").hexdigest())


# --------------------------------------------------------------------------- ssh_download: folder form and "~"

@pytest.fixture()
def tilde_download(tmp_path, monkeypatch, fake_user, set_policy):
    """Isolated home in which "~name" is a live home reference, and a recorder in place of scp."""
    monkeypatch.setenv("USERNAME", fake_user.user.name)     # otherwise ntpath leaves "~name" unexpanded
    assert Path(os.path.expanduser("~foo")) == tmp_path / "foo"
    set_policy(tmp_path)        # the wrong, expanded destination is allowed too, so only the right one passes
    calls = []

    def record(host, local, remote_path, upload, timeout=600):
        calls.append((host, Path(local), remote_path, upload))
        return {"exit_code": 0}

    monkeypatch.setattr(server, "run_scp", record)
    return types.SimpleNamespace(user=fake_user.user, calls=calls)


@pytest.mark.parametrize("local_path", [".", "./"])
def test_ssh_download_into_the_working_directory_keeps_a_tilde_remote_name(tilde_download, work, monkeypatch,
                                                                          local_path):
    monkeypatch.chdir(work)
    server.ssh_download("any", "/x/~foo", local_path, overwrite=True)     # an existing folder needs it
    assert tilde_download.calls == [("any", work.resolve() / "~foo", "/x/~foo", False)]


@pytest.mark.parametrize("local_path,expected", [("~", ("~foo",)), ("~/saved.txt", ("saved.txt",))])
def test_ssh_download_local_path_starting_with_tilde_still_means_the_home(tilde_download, local_path, expected):
    server.ssh_download("any", "/x/~foo", local_path, overwrite=True)
    assert tilde_download.calls == [("any", tilde_download.user.resolve().joinpath(*expected), "/x/~foo", False)]


def _dot_tilde_folders(tilde_download, work, monkeypatch) -> Path:
    """<cwd>\\~x exists; returns what "~x" means as a home reference ("./~x" keeps that meaning, BL-13)."""
    monkeypatch.chdir(work)
    (work / "~x").mkdir()
    home = tilde_download.user.resolve().parent / "x"       # sibling of the isolated profile
    assert home != work.resolve() / "~x"
    return home


@pytest.mark.parametrize("name", ["data.txt", "~foo"])
@pytest.mark.parametrize("local_path", ["./~x", ".\\~x"])
def test_ssh_download_dot_tilde_path_downloads_into_the_checked_home_folder(tilde_download, work, monkeypatch,
                                                                           local_path, name):
    home = _dot_tilde_folders(tilde_download, work, monkeypatch)
    home.mkdir()
    server.ssh_download("any", "/x/" + name, local_path, overwrite=True)     # an existing folder needs it
    assert tilde_download.calls == [("any", home / name, "/x/" + name, False)]


@pytest.mark.parametrize("name", ["data.txt", "~foo"])
@pytest.mark.parametrize("local_path", ["./~x", ".\\~x"])
def test_ssh_download_dot_tilde_path_without_a_home_folder_targets_the_checked_path(tilde_download, work,
                                                                                   monkeypatch, local_path, name):
    home = _dot_tilde_folders(tilde_download, work, monkeypatch)
    assert not home.exists()
    server.ssh_download("any", "/x/" + name, local_path, overwrite=True)
    assert tilde_download.calls == [("any", home, "/x/" + name, False)]


# =========================================================================== S9 review round 4

ABC_SHA = hashlib.sha256(b"abc").hexdigest()
# The shipped policy already refuses a path whose LAST component is "credentials"; that applies only to
# operations on such a folder itself. Files inside it must be refused by the location rules.
FOLDER_ITSELF = "|Protected file: Credentials$"


def _assert_all_writes_refused(base: str, started: list) -> None:
    """``base`` is a spelling of a protected folder that already holds ``keep.txt``."""
    keep, new = base + "\\keep.txt", base + "\\new.txt"
    attempts = {
        "v1 overwrite": lambda: server.write_text_file(keep, "forged", overwrite=True),
        "v1 create": lambda: server.write_text_file(new, "forged"),
        "v1 replace": lambda: server.replace_text(keep, "original", "forged"),
        "v1 mkdir": lambda: server.create_directory(base + "\\newdir"),
        "v1 download new": lambda: server.ssh_download("any", "r/new.txt", new),
        "v1 download over": lambda: server.ssh_download("any", "r/keep.txt", keep, overwrite=True),
        "v1 download dir": lambda: server.ssh_download("any", "r/other.txt", base, overwrite=True),
        "v2 safe_path existing": lambda: safe_path(keep, write=True),
        "v2 safe_path new": lambda: safe_path(new, write=True),
        "v2 upload existing": lambda: bt.binary_upload_begin(keep, 3, ABC_SHA),
        "v2 upload new": lambda: bt.binary_upload_begin(new, 3, ABC_SHA),
    }
    accepted = []
    for label, attempt in attempts.items():
        try:
            attempt()
        except PolicyError as exc:
            allowed = WRITE_REFUSALS + (FOLDER_ITSELF if label == "v1 download dir" else "")
            assert re.search(allowed, str(exc)), f"{label}: unexpected refusal {exc}"
        else:
            accepted.append(label)
    assert accepted == []
    assert started == []


def _protected_folder(folder: Path) -> Path:
    folder.mkdir(parents=True)
    (folder / "keep.txt").write_text("original", encoding="utf-8")
    return folder


def _assert_untouched(folder: Path) -> None:
    assert [p.name for p in folder.iterdir()] == ["keep.txt"]
    assert (folder / "keep.txt").read_text(encoding="utf-8") == "original"


def _alias_of(alias: str, real: Path, work: Path, make_junction) -> str:
    if alias == "upper":
        return str(real).upper()
    if alias == "junction":
        make_junction(work / "alias", real)
        return str(work / "alias")
    return str(real)


# --------------------------------------------------------------------------- 1: relocated Claude settings

@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
def test_writes_into_a_relocated_claude_config_dir_inside_an_allowed_root_are_refused(
        fake_user, tmp_path, set_policy, work, make_junction, monkeypatch, alias):
    set_policy(work)                                    # the folder is inside an ordinary allowed root
    started = _recorded_scp(monkeypatch)
    real = _protected_folder(work / "my-agent-settings")
    server.write_text_file(str(real / "probe.txt"), "ok")   # ordinary folder until the variable names it
    (real / "probe.txt").unlink()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(real))
    _assert_all_writes_refused(_alias_of(alias, real, work, make_junction), started)
    _assert_untouched(real)
    beside = work / "my-agent-settings-notes.txt"
    server.write_text_file(str(beside), "ok")
    assert beside.read_text(encoding="utf-8") == "ok"


# --------------------------------------------------------------------------- 2: junctioned project agent folders

@pytest.mark.parametrize("spelling", ["lower", "upper", "relative"])
@pytest.mark.parametrize("name", [".claude", ".codex", ".gemini"])
def test_writes_through_a_junctioned_project_agent_folder_are_refused(
        fake_user, set_policy, work, make_junction, monkeypatch, name, spelling):
    set_policy(work)
    started = _recorded_scp(monkeypatch)
    real = _protected_folder(work / "ordinary")
    project = work / "project"
    project.mkdir()
    link = make_junction(project / name, real)
    if spelling == "relative":
        monkeypatch.chdir(project)
        base = name
    else:
        base = str(project / (name.upper() if spelling == "upper" else name))
    keep, new = base + "\\keep.txt", base + "\\new.txt"
    attempts = {
        "v1 overwrite": lambda: server.write_text_file(keep, "forged", overwrite=True),
        "v1 create": lambda: server.write_text_file(new, "forged"),
        "v1 replace": lambda: server.replace_text(keep, "original", "forged"),
        "v1 mkdir": lambda: server.create_directory(base + "\\newdir"),
        "v1 mkdir nested": lambda: server.create_directory(base + "\\a\\b"),
        "v1 download over": lambda: server.ssh_download("any", "r/keep.txt", keep, overwrite=True),
        "v1 download dir": lambda: server.ssh_download("any", "r/other.txt", base, overwrite=True),
        "v2 safe_path existing": lambda: safe_path(keep, write=True),
        "v2 safe_path new": lambda: safe_path(new, write=True),
        "v2 upload new": lambda: bt.binary_upload_begin(new, 3, ABC_SHA),
    }
    accepted = []
    for label, attempt in attempts.items():
        try:
            attempt()
        except PolicyError as exc:
            assert re.search(WRITE_REFUSALS + "|REPARSE_POINT_IN_PATH", str(exc)), f"{label}: {exc}"
        else:
            accepted.append(label)
    assert accepted == []
    assert started == []
    _assert_untouched(real)
    assert os.path.isdir(link)
    # Control: the refusal comes from the requested spelling; the target by its own name is ordinary.
    server.write_text_file(str(real / "own.txt"), "ok")
    assert (real / "own.txt").read_text(encoding="utf-8") == "ok"


# --------------------------------------------------------------------------- 3: Windows credential stores

WINDOWS_STORES = [(base, "Microsoft\\" + name) for base in ("local", "roaming")
                  for name in ("Credentials", "Vault", "Protect", "Crypto")]
WINDOWS_STORES += [("programdata", "Microsoft\\Vault"), ("programdata", "Microsoft\\Crypto")]
CLIENT_WRITE_FOLDERS = [("user", ".docker"), ("user", ".kube"), ("user", ".config\\gcloud"), ("roaming", "gcloud"),
                        ("user", ".config\\gh"), ("roaming", "GitHub CLI")]


def _ids(rows):
    return [f"{b}-{r}" for b, r in rows]


@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
@pytest.mark.parametrize("base,relative", WINDOWS_STORES, ids=_ids(WINDOWS_STORES))
def test_windows_credential_stores_refuse_reading(fake_user, work, make_junction, base, relative, alias):
    real = _protected_folder(getattr(fake_user, base) / relative)
    seen = _alias_of(alias, real, work, make_junction)
    target = seen + "\\keep.txt"
    _assert_binary_reads_refused(target)
    with pytest.raises(PolicyError, match=BINARY_READ_REFUSALS):
        bt.binary_download_chunk(target, expected_sha256=hashlib.sha256(b"original").hexdigest())
    with pytest.raises(PolicyError, match="SENSITIVE_LOCATION_READ_REFUSED"):
        server.read_text_file(target)
    with pytest.raises(PolicyError, match="SENSITIVE_LOCATION_READ_REFUSED" + FOLDER_ITSELF):
        server.list_directory(seen)


@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
@pytest.mark.parametrize("base,relative", WINDOWS_STORES + CLIENT_WRITE_FOLDERS,
                         ids=_ids(WINDOWS_STORES + CLIENT_WRITE_FOLDERS))
def test_credential_stores_and_client_settings_refuse_writing(
        fake_user, work, make_junction, monkeypatch, base, relative, alias):
    started = _recorded_scp(monkeypatch)
    real = _protected_folder(getattr(fake_user, base) / relative)
    _assert_all_writes_refused(_alias_of(alias, real, work, make_junction), started)
    _assert_untouched(real)


@pytest.mark.parametrize("base,relative", WINDOWS_STORES + CLIENT_WRITE_FOLDERS,
                         ids=_ids(WINDOWS_STORES + CLIENT_WRITE_FOLDERS))
def test_a_credential_or_client_folder_that_does_not_exist_yet_cannot_be_created(fake_user, base, relative):
    folder = getattr(fake_user, base) / relative
    with pytest.raises(PolicyError, match=WRITE_REFUSALS + FOLDER_ITSELF):
        server.create_directory(str(folder))
    for attempt in (lambda: server.create_directory(str(folder / "sub")),
                    lambda: server.write_text_file(str(folder / "a.txt"), "forged"),
                    lambda: safe_path(str(folder / "a.txt"), write=True),
                    lambda: bt.binary_upload_begin(str(folder / "a.txt"), 3, ABC_SHA)):
        with pytest.raises(PolicyError, match=WRITE_REFUSALS):
            attempt()
    assert not folder.exists()


@pytest.mark.parametrize("base,relative", [
    ("local", "Microsoft\\Other"), ("roaming", "Microsoft\\Other"), ("local", "Microsoft\\Credentials-notes"),
    ("local", "Vault"), ("user", ".docker-notes"), ("user", ".kube-notes"), ("user", ".config\\gh-notes"),
])
def test_siblings_of_credential_stores_stay_readable_and_writable(fake_user, base, relative):
    folder = _protected_folder(getattr(fake_user, base) / relative)
    keep = str(folder / "keep.txt")
    digest = hashlib.sha256(b"original").hexdigest()
    assert server.read_text_file(keep)["content"] == "original"
    assert "keep.txt" in {row["name"] for row in server.list_directory(str(folder))}
    assert bt.file_info(keep)["sha256"] == digest
    assert base64.b64decode(bt.binary_download_chunk(keep, expected_sha256=digest)["data_base64"]) == b"original"
    server.replace_text(keep, "original", "changed")
    assert (folder / "keep.txt").read_text(encoding="utf-8") == "changed"
    server.write_text_file(str(folder / "new.txt"), "ok")
    server.create_directory(str(folder / "newdir"))
    assert (folder / "new.txt").read_text(encoding="utf-8") == "ok"
    assert (folder / "newdir").is_dir()
    assert safe_path(str(folder / "x.txt"), write=True) == (folder / "x.txt").resolve(strict=False)
    uid = bt.binary_upload_begin(str(folder / "up.bin"), 3, ABC_SHA)["upload_id"]
    bt.binary_upload_chunk(uid, 0, base64.b64encode(b"abc").decode())
    bt.binary_upload_finish(uid)
    assert (folder / "up.bin").read_bytes() == b"abc"


# --------------------------------------------------------------------------- 4: download integrity

OLD_BYTES = b"A" * 200_000
NEW_BYTES = b"B" * 200_000
OLD_SHA = hashlib.sha256(OLD_BYTES).hexdigest()
NEW_SHA = hashlib.sha256(NEW_BYTES).hexdigest()
FIXED_MTIME_NS = 1_600_000_000_000_000_000


def _original(work: Path) -> Path:
    target = work / "data.bin"
    target.write_bytes(OLD_BYTES)
    os.utime(target, ns=(FIXED_MTIME_NS, FIXED_MTIME_NS))
    return target


def _swap_keeping_size_and_mtime(target: Path, how: str) -> None:
    before = target.stat()
    if how == "os.replace":
        other = target.with_name("other.bin")
        other.write_bytes(NEW_BYTES)
        os.utime(other, ns=(before.st_atime_ns, before.st_mtime_ns))
        os.replace(other, target)
    else:
        with target.open("r+b") as stream:
            stream.write(NEW_BYTES)
        os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = target.stat()                       # precondition: size and modification time cannot tell them apart
    assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)
    assert target.read_bytes() == NEW_BYTES


def _prime(target: Path, how: str) -> None:
    if how == "file_info":
        assert bt.file_info(str(target))["sha256"] == OLD_SHA
    else:
        first = bt.binary_download_chunk(str(target), 0, 65536)
        assert first["sha256"] == OLD_SHA
        assert base64.b64decode(first["data_base64"]) == OLD_BYTES[:65536]


@pytest.mark.parametrize("offset", [0, 65536])
@pytest.mark.parametrize("swap", ["os.replace", "in-place"])
@pytest.mark.parametrize("primer", ["file_info", "first_chunk"])
def test_old_digest_is_refused_after_a_same_size_same_mtime_swap(work, primer, swap, offset):
    target = _original(work)
    _prime(target, primer)
    _swap_keeping_size_and_mtime(target, swap)
    with pytest.raises(PolicyError, match="FILE_CHANGED_DURING_TRANSFER"):
        bt.binary_download_chunk(str(target), offset, 65536, expected_sha256=OLD_SHA)


@pytest.mark.parametrize("reader", ["file_info", "chunk"])
@pytest.mark.parametrize("swap", ["os.replace", "in-place"])
@pytest.mark.parametrize("primer", ["file_info", "first_chunk"])
def test_new_digest_is_reported_after_a_same_size_same_mtime_swap(work, primer, swap, reader):
    target = _original(work)
    _prime(target, primer)
    _swap_keeping_size_and_mtime(target, swap)
    if reader == "file_info":
        assert bt.file_info(str(target))["sha256"] == NEW_SHA
    else:
        out = bt.binary_download_chunk(str(target), 65536, 65536)
        assert out["sha256"] == NEW_SHA
        assert base64.b64decode(out["data_base64"]) == NEW_BYTES[65536:131072]
    with pytest.raises(PolicyError, match="FILE_CHANGED_DURING_TRANSFER"):
        bt.binary_download_chunk(str(target), 0, 65536, expected_sha256=OLD_SHA)


def test_every_one_of_many_quick_in_place_swaps_is_noticed(work):
    target = work / "small.bin"
    stale = []
    target.write_bytes(b"0000")
    os.utime(target, ns=(FIXED_MTIME_NS, FIXED_MTIME_NS))
    for index in range(1, 201):
        bt.file_info(str(target))
        data = f"{index:04d}".encode()
        with target.open("r+b") as stream:
            stream.write(data)
        os.utime(target, ns=(FIXED_MTIME_NS, FIXED_MTIME_NS))
        if bt.file_info(str(target))["sha256"] != hashlib.sha256(data).hexdigest():
            stale.append(index)
    assert stale == []


@pytest.mark.parametrize("attack", ["open-for-write", "os.replace"])
@pytest.mark.parametrize("reader", ["file_info", "chunk"])
def test_a_normal_writer_cannot_interleave_while_the_server_reads(work, monkeypatch, reader, attack):
    target = _original(work)
    other = work / "other.bin"
    other.write_bytes(NEW_BYTES)
    real = bt._file_sha256
    outcomes = []

    def hash_then_attack(*args, **kwargs):
        digest = real(*args, **kwargs)
        try:                                            # lands between the digest and the byte read
            if attack == "os.replace":
                os.replace(other, target)
            else:
                with target.open("r+b") as stream:
                    stream.write(NEW_BYTES)
        except PermissionError:
            outcomes.append("refused")
        else:
            outcomes.append("interleaved")
        return digest

    monkeypatch.setattr(bt, "_file_sha256", hash_then_attack)
    if reader == "file_info":
        assert bt.file_info(str(target))["sha256"] == OLD_SHA
    else:
        out = bt.binary_download_chunk(str(target), 65536, 65536, expected_sha256=OLD_SHA)
        assert out["sha256"] == OLD_SHA
        assert base64.b64decode(out["data_base64"]) == OLD_BYTES[65536:131072]
    assert outcomes == ["refused"]
    assert target.read_bytes() == OLD_BYTES
    with target.open("r+b") as stream:                  # the read handle is released afterwards
        stream.write(NEW_BYTES)
    assert target.read_bytes() == NEW_BYTES


def test_an_unchanged_file_downloads_completely_across_several_chunks(work):
    target = _original(work)
    assert bt.file_info(str(target))["sha256"] == OLD_SHA
    received, offset, calls = b"", 0, 0
    while True:
        out = bt.binary_download_chunk(str(target), offset, 65536, expected_sha256=OLD_SHA.upper())
        assert out["sha256"] == OLD_SHA and out["total_bytes"] == len(OLD_BYTES)
        received += base64.b64decode(out["data_base64"])
        offset, calls = out["next_offset"], calls + 1
        if out["eof"]:
            break
        assert calls < 10
    assert calls == 4                                   # ceil(200000 / 65536)
    assert received == OLD_BYTES
    assert bt.file_info(str(target))["sha256"] == OLD_SHA


def _published_with_leftover_staging(work, monkeypatch):
    """Publish an upload while the staging cleanup 'fails', so that a retry of finish is possible."""
    target = work / "up.bin"
    uid = bt.binary_upload_begin(str(target), len(OLD_BYTES[:3000]), hashlib.sha256(OLD_BYTES[:3000]).hexdigest())
    uid = uid["upload_id"]
    bt.binary_upload_chunk(uid, 0, base64.b64encode(OLD_BYTES[:3000]).decode())
    with monkeypatch.context() as patch:
        patch.setattr(bt, "_cleanup", lambda meta, part: None)
        bt.binary_upload_finish(uid)
    assert target.read_bytes() == OLD_BYTES[:3000]
    return uid, target


def test_a_finished_upload_can_be_retried(work, monkeypatch):
    uid, target = _published_with_leftover_staging(work, monkeypatch)
    out = bt.binary_upload_finish(uid)
    assert out["already_published"] is True
    assert out["sha256"] == hashlib.sha256(OLD_BYTES[:3000]).hexdigest()
    assert target.read_bytes() == OLD_BYTES[:3000]


@pytest.mark.parametrize("swap", ["os.replace", "in-place"])
def test_retried_finish_refuses_a_published_file_swapped_behind_the_same_size_and_mtime(work, monkeypatch, swap):
    uid, target = _published_with_leftover_staging(work, monkeypatch)
    bt.file_info(str(target))                           # the digest of the published bytes is now known
    before = target.stat()
    forged = b"C" * before.st_size
    if swap == "os.replace":
        other = target.with_name("other.bin")
        other.write_bytes(forged)
        os.utime(other, ns=(before.st_atime_ns, before.st_mtime_ns))
        os.replace(other, target)
    else:
        target.write_bytes(forged)
        os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
    with pytest.raises(PolicyError, match="PUBLISHED_TARGET_CHANGED"):
        bt.binary_upload_finish(uid)
    assert target.read_bytes() == forged


# =========================================================================== S9 review round 5

ROUND5_READ = ("SENSITIVE_(LOCATION|FILE)_READ_REFUSED|PROTECTED_LOCATION|Protected (file|path)|PROTECTED_PATH"
               "|REPARSE_POINT_IN_PATH")         # the v2 layer refuses a junction before it looks at the target

# --------------------------------------------------------------------------- 1: copies of client settings files

CLIENT_COPIES = [".claude.json.backup", ".claude.json.tmp.123", ".credentials.json.bak", ".CLAUDE.JSON.BACKUP",
                 ".Claude.Json.Tmp.123", ".CREDENTIALS.JSON.BAK", ".claude.json.old.json",
                 ".credentials.json.copy.txt"]


@pytest.mark.parametrize("policy", ["shipped", "minimal"])
@pytest.mark.parametrize("name", CLIENT_COPIES)
def test_copies_of_client_settings_files_refuse_read_write_and_transfer(
        fake_user, tmp_path, set_policy, work, monkeypatch, name, policy):
    if policy == "minimal":                             # no name list in the policy: the built-in rule alone
        set_policy(tmp_path)
    started = _recorded_scp(monkeypatch)
    folder = _protected_folder(work / "plain")
    target, absent = folder / name, folder / "sub" / name
    target.write_text("secret-material", encoding="utf-8")
    attempts = {
        "v1 read": lambda: server.read_text_file(str(target)),
        "v1 overwrite": lambda: server.write_text_file(str(target), "forged", overwrite=True),
        "v1 replace": lambda: server.replace_text(str(target), "secret", "forged"),
        "v1 create": lambda: server.write_text_file(str(absent), "forged"),
        "v1 ssh upload": lambda: server.ssh_upload("any", str(target), "/srv/x"),
        "v1 download over": lambda: server.ssh_download("any", "r/x.txt", str(target), overwrite=True),
        "v1 download new": lambda: server.ssh_download("any", "r/x.txt", str(absent)),
        "v1 download dir": lambda: server.ssh_download("any", "r/" + name, str(folder), overwrite=True),
        "v2 file_info": lambda: bt.file_info(str(target)),
        "v2 download": lambda: bt.binary_download_chunk(str(target)),
        "v2 upload": lambda: bt.binary_upload_begin(str(absent), 3, ABC_SHA),
    }
    accepted = []
    for label, attempt in attempts.items():
        try:
            attempt()
        except PolicyError as exc:
            assert re.search(ROUND5_READ, str(exc)), f"{label}: unexpected refusal {exc}"
        else:
            accepted.append(label)
    assert accepted == []
    assert started == []
    assert target.read_text(encoding="utf-8") == "secret-material"
    assert sorted(p.name for p in folder.iterdir()) == sorted(["keep.txt", name])


@pytest.mark.parametrize("name", [".claude.json.backup", ".CREDENTIALS.JSON.BAK", ".claude.json.old.json",
                                  ".credentials.json.copy.txt", ".claude.json"])
def test_upload_under_the_extra_download_root_refuses_client_settings_copies(tmp_path, work, monkeypatch, name):
    extra = tmp_path / "downloads"                      # outside the only allowed root (<tmp>/work)
    extra.mkdir()
    monkeypatch.setattr(bt, "_EXTRA_ROOTS", [str(extra)])
    with pytest.raises(PolicyError, match="PROTECTED_PATH"):
        bt.binary_upload_begin(str(extra / name), 3, ABC_SHA)
    assert list(extra.iterdir()) == []
    bt.binary_upload_begin(str(extra / "claude.json"), 3, ABC_SHA)      # control: the extra root itself works
    bt.binary_upload_begin(str(extra / "notes.claude.json"), 3, ABC_SHA)


@pytest.mark.parametrize("root", ["allowed", "extra"])
@pytest.mark.parametrize("name", ["claude.json", "notes.claude.json", "Claude.JSON", "credentials.json.notes.txt",
                                  "my.credentials.json.txt"])
def test_similar_file_names_stay_usable(fake_user, tmp_path, work, monkeypatch, name, root):
    if root == "extra":
        extra = tmp_path / "downloads"
        extra.mkdir()
        monkeypatch.setattr(bt, "_EXTRA_ROOTS", [str(extra)])
        uid = bt.binary_upload_begin(str(extra / name), 3, ABC_SHA)["upload_id"]
        bt.binary_upload_chunk(uid, 0, base64.b64encode(b"abc").decode())
        bt.binary_upload_finish(uid)
        assert (extra / name).read_bytes() == b"abc"
        return
    target = work / name
    server.write_text_file(str(target), "one")
    server.write_text_file(str(target), "two", overwrite=True)
    server.replace_text(str(target), "two", "three")
    assert server.read_text_file(str(target))["content"] == "three"
    digest = hashlib.sha256(b"three").hexdigest()
    assert bt.file_info(str(target))["sha256"] == digest
    assert base64.b64decode(bt.binary_download_chunk(str(target), expected_sha256=digest)["data_base64"]) == b"three"
    if name.endswith((".json", ".JSON", ".txt")):
        uid = bt.binary_upload_begin(str(work / "up" / name), 3, ABC_SHA)["upload_id"]
        bt.binary_upload_chunk(uid, 0, base64.b64encode(b"abc").decode())
        bt.binary_upload_finish(uid)
        assert (work / "up" / name).read_bytes() == b"abc"


# --------------------------------------------------------------------------- 2: cloud and GnuPG locations

HOME_STORES = [("user", ".aws"), ("user", ".azure"), ("user", ".gnupg"), ("roaming", "gnupg"),
               ("user", ".AWS"), ("roaming", "GnuPG")]


def _assert_folder_reads_refused(seen: str) -> None:
    target = seen + "\\keep.txt"
    for attempt in (lambda: server.read_text_file(target), lambda: bt.file_info(target),
                    lambda: bt.binary_download_chunk(target), lambda: server.list_directory(seen),
                    lambda: server.ssh_upload("any", target, "/srv/x")):
        with pytest.raises(PolicyError, match=ROUND5_READ):
            attempt()


def _assert_folder_writes_refused(seen: str, started: list) -> None:
    keep, new = seen + "\\keep.txt", seen + "\\new.txt"
    attempts = {
        "v1 overwrite": lambda: server.write_text_file(keep, "forged", overwrite=True),
        "v1 create": lambda: server.write_text_file(new, "forged"),
        "v1 replace": lambda: server.replace_text(keep, "original", "forged"),
        "v1 mkdir": lambda: server.create_directory(seen + "\\newdir"),
        "v1 download new": lambda: server.ssh_download("any", "r/new.txt", new),
        "v1 download over": lambda: server.ssh_download("any", "r/keep.txt", keep, overwrite=True),
        "v1 download dir": lambda: server.ssh_download("any", "r/other.txt", seen, overwrite=True),
        "v2 safe_path": lambda: safe_path(new, write=True),
        "v2 upload": lambda: bt.binary_upload_begin(new, 3, ABC_SHA),
    }
    accepted = []
    for label, attempt in attempts.items():
        try:
            attempt()
        except PolicyError as exc:
            assert re.search(WRITE_REFUSALS + "|Protected path component|PROTECTED_PATH|REPARSE_POINT_IN_PATH",
                             str(exc)), f"{label}: {exc}"
        else:
            accepted.append(label)
    assert accepted == []
    assert started == []


@pytest.mark.parametrize("policy", ["shipped", "minimal"])
@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
@pytest.mark.parametrize("base,relative", HOME_STORES, ids=_ids(HOME_STORES))
def test_home_cloud_and_gnupg_folders_refuse_read_and_write(
        fake_user, tmp_path, set_policy, work, make_junction, monkeypatch, base, relative, alias, policy):
    if policy == "minimal":
        set_policy(tmp_path)
    started = _recorded_scp(monkeypatch)
    real = _protected_folder(getattr(fake_user, base) / relative)
    seen = _alias_of(alias, real, work, make_junction)
    _assert_folder_reads_refused(seen)
    _assert_folder_writes_refused(seen, started)
    _assert_untouched(real)


@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
@pytest.mark.parametrize("variable", ["AZURE_CONFIG_DIR", "GNUPGHOME"])
def test_relocated_cloud_and_gnupg_folders_refuse_read_and_write(
        fake_user, work, make_junction, monkeypatch, variable, alias):
    started = _recorded_scp(monkeypatch)
    real = _protected_folder(work / "relocated")
    assert server.read_text_file(str(real / "keep.txt"))["content"] == "original"   # ordinary until named
    monkeypatch.setenv(variable, str(real))
    seen = _alias_of(alias, real, work, make_junction)
    _assert_folder_reads_refused(seen)
    _assert_folder_writes_refused(seen, started)
    _assert_untouched(real)
    server.write_text_file(str(work / "relocated-notes.txt"), "ok")
    assert server.read_text_file(str(work / "relocated-notes.txt"))["content"] == "ok"


RELOCATED_FILES = ["AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "KUBECONFIG", "KUBECONFIG-first-of-list",
                   "KUBECONFIG-last-of-list"]


@pytest.mark.parametrize("exists", [True, False], ids=["existing", "not-yet-created"])
@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
@pytest.mark.parametrize("case", RELOCATED_FILES)
def test_relocated_credential_files_refuse_read_and_write(
        fake_user, work, make_junction, monkeypatch, case, alias, exists):
    started = _recorded_scp(monkeypatch)
    folder = _protected_folder(work / "relocated")
    real = folder / "named.txt"
    if exists:
        real.write_text("secret-material", encoding="utf-8")
    other = str(work / "elsewhere" / "other.yaml")
    value = {"KUBECONFIG-first-of-list": f"{real};{other}",
             "KUBECONFIG-last-of-list": f"{other};;{real};"}.get(case, str(real))
    monkeypatch.setenv(case.split("-")[0], value)
    seen = _alias_of(alias, folder, work, make_junction) + "\\named.txt"
    if alias == "upper":
        seen = str(real).upper()
    writes = [
        lambda: server.write_text_file(seen, "forged", overwrite=True),
        lambda: server.ssh_download("any", "r/x.txt", seen, overwrite=True),
        lambda: safe_path(seen, write=True),
        lambda: bt.binary_upload_begin(seen, 3, ABC_SHA),
    ]
    reads = []
    if exists:
        writes.append(lambda: server.replace_text(seen, "secret", "forged"))
        reads = [lambda: server.read_text_file(seen), lambda: bt.file_info(seen),
                 lambda: bt.binary_download_chunk(seen), lambda: server.ssh_upload("any", seen, "/srv/x")]
    for attempt in reads:
        with pytest.raises(PolicyError, match=ROUND5_READ):
            attempt()
    for attempt in writes:
        with pytest.raises(PolicyError, match=WRITE_REFUSALS + "|REPARSE_POINT_IN_PATH"):
            attempt()
    assert started == []
    assert real.exists() is exists
    if exists:
        assert real.read_text(encoding="utf-8") == "secret-material"
    # Only the named file is protected: its neighbour and an unrelated file in the working directory are not.
    assert server.read_text_file(str(folder / "keep.txt"))["content"] == "original"
    server.replace_text(str(folder / "keep.txt"), "original", "changed")
    monkeypatch.chdir(work)
    server.write_text_file(str(work / "unrelated.txt"), "ok")
    assert server.read_text_file(str(work / "unrelated.txt"))["content"] == "ok"


# --------------------------------------------------------------------------- 3: digest while a writer is open

def _change_time_of(path: Path) -> int:
    """FILE_BASIC_INFO.ChangeTime, queried independently of the code under test."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    info = (ctypes.c_longlong * 5)()
    query = ctypes.WinDLL("kernel32", use_last_error=True).GetFileInformationByHandleEx
    query.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    with path.open("rb") as handle:
        assert query(msvcrt.get_osfhandle(handle.fileno()), 0, ctypes.byref(info), ctypes.sizeof(info))
    return info[3]


def _stop_timestamp_updates(stream) -> None:
    """-1 in LastWriteTime / ChangeTime: writes through this handle no longer move them."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _BasicInfo(ctypes.Structure):
        _fields_ = [("created", ctypes.c_longlong), ("accessed", ctypes.c_longlong),
                    ("written", ctypes.c_longlong), ("changed", ctypes.c_longlong),
                    ("attributes", wintypes.DWORD)]

    setter = ctypes.WinDLL("kernel32", use_last_error=True).SetFileInformationByHandle
    setter.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    info = _BasicInfo(0, -1, -1, -1, 0)
    assert setter(msvcrt.get_osfhandle(stream.fileno()), 0, ctypes.byref(info), ctypes.sizeof(info)), \
        ctypes.WinError(ctypes.get_last_error())


def _check_current(target: Path, data: bytes) -> None:
    digest = hashlib.sha256(data).hexdigest()
    assert bt.file_info(str(target))["sha256"] == digest
    out = bt.binary_download_chunk(str(target), 65536, 65536, expected_sha256=digest)
    assert out["sha256"] == digest
    assert base64.b64decode(out["data_base64"]) == data[65536:131072]


@pytest.mark.parametrize("primed", ["before-writer", "with-writer"])
@pytest.mark.parametrize("times", ["restored-with-utime", "frozen-on-the-writer-handle"])
def test_digest_is_current_after_a_rewrite_through_a_still_open_writer(work, times, primed):
    target = _original(work)
    if primed == "before-writer":
        _check_current(target, OLD_BYTES)
    with open(target, "r+b", buffering=0) as writer:
        if times == "frozen-on-the-writer-handle":
            _stop_timestamp_updates(writer)
        if primed == "with-writer":
            _check_current(target, OLD_BYTES)
        previous = OLD_BYTES
        for fill in (b"B", b"C", b"D"):
            before = (target.stat().st_size, target.stat().st_mtime_ns, _change_time_of(target))
            data = fill * len(OLD_BYTES)
            writer.seek(0)
            assert writer.write(data) == len(data)
            if times == "restored-with-utime":
                os.utime(target, ns=(FIXED_MTIME_NS, FIXED_MTIME_NS))
                assert (target.stat().st_size, target.stat().st_mtime_ns) == before[:2]
            else:                                       # nothing the identity can see has moved
                assert (target.stat().st_size, target.stat().st_mtime_ns, _change_time_of(target)) == before
            with pytest.raises(PolicyError, match="FILE_CHANGED_DURING_TRANSFER"):
                bt.binary_download_chunk(str(target), 0, 65536,
                                         expected_sha256=hashlib.sha256(previous).hexdigest())
            _check_current(target, data)
            previous = data
    if times == "restored-with-utime":
        _check_current(target, previous)                # and after the writer has gone


def test_a_digest_cached_before_a_timestamp_freezing_writer_is_not_served_after_it_closes(work):
    """Deliberate case, beyond the plain criterion: the writer was seen by the server while it was open."""
    target = _original(work)
    _check_current(target, OLD_BYTES)
    with open(target, "r+b", buffering=0) as writer:
        _stop_timestamp_updates(writer)
        writer.write(NEW_BYTES)
        _check_current(target, NEW_BYTES)
    _check_current(target, NEW_BYTES)


def test_an_idle_open_writer_does_not_stop_a_complete_download(work):
    target = _original(work)
    with open(target, "r+b", buffering=0):
        assert bt.file_info(str(target))["sha256"] == OLD_SHA
        received, offset = b"", 0
        for _ in range(4):                              # ceil(200000 / 65536)
            out = bt.binary_download_chunk(str(target), offset, 65536, expected_sha256=OLD_SHA)
            received += base64.b64decode(out["data_base64"])
            offset = out["next_offset"]
        assert out["eof"] is True
    assert received == OLD_BYTES


def test_two_server_reads_of_one_file_do_not_exclude_each_other(work):
    target = _original(work)
    with ThreadPoolExecutor(max_workers=8) as pool:
        digests = list(pool.map(lambda _: bt.file_info(str(target))["sha256"], range(64)))
    assert digests == [OLD_SHA] * 64


# --------------------------------------------------------------------------- 4: project tools and .claude junctions

@pytest.fixture()
def agent_project(fake_user, shipped_policy, tmp_path, set_policy, work, make_junction, monkeypatch):
    set_policy(work)
    real = work / "ordinary-repo"
    (real / "sub").mkdir(parents=True)
    (real / "keep.txt").write_text("original", encoding="utf-8")
    (real / "sub" / "keep.txt").write_text("original", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(real)], check=True, capture_output=True)
    holder = work / "holder"
    holder.mkdir()
    link = make_junction(holder / ".claude", real)
    plain_link = make_junction(work / "plain-link", real)
    (shipped_policy / "config" / "projects.json").write_text(json.dumps({"projects": {
        "AgentRepo": str(link), "AgentSub": str(link / "sub"), "Ordinary": str(real),
        "PlainLink": str(plain_link)}}), encoding="utf-8")
    calls = []
    monkeypatch.setattr(server, "run", lambda *args, **kwargs: calls.append(args) or {"exit_code": 0})
    return types.SimpleNamespace(real=real, holder=holder, link=link, plain_link=plain_link, calls=calls)


def _project_writes(project: str) -> dict:
    return {
        "git_create_branch": lambda: server.git_create_branch(project, "feature-x"),
        "git_commit": lambda: server.git_commit(project, "message"),
        "git_stage_paths": lambda: server.git_stage_paths(project, ["keep.txt"]),
        "run_project_tests npm": lambda: server.run_project_tests(project, "npm_test"),
        "run_project_tests pytest": lambda: server.run_project_tests(project, "pytest"),
    }


AGENT_SPELLINGS = ["path", "path-upper", "path-sub", "relative", "name", "name-upper", "name-sub"]


def _agent_spelling(kind, agent_project, monkeypatch) -> str:
    if kind == "relative":
        monkeypatch.chdir(agent_project.holder)
        return ".claude"
    return {"path": str(agent_project.link), "path-upper": str(agent_project.link).upper(),
            "path-sub": str(agent_project.link / "sub"), "name": "AgentRepo", "name-upper": "AGENTREPO",
            "name-sub": "agentsub"}[kind]


@pytest.mark.parametrize("tool", list(_project_writes("x")))
@pytest.mark.parametrize("kind", AGENT_SPELLINGS)
def test_project_write_tools_refuse_a_claude_junction_to_a_repository(agent_project, monkeypatch, kind, tool):
    project = _agent_spelling(kind, agent_project, monkeypatch)
    with pytest.raises(PolicyError, match="AGENT_OR_STARTUP_LOCATION_PROTECTED"):
        _project_writes(project)[tool]()
    assert agent_project.calls == []


@pytest.mark.parametrize("target", ["through-the-target-folder", "through-an-ordinary-junction"])
@pytest.mark.parametrize("kind", ["path", "name"])
def test_stage_refuses_a_claude_junction_project_even_with_an_absolute_file_path_elsewhere(
        agent_project, monkeypatch, kind, target):
    project = _agent_spelling(kind, agent_project, monkeypatch)
    base = agent_project.real if target == "through-the-target-folder" else agent_project.plain_link
    with pytest.raises(PolicyError, match="AGENT_OR_STARTUP_LOCATION_PROTECTED"):
        server.git_stage_paths(project, [str(base / "keep.txt")])
    assert agent_project.calls == []


@pytest.mark.parametrize("kind", ["path", "name", "name-lower", "junction-path", "junction-name"])
def test_project_write_tools_keep_working_for_an_ordinary_project(agent_project, kind):
    project = {"path": str(agent_project.real), "name": "Ordinary", "name-lower": "ordinary",
               "junction-path": str(agent_project.plain_link), "junction-name": "PlainLink"}[kind]
    server.git_create_branch(project, "feature-x")
    server.git_commit(project, "message")
    server.git_stage_paths(project, ["keep.txt", str(agent_project.real / "sub" / "keep.txt")])
    server.run_project_tests(project, "npm_test")
    assert [(c[0], list(c[1]), Path(c[2])) for c in agent_project.calls] == [
        ("git", ["switch", "-c", "feature-x"], agent_project.real),
        ("git", ["commit", "-m", "message"], agent_project.real),
        ("git", ["add", "--", "keep.txt", "sub\\keep.txt"], agent_project.real),
        ("npm.cmd", ["test"], agent_project.real),
    ]


# =========================================================================== S9 review round 6

@pytest.mark.parametrize("kind", AGENT_SPELLINGS)
def test_git_push_refuses_a_claude_junction_to_a_repository(agent_project, monkeypatch, kind):
    calls = []
    monkeypatch.setattr(server, "run", lambda *args, **kwargs: calls.append(args)
                        or {"exit_code": 0, "stdout": "origin\n"})
    project = _agent_spelling(kind, agent_project, monkeypatch)
    with pytest.raises(PolicyError, match="AGENT_OR_STARTUP_LOCATION_PROTECTED"):
        server.git_push(project, "origin", "HEAD")
    assert calls == []                                  # not even the remote listing is started


@pytest.mark.parametrize("kind", ["path", "name", "junction-path", "junction-name"])
def test_git_push_keeps_working_for_an_ordinary_project(agent_project, monkeypatch, kind):
    calls = []
    monkeypatch.setattr(server, "run", lambda *args, **kwargs: calls.append(args)
                        or {"exit_code": 0, "stdout": "origin\n"})
    project = {"path": str(agent_project.real), "name": "Ordinary",
               "junction-path": str(agent_project.plain_link), "junction-name": "PlainLink"}[kind]
    assert server.git_push(project, "origin", "HEAD")["exit_code"] == 0
    assert [(c[0], list(c[1]), Path(c[2])) for c in calls] == [
        ("git", ["remote"], agent_project.real), ("git", ["push", "origin", "HEAD"], agent_project.real)]


def _rewrite_with_frozen_times(target: Path, offset: int, data: bytes) -> None:
    """Open, freeze the timestamps, rewrite in place and close: size, mtime and change time all stay."""
    before = (target.stat().st_size, target.stat().st_mtime_ns, _change_time_of(target))
    with open(target, "r+b", buffering=0) as writer:
        _stop_timestamp_updates(writer)
        writer.seek(offset)
        assert writer.write(data) == len(data)
    assert (target.stat().st_size, target.stat().st_mtime_ns, _change_time_of(target)) == before


@pytest.mark.parametrize("expected", [True, False], ids=["with-expected-digest", "without-expected-digest"])
@pytest.mark.parametrize("final", [(196608, 65536), (196608, 3392), (200000, 65536)],
                         ids=["short-last-chunk", "exactly-to-the-end", "empty-chunk-at-the-end"])
@pytest.mark.parametrize("region", ["already-delivered", "not-yet-delivered"])
def test_final_chunk_fails_after_a_timestamp_freezing_rewrite_between_chunks(work, region, final, expected):
    target = _original(work)
    sha = OLD_SHA if expected else ""
    assert bt.binary_download_chunk(str(target), 0, 65536)["sha256"] == OLD_SHA
    _rewrite_with_frozen_times(target, 0 if region == "already-delivered" else 199_000, b"Z" * 1000)
    with pytest.raises(PolicyError, match="FILE_CHANGED_DURING_TRANSFER"):
        bt.binary_download_chunk(str(target), final[0], final[1], expected_sha256=sha)


@pytest.mark.parametrize("writer_state", ["closed", "still-open"])
def test_a_sequential_download_cannot_complete_across_a_timestamp_freezing_rewrite(work, writer_state):
    target = _original(work)
    first = bt.binary_download_chunk(str(target), 0, 65536)
    offset, completed = first["next_offset"], False
    with open(target, "r+b", buffering=0) as writer:
        _stop_timestamp_updates(writer)
        writer.seek(100_000)
        writer.write(b"Z" * 1000)
        if writer_state == "closed":
            writer.close()
        with pytest.raises(PolicyError, match="FILE_CHANGED_DURING_TRANSFER"):
            while not completed:
                out = bt.binary_download_chunk(str(target), offset, 65536, expected_sha256=first["sha256"])
                offset, completed = out["next_offset"], out["eof"]
    assert completed is False                           # the client never receives an end-of-file answer


def test_one_large_chunk_to_the_end_after_a_timestamp_freezing_rewrite_fails(work):
    target = _original(work)
    assert bt.binary_download_chunk(str(target), 0, 65536)["sha256"] == OLD_SHA     # now cached
    _rewrite_with_frozen_times(target, 0, NEW_BYTES)
    with pytest.raises(PolicyError, match="FILE_CHANGED_DURING_TRANSFER"):
        bt.binary_download_chunk(str(target), 8192, 192 * 1024, expected_sha256=OLD_SHA)    # 8192 + 196608 > size


# =========================================================================== S9 review round 7

# --------------------------------------------------------------------------- 1: retried finish, frozen timestamps

@pytest.mark.parametrize("primed", ["file-info", "download", "earlier-retried-finish"])
def test_retried_finish_refuses_a_published_file_rewritten_with_frozen_timestamps(work, monkeypatch, primed):
    uid, target = _published_with_leftover_staging(work, monkeypatch)
    published = hashlib.sha256(OLD_BYTES[:3000]).hexdigest()
    if primed == "file-info":
        assert bt.file_info(str(target))["sha256"] == published
    elif primed == "download":
        assert bt.binary_download_chunk(str(target))["sha256"] == published
    else:
        with monkeypatch.context() as patch:              # the cleanup 'fails' again: one more retry is possible
            patch.setattr(bt, "_cleanup", lambda meta, part: None)
            assert bt.binary_upload_finish(uid)["sha256"] == published
    forged = b"C" * 3000
    _rewrite_with_frozen_times(target, 0, forged)         # asserts size, mtime and change time did not move
    for _ in range(2):                                    # the refusal neither publishes nor wears off
        with pytest.raises(PolicyError, match="PUBLISHED_TARGET_CHANGED"):
            bt.binary_upload_finish(uid)
    assert target.read_bytes() == forged
    # Control: once the published bytes are back (timestamps still frozen) the same retry succeeds.
    _rewrite_with_frozen_times(target, 0, OLD_BYTES[:3000])
    out = bt.binary_upload_finish(uid)
    assert (out["already_published"], out["sha256"]) == (True, published)


# --------------------------------------------------------------------------- 2: credential files named by variables

TOKEN_VARIABLES = ["GOOGLE_APPLICATION_CREDENTIALS", "AWS_WEB_IDENTITY_TOKEN_FILE"]


@pytest.mark.parametrize("exists", [True, False], ids=["existing", "not-yet-created"])
@pytest.mark.parametrize("alias", ["direct", "upper", "junction"])
@pytest.mark.parametrize("variable", TOKEN_VARIABLES)
def test_cloud_token_files_named_by_a_variable_refuse_read_and_write(
        fake_user, work, make_junction, monkeypatch, variable, alias, exists):
    for name in TOKEN_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    started = _recorded_scp(monkeypatch)
    folder = _protected_folder(work / "relocated")
    real = folder / "named.txt"                           # nothing in the name itself is protected
    server.write_text_file(str(real), "secret-material")
    assert server.read_text_file(str(real))["content"] == "secret-material"     # ordinary until named
    if not exists:
        real.unlink()
    monkeypatch.setenv(variable, str(real))
    seen = _alias_of(alias, folder, work, make_junction) + "\\named.txt"
    if alias == "upper":
        seen = str(real).upper()
    writes = {
        "v1 overwrite": lambda: server.write_text_file(seen, "forged", overwrite=True),
        "v1 download over": lambda: server.ssh_download("any", "r/x.txt", seen, overwrite=True),
        "v1 download dir": lambda: server.ssh_download("any", "r/named.txt", str(Path(seen).parent), overwrite=True),
        "v2 safe_path": lambda: safe_path(seen, write=True),
        "v2 upload": lambda: bt.binary_upload_begin(seen, 3, ABC_SHA),
    }
    reads = {}
    if exists:
        writes["v1 replace"] = lambda: server.replace_text(seen, "secret", "forged")
        reads = {"v1 read": lambda: server.read_text_file(seen), "v2 file_info": lambda: bt.file_info(seen),
                 "v2 download": lambda: bt.binary_download_chunk(seen),
                 "v1 ssh upload": lambda: server.ssh_upload("any", seen, "/srv/x")}
    for attempts, expected in ((reads, ROUND5_READ), (writes, WRITE_REFUSALS + "|REPARSE_POINT_IN_PATH")):
        accepted = []
        for label, attempt in attempts.items():
            try:
                attempt()
            except PolicyError as exc:
                assert re.search(expected, str(exc)), f"{label}: unexpected refusal {exc}"
            else:
                accepted.append(label)
        assert accepted == []
    assert started == []
    assert real.exists() is exists
    if exists:
        assert real.read_text(encoding="utf-8") == "secret-material"
    # Only the named file is protected.
    assert server.read_text_file(str(folder / "keep.txt"))["content"] == "original"
    server.write_text_file(str(folder / "neighbour.txt"), "ok")
    assert (folder / "neighbour.txt").read_text(encoding="utf-8") == "ok"


# --------------------------------------------------------------------------- 3: list_directory hides protected names

HIDDEN_COPIES = [".claude.json.backup", ".claude.json.tmp.123", ".Claude.Json.old.json", ".credentials.json.bak",
                 ".CREDENTIALS.JSON.copy.txt"]
HIDDEN_BY_ANY_POLICY = [*HIDDEN_COPIES, ".env", ".env.local", "id_rsa", ".npmrc", ".git-credentials"]
LOOKALIKES = ["claude.json", "notes.claude.json", "my.credentials.json.txt", "readme.txt"]


@pytest.mark.parametrize("policy", ["shipped", "minimal"])
def test_list_directory_hides_protected_names_and_client_settings_copies(fake_user, tmp_path, set_policy, work, policy):
    if policy == "minimal":
        set_policy(tmp_path)
    folder = work / "listing"
    folder.mkdir()
    hidden = list(HIDDEN_BY_ANY_POLICY)
    if policy == "shipped":                               # names from the checkout's config/policy.json
        hidden += [".claude.json", ".credentials.json", "secrets.json", "hosts.yml"]
    for name in [*hidden, *LOOKALIKES]:
        (folder / name).write_text("secret-material", encoding="utf-8")
    for name in (".git", ".claude.json.d", "sub"):
        (folder / name).mkdir()
    visible = {*LOOKALIKES, "sub"}
    assert {row["name"] for row in server.list_directory(str(folder))} == visible
    # Hidden entries do not use up the limit.
    limited = server.list_directory(str(folder), limit=len(visible))
    assert {row["name"] for row in limited} == visible


# =========================================================================== git_stage_paths takes paths literally

PROTECTED_UNTRACKED = [".env", ".claude/settings.local.json"]
GLOB_INPUTS = ["[.]env", ".en?", ".claud?/settings.local.json", "*"]


def _git_out(repo: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    done = subprocess.run(["git", *args], cwd=str(repo), env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, (args, done.stderr)
    return done.stdout


def _cached(repo: Path) -> list[str]:
    return sorted(filter(None, _git_out(repo, "diff", "--cached", "--no-renames", "--name-only", "-z").split("\0")))


def _put(repo: Path, relative: str, text: str = "content\n") -> None:
    (repo / relative).parent.mkdir(parents=True, exist_ok=True)
    (repo / relative).write_text(text, encoding="utf-8")


@pytest.fixture()
def literal_repo(fake_user, shipped_policy, work, tmp_path):
    """A real repository under the shipped policy; the server runs the real git."""
    (shipped_policy / "config" / "projects.json").write_text(json.dumps({"projects": {}}), encoding="utf-8")
    repo = work / "literal-repo"
    repo.mkdir()
    _git_out(repo, "init", "-q", "-b", "main")
    for key, value in (("user.name", "t"), ("user.email", "t@example.invalid"), ("core.autocrlf", "false"),
                       # No machine-wide ignore file may hide the protected files from the git under test.
                       ("core.excludesFile", str(tmp_path / "no-excludes"))):
        _git_out(repo, "config", key, value)
    _put(repo, "a.txt")
    _git_out(repo, "add", "a.txt")
    _git_out(repo, "commit", "-q", "-m", "init")
    return repo


@pytest.mark.parametrize("form", ["relative", "absolute", "after-an-ordinary-file"])
@pytest.mark.parametrize("pattern", GLOB_INPUTS)
def test_stage_takes_a_pattern_literally_and_stages_no_protected_file(literal_repo, pattern, form):
    repo = literal_repo
    _put(repo, "c.txt")
    for relative in PROTECTED_UNTRACKED:
        _put(repo, relative, "secret-material\n")
    untracked = _git_out(repo, "ls-files", "--others", "--exclude-standard").split()
    assert set(PROTECTED_UNTRACKED) <= set(untracked)                  # untracked and not ignored
    # control: read as a glob, this input does reach a protected file
    expanded = _git_out(repo, "add", "--dry-run", "--", pattern)
    assert any(f"add '{p}'" in expanded for p in PROTECTED_UNTRACKED), expanded
    spelled = str(repo) + os.sep + pattern.replace("/", os.sep) if form == "absolute" else pattern
    paths = ["c.txt", spelled] if form == "after-an-ordinary-file" else [spelled]
    try:
        result = server.git_stage_paths(str(repo), paths)
    except (PolicyError, ValueError, OSError):
        pass                                                            # refused before git ran
    else:
        assert result["exit_code"] not in (0, None), result
        assert "did not match any files" in result["stderr"] or "Invalid" in result["stderr"], result
    assert _cached(repo) == []
    assert server.git_stage_paths(str(repo), ["c.txt"])["exit_code"] == 0    # control: the project is stageable
    assert _cached(repo) == ["c.txt"]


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
def test_stage_stages_exactly_what_was_named(literal_repo, case):
    repo = literal_repo
    for relative in ("gone.txt", "[old].txt", "o.txt"):
        _put(repo, relative)
    _git_out(repo, "--literal-pathspecs", "add", "--", "gone.txt", "[old].txt", "o.txt")
    _git_out(repo, "commit", "-q", "-m", "tracked")
    (repo / "gone.txt").unlink()
    (repo / "[old].txt").unlink()
    _put(repo, "o.txt", "changed\n")                  # what "[old].txt" would also match as a glob
    # "i.tsx", "d.tsx" and "s/page.tsx" are what the bracket names would match as globs
    for relative in ("[id].tsx", "i.tsx", "d.tsx", "[slug]/page.tsx", "s/page.tsx", "plain.txt",
                     "folder/one.txt", "folder/sub/two.txt", *PROTECTED_UNTRACKED):
        _put(repo, relative)
    assert _cached(repo) == []
    requested, expected = LITERAL_CASES[case]
    paths = [str(repo / p[4:]) if p.startswith("ABS:") else p for p in requested]
    result = server.git_stage_paths(str(repo), paths)
    assert result["exit_code"] == 0, result
    assert _cached(repo) == expected
