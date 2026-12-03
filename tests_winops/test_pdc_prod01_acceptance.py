"""PDC-PROD-01 acceptance tests for the criteria the other new test files do not cover.

Expected values are literals taken from the acceptance criteria (30 sources, 1 GiB, 256 MiB reserve,
C: and D:) or computed independently with hashlib. All state lives below ``tmp_path`` (see conftest).
"""
from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
import threading
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from dc_v2 import binary_transfer as bt
from dc_v2.winops.common import safe_path
from personal_dc import server
from personal_dc.policy import Policy, PolicyError

REPO = Path(__file__).resolve().parent.parent
MIB = 1024 * 1024
GIB = 1024 * MIB
RESERVE = 256 * MIB
Usage = namedtuple("Usage", "total used free")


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
    sources = tmp_path / "work" / "sources"
    sources.mkdir()
    paths = []
    for index in range(30):
        path = sources / f"s{index:02d}.csv"
        path.write_bytes(f"id,amount\nINV-{index:02d},{index}\n".encode())
        paths.append(path)
    return paths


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


def test_begin_boundary_is_exactly_the_256_mib_reserve(work, monkeypatch):
    _free(monkeypatch, RESERVE + 1000 - 1)
    with pytest.raises(PolicyError, match="INSUFFICIENT_STAGING_SPACE"):
        bt.binary_upload_begin(str(work / "a.zip"), 1000, "0" * 64)
    _free(monkeypatch, RESERVE + 1000)
    assert bt.binary_upload_begin(str(work / "a.zip"), 1000, "0" * 64)["upload_id"]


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
    assert "h3" not in {row["name"] for row in server.list_directory(str(isolated_state))}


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


@pytest.mark.parametrize("name", ["ext_state", "ext_override", "ext_runtime", "home_config", "claude"])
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
    assert "h3" not in {row["name"] for row in server.list_directory(str(h3_dir.parent))}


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
