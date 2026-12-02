"""Regression tests for the S1 review fixes (rules 1-12 of the review-fix batch).

Expected values are taken from the review rules (codes named there), not from the implementation output.
No phone is contacted (only pure Android helpers and classifier refusals that run before any adb call),
no desktop input, no network. State lives in the temp roots of conftest.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

from pdc_ext import audit, gate, state_root
from pdc_ext.control import ControlError, ControlStore
from pdc_ext.gate import GATE, Op, current_op, gated, verify_bound_hash

from dc_v2.winops.common import grant_approval

from tests_ext.conftest import PASSPHRASE, audit_lines

REPO = Path(__file__).resolve().parents[1]
EFFECTS: list[str] = []


@pytest.fixture(autouse=True)
def _clear_effects():
    EFFECTS.clear()
    yield


def _boom(*_a, **_k):
    raise audit.AuditError("AUDIT_WRITE_FAILED:OSError")


def _uniq(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


def _recent_for(tool: str) -> dict:
    with GATE.lock:
        for r in GATE.recent:
            if r["tool"] == tool:
                return r
    raise AssertionError(f"no finished record for {tool}")


# ================================================================ 1. restriction survives a failing audit
def test_r1_module_off_persists_when_audit_fails(owner_store, store_root, monkeypatch):
    seq0 = owner_store.read()["seq"]
    monkeypatch.setattr(audit, "record", _boom)
    res = owner_store.set_module("docker", False, actor="tray")
    assert "audit_error" in res and res["audit_error"]
    assert owner_store.read()["modules"]["docker"] is False
    assert owner_store.read()["seq"] == seq0 + 1
    # persisted on disk, not only in a cache
    assert ControlStore(root=store_root).read()["modules"]["docker"] is False


def test_r1_emergency_stop_persists_when_audit_fails(owner_store, store_root, monkeypatch):
    monkeypatch.setattr(audit, "record", _boom)
    res = owner_store.emergency_stop(actor="tray")
    assert res.get("audit_error")
    fresh = ControlStore(root=store_root).read()
    assert fresh["emergency_stop"] is True
    assert not any(fresh["grants"].values())


def test_r1_permitting_change_refused_when_audit_fails(owner_store, store_root, monkeypatch):
    owner_store.set_module("docker", False, actor="tray")
    before = owner_store.read()
    monkeypatch.setattr(audit, "record", _boom)
    with pytest.raises(ControlError) as ei:
        owner_store.set_module("docker", True, actor="tray", passphrase=PASSPHRASE)
    assert ei.value.code == "AUDIT_UNAVAILABLE_PERMITTING_CHANGE_REFUSED"
    after = ControlStore(root=store_root).read()
    assert after["modules"]["docker"] is False
    assert after["seq"] == before["seq"]


# ================================================================ 2. audit chain robustness
def _private_audit(monkeypatch, root: Path) -> Path:
    path = (root / "audit" / "ext-audit.jsonl").resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(audit, "audit_file", lambda: path)
    return path


def test_r2_torn_last_line_is_reported_not_raised(monkeypatch, workdir):
    path = _private_audit(monkeypatch, workdir)
    audit.record("test.a", "OK", actor="t")
    audit.record("test.b", "OK", actor="t")
    assert audit.verify_chain()["ok"] is True
    with path.open("ab") as fh:
        fh.write(b'{"ts":"2026-12-01T00:00:00.000+00:00","event":"torn')  # crash mid-write
    res = audit.verify_chain()
    assert res["ok"] is False
    assert res["reason"] == "unparsable_line"


def test_r2_two_threads_keep_chain_valid(monkeypatch, workdir):
    _private_audit(monkeypatch, workdir)
    errors: list[BaseException] = []

    def writer(tag: str) -> None:
        try:
            for i in range(50):
                audit.record("test.thread", "OK", actor=tag, n=i)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    ts = [threading.Thread(target=writer, args=(f"t{k}",)) for k in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(60)
    assert errors == []
    res = audit.verify_chain()
    assert res == {"ok": True, "events": 100}


def test_r2_two_processes_keep_chain_valid(monkeypatch, workdir):
    shared = workdir / "shared_state"
    shared.mkdir()
    procs = [subprocess.Popen([sys.executable, "-m", "tests_ext._audit_worker", str(shared), "50", f"p{k}"],
                              cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
             for k in range(2)]
    for p in procs:
        out, err = p.communicate(timeout=180)
        assert p.returncode == 0, err.decode(errors="replace")[-2000:]
    _private_audit(monkeypatch, shared)
    res = audit.verify_chain()
    assert res == {"ok": True, "events": 100}


# ================================================================ 3. gate fixes
def _spy_tool(spy: list, modules=frozenset({"terminal"})):
    def classify(params):
        spy.append(dict(params))
        return set(), "routine"

    @gated(set(modules), classify=classify, name=_uniq("spy"))
    def tool(x: str = "a") -> dict:
        EFFECTS.append("ran")
        return {"ran": True}
    return tool


def test_r3_classifier_not_called_when_module_off(owner_store):
    spy: list = []
    tool = _spy_tool(spy)
    owner_store.set_module("terminal", False, actor="tray")
    res = tool()
    assert res["status"] == "REFUSED" and res["code"] == "MODULE_DISABLED:terminal"
    assert spy == [] and EFFECTS == []


def test_r3_classifier_not_called_during_emergency_stop(owner_store):
    spy: list = []
    tool = _spy_tool(spy)
    owner_store.emergency_stop(actor="tray")
    res = tool()
    assert res["status"] == "REFUSED" and res["code"] == "EMERGENCY_STOP"
    assert spy == [] and EFFECTS == []


def test_r3_classifier_called_when_on_control(owner_store):
    spy: list = []
    tool = _spy_tool(spy)
    assert tool() == {"ran": True}
    assert len(spy) == 1


def test_r3_classifier_runtime_error_is_refusal(owner_store):
    def bad(_params):
        raise RuntimeError("disk on fire")

    @gated({"terminal"}, classify=bad, name=_uniq("badcls"))
    def tool() -> dict:
        EFFECTS.append("ran")
        return {"ran": True}

    res = tool()
    assert res == {"status": "REFUSED", "code": "CLASSIFY_FAILED:RuntimeError"}
    assert EFFECTS == []


@pytest.mark.parametrize("raw,expected", [({"exit_code": 1, "stdout": ""}, "FAILED"),
                                          ({"exit_code": 0, "timed_out": True}, "TIMEOUT"),
                                          ({"exit_code": 0}, "OK")])
def test_r3_raw_result_sets_final_status(owner_store, raw, expected):
    name = _uniq("raw")

    @gated({"terminal"}, name=name)
    def tool() -> dict:
        return dict(raw)

    tool()
    assert _recent_for(name)["result"] == expected


def _bg_tool(name: str, cancel_cb, done_check, box: dict):
    @gated({"terminal"}, name=name)
    def tool() -> dict:
        box["job"] = GATE.adopt_background(current_op(), "bg", cancel_cb, done_check)
        return {"started": True}
    return tool


def test_r3_raising_done_check_cancels_and_fails_job(owner_store):
    name, box, cancelled = _uniq("bgfail"), {}, []

    def bad_done() -> bool:
        raise RuntimeError("probe broke")

    _bg_tool(name, lambda: cancelled.append(1) or True, bad_done, box)()  # PM-S1-18-R2: verified stop result
    job = box["job"]
    GATE.sweep()
    assert job.cancelled is True
    assert cancelled == [1]
    assert _recent_for(f"{name}:bg")["result"] == "FAILED"
    with GATE.lock:
        assert job.id not in GATE.ops


def test_r3_cancel_callbacks_run_without_gate_lock(owner_store):
    name, box, seen = _uniq("bglock"), {}, []

    def cb() -> None:
        got = {"v": False}

        def probe() -> None:
            for _ in range(40):  # tolerate a watcher holding the lock for a moment
                if GATE.lock.acquire(blocking=False):
                    GATE.lock.release()
                    got["v"] = True
                    return
                time.sleep(0.05)

        t = threading.Thread(target=probe)
        t.start()
        t.join(5)
        seen.append(got["v"])

    _bg_tool(name, cb, lambda: False, box)()
    owner_store.set_module("terminal", False, actor="tray")
    GATE.sweep()
    deadline = time.monotonic() + 5
    while not seen and time.monotonic() < deadline:
        time.sleep(0.05)
    assert box["job"].cancelled is True
    assert seen == [True], "cancel callback ran while GATE.lock was held by the sweeping thread"


# ================================================================ 4. approval not consumed on audit failure
def test_r4_approval_survives_failed_admit_audit(owner_store, monkeypatch):
    name = _uniq("destroy")

    @gated({"filesystem"}, risk="destructive", name=name)
    def destroy(target: str, approval_id: str | None = None) -> dict:
        EFFECTS.append(f"destroy:{target}")
        return {"ran": True}

    req = destroy("t1")
    assert req["status"] == "APPROVAL_REQUIRED"
    aid = req["approval_id"]
    grant_approval(aid, 900, grantor="test")

    real = audit.record

    def admit_fails(event, status, *a, **k):
        if event == "admit":
            raise audit.AuditError("AUDIT_WRITE_FAILED:OSError")
        return real(event, status, *a, **k)

    monkeypatch.setattr(audit, "record", admit_fails)
    res = destroy("t1", aid)
    assert res["status"] == "REFUSED"
    assert EFFECTS == []
    monkeypatch.setattr(audit, "record", real)
    assert destroy("t1", aid) == {"ran": True}  # the approval was not spent by the failed call
    assert EFFECTS == ["destroy:t1"]


# ================================================================ 5. classifier
from pdc_ext.classify import classify_argv, resolve, trusted_executable  # noqa: E402


def test_r5_renamed_git_bat_is_unmediated(workdir):
    bat = workdir / "git.bat"
    bat.write_text("@echo off\r\necho hi\r\n", encoding="ascii")
    _m, risk, _ = classify_argv([str(bat), "status"])
    assert risk == "unmediated"


def test_r5_git_exe_from_untrusted_dir_is_unmediated(workdir):
    src = resolve("git") or shutil.which("git")
    if not src:
        pytest.skip("git not installed")
    copy = workdir / "git.exe"
    shutil.copyfile(src, copy)
    _m, risk, _ = classify_argv([str(copy), "status"])
    assert risk == "unmediated"


def test_r5_python_version_subcommand_is_unmediated():
    if not resolve("python"):
        pytest.skip("python not resolvable by bare name")
    assert classify_argv(["python", "version"])[1] == "unmediated"


def _trusted_git() -> str | None:
    p = resolve("git")
    return p if p and trusted_executable(p) else None


needs_trusted_git = pytest.mark.skipif(_trusted_git() is None, reason="git not found in a trusted tool dir")


@needs_trusted_git
@pytest.mark.parametrize("args", [["diff", "--no-index", "a", "b"], ["-c", "x=y", "status"],
                                  ["remote", "set-url", "origin", "u"], ["remote", "add", "o", "u"],
                                  ["branch", "newname"], ["config", "--file", "f", "--list"]])
def test_r5_git_mutating_or_escaping_forms_unmediated(args):
    assert classify_argv(["git", *args])[1] == "unmediated"


@needs_trusted_git
@pytest.mark.parametrize("args", [["status"], ["log"], ["branch", "-vv"], ["remote", "-v"],
                                  ["config", "--get", "user.name"]])
def test_r5_git_read_forms_routine(args):
    mods, risk, _ = classify_argv(["git", *args])
    assert risk == "routine"
    assert {"git", "devtools"} <= mods


# ================================================================ 6. scope: protected code
from pdc_ext.scope import fs_path  # noqa: E402


@pytest.mark.parametrize("rel", ["win32clipboard.py", "pdc_ext\\x.py", "dc_v2\\x.py"])
def test_r6_write_into_backend_code_refused(owner_store, rel):
    with pytest.raises(ValueError) as ei:
        fs_path(str(REPO / rel), write=True)
    assert str(ei.value) == "PATH_IN_PROTECTED_CODE"


def test_r6_write_into_sys_prefix_site_packages_refused(owner_store):
    roots = owner_store.read()["scopes"]["fs_roots"]
    owner_store.set_scope("fs_roots", roots + [sys.prefix], actor="owner", passphrase=PASSPHRASE)
    target = Path(sys.prefix) / "Lib" / "site-packages" / "evil_x.py"
    with pytest.raises(ValueError) as ei:
        fs_path(str(target), write=True)
    assert str(ei.value) == "PATH_IN_PROTECTED_CODE"


def test_r6_write_into_user_site_packages_refused(owner_store):
    import site
    target = Path(site.getusersitepackages()) / "evil_x.py"
    with pytest.raises(ValueError) as ei:
        fs_path(str(target), write=True)
    assert str(ei.value) == "PATH_IN_PROTECTED_CODE"


def test_r6_write_into_repo_docs_allowed(owner_store):
    target = REPO / "docs" / "x_review_probe.md"
    assert fs_path(str(target), write=True) == target.resolve()
    assert not target.exists()  # only resolved, never written


def test_r6_read_of_backend_code_allowed(owner_store):
    target = REPO / "pdc_ext" / "gate.py"
    assert fs_path(str(target)) == target.resolve()


@pytest.mark.parametrize("write", [False, True])
def test_r6_state_root_refused(owner_store, write):
    with pytest.raises(Exception) as ei:
        fs_path(str(state_root() / "control" / "state.json"), write=write)
    assert "PROTECTED" in str(ei.value)


# ================================================================ 7. Android pure helpers
from pdc_ext.mod_android import _capture_path, adb_pull, readonly_shell  # noqa: E402
from pdc_ext.scope import device_path_ok  # noqa: E402


@pytest.mark.parametrize("argv", [["cmd", "package", "uninstall", "x"], ["cmd", "package", "clear", "x"],
                                  ["wm", "size", "1x1"], ["dumpsys", "battery", "set", "level", "5"],
                                  ["dumpsys", "batterystats", "--reset"],
                                  ["cat", "/sys/class/thermal/../../../sdcard/x"]])
def test_r7_readonly_shell_refuses_mutations(argv):
    assert readonly_shell(argv) is False


@pytest.mark.parametrize("argv", [["cmd", "package", "list", "packages"], ["wm", "size"], ["dumpsys", "battery"],
                                  ["getprop"]])
def test_r7_readonly_shell_allows_reads(argv):
    assert readonly_shell(argv) is True


@pytest.mark.parametrize("path", ["/storage/emulated/0/Download/pdc_test/a;id;b/f", "/storage/emulated/0/Download/pdc_test/../x",
                                  "/storage/emulated/0/Download/pdc_test/a b/f.txt"])
def test_r7_device_path_refused(owner_store, path):
    assert device_path_ok(path) is False


def test_r7_device_path_accepted(owner_store):
    assert device_path_ok("/storage/emulated/0/Download/pdc_test/sub/f.txt") is True


# ================================================================ 8. overwrite needs approval + File Deletion
from pdc_ext.mod_fs import replace_text, write_text_file  # noqa: E402


def _existing(workdir: Path) -> Path:
    f = workdir / "keep.txt"
    f.write_text("original", encoding="utf-8")
    return f


def test_r8_write_new_file_is_routine(owner_store, workdir):
    f = workdir / "new.txt"
    res = write_text_file(str(f), "hello")
    assert res.get("status") not in ("APPROVAL_REQUIRED", "REFUSED"), res
    assert f.read_text(encoding="utf-8") == "hello"


def test_r8_overwrite_needs_approval(owner_store, workdir):
    f = _existing(workdir)
    res = write_text_file(str(f), "new", overwrite=True)
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert f.read_text(encoding="utf-8") == "original"


def test_r8_overwrite_without_flag_refused(owner_store, workdir):
    f = _existing(workdir)
    res = write_text_file(str(f), "new")
    assert res == {"status": "REFUSED", "code": "DESTINATION_EXISTS"}
    assert f.read_text(encoding="utf-8") == "original"


def test_r8_overwrite_refused_when_file_deletion_off(owner_store, workdir):
    owner_store.set_module("file_deletion", False, actor="tray")
    f = _existing(workdir)
    res = write_text_file(str(f), "new", overwrite=True)
    assert res["status"] == "REFUSED" and res["code"] == "MODULE_DISABLED:file_deletion", res
    assert f.read_text(encoding="utf-8") == "original"


def test_r8_replace_text_needs_approval(owner_store, workdir):
    f = _existing(workdir)
    res = replace_text(str(f), "original", "changed")
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert f.read_text(encoding="utf-8") == "original"


def test_r8_replace_text_refused_when_file_deletion_off(owner_store, workdir):
    owner_store.set_module("file_deletion", False, actor="tray")
    f = _existing(workdir)
    res = replace_text(str(f), "original", "changed")
    assert res["status"] == "REFUSED" and res["code"] == "MODULE_DISABLED:file_deletion", res
    assert f.read_text(encoding="utf-8") == "original"


def test_r8_capture_existing_local_path_refused(owner_store, workdir):
    f = _existing(workdir)
    with pytest.raises(FileExistsError) as ei:
        _capture_path(str(f), ".png", "SERIAL1")
    assert "DESTINATION_EXISTS" in str(ei.value)


def test_r8_adb_pull_existing_local_path_refused_before_device(owner_store, workdir, monkeypatch):
    # PM-S1-13 (GPT-PM round 1): the concrete device is now resolved and bound before approval, so the
    # overwrite case needs a connected device to reach APPROVAL_REQUIRED; the device list is faked (no adb).
    import pdc_ext.mod_android as _ma
    monkeypatch.setattr(_ma, "list_devices", lambda: [{"serial": "NO_SUCH_DEVICE", "state": "device",
                                                       "model": "Fake"}])
    f = _existing(workdir)
    res = adb_pull("/storage/emulated/0/Download/pdc_test/a.txt", str(f), serial="NO_SUCH_DEVICE")
    assert res == {"status": "REFUSED", "code": "DESTINATION_EXISTS"}
    res2 = adb_pull("/storage/emulated/0/Download/pdc_test/a.txt", str(f), serial="NO_SUCH_DEVICE", overwrite=True)
    assert res2["status"] == "APPROVAL_REQUIRED", res2
    assert f.read_text(encoding="utf-8") == "original"


# ================================================================ 9. content binding
def _with_op(params: dict):
    op = Op(id="op-test", tool="t", modules=frozenset({"terminal"}), risk="unmediated",
            started=time.time(), cancellable=False, params=params)
    return gate._CURRENT.set(op)


def test_r9_verify_bound_hash_detects_change(workdir):
    f = workdir / "bin.dat"
    f.write_bytes(b"version-1")
    token = _with_op({"k": hashlib.sha256(b"version-1").hexdigest()})
    try:
        assert verify_bound_hash("k", f) == hashlib.sha256(b"version-1").hexdigest()
        f.write_bytes(b"version-2")
        with pytest.raises(PermissionError) as ei:
            verify_bound_hash("k", f)
        assert str(ei.value) == "CONTENT_CHANGED_SINCE_APPROVAL:k"
    finally:
        gate._CURRENT.reset(token)


def test_r9_terminal_bound_files_detect_script_change(workdir):
    from pdc_ext import mod_terminal
    script = workdir / "s.py"
    script.write_text("print(1)\n", encoding="utf-8")
    argv = [sys.executable, str(script)]
    bound = mod_terminal._bound_files(argv, sys.executable, str(workdir))
    token = _with_op({"bound_files_sha256": bound})
    try:
        mod_terminal._verify_bound(argv, sys.executable, str(workdir))  # unchanged: passes
        script.write_text("print(2)\n", encoding="utf-8")
        with pytest.raises(PermissionError) as ei:
            mod_terminal._verify_bound(argv, sys.executable, str(workdir))
        assert "CONTENT_CHANGED_SINCE_APPROVAL" in str(ei.value)
    finally:
        gate._CURRENT.reset(token)


def test_r9_approval_does_not_cover_changed_script(owner_store, workdir):
    from pdc_ext.mod_terminal import command_execute
    marker = workdir / "ran.txt"
    script = workdir / "s.py"
    script.write_text(f"open(r'{marker}', 'w').write('v1')\n", encoding="utf-8")
    req = command_execute(shell="exec", argv=[sys.executable, str(script)], cwd=str(workdir), timeout_s=30)
    assert req["status"] == "APPROVAL_REQUIRED", req
    grant_approval(req["approval_id"], 900, grantor="test")
    script.write_text(f"open(r'{marker}', 'w').write('v2')\n", encoding="utf-8")
    try:
        res = command_execute(shell="exec", argv=[sys.executable, str(script)], cwd=str(workdir), timeout_s=30,
                              approval_id=req["approval_id"])
    except Exception as exc:  # noqa: BLE001  (a PolicyError digest mismatch is a valid refusal)
        res = {"status": "RAISED", "code": str(exc)}
    assert res.get("status") in ("REFUSED", "RAISED"), res
    time.sleep(0.5)
    assert not marker.exists()


# ================================================================ 10. idle session lifetime
def test_r10_idle_session_closed_after_max_lifetime(owner_store, workdir, monkeypatch):
    from pdc_ext import mod_terminal
    monkeypatch.setattr(mod_terminal, "SESSION_MAX_S", 1)
    sid = "ses-" + uuid.uuid4().hex[:12]
    s = mod_terminal.Session(sid, [sys.executable, "-c", "import time; time.sleep(120)"], str(workdir))
    with mod_terminal._SLOCK:
        mod_terminal._SESSIONS[sid] = s
    try:
        time.sleep(1.5)  # no output at all: only done() can enforce the lifetime
        deadline = time.monotonic() + 15
        done = False
        while time.monotonic() < deadline:
            if s.done():
                done = True
                break
            time.sleep(0.2)
        assert done, "idle session outlived SESSION_MAX_S"
        assert s.proc.poll() is not None
        deadline = time.monotonic() + 5
        while not s.closed and time.monotonic() < deadline:
            time.sleep(0.05)
        # Round 3 (intended change): a closed session stays readable (SESSION_KEEP_CLOSED_S), not NOT_FOUND.
        res = mod_terminal.terminal_session_read(sid, wait_ms=0)
        assert res["closed"] is True and res["ended"] is True
    finally:
        s.close()


# ================================================================ 11. approve CLI wrong passphrase
def test_r11_approve_grant_wrong_passphrase_exits_2(owner_store, monkeypatch, capsys):
    import getpass
    from dc_v2.winops import approve as dc_approve
    from pdc_ext import approve
    calls: list = []
    monkeypatch.setattr(approve, "require_local_owner_console", lambda: None)
    monkeypatch.setattr(getpass, "getpass", lambda *_a, **_k: "wrong-passphrase-xyz")
    monkeypatch.setattr(dc_approve, "main", lambda args: calls.append(args) or 0)
    rc = approve.main(["grant", "req-doesnotmatter"])
    assert rc == 2
    assert "REFUSED" in capsys.readouterr().err
    assert calls == []


def test_r11_approve_grant_right_passphrase_reaches_dc(owner_store, monkeypatch):
    import getpass
    from dc_v2.winops import approve as dc_approve
    from pdc_ext import approve
    calls: list = []
    monkeypatch.setattr(approve, "require_local_owner_console", lambda: None)
    monkeypatch.setattr(getpass, "getpass", lambda *_a, **_k: PASSPHRASE)
    monkeypatch.setattr(dc_approve, "main", lambda args: calls.append(args) or 0)
    assert approve.main(["grant", "req-x"]) == 0
    assert calls == [["grant", "req-x"]]


# ================================================================ 12. denial audit is rate limited
def test_r12_unauthenticated_flood_audits_at_most_20(owner_store):
    from pdc_ext.server import BearerGuard
    delegated: list = []

    async def delegate(scope, receive, send):
        delegated.append(scope)

    guard = BearerGuard(delegate, "a" * 64)
    statuses: list[int] = []

    async def send(msg):
        if msg["type"] == "http.response.start":
            statuses.append(msg["status"])

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def flood():
        for i in range(35):
            hdrs = [] if i % 2 else [(b"authorization", b"Bearer wrong-token")]
            await guard({"type": "http", "client": ("127.0.0.1", 50000 + i), "path": "/mcp", "method": "POST",
                         "headers": hdrs}, receive, send)

    start = len(audit_lines())
    asyncio.run(flood())
    new = [json.loads(line) for line in audit_lines()[start:]]
    denials = [e for e in new if e["event"] == "auth" and e["status"] == "DENIED"]
    assert statuses == [401] * 35
    assert delegated == []
    assert 1 <= len(denials) <= 20
