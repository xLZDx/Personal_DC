"""Regression tests for the round-3 review fixes (rules 1-12 of the round-3 batch).

Expected values come from the round-3 rules (codes named there), not from implementation output.
No phone, no network, no real desktop input: foreground-window helpers, win32 input calls, v1 SSH, adb
start and the registry are monkeypatched. State lives in the temp roots of tests_ext/conftest.py.
"""
from __future__ import annotations

import asyncio
import json
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

from pdc_ext import audit, control
from pdc_ext.control import ControlError, ControlStore
from pdc_ext.gate import GATE, current_op, gated

from dc_v2.winops.common import approvals_dir, grant_approval

from tests_ext.conftest import PASSPHRASE, audit_lines


def _uniq(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


def _boom(*_a, **_k):
    raise audit.AuditError("AUDIT_WRITE_FAILED:OSError")


def _recent_for(tool: str) -> dict:
    with GATE.lock:
        for r in GATE.recent:
            if r["tool"] == tool:
                return r
    raise AssertionError(f"no finished record for {tool}")


# ================================================================ 1. trusted tool folders are write-protected
from pdc_ext.classify import ANDROID_SDK  # noqa: E402
from pdc_ext.scope import fs_path, write_protected  # noqa: E402

TOOL_TARGETS = [r"D:\flutter\bin\git.exe", str(Path(ANDROID_SDK) / "platform-tools" / "x.exe"),
                r"C:\Program Files\Git\cmd\x.exe"]


@pytest.mark.parametrize("target", TOOL_TARGETS)
def test_r1_tool_dir_is_write_protected(target):
    assert write_protected(Path(target)) is True


@pytest.mark.parametrize("target", TOOL_TARGETS[:2])
def test_r1_fs_write_into_tool_dir_refused(owner_store, target):
    # fs_path only (no write tool): a regression here must never plant a file in a real tool folder.
    with pytest.raises(ValueError) as ei:
        fs_path(target, write=True)
    assert str(ei.value) == "PATH_IN_PROTECTED_CODE"


def test_r1_fs_write_into_program_files_git_refused(owner_store):
    with pytest.raises(Exception) as ei:  # outside the owner roots or protected code: any refusal, never a path
        fs_path(TOOL_TARGETS[2], write=True)
    assert str(ei.value)


def test_r1_temp_file_write_allowed(owner_store, workdir):
    from pdc_ext.mod_fs import write_text_file
    f = workdir / "plain.txt"
    assert write_protected(f) is False
    res = write_text_file(str(f), "ok")
    assert res.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), res
    assert f.read_text(encoding="utf-8") == "ok"


# ================================================================ 2. catalog binary only from its own folder
from pdc_ext import classify as cls  # noqa: E402
from pdc_ext.classify import classify_argv  # noqa: E402


@pytest.fixture
def fake_tool_dirs(monkeypatch, workdir):
    adb_dir, git_dir = workdir / "platform-tools", workdir / "gitcmd"
    adb_dir.mkdir()
    git_dir.mkdir()
    monkeypatch.setattr(cls, "ADB_DIR", str(adb_dir))
    monkeypatch.setattr(cls, "GIT_CMD", str(git_dir))
    monkeypatch.setattr(cls, "TOOL_DIRS", [str(adb_dir), str(git_dir)])
    return adb_dir, git_dir


def test_r2_git_copied_into_adb_dir_is_unmediated(fake_tool_dirs):
    adb_dir, _ = fake_tool_dirs
    planted = adb_dir / "git.exe"
    planted.write_bytes(b"MZ")
    _m, risk, path = classify_argv([str(planted), "status"])
    assert risk == "unmediated"
    assert Path(path) == planted


def test_r2_git_in_its_own_dir_is_routine(fake_tool_dirs):
    _, git_dir = fake_tool_dirs
    real = git_dir / "git.exe"
    real.write_bytes(b"MZ")
    _m, risk, _ = classify_argv([str(real), "status"])
    assert risk == "routine"


@pytest.mark.skipif(not Path(r"C:\Program Files\Git\cmd\git.exe").is_file(), reason="Git for Windows absent")
def test_r2_real_git_status_routine():
    _m, risk, path = classify_argv(["git", "status"])
    assert risk == "routine"
    assert Path(path).parent == Path(r"C:\Program Files\Git\cmd")


@pytest.mark.parametrize("args", [["diff", "--conte=x"], ["log", "--outp=f"], ["diff", "--no-ind", "a", "b"],
                                  ["show", "--conte"], ["diff", "--outp"]])
def test_r2_abbreviated_long_flags_unmediated(fake_tool_dirs, args):
    _, git_dir = fake_tool_dirs
    exe = git_dir / "git.exe"
    exe.write_bytes(b"MZ")
    _m, risk, _ = classify_argv([str(exe), *args])
    assert risk == "unmediated", args


# ================================================================ 3. desktop input
import win32api  # noqa: E402
import win32gui  # noqa: E402
import win32process  # noqa: E402

from dc_v2.winops import procs as dc_procs  # noqa: E402
from pdc_ext import mod_desktop  # noqa: E402

IMAGES = {
    "notepad.exe": r"C:\Windows\System32\notepad.exe",
    "wordpad.exe": r"C:\Program Files\Windows NT\Accessories\wordpad.exe",
    "taskmgr.exe": r"C:\Windows\System32\Taskmgr.exe",
    "explorer.exe": r"C:\Windows\explorer.exe",
    "SearchHost.exe": r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe",
}


@pytest.fixture
def desk(monkeypatch):
    """Fake windows: hwnd -> (pid, image). Real _describe/_proc_name/_input_refused run on top of them."""
    windows: dict[int, tuple[int, str]] = {}
    st = {"fg": 0, "sent": [], "keys": [], "mouse": []}

    def add(hwnd: int, image_key: str) -> int:
        windows[hwnd] = (70000 + hwnd, IMAGES[image_key])
        return hwnd

    monkeypatch.setattr(win32gui, "GetForegroundWindow", lambda: st["fg"])
    monkeypatch.setattr(win32gui, "GetWindowText", lambda h: f"Document {h}")
    monkeypatch.setattr(win32gui, "GetWindowRect", lambda h: (0, 0, 800, 600))
    monkeypatch.setattr(win32gui, "GetClassName", lambda h: "FakeWndClass")
    monkeypatch.setattr(win32process, "GetWindowThreadProcessId", lambda h: (1, windows[h][0]))
    monkeypatch.setattr(dc_procs, "image_path", lambda pid: next(img for p, img in windows.values() if p == pid))
    monkeypatch.setattr(mod_desktop, "_target_window", lambda pt: st["fg"])
    # no real input ever reaches the desktop
    monkeypatch.setattr(mod_desktop, "_send_unicode", lambda ch: st["sent"].append(ch))
    monkeypatch.setattr(win32api, "keybd_event", lambda *a: st["keys"].append(a))
    monkeypatch.setattr(win32api, "SetCursorPos", lambda *a: st["mouse"].append(("pos", a)))
    monkeypatch.setattr(win32api, "mouse_event", lambda *a: st["mouse"].append(a))
    st["add"] = add
    return st


def _no_input(st) -> bool:
    return st["sent"] == [] and st["keys"] == [] and st["mouse"] == []


@pytest.mark.parametrize("keys", ["win+r", "lwin+d", "rwin", "ctrl+Win+x", "WIN+e"])
def test_r3_win_key_chords_refused(owner_store, desk, keys):
    desk["fg"] = desk["add"](100, "notepad.exe")
    res = mod_desktop.desktop_keyboard(keys=keys)
    assert res == {"status": "REFUSED", "code": "INPUT_REFUSED:WIN_KEY"}, res
    assert _no_input(desk)


@pytest.mark.parametrize("keys", ["ctrl+shift+esc", "ctrl+alt+del", "ctrl+alt+delete", "shift+ctrl+esc"])
def test_r3_system_chords_refused(owner_store, desk, keys):
    desk["fg"] = desk["add"](100, "notepad.exe")
    res = mod_desktop.desktop_keyboard(keys=keys)
    assert res == {"status": "REFUSED", "code": "INPUT_REFUSED:SYSTEM_CHORD"}, res
    assert _no_input(desk)


@pytest.mark.parametrize("image", ["taskmgr.exe", "explorer.exe", "SearchHost.exe"])
def test_r3_shell_ui_window_refused_even_with_approval(owner_store, desk, image):
    desk["fg"] = desk["add"](300, image)
    owner_store.set_scope("desktop_input_apps", [image.casefold()], actor="test", passphrase=PASSPHRASE)
    for kwargs in ({}, {"approval_id": "req-" + uuid.uuid4().hex[:12]}):
        res = mod_desktop.desktop_keyboard(text="x", **kwargs)
        assert res == {"status": "REFUSED", "code": "INPUT_REFUSED:SHELL_UI_WINDOW"}, res
        res = mod_desktop.desktop_mouse("click", 10, 10, **kwargs)
        assert res == {"status": "REFUSED", "code": "INPUT_REFUSED:SHELL_UI_WINDOW"}, res
    assert _no_input(desk)


def test_r3_listed_app_input_is_routine(owner_store, desk):
    desk["fg"] = desk["add"](100, "notepad.exe")
    owner_store.set_scope("desktop_input_apps", ["notepad.exe"], actor="test", passphrase=PASSPHRASE)
    res = mod_desktop.desktop_keyboard(text="hi")
    assert res.get("status") not in ("APPROVAL_REQUIRED", "REFUSED"), res
    assert desk["sent"] == ["h", "i"]


def test_r3_unlisted_app_needs_approval(owner_store, desk):
    desk["fg"] = desk["add"](100, "wordpad.exe")
    owner_store.set_scope("desktop_input_apps", ["notepad.exe"], actor="test", passphrase=PASSPHRASE)
    res = mod_desktop.desktop_keyboard(text="hi")
    assert res["status"] == "APPROVAL_REQUIRED", res
    res = mod_desktop.desktop_mouse("click", 5, 5)
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert _no_input(desk)


def test_r3_unlisted_app_refused_when_any_module_off(owner_store, desk):
    desk["fg"] = desk["add"](100, "wordpad.exe")
    owner_store.set_module("docker", False, actor="tray")
    res = mod_desktop.desktop_keyboard(text="hi")
    assert res["status"] == "REFUSED", res
    assert res["code"].startswith("UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON") and "docker" in res["code"], res
    assert _no_input(desk)


def test_r3_approved_call_foreground_changed_refused(owner_store, desk, monkeypatch):
    desk["fg"] = desk["add"](100, "wordpad.exe")
    other = desk["add"](200, "wordpad.exe")
    req = mod_desktop.desktop_keyboard(text="secret")
    assert req["status"] == "APPROVAL_REQUIRED", req
    grant_approval(req["approval_id"], 900, grantor="test")
    real_keyboard = mod_desktop._keyboard

    def switch_then_type(text, keys):  # the user (or a pop-up) changes the foreground after admission
        desk["fg"] = other
        return real_keyboard(text, keys)

    monkeypatch.setattr(mod_desktop, "_keyboard", switch_then_type)
    res = mod_desktop.desktop_keyboard(text="secret", approval_id=req["approval_id"])
    assert res.get("status") == "REFUSED" and res.get("code") == "FOREGROUND_CHANGED", res
    assert _no_input(desk)


def test_r3_state_without_desktop_input_apps_reads_empty(owner_store, store_root):
    body = owner_store.read()
    del body["scopes"]["desktop_input_apps"]
    owner_store._write_state(body)  # a state sealed before the key existed
    raw = json.loads(owner_store.state_path.read_text(encoding="utf-8"))
    assert "desktop_input_apps" not in raw["scopes"]
    fresh = ControlStore(root=store_root).read()
    assert fresh["scopes"]["desktop_input_apps"] == []


# ================================================================ 4. ssh_download overwrite
from pdc_ext import mod_net  # noqa: E402
from pdc_ext.scope import existing_dest_classify  # noqa: E402


@pytest.fixture
def v1_calls(monkeypatch):
    # PM-S1-05-R2: ssh_download runs the pinned scp.exe through mod_net._run_scp (no longer v1.ssh_download).
    calls: list = []
    monkeypatch.setattr(mod_net, "_pinned", lambda name: rf"C:\pinned\{name}.exe")
    monkeypatch.setattr(mod_net, "_run_scp", lambda *a, **k: calls.append(a) or {"exit_code": 0})
    return calls


def test_r4_ssh_download_overwrite_needs_approval(owner_store, workdir, v1_calls):
    f = workdir / "dl.txt"
    f.write_text("original", encoding="utf-8")
    res = mod_net.ssh_download("host1", "/r/a.txt", str(f), overwrite=True)
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert v1_calls == []
    assert f.read_text(encoding="utf-8") == "original"


def test_r4_ssh_download_overwrite_refused_when_file_deletion_off(owner_store, workdir, v1_calls):
    owner_store.set_module("file_deletion", False, actor="tray")
    f = workdir / "dl.txt"
    f.write_text("original", encoding="utf-8")
    res = mod_net.ssh_download("host1", "/r/a.txt", str(f), overwrite=True)
    assert res["status"] == "REFUSED" and res["code"] == "MODULE_DISABLED:file_deletion", res
    assert v1_calls == []


def test_r4_ssh_download_new_file_not_destructive(owner_store, workdir, v1_calls):
    f = workdir / "fresh.txt"
    assert existing_dest_classify("local_path")({"local_path": str(f), "overwrite": True}) == (set(), "routine")
    owner_store.set_module("file_deletion", False, actor="tray")  # a new file must not need File Deletion
    res = mod_net.ssh_download("host1", "/r/a.txt", str(f))
    assert res.get("status") not in ("APPROVAL_REQUIRED", "REFUSED"), res
    assert len(v1_calls) == 1


# ================================================================ 5. recover / reset with a failing audit
from pdc_ext import owner as owner_cli  # noqa: E402


def _pending_approval() -> str:
    @gated({"filesystem"}, risk="destructive", name=_uniq("r5destroy"))
    def destroy(target: str, approval_id: str | None = None) -> dict:
        return {"ran": True}

    req = destroy("t")
    assert req["status"] == "APPROVAL_REQUIRED"
    return req["approval_id"]


def test_r5_recover_with_failing_audit(owner_store, store_root, monkeypatch):
    aid = _pending_approval()
    seq0 = owner_store.read()["seq"]
    monkeypatch.setattr(audit, "record", _boom)
    res = owner_store.recover(PASSPHRASE, actor="test")
    assert res.get("audit_error"), res
    assert ControlStore(root=store_root).read()["seq"] > seq0
    assert (approvals_dir() / f"{aid}.denied").exists()
    assert res.get("approvals_denied", 0) >= 1


def test_r5_reset_owner_with_failing_audit(owner_store, store_root, monkeypatch):
    aid = _pending_approval()
    monkeypatch.setattr(audit, "record", _boom)
    res = owner_store.reset_owner("new-owner-passphrase-77", actor="test")
    assert res.get("audit_error"), res
    fresh = ControlStore(root=store_root).read()
    assert fresh["emergency_stop"] is True
    assert not any(fresh["modules"].values())
    assert (approvals_dir() / f"{aid}.denied").exists()
    monkeypatch.undo()  # a refused passphrase is audited: the audit must work again for this check
    fresh_store = ControlStore(root=store_root)
    fresh_store.verify_passphrase("new-owner-passphrase-77")  # new credential is in effect
    with pytest.raises(ControlError):
        fresh_store.verify_passphrase(PASSPHRASE)


def test_r5_owner_cli_exit_3_on_audit_error(owner_store, monkeypatch, capsys):
    monkeypatch.setattr(owner_cli, "require_local_owner_console", lambda: None)
    monkeypatch.setattr(owner_cli, "_ask", lambda *_a, **_k: PASSPHRASE)
    monkeypatch.setattr(audit, "record", _boom)
    assert owner_cli.main(["recover"]) == 3
    assert "audit_error" in capsys.readouterr().out


def test_r5_owner_cli_exit_0_without_audit_error(owner_store, monkeypatch):
    monkeypatch.setattr(owner_cli, "require_local_owner_console", lambda: None)
    monkeypatch.setattr(owner_cli, "_ask", lambda *_a, **_k: PASSPHRASE)
    assert owner_cli.main(["recover"]) == 0


# ================================================================ 6. update write failures
def test_r6_last_good_failure_after_primary_replace(owner_store, store_root, monkeypatch):
    real = ControlStore._replace_retry

    def replace(src, dst):
        if Path(dst) == owner_store.last_good:
            raise PermissionError("last-good locked")
        return real(src, dst)

    monkeypatch.setattr(owner_store, "_replace_retry", replace)
    res = owner_store.set_module("docker", False, actor="tray")
    assert res.get("last_good_error"), res
    assert ControlStore(root=store_root).read()["modules"]["docker"] is False


def test_r6_state_write_failure_after_pending_records_failed(owner_store, store_root, monkeypatch):
    owner_store.set_module("docker", False, actor="tray")
    seq = owner_store.read()["seq"]
    start = len(audit_lines())

    def fail(path, data):
        raise OSError("disk full")

    monkeypatch.setattr(owner_store, "_write_synced", fail)
    with pytest.raises(ControlError) as ei:
        owner_store.set_module("docker", True, actor="tray", passphrase=PASSPHRASE)
    assert ei.value.code == "CONTROL_WRITE_FAILED"
    new = [json.loads(x) for x in audit_lines()[start:]]
    upd = [(e["status"], e["details"].get("seq")) for e in new if e["event"] == "control.update"]
    assert ("PENDING", seq + 1) in upd and ("FAILED", seq + 1) in upd, upd
    assert ("OK", seq + 1) not in upd
    assert ControlStore(root=store_root).read()["modules"]["docker"] is False


# ================================================================ 7. audit torn tail
def test_r7_record_after_torn_tail_is_own_line(monkeypatch, workdir):
    path = (workdir / "audit" / "ext-audit.jsonl").resolve()
    path.parent.mkdir(parents=True)
    monkeypatch.setattr(audit, "audit_file", lambda: path)
    audit.record("test.a", "OK", actor="t")
    with path.open("ab") as fh:
        fh.write(b'{"ts":"2026-12-01T00:00:00.000+00:00","event":"torn')
    # PM-S1-25 (GPT-PM round 1): a torn last line is a corrupt chain head. The tail is still terminated (the
    # torn bytes stay on their own line, never merged with a new record) but nothing is appended to a broken
    # chain: AUDIT_CHAIN_CORRUPT until the owner rotates the log.
    with pytest.raises(audit.AuditError, match="AUDIT_CHAIN_CORRUPT"):
        audit.record("test.after", "OK", actor="t")
    raw = path.read_bytes()
    assert b"test.after" not in raw
    assert raw.endswith(b'"event":"torn\n')
    audit.rotate_corrupt(actor="test")
    audit.record("test.after", "OK", actor="t")
    assert json.loads(path.read_bytes().splitlines()[-1])["event"] == "test.after"
    assert audit.verify_chain()["ok"] is True


# ================================================================ 8. gate done_check / cancel callbacks
from pdc_ext import gate as gate_mod  # noqa: E402


def _bg_tool(name: str, cancel_cb, done_check, box: dict):
    @gated({"terminal"}, name=name)
    def tool() -> dict:
        box["job"] = GATE.adopt_background(current_op(), "bg", cancel_cb, done_check)
        return {"started": True}
    return tool


@pytest.mark.parametrize("value,expected", [((True, {"exit_code": 1}), "FAILED"), ("STOPPED", "STOPPED"),
                                            ({"timed_out": True}, "TIMEOUT"), ((True, {"exit_code": 0}), "OK"),
                                            (True, "OK")])
def test_r8_done_check_value_sets_final_status(owner_store, value, expected):
    name, box = _uniq("bgdone"), {}
    _bg_tool(name, lambda: None, lambda: value, box)()
    GATE.sweep()
    assert _recent_for(f"{name}:bg")["result"] == expected
    with GATE.lock:
        assert box["job"].id not in GATE.ops


@pytest.mark.parametrize("value", [False, None, (False, {"exit_code": 1})])
def test_r8_done_check_not_done_keeps_job(owner_store, value):
    name, box = _uniq("bgrun"), {}
    _bg_tool(name, lambda: None, lambda: value, box)()
    GATE.sweep()
    with GATE.lock:
        assert box["job"].id in GATE.ops


def test_r8_hanging_cancel_callback_does_not_block_second(owner_store):
    assert gate_mod.CANCEL_CALLBACK_JOIN_S <= 2.5
    b1, b2, fast = {}, {}, []
    _bg_tool(_uniq("bghang"), lambda: time.sleep(10), lambda: False, b1)()
    _bg_tool(_uniq("bgfast"), lambda: fast.append(time.monotonic()), lambda: False, b2)()
    owner_store.set_module("terminal", False, actor="tray")
    t0 = time.monotonic()
    GATE.sweep()
    assert fast, "second job's cancel callback never ran"
    assert fast[0] - t0 < 3.5, fast[0] - t0
    assert b1["job"].cancelled and b2["job"].cancelled
    assert any(e.startswith("CANCEL_CALLBACK_TIMEOUT") for e in b1["job"].cancel_errors), b1["job"].cancel_errors


# ================================================================ 9. BearerGuard: unauthenticated flood
def test_r9_unauth_flood_does_not_429_authenticated(owner_store):
    from pdc_ext.server import BearerGuard
    token = "b" * 64
    delegated: list = []

    async def delegate(scope, receive, send):
        delegated.append(scope)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    guard = BearerGuard(delegate, token)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def call(auth: bytes | None) -> int:
        got: list[int] = []

        async def send(msg):
            if msg["type"] == "http.response.start":
                got.append(msg["status"])

        hdrs = [(b"authorization", auth)] if auth is not None else []
        await guard({"type": "http", "client": ("127.0.0.1", 50001), "path": "/mcp", "method": "POST",
                     "headers": hdrs}, receive, send)
        return got[0]

    async def run():
        flood = [await call(b"Bearer wrong" if i % 2 else None) for i in range(700)]
        ok = await call(b"Bearer " + token.encode())
        return flood, ok

    flood, ok = asyncio.run(run())
    assert set(flood) <= {401, 429} and 429 in flood, sorted(set(flood))
    assert ok == 200
    assert len(delegated) == 1


# ================================================================ 10. terminal session lifecycle
from pdc_ext import mod_terminal  # noqa: E402


def _session(workdir: Path, code: str) -> "mod_terminal.Session":
    sid = "ses-" + uuid.uuid4().hex[:12]
    s = mod_terminal.Session(sid, [sys.executable, "-u", "-c", code], str(workdir))
    with mod_terminal._SLOCK:
        mod_terminal._SESSIONS[sid] = s
    return s


def _wait_output(s, marker: bytes, timeout: float = 15) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with s.lock:
            if marker in bytes(s.buf):
                return
        time.sleep(0.05)
    raise AssertionError(f"no {marker!r} in session output")


def test_r10_read_after_close_returns_tail(owner_store, workdir):
    s = _session(workdir, "import time; print('hello-tail', flush=True); time.sleep(60)")
    try:
        _wait_output(s, b"hello-tail")
        assert mod_terminal.terminal_session_close(s.id)["status"] == "CLOSED"
        res = mod_terminal.terminal_session_read(s.id, wait_ms=0)
        assert res["closed"] is True
        assert "hello-tail" in res["text"]
    finally:
        s.close()


def test_r10_send_to_closed_session(owner_store, workdir):
    s = _session(workdir, "import time; time.sleep(60)")
    try:
        mod_terminal.terminal_session_close(s.id)
        with pytest.raises(RuntimeError) as ei:
            s.send(b"x\r\n", timeout=1)
        assert str(ei.value) == "SESSION_CLOSED"
        try:
            res = mod_terminal.terminal_session_send(s.id, "x")
            code = f"{res.get('status')}|{res.get('code')}"
        except RuntimeError as exc:
            code = str(exc)
        assert "SESSION_CLOSED" in code, code
    finally:
        s.close()


def test_r10_concurrent_sends_one_busy_when_writer_blocked(workdir):
    s = _session(workdir, "import time; time.sleep(60)")  # never reads stdin: the pipe fills
    outcomes: list = []
    lock = threading.Lock()

    def send() -> None:
        try:
            r = s.send(b"A" * (8 * 1024 * 1024), timeout=1.5)
        except RuntimeError as exc:
            r = str(exc)
        with lock:
            outcomes.append(r)

    try:
        ts = [threading.Thread(target=send) for _ in range(2)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
        assert sorted(map(str, outcomes)) == ["False", "SESSION_SEND_BUSY"], outcomes
    finally:
        s.close()


def test_r10_concurrent_sends_never_interleave(workdir):
    s = _session(workdir, "import sys\nfor line in sys.stdin:\n    sys.stdout.write(line); sys.stdout.flush()")
    n = 200_000
    outcomes: list = []

    def send(ch: bytes) -> None:
        try:
            outcomes.append(s.send(ch * n + b"\n", timeout=10))
        except RuntimeError as exc:
            outcomes.append(str(exc))

    try:
        ts = [threading.Thread(target=send, args=(c,)) for c in (b"A", b"B")]
        for t in ts:
            t.start()
        for t in ts:
            t.join(20)
        assert all(o is True or o == "SESSION_SEND_BUSY" for o in outcomes), outcomes
        expected_lines = sum(1 for o in outcomes if o is True)
        assert expected_lines >= 1
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            with s.lock:
                lines = [ln for ln in bytes(s.buf).splitlines() if ln]
            if len(lines) >= expected_lines and all(len(ln) >= n for ln in lines):
                break
            time.sleep(0.05)
        assert len(lines) == expected_lines, [len(ln) for ln in lines]
        for ln in lines:
            assert ln in (b"A" * n, b"B" * n), "interleaved stdin writes"
    finally:
        s.close()


# ================================================================ 11. android logcat / adb server
from pdc_ext import mod_android  # noqa: E402


@pytest.mark.parametrize("argv", [["logcat", "-d", "-v", "threadtime", "-t", "100"],
                                  ["logcat", "-d", "-s", "ActivityManager:I"]])
def test_r11_logcat_dump_allowed(argv):
    assert mod_android.readonly_shell(argv) is True
    assert mod_android._shell_classify({"argv": argv})[1] == "routine"


@pytest.mark.parametrize("argv", [["logcat", "-d", "-c"], ["logcat", "-d", "-t", "-c"], ["logcat", "-d", "-f", "/x"],
                                  ["logcat", "-d", "-G", "1M"], ["logcat", "-v", "brief"]])
def test_r11_logcat_mutating_refused(argv):
    assert mod_android.readonly_shell(argv) is False
    assert mod_android._shell_classify({"argv": argv})[1] != "routine"


def test_r11_adb_server_never_listening_raises(monkeypatch):
    runs: list = []
    monkeypatch.setattr(mod_android, "_adb_server_listening", lambda: False)
    monkeypatch.setattr(mod_android, "adb_exe", lambda: r"C:\nowhere\adb.exe")
    monkeypatch.setattr(mod_android.subprocess, "run", lambda argv, **k: runs.append(argv))
    t0 = time.monotonic()
    with pytest.raises(RuntimeError) as ei:
        mod_android.ensure_adb_server()
    assert str(ei.value) == "ADB_SERVER_START_FAILED"
    assert runs and runs[0][-1] == "start-server"
    assert time.monotonic() - t0 < 15


def test_r11_adb_server_listening_after_start_returns(monkeypatch):
    st = {"started": False}
    monkeypatch.setattr(mod_android, "_adb_server_listening", lambda: st["started"])
    monkeypatch.setattr(mod_android, "adb_exe", lambda: r"C:\nowhere\adb.exe")
    monkeypatch.setattr(mod_android.subprocess, "run", lambda argv, **k: st.update(started=True))
    assert mod_android.ensure_adb_server() is None


# ================================================================ 12. recycle bin refusals
import winreg  # noqa: E402

from pdc_ext import mod_fs  # noqa: E402

POLICY_KEY = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"


@pytest.fixture
def fake_registry(monkeypatch):
    values: dict[tuple[str, str], int] = {}

    class _Key:
        def __init__(self, name: str) -> None:
            self.name = name

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def open_key(hive, sub, *a, **k):
        if not any(key == sub for key, _ in values):
            raise FileNotFoundError(sub)
        return _Key(sub)

    def query(k, name):
        if (k.name, name) not in values:
            raise FileNotFoundError(name)
        return values[(k.name, name)], winreg.REG_DWORD

    monkeypatch.setattr(winreg, "OpenKey", open_key)
    monkeypatch.setattr(winreg, "QueryValueEx", query)
    return values


def test_r12_policy_no_recycle_files(fake_registry, workdir):
    fake_registry[(POLICY_KEY, "NoRecycleFiles")] = 1
    f = workdir / "x.txt"
    f.write_text("x", encoding="utf-8")
    assert mod_fs._recycle_available(f) == "RECYCLE_BIN_UNAVAILABLE:POLICY_NO_RECYCLE_FILES"


def test_r12_unknown_capacity_large_tree(fake_registry, workdir, monkeypatch):
    d = workdir / "tree"
    d.mkdir()
    (d / "a.bin").write_bytes(b"x")
    monkeypatch.setattr(mod_fs, "_tree_size", lambda p, cap: 2 * 1024 ** 3)
    assert mod_fs._recycle_available(d) == "RECYCLE_BIN_UNAVAILABLE:TREE_TOO_LARGE_FOR_UNKNOWN_BIN"


def test_r12_unknown_capacity_small_tree_allowed(fake_registry, workdir):
    d = workdir / "tree"
    d.mkdir()
    (d / "a.bin").write_bytes(b"x")
    assert mod_fs._recycle_available(d) is None


# ================================================================ round 4
# Expected values come from the round-4 rules 1-5 (codes and statuses named there).
from types import SimpleNamespace  # noqa: E402

from pdc_ext.gate import _result_status  # noqa: E402


# ---- R4.1 a single large FILE is refused when the bin capacity is unknown
def test_r4_1_unknown_capacity_large_single_file_refused(fake_registry, workdir, monkeypatch):
    # fake_registry holds no BitBucket key: cap == 0 (capacity unknown)
    monkeypatch.setattr(mod_fs, "UNKNOWN_BIN_TREE_CAP", 10)
    f = workdir / "big.bin"
    f.write_bytes(b"x" * 100)
    assert mod_fs._recycle_available(f) == "RECYCLE_BIN_UNAVAILABLE:TREE_TOO_LARGE_FOR_UNKNOWN_BIN"


def test_r4_1_unknown_capacity_small_single_file_allowed(fake_registry, workdir, monkeypatch):
    monkeypatch.setattr(mod_fs, "UNKNOWN_BIN_TREE_CAP", 10)
    f = workdir / "small.bin"
    f.write_bytes(b"x" * 5)
    assert mod_fs._recycle_available(f) != "RECYCLE_BIN_UNAVAILABLE:TREE_TOO_LARGE_FOR_UNKNOWN_BIN"
    assert mod_fs._recycle_available(f) is None


# ---- R4.2 owner CLI exit 3 when the last-good backup copy failed
def test_r4_2_owner_cli_exit_3_on_last_good_error_stubbed(owner_store, monkeypatch, capsys):
    monkeypatch.setattr(owner_cli, "require_local_owner_console", lambda: None)
    monkeypatch.setattr(owner_store, "emergency_stop",
                        lambda *_a, **_k: {"ok": True, "last_good_error": "PermissionError: locked"})
    assert owner_cli.main(["estop"]) == 3
    assert "last_good_error" in capsys.readouterr().out


def test_r4_2_owner_cli_exit_0_without_last_good_error_stubbed(owner_store, monkeypatch):
    monkeypatch.setattr(owner_cli, "require_local_owner_console", lambda: None)
    monkeypatch.setattr(owner_store, "emergency_stop", lambda *_a, **_k: {"ok": True})
    assert owner_cli.main(["estop"]) == 0


def test_r4_2_owner_cli_exit_3_real_last_good_failure(owner_store, monkeypatch, capsys):
    # real store path: the primary write succeeds, the last-good copy fails (same seam as R6)
    real = ControlStore._replace_retry

    def replace(src, dst):
        if Path(dst) == owner_store.last_good:
            raise PermissionError("last-good locked")
        return real(src, dst)

    monkeypatch.setattr(owner_store, "_replace_retry", replace)
    monkeypatch.setattr(owner_cli, "require_local_owner_console", lambda: None)
    assert owner_cli.main(["module", "docker", "off"]) == 3
    assert "last_good_error" in capsys.readouterr().out


# ---- R4.3 terminal_session_close reports CLOSE_PENDING while the process is alive
def test_r4_3_close_pending_when_process_still_alive(owner_store, workdir, monkeypatch):
    s = _session(workdir, "import time; time.sleep(60)")
    try:
        monkeypatch.setattr(s.proc, "poll", lambda: None)
        res = mod_terminal.terminal_session_close(s.id)
        assert res["status"] == "CLOSE_PENDING", res
        assert res["exit_code"] is None
    finally:
        monkeypatch.undo()
        s.close()


def test_r4_3_close_reports_closed_when_process_ended(owner_store, workdir):
    s = _session(workdir, "import time; time.sleep(60)")
    try:
        res = mod_terminal.terminal_session_close(s.id)
        assert res["status"] == "CLOSED", res
        assert s.proc.poll() is not None
    finally:
        s.close()


# ---- R4.4 send racing with close returns REFUSED/SESSION_CLOSED, not an error
def test_r4_4_send_race_with_close_is_refused(owner_store, workdir, monkeypatch):
    s = _session(workdir, "import time; time.sleep(60)")
    try:
        assert s.closed is False and not s.done()

        def racing_send(*_a, **_k):
            raise RuntimeError("SESSION_CLOSED")

        monkeypatch.setattr(s, "send", racing_send)
        res = mod_terminal.terminal_session_send(s.id, "echo hi")
        assert isinstance(res, dict), res
        assert res.get("status") == "REFUSED", res
        assert res.get("code") == "SESSION_CLOSED", res
    finally:
        monkeypatch.undo()
        s.close()


# ---- R4.5 a background job whose exit code was lost is UNKNOWN, never OK
def _managed(state: str, exit_code):
    # PM-S1-17-R4: _tree_problem validates the record schema first, so the fake carries a complete (dead) identity
    return SimpleNamespace(meta={"id": "prc-" + uuid.uuid4().hex[:12], "state": state, "exit_code": exit_code,
                                 "pid": 999950, "created": 5, "job_name": None, "orphans": []})


def test_r4_5_exited_unknown_is_unknown():
    done, result = mod_terminal._background_done(_managed("exited_unknown", None))
    assert done is True
    assert result["status"] == "UNKNOWN", result
    assert _result_status(result) == "UNKNOWN"


def test_r4_5_exited_zero_stays_ok():
    done, result = mod_terminal._background_done(_managed("exited", 0))
    assert done is True
    assert result.get("status") != "UNKNOWN"
    assert _result_status(result) == "OK"


def test_r4_5_timed_out_without_exit_code_is_timeout_not_unknown():
    done, result = mod_terminal._background_done(_managed("timed_out", None))
    assert done is True
    assert result.get("status") != "UNKNOWN"
    assert _result_status(result) == "TIMEOUT"


# ================================================================ round 5
# Expected values come from the round-5 rules 1-3 (codes, statuses and timings named there).


def _cancel_audits(op_id: str) -> list[dict]:
    out = []
    for line in audit_lines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event") == "cancel" and (e.get("details") or {}).get("op") == op_id:
            out.append(e)
    return out


def _drop_ops(*ops) -> None:
    with GATE.lock:
        for op in ops:
            GATE.ops.pop(op.id, None)


# ---- R5.1 a cancel that raises inside a sweep worker is counted, audited and re-armed for the next sweep
def test_r5_1_cancel_raises_in_sweep_worker_cancel_replaced(owner_store, monkeypatch):
    name, box, ran = _uniq("bgcxl"), {}, []
    _bg_tool(name, lambda: ran.append(1) or True, lambda: False, box)()  # PM-S1-18-R2: verified stop result
    job = box["job"]
    real_cancel = GATE.cancel
    calls = {"n": 0}

    def failing_cancel(op, reason):
        if op.id == job.id and calls["n"] == 0:
            calls["n"] += 1
            op._event.set()  # half-way: marked cancelled, callbacks never ran
            op.reason = reason
            raise RuntimeError("cancel exploded")
        return real_cancel(op, reason)

    monkeypatch.setattr(GATE, "cancel", failing_cancel)
    try:
        owner_store.set_module("terminal", False, actor="tray")
        errors_before = GATE.watcher_errors
        GATE.sweep()
        assert GATE.watcher_errors == errors_before + 1
        assert job.id in (GATE.watcher_last_error or ""), GATE.watcher_last_error
        # PM-S1-18 (GPT-PM round 1): the revocation latch is never cleared after a failed cancel; the op is
        # marked FAILED and its callbacks are retried by the next sweep.
        assert job.cancelled is True
        assert job.cancel_state == gate_mod.CANCEL_FAILED
        assert any("CANCEL_FAILED" in e for e in job.cancel_errors), job.cancel_errors
        assert any(e["status"] == "CANCEL_FAILED" for e in _cancel_audits(job.id)), _cancel_audits(job.id)
        assert ran == []
        # the following sweep retries it and the callback runs
        GATE.sweep()
        assert job.cancelled is True
        assert ran == [1]
        assert job.cancel_state == gate_mod.CANCEL_CONFIRMED
        assert GATE.watcher_errors == errors_before + 1
    finally:
        monkeypatch.undo()
        _drop_ops(job)


def test_r5_1_cancel_raises_via_audit_in_sweep_worker(owner_store, monkeypatch):
    name, box, ran = _uniq("bgcxa"), {}, []
    _bg_tool(name, lambda: ran.append(1) or True, lambda: False, box)()  # PM-S1-18-R2: verified stop result
    job = box["job"]
    real_record = audit.record
    state = {"failed": False}

    def flaky_record(event, status, *a, **details):
        # A non-AuditError escapes _audit_safe: the cancel itself raises after setting the event.
        if (event == "cancel" and details.get("op") == job.id and status != "CANCEL_FAILED"
                and not state["failed"]):
            state["failed"] = True
            raise RuntimeError("audit disk vanished")
        return real_record(event, status, *a, **details)

    monkeypatch.setattr(audit, "record", flaky_record)
    try:
        owner_store.set_module("terminal", False, actor="tray")
        errors_before = GATE.watcher_errors
        GATE.sweep()
        assert state["failed"] is True
        assert GATE.watcher_errors == errors_before + 1
        assert job.id in (GATE.watcher_last_error or ""), GATE.watcher_last_error
        # PM-S1-18: latch stays set. The callback itself ran and completed (CONFIRMED) before the audit of
        # the attempt raised, so the sweep must not run it a second time.
        assert job.cancelled is True
        assert ran == [1]
        assert job.cancel_state == gate_mod.CANCEL_CONFIRMED
        assert any("CANCEL_FAILED" in e for e in job.cancel_errors), job.cancel_errors
        assert any(e["status"] == "CANCEL_FAILED" for e in _cancel_audits(job.id))
        GATE.sweep()
        assert job.cancelled is True
        assert ran == [1]
    finally:
        monkeypatch.undo()
        _drop_ops(job)


def test_r5_1_cancel_failure_when_audit_also_fails_still_counted(owner_store, monkeypatch):
    name, box = _uniq("bgcxb"), {}
    _bg_tool(name, lambda: None, lambda: False, box)()
    job = box["job"]

    def always_bad(op, reason):
        if op.id == job.id:
            op._event.set()
            raise RuntimeError("cancel exploded")

    monkeypatch.setattr(GATE, "cancel", always_bad)
    monkeypatch.setattr(audit, "record", _boom)  # the CANCEL_FAILED audit itself fails
    try:
        owner_store.set_module("terminal", False, actor="tray")
        errors_before = GATE.watcher_errors
        GATE.sweep()
        assert GATE.watcher_errors == errors_before + 1
        assert job.id in (GATE.watcher_last_error or "")
        assert job.cancelled is True  # PM-S1-18: the latch is never cleared
        assert job.cancel_state == gate_mod.CANCEL_FAILED
        assert any("CANCEL_FAILED" in e for e in job.cancel_errors)
    finally:
        monkeypatch.undo()
        _drop_ops(job)


# ---- R5.2 a failing done_check job and an Emergency Stop cancel run in parallel
def test_r5_2_done_check_failure_does_not_delay_emergency_stop_cancel(owner_store):
    a_start, b_start = [], []

    def bad_done():
        raise RuntimeError("done_check broke")

    def slow_cb():
        a_start.append(time.monotonic())
        time.sleep(3)
        return True  # PM-S1-18-R2: verified stop result

    ba, bb = {}, {}
    _bg_tool(_uniq("bgbad"), slow_cb, bad_done, ba)()
    _bg_tool(_uniq("bgest"), lambda: b_start.append(time.monotonic()) or True, lambda: False, bb)()
    try:
        owner_store.emergency_stop(actor="tray")
        t0 = time.monotonic()
        GATE.sweep()
        assert a_start, "failing done_check job was never stopped"
        assert b_start, "Emergency Stop job's cancel callback never ran"
        assert b_start[0] - t0 < 1.0, b_start[0] - t0
        assert bb["job"].cancelled is True
        # PM-S1-18: the failing-done_check job stays registered until its stop is CONFIRMED (the 3 s callback
        # outlives the 2 s join: FAILED, retried), then it is finished as FAILED.
        with GATE.lock:
            assert ba["job"].id in GATE.ops
        assert ba["job"].cancel_state == gate_mod.CANCEL_FAILED
        time.sleep(max(0.0, a_start[0] + 3.3 - time.monotonic()))
        GATE.sweep()  # retry: the callback has completed meanwhile -> CONFIRMED
        assert ba["job"].cancel_state == gate_mod.CANCEL_CONFIRMED
        GATE.sweep()  # finish as FAILED
        with GATE.lock:
            assert ba["job"].id not in GATE.ops
        assert _recent_for(ba["job"].tool)["result"] == "FAILED"
        assert len(a_start) == 1  # the slow callback was waited for, never started twice
    finally:
        _drop_ops(ba["job"], bb["job"])


# ---- R5.3 terminal_session_send: OSError from a closed session is REFUSED, otherwise it propagates
def test_r5_3_send_oserror_on_closed_session_refused(owner_store, workdir, monkeypatch):
    s = _session(workdir, "import time; time.sleep(60)")
    try:
        def broken_send(*_a, **_k):
            s.closed = True  # closed while the write was in flight
            raise BrokenPipeError(32, "Broken pipe")

        monkeypatch.setattr(s, "send", broken_send)
        res = mod_terminal.terminal_session_send(s.id, "echo hi")
        assert isinstance(res, dict), res
        assert res.get("status") == "REFUSED", res
        assert res.get("code") == "SESSION_CLOSED", res
    finally:
        monkeypatch.undo()
        s.closed = False
        s.close()


def test_r5_3_send_oserror_on_open_session_propagates(owner_store, workdir, monkeypatch):
    s = _session(workdir, "import time; time.sleep(60)")
    try:
        def broken_send(*_a, **_k):
            raise BrokenPipeError(32, "Broken pipe")

        monkeypatch.setattr(s, "send", broken_send)
        assert s.closed is False
        with pytest.raises(OSError):
            mod_terminal.terminal_session_send(s.id, "echo hi")
    finally:
        monkeypatch.undo()
        s.close()
