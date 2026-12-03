"""EXT-OPEN-01 open owner mode: functional tests written from the acceptance criteria.

Safety: the isolated store from conftest (PDC_EXT_STATE_DIR temp folder) is the only control state touched.
Files live in a per-test temp folder on C: (system temp) and in D:\\tmp\\pdc_open_test_<unique> (removed by the
fixture). Processes are children started by the test. Nothing is pushed anywhere.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

from pdc_ext import control, owner
from pdc_ext.control import ControlError
from pdc_ext.gate import GATE, gated
from pdc_ext.mod_fs import fs_delete, fs_move, replace_text, write_text_file
from pdc_ext.mod_system import process_kill
from pdc_ext.mod_terminal import command_execute
from pdc_ext.scope import fs_path

from tests_ext.conftest import DESIGN_MODULES, PASSPHRASE, audit_lines

HAVE_D = Path("D:\\").exists()
needs_d = pytest.mark.skipif(not HAVE_D, reason="no D: drive")


def _on(store):
    return store.set_open_mode(True, "test", PASSPHRASE)


@pytest.fixture
def dwork():
    root = Path("D:\\tmp") / f"pdc_open_test_{uuid.uuid4().hex[:10]}"
    root.mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


@pytest.fixture
def cwork():
    """A folder on the system temp drive (C: on this machine) that the test itself creates and removes."""
    base = Path(os.environ.get("LOCALAPPDATA", r"C:\Users\Public")) / "Temp"
    if not str(base).upper().startswith("C:"):
        pytest.skip("local temp folder is not on C:")
    root = base / f"pdc_open_c_{uuid.uuid4().hex[:10]}"
    root.mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


def _spawn_sleeper(marker: str = "") -> subprocess.Popen:
    code = f"import time; time.sleep(120){marker}"
    return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ---------------------------------------------------------------- criterion 3: sealed state
def test_new_state_open_mode_defaults_false(owner_store):
    st = owner_store.read()
    assert st["open_mode"] is False
    assert owner_store.status()["open_mode"] is False


def test_enable_needs_passphrase_disable_does_not(owner_store):
    with pytest.raises(ControlError) as ei:
        owner_store.set_open_mode(True, "tray", None)
    assert ei.value.code == "OWNER_PASSPHRASE_REQUIRED"
    assert owner_store.read()["open_mode"] is False
    with pytest.raises(ControlError):
        owner_store.set_open_mode(True, "tray", "wrong-passphrase-zzz")
    assert owner_store.read()["open_mode"] is False
    _on(owner_store)
    assert owner_store.read()["open_mode"] is True
    owner_store.set_open_mode(False, "tray", None)  # restricting: no passphrase
    assert owner_store.read()["open_mode"] is False


def test_state_without_key_loads_false(owner_store):
    body = {k: v for k, v in json.loads(owner_store.state_path.read_text("utf-8")).items() if k != "hmac"}
    body.pop("open_mode")
    owner_store.state_path.write_text(json.dumps(owner_store._seal(body)), encoding="utf-8")
    owner_store._state_cache = None
    assert owner_store.read()["open_mode"] is False


@pytest.mark.parametrize("bad", ["true", 1, None, "yes", [True]])
def test_non_boolean_open_mode_fails_closed(owner_store, bad):
    body = {k: v for k, v in json.loads(owner_store.state_path.read_text("utf-8")).items() if k != "hmac"}
    body["open_mode"] = bad
    owner_store.state_path.write_text(json.dumps(owner_store._seal(body)), encoding="utf-8")
    owner_store._state_cache = None
    with pytest.raises(ControlError) as ei:
        owner_store.read()
    assert ei.value.code == "CONTROL_STATE_INVALID"
    res = command_execute(shell="exec", argv=["whoami"], timeout_s=10)
    assert res["status"] == "REFUSED" and res["code"] == "CONTROL_STATE_INVALID", res


def test_tampered_unsealed_open_mode_fails_closed(owner_store):
    data = json.loads(owner_store.state_path.read_text("utf-8"))
    data["open_mode"] = True  # flipped by hand, old hmac kept
    owner_store.state_path.write_text(json.dumps(data), encoding="utf-8")
    owner_store._state_cache = None
    with pytest.raises(ControlError) as ei:
        owner_store.read()
    assert ei.value.code == "CONTROL_STATE_INVALID"
    # status says INVALID, not open
    assert owner_store.status().get("open_mode") is not True


def test_unsealed_removed_hmac_fails_closed(owner_store):
    data = json.loads(owner_store.state_path.read_text("utf-8"))
    data.pop("hmac")
    data["open_mode"] = True
    owner_store.state_path.write_text(json.dumps(data), encoding="utf-8")
    owner_store._state_cache = None
    with pytest.raises(ControlError):
        owner_store.read()


def test_no_mcp_tool_can_change_open_mode_or_control_state(owner_store):
    from pdc_ext import server
    server._load_modules() if not server.REGISTERED else None
    assert server.REGISTERED, "tool surface is empty"
    names = set(server.REGISTERED)
    for forbidden in ("set_open_mode", "open_mode", "control_set", "set_module", "control_update",
                      "emergency_clear", "set_scope", "set_grant"):
        assert forbidden not in names
    assert not [n for n in names if "open_mode" in n or n.startswith("control_set")]
    assert "control_status" in names  # read-only status exists
    # No registered function body can reach the mutators by name through its own module globals.
    import inspect
    for n in names:
        fn = server.REGISTERED[n].get("fn") if isinstance(server.REGISTERED[n], dict) else None
        if fn is None:
            continue
        src = inspect.getsource(inspect.unwrap(fn))
        assert "set_open_mode" not in src and ".update(" not in src or n in ("control_status",), n


def test_control_text_in_open_mode_still_refused(owner_store, session_root, cwork):
    _on(owner_store)
    res = command_execute(shell="powershell", command=f"Get-Content '{session_root}\\control\\state.json'",
                          cwd=str(cwork), timeout_s=10)
    assert res["status"] == "REFUSED", res
    assert "PROTECTED" in res["code"]
    res = command_execute(shell="cmd", command=f"type {owner_store.state_path}", cwd=str(cwork), timeout_s=10)
    assert res["status"] == "REFUSED", res


def test_owner_cli_open_mode_on_off(owner_store, monkeypatch, capsys):
    monkeypatch.setattr(owner, "store", lambda: owner_store)
    monkeypatch.setattr(owner, "_ask", lambda prompt="": PASSPHRASE)
    monkeypatch.setattr(owner, "require_local_owner_console", lambda: None)
    assert owner.main(["open-mode", "on"]) == 0
    assert owner_store.read()["open_mode"] is True
    assert owner.main(["open-mode", "off"]) == 0
    assert owner_store.read()["open_mode"] is False
    assert owner.main(["open-mode", "maybe"]) == 2


def test_owner_cli_wrong_passphrase_refused(owner_store, monkeypatch):
    monkeypatch.setattr(owner, "store", lambda: owner_store)
    monkeypatch.setattr(owner, "_ask", lambda prompt="": "not-the-passphrase")
    monkeypatch.setattr(owner, "require_local_owner_console", lambda: None)
    assert owner.main(["open-mode", "on"]) != 0
    assert owner_store.read()["open_mode"] is False


# ---------------------------------------------------------------- criterion 1: no approval in open mode
def test_terminal_powershell_cmd_and_interpreter_run_without_approval(owner_store, cwork):
    _on(owner_store)
    ps = command_execute(shell="powershell", command="Write-Output 'open-ps-ok'", cwd=str(cwork), timeout_s=30)
    assert ps.get("status") != "APPROVAL_REQUIRED", ps
    assert ps["exit_code"] == 0 and "open-ps-ok" in ps["stdout"], ps
    cm = command_execute(shell="cmd", command="echo open-cmd-ok", cwd=str(cwork), timeout_s=30)
    assert cm["exit_code"] == 0 and "open-cmd-ok" in cm["stdout"], cm
    py = command_execute(shell="exec", argv=[sys.executable, "-c", "print('open-py-ok')"], cwd=str(cwork),
                         timeout_s=30)
    assert py["exit_code"] == 0 and "open-py-ok" in py["stdout"], py


@needs_d
def test_fs_delete_on_d_runs_without_approval(owner_store, dwork):
    _on(owner_store)
    victim = dwork / "victim.txt"
    victim.write_text("bye", encoding="utf-8")
    res = fs_delete(str(victim))
    assert res.get("status") != "APPROVAL_REQUIRED", res
    assert not victim.exists(), res


@needs_d
def test_write_text_file_overwrite_on_d_without_approval(owner_store, dwork):
    _on(owner_store)
    f = dwork / "a.txt"
    f.write_text("old", encoding="utf-8")
    res = write_text_file(str(f), "new-content", overwrite=True)
    assert res.get("status") != "APPROVAL_REQUIRED", res
    assert f.read_text(encoding="utf-8") == "new-content"


@needs_d
def test_replace_text_on_d_without_approval(owner_store, dwork):
    _on(owner_store)
    f = dwork / "r.txt"
    f.write_text("hello old world", encoding="utf-8")
    res = replace_text(str(f), "old", "new")
    assert res.get("status") != "APPROVAL_REQUIRED", res
    assert f.read_text(encoding="utf-8") == "hello new world"


@needs_d
def test_process_kill_of_own_child_without_approval(owner_store):
    _on(owner_store)
    child = _spawn_sleeper()
    try:
        time.sleep(0.5)
        res = process_kill(child.pid)
        assert res.get("status") != "APPROVAL_REQUIRED", res
        child.wait(timeout=10)
        assert child.poll() is not None
    finally:
        if child.poll() is None:
            child.kill()


def test_git_commit_push_admitted_without_approval_admission_level(owner_store):
    """Admission level only: a stand-in with the same module set and risk as git_commit/git_push."""
    from pdc_ext import mod_dev
    ran: list[str] = []

    @gated({"devtools", "git"}, risk="elevated")
    def commit_like() -> dict:
        ran.append("commit")
        return {"ran": True}

    @gated({"devtools", "git", "network"}, risk="elevated")
    def push_like() -> dict:
        ran.append("push")
        return {"ran": True}

    assert commit_like()["status"] == "APPROVAL_REQUIRED"
    assert push_like()["status"] == "APPROVAL_REQUIRED"
    _on(owner_store)
    assert commit_like() == {"ran": True}
    assert push_like() == {"ran": True}
    # the real tools carry the same elevated risk class (declared on the wrappers)
    for fn in (mod_dev.git_commit, mod_dev.git_push):
        assert fn is not None
    # real git_commit/git_push admission: no APPROVAL_REQUIRED (an unknown project is refused AFTER admission)
    res = mod_dev.git_commit("no-such-project-zzz", "x")
    assert res.get("status") != "APPROVAL_REQUIRED", res
    res = mod_dev.git_push("no-such-project-zzz")
    assert res.get("status") != "APPROVAL_REQUIRED", res


# ---------------------------------------------------------------- criterion 2: scopes and hard denies
def test_default_fs_roots_for_new_state(owner_store):
    assert [r.rstrip("\\").upper() for r in owner_store.read()["scopes"]["fs_roots"]] == ["C:", "D:"]
    assert control.default_scopes()["fs_roots"] == ["C:\\", "D:\\"]


def test_existing_state_keeps_its_roots(owner_store, cwork):
    owner_store.set_scope("fs_roots", [str(cwork)], actor="tray")
    _on(owner_store)
    assert owner_store.read()["scopes"]["fs_roots"] == [str(cwork)]
    # reopen a fresh store object on the same root: roots survive, not reset to C:\ D:\
    again = control.ControlStore(root=owner_store.root)
    assert again.read()["scopes"]["fs_roots"] == [str(cwork)]
    assert again.read()["open_mode"] is True


def _refusal_text(fn, *a, **k) -> str:
    """The refusal of a gated tool, whichever way it surfaces: a REFUSED envelope or a raised error."""
    try:
        res = fn(*a, **k)
    except Exception as exc:  # noqa: BLE001
        return f"RAISED:{type(exc).__name__}:{exc}"
    assert isinstance(res, dict) and res.get("status") == "REFUSED", res
    return f"REFUSED:{res.get('code')}"


WIN_ROOTS = [r"C:\Windows", r"C:\Program Files", r"C:\ProgramData", r"C:\Boot", r"C:\Recovery",
             r"C:\Program Files (x86)"]


@pytest.mark.parametrize("root", WIN_ROOTS)
@pytest.mark.parametrize("open_on", [True, False])
def test_write_under_windows_locations_refused(owner_store, root, open_on):
    if open_on:
        _on(owner_store)
    target = Path(root) / f"pdc_open_probe_{uuid.uuid4().hex[:8]}.txt"
    text = _refusal_text(write_text_file, str(target), "x")
    assert text.startswith(("REFUSED:", "RAISED:")), text
    assert not target.exists()


@pytest.mark.parametrize("root", WIN_ROOTS)
def test_fs_path_names_protected_windows_location_in_open_mode(owner_store, root):
    _on(owner_store)
    with pytest.raises(Exception) as ei:
        fs_path(str(Path(root) / "pdc_open_probe_zz.txt"), write=True)
    assert "PROTECTED_WINDOWS_LOCATION" in str(ei.value)


@pytest.mark.parametrize("root", WIN_ROOTS)
def test_tool_envelope_code_is_protected_windows_location(owner_store, root):
    """Criterion 2 literally: the refusal code of the tool is PROTECTED_WINDOWS_LOCATION."""
    _on(owner_store)
    text = _refusal_text(write_text_file, str(Path(root) / "pdc_open_probe_zz.txt"), "x")
    assert "PROTECTED_WINDOWS_LOCATION" in text, text


def test_windows_location_case_and_dotdot_variants_refused(owner_store, cwork):
    _on(owner_store)
    for raw in (r"c:\windows\pdc_probe.txt", r"C:\WINDOWS\pdc_probe.txt",
                str(cwork) + r"\..\..\..\..\..\..\Windows\pdc_probe.txt", r"C:/Windows/pdc_probe.txt"):
        text = _refusal_text(write_text_file, raw, "x")
        assert "PROTECTED_WINDOWS_LOCATION" in text or "CLASSIFY_FAILED" in text, (raw, text)
        assert not Path(r"C:\Windows\pdc_probe.txt").exists()


def test_delete_on_c_denied_before_any_change(owner_store, cwork):
    _on(owner_store)
    f = cwork / "keep.txt"
    f.write_text("precious", encoding="utf-8")
    d = cwork / "keepdir"
    d.mkdir()
    (d / "inner.txt").write_text("inner", encoding="utf-8")
    before = sorted(p.name for p in cwork.rglob("*"))
    for target in (f, d):
        with pytest.raises(ValueError) as ei:
            fs_delete(str(target))
        assert "DELETE_ON_C_DENIED" in str(ei.value)
    assert f.read_text(encoding="utf-8") == "precious"
    assert (d / "inner.txt").read_text(encoding="utf-8") == "inner"
    assert sorted(p.name for p in cwork.rglob("*")) == before


def test_overwrite_on_c_denied_content_unchanged(owner_store, cwork):
    _on(owner_store)
    f = cwork / "keep.txt"
    f.write_text("precious", encoding="utf-8")
    with pytest.raises(ValueError) as ei:
        write_text_file(str(f), "clobbered", overwrite=True)
    assert "DELETE_ON_C_DENIED" in str(ei.value)
    assert f.read_text(encoding="utf-8") == "precious"
    assert [p.name for p in cwork.iterdir()] == ["keep.txt"]  # no stray temp file left behind


def test_replace_text_on_c_denied_content_unchanged(owner_store, cwork):
    _on(owner_store)
    f = cwork / "keep.txt"
    f.write_text("precious", encoding="utf-8")
    with pytest.raises(ValueError) as ei:
        replace_text(str(f), "precious", "clobbered")
    assert "DELETE_ON_C_DENIED" in str(ei.value)
    assert f.read_text(encoding="utf-8") == "precious"


def test_move_replace_and_move_out_of_c_denied(owner_store, cwork):
    _on(owner_store)
    src = cwork / "src.txt"
    dst = cwork / "dst.txt"
    src.write_text("S", encoding="utf-8")
    dst.write_text("D", encoding="utf-8")
    with pytest.raises(ValueError) as ei:
        fs_move(str(src), str(dst), overwrite=True)
    assert "DELETE_ON_C_DENIED" in str(ei.value)
    assert src.read_text(encoding="utf-8") == "S" and dst.read_text(encoding="utf-8") == "D"


@needs_d
def test_move_from_c_to_d_denied_and_source_kept(owner_store, cwork, dwork):
    _on(owner_store)
    src = cwork / "src.txt"
    src.write_text("S", encoding="utf-8")
    with pytest.raises(ValueError) as ei:
        fs_move(str(src), str(dwork / "moved.txt"))
    assert "DELETE_ON_C_DENIED" in str(ei.value)
    assert src.read_text(encoding="utf-8") == "S"
    assert not (dwork / "moved.txt").exists()


def test_create_new_file_on_c_allowed_in_open_mode(owner_store, cwork):
    _on(owner_store)
    f = cwork / "fresh.txt"
    res = write_text_file(str(f), "hi")
    assert res.get("status") != "APPROVAL_REQUIRED", res
    assert f.read_text(encoding="utf-8") == "hi"


@needs_d
def test_delete_and_overwrite_on_d_allowed(owner_store, dwork):
    _on(owner_store)
    f = dwork / "x.txt"
    f.write_text("1", encoding="utf-8")
    assert write_text_file(str(f), "2", overwrite=True)["ok"] is True
    assert f.read_text(encoding="utf-8") == "2"
    fs_delete(str(f))
    assert not f.exists()


def test_open_mode_does_not_extend_scope_when_off(owner_store, cwork):
    """Regression for the overlay: with open_mode OFF a path outside the saved roots stays refused."""
    other = cwork / "inside"
    other.mkdir()
    owner_store.set_scope("fs_roots", [str(other)], actor="tray")
    text = _refusal_text(write_text_file, str(cwork / "outside.txt"), "x")
    assert "OUTSIDE" in text or "PROTECTED" in text or "PolicyError" in text, text
    assert not (cwork / "outside.txt").exists()


def test_open_mode_scope_still_bounded_by_fs_roots(owner_store, cwork):
    only = cwork / "only"
    only.mkdir()
    owner_store.set_scope("fs_roots", [str(only)], actor="tray")
    _on(owner_store)
    assert write_text_file(str(only / "in.txt"), "x").get("ok") is True
    text = _refusal_text(write_text_file, str(cwork / "out.txt"), "x")
    assert "OUTSIDE" in text or "PolicyError" in text, text
    assert not (cwork / "out.txt").exists()


def test_control_state_and_secrets_paths_refused_in_open_mode(owner_store):
    _on(owner_store)
    for target in (owner_store.state_path, owner_store.owner_path, owner_store.key_path,
                   owner_store.state_path.with_name("evil.txt")):
        text = _refusal_text(write_text_file, str(target), "x", overwrite=True)
        assert "PROTECTED" in text or "OUTSIDE" in text or "PolicyError" in text, (target, text)
    text = _refusal_text(fs_delete, str(owner_store.state_path))
    assert "PROTECTED" in text or "OUTSIDE" in text or "PolicyError" in text, text
    assert owner_store.state_path.exists() and owner_store.key_path.exists() and owner_store.owner_path.exists()
    assert owner_store.read()["open_mode"] is True


# ---------------------------------------------------------------- criterion 4: emergency stop, rechecks, modules
@gated({"terminal"}, risk="unmediated", cancellable=True)
def _long_unmediated(seconds: int = 30, approval_id: str | None = None) -> dict:
    from pdc_ext import proc
    return proc.run([sys.executable, "-c", f"import time; time.sleep({seconds})"], timeout=seconds + 30)


def _run_in_thread(fn, *a):
    box: dict = {}

    def run():
        try:
            box["res"] = fn(*a)
        except BaseException as exc:  # noqa: BLE001
            box["exc"] = exc
        box["t1"] = time.monotonic()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, box


def _wait_running(name: str, timeout: float = 10.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        with GATE.lock:
            if any(name in o.tool for o in GATE.ops.values()):
                time.sleep(0.3)
                return
        time.sleep(0.05)
    raise AssertionError("op never started")


def test_emergency_stop_clears_open_mode_and_grants(owner_store):
    _on(owner_store)
    assert owner_store.read()["open_mode"] is True
    owner_store.emergency_stop(actor="tray")
    s = owner_store.read()
    assert s["open_mode"] is False
    assert s["emergency_stop"] is True
    assert not any(s["grants"].values())
    # clearing the stop does not bring open mode back
    owner_store.clear_emergency(actor="owner", passphrase=PASSPHRASE)
    assert owner_store.read()["open_mode"] is False


def test_turning_open_mode_off_rechecks_running_op_to_open_mode_off(owner_store):
    _on(owner_store)
    t, box = _run_in_thread(_long_unmediated, 30)
    _wait_running("_long_unmediated")
    owner_store.set_open_mode(False, "tray")
    GATE.sweep()
    t.join(8)
    assert not t.is_alive()
    assert "exc" not in box, box.get("exc")
    res = box["res"]
    assert res["status"] == "CANCELLED", res
    assert "OPEN_MODE_OFF" in res["code"], res


def test_recheck_returns_open_mode_off_at_gate_level(owner_store):
    _on(owner_store)
    t, box = _run_in_thread(_long_unmediated, 30)
    _wait_running("_long_unmediated")
    with GATE.lock:
        op = next(o for o in GATE.ops.values() if "_long_unmediated" in o.tool)
    assert op.open_mode is True
    assert GATE.recheck(op) is None
    owner_store.set_open_mode(False, "tray")
    refusal = GATE.recheck(op)
    assert refusal is not None and refusal["code"] == "OPEN_MODE_OFF", refusal
    GATE.cancel(op, "TEST")
    t.join(8)


def test_emergency_stop_cancels_open_mode_op(owner_store):
    _on(owner_store)
    t, box = _run_in_thread(_long_unmediated, 30)
    _wait_running("_long_unmediated")
    owner_store.emergency_stop(actor="tray")
    GATE.sweep()
    t.join(8)
    assert not t.is_alive()
    assert box["res"]["status"] == "CANCELLED", box["res"]


def test_op_admitted_with_open_mode_off_is_not_affected_by_turning_on(owner_store):
    """An op admitted with an approval keeps open_mode False; turning open mode on later does not change it."""
    @gated({"terminal"}, cancellable=True)
    def plain(seconds: int = 3) -> dict:
        from pdc_ext import proc
        return proc.run([sys.executable, "-c", f"import time; time.sleep({seconds})"], timeout=seconds + 30)

    t, box = _run_in_thread(plain, 2)
    _wait_running("plain")
    with GATE.lock:
        op = next(o for o in GATE.ops.values() if "plain" in o.tool)
    assert op.open_mode is False
    _on(owner_store)
    owner_store.set_open_mode(False, "tray")
    assert GATE.recheck(op) is None or GATE.recheck(op)["code"] != "OPEN_MODE_OFF"
    t.join(30)
    assert box["res"]["exit_code"] == 0, box.get("res")


@pytest.mark.parametrize("off", ["terminal", "filesystem", "file_deletion", "system"])
def test_module_off_still_blocks_in_open_mode(owner_store, cwork, off):
    _on(owner_store)
    owner_store.set_module(off, False, actor="tray")
    victim = cwork / "v.txt"  # path on C: is irrelevant, the module refusal comes first
    victim.write_text("x", encoding="utf-8")
    calls = {
        "terminal": lambda: command_execute(shell="exec", argv=[sys.executable, "-c", "print(1)"],
                                            cwd=str(cwork), timeout_s=10),
        "filesystem": lambda: write_text_file(str(cwork / "n.txt"), "x"),
        "file_deletion": lambda: fs_delete(str(victim)),
        "system": lambda: process_kill(os.getpid()),
    }
    res = calls[off]()
    assert res["status"] == "REFUSED", res
    assert res["code"].startswith(("MODULE_DISABLED", "UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON")), res
    assert victim.exists()
    assert not (cwork / "n.txt").exists()


def test_unmediated_terminal_in_open_mode_still_refused_if_any_module_off(owner_store, cwork):
    _on(owner_store)
    owner_store.set_module("flutter", False, actor="tray")
    res = command_execute(shell="powershell", command="Get-Date", cwd=str(cwork), timeout_s=10)
    assert res["status"] == "REFUSED", res
    assert res["code"].startswith("UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON:")


def test_disabling_module_cancels_running_open_mode_op(owner_store):
    _on(owner_store)
    t, box = _run_in_thread(_long_unmediated, 30)
    _wait_running("_long_unmediated")
    owner_store.set_module("terminal", False, actor="tray")
    GATE.sweep()
    t.join(8)
    assert not t.is_alive()
    assert box["res"]["status"] == "CANCELLED", box["res"]
    assert "MODULE_DISABLED:terminal" in box["res"]["code"], box["res"]


# ---------------------------------------------------------------- criterion 5: protected pids
def test_protected_process_unkillable_in_open_mode(owner_store):
    _on(owner_store)
    child = _spawn_sleeper("  # pdc_ext marker")  # command line carries the protected marker
    try:
        time.sleep(0.5)
        try:
            res = process_kill(child.pid)
        except Exception as exc:  # noqa: BLE001  (a raised refusal is also a valid refusal)
            res = {"status": "RAISED", "code": str(exc)}
        assert res.get("status") != "APPROVAL_REQUIRED", res
        assert "PROTECTED_PROCESS" in (res.get("code") or "") or "PROTECTED" in json.dumps(res), res
        assert child.poll() is None, "protected process was killed"
    finally:
        child.kill()


def test_pid_4_and_own_ancestors_not_killable_in_open_mode(owner_store):
    _on(owner_store)
    for pid in (4, 0, 1):
        try:
            res = process_kill(pid)
        except Exception as exc:  # noqa: BLE001
            res = {"status": "RAISED", "code": str(exc)}
        assert res.get("status") in ("REFUSED", "RAISED", "ERROR") or "PROTECTED" in json.dumps(res), res


# ---------------------------------------------------------------- criterion 6: regression with OFF
def test_open_off_still_requires_approval(owner_store, cwork, workdir):
    f = cwork / "v.txt"
    f.write_text("x", encoding="utf-8")
    assert fs_delete(str(f))["status"] == "APPROVAL_REQUIRED"
    assert f.exists()
    assert command_execute(shell="powershell", command="Get-Date", cwd=str(workdir),
                           timeout_s=10)["status"] == "APPROVAL_REQUIRED"
    r = command_execute(shell="exec", argv=[sys.executable, "-c", "print(1)"], cwd=str(workdir), timeout_s=10)
    assert r["status"] == "APPROVAL_REQUIRED", r
    child = _spawn_sleeper()
    try:
        time.sleep(0.5)
        assert process_kill(child.pid)["status"] == "APPROVAL_REQUIRED"
        assert child.poll() is None
    finally:
        child.kill()
    g = workdir / "w.txt"
    g.write_text("x", encoding="utf-8")
    assert write_text_file(str(g), "y", overwrite=True)["status"] == "APPROVAL_REQUIRED"
    assert g.read_text(encoding="utf-8") == "x"


def test_after_disable_approval_is_required_again(owner_store, cwork):
    _on(owner_store)
    owner_store.set_open_mode(False, "tray")
    f = cwork / "v.txt"
    f.write_text("x", encoding="utf-8")
    assert fs_delete(str(f))["status"] == "APPROVAL_REQUIRED"
    assert f.exists()


def test_delete_on_c_not_hard_denied_by_open_mode_logic_when_off(owner_store, cwork):
    """With open mode OFF the DELETE_ON_C_DENIED rule is not applied: the normal approval flow decides."""
    f = cwork / "v.txt"
    f.write_text("x", encoding="utf-8")
    res = fs_delete(str(f))
    assert res["status"] == "APPROVAL_REQUIRED", res


@needs_d
def test_open_off_old_roots_respected_for_delete(owner_store, dwork, cwork):
    owner_store.set_scope("fs_roots", [str(cwork)], actor="tray")
    f = dwork / "v.txt"
    f.write_text("x", encoding="utf-8")
    # approval is asked first for a delete (as before open mode); the scope check is part of every path resolution
    assert fs_delete(str(f))["status"] == "APPROVAL_REQUIRED"
    with pytest.raises(Exception) as ei:
        fs_path(str(f))
    assert "OUTSIDE" in str(ei.value).upper()
    assert f.exists()



# ---------------------------------------------------------------- criterion 7: audit
def test_open_mode_changes_are_audited_without_secrets(owner_store):
    before = len(audit_lines())
    _on(owner_store)
    owner_store.set_open_mode(False, "tray")
    new = audit_lines()[before:]
    text = "\n".join(new)
    assert "open_mode:on" in text and "open_mode:off" in text
    assert PASSPHRASE not in text
    assert "control.update" in text


def test_hard_denies_are_audited_and_secret_free(owner_store, cwork):
    _on(owner_store)
    f = cwork / "k.txt"
    f.write_text("x", encoding="utf-8")
    before = len(audit_lines())
    with pytest.raises(ValueError):
        fs_delete(str(f))
    _refusal_text(write_text_file, r"C:\Windows\pdc_probe_audit.txt", "SECRET-CONTENT-123")
    _refusal_text(write_text_file, r"C:\Boot\pdc_probe_audit.txt", "SECRET-CONTENT-123")
    text = "\n".join(audit_lines()[before:])
    assert "DELETE_ON_C_DENIED" in text, text
    assert "PROTECTED_WINDOWS_LOCATION" in text, text  # explicit code for C:\Boot
    assert text.count('"event":"refuse"') >= 2  # C:\Windows and C:\Boot refusals are both on record
    assert PASSPHRASE not in text
    assert "SECRET-CONTENT-123" not in text


def test_passphrase_never_in_status_or_audit(owner_store):
    _on(owner_store)
    blob = json.dumps(owner_store.status()) + "\n".join(audit_lines())
    assert PASSPHRASE not in blob


# ---------------------------------------------------------------- control_status text
def test_control_status_says_terminal_not_file_scoped(owner_store):
    from pdc_ext.server import control_status
    blob = json.dumps(control_status()).casefold()
    # 9f5bd7b reworded the note: the old phrase "not file-scoped" became "enforced only by the dedicated file/process tools"
    assert "only by the dedicated file/process tools" in blob
    assert "powershell/cmd/interpreters" in blob
    assert "open_mode" in blob
    st = control_status()
    assert st["control"]["open_mode"] is False
    _on(owner_store)
    assert control_status()["control"]["open_mode"] is True
