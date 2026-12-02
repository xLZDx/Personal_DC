"""EXT-03 admission gate and execution boundary (G1-G7 of 03_SPRINT_PLAN.md, design sections 2.3-2.4)."""
from __future__ import annotations

import sys
import threading
import time

import pytest

from pdc_ext import proc
from pdc_ext.gate import GATE, checkpoint, gated

from dc_v2.winops.common import grant_approval

from tests_ext.conftest import PASSPHRASE

EFFECTS: list[str] = []


@gated({"terminal"})
def probe_terminal() -> dict:
    EFFECTS.append("terminal")
    return {"ran": True}


@gated({"git"})
def probe_git() -> dict:
    EFFECTS.append("git")
    return {"ran": True}


@gated({"devtools", "flutter", "android"})
def probe_cross() -> dict:
    EFFECTS.append("cross")
    return {"ran": True}


@gated({"filesystem"}, risk="destructive")
def probe_destructive(target: str, approval_id: str | None = None) -> dict:
    EFFECTS.append(f"destroy:{target}")
    return {"ran": True}


@gated({"terminal"}, risk="unmediated")
def probe_unmediated(text: str, approval_id: str | None = None) -> dict:
    EFFECTS.append("unmediated")
    return {"ran": True}


@gated({"android"}, cancellable=True)
def long_android_job(seconds: int = 30) -> dict:
    """A long child process of the android module, run through the gated runner."""
    return proc.run([sys.executable, "-c", f"import time; time.sleep({seconds})"], timeout=seconds + 30)


@gated({"filesystem"}, cancellable=True)
def long_fs_job(seconds: int = 30) -> dict:
    return proc.run([sys.executable, "-c", f"import time; time.sleep({seconds})"], timeout=seconds + 30)


@gated({"network"})
def turn_off_then_side_effect(store) -> dict:
    store.set_module("network", False, actor="tray")  # owner switches OFF after admission
    checkpoint()                                     # execution-boundary re-check before the side effect
    EFFECTS.append("network-side-effect")
    return {"ran": True}


@pytest.fixture(autouse=True)
def _clear():
    EFFECTS.clear()
    yield


def _run_in_thread(fn, *args):
    box: dict = {}

    def target():
        box["t0"] = time.monotonic()
        try:
            box["res"] = fn(*args)
        except BaseException as exc:  # noqa: BLE001
            box["exc"] = exc
        box["t1"] = time.monotonic()

    t = threading.Thread(target=target, daemon=True)
    t.start()
    return t, box


def _wait_running(tool: str, timeout: float = 10.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        with GATE.lock:
            if any(o.tool == tool for o in GATE.ops.values()):
                time.sleep(0.5)  # let the child start
                return
        time.sleep(0.05)
    raise AssertionError(f"{tool} never started")


def _request_approval(fn, *args) -> str:
    res = fn(*args)
    assert res["status"] == "APPROVAL_REQUIRED", res
    return res["approval_id"]


# ------------------------------------------------------------------ G1
def test_g1_module_off_refuses_before_side_effect(owner_store):
    owner_store.set_module("terminal", False, actor="tray")
    res = probe_terminal()
    assert res["status"] == "REFUSED"
    assert res["code"] == "MODULE_DISABLED:terminal"
    assert EFFECTS == []


def test_g1_module_on_runs(owner_store):
    assert probe_terminal() == {"ran": True}
    assert EFFECTS == ["terminal"]


# ------------------------------------------------------------------ G2
def test_g2_child_needs_parent(owner_store):
    owner_store.set_module("devtools", False, actor="tray")
    assert owner_store.read()["modules"]["git"] is True
    res = probe_git()
    assert res["status"] == "REFUSED"
    assert "devtools" in res["code"] and res["code"].startswith("MODULE_DISABLED:")
    assert EFFECTS == []


def test_g2_child_off_with_parent_on_refused(owner_store):
    owner_store.set_module("git", False, actor="tray")
    res = probe_git()
    assert res["code"] == "MODULE_DISABLED:git"
    assert EFFECTS == []


# ------------------------------------------------------------------ G3
@pytest.mark.parametrize("off", ["devtools", "flutter", "android"])
def test_g3_cross_module_needs_every_module(owner_store, off):
    owner_store.set_module(off, False, actor="tray")
    res = probe_cross()
    assert res["status"] == "REFUSED"
    assert res["code"] == f"MODULE_DISABLED:{off}"
    assert EFFECTS == []


def test_g3_cross_module_runs_when_all_on(owner_store):
    assert probe_cross() == {"ran": True}


# ------------------------------------------------------------------ G4
def test_g4_disabling_module_cancels_running_job_within_2s_sweep(owner_store):
    t, box = _run_in_thread(long_android_job, 30)
    _wait_running("long_android_job")
    t_off = time.monotonic()
    owner_store.set_module("android", False, actor="tray")
    assert GATE.sweep() >= 1
    t.join(5)
    assert not t.is_alive()
    assert "exc" not in box, box.get("exc")
    assert box["res"]["status"] == "CANCELLED", box["res"]
    assert "MODULE_DISABLED:android" in box["res"]["code"]
    assert box["t1"] - t_off < 2.0


def test_g4_watcher_cancels_without_manual_sweep(owner_store):
    GATE.start_watcher(interval=0.5, write_status=False)
    try:
        t, box = _run_in_thread(long_android_job, 30)
        _wait_running("long_android_job")
        t_off = time.monotonic()
        owner_store.set_module("android", False, actor="tray")
        t.join(5)
        assert not t.is_alive()
        assert box["res"]["status"] == "CANCELLED", box["res"]
        assert box["t1"] - t_off < 2.0
    finally:
        GATE.stop_watcher()


def test_g4_disabling_other_module_does_not_cancel(owner_store):
    t, box = _run_in_thread(long_android_job, 2)
    _wait_running("long_android_job")
    owner_store.set_module("desktop", False, actor="tray")
    assert GATE.sweep() == 0
    t.join(30)
    assert box["res"]["exit_code"] == 0, box["res"]


# ------------------------------------------------------------------ G5 Emergency Stop
def test_g5_emergency_stop_refuses_all_and_cancels_jobs(owner_store):
    epoch0 = owner_store.read()["epoch"]
    t1, b1 = _run_in_thread(long_android_job, 30)
    t2, b2 = _run_in_thread(long_fs_job, 30)
    _wait_running("long_android_job")
    _wait_running("long_fs_job")
    t_stop = time.monotonic()
    owner_store.emergency_stop(actor="tray")
    GATE.sweep()
    t1.join(5)
    t2.join(5)
    for box in (b1, b2):
        assert box["res"]["status"] == "CANCELLED", box["res"]
        assert box["t1"] - t_stop < 2.0
    for fn in (probe_terminal, probe_git, probe_cross):
        res = fn()
        assert res == {"status": "REFUSED", "code": "EMERGENCY_STOP"} or res["code"] == "EMERGENCY_STOP"
    assert EFFECTS == []
    s = owner_store.read()
    assert s["epoch"] == epoch0 + 1
    assert not any(s["grants"].values())


def test_g5_control_status_still_answers_during_stop(owner_store):
    from pdc_ext.server import control_status
    owner_store.emergency_stop(actor="tray")
    st = control_status()
    assert st["control"]["state"] == "OK"
    assert st["control"]["emergency_stop"] is True


def test_g5_control_status_answers_when_state_missing(fresh_store):
    from pdc_ext.server import control_status
    st = control_status()
    assert st["control"]["state"] == "NOT_INITIALIZED"


def test_g5_approval_granted_before_stop_no_longer_works(owner_store):
    aid = _request_approval(probe_destructive, "x1")
    grant_approval(aid, 900, grantor="test")
    owner_store.emergency_stop(actor="tray")
    res = probe_destructive("x1", aid)
    assert res["code"] == "EMERGENCY_STOP"
    owner_store.clear_emergency(actor="owner", passphrase=PASSPHRASE)
    try:
        res = probe_destructive("x1", aid)
    except Exception as exc:  # noqa: BLE001  (PolicyError APPROVAL_DENIED_* is a valid refusal)
        res = {"status": "RAISED", "code": str(exc)}
    assert res.get("ran") is not True, res
    assert EFFECTS == []


def test_g5_control_check_approval_granted_without_stop_works(owner_store):
    """Control for the test above: the same grant path does admit when no stop happens."""
    aid = _request_approval(probe_destructive, "x2")
    grant_approval(aid, 900, grantor="test")
    assert probe_destructive("x2", aid) == {"ran": True}
    assert EFFECTS == ["destroy:x2"]


# ------------------------------------------------------------------ G6 destructive / unmediated
def test_g6_destructive_needs_approval_with_module_on(owner_store):
    res = probe_destructive("y")
    assert res["status"] == "APPROVAL_REQUIRED"
    assert res["approval_id"].startswith("req-")
    assert EFFECTS == []


def test_g6_approval_is_one_time(owner_store):
    aid = _request_approval(probe_destructive, "z")
    grant_approval(aid, 900, grantor="test")
    assert probe_destructive("z", aid) == {"ran": True}
    try:
        res = probe_destructive("z", aid)
    except Exception as exc:  # noqa: BLE001
        res = {"status": "RAISED", "code": str(exc)}
    assert res.get("ran") is not True
    assert EFFECTS == ["destroy:z"]


def test_g6_approval_bound_to_parameters(owner_store):
    aid = _request_approval(probe_destructive, "a")
    grant_approval(aid, 900, grantor="test")
    try:
        res = probe_destructive("b", aid)
    except Exception as exc:  # noqa: BLE001
        res = {"status": "RAISED", "code": str(exc)}
    assert res.get("ran") is not True
    assert EFFECTS == []


def test_unmediated_refused_when_any_module_off(owner_store):
    owner_store.set_module("wsl", False, actor="tray")
    res = probe_unmediated("anything")
    assert res["status"] == "REFUSED"
    assert res["code"] == "UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON:wsl"
    assert EFFECTS == []


def test_unmediated_needs_approval_when_all_on(owner_store):
    res = probe_unmediated("anything")
    assert res["status"] == "APPROVAL_REQUIRED"
    assert EFFECTS == []


def test_unmediated_granted_approval_refused_after_module_off(owner_store):
    aid = _request_approval(probe_unmediated, "t")
    grant_approval(aid, 900, grantor="test")
    owner_store.set_module("docker", False, actor="tray")
    res = probe_unmediated("t", aid)
    assert res["code"] == "UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON:docker"
    assert EFFECTS == []


# ------------------------------------------------------------------ admitted, then OFF before side effect
def test_admitted_op_turned_off_before_side_effect_is_cancelled(owner_store):
    res = turn_off_then_side_effect(owner_store)
    assert res["status"] == "CANCELLED", res
    assert "MODULE_DISABLED:network" in res["code"]
    assert EFFECTS == []


def test_proc_run_checkpoint_refuses_before_spawn(owner_store, workdir):
    marker = workdir / "spawned.txt"

    @gated({"android"})
    def spawn_after_off() -> dict:
        owner_store.set_module("android", False, actor="tray")
        return proc.run([sys.executable, "-c", f"open(r'{marker}', 'w').write('x')"], timeout=30)

    res = spawn_after_off()
    assert res["status"] == "CANCELLED", res
    time.sleep(0.5)
    assert not marker.exists()


# ------------------------------------------------------------------ G7 no MCP tool writes control state
def test_g7_no_mcp_tool_changes_control_state():
    from pdc_ext import server
    names = set(server.REGISTERED)
    assert "control_status" in names
    assert server.REGISTERED["control_status"]["read_only"] is True
    writers = [n for n in names if n.startswith(("control_", "owner_", "module_", "emergency"))
               and n != "control_status"]
    assert writers == []
