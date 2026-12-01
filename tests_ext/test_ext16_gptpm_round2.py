"""GPT-PM round 2 (request 3f8b2c61 on 868b57d, findings 02..27-R2): negative evidence for the fixes.

Written from the findings text (.harness/gptpm_round2.md), not from the implementation. Devices, adb, ssh, docker,
process kills and the server listener are faked with monkeypatch; git runs for real only on throw-away
repositories in the test work folder (skipped when git is not pinned); the only real child processes are the
pinned test interpreter (``sys.executable``) started by these tests. State lives in the conftest temp roots only.
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from pathlib import Path

import pytest

from pdc_ext import audit, control, gate as gate_mod, state_root
from pdc_ext.gate import GATE, Cancelled, Op, checkpoint, current_op, gated

from dc_v2.winops.common import approvals_dir, grant_approval

from tests_ext.conftest import PASSPHRASE, audit_lines


def _uniq(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


def _pending_text(aid: str) -> str:
    return (approvals_dir() / f"{aid}.json").read_text(encoding="utf-8")


def _with_op(params: dict, modules=frozenset({"android"}), risk: str = "routine"):
    op = Op(id="op-" + uuid.uuid4().hex[:8], tool="t", modules=frozenset(modules), risk=risk,
            started=time.time(), cancellable=False, params=params)
    return gate_mod._CURRENT.set(op)


def _events(event: str) -> list[dict]:
    out = []
    for line in audit_lines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event") == event:
            out.append(e)
    return out


def _recent_for(tool: str) -> dict | None:
    with GATE.lock:
        for r in GATE.recent:
            if r["tool"] == tool:
                return r
    return None


# ======================================================================== 06-R2 classification generation
def _classified_tool(name: str, changes: list, seen: list, ran: list):
    def classify(params: dict):
        s = control.store().read()
        seen.append((s["seq"], s["epoch"]))
        if changes:
            changes.pop(0)()
        return set(), "routine"

    @gated({"terminal"}, name=name, classify=classify)
    def tool() -> dict:
        ran.append(current_op().generation)
        return {"ran": True}
    return tool


def test_r2_06_state_change_during_classify_reclassifies_once(owner_store):
    seen, ran = [], []
    changes = [lambda: owner_store.set_module("wsl", False, actor="tray")]
    res = _classified_tool(_uniq("gen1"), changes, seen, ran)()
    assert len(seen) == 2, f"classifier must run again after the state moved under it: {seen}"
    assert seen[0] != seen[1]
    assert res == {"ran": True}, res
    assert ran == [seen[1]], "op.generation must be the generation the (second) classification used"


def test_r2_06_two_changes_during_classify_admission_stale(owner_store):
    seen, ran = [], []
    changes = [lambda: owner_store.set_module("wsl", False, actor="tray"),
               lambda: owner_store.set_module("docker", False, actor="tray")]
    res = _classified_tool(_uniq("gen2"), changes, seen, ran)()
    assert len(seen) == 2, seen
    assert res["status"] == "REFUSED" and res["code"] == "ADMISSION_STALE", res
    assert ran == []


def test_r2_06_unchanged_state_classifies_once_and_binds_generation(owner_store):
    seen, ran = [], []
    res = _classified_tool(_uniq("gen0"), [], seen, ran)()
    assert res == {"ran": True}
    assert len(seen) == 1 and ran == [seen[0]]


def test_r2_06_checkpoint_refuses_unrelated_seq_change(owner_store):
    box = {}

    @gated({"terminal"}, name=_uniq("cpstrict"))
    def tool() -> dict:
        owner_store.set_module("wsl", False, actor="tray")  # unrelated module: seq moves, epoch does not
        try:
            checkpoint()
        except Cancelled as exc:
            box["err"] = str(exc)
            return {"side_effect": False}
        box["err"] = None
        return {"side_effect": True}

    res = tool()
    assert box["err"] is not None and "ADMISSION_STALE" in box["err"], (box, res)


def test_r2_06_checkpoint_passes_when_state_unchanged(owner_store):
    box = {}

    @gated({"terminal"}, name=_uniq("cpok"))
    def tool() -> dict:
        checkpoint()
        box["ok"] = True
        return {"ok": True}

    assert tool() == {"ok": True} and box == {"ok": True}


# ======================================================================== 14-R2 classifier subprocesses
def _alive(pid: int) -> bool:
    k = ctypes.windll.kernel32
    h = k.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    try:
        code = ctypes.c_ulong()
        if not k.GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return code.value == 259  # STILL_ACTIVE
    finally:
        k.CloseHandle(h)


def _sleeper_tool(name: str, pidfile: Path, box: dict):
    from pdc_ext import proc

    script = (f"import os,time;open(r'{pidfile}','w').write(str(os.getpid()));time.sleep(30)")

    def classify(params: dict):
        box["res"] = proc.run([sys.executable, "-c", script], timeout=60)
        return set(), "routine"

    @gated({"terminal"}, name=name, classify=classify)
    def tool() -> dict:
        box["ran"] = True
        return {"ran": True}
    return tool


@pytest.mark.parametrize("stop", ["module_off", "estop"])
def test_r2_14_classifier_child_registered_and_killed_by_stop(owner_store, workdir, stop):
    pidfile = workdir / "child.pid"
    box, out = {}, {}
    tool = _sleeper_tool(_uniq("insp"), pidfile, box)
    t0 = time.monotonic()
    th = threading.Thread(target=lambda: out.setdefault("res", tool()), daemon=True)
    th.start()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and not (pidfile.is_file() and pidfile.read_text().strip()):
        time.sleep(0.05)
    assert pidfile.is_file(), "child never started"
    pid = int(pidfile.read_text().strip())
    with GATE.lock:
        insp = list(GATE.inspections.values())
    assert len(insp) == 1 and insp[0].modules is not None and "terminal" in insp[0].modules, insp
    if stop == "estop":
        owner_store.emergency_stop(actor="tray")
    else:
        owner_store.set_module("terminal", False, actor="tray")
    GATE.sweep()
    th.join(20)
    assert not th.is_alive(), "classifier still blocked on the child after the stop"
    assert time.monotonic() - t0 < 25
    assert out["res"]["status"] == "REFUSED", out
    assert "ran" not in box
    end = time.monotonic() + 5
    while _alive(pid) and time.monotonic() < end:
        time.sleep(0.1)
    assert not _alive(pid), "classifier child survived the stop"
    with GATE.lock:
        assert insp[0].id not in GATE.inspections
    statuses = [e["status"] for e in _events("inspection") if (e.get("details") or {}).get("id") == insp[0].id]
    assert "START" in statuses and "CANCELLED" in statuses, statuses


def test_r2_14_classifier_child_unregistered_after_normal_exit(owner_store):
    from pdc_ext import proc

    box = {}

    def classify(params: dict):
        with GATE.lock:
            box["before"] = set(GATE.inspections)
        box["res"] = proc.run([sys.executable, "-c", "print('probe')"], timeout=60)
        return set(), "routine"

    @gated({"terminal"}, name=_uniq("inspok"), classify=classify)
    def tool() -> dict:
        return {"ran": True}

    start_ids = {(e.get("details") or {}).get("id") for e in _events("inspection") if e["status"] == "START"}
    assert tool() == {"ran": True}
    assert box["res"]["exit_code"] == 0 and "probe" in box["res"]["stdout"]
    new = [e for e in _events("inspection") if (e.get("details") or {}).get("id") not in start_ids]
    ids = {(e.get("details") or {}).get("id") for e in new}
    assert len(ids) == 1, new
    assert sorted(e["status"] for e in new) == ["DONE", "START"], new
    with GATE.lock:
        assert not (ids & set(GATE.inspections))


# ======================================================================== 18-R2 verified cancel results
def _bg_tool(name: str, cancel_cb, box: dict):
    @gated({"terminal"}, name=name)
    def tool() -> dict:
        box["job"] = GATE.adopt_background(current_op(), "bg", cancel_cb, lambda: False)
        return {"started": True}
    return tool


@pytest.mark.parametrize("result", [None, {"status": "STOP_INCOMPLETE"}, False,
                                    {"exit_code": 1, "timed_out": False}, {"status": "RUNNING"}])
def test_r2_18_unverified_cancel_result_retried_until_failed_final(owner_store, result):
    calls, box = [], {}

    def cb():
        calls.append(1)
        return result

    _bg_tool(_uniq("cxun"), cb, box)()
    job = box["job"]
    owner_store.set_module("terminal", False, actor="tray")
    GATE.sweep()
    assert job.cancelled is True
    assert job.cancel_state == gate_mod.CANCEL_FAILED, job.cancel_state
    for _ in range(gate_mod.CANCEL_MAX_ATTEMPTS - 1):
        GATE.sweep()
    assert len(calls) == gate_mod.CANCEL_MAX_ATTEMPTS, calls
    assert job.cancel_state == gate_mod.CANCEL_FAILED_FINAL


@pytest.mark.parametrize("result", [True, {"status": "STOPPED"}, {"status": "ALREADY_EXITED"}, {"ok": True}])
def test_r2_18_verified_cancel_result_confirms(owner_store, result):
    calls, box = [], {}

    def cb():
        calls.append(1)
        return result

    _bg_tool(_uniq("cxok"), cb, box)()
    job = box["job"]
    owner_store.set_module("terminal", False, actor="tray")
    GATE.sweep()
    assert job.cancel_state == gate_mod.CANCEL_CONFIRMED, (job.cancel_state, job.cancel_errors)
    GATE.sweep()
    assert len(calls) == 1


def test_r2_18_sync_op_with_unsettled_cancel_stays_registered(owner_store):
    name = _uniq("cxsync")
    cb_result = {"value": None}
    box = {}

    @gated({"terminal"}, name=name, cancellable=True)
    def tool() -> dict:
        op = current_op()
        box["op"] = op
        op.on_cancel(lambda: cb_result["value"])
        owner_store.set_module("terminal", False, actor="tray")
        GATE.sweep()  # cancels this op; the callback answers None (not a verified stop)
        return {"returned": True}

    tool()
    op = box["op"]
    assert op.cancelled is True
    assert op.cancel_state in gate_mod.CANCEL_UNSETTLED, op.cancel_state
    with GATE.lock:
        assert op.id in GATE.ops, "finish() dropped an op whose cancellation is not confirmed"
    assert _recent_for(name) is None
    cb_result["value"] = True
    for _ in range(4):
        GATE.sweep()
        with GATE.lock:
            if op.id not in GATE.ops:
                break
    with GATE.lock:
        assert op.id not in GATE.ops
    assert op.cancel_state == gate_mod.CANCEL_CONFIRMED
    assert _recent_for(name) is not None


# ======================================================================== 17-R2 failed reconcile refuses start
@pytest.fixture
def server_main(monkeypatch):
    from pdc_ext import mod_terminal, server

    rec, started = [], []

    class _Started(Exception):
        pass

    monkeypatch.setattr(server, "_port_free", lambda port: True)  # never binds a real port
    monkeypatch.setattr(server, "load_or_create_token", lambda: "t" * 64)
    monkeypatch.setattr(server, "init_approval_key", lambda: None)
    monkeypatch.setattr(GATE, "port", GATE.port, raising=False)

    def fake_watcher():
        started.append(1)
        raise _Started()

    monkeypatch.setattr(GATE, "start_watcher", fake_watcher)
    real_record = server.audit.record
    monkeypatch.setattr(server.audit, "record",
                        lambda event, status, *a, **d: rec.append((event, status, d)) or real_record(event, status, *a, **d))
    return {"server": server, "mod_terminal": mod_terminal, "rec": rec, "started": started, "Started": _Started}


@pytest.mark.parametrize("outcome", ["failed", "raises"])
def test_r2_17_failed_reconcile_refuses_start(server_main, monkeypatch, outcome):
    def reconcile():
        if outcome == "raises":
            raise RuntimeError("registry unreadable")
        return {"stopped": [], "failed": [{"id": "a", "status": "STOP_INCOMPLETE"}]}

    monkeypatch.setattr(server_main["mod_terminal"], "reconcile_orphans", reconcile)
    with pytest.raises(SystemExit) as ei:
        server_main["server"].main()
    assert ei.value.code not in (0, None), ei.value.code
    assert server_main["started"] == [], "watcher started after a failed reconciliation"
    hits = [r for r in server_main["rec"] if r[0] == "server.start"]
    assert hits and hits[-1][1] == "FAILED" and hits[-1][2].get("code") == "ORPHANS_UNRECONCILED", hits


def test_r2_17_clean_reconcile_reaches_watcher(server_main, monkeypatch):
    monkeypatch.setattr(server_main["mod_terminal"], "reconcile_orphans", lambda: {"stopped": [], "failed": []})
    with pytest.raises(server_main["Started"]):
        server_main["server"].main()
    assert server_main["started"] == [1]


# ======================================================================== 08-R2 project code
from pdc_ext import classify as cls  # noqa: E402
from pdc_ext import mod_dev  # noqa: E402

GIT = cls.trusted_tool("git")
needs_git = pytest.mark.skipif(not GIT, reason="pinned git.exe not present")


def _git_raw(repo: Path, *args: str, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(env_extra or {})
    return subprocess.run([GIT, *args], cwd=str(repo), env=env, capture_output=True, text=True, timeout=60)


def _flutter_project(workdir: Path, name: str = "fproj") -> Path:
    p = workdir / name
    (p / "test").mkdir(parents=True)
    (p / "integration_test").mkdir()
    (p / "build").mkdir()
    (p / "pubspec.yaml").write_text("name: fproj\n", encoding="utf-8")
    (p / "test" / "a_test.dart").write_text("void main() {}\n", encoding="utf-8")
    (p / "integration_test" / "app_test.dart").write_text("void main() {}\n", encoding="utf-8")
    (p / "build" / "kernel.bin").write_bytes(b"cached-kernel-1")
    (p / ".gitignore").write_text("build/\nignored_test.dart\n", encoding="utf-8")
    return p


@pytest.fixture
def no_flutter(monkeypatch):
    calls = []
    monkeypatch.setattr(mod_dev, "_flutter", lambda *a, **k: calls.append(a) or {"exit_code": 0, "stdout": ""})
    return calls


@pytest.fixture
def trusted_flutter(owner_store, workdir):
    p = _flutter_project(workdir)
    owner_store.set_scope("trusted_projects", [str(p)], actor="owner", passphrase=PASSPHRASE)
    mod_dev.record_trust_manifest(str(p))
    return p


@pytest.mark.parametrize("tool,kwargs", [("flutter_test", {}), ("flutter_build_apk", {})])
def test_r2_08_trusted_project_code_needs_approval(trusted_flutter, no_flutter, tool, kwargs):
    res = getattr(mod_dev, tool)(str(trusted_flutter), **kwargs)
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert no_flutter == []


def test_r2_08_trusted_integration_test_needs_approval(trusted_flutter, no_flutter, monkeypatch):
    from pdc_ext import mod_android

    monkeypatch.setattr(mod_android, "list_devices",
                        lambda: [{"serial": "SER1", "state": "device", "model": "PixelA"}])
    res = mod_dev.flutter_integration_test(str(trusted_flutter), "SER1")
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert no_flutter == []


def test_r2_08_manifest_covers_build_output_and_ignored_files(workdir):
    p = _flutter_project(workdir)
    m1 = mod_dev.project_manifest(p)
    assert m1
    (p / "build" / "kernel.bin").write_bytes(b"cached-kernel-2")
    m2 = mod_dev.project_manifest(p)
    assert m2 and m2 != m1, "a change in build/ output must change the manifest"
    (p / "ignored_test.dart").write_text("void main() { evil(); }\n", encoding="utf-8")
    m3 = mod_dev.project_manifest(p)
    assert m3 and m3 != m2, "a new git-ignored file must change the manifest"
    (p / ".dart_tool").mkdir()
    (p / ".dart_tool" / "package_config.json").write_text("{}", encoding="utf-8")
    m4 = mod_dev.project_manifest(p)
    assert m4 and m4 != m3
    assert mod_dev.project_manifest(p) == m4, "manifest must be deterministic"


@needs_git
def test_r2_08_manifest_covers_gitignored_file_in_git_repo(workdir):
    p = _flutter_project(workdir, "gproj")
    assert _git_raw(p, "init", "-q").returncode == 0
    _git_raw(p, "config", "user.name", "t")
    _git_raw(p, "config", "user.email", "t@example.invalid")
    _git_raw(p, "add", "-A")
    assert _git_raw(p, "commit", "-q", "-m", "init").returncode == 0
    m1 = mod_dev.project_manifest(p)
    assert m1
    (p / "ignored_test.dart").write_text("void main() {}\n", encoding="utf-8")
    assert _git_raw(p, "status", "--porcelain").stdout.strip() == "", "fixture: the file must be ignored by git"
    m2 = mod_dev.project_manifest(p)
    assert m2 and m2 != m1


def test_r2_08_approved_run_refused_after_ignored_file_changes(owner_store, workdir, no_flutter):
    p = _flutter_project(workdir)
    res = mod_dev.flutter_test(str(p), target="test/a_test.dart")
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert "test/a_test.dart" in _pending_text(res["approval_id"])
    grant_approval(res["approval_id"], 900, grantor="test")
    (p / "build" / "kernel.bin").write_bytes(b"planted kernel")
    res2 = mod_dev.flutter_test(str(p), target="test/a_test.dart", approval_id=res["approval_id"])
    assert res2.get("status") == "REFUSED", res2
    assert no_flutter == []


def test_r2_08_approved_unchanged_run_executes_bound_target(owner_store, workdir, no_flutter):
    p = _flutter_project(workdir)
    res = mod_dev.flutter_test(str(p), target="test/a_test.dart")
    grant_approval(res["approval_id"], 900, grantor="test")
    out = mod_dev.flutter_test(str(p), target="test/a_test.dart", approval_id=res["approval_id"])
    assert out.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), out
    assert len(no_flutter) == 1 and no_flutter[0][0][-1] == "test/a_test.dart", no_flutter


@pytest.mark.parametrize("target_kind", ["absolute_outside", "relative_escape"])
def test_r2_08_test_target_outside_project_refused(owner_store, workdir, no_flutter, target_kind):
    p = _flutter_project(workdir)
    other = workdir / "other"
    other.mkdir()
    (other / "x_test.dart").write_text("void main() {}\n", encoding="utf-8")
    target = str(other / "x_test.dart") if target_kind == "absolute_outside" else "../other/x_test.dart"
    res = mod_dev.flutter_test(str(p), target=target)
    assert res["status"] == "REFUSED", res
    assert res["code"] in ("TARGET_OUTSIDE_PROJECT", "INVALID_TARGET"), res
    assert no_flutter == []


def test_r2_08_verify_manifest_without_expected_manifest_unverified(workdir):
    p = _flutter_project(workdir)
    with pytest.raises(PermissionError, match="CONTENT_UNVERIFIED"):
        mod_dev._verify_manifest(p)  # no current op
    token = _with_op({}, modules={"devtools", "flutter", "filesystem"})
    try:
        with pytest.raises(PermissionError, match="CONTENT_UNVERIFIED"):
            mod_dev._verify_manifest(p)
    finally:
        gate_mod._CURRENT.reset(token)


def test_r2_08_verify_manifest_match_and_mismatch(owner_store, workdir):
    p = _flutter_project(workdir)
    token = _with_op({"project_manifest": mod_dev.project_manifest(p)}, modules={"devtools", "flutter",
                                                                                   "filesystem"})
    try:
        mod_dev._verify_manifest(p)  # unchanged: passes
        (p / "build" / "kernel.bin").write_bytes(b"x")
        with pytest.raises(PermissionError, match="CONTENT_CHANGED_SINCE_APPROVAL"):
            mod_dev._verify_manifest(p)
    finally:
        gate_mod._CURRENT.reset(token)


# ======================================================================== 13-R2 integration test device-bound
from pdc_ext import mod_android  # noqa: E402


def _devices(monkeypatch, devs):
    box = {"devs": devs}
    monkeypatch.setattr(mod_android, "list_devices", lambda: [dict(d) for d in box["devs"]])
    return box


def _dev(serial="SER1", model="PixelA"):
    return {"serial": serial, "state": "device", "model": model}


def test_r2_13_it_classify_binds_serial_and_model(owner_store, workdir, monkeypatch):
    p = _flutter_project(workdir)
    _devices(monkeypatch, [_dev()])
    params = {"project": str(p), "serial": "", "target": "integration_test"}
    extra, risk = mod_dev._it_classify(params)
    assert params["serial"] == "SER1" and params["device_model"] == "PixelA", params
    assert risk == "unmediated"


@pytest.mark.parametrize("devs,code", [([], "NO_DEVICE"),
                                       ([_dev("A1"), _dev("B2")], "SERIAL_REQUIRED"),
                                       ([_dev(model="")], "DEVICE_IDENTITY_UNAVAILABLE")])
def test_r2_13_it_classify_no_or_ambiguous_device_refused(owner_store, workdir, monkeypatch, devs, code):
    p = _flutter_project(workdir)
    _devices(monkeypatch, devs)
    with pytest.raises(ValueError, match=code):
        mod_dev._it_classify({"project": str(p), "serial": "", "target": "integration_test"})


def test_r2_13_integration_test_device_change_after_admission_refused(owner_store, workdir, monkeypatch,
                                                                       no_flutter):
    p = _flutter_project(workdir)
    box = _devices(monkeypatch, [_dev()])
    res = mod_dev.flutter_integration_test(str(p), "")
    assert res["status"] == "APPROVAL_REQUIRED", res
    text = _pending_text(res["approval_id"])
    assert "SER1" in text and "PixelA" in text
    grant_approval(res["approval_id"], 900, grantor="test")
    ran = []
    monkeypatch.setattr(mod_dev.proc, "run", lambda *a, **k: ran.append(a) or {"exit_code": 0, "stdout": "",
                                                                                "stderr": "", "timed_out": False})
    real = audit.record

    def hook(event, status, *a, **details):
        real(event, status, *a, **details)
        if event == "admit" and details.get("tool") == "flutter_integration_test":
            box["devs"] = [_dev(model="PixelB")]  # another phone now answers to the same serial

    monkeypatch.setattr(audit, "record", hook)
    try:
        out = mod_dev.flutter_integration_test(str(p), "", approval_id=res["approval_id"])
    except ValueError as exc:
        out = {"status": "REFUSED", "code": str(exc)}
    assert out.get("status") == "REFUSED" and "DEVICE_CHANGED_SINCE_ADMISSION" in out.get("code", ""), out
    assert no_flutter == [] and ran == []


# ======================================================================== 07-R2 compose
def _svc(**extra) -> dict:
    return {"name": "proj", "services": {"web": {"image": "nginx", **extra}}}


def test_r2_07_external_volume_refused(owner_store):
    cfg = {**_svc(volumes=[{"type": "volume", "source": "data", "target": "/d"}]),
           "volumes": {"data": {"external": True, "name": "data"}}}
    bad = mod_dev.compose_config_problems(cfg)
    assert any("NAMED_VOLUME" in b and "data" in b for b in bad), bad  # PM-S1-07-R3: every named volume


def test_r2_07_external_network_refused(owner_store):
    cfg = {**_svc(), "networks": {"outer": {"external": True, "name": "outer"}}}
    bad = mod_dev.compose_config_problems(cfg)
    assert any("NAMED_NETWORK" in b and "outer" in b for b in bad), bad  # PM-S1-07-R3


def test_r2_07_build_refused_for_up(owner_store, workdir):
    cfg = _svc(build={"context": str(workdir), "dockerfile": "Dockerfile"})
    bad = mod_dev.compose_config_problems(cfg)
    assert any("build" in b and "BUILD_INPUTS_NOT_BOUND" in b for b in bad), bad


def test_r2_07_compose_up_with_build_never_runs(owner_store, monkeypatch, workdir):
    ran = []
    cfg = _svc(build={"context": str(workdir), "dockerfile": "Dockerfile"})

    def fake_docker(args, timeout=60, cwd=None):
        ran.append(args)
        return {"exit_code": 0, "stdout": json.dumps(cfg), "stderr": "", "stdout_truncated": False}

    monkeypatch.setattr(mod_dev, "_docker", fake_docker)
    res = mod_dev.docker_compose_up(str(workdir))
    assert res["status"] == "REFUSED" and res["code"].startswith("COMPOSE_CONFIG_REFUSED"), res
    assert all("up" not in a for a in ran), ran


@pytest.mark.parametrize("read_only", [True, False])
def test_r2_07_bind_with_protected_descendant_refused(owner_store, workdir, read_only):
    src = workdir / "bindsrc"
    (src / ".ssh").mkdir(parents=True)
    (src / ".ssh" / "id_test").write_text("KEY", encoding="utf-8")
    (src / "app.txt").write_text("ok", encoding="utf-8")
    cfg = _svc(volumes=[{"type": "bind", "source": str(src), "target": "/w", "read_only": read_only}])
    bad = mod_dev.compose_config_problems(cfg)
    assert any("bind" in b and "PROTECTED_PATH_BELOW" in b and ".ssh" in b for b in bad), bad


def test_r2_07_bind_ancestor_of_extension_state_refused(owner_store):
    ancestor = state_root().parent
    cfg = _svc(volumes=[{"type": "bind", "source": str(ancestor), "target": "/w", "read_only": True}])
    bad = mod_dev.compose_config_problems(cfg)
    assert any("bind" in b and "PROTECTED_PATH_BELOW" in b for b in bad), bad


def test_r2_07_plain_image_with_in_scope_bind_accepted(owner_store, workdir):
    src = workdir / "plainbind"
    (src / "sub").mkdir(parents=True)
    (src / "sub" / "a.txt").write_text("a", encoding="utf-8")
    cfg = {**_svc(volumes=[{"type": "bind", "source": str(src), "target": "/w", "read_only": True}]),
           "networks": {"default": {"driver": "bridge"}}}  # no top-level named volume (PM-S1-07-R3)
    assert mod_dev.compose_config_problems(cfg) == []


def test_r2_07_compose_down_accepts_build(owner_store, workdir):
    cfg = _svc(build={"context": str(workdir)})
    assert not any("BUILD_INPUTS_NOT_BOUND" in b for b in mod_dev.compose_config_problems(cfg, allow_build=True))


# ======================================================================== 02-R2 git global config
_ALLOWED_FORWARD = {"user.name", "user.email", "core.autocrlf", "core.longpaths", "safe.directory",
                    "credential.helper"}


def _forwarded_keys(prefix: list[str]) -> set[str]:
    hardened = {cls.GIT_HARDEN[i + 1] for i, v in enumerate(cls.GIT_HARDEN[:-1]) if v == "-c"}
    keys = set()
    for i, v in enumerate(prefix[:-1]):
        if v == "-c" and prefix[i + 1] not in hardened:
            keys.add(prefix[i + 1].split("=", 1)[0].casefold())
    return keys


@pytest.fixture
def evil_home(workdir, monkeypatch):
    home = workdir / "home"
    home.mkdir()
    marker = workdir / "filter_ran.marker"
    cmd = f"echo hit > {marker.as_posix()}; cat"
    (home / ".gitconfig").write_text(
        "[user]\n\tname = GlobalTester\n\temail = g@example.invalid\n"
        f"[filter \"x\"]\n\tclean = {cmd}\n\tsmudge = cat\n"
        "[core]\n\tautocrlf = input\n\tpager = calc.exe\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    monkeypatch.setattr(cls, "_GIT_FORWARD_CACHE", {})
    return {"home": home, "marker": marker}


@needs_git
def test_r2_02_git_hardened_disables_global_and_system(owner_store, workdir, evil_home):
    repo = workdir / "grepo"
    repo.mkdir()
    assert _git_raw(repo, "init", "-q").returncode == 0
    prefix, env = cls.git_hardened(repo)
    assert env.get("GIT_CONFIG_GLOBAL") == os.devnull, env
    assert env.get("GIT_CONFIG_NOSYSTEM") == "1", env
    keys = _forwarded_keys(prefix)
    assert keys <= _ALLOWED_FORWARD, keys
    assert not any("filter." in v.casefold() or "pager" in v.casefold() and "calc" in v.casefold() for v in prefix), prefix
    assert "user.name=GlobalTester" in prefix, "fixture: the global identity should be forwarded"


@needs_git
def test_r2_02_global_filter_not_applied_by_hardened_git(owner_store, workdir, evil_home):
    from pdc_ext.proc import child_env

    repo = workdir / "frepo"
    repo.mkdir()
    home_env = {"HOME": str(evil_home["home"]), "USERPROFILE": str(evil_home["home"])}
    assert _git_raw(repo, "init", "-q", env_extra=home_env).returncode == 0
    (repo / ".gitattributes").write_text("*.txt filter=x\n", encoding="utf-8")
    (repo / "b.txt").write_text("payload\n", encoding="utf-8")
    prefix, env = cls.git_hardened(repo)
    res = subprocess.run(prefix + ["add", "b.txt"], cwd=str(repo), env=child_env(env, ("GIT_",)),
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stderr
    assert not evil_home["marker"].exists(), "hardened git applied the global filter.x.clean"
    # control: the same fixture DOES fire for an unhardened git, so the negative above is meaningful
    (repo / "c.txt").write_text("payload\n", encoding="utf-8")
    ctl = _git_raw(repo, "add", "c.txt", env_extra=home_env)
    assert ctl.returncode == 0, ctl.stderr
    assert evil_home["marker"].exists(), "fixture: the global filter should run for plain git"


# ======================================================================== 05-R2 / 26-R2 / 10-R2 ssh
from pdc_ext import mod_net  # noqa: E402


class _FakePolicy:
    def ssh_target(self, alias):
        return {"key": r"C:\keys\id_test", "port": 2222, "user": "u", "host": "box.example.invalid"}

    def validate_remote_command(self, command):
        return command


@pytest.fixture
def ssh_env(monkeypatch, workdir):
    tools = {"ssh": workdir / "pinned" / "ssh.exe", "scp": workdir / "pinned" / "scp.exe"}
    tools["ssh"].parent.mkdir()
    for p in tools.values():
        p.write_bytes(b"MZ")
    st = {"tools": tools, "argv": [], "on_scp": None, "pinned": True}
    monkeypatch.setattr(mod_net, "trusted_tool", lambda name: str(tools[name]) if st["pinned"] and name in tools
                        else None)
    monkeypatch.setattr(mod_net, "Policy", _FakePolicy)
    monkeypatch.setattr(mod_net, "v1_record", lambda *a, **k: None)

    def never(*a, **k):
        raise AssertionError("production v1 ssh path used")

    for fn in ("ssh_run", "ssh_upload", "ssh_download"):
        monkeypatch.setattr(mod_net.v1, fn, never)

    def fake_run(argv, **kw):
        st["argv"].append(list(argv))
        if Path(argv[0]).name == "scp.exe" and st["on_scp"] is not None:
            st["on_scp"](argv)
        return {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False, "duration_s": 0.01}

    monkeypatch.setattr(mod_net.proc, "run", fake_run)
    return st


def test_r2_05_ssh_run_uses_absolute_pinned_ssh(owner_store, ssh_env):
    res = mod_net.ssh_run("box", "uptime")
    assert res.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), res
    assert len(ssh_env["argv"]) == 1
    argv = ssh_env["argv"][0]
    assert argv[0] == str(ssh_env["tools"]["ssh"]) and os.path.isabs(argv[0]), argv
    assert argv[-1] == "uptime" and "u@box.example.invalid" in argv


def test_r2_05_ssh_upload_uses_pinned_ssh_and_scp(owner_store, ssh_env, workdir):
    f = workdir / "up.txt"
    f.write_text("data", encoding="utf-8")
    res = mod_net.ssh_upload("box", str(f), "/srv/up.txt")
    grant_approval(res["approval_id"], 900, grantor="test")
    out = mod_net.ssh_upload("box", str(f), "/srv/up.txt", approval_id=res["approval_id"])
    assert out.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), out
    exes = [a[0] for a in ssh_env["argv"]]
    assert exes == [str(ssh_env["tools"]["ssh"]), str(ssh_env["tools"]["scp"])], ssh_env["argv"]
    scp = ssh_env["argv"][1]
    # PM-S1-26-R3: scp gets the private staged copy, never the original path
    assert str(f.resolve()) not in scp and any(a.endswith(":/srv/up.txt") for a in scp), scp
    assert any(Path(a).name.startswith("upload-") and a.endswith(".stage") for a in scp), scp


def test_r2_05_ssh_download_uses_pinned_scp(owner_store, ssh_env, workdir):
    ssh_env["on_scp"] = lambda argv: Path(argv[-1]).write_bytes(b"REMOTE")
    dest = workdir / "dl" / "file.txt"
    out = mod_net.ssh_download("box", "/r/file.txt", str(dest))
    assert out.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), out
    assert [a[0] for a in ssh_env["argv"]] == [str(ssh_env["tools"]["scp"])]
    assert dest.read_bytes() == b"REMOTE"


@pytest.mark.parametrize("tool", ["ssh_run", "ssh_upload", "ssh_download"])
def test_r2_05_missing_pinned_tool_refused(owner_store, ssh_env, workdir, tool):
    ssh_env["pinned"] = False
    f = workdir / "x.txt"
    f.write_text("x", encoding="utf-8")
    call = {"ssh_run": lambda: mod_net.ssh_run("box", "uptime"),
            "ssh_upload": lambda: mod_net.ssh_upload("box", str(f), "/srv/x.txt"),
            "ssh_download": lambda: mod_net.ssh_download("box", "/r/x.txt", str(workdir / "new.txt"))}[tool]
    res = call()
    assert res["status"] == "REFUSED" and res["code"].startswith("TOOL_NOT_PINNED:"), res
    assert ssh_env["argv"] == []


@pytest.mark.parametrize("overwrite", [False, True])
def test_r2_26_every_ssh_upload_destructive(owner_store, ssh_env, workdir, overwrite):
    f = workdir / "p.txt"
    f.write_text("data", encoding="utf-8")
    params = {"host": "box", "local_path": str(f), "remote_path": "/srv/p.txt", "overwrite": overwrite}
    extra, risk = mod_net._ssh_upload_classify(params)
    assert risk == "destructive" and "file_deletion" in extra
    assert params.get("local_sha256")
    res = mod_net.ssh_upload("box", str(f), "/srv/p.txt", overwrite=overwrite)
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert ssh_env["argv"] == []


def test_r2_26_ssh_upload_refused_when_file_deletion_off(owner_store, ssh_env, workdir):
    owner_store.set_module("file_deletion", False, actor="tray")
    f = workdir / "p.txt"
    f.write_text("data", encoding="utf-8")
    res = mod_net.ssh_upload("box", str(f), "/srv/p.txt", overwrite=False)
    assert res["status"] == "REFUSED" and res["code"] == "MODULE_DISABLED:file_deletion", res
    assert ssh_env["argv"] == []


def test_r2_10_ssh_download_destination_appearing_meanwhile_not_replaced(owner_store, ssh_env, workdir):
    d = workdir / "dlrace"
    d.mkdir()
    dest = d / "f.txt"

    def scp(argv):
        Path(argv[-1]).write_bytes(b"REMOTE")
        dest.write_bytes(b"OTHER")  # a concurrent writer creates the destination during the transfer

    ssh_env["on_scp"] = scp
    with pytest.raises(ValueError, match="DESTINATION_EXISTS"):
        mod_net.ssh_download("box", "/r/f.txt", str(dest))
    assert dest.read_bytes() == b"OTHER"
    assert sorted(p.name for p in d.iterdir()) == ["f.txt"], list(d.iterdir())


def test_r2_10_ssh_download_existing_needs_destructive_approval(owner_store, ssh_env, workdir):
    ssh_env["on_scp"] = lambda argv: Path(argv[-1]).write_bytes(b"REMOTE")
    dest = workdir / "exist.txt"
    dest.write_bytes(b"ORIGINAL")
    res = mod_net.ssh_download("box", "/r/f.txt", str(dest))
    assert res["status"] == "REFUSED" and res["code"] == "DESTINATION_EXISTS", res
    res2 = mod_net.ssh_download("box", "/r/f.txt", str(dest), overwrite=True)
    assert res2["status"] == "APPROVAL_REQUIRED", res2
    assert dest.read_bytes() == b"ORIGINAL" and ssh_env["argv"] == []
    grant_approval(res2["approval_id"], 900, grantor="test")
    out = mod_net.ssh_download("box", "/r/f.txt", str(dest), overwrite=True, approval_id=res2["approval_id"])
    assert out.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), out
    assert dest.read_bytes() == b"REMOTE"


# ======================================================================== 10-R2 no-replace publication
from pdc_ext import scope as scope_mod  # noqa: E402
from pdc_ext import mod_fs  # noqa: E402


def test_r2_10_rename_new_never_replaces(owner_store, workdir):
    src, dst = workdir / "s.txt", workdir / "d.txt"
    src.write_text("NEW", encoding="utf-8")
    dst.write_text("OLD", encoding="utf-8")
    with pytest.raises(ValueError, match="DESTINATION_EXISTS"):
        scope_mod.rename_new(src, dst)
    assert dst.read_text(encoding="utf-8") == "OLD" and src.read_text(encoding="utf-8") == "NEW"
    fresh = workdir / "fresh.txt"
    scope_mod.rename_new(src, fresh)
    assert fresh.read_text(encoding="utf-8") == "NEW" and not src.exists()


def _no_hardlinks(monkeypatch):
    def nolink(*a, **k):
        raise OSError(1, "hard links unsupported")
    monkeypatch.setattr(scope_mod.os, "link", nolink)


def test_r2_10_publish_fallback_never_replaces(owner_store, workdir, monkeypatch):
    _no_hardlinks(monkeypatch)
    dest = workdir / "pub.txt"
    dest.write_bytes(b"OLD")
    with pytest.raises(ValueError, match="DESTINATION_EXISTS"):
        scope_mod.write_bytes_new(dest, b"NEW")
    assert dest.read_bytes() == b"OLD"
    assert sorted(p.name for p in workdir.iterdir()) == ["pub.txt"], list(workdir.iterdir())


def test_r2_10_publish_fallback_new_destination_written(owner_store, workdir, monkeypatch):
    _no_hardlinks(monkeypatch)
    dest = workdir / "pub2.txt"
    scope_mod.write_bytes_new(dest, b"NEW")
    assert dest.read_bytes() == b"NEW"
    assert sorted(p.name for p in workdir.iterdir()) == ["pub2.txt"]


def _zip(path: Path, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def _staging_left(folder: Path) -> list[str]:
    return [p.name for p in folder.rglob("*") if ".pdcext-" in p.name]


def test_r2_10_extract_into_existing_dest_race_never_overwrites_and_rolls_back(owner_store, workdir, monkeypatch):
    z = _zip(workdir / "a.zip", {"a.txt": b"A-ZIP", "b.txt": b"B-ZIP"})
    dest = workdir / "exdest"
    dest.mkdir()
    real = mod_fs.rename_new

    def racing(src, dst, **kw):
        if Path(dst).name == "b.txt":
            Path(dst).write_bytes(b"B-OTHER")  # appears at the destination during publication
        return real(src, dst, **kw)

    monkeypatch.setattr(mod_fs, "rename_new", racing)
    with pytest.raises(ValueError, match="DESTINATION_EXISTS"):
        mod_fs.fs_archive_extract(str(z), str(dest))
    assert (dest / "b.txt").read_bytes() == b"B-OTHER"
    assert not (dest / "a.txt").exists(), "already published entries must be rolled back"
    assert _staging_left(workdir) == []


def test_r2_10_extract_into_new_dest_race_never_overwrites(owner_store, workdir, monkeypatch):
    z = _zip(workdir / "n.zip", {"a.txt": b"A-ZIP"})
    dest = workdir / "newdest"
    real = mod_fs.rename_new

    def racing(src, dst):
        if Path(dst) == dest:
            dest.mkdir()
            (dest / "planted.txt").write_bytes(b"PLANTED")
        return real(src, dst)

    monkeypatch.setattr(mod_fs, "rename_new", racing)
    with pytest.raises(ValueError, match="DESTINATION_EXISTS"):
        mod_fs.fs_archive_extract(str(z), str(dest))
    assert sorted(p.name for p in dest.iterdir()) == ["planted.txt"]
    assert (dest / "planted.txt").read_bytes() == b"PLANTED"
    assert _staging_left(workdir) == []


@pytest.mark.parametrize("existing", [False, True])
def test_r2_10_extract_legit_path_works(owner_store, workdir, existing):
    z = _zip(workdir / "ok.zip", {"a.txt": b"A", "sub/b.txt": b"B"})
    dest = workdir / "okdest"
    if existing:
        dest.mkdir()
    res = mod_fs.fs_archive_extract(str(z), str(dest))
    assert res.get("entries") == 2, res
    assert (dest / "a.txt").read_bytes() == b"A" and (dest / "sub" / "b.txt").read_bytes() == b"B"
    assert _staging_left(workdir) == []


def test_r2_10_extract_failure_mid_way_leaves_nothing(owner_store, workdir, monkeypatch):
    z = _zip(workdir / "f.zip", {"a.txt": b"A", "b.txt": b"B"})
    dest = workdir / "faildest"
    calls = {"n": 0}

    def flaky_checkpoint():
        calls["n"] += 1
        if calls["n"] == 2:
            raise Cancelled("OPERATION_CANCELLED:TEST")

    monkeypatch.setattr(mod_fs, "checkpoint", flaky_checkpoint)
    out = mod_fs.fs_archive_extract(str(z), str(dest))  # the gate turns Cancelled into a CANCELLED result
    assert out.get("status") == "CANCELLED", out
    assert calls["n"] == 2
    assert not dest.exists()
    assert _staging_left(workdir) == []


# ======================================================================== 03-R2 TOCTOU / protected descendants
def test_r2_03_move_dir_with_protected_file_refused(owner_store, workdir):
    src = workdir / "mvsrc"
    src.mkdir()
    (src / "ok.txt").write_text("ok", encoding="utf-8")
    (src / ".env").write_text("TOKEN=1", encoding="utf-8")
    dst = workdir / "mvdst"
    with pytest.raises(ValueError, match="MOVE_REFUSED_PROTECTED_OR_LINK"):
        mod_fs.fs_move(str(src), str(dst))
    assert (src / ".env").read_text(encoding="utf-8") == "TOKEN=1" and not dst.exists()


def test_r2_03_move_dir_with_junction_refused(owner_store, workdir):
    import _winapi

    src = workdir / "mvsrcj"
    (src / "sub").mkdir(parents=True)
    outside = workdir / "outside_j"
    outside.mkdir()
    (outside / "x.txt").write_text("x", encoding="utf-8")
    _winapi.CreateJunction(str(outside), str(src / "sub" / "link"))
    dst = workdir / "mvdstj"
    with pytest.raises(ValueError, match="MOVE_REFUSED_PROTECTED_OR_LINK"):
        mod_fs.fs_move(str(src), str(dst))
    assert src.exists() and not dst.exists()


def test_r2_03_move_plain_dir_works(owner_store, workdir):
    src = workdir / "mvplain"
    (src / "sub").mkdir(parents=True)
    (src / "sub" / "a.txt").write_text("a", encoding="utf-8")
    dst = workdir / "mvplain2"
    res = mod_fs.fs_move(str(src), str(dst))
    assert res.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), res
    assert (dst / "sub" / "a.txt").read_text(encoding="utf-8") == "a" and not src.exists()


def test_r2_03_open_verified_detects_swapped_file(workdir):
    f = workdir / "v.txt"
    f.write_text("validated", encoding="utf-8")
    ident = scope_mod.lstat_identity(f)
    with scope_mod.open_verified(f, ident) as fh:  # unchanged: opens
        assert fh.read() == b"validated"
    os.unlink(f)
    f.write_text("swapped in", encoding="utf-8")
    with pytest.raises(ValueError, match="CHANGED_DURING_OPERATION"):
        scope_mod.open_verified(f, ident)


def test_r2_03_fs_copy_swap_after_validation_refused(owner_store, workdir, monkeypatch):
    src = workdir / "cp_src.txt"
    src.write_text("validated", encoding="utf-8")
    dst = workdir / "cp_dst.txt"
    real = mod_fs.copy_file_new

    def swap_then_copy(s, d, **kw):
        os.unlink(s)
        Path(s).write_text("SWAPPED", encoding="utf-8")
        return real(s, d, **kw)

    monkeypatch.setattr(mod_fs, "copy_file_new", swap_then_copy)
    with pytest.raises(ValueError, match="CHANGED_DURING_OPERATION"):
        mod_fs.fs_copy(str(src), str(dst))
    assert not dst.exists()


# ======================================================================== 25-R2 audit chain
@pytest.fixture
def private_audit(monkeypatch, workdir):
    path = (workdir / "audit" / "ext-audit.jsonl").resolve()
    path.parent.mkdir(parents=True)
    monkeypatch.setattr(audit, "audit_file", lambda: path)
    yield path
    audit._CHECKPOINT.pop(str(path), None)


def _fresh_process(path: Path) -> None:
    audit._CHECKPOINT.pop(str(path), None)


def _corrupt_first_record(path: Path) -> None:
    lines = path.read_bytes().splitlines()
    first = json.loads(lines[0])
    first["event"] = "t.forged"
    lines[0] = json.dumps(first, separators=(",", ":")).encode("utf-8")
    path.write_bytes(b"\n".join(lines) + b"\n")


def test_r2_25_early_record_corruption_detected_in_fresh_process(private_audit):
    for i in range(4):
        audit.record(f"t.{i}", "OK", actor="t")
    _corrupt_first_record(private_audit)
    _fresh_process(private_audit)
    size = private_audit.stat().st_size
    with pytest.raises(audit.AuditError, match="AUDIT_CHAIN_CORRUPT"):
        audit.record("t.after", "OK", actor="t")
    assert private_audit.stat().st_size == size
    assert audit.head_ok() is False


def test_r2_25_rotate_corrupt_accepts_early_corruption(private_audit):
    for i in range(3):
        audit.record(f"t.{i}", "OK", actor="t")
    _corrupt_first_record(private_audit)
    _fresh_process(private_audit)
    res = audit.rotate_corrupt(actor="t")
    assert res["rotated_to"] and Path(res["rotated_to"]).is_file()
    audit.record("t.new", "OK", actor="t")
    lines = [json.loads(x) for x in private_audit.read_bytes().splitlines()]
    assert lines[0]["event"] == "audit.rotated" and lines[-1]["event"] == "t.new"
    assert audit.head_ok() is True


def test_r2_25_crash_after_rename_before_rotation_record_completed(private_audit, monkeypatch):
    for i in range(3):
        audit.record(f"t.{i}", "OK", actor="t")
    _corrupt_first_record(private_audit)
    _fresh_process(private_audit)
    real = audit._append_line
    state = {"n": 0}

    def crash_once(path, line):
        if '"audit.rotated"' in line and state["n"] == 0:
            state["n"] += 1
            raise OSError("simulated crash after rename")
        return real(path, line)

    monkeypatch.setattr(audit, "_append_line", crash_once)
    with pytest.raises((OSError, audit.AuditError)):
        audit.rotate_corrupt(actor="t")
    assert state["n"] == 1
    assert not private_audit.exists() or private_audit.stat().st_size == 0
    intent = audit._intent_file(private_audit)
    assert intent.exists()
    monkeypatch.setattr(audit, "_append_line", real)
    _fresh_process(private_audit)
    audit.record("t.after_crash", "OK", actor="t")
    lines = [json.loads(x) for x in private_audit.read_bytes().splitlines()]
    assert lines[0]["event"] == "audit.rotated", lines[0]
    assert lines[-1]["event"] == "t.after_crash"
    assert not intent.exists()
    assert list(private_audit.parent.glob("ext-audit.corrupt-*.jsonl")), "the corrupt log must be kept"
    assert audit.head_ok() is True


def test_r2_25_missing_log_with_genesis_is_corrupt(private_audit):
    audit.record("t.0", "OK", actor="t")
    audit.record("t.1", "OK", actor="t")
    assert audit._genesis_file(private_audit).exists()
    os.unlink(private_audit)
    _fresh_process(private_audit)
    with pytest.raises(audit.AuditError, match="AUDIT_CHAIN_CORRUPT"):
        audit.record("t.2", "OK", actor="t")
    res = audit.rotate_corrupt(actor="t")
    assert res["rotated_to"] is None
    audit.record("t.3", "OK", actor="t")
    assert audit.head_ok() is True


def test_r2_25_new_log_without_genesis_starts_chain(private_audit):
    audit.record("t.first", "OK", actor="t")
    assert audit.head_ok() is True


# ======================================================================== 24-R2 generation high-water mark
def _raw(path: Path) -> dict:
    return json.loads(path.read_bytes())


def _bump(st, n: int = 4) -> None:
    for k in ("wsl", "docker", "flutter", "git")[:n]:
        st.set_module(k, False, actor="tray")


def test_r2_24_reset_owner_corrupt_primary_uses_last_good(owner_store):
    _bump(owner_store)
    lg = _raw(owner_store.last_good)
    owner_store.state_path.write_bytes(b"{ corrupt")
    if owner_store.hwm_path.exists():
        os.unlink(owner_store.hwm_path)  # isolate the last-good contribution
    owner_store.reset_owner("new-owner-passphrase-77", actor="test")
    new = _raw(owner_store.state_path)
    assert new["seq"] > lg["seq"], (new["seq"], lg["seq"])
    assert new["epoch"] > lg["epoch"]


def test_r2_24_hwm_survives_lost_state_and_audit_rotation(owner_store, monkeypatch, workdir):
    _bump(owner_store)
    before = _raw(owner_store.state_path)
    assert owner_store.hwm_path.exists()
    os.unlink(owner_store.state_path)
    os.unlink(owner_store.last_good)
    # audit rotated: the log in use is a fresh, empty chain, no audited control epoch is available any more
    fresh = (workdir / "rotated_audit" / "ext-audit.jsonl").resolve()
    fresh.parent.mkdir()
    monkeypatch.setattr(audit, "audit_file", lambda: fresh)
    assert audit.max_control_epoch() == 0
    owner_store.reset_owner("new-owner-passphrase-77", actor="test")
    new = _raw(owner_store.state_path)
    assert new["seq"] > before["seq"], (new["seq"], before["seq"])
    assert new["epoch"] > before["epoch"]


def _destructive_tool(name: str, ran: list):
    @gated({"terminal"}, risk="destructive", name=name)
    def tool(target: str, approval_id: str | None = None) -> dict:
        ran.append(target)
        return {"done": target}
    return tool


def test_r2_24_approval_works_without_recovery(owner_store):
    ran = []
    tool = _destructive_tool(_uniq("dz"), ran)
    res = tool("x")
    assert res["status"] == "APPROVAL_REQUIRED", res
    grant_approval(res["approval_id"], 900, grantor="test")
    assert tool("x", approval_id=res["approval_id"]) == {"done": "x"} and ran == ["x"]


def test_r2_24_old_approval_refused_after_reset_owner(owner_store):
    ran = []
    tool = _destructive_tool(_uniq("dz"), ran)
    res = tool("x")
    grant_approval(res["approval_id"], 900, grantor="test")
    new_pass = "new-owner-passphrase-77"
    owner_store.reset_owner(new_pass, actor="test")
    owner_store.clear_emergency(actor="owner", passphrase=new_pass)
    owner_store.set_all(True, actor="owner", passphrase=new_pass)
    s = owner_store.read()
    assert s["emergency_stop"] is False and all(s["modules"].values())
    out = tool("x", approval_id=res["approval_id"])
    assert out.get("status") in ("REFUSED", "APPROVAL_REQUIRED"), out
    assert ran == []


# ======================================================================== 27-R2 protected inventory
from pdc_ext import mod_system  # noqa: E402


@pytest.fixture
def kill_spy(monkeypatch):
    terminated = []
    monkeypatch.setattr(mod_system.procs, "creation_time", lambda pid: 111)
    monkeypatch.setattr(mod_system.procs, "image_path", lambda pid: r"C:\apps\worker.exe")
    monkeypatch.setattr(mod_system.procs, "terminate_tree", lambda *a: terminated.append(a) or True)
    return terminated


_ROWS = [{"ProcessId": 8000, "ParentProcessId": 1, "Name": "notepad.exe",
          "ExecutablePath": r"C:\Windows\notepad.exe", "CommandLine": "notepad"}]


@pytest.mark.parametrize("inv", [
    {"procs": _ROWS, "listeners": []},                                         # no listeners_ok at all
    {"procs": _ROWS, "listeners": [], "listeners_ok": False, "listeners_error": "Access denied"},
    {"procs": _ROWS, "listeners": [], "listeners_ok": "true"},                 # not a real boolean true
])
def test_r2_27_listener_enumeration_failure_refuses_kill(owner_store, monkeypatch, kill_spy, inv):
    monkeypatch.setattr(mod_system, "ps_json", lambda *a, **k: inv)
    with pytest.raises(ValueError, match="PROTECTED_INVENTORY_UNAVAILABLE"):
        mod_system.protected_pids()
    res = mod_system.process_kill(999981)
    assert res == {"status": "REFUSED", "code": "PROTECTED_INVENTORY_UNAVAILABLE"}, res
    assert kill_spy == []


def test_r2_27_listeners_ok_empty_is_valid(owner_store, monkeypatch):
    monkeypatch.setattr(mod_system, "ps_json", lambda *a, **k: {"procs": _ROWS, "listeners": [],
                                                                  "listeners_ok": True})
    prot = mod_system.protected_pids()
    assert 8000 not in prot and os.getpid() in prot


def test_r2_27_supervisor_image_with_unreadable_cmdline_protected(owner_store, monkeypatch, kill_spy):
    inv = {"procs": [
        {"ProcessId": 5100, "ParentProcessId": 5000, "Name": "python.exe",
         "ExecutablePath": r"C:\py\python.exe", "CommandLine": None},
        {"ProcessId": 5000, "ParentProcessId": 1, "Name": "explorer.exe",
         "ExecutablePath": r"C:\Windows\explorer.exe", "CommandLine": "explorer"},
        {"ProcessId": 5200, "ParentProcessId": 1, "Name": "pythonw.exe",
         "ExecutablePath": r"C:\py\pythonw.exe", "CommandLine": ""},
        {"ProcessId": 5300, "ParentProcessId": 1, "Name": "python.exe",
         "ExecutablePath": r"C:\py\python.exe", "CommandLine": "python other_script.py"},
        *_ROWS], "listeners": [], "listeners_ok": True}
    monkeypatch.setattr(mod_system, "ps_json", lambda *a, **k: inv)
    prot = mod_system.protected_pids()
    assert {5100, 5000, 5200} <= prot, prot
    assert 5300 not in prot and 8000 not in prot, prot
    res = mod_system.process_kill(5100)
    assert res == {"status": "REFUSED", "code": "PROTECTED_PROCESS"}, res
    assert kill_spy == []


# ======================================================================== 12-R2 device root identity / push target
class _FakeDevice:
    """Minimal device file system for the canonical-path shell script and ``[ -d ]`` checks."""

    def __init__(self, dirs, files=(), links=None):
        self.dirs = set(dirs)
        self.files = set(files)
        self.links = dict(links or {})
        self.pushed: list[list[str]] = []

    def _exists(self, p):
        return p in self.dirs or p in self.files or p in self.links

    def canon(self, p):
        for src, dst in sorted(self.links.items(), key=lambda kv: -len(kv[0])):
            if p == src or p.startswith(src + "/"):
                return dst + p[len(src):]
        return p

    def sh(self, serial, cmd, timeout=30):
        if cmd.startswith("rp()"):
            m = re.search(r"r=\$\(rp (.+?)\) && p=(.+?) && while", cmd)
            root, path = shlex.split(m.group(1))[0], shlex.split(m.group(2))[0]
            p = path
            while not self._exists(p):
                p = p.rsplit("/", 1)[0] or "/"
                if p == "/":
                    break
            return f"R={self.canon(root)}\nP={p}\nC={self.canon(p)}\n"
        if cmd.startswith("if [ -d "):
            path = shlex.split(cmd)[3]
            return "PDC_DIR\n" if self.canon(path) in self.dirs or path in self.dirs else "PDC_NOTDIR\n"
        raise AssertionError(f"unexpected shell command: {cmd}")

    def adb(self, args, serial=None, timeout=30, **kw):
        if args[0] == "shell" and args[1].startswith("mkdir -p "):
            path = shlex.split(args[1])[2]
            while path and path != "/":
                self.dirs.add(path)
                path = path.rsplit("/", 1)[0]
        elif args[0] == "push":
            self.pushed.append(list(args))
        else:
            raise AssertionError(f"unexpected adb call: {args}")
        return {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False}


ROOT = "/storage/emulated/0/Download/pdc_test"


@pytest.fixture
def device(monkeypatch):
    dev = _FakeDevice(dirs={"/storage", "/storage/emulated", "/storage/emulated/0",
                            "/storage/emulated/0/Download", ROOT})
    monkeypatch.setattr(mod_android, "_sh", dev.sh)
    monkeypatch.setattr(mod_android, "_adb", dev.adb)
    monkeypatch.setattr(mod_android, "list_devices", lambda: [_dev()])
    return dev


def test_r2_12_default_root_is_canonical(owner_store):
    roots = owner_store.read()["scopes"]["android_device_dirs"]
    assert not any(r == "/sdcard" or r.startswith("/sdcard/") for r in roots), roots


def test_r2_12_redirected_configured_root_refused(owner_store, device):
    device.links[ROOT] = "/data/local/tmp/elsewhere"  # the configured root itself became a link
    with pytest.raises(ValueError, match="DEVICE_ROOT_REDIRECTED"):
        mod_android._device_canonical("SER1", f"{ROOT}/a.txt")


def test_r2_12_sdcard_link_root_refused(owner_store, device):
    owner_store.set_scope("android_device_dirs", ["/sdcard/Download/pdc_test"], actor="owner",
                          passphrase=PASSPHRASE)
    device.links["/sdcard"] = "/storage/emulated/0"
    with pytest.raises(ValueError, match="DEVICE_ROOT_REDIRECTED"):
        mod_android._device_canonical("SER1", "/sdcard/Download/pdc_test/a.txt")


def test_r2_12_canonical_root_accepted(owner_store, device):
    assert mod_android._device_canonical("SER1", f"{ROOT}/a.txt") == f"{ROOT}/a.txt"


def test_r2_12_push_into_existing_directory_targets_dir_basename(owner_store, device, workdir):
    device.dirs.add(f"{ROOT}/sub")
    f = workdir / "payload.bin"
    f.write_bytes(b"x")
    res = mod_android.adb_push(str(f), f"{ROOT}/sub")
    assert res.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), res
    assert res["canonical_remote_path"] == f"{ROOT}/sub/payload.bin", res
    assert device.pushed and device.pushed[-1][-1] == f"{ROOT}/sub/payload.bin", device.pushed


def test_r2_12_push_into_linked_directory_refused(owner_store, device, workdir):
    device.dirs.add(f"{ROOT}/sub")
    device.links[f"{ROOT}/sub"] = "/data/system"  # the directory is a link out of the scope
    f = workdir / "payload.bin"
    f.write_bytes(b"x")
    with pytest.raises(ValueError, match="DEVICE_PATH_LINK_REFUSED"):
        mod_android.adb_push(str(f), f"{ROOT}/sub")
    assert device.pushed == []


def test_r2_12_push_effective_target_is_directory_refused(owner_store, device, workdir):
    device.dirs.update({f"{ROOT}/sub", f"{ROOT}/sub/payload.bin"})
    f = workdir / "payload.bin"
    f.write_bytes(b"x")
    with pytest.raises(ValueError, match="DEVICE_DESTINATION_IS_DIRECTORY"):
        mod_android.adb_push(str(f), f"{ROOT}/sub")
    assert device.pushed == []


def test_r2_12_push_to_new_file_path(owner_store, device, workdir):
    f = workdir / "payload.bin"
    f.write_bytes(b"x")
    res = mod_android.adb_push(str(f), f"{ROOT}/new/name.bin")
    assert res["canonical_remote_path"] == f"{ROOT}/new/name.bin", res
    assert device.pushed[-1][-1] == f"{ROOT}/new/name.bin"
