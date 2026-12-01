"""GPT-PM round 3 (request 9d2e4a7b on a332b66, findings 02..27-R3): negative evidence for the fixes.

Written from the findings text (.harness/gptpm_round3.md), not from the implementation. Each test names the
scenario the finding describes and asserts it no longer succeeds, plus the legitimate path that must keep working.
Processes, ssh/scp and docker are faked with monkeypatch except where a test says "real" (a harmless python child
started and killed by the test itself; the docker CLI only prints the effective configuration of a throw-away
compose file). State lives in the conftest temp roots only; no host, port, phone or live extension is touched.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from pdc_ext import audit, classify as cls, gate as gate_mod, proc, scope as scope_mod, state_root
from pdc_ext import mod_dev, mod_fs, mod_net, mod_system, mod_terminal
from pdc_ext.gate import GATE, Cancelled, Op, current_op, gated
from pdc_ext.modules import with_parents

from dc_v2.winops import process_tools as pt
from dc_v2.winops import procs
from dc_v2.winops.common import grant_approval, state_subdir

from tests_ext.conftest import PASSPHRASE, audit_lines
from tests_ext.test_ext15_gptpm_round1 import _hook_after_admit  # noqa: F401
from tests_ext.test_ext16_gptpm_round2 import _flutter_project, ssh_env  # noqa: F401  (fixture)


def _uniq(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


def _recent_for(tool: str) -> dict | None:
    with GATE.lock:
        for r in GATE.recent:
            if r["tool"] == tool:
                return r
    return None


def _drop_ops(*ops) -> None:
    with GATE.lock:
        for op in ops:
            GATE.ops.pop(op.id, None)


def _alive(pid: int) -> bool:
    return procs.is_alive(pid)


def _spawn_sleeper() -> subprocess.Popen:
    """A harmless child started (and always killed) by the test itself."""
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=subprocess.CREATE_NO_WINDOW)


def _wait_until(pred, timeout: float = 10.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.05)
    return pred()


# ======================================================================== 25-R3 audit: in-place edit, live process
@pytest.fixture
def private_audit(monkeypatch, workdir):
    path = (workdir / "audit" / "ext-audit.jsonl").resolve()
    path.parent.mkdir(parents=True)
    monkeypatch.setattr(audit, "audit_file", lambda: path)
    yield path
    audit._CHECKPOINT.pop(str(path), None)
    audit._LAST_STAT.pop(str(path), None)


def _same_size_edit(path: Path, old: bytes, new: bytes) -> None:
    assert len(old) == len(new)
    data = path.read_bytes()
    assert old in data, "fixture: the record to edit is missing"
    size = len(data)
    path.write_bytes(data.replace(old, new, 1))
    assert path.stat().st_size == size


def _count_scans(monkeypatch) -> list[int]:
    offsets: list[int] = []
    real = audit._scan

    def spy(path, offset, prev, last_start):
        offsets.append(offset)
        return real(path, offset, prev, last_start)

    monkeypatch.setattr(audit, "_scan", spy)
    return offsets


def test_r3_25_in_place_same_size_edit_detected_with_checkpoint_established(private_audit):
    for i in range(5):
        audit.record(f"t.{i}", "OK", actor="t")
    assert audit.head_ok() is True
    assert str(private_audit) in audit._CHECKPOINT, "fixture: the in-memory checkpoint must stay established"
    time.sleep(0.05)  # the edit must not land inside the clock tick of the last append
    _same_size_edit(private_audit, b't.0"', b't.X"')  # an EARLIER record, size and file identity unchanged
    assert str(private_audit) in audit._CHECKPOINT  # nothing was cleared by the test
    size = private_audit.stat().st_size
    assert audit.head_ok() is False
    with pytest.raises(audit.AuditError, match="AUDIT_CHAIN_CORRUPT"):
        audit.record("t.after", "OK", actor="t")
    assert private_audit.stat().st_size == size, "a record was appended to a corrupted chain"


def test_r3_25_in_place_edit_detected_by_gate_admission(owner_store, private_audit):
    called = []

    @gated({"terminal"}, name=_uniq("auditedit"))
    def tool() -> dict:
        called.append(1)
        return {"ran": True}

    for i in range(4):
        audit.record(f"t.{i}", "OK", actor="t")
    assert tool() == {"ran": True}  # the legitimate path still runs on the private (valid) chain
    called.clear()
    time.sleep(0.05)
    _same_size_edit(private_audit, b't.1"', b't.Y"')
    res = tool()
    assert res.get("status") == "REFUSED" and "AUDIT" in res.get("code", ""), res
    assert called == []


def test_r3_25_own_appends_stay_incremental(private_audit, monkeypatch):
    for i in range(6):
        audit.record(f"t.{i}", "OK", actor="t")
    offsets = _count_scans(monkeypatch)
    audit.record("t.next", "OK", actor="t")
    audit.record("t.next2", "OK", actor="t")
    assert audit.head_ok() is True
    assert offsets and all(o > 0 for o in offsets), f"the process re-verified from byte 0 on its own appends: {offsets}"


def test_r3_25_valid_foreign_append_accepted_after_full_reverify(private_audit, monkeypatch):
    for i in range(3):
        audit.record(f"t.{i}", "OK", actor="t")
    lines = private_audit.read_bytes().splitlines()
    entry = {"ts": "2026-01-01T00:00:00.000+00:00", "event": "t.foreign", "status": "OK", "actor": "other-process",
             "prev": hashlib.sha256(lines[-1].strip()).hexdigest()}
    foreign_line = audit._serialize(entry, {})
    time.sleep(0.05)
    with private_audit.open("ab") as fh:  # another process appends a correctly chained record
        fh.write(foreign_line.encode("utf-8") if isinstance(foreign_line, str) else foreign_line)
        if not foreign_line.endswith("\n" if isinstance(foreign_line, str) else b"\n"):
            fh.write(b"\n")
    offsets = _count_scans(monkeypatch)
    assert audit.head_ok() is True, "a valid foreign append must be accepted"
    assert offsets and offsets[0] == 0, f"a foreign change must be re-verified from byte 0: {offsets}"
    offsets.clear()
    audit.record("t.after_foreign", "OK", actor="t")
    assert audit.head_ok() is True
    assert all(o > 0 for o in offsets), f"after the full re-verify the process is incremental again: {offsets}"
    events = [json.loads(x)["event"] for x in private_audit.read_bytes().splitlines()]
    assert events[-2:] == ["t.foreign", "t.after_foreign"]


def test_r3_25_foreign_append_with_broken_link_refused(private_audit):
    for i in range(3):
        audit.record(f"t.{i}", "OK", actor="t")
    entry = {"ts": "2026-01-01T00:00:00.000+00:00", "event": "t.forged", "status": "OK", "actor": "x",
             "prev": "0" * 64}
    line = audit._serialize(entry, {})
    time.sleep(0.05)
    with private_audit.open("ab") as fh:
        fh.write((line if isinstance(line, bytes) else line.encode("utf-8")).rstrip(b"\n") + b"\n")
    assert audit.head_ok() is False
    with pytest.raises(audit.AuditError, match="AUDIT_CHAIN_CORRUPT"):
        audit.record("t.after", "OK", actor="t")


# ======================================================================== 18-R3 background op: tree must be gone
def _meta(**kw) -> dict:
    base = {"id": "prc-" + uuid.uuid4().hex[:12], "state": "exited", "exit_code": 0, "pid": 999950, "created": 5,
            "job_name": None, "orphans": []}  # PM-S1-17-R4: a full record (dead identity, no Job)
    base.update(kw)
    return base


def _managed(**kw) -> SimpleNamespace:
    return SimpleNamespace(meta=_meta(**kw))


class _FakeJob:
    def __init__(self, members, query_ok=True):
        self._members, self.query_ok, self.closed = list(members), query_ok, False

    def pids(self):
        return list(self._members)

    def close(self):
        self.closed = True


def test_r3_18_stop_incomplete_with_terminal_state_is_not_done():
    with pytest.raises(gate_mod.TreeUnverified, match="STOP_INCOMPLETE"):
        mod_terminal._background_done(_managed(state="stopped", stop_incomplete="MEMBERS_STILL_ALIVE"))


def test_r3_18_root_alive_with_terminal_state_is_not_done():
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        assert created
        with pytest.raises(gate_mod.TreeUnverified, match="ROOT_STILL_ALIVE"):
            mod_terminal._background_done(_managed(state="exited", pid=child.pid, created=created))
    finally:
        child.kill()
        child.wait(10)


def test_r3_18_orphan_alive_with_terminal_state_is_not_done():
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        meta_orphans = [{"pid": child.pid, "created": created}]
        with pytest.raises(gate_mod.TreeUnverified, match="ORPHAN_ALIVE"):
            mod_terminal._background_done(_managed(state="exited_unknown", orphans=meta_orphans))
        # the same record with the orphan's identity no longer matching (pid reused / gone) is clean
        done, _ = mod_terminal._background_done(
            _managed(state="exited", orphans=[{"pid": child.pid, "created": created + 1}]))
        assert done is True
    finally:
        child.kill()
        child.wait(10)


def test_r3_18_job_with_members_or_unreachable_is_not_done(monkeypatch):
    job = _FakeJob([424242])
    monkeypatch.setattr(pt, "_open_owned_job", lambda meta: job)
    with pytest.raises(gate_mod.TreeUnverified, match="JOB_MEMBERS_ALIVE"):
        mod_terminal._background_done(_managed(job_name="pdc-test-job"))
    assert job.closed is True
    monkeypatch.setattr(pt, "_open_owned_job", lambda meta: None)  # unreachable and never marked clean
    with pytest.raises(gate_mod.TreeUnverified, match="JOB_UNREACHABLE"):
        mod_terminal._background_done(_managed(job_name="pdc-test-job"))
    monkeypatch.setattr(pt, "_open_owned_job", lambda meta: _FakeJob([], query_ok=False))  # cannot be queried
    with pytest.raises(gate_mod.TreeUnverified, match="JOB_MEMBERS_ALIVE"):
        mod_terminal._background_done(_managed(job_name="pdc-test-job"))


@pytest.mark.parametrize("state,exit_code,expected", [("exited", 0, "OK"), ("exited", 3, "FAILED"),
                                                      ("stopped", None, "STOPPED")])
def test_r3_18_verified_clean_terminal_state_finishes_normally(owner_store, monkeypatch, state, exit_code, expected):
    monkeypatch.setattr(pt, "_open_owned_job", lambda meta: _FakeJob([]))  # empty, queryable Job
    managed = _managed(state=state, exit_code=exit_code, job_name="pdc-test-job")
    box = {}

    @gated({"terminal"}, name=_uniq("bgclean"))
    def tool() -> dict:
        box["job"] = GATE.adopt_background(current_op(), "bg", lambda: {"status": "ALREADY_EXITED"},
                                           lambda: mod_terminal._background_done(managed))
        return {"started": True}

    tool()
    GATE.sweep()
    with GATE.lock:
        assert box["job"].id not in GATE.ops
    assert _recent_for(box["job"].tool)["result"] == expected


def _bg_with(cancel_cb, done_check, box):
    @gated({"terminal"}, name=_uniq("bg3"))
    def tool() -> dict:
        box["job"] = GATE.adopt_background(current_op(), "bg", cancel_cb, done_check)
        return {"started": True}
    tool()
    return box["job"]


def test_r3_18_unverified_tree_keeps_op_registered_and_cancel_retried_to_failed_final(owner_store):
    managed = _managed(state="exited", stop_incomplete="MEMBERS_STILL_ALIVE")
    attempts = []
    box = {}
    job = _bg_with(lambda: attempts.append(1) or {"status": "STOP_INCOMPLETE"},
                   lambda: mod_terminal._background_done(managed), box)
    try:
        seen_registered = []
        for _ in range(12):
            GATE.sweep()
            with GATE.lock:
                seen_registered.append(job.id in GATE.ops)
            if job.cancel_state == gate_mod.CANCEL_FAILED_FINAL and not seen_registered[-1]:
                break
        first_gone = seen_registered.index(False) if False in seen_registered else None
        assert first_gone is not None, "the op was never finished"
        assert all(seen_registered[:first_gone]) and first_gone >= 5, (
            f"op dropped after {first_gone} sweeps, before the cancel was retried to FAILED_FINAL", seen_registered)
        assert len(attempts) == gate_mod.CANCEL_MAX_ATTEMPTS, attempts
        assert job.cancel_state == gate_mod.CANCEL_FAILED_FINAL
        assert job.cancelled is True
        assert _recent_for(job.tool)["result"] == "FAILED"
        assert GATE.watcher_errors >= 1
    finally:
        _drop_ops(job)


def test_r3_18_unverified_tree_that_becomes_verified_is_cancelled_not_ok(owner_store):
    managed = _managed(state="exited", stop_incomplete="MEMBERS_STILL_ALIVE")
    box = {}

    def stop():
        managed.meta.pop("stop_incomplete", None)  # the retried stop succeeded and verified the tree
        return {"status": "STOPPED"}

    job = _bg_with(stop, lambda: mod_terminal._background_done(managed), box)
    try:
        GATE.sweep()  # TreeUnverified -> cancel -> CONFIRMED
        assert job.cancel_state == gate_mod.CANCEL_CONFIRMED
        GATE.sweep()  # now verifiably gone -> finished
        with GATE.lock:
            assert job.id not in GATE.ops
        assert _recent_for(job.tool)["result"] == "CANCELLED"
    finally:
        _drop_ops(job)


@pytest.mark.parametrize("state", [gate_mod.CANCEL_REQUESTED, gate_mod.CANCEL_PENDING, gate_mod.CANCEL_FAILED])
def test_r3_18_sweep_never_drops_done_op_with_unsettled_cancel(owner_store, state):
    box = {}
    job = _bg_with(lambda: None, lambda: (True, {"exit_code": 0}), box)  # callback: no verified stop result
    try:
        job._event.set()  # latch set, cancellation unsettled
        job.reason = "TEST"
        job.cancel_state = state
        for _ in range(2):
            GATE.sweep()
            with GATE.lock:
                assert job.id in GATE.ops, f"a done op with cancel_state {job.cancel_state} was dropped"
        assert _recent_for(job.tool) is None
    finally:
        _drop_ops(job)


def test_r3_18_done_op_finishes_once_cancel_settles(owner_store):
    box, state = {}, {"ok": False}
    job = _bg_with(lambda: {"status": "STOPPED"} if state["ok"] else None, lambda: (True, {"exit_code": 0}), box)
    try:
        job._event.set()
        job.reason = "TEST"
        job.cancel_state = gate_mod.CANCEL_FAILED
        GATE.sweep()
        with GATE.lock:
            assert job.id in GATE.ops
        state["ok"] = True
        GATE.sweep()  # retry confirms
        assert job.cancel_state == gate_mod.CANCEL_CONFIRMED
        GATE.sweep()
        with GATE.lock:
            assert job.id not in GATE.ops
    finally:
        _drop_ops(job)


# ======================================================================== 02-R3 terminal git is not routine
GIT = cls.trusted_tool("git")
needs_git = pytest.mark.skipif(not GIT, reason="pinned git.exe not present")


@pytest.mark.parametrize("sub", [["status"], ["status", "--short"], ["log", "-1"], ["diff"], ["show", "HEAD"]])
@pytest.mark.parametrize("exe", ["git", "pinned"])
def test_r3_02_terminal_git_read_is_unmediated(owner_store, workdir, sub, exe):
    if exe == "pinned" and not GIT:
        pytest.skip("pinned git.exe not present")
    argv = [GIT if exe == "pinned" else "git"] + sub
    mods, risk = mod_terminal._classify({"shell": "exec", "argv": argv, "cwd": str(workdir)})
    assert risk == "unmediated", (argv, mods, risk)


@needs_git
def test_r3_02_terminal_git_status_needs_approval_and_does_not_run(owner_store, workdir):
    res = mod_terminal.command_execute(shell="exec", argv=[GIT, "status"], cwd=str(workdir), timeout_s=10)
    assert res["status"] == "APPROVAL_REQUIRED" and res["approval_id"].startswith("req-"), res
    res2 = mod_terminal.command_execute(shell="exec", argv=[GIT, "log", "-1"], cwd=str(workdir), timeout_s=10)
    assert res2["status"] == "APPROVAL_REQUIRED", res2


def test_r3_02_other_catalog_command_stays_routine(owner_store, workdir):
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "whoami.exe"
    if not system32.is_file():
        pytest.skip("whoami.exe not present")
    mods, risk = mod_terminal._classify({"shell": "exec", "argv": [str(system32)], "cwd": str(workdir)})
    assert risk == "routine", (mods, risk)
    res = mod_terminal.command_execute(shell="exec", argv=[str(system32)], cwd=str(workdir), timeout_s=20)
    assert res.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), res
    assert res["exit_code"] == 0 and res["stdout"].strip()


@needs_git
def test_r3_02_dedicated_git_tools_still_work(owner_store, workdir):
    repo = workdir / "gitrepo"
    repo.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

    def git(*a):
        return subprocess.run([GIT, *a], cwd=str(repo), env=env, capture_output=True, text=True, timeout=60)

    assert git("init", "-q").returncode == 0
    git("config", "user.name", "t")
    git("config", "user.email", "t@example.invalid")
    (repo / "a.txt").write_text("a", encoding="utf-8")
    git("add", "-A")
    assert git("commit", "-q", "-m", "first commit").returncode == 0
    (repo / "b.txt").write_text("b", encoding="utf-8")
    st = mod_dev.project_git_status(str(repo))
    assert st.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), st
    assert st["exit_code"] == 0 and "b.txt" in st["stdout"], st
    lg = mod_dev.project_git_log(str(repo), limit=5)
    assert lg["exit_code"] == 0 and "first commit" in lg["stdout"], lg


# ======================================================================== 07-R3 compose: no named volume / network
def _svc(**extra) -> dict:
    return {"name": "proj", "services": {"web": {"image": "nginx", **extra}}}


def test_r3_07_service_named_volume_refused(owner_store):
    cfg = _svc(volumes=[{"type": "volume", "source": "data", "target": "/d", "volume": {}}])
    bad = mod_dev.compose_config_problems(cfg)
    assert any("NAMED_VOLUME" in b and "data" in b for b in bad), bad


@pytest.mark.parametrize("vol", [{}, None, {"name": "shared-existing"}, {"external": True, "name": "x"},
                                 {"driver": "local"}])
def test_r3_07_top_level_volume_refused_whatever_its_shape(owner_store, vol):
    cfg = {**_svc(), "volumes": {"v1": vol}}
    bad = mod_dev.compose_config_problems(cfg)
    assert any("volume:v1" in b and "NAMED_VOLUME" in b for b in bad), bad


@pytest.mark.parametrize("net", [{}, {"name": "other-existing"}, {"external": True, "name": "x"},
                                 {"driver": "overlay"}])
def test_r3_07_custom_top_level_network_refused(owner_store, net):
    cfg = {**_svc(), "networks": {"backend": net}}
    bad = mod_dev.compose_config_problems(cfg)
    assert any("backend" in b and "NAMED_NETWORK" in b for b in bad), bad


@pytest.mark.parametrize("nets", [{"backend": None}, ["backend"], {"default": None, "backend": {"aliases": ["x"]}}])
def test_r3_07_service_reference_to_non_default_network_refused(owner_store, nets):
    cfg = _svc(networks=nets)
    bad = mod_dev.compose_config_problems(cfg)
    assert any("NAMED_NETWORK" in b and "backend" in b for b in bad), bad


@pytest.mark.parametrize("default", [{"name": "other_default"}, {"driver": "macvlan"}, {"external": True},
                                     {"ipam": {"config": [{"subnet": "10.0.0.0/8"}]}}, {"driver_opts": {"a": "b"}}])
def test_r3_07_default_network_that_is_not_the_implicit_one_refused(owner_store, default):
    cfg = {**_svc(), "networks": {"default": default}}
    bad = mod_dev.compose_config_problems(cfg)
    assert any("network:default" in b for b in bad), bad


def test_r3_07_implicit_shape_as_compose_emits_it_accepted(owner_store, workdir):
    src = workdir / "bindok"
    src.mkdir()
    cfg = {"name": "proj", "networks": {"default": {"name": "proj_default", "ipam": {}}},
           "services": {"web": {"image": "nginx", "networks": {"default": None},
                                "volumes": [{"type": "volume", "target": "/data", "volume": {}},
                                            {"type": "bind", "source": str(src), "target": "/w",
                                             "read_only": True, "bind": {}}]}}}
    assert mod_dev.compose_config_problems(cfg) == []


DOCKER = cls.trusted_tool("docker")


def _real_compose_config(folder: Path, text: str) -> dict:
    (folder / "docker-compose.yml").write_text(text, encoding="utf-8")
    res = subprocess.run([DOCKER, "compose", "config", "--format", "json"], cwd=str(folder), capture_output=True,
                         text=True, timeout=60)
    if res.returncode != 0:
        pytest.skip(f"docker compose config unavailable: {res.stderr.strip()[:120]}")
    return json.loads(res.stdout)


@pytest.mark.skipif(not DOCKER, reason="pinned docker.exe not present")
def test_r3_07_real_docker_shape_accepts_anonymous_volume_and_scoped_bind(owner_store, workdir):
    folder = workdir / "realcompose"
    (folder / "src").mkdir(parents=True)
    cfg = _real_compose_config(folder, "services:\n  web:\n    image: nginx\n    volumes:\n      - /data\n"
                                       "      - ./src:/w:ro\n")
    assert cfg["networks"]["default"]["name"].endswith("_default")  # the shape the validator must accept
    assert mod_dev.compose_config_problems(cfg) == [], cfg


@pytest.mark.skipif(not DOCKER, reason="pinned docker.exe not present")
def test_r3_07_real_docker_named_volume_and_custom_network_refused(owner_store, workdir):
    folder = workdir / "realcompose2"
    folder.mkdir()
    cfg = _real_compose_config(folder, "services:\n  web:\n    image: nginx\n    volumes:\n      - data:/d\n"
                                       "    networks: [backend]\nvolumes:\n  data:\nnetworks:\n  backend:\n")
    bad = mod_dev.compose_config_problems(cfg)
    assert any("NAMED_VOLUME" in b for b in bad) and any("NAMED_NETWORK" in b for b in bad), (bad, cfg)


# ======================================================================== 08-R3 project execution exclusion
class _FlutterGate:
    """Fake ``flutter`` that blocks until released, so the project is 'running project code'."""

    def __init__(self, monkeypatch):
        self.entered, self.release, self.calls = threading.Event(), threading.Event(), []
        self.block = True
        monkeypatch.setattr(mod_dev, "_flutter", self._run)

    def _run(self, *a, **k):
        self.calls.append(a)
        self.entered.set()
        if self.block:
            assert self.release.wait(30), "test never released the fake flutter"
        return {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False}


def _approved_id(fn, *args, **kw) -> str:
    res = fn(*args, **kw)
    assert res["status"] == "APPROVAL_REQUIRED", res
    grant_approval(res["approval_id"], 900, grantor="test")
    return res["approval_id"]


def _run_in_thread(fn, *args, **kw):
    box = {}

    def go():
        try:
            box["res"] = fn(*args, **kw)
        except BaseException as exc:  # noqa: BLE001
            box["exc"] = exc

    t = threading.Thread(target=go, daemon=True)
    t.start()
    return t, box


def _refused_busy(call) -> bool:
    """True when ``call`` was refused because the project is busy (raised, or a REFUSED answer)."""
    try:
        res = call()
    except PermissionError as exc:
        return "PROJECT_BUSY" in str(exc)
    except ValueError as exc:
        return "PROJECT_BUSY" in str(exc)
    if not isinstance(res, dict):
        return False
    text = json.dumps(res)
    return res.get("status") in ("REFUSED", "CANCELLED") and (
        "PROJECT_BUSY" in text or "CLASSIFY_FAILED:PermissionError" in text)


@pytest.fixture
def busy_project(owner_store, workdir, monkeypatch):
    p = _flutter_project(workdir, "busyproj")
    fl = _FlutterGate(monkeypatch)
    aid = _approved_id(mod_dev.flutter_test, str(p), target="test/a_test.dart")
    t, box = _run_in_thread(mod_dev.flutter_test, str(p), target="test/a_test.dart", approval_id=aid)
    assert fl.entered.wait(20), ("the project-code run never started", box)
    yield SimpleNamespace(path=p, flutter=fl, thread=t, box=box)
    fl.release.set()
    t.join(30)


def _release(bp) -> None:
    bp.flutter.release.set()
    bp.thread.join(30)
    assert not bp.thread.is_alive()
    assert bp.box.get("res", {}).get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), bp.box


def test_r3_08_write_text_file_into_running_project_refused_then_works(busy_project):
    target = busy_project.path / "lib_new.txt"
    assert _refused_busy(lambda: mod_fs.write_text_file(str(target), "x"))
    assert not target.exists()
    _release(busy_project)
    res = mod_fs.write_text_file(str(target), "x")
    assert res.get("status") not in ("REFUSED", "CANCELLED") and target.read_text(encoding="utf-8") == "x", res


def test_r3_08_move_into_running_project_refused_then_works(busy_project, workdir):
    src = workdir / "outside_src.txt"
    src.write_text("moved", encoding="utf-8")
    dst = busy_project.path / "moved.txt"
    assert _refused_busy(lambda: mod_fs.fs_move(str(src), str(dst)))
    assert src.exists() and not dst.exists()
    _release(busy_project)
    res = mod_fs.fs_move(str(src), str(dst))
    assert res.get("status") not in ("REFUSED", "CANCELLED") and dst.read_text(encoding="utf-8") == "moved", res


def test_r3_08_move_out_of_running_project_refused(busy_project, workdir):
    inside = busy_project.path / "test" / "a_test.dart"
    out = workdir / "stolen.dart"
    assert _refused_busy(lambda: mod_fs.fs_move(str(inside), str(out)))
    assert inside.exists() and not out.exists()
    _release(busy_project)


def test_r3_08_delete_inside_running_project_refused(busy_project):
    victim = busy_project.path / "test" / "a_test.dart"

    def call():
        res = mod_fs.fs_delete(str(victim))
        if res.get("status") == "APPROVAL_REQUIRED":
            grant_approval(res["approval_id"], 900, grantor="test")
            res = mod_fs.fs_delete(str(victim), approval_id=res["approval_id"])
        return res

    assert _refused_busy(call)
    assert victim.exists(), "a file of the running project was deleted"
    _release(busy_project)


def test_r3_08_zip_extract_into_running_project_refused_then_works(busy_project, workdir):
    z = workdir / "in.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("payload.txt", b"zip-bytes")
    dest = busy_project.path / "unzipped"
    assert _refused_busy(lambda: mod_fs.fs_archive_extract(str(z), str(dest)))
    assert not dest.exists()
    _release(busy_project)
    res = mod_fs.fs_archive_extract(str(z), str(dest))
    assert res.get("status") not in ("REFUSED", "CANCELLED"), res
    assert (dest / "payload.txt").read_bytes() == b"zip-bytes"


def test_r3_08_ssh_download_publish_into_running_project_refused(busy_project, ssh_env):
    ssh_env["on_scp"] = lambda argv: Path(argv[-1]).write_bytes(b"REMOTE")
    dest = busy_project.path / "downloaded.bin"
    assert _refused_busy(lambda: mod_net.ssh_download("box", "/r/file.bin", str(dest)))
    assert not dest.exists()
    assert not [p for p in busy_project.path.iterdir() if p.name.endswith(".pdc-tmp")]
    _release(busy_project)
    out = mod_net.ssh_download("box", "/r/file.bin", str(dest))
    assert out.get("status") not in ("REFUSED", "CANCELLED"), out
    assert dest.read_bytes() == b"REMOTE"


def test_r3_08_other_write_paths_into_running_project_refused(busy_project, workdir):
    src = workdir / "cp_from.txt"
    src.write_text("copy me", encoding="utf-8")
    assert _refused_busy(lambda: mod_fs.create_directory(str(busy_project.path / "newdir")))
    assert not (busy_project.path / "newdir").exists()
    assert _refused_busy(lambda: mod_fs.fs_copy(str(src), str(busy_project.path / "copied.txt")))
    assert not (busy_project.path / "copied.txt").exists()
    _release(busy_project)
    res = mod_fs.create_directory(str(busy_project.path / "newdir"))
    assert res.get("status") not in ("REFUSED", "CANCELLED") and (busy_project.path / "newdir").is_dir(), res


def test_r3_08_binary_upload_finish_into_running_project_refused(owner_store, workdir, monkeypatch):
    import base64

    p = _flutter_project(workdir, "binproj")
    data = b"binary-payload"
    dest = p / "bin.png"
    begun = mod_fs.binary_upload_begin(str(dest), len(data), hashlib.sha256(data).hexdigest())
    assert begun.get("status") != "REFUSED", begun
    up = begun["upload_id"]
    sent = mod_fs.binary_upload_chunk(up, 0, base64.b64encode(data).decode())
    assert sent.get("status") != "REFUSED", sent
    fl = _FlutterGate(monkeypatch)
    aid = _approved_id(mod_dev.flutter_test, str(p), target="test/a_test.dart")
    t, box = _run_in_thread(mod_dev.flutter_test, str(p), target="test/a_test.dart", approval_id=aid)
    assert fl.entered.wait(20)
    try:
        assert _refused_busy(lambda: mod_fs.binary_upload_finish(up))
        assert not dest.exists()
    finally:
        fl.release.set()
        t.join(30)
    res = mod_fs.binary_upload_finish(up)
    assert res.get("status") not in ("REFUSED", "CANCELLED") and dest.read_bytes() == data, res


def test_r3_08_other_project_and_reads_are_not_blocked(busy_project, workdir):
    other = workdir / "otherdir"
    other.mkdir()
    res = mod_fs.write_text_file(str(other / "ok.txt"), "fine")
    assert res.get("status") not in ("REFUSED", "CANCELLED"), res
    read = mod_fs.read_text_file(str(busy_project.path / "pubspec.yaml"))
    assert read.get("status") not in ("REFUSED", "CANCELLED"), read
    _release(busy_project)


def test_r3_08_guard_is_reentrant_and_released(workdir):
    p = workdir / "reproj"
    p.mkdir()
    with scope_mod.exec_guard(p):
        with scope_mod.exec_guard(p):
            with pytest.raises(PermissionError, match="PROJECT_BUSY"):
                scope_mod._busy_check(p / "x.txt")
        with pytest.raises(PermissionError, match="PROJECT_BUSY"):  # still held after the inner exit
            scope_mod._busy_check(p / "x.txt")
    scope_mod._busy_check(p / "x.txt")  # released: no error
    assert not scope_mod._BUSY


def test_r3_08_guard_other_thread_waits_then_refuses_and_ancestor_is_busy(workdir):
    p = workdir / "waitproj"
    p.mkdir()
    out = {}

    def other():
        t0 = time.monotonic()
        try:
            with scope_mod.exec_guard(p, timeout=0.3):
                out["entered"] = True
        except PermissionError as exc:
            out["err"] = str(exc)
        out["dt"] = time.monotonic() - t0

    with scope_mod.exec_guard(p):
        with pytest.raises(PermissionError, match="PROJECT_BUSY"):  # moving/deleting a parent folder is busy too
            scope_mod._busy_check(workdir)
        th = threading.Thread(target=other)
        th.start()
        th.join(10)
    assert out.get("err") == "PROJECT_BUSY" and "entered" not in out and 0.25 <= out["dt"] < 5, out
    with scope_mod.exec_guard(p):  # free again after the owner thread left
        pass


def test_r3_08_guard_taken_before_manifest_verification(owner_store, workdir, monkeypatch):
    p = _flutter_project(workdir, "orderproj")
    fl = _FlutterGate(monkeypatch)
    fl.block = False
    seen = {}

    def spy(path):
        try:
            scope_mod._busy_check(path / "probe.txt")
            seen["busy"] = False
        except PermissionError:
            seen["busy"] = True
        # another thread must not get a write window between the manifest check and the run
        r = {}
        t = threading.Thread(target=lambda: r.setdefault("v", _refused_busy(
            lambda: mod_fs.write_text_file(str(path / "sneak.txt"), "x"))))
        t.start()
        t.join(10)
        seen["other_thread_refused"] = r.get("v")

    monkeypatch.setattr(mod_dev, "_verify_manifest", spy)
    aid = _approved_id(mod_dev.flutter_test, str(p), target="test/a_test.dart")
    out = mod_dev.flutter_test(str(p), target="test/a_test.dart", approval_id=aid)
    assert out.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), out
    assert seen == {"busy": True, "other_thread_refused": True}, seen
    assert not (p / "sneak.txt").exists()


def test_r3_08_change_between_approval_and_run_is_caught_under_guard(owner_store, workdir, monkeypatch):
    p = _flutter_project(workdir, "changeproj")
    fl = _FlutterGate(monkeypatch)
    fl.block = False
    aid = _approved_id(mod_dev.flutter_test, str(p), target="test/a_test.dart")
    (p / "build" / "planted.bin").write_bytes(b"after approval")  # the guard is not active yet: this write lands
    res = mod_dev.flutter_test(str(p), target="test/a_test.dart", approval_id=aid)
    assert res.get("status") == "REFUSED" or "CONTENT_CHANGED" in json.dumps(res), res
    assert fl.calls == [], "project code ran although the approved content changed"
    scope_mod._busy_check(p / "x")  # and the guard was released again


def test_r3_08_second_run_on_same_project_refused_busy_after_short_wait(busy_project, monkeypatch):
    monkeypatch.setattr(mod_dev, "EXEC_WAIT_S", 0.3)
    aid = _approved_id(mod_dev.flutter_test, str(busy_project.path), target="test/a_test.dart")
    t0 = time.monotonic()
    try:
        res = mod_dev.flutter_test(str(busy_project.path), target="test/a_test.dart", approval_id=aid)
    except PermissionError as exc:
        res = {"status": "REFUSED", "code": str(exc)}
    dt = time.monotonic() - t0
    assert "PROJECT_BUSY" in json.dumps(res), res
    assert dt < 5, dt
    assert len(busy_project.flutter.calls) == 1, "a second project-code run started while the first was running"
    _release(busy_project)


def test_r3_08_runs_serialize_when_first_finishes_within_the_wait(owner_store, workdir, monkeypatch):
    p = _flutter_project(workdir, "serialproj")
    fl = _FlutterGate(monkeypatch)
    monkeypatch.setattr(mod_dev, "EXEC_WAIT_S", 10.0)
    a1 = _approved_id(mod_dev.flutter_test, str(p), target="test/a_test.dart")
    t1, b1 = _run_in_thread(mod_dev.flutter_test, str(p), target="test/a_test.dart", approval_id=a1)
    assert fl.entered.wait(20)
    a2 = _approved_id(mod_dev.flutter_test, str(p), target="test/a_test.dart")  # a one-time approval per run
    t2, b2 = _run_in_thread(mod_dev.flutter_test, str(p), target="test/a_test.dart", approval_id=a2)
    time.sleep(0.5)
    assert len(fl.calls) == 1, "the second run overlapped the first"
    fl.block = False
    fl.release.set()
    t1.join(30)
    t2.join(30)
    assert len(fl.calls) == 2, (fl.calls, b1, b2)
    assert "res" in b1 and b1["res"].get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), b1
    assert "res" in b2 and b2["res"].get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), b2


# ======================================================================== 06-R3 revalidation right before publication
def _outside_scope(owner_store, workdir) -> Path:
    other = workdir / "scope_elsewhere"
    other.mkdir(exist_ok=True)
    owner_store.set_scope("fs_roots", [str(other)], actor="tray")
    return other


def _tmp_files(folder: Path) -> list[str]:
    return [p.name for p in folder.iterdir() if p.name.endswith(".pdc-tmp")]


def _staged_tmp(dest: Path, data: bytes = b"NEW") -> Path:
    tmp, fh = scope_mod.temp_beside(dest)
    with fh:
        fh.write(data)
    return tmp


@pytest.mark.parametrize("api", ["publish", "publish_new"])
def test_r3_06_scope_narrowed_before_publish_refuses_and_removes_temp(owner_store, workdir, api):
    dest = workdir / "pub_new.txt"
    tmp = _staged_tmp(dest)
    _outside_scope(owner_store, workdir)  # narrowed after the temp file was written (no checkpoint in between)
    fn = (lambda: scope_mod.publish(tmp, dest, replace=False)) if api == "publish" else \
        (lambda: scope_mod.publish_new(tmp, dest))
    with pytest.raises((ValueError, PermissionError)):
        fn()
    assert not dest.exists()
    assert not tmp.exists() and _tmp_files(workdir) == []


def test_r3_06_scope_narrowed_before_replace_publish_refuses_and_removes_temp(owner_store, workdir):
    dest = workdir / "pub_replace.txt"
    dest.write_bytes(b"OLD")
    tmp = _staged_tmp(dest)
    _outside_scope(owner_store, workdir)
    with pytest.raises((ValueError, PermissionError)):
        scope_mod.publish(tmp, dest, replace=True)
    assert dest.read_bytes() == b"OLD", "the replacement was published outside the narrowed scope"
    assert not tmp.exists(), "temp file left behind after a refused replace publication"


def test_r3_06_scope_narrowed_before_rename_new_refuses(owner_store, workdir):
    src, dest = workdir / "rn_src.txt", workdir / "rn_dest.txt"
    src.write_bytes(b"S")
    _outside_scope(owner_store, workdir)
    with pytest.raises((ValueError, PermissionError)):
        scope_mod.rename_new(src, dest)
    assert not dest.exists() and src.read_bytes() == b"S"


@pytest.mark.parametrize("replace", [False, True])
def test_r3_06_scope_narrowed_during_copy_file_new_refuses_and_removes_temp(owner_store, workdir, monkeypatch,
                                                                            replace):
    src, dest = workdir / "cp_src.txt", workdir / "cp_dest.txt"
    src.write_bytes(b"SRC" * 10)
    if replace:
        dest.write_bytes(b"OLD")
    real_copystat = shutil.copystat

    def copystat_then_narrow(*a, **k):  # runs after the data is copied, before publication
        r = real_copystat(*a, **k)
        _outside_scope(owner_store, workdir)
        return r

    monkeypatch.setattr(scope_mod.shutil, "copystat", copystat_then_narrow)
    with pytest.raises((ValueError, PermissionError)):
        scope_mod.copy_file_new(src, dest, replace=replace)
    if replace:
        assert dest.read_bytes() == b"OLD"
    else:
        assert not dest.exists()
    assert _tmp_files(workdir) == [], "copy_file_new left a temp file after a refused publication"


def _publishing_tool(name, dest, replace, box):
    @gated({"filesystem"}, name=name)
    def tool() -> dict:
        tmp, fh = scope_mod.temp_beside(dest)
        with fh:
            fh.write(b"NEW")
        box["tmp"] = tmp
        box["before_publish"]()  # the state changes after the last checkpoint, right before publication
        scope_mod.publish(tmp, dest, replace=replace)
        return {"published": True}
    return tool


@pytest.mark.parametrize("replace", [False, True])
def test_r3_06_emergency_stop_before_publish_refuses(owner_store, workdir, replace):
    dest = workdir / "estop_pub.txt"
    if replace:
        dest.write_bytes(b"OLD")
    box = {"before_publish": lambda: owner_store.emergency_stop(actor="tray")}
    res = _publishing_tool(_uniq("estoppub"), dest, replace, box)()
    assert res.get("status") in ("CANCELLED", "REFUSED"), res
    assert res.get("published") is not True
    assert dest.read_bytes() == b"OLD" if replace else not dest.exists()
    assert not box["tmp"].exists(), "temp file left behind after the Emergency Stop refused publication"


@pytest.mark.parametrize("replace", [False, True])
def test_r3_06_scope_narrowed_inside_operation_before_publish_refuses(owner_store, workdir, replace):
    dest = workdir / "scope_pub.txt"
    if replace:
        dest.write_bytes(b"OLD")
    box = {"before_publish": lambda: _outside_scope(owner_store, workdir)}
    res = _publishing_tool(_uniq("scopepub"), dest, replace, box)()
    assert res.get("status") in ("CANCELLED", "REFUSED"), res
    assert dest.read_bytes() == b"OLD" if replace else not dest.exists()
    assert not box["tmp"].exists(), "temp file left behind after the scope change refused publication"


def test_r3_06_ssh_download_scope_narrowed_after_download_never_publishes(owner_store, workdir, ssh_env):
    dest = workdir / "dl_scope" / "got.bin"
    ssh_env["on_scp"] = lambda argv: (Path(argv[-1]).write_bytes(b"REMOTE"),
                                      owner_store.set_scope("fs_roots", [str(workdir / "elsewhere2")], actor="tray"))
    (workdir / "elsewhere2").mkdir()
    res = mod_net.ssh_download("box", "/r/got.bin", str(dest))
    assert res.get("status") in ("CANCELLED", "REFUSED"), res
    assert not dest.exists()
    assert not dest.parent.exists() or _tmp_files(dest.parent) == []


def test_r3_06_legitimate_publication_still_works(owner_store, workdir):
    dest = workdir / "legit.txt"
    scope_mod.write_bytes_new(dest, b"fine")
    assert dest.read_bytes() == b"fine"
    box = {"before_publish": lambda: None}
    res = _publishing_tool(_uniq("legitpub"), workdir / "legit2.txt", False, box)()
    assert res == {"published": True} and (workdir / "legit2.txt").read_bytes() == b"NEW"


def _running_tool(name, box, release):
    @gated({"terminal"}, name=name, cancellable=True)
    def tool() -> dict:
        op = current_op()
        box["op"] = op
        box["started"].set()
        while not release.wait(0.05):
            if op.cancelled:
                break
        return {"done": True}
    return tool


def _start_running(owner_store):
    box, release = {"started": threading.Event()}, threading.Event()
    th, out = _run_in_thread(_running_tool(_uniq("watch"), box, release))
    assert box["started"].wait(10)
    return box, release, th, out


def test_r3_06_watcher_cancels_op_with_scope_changed_when_owner_narrows_scopes(owner_store, workdir):
    box, release, th, out = _start_running(owner_store)
    try:
        owner_store.set_scope("fs_roots", [], actor="tray")
        GATE.sweep()
        assert box["op"].cancelled is True and box["op"].reason == "SCOPE_CHANGED", box["op"].reason
    finally:
        release.set()
        th.join(10)


def test_r3_06_watcher_does_not_cancel_on_unrelated_seq_bump(owner_store):
    box, release, th, out = _start_running(owner_store)
    try:
        seq_before = owner_store.read()["seq"]
        owner_store.set_module("android", False, actor="tray")  # a module the op does not need
        assert owner_store.read()["seq"] > seq_before
        GATE.sweep()
        assert box["op"].cancelled is False, box["op"].reason
    finally:
        release.set()
        th.join(10)
    assert out["res"] == {"done": True}


def test_r3_06_revalidate_is_strict_and_cancels(owner_store):
    assert callable(getattr(GATE, "revalidate", None)), "GATE.revalidate is missing"
    seen = {}

    @gated({"terminal"}, name=_uniq("reval"))
    def tool() -> dict:
        op = current_op()
        GATE.revalidate(op)  # nothing changed: passes
        owner_store.set_module("android", False, actor="tray")  # unrelated, but the publication check is strict
        try:
            GATE.revalidate(op)
        except Cancelled as exc:
            seen["cancelled"] = str(exc)
            raise
        return {"ok": True}

    res = tool()
    assert "cancelled" in seen and res.get("status") == "CANCELLED", (seen, res)


# ======================================================================== 14-R3 inspections
def _inspection_tool(name, modules_declared, term, box, *, count: int = 1, use_admit_all_on: bool = False):
    def classify(params):
        if use_admit_all_on:
            mod_dev._admit_all_on({"devtools"})
        else:
            refusal = GATE.check_state(with_parents(modules_declared), "routine")
            if refusal is not None:
                raise ValueError(refusal["code"])
        box["insps"] = [GATE.register_inspection(f"fake{i}.exe", term) for i in range(count)]
        return set(), "routine"

    @gated({"terminal"}, name=name, classify=classify)
    def tool() -> dict:
        return {"ran": True}
    return tool


def _unregister(box) -> None:
    for insp in box.get("insps", []):
        GATE.unregister_inspection(insp, "TEST")


def test_r3_14_inspection_in_classifier_that_declared_filesystem_cancelled_when_filesystem_off(owner_store):
    box, killed = {}, []
    tool = _inspection_tool(_uniq("inspfs"), {"android", "filesystem"}, lambda: killed.append(1) or {"status": "STOPPED"},
                            box)
    try:
        assert tool() == {"ran": True}
        insp = box["insps"][0]
        assert insp.modules is not None and "filesystem" in insp.modules and "terminal" in insp.modules, insp.modules
        GATE.sweep()
        assert killed == [], "nothing changed yet: the inspection must live"
        owner_store.set_module("filesystem", False, actor="tray")  # a module the TOOL does not list, the classifier did
        GATE.sweep()
        _wait_until(lambda: killed)
        assert killed == [1] and insp.cancelled is True and insp.confirmed is True
    finally:
        _unregister(box)


def test_r3_14_inspection_static_only_modules_would_not_have_caught_it(owner_store):
    """Control: with a module the classifier never declared, switching it OFF leaves the inspection alone."""
    box, killed = {}, []
    tool = _inspection_tool(_uniq("inspctl"), {"android"}, lambda: killed.append(1) or {"status": "STOPPED"}, box)
    try:
        tool()
        owner_store.set_module("desktop", False, actor="tray")
        GATE.sweep()
        assert killed == [] and box["insps"][0].cancelled is False
    finally:
        _unregister(box)


def test_r3_14_admit_all_on_declares_every_module(owner_store):
    box, killed = {}, []
    tool = _inspection_tool(_uniq("inspall"), set(), lambda: killed.append(1) or {"status": "STOPPED"}, box,
                            use_admit_all_on=True)
    try:
        tool()
        insp = box["insps"][0]
        from pdc_ext.modules import KEYS
        assert set(KEYS) <= set(insp.modules), sorted(set(KEYS) - set(insp.modules))
        owner_store.set_module("wsl", False, actor="tray")
        GATE.sweep()
        _wait_until(lambda: killed)
        assert killed == [1]
    finally:
        _unregister(box)


def test_r3_14_inspect_modules_helper_adds_modules(owner_store):
    box, killed = {}, []

    def classify(params):
        gate_mod.inspect_modules("filesystem")
        box["insp"] = GATE.register_inspection("x.exe", lambda: killed.append(1) or {"status": "STOPPED"})
        return set(), "routine"

    @gated({"terminal"}, name=_uniq("inspmod"), classify=classify)
    def tool() -> dict:
        return {"ran": True}

    try:
        tool()
        assert "filesystem" in box["insp"].modules
        owner_store.set_module("filesystem", False, actor="tray")
        GATE.sweep()
        _wait_until(lambda: killed)
        assert killed == [1]
    finally:
        GATE.unregister_inspection(box["insp"], "TEST")


def test_r3_14_start_audit_failure_child_never_resumed(owner_store, workdir, monkeypatch):
    marker = workdir / "child_ran.txt"
    box = {}
    real = audit.record

    def flaky(event, status, *a, **details):
        if event == "inspection" and status == "START":
            raise audit.AuditError("AUDIT_WRITE_FAILED:OSError")
        return real(event, status, *a, **details)

    def classify(params):
        box["res"] = proc.run([sys.executable, "-c", f"open(r'{marker}', 'w').write('ran')"], timeout=30)
        return set(), "routine"

    ran = []

    @gated({"terminal"}, name=_uniq("inspaudit"), classify=classify)
    def tool() -> dict:
        ran.append(1)
        return {"ran": True}

    monkeypatch.setattr(audit, "record", flaky)
    res = tool()
    monkeypatch.setattr(audit, "record", real)
    assert res == {"status": "REFUSED", "code": "AUDIT_UNAVAILABLE"}, res
    assert ran == [] and "res" not in box
    time.sleep(1.0)  # a resumed child would have written its marker by now
    assert not marker.exists(), "the classifier's child ran although its START audit failed"
    with GATE.lock:
        assert not GATE.inspections


def test_r3_14_start_audit_failure_direct_registration_raises_and_cancels(owner_store, monkeypatch):
    killed = []
    real = audit.record
    token = gate_mod._CLASSIFYING.set(frozenset({"terminal"}))
    monkeypatch.setattr(audit, "record", lambda ev, st, *a, **k: (_ for _ in ()).throw(
        audit.AuditError("AUDIT_WRITE_FAILED:OSError")) if ev == "inspection" else real(ev, st, *a, **k))
    try:
        with pytest.raises(ValueError, match="AUDIT_UNAVAILABLE"):
            GATE.register_inspection("x.exe", lambda: killed.append(1) or {"status": "STOPPED"})
    finally:
        monkeypatch.setattr(audit, "record", real)
        gate_mod._CLASSIFYING.reset(token)
    assert killed == [1], "the suspended child was not terminated"
    with GATE.lock:
        assert not GATE.inspections


def test_r3_14_inspections_cancelled_in_parallel(owner_store):
    starts, killed = [], []

    def slow_term():
        starts.append(time.monotonic())
        time.sleep(1.0)
        killed.append(1)
        return {"status": "STOPPED"}

    box = {}
    tool = _inspection_tool(_uniq("insppar"), {"android"}, slow_term, box, count=2)
    try:
        tool()
        owner_store.set_module("terminal", False, actor="tray")
        t0 = time.monotonic()
        GATE.sweep()
        dt = time.monotonic() - t0
        assert len(starts) == 2, starts
        assert abs(starts[0] - starts[1]) < 0.6, f"inspections were cancelled one after another: {starts}"
        assert killed == [1, 1] and all(i.confirmed for i in box["insps"])
        assert dt < 1.9, f"sweep took {dt:.2f}s: sequential cancels would need 2s+"
    finally:
        _unregister(box)


# ======================================================================== 17-R3 reconcile: full store inventory
@pytest.fixture
def proc_store():
    """Records written into the (temporary) managed-process store; removed again afterwards."""
    made: list[Path] = []

    def make(meta: dict | str | None, *, raw: str | None = None) -> str:
        pid_id = (meta or {}).get("id") if isinstance(meta, dict) else "prc-" + uuid.uuid4().hex[:12]
        folder = state_subdir("procs") / pid_id
        folder.mkdir(parents=True)
        made.append(folder)
        (folder / "meta.json").write_text(raw if raw is not None else json.dumps(meta), encoding="utf-8")
        return pid_id

    yield make
    for folder in made:
        shutil.rmtree(folder, ignore_errors=True)


def _record(**kw) -> dict:
    base = _meta(owner=procs.current_user(), kind="command", kill_orphans=False)
    base.update(kw)
    return base


def _ids(rows) -> set:
    return {r.get("id") for r in rows}


def test_r3_17_corrupt_record_reported_by_file_name_only(proc_store):
    secret = "SECRET-PAYLOAD-" + uuid.uuid4().hex
    pid_id = proc_store(None, raw="{not json " + secret)
    res = mod_terminal.reconcile_orphans()
    rows = [r for r in res["failed"] if pid_id in json.dumps(r)]
    assert rows, res
    assert f"{pid_id}/meta.json" in json.dumps(rows) and secret not in json.dumps(res)


def test_r3_17_record_that_is_not_an_object_reported(proc_store):
    pid_id = proc_store(None, raw="[1, 2, 3]")
    res = mod_terminal.reconcile_orphans()
    assert any(pid_id in json.dumps(r) for r in res["failed"]), res


def test_r3_17_exited_record_with_surviving_orphan_is_terminated_and_verified(proc_store):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        pid_id = proc_store(_record(state="exited_unknown", exit_code=None, orphans=[
            {"pid": child.pid, "created": created}]))
        res = mod_terminal.reconcile_orphans()
        assert pid_id in _ids(res["stopped"]) or pid_id in _ids(res["failed"]), res
        assert _wait_until(lambda: child.poll() is not None, 10), "the surviving orphan was not terminated"
        assert pid_id in _ids(res["stopped"]) and pid_id not in _ids(res["failed"]), res
        saved = json.loads((state_subdir("procs") / pid_id / "meta.json").read_text(encoding="utf-8"))
        # PM-S1-18-R7: the registry pass (before ensure_recovered) terminates the survivor by identity first, so
        # the store walk may find a clean tree and leave the already-dead orphan entry in the record
        assert not saved.get("stop_incomplete")
        assert all(mod_terminal._probe(o["pid"], o["created"]) in ("exited", "identity_changed")
                   for o in saved.get("orphans") or [])
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(10)


def test_r3_17_exited_record_with_surviving_job_member_terminated_and_verified(proc_store, monkeypatch):
    child = _spawn_sleeper()
    state = {"dead": False}

    class Job(_FakeJob):
        def pids(self):
            return [] if child.poll() is not None else [child.pid]

        def terminate(self):
            child.kill()
            return True

    try:
        monkeypatch.setattr(pt, "_open_owned_job", lambda meta: Job([]))
        pid_id = proc_store(_record(state="exited_unknown", exit_code=None, job_name="pdc-test-job",
                                    job_holder={"pid": 1, "created": 1}))
        res = mod_terminal.reconcile_orphans()
        assert child.wait(10) is not None
        assert pid_id in _ids(res["stopped"]) and pid_id not in _ids(res["failed"]), res
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(10)
        assert state


def test_r3_17_surviving_job_member_that_cannot_be_terminated_is_reported_failed(proc_store, monkeypatch):
    child = _spawn_sleeper()

    class StuckJob(_FakeJob):
        def pids(self):
            return [child.pid]

        def terminate(self):
            return False

    try:
        monkeypatch.setattr(pt, "_open_owned_job", lambda meta: StuckJob([]))
        pid_id = proc_store(_record(state="exited_unknown", exit_code=None, job_name="pdc-test-job",
                                    job_holder={"pid": 1, "created": 1}))
        res = mod_terminal.reconcile_orphans()
        assert pid_id in _ids(res["failed"]), res
        # PM-S1-18-R7: a REGISTRY_RESOLVED row (identities proven gone) is not a store verdict
        assert not [r for r in res["stopped"] if r.get("id") == pid_id and r.get("status") != "REGISTRY_RESOLVED"], res
    finally:
        child.kill()
        child.wait(10)


def test_r3_17_verified_clean_exited_record_is_fine(proc_store, monkeypatch):
    monkeypatch.setattr(pt, "_open_owned_job", lambda meta: _FakeJob([]))
    plain = proc_store(_record(state="exited", exit_code=0))
    with_job = proc_store(_record(state="exited", exit_code=0, job_name="pdc-test-job", job_clean=True))
    res = mod_terminal.reconcile_orphans()
    assert plain not in _ids(res["failed"]) | _ids(res["stopped"]), res
    assert with_job not in _ids(res["failed"]) | _ids(res["stopped"]), res


# ======================================================================== 26-R3 ssh_upload stages a private copy
def _upload_call(ssh_env, f, remote="/srv/up.txt", **kw):
    res = mod_net.ssh_upload("box", str(f), remote)
    assert res["status"] == "APPROVAL_REQUIRED", res
    grant_approval(res["approval_id"], 900, grantor="test")
    return mod_net.ssh_upload("box", str(f), remote, approval_id=res["approval_id"], **kw)


def _stage_dir() -> Path:
    return state_root() / "run" / "tmp"


def _stage_files() -> set[str]:
    d = _stage_dir()
    return {p.name for p in d.iterdir() if p.name.startswith("upload-")} if d.is_dir() else set()


def test_r3_26_source_swapped_after_staging_uploads_staged_original_bytes(owner_store, ssh_env, workdir, monkeypatch):
    f = workdir / "up.txt"
    f.write_bytes(b"ORIGINAL-DATA")
    real_run = mod_net.proc.run
    seen = {}

    def run_hook(argv, **kw):
        exe = Path(argv[0]).name
        if exe == "ssh.exe":  # the probe runs after hashing and before scp: swap the source now
            os.unlink(f)
            f.write_bytes(b"SWAPPED-EVIL")
        if exe == "scp.exe":
            staged = [a for a in argv if a.endswith(".stage")]
            seen["staged"] = staged
            seen["bytes"] = Path(staged[0]).read_bytes() if staged else None
            seen["argv"] = list(argv)
        return real_run(argv, **kw)

    monkeypatch.setattr(mod_net.proc, "run", run_hook)
    before = _stage_files()
    out = _upload_call(ssh_env, f)
    assert out.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), out
    assert seen["staged"] and seen["bytes"] == b"ORIGINAL-DATA", seen
    assert str(f) not in seen["argv"] and str(f.resolve()) not in seen["argv"], "scp was given the original path"
    assert f.read_bytes() == b"SWAPPED-EVIL"  # the fixture really did swap it
    assert not Path(seen["staged"][0]).exists(), "the staged copy was not deleted"
    assert _stage_files() == before


def test_r3_26_source_swapped_between_approval_and_upload_is_refused(owner_store, ssh_env, workdir, monkeypatch):
    f = workdir / "up2.txt"
    f.write_bytes(b"APPROVED-CONTENT")
    res = mod_net.ssh_upload("box", str(f), "/srv/up2.txt")
    grant_approval(res["approval_id"], 900, grantor="test")

    def swap():
        os.unlink(f)
        f.write_bytes(b"SWAPPED-AFTER-APPROVAL")

    _hook_after_admit(monkeypatch, "ssh_upload", swap)  # after classification and admission, before the body
    before = _stage_files()
    try:
        out = mod_net.ssh_upload("box", str(f), "/srv/up2.txt", approval_id=res["approval_id"])
    except PermissionError as exc:
        out = {"status": "REFUSED", "code": str(exc)}
    assert "CONTENT_CHANGED_SINCE_APPROVAL" in json.dumps(out), out
    assert [a for a in ssh_env["argv"] if Path(a[0]).name == "scp.exe"] == [], "scp ran with unapproved content"
    assert _stage_files() == before, "staged copy of unapproved content left behind"


def test_r3_26_staging_removed_when_upload_fails(owner_store, ssh_env, workdir, monkeypatch):
    f = workdir / "up3.txt"
    f.write_bytes(b"data")
    real_run = mod_net.proc.run

    def failing_probe(argv, **kw):
        if Path(argv[0]).name == "ssh.exe":
            return {"exit_code": 1, "stdout": "", "stderr": "exists", "timed_out": False, "duration_s": 0.0}
        return real_run(argv, **kw)

    monkeypatch.setattr(mod_net.proc, "run", failing_probe)
    before = _stage_files()
    with pytest.raises(ValueError, match="already exists"):
        _upload_call(ssh_env, f)
    assert _stage_files() == before


def test_r3_26_staging_removed_when_scp_raises(owner_store, ssh_env, workdir, monkeypatch):
    f = workdir / "up4.txt"
    f.write_bytes(b"data")
    real_run = mod_net.proc.run

    def boom(argv, **kw):
        if Path(argv[0]).name == "scp.exe":
            raise RuntimeError("scp exploded")
        return real_run(argv, **kw)

    monkeypatch.setattr(mod_net.proc, "run", boom)
    before = _stage_files()
    with pytest.raises(RuntimeError, match="scp exploded"):
        _upload_call(ssh_env, f)
    assert _stage_files() == before


# ======================================================================== 03-R3 zip: validated path == written path
def _zip_with(path: Path, members: list[tuple[str, bytes] | zipfile.ZipInfo]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for m in members:
            if isinstance(m, zipfile.ZipInfo):
                zf.writestr(m, b"link-target")
            else:
                zf.writestr(m[0], m[1])
    return path


def _symlink_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = (0o120777 << 16)
    return info


def _no_staging(folder: Path) -> list[str]:
    return [p.name for p in folder.rglob("*") if ".pdcext-" in p.name]


@pytest.fixture
def no_zip_extract(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("ZipFile.extract/extractall used: validated and written paths may differ")

    monkeypatch.setattr(zipfile.ZipFile, "extract", refuse)
    monkeypatch.setattr(zipfile.ZipFile, "extractall", refuse)


@pytest.mark.parametrize("bad", ["../x.txt", "a/../../x.txt", "/abs.txt", "C:/x.txt", "a//b.txt", "a/./b.txt",
                                 "trail./x.txt", "name.", "sp ace /x.txt", "a/b/..", "d:evil.txt"])
def test_r3_03_ambiguous_member_refuses_whole_archive(owner_store, workdir, no_zip_extract, bad):
    z = _zip_with(workdir / "bad.zip", [("good.txt", b"good"), (bad, b"evil")])
    dest = workdir / "bad_out"
    with pytest.raises(ValueError, match="ZIP_SLIP_REFUSED|ARCHIVE_ENTRY_REFUSED"):
        mod_fs.fs_archive_extract(str(z), str(dest))
    assert not dest.exists(), "part of a refused archive was published"
    assert not (workdir / "x.txt").exists() and not (workdir.parent / "x.txt").exists()
    assert _no_staging(workdir) == []


def test_r3_03_raw_backslash_member_never_escapes_or_ambiguous(owner_store, workdir, no_zip_extract):
    """A member name with a raw backslash: refused, or (Windows zipfile maps it to '/') written exactly where the
    validator looked, never outside the destination."""
    z = workdir / "bs.zip"
    _zip_with(z, [("goodXdir/a_b.txt", b"x"), ("ok.txt", b"ok")])
    data = z.read_bytes().replace(b"a_b.txt", b"a\\b.txt")  # same length: sizes/offsets/CRC stay valid
    z.write_bytes(data)
    dest = workdir / "bs_out"
    try:
        mod_fs.fs_archive_extract(str(z), str(dest))
    except ValueError as exc:
        assert "ZIP_SLIP_REFUSED" in str(exc) or "ARCHIVE_ENTRY_REFUSED" in str(exc)
        assert not dest.exists()
    else:
        inside = {str(p.relative_to(dest)).replace("\\", "/") for p in dest.rglob("*") if p.is_file()}
        assert inside <= {"ok.txt", "goodXdir/a/b.txt"}, inside
    assert _no_staging(workdir) == []


@pytest.mark.parametrize("member", ["lnk", "dir/lnk"])
def test_r3_03_symlink_member_refuses_whole_archive(owner_store, workdir, no_zip_extract, member):
    z = _zip_with(workdir / "sym.zip", [("first.txt", b"1"), _symlink_info(member)])
    dest = workdir / "sym_out"
    with pytest.raises(ValueError, match="ARCHIVE_ENTRY_REFUSED"):
        mod_fs.fs_archive_extract(str(z), str(dest))
    assert not dest.exists() and _no_staging(workdir) == []


@pytest.mark.parametrize("a,b", [("A.txt", "a.txt"), ("dir/File.TXT", "DIR/file.txt")])
def test_r3_03_case_insensitive_duplicates_refused(owner_store, workdir, no_zip_extract, a, b):
    z = _zip_with(workdir / "dup.zip", [(a, b"1"), (b, b"2")])
    dest = workdir / "dup_out"
    with pytest.raises(ValueError, match="ARCHIVE_DUPLICATE_ENTRY"):
        mod_fs.fs_archive_extract(str(z), str(dest))
    assert not dest.exists() and _no_staging(workdir) == []


def test_r3_03_bad_member_into_existing_destination_publishes_nothing(owner_store, workdir, no_zip_extract):
    dest = workdir / "exist_out"
    dest.mkdir()
    (dest / "keep.txt").write_text("keep", encoding="utf-8")
    z = _zip_with(workdir / "bad2.zip", [("good.txt", b"good"), ("../evil.txt", b"evil")])
    with pytest.raises(ValueError):
        mod_fs.fs_archive_extract(str(z), str(dest))
    assert sorted(p.name for p in dest.iterdir()) == ["keep.txt"]
    assert _no_staging(workdir) == []


def test_r3_03_normal_archive_extracts_exactly(owner_store, workdir, no_zip_extract):
    z = workdir / "good.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("top.txt", b"TOP")
        zf.writestr("sub/inner.bin", bytes(range(256)))
        zf.writestr("sub/deeper/x.txt", b"X")
        zf.writestr("emptydir/", b"")
    dest = workdir / "good_out"
    res = mod_fs.fs_archive_extract(str(z), str(dest))
    assert res.get("status") not in ("REFUSED", "CANCELLED") and res["entries"] == 4, res
    assert (dest / "top.txt").read_bytes() == b"TOP"
    assert (dest / "sub" / "inner.bin").read_bytes() == bytes(range(256))
    assert (dest / "sub" / "deeper" / "x.txt").read_bytes() == b"X"
    assert (dest / "emptydir").is_dir()
    assert sorted(p.name for p in dest.iterdir()) == ["emptydir", "sub", "top.txt"]
    assert _no_staging(workdir) == []


def test_r3_03_member_bigger_than_its_header_refused(owner_store, workdir, monkeypatch):
    z = _zip_with(workdir / "big.zip", [("small.txt", b"1234")])
    monkeypatch.setattr(zipfile.ZipFile, "open", lambda self, info, *a, **k: io.BytesIO(b"X" * (info.file_size + 64)))
    dest = workdir / "big_out"
    with pytest.raises(ValueError, match="ARCHIVE_TOO_LARGE"):
        mod_fs.fs_archive_extract(str(z), str(dest))
    assert not dest.exists() and _no_staging(workdir) == []


def test_r3_03_extract_uses_exclusive_create(owner_store, workdir, monkeypatch):
    z = _zip_with(workdir / "excl.zip", [("a.txt", b"A")])
    modes = []
    real_open = open

    def spy(file, mode="r", *a, **k):
        if "b" in mode and ("x" in mode or "w" in mode) and str(file).endswith("a.txt"):
            modes.append(mode)
        return real_open(file, mode, *a, **k)

    monkeypatch.setattr(mod_fs, "open", spy, raising=False)
    mod_fs.fs_archive_extract(str(z), str(workdir / "excl_out"))
    assert modes and all("x" in m for m in modes), modes


# ======================================================================== 27-R3 process_kill: verified identities only
ROOT, CHILD, LATE = 999001, 999002, 999003


@pytest.fixture
def kill_world(monkeypatch, owner_store):
    st = {"created": {ROOT: 100, CHILD: 200, LATE: 300},
          "image": {ROOT: r"C:\apps\root.exe", CHILD: [r"C:\apps\child.exe"], LATE: r"C:\apps\late.exe"},
          "enum": [[(CHILD, 200)]], "killed": [], "refuse": set(), "enum_calls": 0}

    def image_path(pid):
        img = st["image"].get(pid)
        if isinstance(img, list):
            return img[0] if len(img) == 1 else img.pop(0)
        return img

    def descendants(pid, created):
        i = min(st["enum_calls"], len(st["enum"]) - 1)
        st["enum_calls"] += 1
        return list(st["enum"][i])

    def terminate_exact(pid, created, *a):
        if pid in st["refuse"]:
            return False
        st["killed"].append((pid, created))
        return True

    def never(*a, **k):
        raise AssertionError("terminate_tree re-enumerates the tree: forbidden by PM-S1-27-R3")

    monkeypatch.setattr(mod_system, "protected_pids", lambda: set())
    monkeypatch.setattr(mod_system.procs, "creation_time", lambda pid: st["created"].get(pid))
    monkeypatch.setattr(mod_system.procs, "image_path", image_path)
    monkeypatch.setattr(mod_system.procs, "descendants", descendants)
    monkeypatch.setattr(mod_system.procs, "terminate_exact", terminate_exact)
    monkeypatch.setattr(mod_system.procs, "terminate_tree", never)
    return st


def _kill(pid=ROOT) -> dict:
    res = mod_system.process_kill(pid)
    assert res["status"] == "APPROVAL_REQUIRED", res
    grant_approval(res["approval_id"], 900, grantor="test")
    return mod_system.process_kill(pid, approval_id=res["approval_id"])


def test_r3_27_verified_tree_killed_children_first_by_identity(kill_world):
    kill_world["enum"] = [[(CHILD, 200)]]
    out = _kill()
    assert kill_world["killed"] == [(CHILD, 200), (ROOT, 100)], kill_world["killed"]
    assert out["terminated"] == [CHILD, ROOT] and out["gone_or_reused"] == []
    assert out["unverified_descendants"] == [] and out["status"] == "OK", out


def test_r3_27_descendant_appearing_after_enumeration_is_not_killed_and_reported(kill_world):
    # first enumeration (used for the kill list): CHILD only; the later one also sees LATE
    kill_world["enum"] = [[(CHILD, 200)], [(CHILD, 200), (LATE, 300)]]
    out = _kill()
    assert (LATE, 300) not in kill_world["killed"] and all(p != LATE for p, _ in kill_world["killed"]), kill_world
    assert [d["pid"] for d in out["unverified_descendants"]] == [LATE], out
    assert out["status"] == "PARTIAL", out
    assert out["terminated"] == [CHILD, ROOT], out


def test_r3_27_reused_pid_creation_time_differs_is_skipped(kill_world):
    kill_world["refuse"] = {CHILD}  # terminate_exact: the creation time no longer matches (pid reused)
    out = _kill()
    assert out["gone_or_reused"] == [CHILD] and CHILD not in out["terminated"], out
    assert kill_world["killed"] == [(ROOT, 100)]
    assert out["status"] == "OK"


def test_r3_27_reused_pid_with_other_image_is_skipped_without_terminate_call(kill_world):
    kill_world["image"][CHILD] = [r"C:\apps\child.exe", r"C:\Windows\system32\other.exe"]
    out = _kill()
    assert out["gone_or_reused"] == [CHILD], out
    assert all(p != CHILD for p, _ in kill_world["killed"]), kill_world["killed"]
    assert out["terminated"] == [ROOT]


def test_r3_27_terminate_tree_never_called_and_protected_descendant_refused(kill_world, monkeypatch):
    monkeypatch.setattr(mod_system, "protected_pids", lambda: {CHILD})
    with pytest.raises(ValueError, match="PROTECTED_PROCESS"):
        _kill()
    assert kill_world["killed"] == []


def test_r3_27_real_child_killed_by_identity(owner_store, monkeypatch):
    child = _spawn_sleeper()
    try:
        monkeypatch.setattr(mod_system, "protected_pids", lambda: set())
        monkeypatch.setattr(mod_system.procs, "terminate_tree", lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("terminate_tree must not be used")))
        assert _wait_until(lambda: procs.creation_time(child.pid))
        out = _kill(child.pid)
        assert out.get("status") in ("OK", "PARTIAL"), out
        assert child.pid in out["terminated"], out
        assert _wait_until(lambda: child.poll() is not None, 10), "the child was not killed"
        assert out["unverified_descendants"] == [] or all(isinstance(d["pid"], int) for d in out["unverified_descendants"])
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(10)


def test_r3_27_real_reused_identity_is_not_killed(owner_store, monkeypatch):
    """A live pid whose recorded creation time differs (reuse) is never terminated by terminate_exact."""
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        assert created
        assert procs.terminate_exact(child.pid, created + 12345) is False
        assert child.poll() is None, "terminate_exact killed a process whose identity did not match"
    finally:
        child.kill()
        child.wait(10)
