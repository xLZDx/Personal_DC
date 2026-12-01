"""GPT-PM round 5 (request c8f3a1d6 on 5d17072, findings 08-R5, 06-R5, 18-R5, 17-R5): negative evidence for the fixes.

Written from the findings text (.harness/gptpm_round5.md), not from the implementation. Only harmless python sleepers
(always killed) are real; scp/adb/legacy-finish are faked. State lives in the conftest temp roots only.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import threading
import time
from pathlib import Path

import pytest

from pdc_ext import proc as proc_mod, scope as scope_mod, state_root
from pdc_ext import mod_android, mod_fs, mod_net, mod_system, mod_terminal

from dc_v2 import binary_transfer as bt
from dc_v2.winops import process_tools as pt
from dc_v2.winops import procs
from dc_v2.winops.common import state_subdir

from tests_ext.test_ext16_gptpm_round2 import _FakePolicy, ssh_env, server_main  # noqa: F401  (fixtures)
from tests_ext.test_ext17_gptpm_round3 import (  # noqa: F401
    CHILD, ROOT, _kill, _meta, _record, _spawn_sleeper, _wait_until, kill_world)
from tests_ext.test_ext18_gptpm_round4 import (  # noqa: F401
    _begin_upload, _failed_for, _guard_outcome, _in_thread, _no_bin_temps, _raw_dir, _refused, _Reg, _registry,
    _store_record, _writer_outcome, made_records)


@pytest.fixture(autouse=True)
def _registries_empty():
    yield
    assert scope_mod._BUSY == {}, scope_mod._BUSY
    assert scope_mod._WRITERS == [], scope_mod._WRITERS


def _stage_names() -> set[str]:
    d = state_root() / "run" / "tmp"
    return {p.name for p in d.iterdir()} if d.is_dir() else set()


def _inside(path: Path, folder: Path) -> bool:
    p, f = scope_mod._busy_norm(path), scope_mod._busy_norm(folder)
    return p.startswith(f + os.sep)


def _text(call) -> str:
    """Exception text or serialized answer of a call (the gate may turn a refusal into a REFUSED dict)."""
    try:
        return json.dumps(call(), default=str)
    except BaseException as exc:  # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"


def _exec_in_thread(proj: Path):
    """An execution (exec_guard) held by another thread until ``release`` is set."""
    held, release = threading.Event(), threading.Event()

    def execution():
        with scope_mod.exec_guard(proj):
            held.set()
            release.wait(30)

    t = threading.Thread(target=execution)
    t.start()
    assert held.wait(10)
    return t, release


# ============================================================ 08-R5 binary upload: reservation across staging
def test_r5_08_exec_guard_cannot_start_while_legacy_finish_stages_in_project(owner_store, workdir, monkeypatch):
    data = os.urandom(70_000)
    dest = workdir / "staged.png"
    up = _begin_upload(dest, data)
    entered, release, seen = threading.Event(), threading.Event(), {}
    real = bt.binary_upload_finish

    def hooked(upload_id):
        seen["dest"] = bt._load_meta(bt._paths(upload_id)[0])["dest"]
        entered.set()
        assert release.wait(30)
        return real(upload_id)

    monkeypatch.setattr(mod_fs.bt, "binary_upload_finish", hooked)
    t, box = _in_thread(lambda: mod_fs.binary_upload_finish(up))
    assert entered.wait(20)
    try:
        assert Path(seen["dest"]).parent == workdir and ".pdc-bin" in Path(seen["dest"]).name  # stages in project
        assert _guard_outcome(workdir) == "PROJECT_BUSY", "an execution started while staging ran in the project"
    finally:
        release.set()
        t.join(30)
    assert "exc" not in box, box
    assert dest.read_bytes() == data and _no_bin_temps(workdir) == []
    assert _guard_outcome(workdir) == "acquired"  # released after the finish


def test_r5_08_exec_guard_waits_for_finish_and_sees_no_staging_file(owner_store, workdir, monkeypatch):
    data = b"x" * 5000
    up = _begin_upload(workdir / "w.png", data)
    entered, release = threading.Event(), threading.Event()
    real = bt.binary_upload_finish

    def hooked(upload_id):
        entered.set()
        release.wait(30)
        return real(upload_id)

    monkeypatch.setattr(mod_fs.bt, "binary_upload_finish", hooked)
    t, box = _in_thread(lambda: mod_fs.binary_upload_finish(up))
    assert entered.wait(20)
    timer = threading.Timer(0.4, release.set)
    timer.start()
    out = {}

    def guard():
        with scope_mod.exec_guard(workdir, timeout=10):
            out["files"] = sorted(p.name for p in workdir.iterdir())

    g = threading.Thread(target=guard)
    g.start()
    g.join(30)
    t.join(30)
    timer.cancel()
    assert out["files"] == ["w.png"], out  # the execution saw the finished tree, no staging file
    assert (workdir / "w.png").read_bytes() == data


# ============================================================ 08-R5 ssh_download / adb pull: private staging
def test_r5_08_ssh_download_stages_outside_project_and_publishes(owner_store, ssh_env, workdir):
    proj = workdir / "dlproj"
    proj.mkdir()
    dest = proj / "got.bin"
    before = _stage_names()
    seen = {}

    def scp(argv):
        stage = Path(argv[-1])
        seen["stage"] = stage
        seen["listing"] = sorted(p.name for p in proj.iterdir())
        seen["exists"] = stage.is_file()
        stage.write_bytes(b"REMOTE-BYTES")

    ssh_env["on_scp"] = scp
    res = mod_net.ssh_download("box", "/r/got.bin", str(dest))
    assert res.get("status") not in ("REFUSED", "CANCELLED"), res
    stage = seen["stage"]
    assert seen["exists"] and not _inside(stage, proj), stage
    assert _inside(stage, state_root() / "run" / "tmp"), stage
    assert seen["listing"] == [], "a temp file existed in the project during the transfer"
    assert dest.read_bytes() == b"REMOTE-BYTES"
    assert not stage.exists() and _stage_names() == before
    assert sorted(p.name for p in proj.iterdir()) == ["got.bin"]


def test_r5_08_ssh_download_scp_failure_removes_stage_publishes_nothing(owner_store, ssh_env, workdir, monkeypatch):
    dest = workdir / "failed.bin"
    before, seen = _stage_names(), {}

    def failing(alias, local, remote, upload=True, timeout=600):
        seen["stage"] = Path(local)
        Path(local).write_bytes(b"PARTIAL")
        return {"exit_code": 1, "stdout": "", "stderr": "boom", "timed_out": False}

    monkeypatch.setattr(mod_net, "_run_scp", failing)
    res = mod_net.ssh_download("box", "/r/failed.bin", str(dest))
    assert res.get("exit_code") == 1, res
    assert not dest.exists() and not seen["stage"].exists() and _stage_names() == before
    assert _no_bin_temps(workdir) == []


def test_r5_08_ssh_download_publish_refusal_removes_stage_and_never_overwrites(owner_store, ssh_env, workdir):
    dest = workdir / "taken.bin"
    before, seen = _stage_names(), {}

    def scp(argv):
        seen["stage"] = Path(argv[-1])
        Path(argv[-1]).write_bytes(b"REMOTE")
        dest.write_bytes(b"LOCAL-ORIGINAL")  # destination appears during the transfer

    ssh_env["on_scp"] = scp
    assert _refused(lambda: mod_net.ssh_download("box", "/r/taken.bin", str(dest)))
    assert dest.read_bytes() == b"LOCAL-ORIGINAL"
    assert not seen["stage"].exists() and _stage_names() == before
    assert sorted(p.name for p in workdir.iterdir() if p.is_file()) == ["taken.bin"]


def test_r5_08_ssh_download_existing_destination_refused_before_any_transfer(owner_store, ssh_env, workdir):
    dest = workdir / "exists.bin"
    dest.write_bytes(b"KEEP")
    ssh_env["on_scp"] = lambda argv: pytest.fail("scp ran although the destination exists")
    assert "DESTINATION_EXISTS" in _text(lambda: mod_net.ssh_download("box", "/r/exists.bin", str(dest)))
    assert dest.read_bytes() == b"KEEP"


def test_r5_08_ssh_download_during_active_execution_stages_nothing_in_project(owner_store, ssh_env, workdir):
    proj = workdir / "busyproj"
    proj.mkdir()
    dest = proj / "late.bin"
    box, out = {}, {}

    def scp(argv):  # an execution starts while the transfer runs (no reservation is held on the project)
        box["ex"], box["release"] = _exec_in_thread(proj)
        out["listing"] = sorted(p.name for p in proj.iterdir())
        Path(argv[-1]).write_bytes(b"R")
        threading.Timer(0.5, box["release"].set).start()  # the execution ends; publication then proceeds

    ssh_env["on_scp"] = scp
    try:
        res = mod_net.ssh_download("box", "/r/late.bin", str(dest))
    finally:
        box["release"].set()
        box["ex"].join(30)
    assert out["listing"] == [], "a temp file was created in a project with an active execution"
    assert res.get("status") not in ("REFUSED", "CANCELLED") and dest.read_bytes() == b"R", res


def test_r5_08_ssh_download_publish_into_busy_project_refused_and_stage_removed(owner_store, ssh_env, workdir,
                                                                                monkeypatch):
    proj = workdir / "busy2"
    proj.mkdir()
    dest = proj / "never.bin"
    before = _stage_names()
    box = {}

    def scp(argv):
        box["ex"], box["release"] = _exec_in_thread(proj)  # the execution holds the project through publication
        Path(argv[-1]).write_bytes(b"R")

    ssh_env["on_scp"] = scp
    real = scope_mod.write_reservation
    monkeypatch.setattr(mod_net, "write_reservation", lambda *p, timeout=0.3: real(*p, timeout=timeout))
    monkeypatch.setattr(scope_mod, "write_reservation", lambda *p, timeout=0.3: real(*p, timeout=timeout))
    try:
        text = _text(lambda: mod_net.ssh_download("box", "/r/never.bin", str(dest)))
    finally:
        box["release"].set()
        box["ex"].join(30)
    assert "PROJECT_BUSY" in text, text
    assert not dest.exists() and _stage_names() == before and list(proj.iterdir()) == []


def _fake_adb(monkeypatch, seen, *, payload=b"PULLED", exit_code=0):
    def adb(args, serial=None, timeout=30, **kw):
        local = Path(args[-1])
        seen["stage"] = local
        if exit_code == 0:
            local.write_bytes(payload)
        return {"exit_code": exit_code, "stdout": "", "stderr": "adb failed", "timed_out": False}

    monkeypatch.setattr(mod_android, "_adb", adb)


def test_r5_08_adb_pull_stages_privately_publishes_without_overwrite(owner_store, workdir, monkeypatch):
    proj = workdir / "pullproj"
    proj.mkdir()
    seen, before = {}, _stage_names()
    _fake_adb(monkeypatch, seen)
    local = proj / "pulled.bin"
    mod_android._pull_new("SER", "/sdcard/a.bin", local)
    assert local.read_bytes() == b"PULLED"
    assert not _inside(seen["stage"], proj) and _inside(seen["stage"], state_root() / "run" / "tmp")
    assert not seen["stage"].exists() and _stage_names() == before
    assert sorted(p.name for p in proj.iterdir()) == ["pulled.bin"]
    # existing destination: no overwrite without approval, stage removed, original kept
    local.write_bytes(b"ORIGINAL")
    with pytest.raises(ValueError, match="DESTINATION_EXISTS"):
        mod_android._pull_new("SER", "/sdcard/a.bin", local)
    assert local.read_bytes() == b"ORIGINAL" and not seen["stage"].exists() and _stage_names() == before
    # approved replacement path
    mod_android._pull_new("SER", "/sdcard/a.bin", local, replace=True)
    assert local.read_bytes() == b"PULLED" and _stage_names() == before


def test_r5_08_adb_pull_failure_removes_stage_creates_nothing(owner_store, workdir, monkeypatch):
    seen, before = {}, _stage_names()
    _fake_adb(monkeypatch, seen, exit_code=1)
    local = workdir / "nope.bin"
    with pytest.raises(RuntimeError, match="ADB_FAILED"):
        mod_android._pull_new("SER", "/sdcard/a.bin", local)
    assert not local.exists() and not seen["stage"].exists() and _stage_names() == before
    assert _no_bin_temps(workdir) == []


def test_r5_08_adb_pull_during_active_execution_no_temp_in_project(owner_store, workdir, monkeypatch):
    proj = workdir / "pullbusy"
    proj.mkdir()
    ex, release = _exec_in_thread(proj)
    out = {}

    def adb(args, serial=None, timeout=30, **kw):
        out["listing"] = sorted(p.name for p in proj.iterdir())
        Path(args[-1]).write_bytes(b"P")
        release.set()
        return {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False}

    monkeypatch.setattr(mod_android, "_adb", adb)
    try:
        mod_android._pull_new("SER", "/sdcard/a.bin", proj / "p.bin")
    finally:
        release.set()
        ex.join(30)
    assert out["listing"] == [] and (proj / "p.bin").read_bytes() == b"P"


# ============================================================ 06-R5 writers exclude each other on overlapping paths
@pytest.mark.parametrize("label,other", [
    ("equal", lambda base: base),
    ("descendant", lambda base: base / "sub" / "f.txt"),
    ("ancestor", lambda base: base.parent),
])
def test_r5_06_overlapping_writer_from_other_thread_gets_project_busy(workdir, label, other):
    base = workdir / "w"
    base.mkdir()
    with scope_mod.write_reservation(base):
        t0 = time.monotonic()
        assert _writer_outcome(other(base), timeout=0.4) == "PROJECT_BUSY", label
        assert 0.35 <= time.monotonic() - t0 < 5  # waited, bounded
    assert _writer_outcome(other(base)) == "acquired"  # free again


def test_r5_06_disjoint_paths_run_concurrently(workdir):
    a, b = workdir / "a", workdir / "b"
    a.mkdir()
    b.mkdir()
    with scope_mod.write_reservation(a / "x"):
        assert _writer_outcome(b / "y") == "acquired"
        assert _writer_outcome(a / "xx") == "acquired"  # name prefix is not a path overlap


def test_r5_06_waiting_writer_proceeds_once_first_releases(workdir):
    p = workdir / "seq"
    got = {}
    with scope_mod.write_reservation(p):
        def second():
            with scope_mod.write_reservation(p, timeout=10):
                got["v"] = time.monotonic()

        t = threading.Thread(target=second)
        t.start()
        time.sleep(0.3)
        assert "v" not in got
        released = time.monotonic()
    t.join(15)
    assert got["v"] >= released


def test_r5_06_same_thread_nesting_works(workdir):
    p = workdir / "nest"
    with scope_mod.write_reservation(p):
        with scope_mod.write_reservation(p):
            with scope_mod.write_reservation(p / "child", p.parent / "other"):
                assert _writer_outcome(p / "child", timeout=0.2) == "PROJECT_BUSY"
        assert _writer_outcome(p, timeout=0.2) == "PROJECT_BUSY"  # outer still held
    assert _writer_outcome(p) == "acquired"


def test_r5_06_two_path_reservations_in_opposite_order_never_deadlock(workdir):
    a, b = workdir / "da", workdir / "db"
    results, barrier = {}, threading.Barrier(2)

    def worker(name, paths):
        try:
            barrier.wait(10)
            with scope_mod.write_reservation(*paths, timeout=3):
                time.sleep(0.2)
            results[name] = "done"
        except PermissionError as exc:
            results[name] = str(exc)

    ts = [threading.Thread(target=worker, args=("t1", (a, b))), threading.Thread(target=worker, args=("t2", (b, a)))]
    t0 = time.monotonic()
    for t in ts:
        t.start()
    for t in ts:
        t.join(20)
    assert not any(t.is_alive() for t in ts), "deadlock"
    assert time.monotonic() - t0 < 12
    assert set(results.values()) <= {"done", "PROJECT_BUSY"} and len(results) == 2, results
    assert "done" in results.values(), results  # one of them always gets through (all-or-nothing)


def test_r5_06_nested_reservations_in_opposite_order_are_bounded(workdir):
    a, b = workdir / "na", workdir / "nb"
    results, barrier = {}, threading.Barrier(2)

    def worker(name, first, second):
        try:
            with scope_mod.write_reservation(first, timeout=3):
                barrier.wait(10)
                with scope_mod.write_reservation(second, timeout=1):
                    results[name] = "done"
        except PermissionError as exc:
            results[name] = str(exc)

    ts = [threading.Thread(target=worker, args=("t1", a, b)), threading.Thread(target=worker, args=("t2", b, a))]
    for t in ts:
        t.start()
    for t in ts:
        t.join(20)
    assert not any(t.is_alive() for t in ts), "unbounded wait"
    assert set(results.values()) <= {"done", "PROJECT_BUSY"} and len(results) == 2, results


# ============================================================ 06-R5 binary upload: staging object is exclusive
def test_r5_06_other_mediated_writer_cannot_touch_reserved_staging_temp(owner_store, workdir, monkeypatch):
    data = os.urandom(40_000)
    dest = workdir / "excl.png"
    up = _begin_upload(dest, data)
    entered, release, seen = threading.Event(), threading.Event(), {}
    real = bt.binary_upload_finish

    def hooked(upload_id):
        seen["tmp"] = Path(bt._load_meta(bt._paths(upload_id)[0])["dest"])
        entered.set()
        assert release.wait(30)
        return real(upload_id)

    monkeypatch.setattr(mod_fs.bt, "binary_upload_finish", hooked)
    t, box = _in_thread(lambda: mod_fs.binary_upload_finish(up))
    assert entered.wait(20)
    try:
        assert _writer_outcome(seen["tmp"], timeout=0.3) == "PROJECT_BUSY"  # the staging name itself
        assert _writer_outcome(dest, timeout=0.3) == "PROJECT_BUSY"        # and the destination
        assert _writer_outcome(workdir, timeout=0.3) == "PROJECT_BUSY"     # and an ancestor (move/delete)
    finally:
        release.set()
        t.join(30)
    assert "exc" not in box, box
    assert dest.read_bytes() == data


def _tamper_after_legacy(monkeypatch, mutate):
    real = bt.binary_upload_finish

    def hooked(upload_id):
        tmp = Path(bt._load_meta(bt._paths(upload_id)[0])["dest"])
        res = real(upload_id)  # legacy verification done: digest and size are returned
        mutate(tmp)
        return res

    monkeypatch.setattr(mod_fs.bt, "binary_upload_finish", hooked)


@pytest.mark.parametrize("label,mutate", [
    ("same_length", lambda p: p.write_bytes(b"Z" * p.stat().st_size)),
    ("longer", lambda p: p.write_bytes(p.read_bytes() + b"EVIL")),
    ("replaced_by_new_object", lambda p: (p.unlink(), p.write_bytes(b"swapped-in-bytes"))),
])
def test_r5_06_bytes_changed_after_legacy_verification_are_never_published(owner_store, workdir, monkeypatch,
                                                                         label, mutate):
    data = os.urandom(30_000)
    dest = workdir / f"tamper_{label}.png"
    up = _begin_upload(dest, data)
    _tamper_after_legacy(monkeypatch, mutate)
    text = _text(lambda: mod_fs.binary_upload_finish(up))
    assert "CHANGED_AFTER_VERIFICATION" in text or "CHANGED_DURING_OPERATION" in text, text
    assert not dest.exists(), "tampered bytes were published"
    assert _no_bin_temps(workdir) == []


def test_r5_06_same_length_tamper_reports_changed_after_verification(owner_store, workdir, monkeypatch):
    data = os.urandom(10_000)
    dest = workdir / "exact.png"
    up = _begin_upload(dest, data)
    _tamper_after_legacy(monkeypatch, lambda p: p.write_bytes(b"Q" * len(data)))
    assert "CHANGED_AFTER_VERIFICATION" in _text(lambda: mod_fs.binary_upload_finish(up))
    assert not dest.exists()


def test_r5_06_verified_bytes_publish_with_verified_digest_and_size(owner_store, workdir):
    data = os.urandom(123_457)
    dest = workdir / "good.png"
    up = _begin_upload(dest, data)
    res = mod_fs.binary_upload_finish(up)
    assert res["sha256"] == hashlib.sha256(data).hexdigest() and res["bytes"] == len(data)
    assert hashlib.sha256(dest.read_bytes()).hexdigest() == res["sha256"]
    assert _no_bin_temps(workdir) == [] and Path(res["path"]) == dest


def test_r5_06_refusal_after_legacy_finish_cleans_temp_and_keeps_existing(owner_store, workdir):
    dest = workdir / "consumed.png"
    up = _begin_upload(dest, b"DATA")
    dest.write_bytes(b"OCCUPIED")
    assert _refused(lambda: mod_fs.binary_upload_finish(up))
    assert dest.read_bytes() == b"OCCUPIED" and _no_bin_temps(workdir) == []


# ============================================================ 18-R5 identity-aware probe
def test_r5_18_probe_outcome_real_identities():
    me = os.getpid()
    created = procs.creation_time(me)
    assert created
    assert proc_mod.probe_outcome(me, created) == "termination_failed"  # alive, same identity
    assert proc_mod.probe_outcome(me, created + 999) == "identity_changed"
    assert proc_mod.probe_outcome(0x7FFFFFF0, 12345) == "exited"  # no such process
    child = _spawn_sleeper()
    try:
        c = procs.creation_time(child.pid)
        assert proc_mod.probe_outcome(child.pid, c) == "termination_failed"
        child.kill()
        child.wait(10)
        assert proc_mod.probe_outcome(child.pid, c) == "exited"
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(10)


class _K32:
    def __init__(self, handle=1, times_ok=True, exit_ok=True):
        self.handle, self.times_ok, self.exit_ok = handle, times_ok, exit_ok

    def OpenProcess(self, *a):
        return self.handle

    def GetProcessTimes(self, handle, c, e, k, u):
        return self.times_ok

    def GetExitCodeProcess(self, handle, ref):
        return self.exit_ok

    def CloseHandle(self, h):
        return True


def test_r5_18_probe_access_denied_when_open_fails_with_access_denied(monkeypatch):
    monkeypatch.setattr(procs, "k32", lambda: _K32(handle=0))
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 5)  # ERROR_ACCESS_DENIED
    assert proc_mod.probe_outcome(4321, 7) == "access_denied"


def test_r5_18_probe_no_such_process_error_is_exited_not_denied(monkeypatch):
    monkeypatch.setattr(procs, "k32", lambda: _K32(handle=0))
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 87)
    assert proc_mod.probe_outcome(4321, 7) == "exited"


@pytest.mark.parametrize("kw", [{"times_ok": False}, {"exit_ok": False}])
def test_r5_18_probe_query_failure_is_access_denied(monkeypatch, kw):
    monkeypatch.setattr(procs, "k32", lambda: _K32(**kw))
    # the untouched FILETIME reads 0, so recording created=0 reaches the exit-code query
    assert proc_mod.probe_outcome(4321, 0) == "access_denied"


# ============================================================ 18-R5 _tree_problem uses the identity-aware probe
def _probe_map(monkeypatch, mapping):
    def probe(pid, created):
        v = mapping[pid]
        if isinstance(v, BaseException):
            raise v
        return v

    monkeypatch.setattr(proc_mod, "probe_outcome", probe)


@pytest.mark.parametrize("outcome,root_expect", [
    ("termination_failed", "ROOT_STILL_ALIVE"), ("access_denied", "ROOT_UNVERIFIED"),
    ("exited", None), ("identity_changed", None)])
def test_r5_18_tree_problem_root(monkeypatch, outcome, root_expect):
    _probe_map(monkeypatch, {1111: outcome})
    assert mod_terminal._tree_problem(_meta(pid=1111, created=5)) == root_expect


@pytest.mark.parametrize("outcome,expect", [
    ("termination_failed", "ORPHAN_ALIVE"), ("access_denied", "ORPHAN_UNVERIFIED"),
    ("exited", None), ("identity_changed", None)])
def test_r5_18_tree_problem_orphan(monkeypatch, outcome, expect):
    _probe_map(monkeypatch, {1111: "exited", 2222: outcome})
    meta = _meta(pid=1111, created=5, orphans=[{"pid": 2222, "created": 6}])
    assert mod_terminal._tree_problem(meta) == expect


def test_r5_18_tree_problem_query_exception_is_unverified_never_clear(monkeypatch):
    _probe_map(monkeypatch, {1111: OSError("query failed")})
    assert mod_terminal._tree_problem(_meta(pid=1111, created=5)) == "ROOT_UNVERIFIED"
    _probe_map(monkeypatch, {1111: "exited", 2222: RuntimeError("boom")})
    meta = _meta(pid=1111, created=5, orphans=[{"pid": 2222, "created": 6}])
    assert mod_terminal._tree_problem(meta) == "ORPHAN_UNVERIFIED"


def test_r5_18_tree_problem_ignores_boolean_is_alive(monkeypatch):
    """A process that cannot be opened is NOT gone: the old procs.is_alive said False for it."""
    monkeypatch.setattr(procs, "is_alive", lambda *a, **k: False)
    _probe_map(monkeypatch, {1111: "access_denied"})
    assert mod_terminal._tree_problem(_meta(pid=1111, created=5)) == "ROOT_UNVERIFIED"


def test_r5_18_stop_verified_unverifiable_root_is_stop_incomplete(monkeypatch, made_records):
    meta = _record(state="exited_unknown", exit_code=None, pid=1111, created=5, job_name=None)
    _store_record(made_records, meta)
    _probe_map(monkeypatch, {1111: "access_denied"})
    monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: {"status": "STOPPED"})
    monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: False)
    res = mod_terminal._stop_verified(pt.Managed(meta), "test")
    assert res["status"] == "STOP_INCOMPLETE" and res.get("stop_incomplete") == "ROOT_UNVERIFIED", res


# ============================================================ 18-R5 snapshot before the legacy stop
def _kill_child(child):
    if child.poll() is None:
        child.kill()
    child.wait(10)


def _write_durable(meta):
    (state_subdir("procs") / meta["id"] / "meta.json").write_text(json.dumps(meta), encoding="utf-8")


def _forgetful_stop(m, reason):  # legacy processing loses the orphan record in memory AND on disk
    m.meta["orphans"] = []
    _write_durable(m.meta)
    return {"status": "STOPPED"}


def _rewriting_stop(m, reason):  # pretends the root is somebody else now
    m.meta["pid"], m.meta["created"] = 999951, 7
    _write_durable(m.meta)
    return {"status": "STOPPED"}


def test_r5_18_legacy_stop_dropping_orphan_list_cannot_hide_survivor(made_records, monkeypatch):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        meta = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None,
                       orphans=[{"pid": child.pid, "created": created}])
        _store_record(made_records, meta)
        monkeypatch.setattr(mod_terminal, "stop_managed", _forgetful_stop)
        res = mod_terminal._stop_verified(pt.Managed(meta), "test")
        assert _wait_until(lambda: child.poll() is not None, 10), "snapshot identity was not terminated"
        assert res["status"] == "STOPPED", res
    finally:
        _kill_child(child)


def test_r5_18_legacy_stop_dropping_orphan_with_unkillable_survivor_is_incomplete(made_records, monkeypatch):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        meta = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None,
                       orphans=[{"pid": child.pid, "created": created}])
        _store_record(made_records, meta)
        monkeypatch.setattr(mod_terminal, "stop_managed", _forgetful_stop)
        monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: False)
        res = mod_terminal._stop_verified(pt.Managed(meta), "test")
        assert res["status"] == "STOP_INCOMPLETE", res
        assert child.poll() is None  # the survivor was neither killed nor reported clean
    finally:
        _kill_child(child)


def test_r5_18_legacy_stop_rewriting_root_identity_cannot_hide_survivor(made_records, monkeypatch):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        meta = _record(state="exited_unknown", exit_code=None, pid=child.pid, created=created, job_name=None)
        _store_record(made_records, meta)
        monkeypatch.setattr(mod_terminal, "stop_managed", _rewriting_stop)
        res = mod_terminal._stop_verified(pt.Managed(meta), "test")
        assert _wait_until(lambda: child.poll() is not None, 10), "the snapshot root identity was not terminated"
        assert res["status"] == "STOPPED", res
    finally:
        _kill_child(child)


def test_r5_18_legacy_stop_rewriting_root_identity_unkillable_is_incomplete(made_records, monkeypatch):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        meta = _record(state="exited_unknown", exit_code=None, pid=child.pid, created=created, job_name=None)
        _store_record(made_records, meta)
        monkeypatch.setattr(mod_terminal, "stop_managed", _rewriting_stop)
        monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: False)
        res = mod_terminal._stop_verified(pt.Managed(meta), "test")
        assert res["status"] == "STOP_INCOMPLETE" and child.poll() is None, res
    finally:
        _kill_child(child)


def test_r5_18_mod_system_probe_alias_is_shared_patchable_and_used_by_kill(kill_world, monkeypatch):
    assert mod_system._probe_outcome is proc_mod.probe_outcome
    kill_world["refuse"] = {ROOT}
    calls = []
    monkeypatch.setattr(mod_system, "_probe_outcome",
                        lambda pid, created: calls.append((pid, created)) or "access_denied")
    out = _kill()
    assert calls and calls[0][0] == ROOT, calls
    assert out["status"] == "PARTIAL" and out["root_outcome"] == "access_denied", out


# ============================================================ 17-R5 _reread_meta: durable evidence only
def test_r5_17_reread_meta_valid_record_returned(made_records):
    meta = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    _store_record(made_records, meta)
    got = mod_terminal._reread_meta(pt.Managed(meta))
    assert isinstance(got, dict) and got["id"] == meta["id"]


def _durable_variant(made, label):
    mem = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    folder = state_subdir("procs") / mem["id"]
    folder.mkdir(parents=True)
    made.append(folder)
    target = folder / "meta.json"
    if label == "garbage":
        target.write_text("{not json", encoding="utf-8")
    elif label == "json_null":
        target.write_text("null", encoding="utf-8")
    elif label == "list":
        target.write_text("[1]", encoding="utf-8")
    elif label == "schema_failure":
        target.write_text(json.dumps({k: v for k, v in mem.items() if k != "state"}), encoding="utf-8")
    elif label == "id_mismatch":
        target.write_text(json.dumps({**mem, "id": "prc-" + "b" * 12}), encoding="utf-8")
    elif label == "unreadable_dir":
        target.mkdir()
    return mem


@pytest.mark.parametrize("label", ["missing_file", "garbage", "json_null", "schema_failure", "id_mismatch",
                                   "unreadable_dir", "list"])
def test_r5_17_reread_meta_none_without_in_memory_fallback(made_records, label):
    mem = _durable_variant(made_records, label)
    assert mod_terminal._reread_meta(pt.Managed(mem)) is None, label


@pytest.mark.parametrize("label", ["missing_file", "garbage", "json_null", "schema_failure", "id_mismatch"])
def test_r5_17_stop_verified_unreadable_durable_record_is_metadata_unreadable(made_records, monkeypatch, label):
    mem = _durable_variant(made_records, label)
    monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: {"status": "STOPPED"})
    res = mod_terminal._stop_verified(pt.Managed(mem), "test")
    assert res["status"] == "STOP_INCOMPLETE" and res.get("stop_incomplete") == "METADATA_UNREADABLE", res


def test_r5_17_stop_verified_valid_durable_record_is_stopped(made_records, monkeypatch):
    mem = _record(state="exited", exit_code=0, pid=999950, created=5, job_name=None)
    _store_record(made_records, mem)
    monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: {"status": "STOPPED"})
    assert mod_terminal._stop_verified(pt.Managed(mem), "test")["status"] == "STOPPED"


def test_r5_17_recovered_entry_with_corrupt_durable_meta_is_failed_not_verified(made_records, monkeypatch):
    secret = "SECRET-" + os.urandom(6).hex()
    meta = _record(state="running", pid=999973, created=5, job_name=None, recovered=True)
    folder = _store_record(made_records, meta)
    _registry(monkeypatch, {meta["id"]: _Reg(meta)})
    calls = []

    def stop_then_corrupt(m, reason):  # claims success, then the durable record is garbage
        calls.append(1)
        m.meta["state"] = "exited"
        (folder / "meta.json").write_text("{corrupt " + secret, encoding="utf-8")
        return {"status": "STOPPED"}

    monkeypatch.setattr(mod_terminal, "_stop_verified", stop_then_corrupt)
    res = mod_terminal.reconcile_orphans()
    # PM-S1-18-R7: REGISTRY_RESOLVED (identities proven gone) is not a store verdict
    assert not [r for r in res["stopped"] if r.get("id") == meta["id"] and r.get("status") != "REGISTRY_RESOLVED"], res
    rows = _failed_for(res, meta["id"])
    reg_rows = [r for r in rows if r.get("status") == "STOP_INCOMPLETE" and r.get("problem") == "METADATA_UNREADABLE"]
    assert reg_rows, rows
    assert all(set(r) <= {"id", "pid", "state", "status", "problem", "error", "record"} for r in rows), rows
    assert secret not in json.dumps(res), "record content leaked into the report"
    assert calls == [1]
    walk = [r for r in rows if r.get("record") == f"{meta['id']}/meta.json" and r.get("status") == "UNVERIFIABLE"]
    assert walk, ("the entry must also be reported by the store walk (not in verified_ids)", rows)


def test_r5_17_valid_clean_recovered_entry_verified_and_not_walked_twice(made_records, monkeypatch):
    meta = _record(state="running", pid=999974, created=5, job_name=None, recovered=True)
    folder = _store_record(made_records, meta)
    _registry(monkeypatch, {meta["id"]: _Reg(meta)})
    calls = []

    def clean_stop(m, reason):
        calls.append(1)
        m.meta["state"] = "exited"
        (folder / "meta.json").write_text(json.dumps(m.meta), encoding="utf-8")
        return {"status": "STOPPED"}

    monkeypatch.setattr(mod_terminal, "_stop_verified", clean_stop)
    res = mod_terminal.reconcile_orphans()
    assert [r["id"] for r in res["stopped"] if r.get("id") == meta["id"] and r.get("status") != "REGISTRY_RESOLVED"]         == [meta["id"]], res  # (R7: REGISTRY_RESOLVED rows are registry rows, not store rows)
    assert not _failed_for(res, meta["id"]), res
    assert calls == [1]


def test_r5_17_store_walk_entry_with_unreadable_durable_record_is_failed(made_records):
    name = _raw_dir(made_records, meta_text="{broken")
    res = mod_terminal.reconcile_orphans()
    assert _failed_for(res, name), res


def test_r5_17_unreconciled_failure_still_refuses_server_start(server_main, monkeypatch):
    monkeypatch.setattr(server_main["mod_terminal"], "reconcile_orphans",
                        lambda: {"stopped": [], "failed": [{"id": "x", "status": "STOP_INCOMPLETE",
                                                            "problem": "METADATA_UNREADABLE"}]})
    with pytest.raises(SystemExit) as ei:
        server_main["server"].main()
    assert ei.value.code not in (0, None)
    assert server_main["started"] == []
