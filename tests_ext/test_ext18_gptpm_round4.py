"""GPT-PM round 4 (request 5b7c1e9a on 90397c2, findings 06/08/14/17/18/27-R4): negative evidence for the fixes.

Written from the findings text (.harness/gptpm_round4.md), not from the implementation. Real child processes are
harmless python sleepers started (and always killed) by the tests; everything else is faked with monkeypatch.
State lives in the conftest temp roots only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sys
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from pdc_ext import audit, gate as gate_mod, proc, scope as scope_mod, state_root
from pdc_ext import mod_fs, mod_system, mod_terminal
from pdc_ext.gate import GATE, Cancelled, current_op, gated
from pdc_ext.modules import with_parents

from dc_v2 import binary_transfer as bt
from dc_v2.winops import process_tools as pt
from dc_v2.winops import procs
from dc_v2.winops.common import grant_approval, state_subdir

from personal_dc.policy import PolicyError
from tests_ext.conftest import PASSPHRASE
from tests_ext.test_ext17_gptpm_round3 import (  # noqa: F401  (fixtures and helpers)
    CHILD, LATE, ROOT, _FakeJob, _inspection_tool, _kill, _meta, _record, _spawn_sleeper, _unregister,
    _wait_until, _uniq, kill_world, proc_store)


@pytest.fixture(autouse=True)
def _registries_empty():
    yield
    assert scope_mod._BUSY == {}, scope_mod._BUSY
    assert scope_mod._WRITERS == [], scope_mod._WRITERS


# ======================================================================== 08-R4 shared write reservation
def _in_thread(fn):
    box = {}

    def go():
        try:
            box["res"] = fn()
        except BaseException as exc:  # noqa: BLE001
            box["exc"] = exc

    t = threading.Thread(target=go, daemon=True)
    t.start()
    return t, box


def _guard_outcome(root, timeout: float = 0.3) -> str:
    """Try to start an execution on ``root`` from ANOTHER thread."""
    out = {}

    def go():
        try:
            with scope_mod.exec_guard(root, timeout=timeout):
                out["v"] = "acquired"
        except PermissionError as exc:
            out["v"] = str(exc)

    t = threading.Thread(target=go)
    t.start()
    t.join(15)
    return out.get("v", "no-answer")


def _writer_outcome(path, timeout: float = 0.3) -> str:
    out = {}

    def go():
        try:
            with scope_mod.write_reservation(path, timeout=timeout):
                out["v"] = "acquired"
        except PermissionError as exc:
            out["v"] = str(exc)

    t = threading.Thread(target=go)
    t.start()
    t.join(15)
    return out.get("v", "no-answer")


def test_r4_08_writer_holding_reservation_makes_exec_guard_wait_then_busy(workdir):
    proj = workdir / "wproj"
    proj.mkdir()
    entered, release = threading.Event(), threading.Event()

    def writer():
        with scope_mod.write_reservation(proj / "f.txt"):
            entered.set()
            assert release.wait(20)

    t, box = _in_thread(writer)
    assert entered.wait(10)
    t0 = time.monotonic()
    with pytest.raises(PermissionError, match="PROJECT_BUSY"):
        with scope_mod.exec_guard(proj, timeout=0.3):
            pass
    assert 0.25 <= time.monotonic() - t0 < 5
    release.set()
    t.join(10)
    assert "exc" not in box, box
    with scope_mod.exec_guard(proj, timeout=0.3):  # free again once the writer is done
        pass


def test_r4_08_exec_guard_waits_for_a_writer_that_finishes_in_time(workdir):
    proj = workdir / "wait_proj"
    proj.mkdir()
    entered = threading.Event()

    def writer():
        with scope_mod.write_reservation(proj / "f.txt"):
            entered.set()
            time.sleep(0.4)

    t, _ = _in_thread(writer)
    assert entered.wait(10)
    with scope_mod.exec_guard(proj, timeout=5):  # waits, then registers: the writer was never overlapped
        assert scope_mod._WRITERS == []
    t.join(10)


def test_r4_08_writer_paused_inside_publish_after_pre_publish_blocks_execution(owner_store, workdir, monkeypatch):
    proj = workdir / "pubproj"
    proj.mkdir()
    dest = proj / "out.txt"
    dest.write_bytes(b"OLD")
    tmp, fh = scope_mod.temp_beside(dest)
    with fh:
        fh.write(b"NEW")
    entered, release = threading.Event(), threading.Event()
    real_replace = os.replace

    def paused_replace(src, dst, *a, **k):
        if Path(dst) == dest:
            entered.set()  # _pre_publish already passed: this is the mutation window
            assert release.wait(20)
        return real_replace(src, dst, *a, **k)

    monkeypatch.setattr(os, "replace", paused_replace)
    t, box = _in_thread(lambda: scope_mod.publish(tmp, dest, replace=True))
    assert entered.wait(10)
    try:
        assert _guard_outcome(proj) == "PROJECT_BUSY", "an execution started while a publication was mid-mutation"
        assert dest.read_bytes() == b"OLD"
    finally:
        release.set()
        t.join(10)
    assert "exc" not in box, box
    assert dest.read_bytes() == b"NEW"
    assert _guard_outcome(proj) == "acquired"


def test_r4_08_publish_new_link_window_blocks_execution(owner_store, workdir, monkeypatch):
    proj = workdir / "linkproj"
    proj.mkdir()
    dest = proj / "linked.txt"
    tmp, fh = scope_mod.temp_beside(dest)
    with fh:
        fh.write(b"LINKED")
    entered, release = threading.Event(), threading.Event()
    real_link = os.link

    def paused_link(src, dst, *a, **k):
        if Path(dst) == dest:
            entered.set()
            assert release.wait(20)
        return real_link(src, dst, *a, **k)

    monkeypatch.setattr(os, "link", paused_link)
    t, box = _in_thread(lambda: scope_mod.publish_new(tmp, dest))
    assert entered.wait(10)
    try:
        assert _guard_outcome(proj) == "PROJECT_BUSY"
    finally:
        release.set()
        t.join(10)
    assert "exc" not in box, box
    assert dest.read_bytes() == b"LINKED"


def test_r4_08_once_exec_guard_is_active_a_new_writer_cannot_start(workdir):
    proj = workdir / "gproj"
    proj.mkdir()
    with scope_mod.exec_guard(proj):
        t0 = time.monotonic()
        assert _writer_outcome(proj / "sub" / "f.txt") == "PROJECT_BUSY"
        assert time.monotonic() - t0 >= 0.25
        assert _writer_outcome(proj) == "PROJECT_BUSY"  # the root itself
        assert _writer_outcome(workdir) == "PROJECT_BUSY"  # an ancestor (move/delete of the project)
        assert _writer_outcome(workdir / "unrelated.txt") == "acquired"
    assert _writer_outcome(proj / "f.txt") == "acquired"


@pytest.mark.parametrize("parent_first", [True, False])
def test_r4_08_overlapping_parent_child_executions_exclude_each_other(workdir, parent_first):
    parent, child = workdir / "par", workdir / "par" / "child"
    child.mkdir(parents=True)
    first, second = (parent, child) if parent_first else (child, parent)
    with scope_mod.exec_guard(first):
        assert _guard_outcome(second) == "PROJECT_BUSY"
        assert _guard_outcome(first) == "PROJECT_BUSY"
    assert _guard_outcome(second) == "acquired"


def test_r4_08_disjoint_projects_run_concurrently(workdir):
    a, b = workdir / "pa", workdir / "pb"
    a.mkdir()
    b.mkdir()
    with scope_mod.exec_guard(a):
        assert _guard_outcome(b) == "acquired"


def test_r4_08_reentrancy_same_thread_does_not_deadlock(workdir):
    proj = workdir / "rproj"
    proj.mkdir()
    t0 = time.monotonic()
    with scope_mod.exec_guard(proj):
        with scope_mod.exec_guard(proj):
            with scope_mod.exec_guard(proj / "inner" if (proj / "inner").mkdir() is None else proj):
                pass
        assert _writer_outcome(proj / "x") == "PROJECT_BUSY"
    with scope_mod.write_reservation(proj / "a", proj / "b"):
        with scope_mod.write_reservation(proj / "a"):
            with scope_mod.write_reservation(proj / "c", proj / "a"):
                assert len(scope_mod._WRITERS) == 3
        assert len(scope_mod._WRITERS) == 2  # a, b still held; c released
    assert scope_mod._WRITERS == [] and scope_mod._BUSY == {}
    assert time.monotonic() - t0 < 4, "re-entrant acquisition waited for a timeout"


def test_r4_08_disjoint_writers_run_together_overlapping_exclude_and_registries_empty_after_error(workdir):
    # PM-S1-06-R5 (intended change): writers on the SAME path now exclude each other; disjoint paths do not
    proj = workdir / "mproj"
    proj.mkdir()
    with scope_mod.write_reservation(proj / "a"):
        assert _writer_outcome(proj / "a") == "PROJECT_BUSY"
        assert _writer_outcome(proj / "b") == "acquired"
    with pytest.raises(RuntimeError):
        with scope_mod.write_reservation(proj / "a"):
            raise RuntimeError("boom")
    with pytest.raises(RuntimeError):
        with scope_mod.exec_guard(proj):
            raise RuntimeError("boom")
    assert scope_mod._WRITERS == [] and scope_mod._BUSY == {}


def test_r4_08_timeout_failure_leaves_no_registration(workdir):
    proj = workdir / "tproj"
    proj.mkdir()
    entered, release = threading.Event(), threading.Event()

    def holder():
        with scope_mod.exec_guard(proj):
            entered.set()
            release.wait(20)

    t, _ = _in_thread(holder)
    assert entered.wait(10)
    with pytest.raises(PermissionError, match="PROJECT_BUSY"):
        with scope_mod.write_reservation(proj / "f", timeout=0.2):
            pass
    assert scope_mod._WRITERS == []
    release.set()
    t.join(10)


# ---- the mutation itself happens under the reservation (probe from another thread INSIDE the mutation)
class _Probe:
    def __init__(self, root: Path):
        self.root, self.seen = root, []

    def __call__(self) -> None:
        self.seen.append(_guard_outcome(self.root))


@pytest.fixture
def mutation_project(owner_store, workdir):
    proj = workdir / "mutproj"
    proj.mkdir()
    return proj


def test_r4_08_fs_move_holds_reservation_through_rename(mutation_project, workdir, monkeypatch):
    src, dst = workdir / "mv_src.txt", mutation_project / "moved.txt"
    src.write_text("m", encoding="utf-8")
    probe = _Probe(mutation_project)
    real = os.rename

    def spy(a, b, *x, **k):
        if Path(b) == dst:
            probe()
        return real(a, b, *x, **k)

    monkeypatch.setattr(os, "rename", spy)
    res = mod_fs.fs_move(str(src), str(dst))
    assert res.get("status") not in ("REFUSED", "CANCELLED"), res
    assert probe.seen == ["PROJECT_BUSY"], probe.seen
    assert dst.read_text(encoding="utf-8") == "m"


def test_r4_08_fs_move_replace_holds_reservation_through_replace(mutation_project, workdir, monkeypatch):
    src, dst = workdir / "mv2_src.txt", mutation_project / "exists.txt"
    src.write_text("new", encoding="utf-8")
    dst.write_text("old", encoding="utf-8")
    probe = _Probe(mutation_project)
    real = os.replace

    def spy(a, b, *x, **k):
        if Path(b) == dst:
            probe()
        return real(a, b, *x, **k)

    monkeypatch.setattr(os, "replace", spy)
    res = mod_fs.fs_move(str(src), str(dst), overwrite=True)
    assert res["status"] == "APPROVAL_REQUIRED", res
    grant_approval(res["approval_id"], 900, grantor="test")
    res = mod_fs.fs_move(str(src), str(dst), overwrite=True, approval_id=res["approval_id"])
    assert res.get("status") not in ("REFUSED", "CANCELLED"), res
    assert probe.seen == ["PROJECT_BUSY"], probe.seen
    assert dst.read_text(encoding="utf-8") == "new"


def test_r4_08_fs_delete_holds_reservation_through_removal(mutation_project, monkeypatch):
    victim = mutation_project / "victim.txt"
    victim.write_text("v", encoding="utf-8")
    probe = _Probe(mutation_project)

    def fake_recycle(path):
        probe()
        os.unlink(path)

    monkeypatch.setattr(mod_fs, "_recycle_available", lambda p: None)
    monkeypatch.setattr(mod_fs, "_recycle", fake_recycle)
    res = mod_fs.fs_delete(str(victim))
    assert res["status"] == "APPROVAL_REQUIRED", res
    grant_approval(res["approval_id"], 900, grantor="test")
    res = mod_fs.fs_delete(str(victim), approval_id=res["approval_id"])
    assert res.get("exists_after") is False, res
    assert probe.seen == ["PROJECT_BUSY"], probe.seen


def test_r4_08_replace_text_holds_reservation_through_modification(mutation_project, monkeypatch):
    f = mutation_project / "edit.txt"
    f.write_text("abc", encoding="utf-8")
    probe = _Probe(mutation_project)

    def fake(path, old, new, expected):
        probe()
        return {"ok": True}

    monkeypatch.setattr(mod_fs.v1, "replace_text", fake)
    res = mod_fs.replace_text(str(f), "a", "b")
    assert res["status"] == "APPROVAL_REQUIRED", res
    grant_approval(res["approval_id"], 900, grantor="test")
    res = mod_fs.replace_text(str(f), "a", "b", approval_id=res["approval_id"])
    assert res.get("ok") is True, res
    assert probe.seen == ["PROJECT_BUSY"], probe.seen


def test_r4_08_create_directory_holds_reservation_through_creation(mutation_project, monkeypatch):
    target = mutation_project / "newdir" / "deeper"
    probe = _Probe(mutation_project)
    real = mod_fs.v1.create_directory

    def fake(path):
        probe()
        return real(path)

    monkeypatch.setattr(mod_fs.v1, "create_directory", fake)
    res = mod_fs.create_directory(str(target))
    assert res.get("status") not in ("REFUSED", "CANCELLED"), res
    assert probe.seen == ["PROJECT_BUSY"], probe.seen
    assert target.is_dir()


def test_r4_08_zip_extract_holds_reservation_through_publication(mutation_project, workdir, monkeypatch):
    import zipfile

    z = workdir / "res.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("a.txt", b"A")
    dest = mutation_project / "unz"
    probe = _Probe(mutation_project)
    real = os.rename

    def spy(a, b, *x, **k):
        if Path(b) == dest:
            probe()
        return real(a, b, *x, **k)

    monkeypatch.setattr(os, "rename", spy)
    res = mod_fs.fs_archive_extract(str(z), str(dest))
    assert res.get("status") not in ("REFUSED", "CANCELLED"), res
    assert probe.seen == ["PROJECT_BUSY"], probe.seen
    assert (dest / "a.txt").read_bytes() == b"A"


def test_r4_08_write_text_file_and_copy_hold_reservation(mutation_project, workdir, monkeypatch):
    src = workdir / "cp_s.txt"
    src.write_text("c", encoding="utf-8")
    dst = mutation_project / "copied.txt"
    probe = _Probe(mutation_project)
    real = os.link

    def spy(a, b, *x, **k):
        if Path(b) == dst:
            probe()
        return real(a, b, *x, **k)

    monkeypatch.setattr(os, "link", spy)
    res = mod_fs.fs_copy(str(src), str(dst))
    assert res.get("status") not in ("REFUSED", "CANCELLED"), res
    assert probe.seen == ["PROJECT_BUSY"], probe.seen


# ======================================================================== 06-R4 binary_upload_finish
def _begin_upload(dest: Path, data: bytes, sha: str | None = None) -> str:
    begun = mod_fs.binary_upload_begin(str(dest), len(data), sha or hashlib.sha256(data).hexdigest())
    assert begun.get("status") != "REFUSED", begun
    up = begun["upload_id"]
    for off in range(0, len(data), 32_768):
        sent = mod_fs.binary_upload_chunk(up, off, base64.b64encode(data[off:off + 32_768]).decode())
        assert sent.get("status") != "REFUSED", sent
    return up


def _refused(call) -> bool:
    """The call was refused: raised, or answered REFUSED/CANCELLED by the gate."""
    try:
        res = call()
    except (ValueError, PermissionError, Cancelled, FileExistsError):
        return True
    return isinstance(res, dict) and res.get("status") in ("REFUSED", "CANCELLED")


def _no_bin_temps(folder: Path) -> list[str]:
    return [p.name for p in folder.iterdir() if ".pdc-bin" in p.name or p.name.endswith(".pdc-tmp")
            or p.name.endswith(".pdc-part")]


def _hook_legacy_finish(monkeypatch, action):
    real = bt.binary_upload_finish

    def hooked(upload_id):
        action()  # the state changes DURING the legacy copy
        return real(upload_id)

    monkeypatch.setattr(mod_fs.bt, "binary_upload_finish", hooked)


def test_r4_06_normal_upload_publishes_exact_bytes(owner_store, workdir):
    data = os.urandom(200_000)
    dest = workdir / "ok_up.png"
    up = _begin_upload(dest, data)
    res = mod_fs.binary_upload_finish(up)
    assert res.get("status") not in ("REFUSED", "CANCELLED"), res
    assert dest.read_bytes() == data
    assert res["sha256"] == hashlib.sha256(data).hexdigest() and res["bytes"] == len(data)
    assert Path(res["path"]) == dest
    assert _no_bin_temps(workdir) == []
    assert not bt._paths(up)[0].exists(), "upload metadata left behind after a successful finish"


def test_r4_06_existing_destination_never_overwritten(owner_store, workdir):
    dest = workdir / "exists_up.png"
    up = _begin_upload(dest, b"NEWBYTES")
    dest.write_bytes(b"ORIGINAL")
    with pytest.raises(FileExistsError, match="TARGET_EXISTS_NO_OVERWRITE"):
        mod_fs.binary_upload_finish(up)
    assert dest.read_bytes() == b"ORIGINAL"
    assert _no_bin_temps(workdir) == []


def test_r4_06_destination_appearing_during_legacy_copy_not_overwritten(owner_store, workdir, monkeypatch):
    dest = workdir / "race_up.png"
    up = _begin_upload(dest, b"NEWBYTES")
    _hook_legacy_finish(monkeypatch, lambda: dest.write_bytes(b"RACER"))
    with pytest.raises((ValueError, FileExistsError)):
        mod_fs.binary_upload_finish(up)
    assert dest.read_bytes() == b"RACER"
    assert _no_bin_temps(workdir) == []


def test_r4_06_scope_narrowed_during_legacy_copy_refused_no_file_no_temp(owner_store, workdir, monkeypatch):
    other = workdir / "elsewhere"
    other.mkdir()
    dest = workdir / "scope_up.png"
    up = _begin_upload(dest, b"SCOPEBYTES")
    _hook_legacy_finish(monkeypatch, lambda: owner_store.set_scope("fs_roots", [str(other)], actor="tray"))
    assert _refused(lambda: mod_fs.binary_upload_finish(up))
    assert not dest.exists()
    assert _no_bin_temps(workdir) == []


def test_r4_06_emergency_stop_during_legacy_copy_refused_no_file_no_temp(owner_store, workdir, monkeypatch):
    dest = workdir / "estop_up.png"
    up = _begin_upload(dest, b"ESTOPBYTES")
    _hook_legacy_finish(monkeypatch, lambda: owner_store.emergency_stop(actor="tray"))
    res = mod_fs.binary_upload_finish(up)
    assert res.get("status") in ("CANCELLED", "REFUSED"), res
    assert not dest.exists()
    assert _no_bin_temps(workdir) == []


def test_r4_06_exec_guard_cannot_register_during_legacy_copy_upload_still_publishes(owner_store, workdir, monkeypatch):
    # PM-S1-08-R5 (intended change): the reservation covers the legacy copy, so an execution cannot start meanwhile
    proj = workdir / "uproj"
    proj.mkdir()
    dest = proj / "guard_up.png"
    up = _begin_upload(dest, b"GUARDBYTES")
    seen = {}

    def try_start():
        seen["outcome"] = _guard_outcome(proj)

    _hook_legacy_finish(monkeypatch, try_start)
    res = mod_fs.binary_upload_finish(up)
    assert seen["outcome"] == "PROJECT_BUSY", seen
    assert res.get("status") not in ("REFUSED", "CANCELLED"), res
    assert dest.read_bytes() == b"GUARDBYTES"
    assert _no_bin_temps(proj) == []


def test_r4_06_metadata_dest_restored_when_legacy_fails(owner_store, workdir):
    data = b"WRONGHASHDATA"
    dest = workdir / "bad_sha_up.png"
    up = _begin_upload(dest, data, sha="0" * 64)
    with pytest.raises(Exception, match="SHA256_MISMATCH"):
        mod_fs.binary_upload_finish(up)
    meta = bt._load_meta(bt._paths(up)[0])
    assert meta["dest"] == str(dest), meta["dest"]
    assert not dest.exists() and _no_bin_temps(workdir) == []
    mod_fs.binary_upload_abort(up)


def test_r4_06_state_changed_between_status_and_swap_refused(owner_store, workdir, monkeypatch):
    dest = workdir / "chg_up.png"
    up = _begin_upload(dest, b"CHG")
    # the status read (path used for the scope checks) and the metadata read under the lock disagree
    monkeypatch.setattr(mod_fs.bt, "binary_upload_status", lambda uid: {"path": str(workdir / "other_up.png")})
    with pytest.raises(ValueError, match="UPLOAD_STATE_CHANGED"):
        mod_fs.binary_upload_finish(up)
    monkeypatch.undo()
    assert not dest.exists() and not (workdir / "other_up.png").exists()


# ======================================================================== 18-R4 _stop_verified kills the root
def _store_record(made: list, meta: dict) -> Path:
    folder = state_subdir("procs") / meta["id"]
    folder.mkdir(parents=True)
    made.append(folder)
    (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return folder


@pytest.fixture
def made_records():
    made: list[Path] = []
    yield made
    for f in made:
        shutil.rmtree(f, ignore_errors=True)


def _terminal_record(child, **kw) -> dict:
    created = procs.creation_time(child.pid)
    assert created
    return _record(state="exited_unknown", exit_code=None, pid=child.pid, created=created, job_name=None, **kw)


def _kill_child(child) -> None:
    if child.poll() is None:
        child.kill()
    child.wait(10)


def test_r4_18_surviving_root_terminated_by_identity_and_verified(made_records):
    child = _spawn_sleeper()
    try:
        meta = _terminal_record(child)
        _store_record(made_records, meta)
        managed = pt.Managed(meta)
        assert mod_terminal._tree_problem(meta) == "ROOT_STILL_ALIVE"
        res = mod_terminal._stop_verified(managed, "test")
        assert res["status"] in ("STOPPED", "ALREADY_EXITED"), res
        assert child.wait(10) is not None, "the original root is still alive"
        assert mod_terminal._tree_problem(mod_terminal._reread_meta(managed)) is None
    finally:
        _kill_child(child)


def test_r4_18_root_that_cannot_be_killed_is_stop_incomplete_and_watcher_retries(owner_store, made_records,
                                                                                  monkeypatch):
    child = _spawn_sleeper()
    try:
        meta = _terminal_record(child)
        _store_record(made_records, meta)
        managed = pt.Managed(meta)
        monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: False)
        res = mod_terminal._stop_verified(managed, "test")
        assert res["status"] == "STOP_INCOMPLETE" and "ROOT_STILL_ALIVE" in str(res.get("stop_incomplete")), res
        assert child.poll() is None
        # the watcher keeps the op registered and retries up to CANCEL_MAX_ATTEMPTS
        attempts, box = [], {}

        @gated({"terminal"}, name=_uniq("bg4"))
        def tool() -> dict:
            box["job"] = GATE.adopt_background(
                current_op(), "bg", lambda: attempts.append(1) or mod_terminal._stop_verified(managed, "w"),
                lambda: mod_terminal._background_done(managed))
            return {"started": True}

        tool()
        job = box["job"]
        try:
            registered = []
            for _ in range(12):
                GATE.sweep()
                with GATE.lock:
                    registered.append(job.id in GATE.ops)
                if not registered[-1]:
                    break
            assert False in registered and registered.index(False) >= 5, registered
            # (each stop callback waits ~2s for the root, so a slow attempt may be waited for, not restarted)
            assert len(attempts) >= 2 and job.cancel_state == gate_mod.CANCEL_FAILED_FINAL
            assert child.poll() is None
        finally:
            with GATE.lock:
                GATE.ops.pop(job.id, None)
    finally:
        _kill_child(child)


def test_r4_18_image_mismatch_is_not_killed(made_records):
    child = _spawn_sleeper()
    try:
        meta = _terminal_record(child, exe=r"C:\definitely\not\this\python.exe")
        _store_record(made_records, meta)
        res = mod_terminal._stop_verified(pt.Managed(meta), "test")
        assert res["status"] == "STOP_INCOMPLETE" and "ROOT_STILL_ALIVE" in str(res.get("stop_incomplete")), res
        assert child.poll() is None, "a process whose image did not match the record was killed"
    finally:
        _kill_child(child)


def test_r4_18_matching_image_is_killed(made_records):
    child = _spawn_sleeper()
    try:
        image = procs.image_path(child.pid)
        meta = _terminal_record(child, exe=image)
        _store_record(made_records, meta)
        res = mod_terminal._stop_verified(pt.Managed(meta), "test")
        assert res["status"] in ("STOPPED", "ALREADY_EXITED"), res
        assert child.wait(10) is not None
    finally:
        _kill_child(child)


def test_r4_18_reused_pid_creation_time_mismatch_is_not_killed(made_records):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        meta = _record(state="exited_unknown", exit_code=None, pid=child.pid, created=created + 777, job_name=None)
        _store_record(made_records, meta)
        res = mod_terminal._stop_verified(pt.Managed(meta), "test")
        assert res["status"] in ("STOPPED", "ALREADY_EXITED"), res  # the recorded identity is gone
        assert child.poll() is None, "a stranger with a reused pid was killed"
    finally:
        _kill_child(child)


def test_r4_18_job_members_alive_is_stop_incomplete(made_records, monkeypatch):
    child = _spawn_sleeper()

    class StuckJob(_FakeJob):
        query_ok = False

        def pids(self):
            return [child.pid]

        def terminate(self):
            return False

    try:
        monkeypatch.setattr(pt, "_open_owned_job", lambda meta: StuckJob([]))
        meta = _record(state="exited_unknown", exit_code=None, pid=999980, created=5, job_name="pdc-test-job",
                       job_holder={"pid": 1, "created": 1})
        _store_record(made_records, meta)
        res = mod_terminal._stop_verified(pt.Managed(meta), "test")
        assert res["status"] == "STOP_INCOMPLETE", res
        assert mod_terminal._tree_problem(mod_terminal._reread_meta(pt.Managed(meta))) is not None
    finally:
        _kill_child(child)


def test_r4_18_stop_managed_already_exited_without_clean_tree_is_not_success(made_records, monkeypatch):
    """The finding's inconsistency: stop_managed says ALREADY_EXITED while _tree_problem says ROOT_STILL_ALIVE."""
    child = _spawn_sleeper()
    try:
        meta = _terminal_record(child)
        _store_record(made_records, meta)
        monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, r: {"status": "ALREADY_EXITED",
                                                                      "already_ended": True})
        monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: False)
        res = mod_terminal._stop_verified(pt.Managed(meta), "test")
        assert res["status"] == "STOP_INCOMPLETE", res
    finally:
        _kill_child(child)


# ======================================================================== 17-R4 reconcile: schema and absence
def _raw_dir(made: list, name: str | None = None, *, meta_text: str | None = None, files: dict | None = None) -> str:
    dname = name or "prc-" + uuid.uuid4().hex[:12]
    folder = state_subdir("procs") / dname
    folder.mkdir(parents=True)
    made.append(folder)
    if meta_text is not None:
        (folder / "meta.json").write_text(meta_text, encoding="utf-8")
    for fname, text in (files or {}).items():
        (folder / fname).write_text(text, encoding="utf-8")
    return dname


def _failed_for(res, name):
    return [r for r in res["failed"] if name in json.dumps(r)]


def _valid(**kw) -> dict:
    return _record(**kw)


@pytest.mark.parametrize("label,make", [
    ("json_null", lambda n: "null"),
    ("list", lambda n: "[1, 2]"),
    ("string", lambda n: '"hello"'),
    ("missing_id", lambda n: json.dumps({k: v for k, v in _valid(id=n).items() if k != "id"})),
    ("missing_pid_created", lambda n: json.dumps({k: v for k, v in _valid(id=n).items()
                                                  if k not in ("pid", "created")})),
    ("wrong_id", lambda n: json.dumps(_valid(id="prc-" + "a" * 12))),
    ("created_string", lambda n: json.dumps(_valid(id=n, pid=999970, created="12345", job_name=None))),
    ("pid_bool", lambda n: json.dumps(_valid(id=n, pid=True, created=5, job_name=None))),
    ("missing_state", lambda n: json.dumps({k: v for k, v in _valid(id=n).items() if k != "state"})),
    ("orphan_bad", lambda n: json.dumps(_valid(id=n, pid=999971, created=5, job_name=None,
                                               orphans=[{"pid": "x", "created": 1}]))),
])
def test_r4_17_invalid_metadata_reported_by_file_name_only(made_records, label, make):
    name = "prc-" + uuid.uuid4().hex[:12]
    secret = "SECRETVALUE" + uuid.uuid4().hex
    text = make(name)
    if label in ("list", "string"):
        text = text.replace("hello", secret) if label == "string" else text
    _raw_dir(made_records, name, meta_text=text)
    res = mod_terminal.reconcile_orphans()
    rows = _failed_for(res, name)
    assert rows, (label, res["failed"])
    assert f"{name}/meta.json" in json.dumps(rows)
    assert secret not in json.dumps(res)


def test_r4_17_empty_directory_is_skipped(made_records):
    name = _raw_dir(made_records)
    res = mod_terminal.reconcile_orphans()
    assert not _failed_for(res, name) and name not in json.dumps(res["stopped"]), res


def test_r4_17_directory_with_files_but_no_meta_is_failed(made_records):
    name = _raw_dir(made_records, files={"stdout.txt": "orphaned output"})
    res = mod_terminal.reconcile_orphans()
    rows = _failed_for(res, name)
    assert rows and "orphaned output" not in json.dumps(res), res


def test_r4_17_valid_clean_terminal_record_still_fine(made_records):
    meta = _valid(state="exited", exit_code=0, pid=999972, created=5, job_name=None)
    _store_record(made_records, meta)
    res = mod_terminal.reconcile_orphans()
    assert not _failed_for(res, meta["id"]), res


class _Reg:
    def __init__(self, meta):
        self.meta = meta
        self.lock = threading.RLock()

    def save(self):
        pass


def _registry(monkeypatch, entries: dict):
    monkeypatch.setattr(pt, "ensure_recovered", lambda: None)
    monkeypatch.setattr(pt, "_REGISTRY", entries)


def test_r4_17_recovered_entry_with_incomplete_stop_stays_failed_and_in_store_walk(made_records, monkeypatch):
    meta = _valid(state="running", pid=999973, created=5, job_name=None, recovered=True)
    _store_record(made_records, meta)
    _registry(monkeypatch, {meta["id"]: _Reg(meta)})
    monkeypatch.setattr(mod_terminal, "_stop_verified", lambda m, r: {"status": "STOP_INCOMPLETE"})
    res = mod_terminal.reconcile_orphans()
    rows = _failed_for(res, meta["id"])
    assert len(rows) >= 2, ("the entry must be reported by the registry pass AND by the store walk", rows)
    # PM-S1-18-R7: REGISTRY_RESOLVED (identities proven gone) is not a store verdict
    assert not [r for r in res["stopped"] if r.get("id") == meta["id"] and r.get("status") != "REGISTRY_RESOLVED"]


def test_r4_17_recovered_entry_reported_stopped_but_tree_not_clean_stays_failed(made_records, monkeypatch):
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        meta = _valid(state="running", pid=child.pid, created=created, job_name=None, recovered=True)
        _store_record(made_records, meta)
        reg = _Reg(meta)
        _registry(monkeypatch, {meta["id"]: reg})

        def lying_stop(m, reason):  # claims success, the root is in fact still alive
            m.meta["state"] = "exited"
            return {"status": "STOPPED"}

        monkeypatch.setattr(mod_terminal, "_stop_verified", lying_stop)
        monkeypatch.setattr(procs, "terminate_exact", lambda *a, **k: False)
        res = mod_terminal.reconcile_orphans()
        assert _failed_for(res, meta["id"]), res
        assert not [r for r in res["stopped"] if r.get("id") == meta["id"]], res
    finally:
        _kill_child(child)


def test_r4_17_only_verified_clean_recovered_entry_is_excluded_from_walk(made_records, monkeypatch):
    meta = _valid(state="running", pid=999974, created=5, job_name=None, recovered=True)
    _store_record(made_records, meta)
    reg = _Reg(meta)
    _registry(monkeypatch, {meta["id"]: reg})
    calls = []

    def clean_stop(m, reason):
        calls.append(1)
        m.meta["state"] = "exited"
        (state_subdir("procs") / m.meta["id"] / "meta.json").write_text(json.dumps(m.meta), encoding="utf-8")
        return {"status": "STOPPED"}

    monkeypatch.setattr(mod_terminal, "_stop_verified", clean_stop)
    res = mod_terminal.reconcile_orphans()
    rows = [r for r in res["stopped"] if r.get("id") == meta["id"] and r.get("status") != "REGISTRY_RESOLVED"]
    assert len(rows) == 1 and not _failed_for(res, meta["id"]), res  # (R7: REGISTRY_RESOLVED rows are not store rows)
    assert calls == [1], "the clean entry was processed twice (not excluded from the store walk)"


def test_r4_17_real_surviving_root_in_store_terminated(made_records):
    child = _spawn_sleeper()
    try:
        meta = _terminal_record(child)
        _store_record(made_records, meta)
        res = mod_terminal.reconcile_orphans()
        assert child.wait(10) is not None
        assert [r for r in res["stopped"] if r.get("id") == meta["id"]], res
        assert not _failed_for(res, meta["id"])
    finally:
        _kill_child(child)


# ======================================================================== 14-R4 inspections bound to epoch + scopes
def _register_in_classifier(owner_store, modules, killed):
    box = {}
    tool = _inspection_tool(_uniq("insp4"), modules, lambda: killed.append(1) or {"status": "STOPPED"}, box)
    tool()
    return box


def test_r4_14_scope_removed_cancels_inspection_without_module_off(owner_store):
    killed = []
    box = _register_in_classifier(owner_store, {"android"}, killed)
    try:
        GATE.sweep()
        assert killed == []
        before = owner_store.read()["modules"]
        owner_store.set_scope("fs_roots", [], actor="tray")  # owner removes a scope; no module is switched
        assert owner_store.read()["modules"] == before
        GATE.sweep()
        _wait_until(lambda: killed)
        insp = box["insps"][0]
        assert killed == [1] and insp.reason == "SCOPE_CHANGED" and insp.cancelled, (killed, insp.reason)
    finally:
        _unregister(box)


def test_r4_14_epoch_change_cancels_inspection(owner_store):
    killed = []
    box = _register_in_classifier(owner_store, {"android"}, killed)
    try:
        owner_store.emergency_stop(actor="tray")
        owner_store.clear_emergency(actor="owner", passphrase=PASSPHRASE)  # state is OK again, epoch moved
        s = owner_store.read()
        assert not s["emergency_stop"] and all(s["modules"].values())
        GATE.sweep()
        _wait_until(lambda: killed)
        assert killed == [1] and box["insps"][0].reason == "SCOPE_CHANGED", box["insps"][0].reason
    finally:
        _unregister(box)


def test_r4_14_unrelated_seq_bump_does_not_cancel_inspection(owner_store):
    killed = []
    box = _register_in_classifier(owner_store, {"terminal"}, killed)
    try:
        seq = owner_store.read()["seq"]
        owner_store.set_module("desktop", False, actor="tray")  # a module the inspection does not depend on
        assert owner_store.read()["seq"] > seq
        GATE.sweep()
        time.sleep(0.2)
        assert killed == [] and box["insps"][0].cancelled is False
    finally:
        _unregister(box)


def test_r4_14_scope_change_between_registration_and_resume_never_resumes(owner_store, workdir, monkeypatch):
    marker = workdir / "child_ran.txt"
    real_register = GATE.register_inspection
    ran = []

    def register_then_change_scope(argv0, terminate):
        insp = real_register(argv0, terminate)
        owner_store.set_scope("fs_roots", [], actor="tray")  # after registration, before the child is resumed
        return insp

    def classify(params):
        proc.run([sys.executable, "-c", f"open(r'{marker}', 'w').write('ran')"], timeout=30)
        return set(), "routine"

    @gated({"terminal"}, name=_uniq("resume4"), classify=classify)
    def tool() -> dict:
        ran.append(1)
        return {"ran": True}

    monkeypatch.setattr(GATE, "register_inspection", register_then_change_scope)
    res = tool()
    monkeypatch.undo()
    assert res.get("status") == "REFUSED" and ran == [], res
    time.sleep(1.0)
    assert not marker.exists(), "the suspended child was resumed after the owner scopes changed"
    with GATE.lock:
        assert not GATE.inspections


def test_r4_14_proc_run_raises_inspection_cancelled_on_scope_change(owner_store, workdir, monkeypatch):
    marker = workdir / "child_ran2.txt"
    real_register = GATE.register_inspection
    out = {}

    def register_then_change_scope(argv0, terminate):
        insp = real_register(argv0, terminate)
        owner_store.set_scope("fs_roots", [], actor="tray")
        return insp

    def classify(params):
        try:
            proc.run([sys.executable, "-c", f"open(r'{marker}', 'w').write('ran')"], timeout=30)
        except Cancelled as exc:
            out["exc"] = str(exc)
            raise
        return set(), "routine"

    @gated({"terminal"}, name=_uniq("resume5"), classify=classify)
    def tool() -> dict:
        return {"ran": True}

    monkeypatch.setattr(GATE, "register_inspection", register_then_change_scope)
    tool()
    monkeypatch.undo()
    assert "INSPECTION_CANCELLED" in out.get("exc", ""), out
    time.sleep(0.8)
    assert not marker.exists()


def test_r4_14_unchanged_state_child_still_runs(owner_store, workdir):
    marker = workdir / "child_ok.txt"

    def classify(params):
        proc.run([sys.executable, "-c", f"open(r'{marker}', 'w').write('ran')"], timeout=30)
        return set(), "routine"

    @gated({"terminal"}, name=_uniq("resume6"), classify=classify)
    def tool() -> dict:
        return {"ran": True}

    assert tool() == {"ran": True}
    assert marker.read_text() == "ran"


def test_r4_14_unbound_cleanup_inspection_is_exempt(owner_store):
    killed = []
    insp = GATE.register_inspection("cleanup.exe", lambda: killed.append(1) or {"status": "STOPPED"})  # no classifier
    try:
        assert insp.modules is None
        owner_store.set_scope("fs_roots", [], actor="tray")
        owner_store.emergency_stop(actor="tray")
        GATE.sweep()
        time.sleep(0.2)
        assert killed == [] and insp.cancelled is False
        assert GATE.inspection_still_valid(insp) is None
    finally:
        GATE.unregister_inspection(insp, "TEST")


def test_r4_14_inspection_still_valid_reports_scope_change(owner_store):
    killed = []
    box = _register_in_classifier(owner_store, {"android"}, killed)
    try:
        insp = box["insps"][0]
        assert GATE.inspection_still_valid(insp) is None
        owner_store.set_scope("fs_roots", [], actor="tray")
        assert GATE.inspection_still_valid(insp) == "SCOPE_CHANGED"
    finally:
        _unregister(box)


# ======================================================================== 27-R4 terminate_exact False is probed
def _probe(monkeypatch, outcomes: dict):
    monkeypatch.setattr(mod_system, "_probe_outcome", lambda pid, created: outcomes.get(pid, "exited"))


@pytest.mark.parametrize("outcome", ["exited", "identity_changed"])
def test_r4_27_safe_probe_outcomes_are_gone_or_reused_and_ok(kill_world, monkeypatch, outcome):
    kill_world["refuse"] = {CHILD}
    _probe(monkeypatch, {CHILD: outcome})
    out = _kill()
    assert out["gone_or_reused"] == [CHILD] and out["failed_targets"] == [], out
    assert out["status"] == "OK" and out["root_outcome"] == "terminated", out
    assert {"pid": CHILD, "outcome": outcome} in out["outcomes"]


@pytest.mark.parametrize("outcome", ["termination_failed", "access_denied"])
def test_r4_27_alive_or_unverified_target_is_failed_and_partial(kill_world, monkeypatch, outcome):
    kill_world["refuse"] = {CHILD}
    _probe(monkeypatch, {CHILD: outcome})
    out = _kill()
    assert out["gone_or_reused"] == [] and CHILD not in out["terminated"], out
    assert [f["pid"] for f in out["failed_targets"]] == [CHILD] and out["failed_targets"][0]["outcome"] == outcome
    assert out["status"] == "PARTIAL", out
    assert out["terminated"] == [ROOT], "the root is still terminated; only the status reports the failure"


@pytest.mark.parametrize("outcome,expected", [("termination_failed", "PARTIAL"), ("access_denied", "PARTIAL"),
                                              ("exited", "OK"), ("identity_changed", "OK")])
def test_r4_27_root_kill_failure(kill_world, monkeypatch, outcome, expected):
    kill_world["enum"] = [[]]
    kill_world["refuse"] = {ROOT}
    _probe(monkeypatch, {ROOT: outcome})
    out = _kill()
    assert out["root_outcome"] == outcome and out["status"] == expected, out
    assert ROOT not in out["terminated"]


def test_r4_27_no_failure_is_ok_and_complete(kill_world):
    out = _kill()
    assert out["status"] == "OK" and out["root_outcome"] == "terminated", out
    assert out["failed_targets"] == [] and out["gone_or_reused"] == [] and out["unverified_descendants"] == []
    assert out["terminated"] == [CHILD, ROOT]
    assert [o["pid"] for o in out["outcomes"]] == [CHILD, ROOT]


def test_r4_27_result_never_contains_command_lines(kill_world, monkeypatch):
    kill_world["refuse"] = {CHILD}
    _probe(monkeypatch, {CHILD: "access_denied"})
    kill_world["enum"] = [[(CHILD, 200)], [(CHILD, 200), (LATE, 300)]]
    out = _kill()

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                assert "command" not in str(k).casefold() and "cmdline" not in str(k).casefold(), k
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(out)
    assert out["status"] == "PARTIAL"
    allowed = {"pid", "created", "image", "terminated", "gone_or_reused", "unverified_descendants", "outcomes",
               "failed_targets", "root_outcome", "status"}
    assert set(out) <= allowed | {"op", "cancelled", "cancel_reason"}, set(out) - allowed


def test_r4_27_unverified_descendant_and_failed_target_both_reported(kill_world, monkeypatch):
    kill_world["refuse"] = {CHILD}
    _probe(monkeypatch, {CHILD: "termination_failed"})
    kill_world["enum"] = [[(CHILD, 200)], [(CHILD, 200), (LATE, 300)]]
    out = _kill()
    assert out["status"] == "PARTIAL"
    assert [d["pid"] for d in out["unverified_descendants"]] == [LATE]
    assert [f["pid"] for f in out["failed_targets"]] == [CHILD]
    assert all(p != LATE for p, _ in kill_world["killed"])


def test_r4_27_real_probe_outcomes():
    child = _spawn_sleeper()
    try:
        created = procs.creation_time(child.pid)
        assert created
        assert mod_system._probe_outcome(child.pid, created) == "termination_failed"  # alive, same identity
        assert mod_system._probe_outcome(child.pid, created + 999) == "identity_changed"
        child.kill()
        child.wait(10)
        assert mod_system._probe_outcome(child.pid, created) == "exited"
        assert mod_system._probe_outcome(0x7FFFFFF0, 12345) == "exited"  # no such process
    finally:
        _kill_child(child)


def test_r4_27_real_child_that_cannot_be_terminated_is_partial(owner_store, monkeypatch):
    child = _spawn_sleeper()
    try:
        monkeypatch.setattr(mod_system, "protected_pids", lambda: set())
        monkeypatch.setattr(mod_system.procs, "terminate_exact", lambda *a, **k: False)  # e.g. access denied
        assert _wait_until(lambda: procs.creation_time(child.pid))
        out = _kill(child.pid)
        assert out["status"] == "PARTIAL" and out["root_outcome"] == "termination_failed", out
        assert child.poll() is None
    finally:
        _kill_child(child)


# ============================================================ protected inventory: bounded JSON + CmdMark (live finding)
def _inv(rows, listeners_ok=True):
    return {"procs": rows, "listeners": [], "listeners_ok": listeners_ok}


def _row(pid, ppid, name="notepad.exe", cmd="notepad", **extra):
    row = {"ProcessId": pid, "ParentProcessId": ppid, "Name": name,
           "ExecutablePath": "C:\Windows\\" + name, "CommandLine": cmd}
    row.update(extra)
    return row


def test_r4_inv_cmdmark_true_protects_pid_and_ancestors_despite_truncated_cmdline(monkeypatch):
    rows = [_row(61001, 61002, "python.exe", "python -c x", CmdMark=True),  # marker only beyond the 200-char cut
            _row(61002, 61003, "cmd.exe", "cmd", CmdMark=False),
            _row(61003, 1, "explorer.exe", "explorer", CmdMark=False),
            _row(61004, 1, "notepad.exe", "notepad", CmdMark=False)]
    monkeypatch.setattr(mod_system, "ps_json", lambda *a, **k: _inv(rows))
    prot = mod_system.protected_pids()
    assert {61001, 61002, 61003} <= prot, prot
    assert 61004 not in prot, prot


@pytest.mark.parametrize("extra", [{"CmdMark": False}, {}, {"CmdMark": "true"}, {"CmdMark": 1}, {"CmdMark": None}])
def test_r4_inv_cmdmark_not_true_and_no_marker_keeps_old_behaviour(monkeypatch, extra):
    rows = [_row(61011, 61012, "python.exe", "python other.py", **extra),
            _row(61012, 1, "explorer.exe", "explorer", **extra)]
    monkeypatch.setattr(mod_system, "ps_json", lambda *a, **k: _inv(rows))
    prot = mod_system.protected_pids()
    assert 61011 not in prot and 61012 not in prot, prot


def test_r4_inv_old_cmdline_marker_still_protects_without_cmdmark(monkeypatch):
    rows = [_row(61021, 1, "python.exe", "python -m pdc_ext.server"),
            _row(61022, 1, "python.exe", "python -m personal_dc.server")]
    monkeypatch.setattr(mod_system, "ps_json", lambda *a, **k: _inv(rows))
    assert {61021, 61022} <= mod_system.protected_pids()


def _captured_script(monkeypatch):
    seen = {}

    def fake(script, *a, **k):
        seen["script"] = script
        return _inv([_row(61031, 1)])

    monkeypatch.setattr(mod_system, "ps_json", fake)
    mod_system.protected_pids()
    return seen["script"]


def test_r4_inv_script_text_emits_cmdmark_and_cuts_command_line(monkeypatch):
    script = _captured_script(monkeypatch)
    assert "%MARKERS%" not in script and "%PORTS%" not in script  # placeholders substituted
    assert "CmdMark" in script
    assert ".Substring(0," in script and "200" in script
    for marker in mod_system.PROTECTED_CMDLINE_MARKERS:
        assert marker.replace(".", r"\.") in script, marker  # the match runs on the full command line
    # the cut applies to the emitted CommandLine, the marker match to the uncut $c
    assert "-match '" in script
    assert script.index("CommandLine =") < script.index("CmdMark =")


def test_r4_inv_live_real_script_is_bounded_and_complete(monkeypatch):
    if shutil.which("powershell") is None and shutil.which("pwsh") is None:
        pytest.skip("powershell is not available")
    real = mod_system.ps_json
    got = {}

    def spy(*a, **k):
        got["inv"] = real(*a, **k)
        return got["inv"]

    monkeypatch.setattr(mod_system, "ps_json", spy)
    prot = mod_system.protected_pids()
    inv = got["inv"]
    assert inv["listeners_ok"] is True, inv.get("listeners_error")
    size = len(json.dumps(inv, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    assert size < 350000, size
    rows = inv["procs"] if isinstance(inv["procs"], list) else [inv["procs"]]
    assert rows
    assert all("ProcessId" in r and "CmdMark" in r for r in rows)
    assert all(len(r.get("CommandLine") or "") <= 200 for r in rows)
    assert os.getpid() in prot


@pytest.mark.parametrize("exc", [PolicyError("POWERSHELL_OUTPUT_NOT_JSON"), PolicyError("POWERSHELL_TIMEOUT")])
def test_r4_inv_truncated_or_failed_answer_fails_closed(monkeypatch, exc):
    def boom(*a, **k):
        raise exc

    monkeypatch.setattr(mod_system, "ps_json", boom)
    with pytest.raises(ValueError, match="PROTECTED_INVENTORY_UNAVAILABLE"):
        mod_system.protected_pids()
