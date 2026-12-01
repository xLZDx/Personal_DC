"""GPT-PM round 1 (request 7c1e4a52, findings PM-S1-01..27): negative evidence for the fixes.

Written from the findings text (.harness/gptpm_round1.md), not from the implementation. Devices, adb, ssh, docker,
desktop input, process kills and service changes are faked with monkeypatch; git runs for real only on throw-away
repositories in the test work folder. State lives in the conftest temp roots only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import threading
import time
import uuid
from pathlib import Path

import pytest

from pdc_ext import audit, control, gate as gate_mod
from pdc_ext.control import ControlError, ControlStore
from pdc_ext.gate import GATE, Op, current_op, gated
from pdc_ext.modules import KEYS

from dc_v2.winops import procs
from dc_v2.winops.common import approvals_dir, grant_approval

from tests_ext.conftest import PASSPHRASE, audit_lines


def _uniq(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


def _pending_text(aid: str) -> str:
    return (approvals_dir() / f"{aid}.json").read_text(encoding="utf-8")


def _with_op(params: dict, risk: str = "routine"):
    op = Op(id="op-" + uuid.uuid4().hex[:8], tool="t", modules=frozenset({"android"}), risk=risk,
            started=time.time(), cancellable=False, params=params)
    return gate_mod._CURRENT.set(op)


# ======================================================================== PM-S1-06 admission stale
def _hook_after_admit(monkeypatch, tool: str, action):
    real = audit.record
    fired = {"n": 0}

    def hook(event, status, *a, **details):
        real(event, status, *a, **details)
        if event == "admit" and details.get("tool") == tool and not fired["n"]:
            fired["n"] += 1
            action()
    monkeypatch.setattr(audit, "record", hook)
    return fired


def _plain_tool(name: str, called: list):
    @gated({"terminal"}, name=name)
    def tool() -> dict:
        called.append(1)
        return {"ran": True}
    return tool


@pytest.mark.parametrize("change,code", [
    ("estop", "EMERGENCY_STOP"),
    ("module_off", "MODULE_DISABLED:terminal"),
    ("owner_scope_change", "SCOPE_CHANGED"),  # PM-S1-06-R3: a scope change is its own refusal code
])
def test_pm06_state_change_between_admit_and_call_tool_never_runs(owner_store, monkeypatch, change, code):
    name, called = _uniq("stale"), []
    actions = {
        "estop": lambda: owner_store.emergency_stop(actor="tray"),
        "module_off": lambda: owner_store.set_module("terminal", False, actor="tray"),
        "owner_scope_change": lambda: owner_store.set_scope("android_test_packages", [], actor="tray"),
    }
    fired = _hook_after_admit(monkeypatch, name, actions[change])
    res = _plain_tool(name, called)()
    assert fired["n"] == 1
    assert called == [], "tool ran after the state changed under its admission"
    assert res["status"] == "REFUSED" and res["code"] == code, res


def test_pm06_unchanged_state_tool_runs(owner_store):
    called = []
    res = _plain_tool(_uniq("fresh"), called)()
    assert res == {"ran": True} and called == [1]


# ======================================================================== PM-S1-18 cancel states / retries
def _bg_tool(name: str, cancel_cb, done_check, box: dict):
    @gated({"terminal"}, name=name)
    def tool() -> dict:
        box["job"] = GATE.adopt_background(current_op(), "bg", cancel_cb, done_check)
        return {"started": True}
    return tool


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


def test_pm18_failing_callback_failed_then_retried_latch_stays(owner_store):
    calls = []

    def cb():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("first kill failed")
        return True  # PM-S1-18-R2: only a verified stop result confirms

    box = {}
    _bg_tool(_uniq("cxretry"), cb, lambda: False, box)()
    job = box["job"]
    owner_store.set_module("terminal", False, actor="tray")
    GATE.sweep()
    assert job.cancelled is True
    assert job.cancel_state == gate_mod.CANCEL_FAILED
    with GATE.lock:
        assert job.id in GATE.ops, "unconfirmed cancel must keep the job under the watcher"
    GATE.sweep()
    assert len(calls) == 2
    assert job.cancelled is True
    assert job.cancel_state == gate_mod.CANCEL_CONFIRMED
    GATE.sweep()
    assert len(calls) == 2, "a confirmed callback must not run again"


def test_pm18_failed_final_after_five_attempts_counts_watcher_error(owner_store):
    calls = []

    def cb():
        calls.append(1)
        raise RuntimeError("never stops")

    box = {}
    _bg_tool(_uniq("cxfinal"), cb, lambda: False, box)()
    job = box["job"]
    owner_store.set_module("terminal", False, actor="tray")
    errors_before = GATE.watcher_errors
    for _ in range(gate_mod.CANCEL_MAX_ATTEMPTS):
        GATE.sweep()
    assert gate_mod.CANCEL_MAX_ATTEMPTS == 5
    assert len(calls) == 5
    assert job.cancel_state == gate_mod.CANCEL_FAILED_FINAL
    assert job.cancelled is True
    assert GATE.watcher_errors == errors_before + 1
    assert job.id in (GATE.watcher_last_error or "")
    assert any(e["status"] == "CANCEL_FAILED" for e in _cancel_audits(job.id)), _cancel_audits(job.id)
    GATE.sweep()
    assert len(calls) == 5, "no attempt after FAILED_FINAL"


# ======================================================================== PM-S1-23 control cache
def _warm(st: ControlStore) -> None:
    st.read()
    st.read()


def test_pm23_owner_file_removed_after_cached_read_fails_closed(owner_store):
    _warm(owner_store)
    owner_store.owner_path.unlink()
    with pytest.raises(ControlError) as ei:
        owner_store.read()
    assert ei.value.code == "CONTROL_STATE_INVALID"
    assert GATE.check_state(frozenset({"terminal"}), "routine")["code"] == "CONTROL_STATE_INVALID"


def test_pm23_key_removed_after_cached_read_fails_closed(owner_store):
    _warm(owner_store)
    owner_store.key_path.unlink()
    with pytest.raises(ControlError) as ei:
        owner_store.read()
    assert ei.value.code == "CONTROL_STATE_INVALID"


def test_pm23_key_replaced_after_cached_read_fails_closed(owner_store):
    _warm(owner_store)
    owner_store.key_path.write_bytes(control.dpapi_protect(os.urandom(32)))
    with pytest.raises(ControlError) as ei:
        owner_store.read()
    assert ei.value.code == "CONTROL_STATE_INVALID"


def test_pm23_owner_file_tampered_after_cached_read_fails_closed(owner_store):
    _warm(owner_store)
    data = json.loads(owner_store.owner_path.read_bytes())
    data["hash"] = "0" * 64
    owner_store.owner_path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    with pytest.raises(ControlError) as ei:
        owner_store.read()
    assert ei.value.code == "CONTROL_STATE_INVALID"


# ======================================================================== PM-S1-24 init / recover
def test_pm24_init_audit_pending_before_anything_written(fresh_store, monkeypatch):
    real = audit.record
    seen = []

    def rec(event, status, *a, **d):
        if event == "control.init":
            seen.append((status, fresh_store.key_path.exists(), fresh_store.owner_path.exists(),
                         fresh_store.state_path.exists()))
        return real(event, status, *a, **d)

    monkeypatch.setattr(audit, "record", rec)
    fresh_store.initialize(PASSPHRASE, actor="test")
    assert seen[0] == ("PENDING", False, False, False), seen
    assert seen[-1][0] == "OK" and seen[-1][1:] == (True, True, True), seen


def test_pm24_init_refused_when_audit_unavailable(fresh_store, monkeypatch):
    def boom(*_a, **_k):
        raise audit.AuditError("AUDIT_WRITE_FAILED:OSError")

    monkeypatch.setattr(audit, "record", boom)
    with pytest.raises(ControlError) as ei:
        fresh_store.initialize(PASSPHRASE, actor="test")
    assert ei.value.code == "AUDIT_UNAVAILABLE_INIT_REFUSED"
    assert not fresh_store.key_path.exists()
    assert not fresh_store.owner_path.exists()
    assert not fresh_store.state_path.exists()


def _assert_stopped(s: dict) -> None:
    assert all(v is False for v in s["modules"].values()), s["modules"]
    assert set(s["modules"]) == set(KEYS)
    assert s["emergency_stop"] is True
    assert all(v is False for v in s["grants"].values()), s["grants"]


def test_pm24_recover_with_valid_last_good_is_stopped_and_keeps_scopes(owner_store):
    owner_store.set_scope("android_test_packages", [], actor="tray")
    before = owner_store.read()
    assert all(before["modules"].values()) and not before["emergency_stop"]
    owner_store.state_path.write_text("{corrupt", encoding="utf-8")
    res = owner_store.recover(PASSPHRASE, actor="test")
    assert res["restored"] == "last_good"
    s = owner_store.read()
    _assert_stopped(s)
    assert s["scopes"]["android_test_packages"] == []
    assert s["epoch"] > before["epoch"] and s["seq"] > before["seq"]


def test_pm24_recover_epoch_never_below_audited_epoch(owner_store, monkeypatch):
    high = 10 ** 12  # far above both the stored epoch and the unix time
    monkeypatch.setattr(audit, "max_control_epoch", lambda: high)
    owner_store.state_path.write_text("{corrupt", encoding="utf-8")
    owner_store.recover(PASSPHRASE, actor="test")
    assert owner_store.read()["epoch"] == high + 1  # spec: max(stored, last-good, audited) + 1


def test_pm24_recover_twice_epoch_strictly_increases(owner_store):
    owner_store.recover(PASSPHRASE, actor="test")
    e1 = owner_store.read()["epoch"]
    owner_store.recover(PASSPHRASE, actor="test")
    e2 = owner_store.read()["epoch"]
    assert e2 > e1


# ======================================================================== PM-S1-25 audit size / corrupt head
@pytest.fixture
def private_audit(monkeypatch, workdir):
    path = (workdir / "audit" / "ext-audit.jsonl").resolve()
    path.parent.mkdir(parents=True)
    monkeypatch.setattr(audit, "audit_file", lambda: path)
    return path


def test_pm25_oversize_record_clipped_chain_valid(private_audit):
    audit.record("t.small", "OK", actor="t")
    audit.record("t.big", "OK", actor="t", **{f"k{i}": "x" * 1900 for i in range(50)})  # ~95 KB of details
    audit.record("t.after", "OK", actor="t")
    lines = private_audit.read_bytes().splitlines()
    assert len(lines) == 3
    assert all(len(l) <= 16 * 1024 for l in lines), [len(l) for l in lines]
    assert json.loads(lines[1])["event"] == "t.big"
    assert audit.verify_chain() == {"ok": True, "events": 3}


def test_pm25_corrupt_head_refuses_append(private_audit):
    audit.record("t.a", "OK", actor="t")
    with private_audit.open("ab") as fh:
        fh.write(b'{"event":"forged","prev":"' + b"1" * 64 + b'"}\n')
    size = private_audit.stat().st_size
    with pytest.raises(audit.AuditError, match="AUDIT_CHAIN_CORRUPT"):
        audit.record("t.b", "OK", actor="t")
    assert private_audit.stat().st_size == size


def test_pm25_corrupt_head_permitting_refused_restricting_applies(owner_store, private_audit):
    owner_store.set_module("docker", False, actor="tray")
    with private_audit.open("ab") as fh:
        fh.write(b'{"event":"forged","prev":"' + b"1" * 64 + b'"}\n')
    with pytest.raises(ControlError) as ei:
        owner_store.set_module("docker", True, actor="owner", passphrase=PASSPHRASE)
    assert ei.value.code == "AUDIT_UNAVAILABLE_PERMITTING_CHANGE_REFUSED"
    assert owner_store.read()["modules"]["docker"] is False
    res = owner_store.set_module("wsl", False, actor="tray")
    assert owner_store.read()["modules"]["wsl"] is False
    assert "AUDIT_CHAIN_CORRUPT" in (res.get("audit_error") or ""), res
    called = []
    out = _plain_tool(_uniq("corrupt"), called)()
    assert out == {"status": "REFUSED", "code": "AUDIT_CHAIN_CORRUPT"} and called == []


# ======================================================================== PM-S1-01 ssh_run
from pdc_ext import mod_net  # noqa: E402


@pytest.fixture
def ssh_calls(monkeypatch):
    # PM-S1-05-R2: ssh tools run the pinned ssh.exe/scp.exe through mod_net._run_ssh/_run_scp.
    calls = []
    monkeypatch.setattr(mod_net, "_pinned", lambda name: rf"C:\pinned\{name}.exe")
    monkeypatch.setattr(mod_net, "_run_ssh", lambda *a, **k: calls.append(("run", a)) or {"exit_code": 0})
    monkeypatch.setattr(mod_net, "_run_scp", lambda *a, **k: calls.append(("upload", a)) or {"exit_code": 0})
    return calls


@pytest.mark.parametrize("cmd", ["uptime", "df -h", "free -m", "uname -a", "hostname", "whoami",
                                 "systemctl status nginx --no-pager"])
def test_pm01_ssh_allowlisted_diagnostic_routine(owner_store, ssh_calls, cmd):
    res = mod_net.ssh_run("box", cmd)
    assert res.get("status") not in ("APPROVAL_REQUIRED", "REFUSED"), res
    assert ssh_calls == [("run", ("box", cmd, 120))]


@pytest.mark.parametrize("cmd", ["uptime; reboot", "uptime && reboot", "uptime | sh", "$(reboot)", "`reboot`",
                                 "df -h > /etc/motd", "uptime\nreboot", "systemctl status x --no-pager; reboot",
                                 "systemctl stop nginx", "cat /etc/shadow", "rm -rf /", "sudo uptime"])
def test_pm01_ssh_other_commands_need_approval(owner_store, ssh_calls, cmd):
    res = mod_net.ssh_run("box", cmd)
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert ssh_calls == []


def test_pm01_ssh_arbitrary_command_refused_while_terminal_off(owner_store, ssh_calls):
    owner_store.set_module("terminal", False, actor="tray")
    res = mod_net.ssh_run("box", "uptime; reboot")
    assert res["status"] == "REFUSED"
    assert res["code"].startswith("UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON") and "terminal" in res["code"], res
    assert ssh_calls == []


# ======================================================================== PM-S1-26 ssh_upload overwrite
def test_pm26_ssh_upload_overwrite_needs_approval_bound_to_target(owner_store, workdir, ssh_calls):
    f = workdir / "payload.txt"
    f.write_text("data", encoding="utf-8")
    res = mod_net.ssh_upload("box", str(f), "/srv/app/payload.txt", overwrite=True)
    assert res["status"] == "APPROVAL_REQUIRED", res
    text = _pending_text(res["approval_id"])
    assert "/srv/app/payload.txt" in text and "box" in text
    assert hashlib.sha256(b"data").hexdigest() in text
    assert ssh_calls == []
    # PM-S1-26-R2: every upload is destructive (the remote no-replace check cannot be made atomic).
    res2 = mod_net.ssh_upload("box", str(f), "/srv/app/payload.txt", overwrite=False)
    assert res2["status"] == "APPROVAL_REQUIRED", res2
    assert ssh_calls == []


def test_pm26_ssh_upload_overwrite_refused_when_file_deletion_off(owner_store, workdir, ssh_calls):
    owner_store.set_module("file_deletion", False, actor="tray")
    f = workdir / "payload.txt"
    f.write_text("data", encoding="utf-8")
    res = mod_net.ssh_upload("box", str(f), "/srv/x", overwrite=True)
    assert res == {"status": "REFUSED", "code": "MODULE_DISABLED:file_deletion",
                   "modules_off": ["file_deletion"]} or res.get("code") == "MODULE_DISABLED:file_deletion", res
    assert ssh_calls == []


# ======================================================================== PM-S1-02 git
from pdc_ext import classify as cls  # noqa: E402
from pdc_ext import mod_dev  # noqa: E402

GIT = cls.trusted_tool("git")
needs_git = pytest.mark.skipif(not GIT, reason="pinned git.exe not present")


def _git_raw(repo: Path, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run([GIT, *args], cwd=str(repo), env=env, capture_output=True, text=True, timeout=60)


def _repo(workdir: Path, name: str = "repo") -> Path:
    repo = workdir / name
    repo.mkdir()
    assert _git_raw(repo, "init", "-q").returncode == 0
    _git_raw(repo, "config", "user.name", "t")
    _git_raw(repo, "config", "user.email", "t@example.invalid")
    (repo / "a.txt").write_text("one\n", encoding="utf-8")
    _git_raw(repo, "add", "a.txt")
    assert _git_raw(repo, "commit", "-q", "-m", "init").returncode == 0
    return repo


@needs_git
def test_pm02_clean_repo_git_status_routine(owner_store, workdir):
    repo = _repo(workdir)
    res = mod_dev.project_git_status(str(repo))
    assert res.get("exit_code") == 0, res


@needs_git
@pytest.mark.parametrize("key,value", [("filter.evil.clean", "calc.exe"), ("diff.evil.textconv", "calc.exe"),
                                       ("core.sshCommand", "calc.exe")])
def test_pm02_repo_config_running_programs_refused(owner_store, workdir, key, value):
    repo = _repo(workdir)
    _git_raw(repo, "config", key, value)
    for res in (mod_dev.project_git_status(str(repo)), mod_dev.project_git_diff(str(repo)),
                mod_dev.project_git_log(str(repo))):
        assert res["status"] == "REFUSED", res
        assert res["code"].startswith("GIT_REPO_CONFIG_RUNS_PROGRAMS"), res


def _hook(repo: Path, marker: Path) -> None:
    hooks = repo / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    (hooks / "pre-commit").write_text(f"#!/bin/sh\necho ran > '{marker.as_posix()}'\nexit 0\n", encoding="utf-8")


@needs_git
def test_pm02_git_commit_needs_approval_and_never_runs_hooks(owner_store, workdir):
    # control: a plain git commit in this environment does run the pre-commit hook
    ctrl = _repo(workdir, "ctrl")
    ctrl_marker = workdir / "ctrl_marker.txt"
    _hook(ctrl, ctrl_marker)
    (ctrl / "b.txt").write_text("b", encoding="utf-8")
    _git_raw(ctrl, "add", "b.txt")
    _git_raw(ctrl, "commit", "-q", "-m", "ctrl")
    hooks_work = ctrl_marker.exists()

    repo = _repo(workdir)
    marker = workdir / "marker.txt"
    _hook(repo, marker)
    (repo / "b.txt").write_text("b", encoding="utf-8")
    _git_raw(repo, "add", "b.txt")
    res = mod_dev.git_commit(str(repo), "msg via tool")
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert "msg via tool" not in _git_raw(repo, "log", "--format=%s").stdout
    grant_approval(res["approval_id"], 900, grantor="test")
    res2 = mod_dev.git_commit(str(repo), "msg via tool", approval_id=res["approval_id"])
    assert res2.get("exit_code") == 0, res2
    assert "msg via tool" in _git_raw(repo, "log", "--format=%s").stdout
    assert not marker.exists(), "repository hook ran under a dedicated git tool"
    if not hooks_work:
        pytest.skip("control commit did not run the hook here: hook suppression not falsifiable")


# ======================================================================== PM-S1-05 trusted_tool / toolchain
def test_pm05_trusted_tool_none_for_unpinned_names():
    for name in ("python", "node", "notepad", "evil", "cmd", "powershell"):
        assert cls.trusted_tool(name) is None, name
    with pytest.raises(RuntimeError, match="TOOL_NOT_PINNED:evil"):
        cls.require_tool("evil")


def test_pm05_trusted_tool_never_uses_path(monkeypatch, workdir):
    fake_bin = workdir / "bin"
    fake_bin.mkdir()
    (fake_bin / "git.exe").write_bytes(b"MZ fake")
    monkeypatch.setenv("PATH", str(fake_bin) + os.pathsep + os.environ.get("PATH", ""))
    missing = str(workdir / "no_such_pinned_dir")
    real = cls._pinned_dirs()
    monkeypatch.setattr(cls, "_pinned_dirs", lambda: {**real, "git": [missing]})
    assert cls.trusted_tool("git") is None
    assert cls.trusted_tool("git.exe") is None


def test_pm05_trusted_tool_only_from_its_pinned_dir():
    for name in ("git", "adb", "docker", "flutter", "wsl"):
        p = cls.trusted_tool(name)
        if p is None:
            continue
        dirs = {os.path.normcase(os.path.abspath(d)) for d in cls._pinned_dirs()[name]}
        assert os.path.normcase(str(Path(p).parent)) in dirs, (name, p)


@pytest.mark.parametrize("off,tool", [("docker", "docker"), ("wsl", "wsl"), ("flutter", "flutter"),
                                      ("android", "adb"), ("git", "git")])
def test_pm05_toolchain_versions_respects_child_switch(owner_store, monkeypatch, off, tool):
    ran = []
    monkeypatch.setattr(mod_dev, "trusted_tool", lambda n: rf"C:\pinned\{n}.exe")
    monkeypatch.setattr(mod_dev.proc, "run", lambda argv, **k: ran.append(argv[0]) or
                        {"stdout": "v1", "stderr": "", "exit_code": 0})
    owner_store.set_module(off, False, actor="tray")
    res = mod_dev.dev_toolchain_versions()
    assert res[tool]["status"] == "MODULE_DISABLED", res[tool]
    assert off in res[tool]["modules_off"]
    assert rf"C:\pinned\{tool}.exe" not in ran
    others = {"git", "docker", "adb", "flutter", "wsl"} - {tool}
    assert {rf"C:\pinned\{n}.exe" for n in others} <= set(ran)


# ======================================================================== PM-S1-07 compose
def _svc(**extra) -> dict:
    return {"name": "proj", "services": {"web": {"image": "nginx", **extra}}}


@pytest.mark.parametrize("cfg_extra,needle", [
    ({"privileged": True}, "privileged"),
    ({"network_mode": "host"}, "network_mode=host"),
    ({"pid": "host"}, "pid=host"),
    ({"devices": ["/dev/sda:/dev/sda"]}, "devices"),
    ({"cap_add": ["SYS_ADMIN"]}, "cap_add"),
    ({"volumes": [{"type": "bind", "source": r"C:\Windows\System32", "target": "/x"}]}, "bind"),
    ({"volumes": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/s"}]}, "bind"),
    ({"build": {"context": r"C:\Windows"}}, "build"),  # PM-S1-07-R2: BUILD_INPUTS_NOT_BOUND for up
])
def test_pm07_compose_config_problems_refuse(owner_store, cfg_extra, needle):
    bad = mod_dev.compose_config_problems(_svc(**cfg_extra))
    assert any(needle in b for b in bad), bad


def test_pm07_compose_config_in_scope_bind_is_clean(owner_store, workdir):
    cfg = _svc(volumes=[{"type": "bind", "source": str(workdir), "target": "/w"}])
    assert mod_dev.compose_config_problems(cfg) == []


def test_pm07_compose_up_refused_on_bad_effective_config(owner_store, monkeypatch, workdir):
    ran = []

    def fake_docker(args, timeout=60, cwd=None):
        ran.append(args)
        return {"exit_code": 0, "stdout": json.dumps(_svc(privileged=True)), "stderr": "", "stdout_truncated": False}

    monkeypatch.setattr(mod_dev, "_docker", fake_docker)
    res = mod_dev.docker_compose_up(str(workdir))
    assert res["status"] == "REFUSED" and res["code"].startswith("COMPOSE_CONFIG_REFUSED"), res
    assert all("up" not in a for a in ran), ran


def test_pm07_compose_up_protected_bind_fails_closed(owner_store, monkeypatch, workdir):
    ran = []
    cfg = _svc(volumes=[{"type": "bind", "source": r"C:\Windows\System32", "target": "/x"}])

    def fake_docker(args, timeout=60, cwd=None):
        ran.append(args)
        return {"exit_code": 0, "stdout": json.dumps(cfg), "stderr": "", "stdout_truncated": False}

    monkeypatch.setattr(mod_dev, "_docker", fake_docker)
    res = mod_dev.docker_compose_up(str(workdir))
    assert res["status"] == "REFUSED", res
    assert all("up" not in a for a in ran), ran


def test_pm07_compose_up_clean_config_needs_approval(owner_store, monkeypatch, workdir):
    ran = []

    def fake_docker(args, timeout=60, cwd=None):
        ran.append(args)
        return {"exit_code": 0, "stdout": json.dumps(_svc()), "stderr": "", "stdout_truncated": False}

    monkeypatch.setattr(mod_dev, "_docker", fake_docker)
    res = mod_dev.docker_compose_up(str(workdir))
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert all("up" not in a for a in ran), ran


# ======================================================================== PM-S1-08 trust manifest
@needs_git
def test_pm08_trusted_project_needs_recorded_unchanged_manifest(owner_store, workdir):
    # PM-S1-08-R2: there is no approval-free project code any more; a recorded, unchanged trust manifest of a
    # trusted project still classifies "unmediated" (operator approval).
    repo = _repo(workdir, "proj")
    owner_store.set_scope("trusted_projects", [str(repo)], actor="owner", passphrase=PASSPHRASE)
    assert mod_dev._project_code_classify({"project": str(repo)})[1] == "unmediated"  # no record yet
    mod_dev.record_trust_manifest(str(repo))
    assert mod_dev._project_code_classify({"project": str(repo)})[1] == "unmediated"
    (repo / "a.txt").write_text("changed by agent\n", encoding="utf-8")
    assert mod_dev._project_code_classify({"project": str(repo)})[1] == "unmediated"
    (repo / "a.txt").write_text("one\n", encoding="utf-8")
    (repo / "new_test.dart").write_text("void main() {}\n", encoding="utf-8")  # untracked new code
    assert mod_dev._project_code_classify({"project": str(repo)})[1] == "unmediated"


def test_pm08_untrusted_project_never_routine(owner_store, workdir):
    p = workdir / "plain"
    p.mkdir()
    (p / "x.dart").write_text("x", encoding="utf-8")
    assert mod_dev._project_code_classify({"project": str(p)})[1] == "unmediated"


# ======================================================================== PM-S1-03 recursive fs
from pdc_ext import mod_fs  # noqa: E402


@pytest.fixture
def tree(owner_store, workdir):
    import _winapi

    scope = workdir / "scope"
    src = scope / "src"
    (src / "sub").mkdir(parents=True)
    (src / ".ssh").mkdir()
    outside = workdir / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("OUTSIDE", encoding="utf-8")
    (src / "normal.txt").write_text("n", encoding="utf-8")
    (src / "sub" / "inner.txt").write_text("i", encoding="utf-8")
    (src / ".env").write_text("TOKEN=1", encoding="utf-8")
    (src / "sub" / ".env.local").write_text("TOKEN=2", encoding="utf-8")
    (src / ".ssh" / "id_test").write_text("KEY", encoding="utf-8")
    _winapi.CreateJunction(str(outside), str(src / "link"))
    owner_store.set_scope("fs_roots", [str(scope)], actor="tray")
    return {"scope": scope, "src": src, "outside": outside}


def _bad_names(names) -> list[str]:
    return [n for n in names if any(x in n for x in (".env", ".ssh", "id_test", "secret.txt", "link"))]


def test_pm03_fs_search_skips_link_and_protected(tree):
    res = mod_fs.fs_search(str(tree["src"]), "*")
    names = [Path(r).relative_to(tree["src"]).as_posix() for r in res["results"]]
    assert sorted(names) == ["normal.txt", "sub/inner.txt"], names
    assert res["skipped"] >= 4, res
    res2 = mod_fs.fs_search(str(tree["src"]), "*", contains="OUTSIDE")
    assert res2["results"] == []


def test_pm03_fs_copy_tree_skips_link_and_protected(tree):
    dst = tree["scope"] / "dst"
    res = mod_fs.fs_copy(str(tree["src"]), str(dst))
    assert res.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), res
    copied = sorted(p.relative_to(dst).as_posix() for p in dst.rglob("*") if p.is_file())
    assert copied == ["normal.txt", "sub/inner.txt"], copied
    assert not (dst / "link").exists()
    assert res["skipped"] >= 4


def test_pm03_fs_archive_create_skips_link_and_protected(tree):
    import zipfile

    z = tree["scope"] / "out.zip"
    res = mod_fs.fs_archive_create([str(tree["src"])], str(z))
    assert res.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), res
    names = zipfile.ZipFile(z).namelist()
    assert _bad_names(names) == [], names
    assert sorted(names) == ["src/normal.txt", "src/sub/inner.txt"], names


def test_pm03_explicit_protected_or_out_of_scope_refused(tree):
    from pdc_ext.scope import fs_path

    for p in (tree["src"] / ".env", tree["src"] / ".ssh" / "id_test", tree["src"] / "link" / "secret.txt",
              tree["outside"] / "secret.txt"):
        with pytest.raises((ValueError, PermissionError)):
            fs_path(str(p))
        with pytest.raises((ValueError, PermissionError)):
            mod_fs.read_text_file(str(p))


# ======================================================================== PM-S1-09 upload finish after narrowing
def test_pm09_binary_upload_finish_refused_after_scope_narrowed(owner_store, workdir):
    scope = workdir / "s"
    (scope / "up").mkdir(parents=True)
    (scope / "keep").mkdir()
    owner_store.set_scope("fs_roots", [str(scope)], actor="tray")
    data = b"%PDF-1.4 test payload"
    dest = scope / "up" / "file.pdf"
    begin = mod_fs.binary_upload_begin(str(dest), len(data), hashlib.sha256(data).hexdigest())
    assert "upload_id" in begin, begin
    uid = begin["upload_id"]
    mod_fs.binary_upload_chunk(uid, 0, base64.b64encode(data).decode())
    owner_store.set_scope("fs_roots", [str(scope / "keep")], actor="tray")
    with pytest.raises(ValueError, match="PATH_OUTSIDE_OWNER_SCOPE"):
        mod_fs.binary_upload_finish(uid)
    assert not dest.exists()


# ======================================================================== PM-S1-10 concurrent routine writes
def test_pm10_concurrent_writes_same_new_destination_one_wins(owner_store, workdir, monkeypatch):
    dest = workdir / "race.txt"
    barrier = threading.Barrier(2, timeout=10)
    monkeypatch.setattr(mod_fs, "checkpoint", lambda: barrier.wait())
    results: dict[str, object] = {}

    def run(content: str) -> None:
        try:
            results[content] = mod_fs.write_text_file(str(dest), content)
        except Exception as exc:  # noqa: BLE001
            results[content] = exc

    threads = [threading.Thread(target=run, args=(c,)) for c in ("AAAA", "BBBB")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    ok = [c for c, r in results.items() if isinstance(r, dict) and r.get("ok")]
    failed = [r for r in results.values() if isinstance(r, Exception)]
    assert len(ok) == 1, results
    assert len(failed) == 1 and "DESTINATION_EXISTS" in str(failed[0]), results
    assert dest.read_text(encoding="utf-8") == ok[0]
    assert [p.name for p in workdir.iterdir() if p.name.endswith(".pdc-tmp")] == []


# ======================================================================== PM-S1-11 unique capture names
def test_pm11_capture_default_names_unique():
    from pdc_ext.scope import unique_name

    names = {unique_name("SER", ".png") for _ in range(500)}
    assert len(names) == 500


def test_pm11_publish_new_never_overwrites(owner_store, workdir):
    from pdc_ext.scope import write_bytes_new

    dest = workdir / "cap.png"
    write_bytes_new(dest, b"first")
    with pytest.raises(ValueError, match="DESTINATION_EXISTS"):
        write_bytes_new(dest, b"second")
    assert dest.read_bytes() == b"first"


# ======================================================================== PM-S1-12/13/15 android
from pdc_ext import mod_android  # noqa: E402


def _devices(monkeypatch, model: str = "PixelA", serial: str = "SER1"):
    monkeypatch.setattr(mod_android, "list_devices",
                        lambda: [{"serial": serial, "state": "device", "model": model}])


def test_pm12_device_path_linked_outside_scope_refused(owner_store, monkeypatch):
    root = "/storage/emulated/0/Download/pdc_test"

    def fake_sh(serial, cmd, timeout=30):
        return f"R=/storage/emulated/0/Download/pdc_test\nP={root}/a.txt\nC=/data/system/secret.db\n"

    monkeypatch.setattr(mod_android, "_sh", fake_sh)
    with pytest.raises(ValueError, match="DEVICE_PATH_LINK_REFUSED"):
        mod_android._device_canonical("SER1", f"{root}/a.txt", must_exist=True)


def test_pm12_device_path_canonical_inside_scope_ok(owner_store, monkeypatch):
    root = "/storage/emulated/0/Download/pdc_test"
    monkeypatch.setattr(mod_android, "_sh", lambda s, c, timeout=30:
                        f"R=/storage/emulated/0/Download/pdc_test\nP={root}/a.txt\n"
                        "C=/storage/emulated/0/Download/pdc_test/a.txt\n")
    assert mod_android._device_canonical("SER1", f"{root}/a.txt", must_exist=True) == \
        "/storage/emulated/0/Download/pdc_test/a.txt"


def test_pm12_device_path_outside_lexical_scope_refused(owner_store):
    with pytest.raises(ValueError, match="DEVICE_PATH_OUTSIDE_SCOPE"):
        mod_android._device_canonical("SER1", "/data/data/com.x/db")


def test_pm13_serial_bound_device_change_refused(owner_store, monkeypatch):
    _devices(monkeypatch, model="PixelB")
    token = _with_op({"serial": "SER1", "device_model": "PixelA"})
    try:
        with pytest.raises(ValueError, match="DEVICE_CHANGED_SINCE_ADMISSION"):
            mod_android._serial("")
        with pytest.raises(ValueError, match="DEVICE_CHANGED_SINCE_ADMISSION"):
            mod_android._serial("SER2")
    finally:
        gate_mod._CURRENT.reset(token)


def test_pm13_approval_binds_concrete_serial_and_model(owner_store, monkeypatch, workdir):
    _devices(monkeypatch, model="PixelA")
    pulled = []
    monkeypatch.setattr(mod_android, "_pull_new", lambda *a, **k: pulled.append(a))
    f = workdir / "existing.txt"
    f.write_text("original", encoding="utf-8")
    res = mod_android.adb_pull("/storage/emulated/0/Download/pdc_test/a.txt", str(f), overwrite=True)  # empty serial
    assert res["status"] == "APPROVAL_REQUIRED", res
    text = _pending_text(res["approval_id"])
    assert "SER1" in text and "PixelA" in text
    grant_approval(res["approval_id"], 900, grantor="test")
    _devices(monkeypatch, model="PixelB")  # another phone with the same serial now
    res2 = mod_android.adb_pull("/storage/emulated/0/Download/pdc_test/a.txt", str(f), overwrite=True,
                                approval_id=res["approval_id"])
    assert res2["status"] == "REFUSED", res2
    assert pulled == []
    assert f.read_text(encoding="utf-8") == "original"


def test_pm13_empty_serial_with_two_devices_refused(owner_store, monkeypatch, workdir):
    monkeypatch.setattr(mod_android, "list_devices", lambda: [
        {"serial": "A1", "state": "device", "model": "m"}, {"serial": "B2", "state": "device", "model": "m"}])
    res = mod_android.adb_pull("/storage/emulated/0/Download/pdc_test/a.txt", str(workdir / "new.txt"))
    assert res["status"] == "REFUSED" and res["code"].startswith("SERIAL_REQUIRED"), res


@pytest.fixture
def perf_sh(monkeypatch):
    cmds = []

    def fake_sh(serial, cmd, timeout=30):
        cmds.append(cmd)
        if cmd.startswith("pidof"):
            return "4321"
        if cmd.startswith("cat /proc"):
            raise RuntimeError("STOP_AFTER_RESET_DECISION")
        return ""

    monkeypatch.setattr(mod_android, "_sh", fake_sh)
    _devices(monkeypatch)
    return cmds


def test_pm15_perf_sample_no_reset_by_default(owner_store, perf_sh):
    with pytest.raises(RuntimeError, match="STOP_AFTER_RESET_DECISION"):
        mod_android.adb_perf_sample("com.other.app")
    assert perf_sh and not any("reset" in c for c in perf_sh), perf_sh


def test_pm15_perf_reset_non_test_package_needs_approval(owner_store, perf_sh):
    res = mod_android.adb_perf_sample("com.other.app", reset_frames=True)
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert perf_sh == []


def test_pm15_perf_reset_test_package_routine(owner_store, perf_sh):
    with pytest.raises(RuntimeError, match="STOP_AFTER_RESET_DECISION"):
        mod_android.adb_perf_sample("dev.personaldc.app", reset_frames=True)
    assert "dumpsys gfxinfo dev.personaldc.app reset" in perf_sh


# ======================================================================== PM-S1-16 Session.done
from pdc_ext import mod_terminal  # noqa: E402


class _FakeJob:
    def __init__(self, members, terminate_clears: bool):
        self.handle = 1
        self.members = list(members)
        self.query_ok = True
        self.terminated = 0
        self.clears = terminate_clears

    def pids(self):
        return list(self.members)

    def terminate(self):
        self.terminated += 1
        if self.clears:
            self.members = []
        return True


class _FakeProc:
    def __init__(self, rc):
        self.rc = rc

    def poll(self):
        return self.rc


def _fake_session(proc_rc, job) -> "mod_terminal.Session":
    s = object.__new__(mod_terminal.Session)
    s.id, s.proc, s.job, s.closed = "s-test", _FakeProc(proc_rc), job, False
    s.started = time.monotonic()
    return s


def test_pm16_session_not_done_while_job_member_survives():
    job = _FakeJob([555], terminate_clears=False)
    s = _fake_session(0, job)  # root exited
    assert s.done() is False
    assert job.terminated >= 1, "leftover descendants must be terminated when the root is gone"


def test_pm16_session_done_once_job_empty():
    job = _FakeJob([555], terminate_clears=True)
    assert _fake_session(0, job).done() is True


def test_pm16_session_not_done_when_job_query_fails():
    job = _FakeJob([], terminate_clears=True)
    job.query_ok = False
    job.terminate = lambda: True  # query keeps failing
    assert _fake_session(0, job).done() is False


def test_pm16_session_running_root_not_done():
    assert _fake_session(None, _FakeJob([], True)).done() is False


# ======================================================================== PM-S1-17 reconcile_orphans
class _Managed:
    def __init__(self, mid, state, recovered):
        self.meta = {"id": mid, "pid": 40000 + len(mid), "created": 5, "job_name": None, "state": state,
                     "recovered": recovered,
                     "owner": procs.current_user()}  # PM-S1-18-R9: records need an owner to be stopped


def test_pm17_reconcile_stops_recovered_running_processes(monkeypatch):
    from dc_v2.winops import process_tools

    reg = {"a": _Managed("a", "running", True), "b": _Managed("b", "exited", True),
           "c": _Managed("c", "running", False), "d": _Managed("d", "running", True)}
    stopped = []
    monkeypatch.setattr(process_tools, "ensure_recovered", lambda: None)
    monkeypatch.setattr(process_tools, "_REGISTRY", reg)
    monkeypatch.setattr(mod_terminal, "stop_managed",
                        # PM-S1-17/18-R2: STOPPED counts only when the managed process reached a terminal state
                        lambda m, reason: stopped.append(m.meta["id"]) or m.meta.update(state="exited")
                        or {"status": "STOPPED"})
    assert "exited" in mod_terminal.TERMINAL and "running" not in mod_terminal.TERMINAL
    # PM-S1-17-R5: verification needs a durable, schema-valid record (the in-memory copy is no evidence)
    import shutil
    from dc_v2.winops.common import state_subdir
    folders = []
    for mid in ("a", "d"):
        folder = state_subdir("procs") / mid
        folder.mkdir(parents=True)
        folders.append(folder)
        (folder / "meta.json").write_text(json.dumps({**reg[mid].meta, "state": "exited", "orphans": []}),
                                          encoding="utf-8")
    try:
        res = mod_terminal.reconcile_orphans()
    finally:
        for folder in folders:
            shutil.rmtree(folder, ignore_errors=True)
    assert sorted(stopped) == ["a", "d"], stopped
    assert sorted(r["id"] for r in res["stopped"]) == ["a", "d"]
    assert res["failed"] == []


def test_pm17_reconcile_reports_incomplete_stop(monkeypatch):
    from dc_v2.winops import process_tools

    monkeypatch.setattr(process_tools, "ensure_recovered", lambda: None)
    monkeypatch.setattr(process_tools, "_REGISTRY", {"a": _Managed("a", "running", True)})
    monkeypatch.setattr(mod_terminal, "stop_managed", lambda m, reason: {"status": "STOP_INCOMPLETE"})
    res = mod_terminal.reconcile_orphans()
    assert [r["id"] for r in res["failed"]] == ["a"] and res["stopped"] == []


# ======================================================================== PM-S1-19/20 desktop
from tests_ext.test_ext14_round3_regressions import desk  # noqa: E402,F401  (fixture)
from pdc_ext import mod_desktop  # noqa: E402


def test_pm19_desktop_input_serialized(owner_store, desk, monkeypatch):
    desk["fg"] = desk["add"](100, "notepad.exe")
    owner_store.set_scope("desktop_input_apps", ["notepad.exe"], actor="test", passphrase=PASSPHRASE)
    events, lock = [], threading.Lock()

    def fake_mouse(action, x, y, amount):
        with lock:
            events.append(("enter", x))
        time.sleep(0.25)
        with lock:
            events.append(("exit", x))
        return {"action": action}

    monkeypatch.setattr(mod_desktop, "_mouse", fake_mouse)
    out = []
    threads = [threading.Thread(target=lambda x=x: out.append(mod_desktop.desktop_mouse("click", x, 10)))
               for x in (1, 2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(events) == 4, (events, out)
    kinds = [e[0] for e in events]
    assert kinds == ["enter", "exit", "enter", "exit"], events
    assert events[0][1] == events[1][1] and events[2][1] == events[3][1]


@pytest.mark.parametrize("app,args", [(r"C:\Windows\System32\cmd.exe", None), ("evil.exe", None),
                                      (r"D:\tmp\x.exe", None), ("notepad", ["C:\\secret.txt"]),
                                      ("powershell", None)])
def test_pm20_app_launch_arbitrary_refused(owner_store, monkeypatch, app, args):
    spawned = []
    monkeypatch.setattr(mod_desktop.subprocess, "Popen", lambda *a, **k: spawned.append(a))
    res = mod_desktop.desktop_app_launch(app, args)
    assert res == {"status": "REFUSED", "code": "APP_NOT_ALLOWED"}, res
    assert spawned == []


# ======================================================================== PM-S1-21/22/27 system
from pdc_ext import mod_system  # noqa: E402


def test_pm21_deployment_apply_disabled(owner_store, monkeypatch):
    calls = []
    monkeypatch.setattr(mod_system.deploy_tools, "deployment_apply", lambda *a, **k: calls.append(a))
    res = mod_system.deployment_apply("plan-x")
    assert res["status"] == "REFUSED" and res["code"] == "TOOL_DISABLED_PENDING_CONSOLIDATION", res
    assert calls == []


@pytest.mark.parametrize("tool", ["service_start", "service_stop", "service_restart"])
def test_pm22_service_mutation_needs_approval(owner_store, monkeypatch, tool):
    calls = []
    monkeypatch.setattr(mod_system.service_tools, "_mutate", lambda *a, **k: calls.append(a) or {"ok": True})
    res = getattr(mod_system, tool)("Spooler")
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert calls == []


@pytest.fixture
def kill_env(monkeypatch):
    st = {"created": [111], "terminated": []}

    def creation_time(pid):
        return st["created"].pop(0) if len(st["created"]) > 1 else st["created"][0]

    monkeypatch.setattr(mod_system, "protected_pids", lambda: set())
    monkeypatch.setattr(mod_system.procs, "creation_time", creation_time)
    monkeypatch.setattr(mod_system.procs, "image_path", lambda pid: r"C:\apps\worker.exe")
    # PM-S1-27-R3: only verified identities are killed, one by one (terminate_tree is never used)
    monkeypatch.setattr(mod_system.procs, "terminate_exact", lambda pid, created: st["terminated"].append(
        (pid, created)) or True)
    return st


def test_pm27_kill_approval_binds_identity(owner_store, kill_env):
    res = mod_system.process_kill(999991)
    assert res["status"] == "APPROVAL_REQUIRED", res
    text = _pending_text(res["approval_id"])
    assert "pid_created" in text and "111" in text and "worker.exe" in text
    grant_approval(res["approval_id"], 900, grantor="test")
    out = mod_system.process_kill(999991, approval_id=res["approval_id"])
    assert out.get("status") not in ("REFUSED", "APPROVAL_REQUIRED"), out
    assert kill_env["terminated"] == [(999991, 111)]


def test_pm27_kill_identity_changed_at_execution_refused(owner_store, kill_env):
    res = mod_system.process_kill(999992)
    grant_approval(res["approval_id"], 900, grantor="test")
    kill_env["created"] = [111, 222]  # classify sees the approved process, execution sees a reused pid
    with pytest.raises(PermissionError, match="PROCESS_IDENTITY_CHANGED_SINCE_APPROVAL"):
        mod_system.process_kill(999992, approval_id=res["approval_id"])
    assert kill_env["terminated"] == []


def test_pm27_kill_identity_changed_before_retry_refused(owner_store, kill_env):
    res = mod_system.process_kill(999993)
    grant_approval(res["approval_id"], 900, grantor="test")
    kill_env["created"] = [333]
    out = mod_system.process_kill(999993, approval_id=res["approval_id"])
    assert out["status"] == "REFUSED", out
    assert kill_env["terminated"] == []


def test_pm27_protected_inventory_unavailable_refuses(owner_store, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("powershell gone")

    monkeypatch.setattr(mod_system, "ps_json", boom)
    res = mod_system.process_kill(999994)
    assert res == {"status": "REFUSED", "code": "PROTECTED_INVENTORY_UNAVAILABLE"}, res


def test_pm27_protected_inventory_contents(owner_store, monkeypatch):
    inv = {"procs": [
        {"ProcessId": 5000, "ParentProcessId": 4000, "ExecutablePath": r"C:\py\python.exe",
         "CommandLine": "python -m pdc_ext.server"},
        {"ProcessId": 4000, "ParentProcessId": 1, "ExecutablePath": r"C:\Windows\explorer.exe", "CommandLine": ""},
        {"ProcessId": 6000, "ParentProcessId": 1, "ExecutablePath": r"C:\t\tunnel-client.exe", "CommandLine": ""},
        {"ProcessId": 7000, "ParentProcessId": 1, "ExecutablePath": r"C:\py\python.exe",
         "CommandLine": "python -m personal_dc.server"},
        {"ProcessId": 8000, "ParentProcessId": 1, "ExecutablePath": r"C:\Windows\notepad.exe", "CommandLine": ""},
        {"ProcessId": 9000, "ParentProcessId": 1, "ExecutablePath": r"C:\x\backend.exe", "CommandLine": ""},
    ], "listeners": [9000], "listeners_ok": True}  # PM-S1-27-R2: enumeration must report success
    monkeypatch.setattr(mod_system, "ps_json", lambda *a, **k: inv)
    prot = mod_system.protected_pids()
    assert {5000, 4000, 6000, 7000, 9000, os.getpid()} <= prot, prot
    assert 8000 not in prot
    terminated = []
    monkeypatch.setattr(mod_system.procs, "terminate_tree", lambda *a: terminated.append(a))
    for pid in (5000, 4000, 6000, 7000, 9000):
        res = mod_system.process_kill(pid)
        assert res == {"status": "REFUSED", "code": "PROTECTED_PROCESS"}, (pid, res)
    assert terminated == []
