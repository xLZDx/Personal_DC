"""Module switch matrix: every one of the 14 owner switches in ON/OFF states, initialization, persistence, live
switching, Emergency Stop, fail closed, protected settings, cross-module bypass, cancellation and audit.

The tool-to-module mapping comes from the REAL tool registry (``pdc_ext.server.REGISTERED``, filled from the
``@gated`` declarations of the real tools). Nothing dangerous runs: a refused real tool stops at admission, and the
"admitted" side uses a probe wrapped with exactly the registered modules and risk of the real representative tool.
State lives in the conftest temp roots only.
"""
from __future__ import annotations

import inspect
import json
import shutil
import sys
import time
from pathlib import Path

import pytest

from pdc_ext import control, proc
from pdc_ext.classify import classify_argv
from pdc_ext.control import ControlError, ControlStore
from pdc_ext.gate import GATE, gated
from pdc_ext.modules import KEYS, with_parents

from tests_ext.conftest import DESIGN_MODULES, PASSPHRASE, audit_lines
from tests_ext.test_ext03_gate import _run_in_thread, _wait_running, long_android_job, long_fs_job

EFFECTS: list[str] = []
STATE_CODES = {"CONTROL_NOT_INITIALIZED", "CONTROL_STATE_INVALID"}


@pytest.fixture(autouse=True)
def _clear_effects():
    EFFECTS.clear()
    yield


# ============================================================ real registry -> representative tools
def _registry():
    from pdc_ext import server
    return server.REGISTERED


def _real_functions() -> dict:
    from pdc_ext import mod_android, mod_terminal
    funcs = {fn.__name__: fn for mod in (mod_terminal, mod_android) for fn in mod.TOOLS}
    for name in ("mod_fs", "mod_desktop", "mod_system", "mod_dev", "mod_net", "mod_prod"):
        mod = __import__(f"pdc_ext.{name}", fromlist=["TOOLS"])
        funcs.update({fn.__name__: fn for fn in mod.TOOLS})
    return funcs


def _rep_tool(key: str) -> str:
    """The real tool whose declared (static) modules include ``key``: read-only first, then the smallest closure."""
    reg = _registry()
    cands = sorted((not v["read_only"], len(with_parents(set(v["modules"]))), n)
                   for n, v in reg.items() if key in v["modules"])
    assert cands, f"no registered tool declares module {key}"
    return cands[0][2]


REPS = {k: _rep_tool(k) for k in KEYS}
_PROBES: dict = {}


def _probe(key: str):
    """A gated probe with exactly the registered modules and risk of the real representative tool of ``key``."""
    if key not in _PROBES:
        entry = _registry()[REPS[key]]
        mods = frozenset(entry["modules"])

        @gated(mods, risk=entry["risk"], name=f"matrix_probe_{key}")
        def probe() -> dict:
            EFFECTS.append(key)
            return {"ran": True}

        _PROBES[key] = probe
    return _PROBES[key]


def _closure(key: str) -> frozenset:
    return with_parents(set(_registry()[REPS[key]]["modules"]))


def _expect_admitted(key: str, res: dict) -> None:
    if _registry()[REPS[key]]["risk"] == "routine":
        assert res == {"ran": True}, (key, res)
    else:
        assert res.get("status") == "APPROVAL_REQUIRED", (key, res)


def _call_real(name: str) -> dict:
    fn = _real_functions()[name]
    kwargs = {p.name: "x" for p in inspect.signature(fn).parameters.values()
              if p.default is p.empty and p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)}
    return fn(**kwargs)


def _all_refused(code_check) -> None:
    for key in KEYS:
        res = _probe(key)()
        assert res.get("status") == "REFUSED" and code_check(res["code"]), (key, res)
    assert EFFECTS == []


def _tray_on(store, key: str) -> None:
    store.set_module(key, True, actor="tray", passphrase=PASSPHRASE)


# ============================================================ 1. initialization
def test_m1_all_14_modules_on_after_valid_owner_init(fresh_store):
    fresh_store.initialize(PASSPHRASE, actor="test")
    s = fresh_store.read()
    assert len(KEYS) == 14 and set(KEYS) == set(DESIGN_MODULES)
    assert s["modules"] == {k: True for k in KEYS}
    assert s["emergency_stop"] is False


def test_m1_every_module_has_a_real_registered_tool():
    assert set(REPS) == set(KEYS)
    reg = _registry()
    assert all(REPS[k] in reg and k in reg[REPS[k]]["modules"] for k in KEYS)


@pytest.mark.parametrize("key", KEYS)
def test_m1_every_module_admits_its_tool_after_init(owner_store, key):
    _expect_admitted(key, _probe(key)())


# ============================================================ 2. ON/OFF per module, others unaffected
@pytest.mark.parametrize("key", KEYS)
def test_m2_off_refuses_real_tool_and_probe_with_stable_code(owner_store, key):
    owner_store.set_module(key, False, actor="tray")
    res = _call_real(REPS[key])  # the REAL tool stops at admission, before any argument is looked at
    assert res == {"status": "REFUSED", "code": f"MODULE_DISABLED:{key}"} or (
        res["status"] == "REFUSED" and res["code"] == f"MODULE_DISABLED:{key}"), res
    res = _probe(key)()
    assert res["status"] == "REFUSED" and res["code"] == f"MODULE_DISABLED:{key}", res
    assert EFFECTS == []


@pytest.mark.parametrize("key", KEYS)
def test_m2_off_leaves_unrelated_modules_unaffected_and_on_again_admits(owner_store, key):
    owner_store.set_module(key, False, actor="tray")
    for other in KEYS:
        res = _probe(other)()
        if key in _closure(other):  # the switch itself or a parent switch of the tool
            assert res["status"] == "REFUSED" and res["code"] == f"MODULE_DISABLED:{key}", (other, res)
        else:
            _expect_admitted(other, res)
    _tray_on(owner_store, key)
    for other in KEYS:
        _expect_admitted(other, _probe(other)())


@pytest.mark.parametrize("key", [k for k in KEYS if any(m.key == k and m.parent for m in
                                                          __import__("pdc_ext.modules", fromlist=["MODULES"]).MODULES)])
def test_m2_child_module_off_does_not_switch_parent_off(owner_store, key):
    from pdc_ext.modules import BY_KEY
    owner_store.set_module(key, False, actor="tray")
    parent = BY_KEY[key].parent
    assert owner_store.read()["modules"][parent] is True
    _expect_admitted(parent, _probe(parent)())


def test_m2_parent_off_refuses_every_child_tool(owner_store):
    from pdc_ext.modules import MODULES
    for parent in ("devtools", "network", "system", "filesystem"):
        owner_store.set_module(parent, False, actor="tray")
        for m in MODULES:
            if m.parent == parent:
                res = _probe(m.key)()
                assert res["status"] == "REFUSED" and f"MODULE_DISABLED:{parent}" in res["code"], (m.key, res)
        _tray_on(owner_store, parent)


# ============================================================ 3. live switching, no restart
def test_m3_switch_takes_effect_immediately_without_restart(owner_store):
    for key in KEYS:
        probe = _probe(key)
        _expect_admitted(key, probe())
        owner_store.set_module(key, False, actor="tray")
        assert probe()["code"] == f"MODULE_DISABLED:{key}"
        _tray_on(owner_store, key)
        _expect_admitted(key, probe())


# ============================================================ 4. persistence
@pytest.mark.parametrize("key", KEYS)
def test_m4_off_survives_state_reload_and_is_never_reset(owner_store, key, monkeypatch):
    owner_store.set_module(key, False, actor="tray")
    reloaded = ControlStore(root=owner_store.root)  # a new control instance on the same state dir
    assert reloaded.read()["modules"][key] is False
    assert all(v for k, v in reloaded.read()["modules"].items() if k != key)
    monkeypatch.setattr(control, "_STORE", reloaded)
    res = _probe(key)()
    assert res["status"] == "REFUSED" and res["code"] == f"MODULE_DISABLED:{key}", res
    other = next(k for k in KEYS if k != key and key not in _closure(k))
    reloaded.set_module(other, False, actor="tray")  # an unrelated change does not flip it back
    assert ControlStore(root=owner_store.root).read()["modules"][key] is False
    with pytest.raises(ControlError):  # re-initialization over a valid state never resets switches
        ControlStore(root=owner_store.root).initialize(PASSPHRASE, actor="test")
    assert ControlStore(root=owner_store.root).read()["modules"][key] is False


def test_m4_on_state_also_persists_and_off_set_is_exact(owner_store):
    off = {"git", "wsl", "desktop"}
    for k in off:
        owner_store.set_module(k, False, actor="tray")
    mods = ControlStore(root=owner_store.root).read()["modules"]
    assert {k for k, v in mods.items() if not v} == off


# ============================================================ 5. Enable All / Disable All
def test_m5_disable_all_then_enable_all(owner_store):
    owner_store.set_all(False, actor="tray")  # restricting: no passphrase
    assert not any(owner_store.read()["modules"].values())
    _all_refused(lambda c: c.startswith("MODULE_DISABLED:"))
    with pytest.raises(ControlError) as ei:  # permitting needs the owner passphrase
        owner_store.set_all(True, actor="tray")
    assert ei.value.code == "OWNER_PASSPHRASE_REQUIRED"
    assert not any(owner_store.read()["modules"].values())
    with pytest.raises(ControlError):
        owner_store.set_all(True, actor="tray", passphrase="wrong-passphrase-000")
    assert not any(owner_store.read()["modules"].values())
    owner_store.set_all(True, actor="tray", passphrase=PASSPHRASE)
    assert all(owner_store.read()["modules"].values())
    for key in KEYS:
        _expect_admitted(key, _probe(key)())


def test_m5_disable_all_persists_across_reload(owner_store):
    owner_store.set_all(False, actor="tray")
    assert not any(ControlStore(root=owner_store.root).read()["modules"].values())


# ============================================================ 6. Emergency Stop
def test_m6_emergency_stop_refuses_everything_cancels_jobs_keeps_recovery(owner_store):
    modules_before = owner_store.read()["modules"]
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
        assert box["res"]["status"] == "CANCELLED" and "EMERGENCY_STOP" in box["res"]["code"], box["res"]
        assert box["t1"] - t_stop < 2.0
    _all_refused(lambda c: c == "EMERGENCY_STOP")
    s = owner_store.read()
    assert s["emergency_stop"] is True and s["modules"] == modules_before  # switches are not rewritten
    assert not any(s["grants"].values())
    # local recovery controls stay available
    from pdc_ext.server import control_status
    st = control_status()
    assert st["control"]["state"] == "OK" and st["control"]["emergency_stop"] is True
    owner_store.set_module("desktop", False, actor="tray")  # restricting changes still work during the stop
    with pytest.raises(ControlError) as ei:
        owner_store.clear_emergency(actor="tray", passphrase=None)
    assert ei.value.code == "OWNER_PASSPHRASE_REQUIRED"
    assert owner_store.read()["emergency_stop"] is True
    owner_store.clear_emergency(actor="owner", passphrase=PASSPHRASE)
    assert owner_store.read()["emergency_stop"] is False
    res = _probe("desktop")()
    assert res["code"] == "MODULE_DISABLED:desktop"
    _expect_admitted("git", _probe("git")())


def test_m6_emergency_stop_survives_reload(owner_store):
    owner_store.emergency_stop(actor="tray")
    assert ControlStore(root=owner_store.root).read()["emergency_stop"] is True


# ============================================================ 7. fail closed
def _tamper_missing(st):
    st.state_path.unlink()


def _tamper_garbage(st):
    st.state_path.write_bytes(b"{ not json")


def _tamper_content(st):
    data = json.loads(st.state_path.read_text(encoding="utf-8"))
    data["modules"]["terminal"] = False  # content changed, old HMAC kept
    st.state_path.write_text(json.dumps(data), encoding="utf-8")


def _tamper_key(st):
    st.read()
    st.key_path.unlink()


def _tamper_owner(st):
    st.read()
    st.owner_path.unlink()


def _tamper_unknown_module(st):
    body = {k: v for k, v in json.loads(st.state_path.read_text(encoding="utf-8")).items() if k != "hmac"}
    body["modules"]["evil_module"] = True
    st.state_path.write_text(json.dumps(st._seal(body)), encoding="utf-8")


@pytest.mark.parametrize("tamper", [_tamper_missing, _tamper_garbage, _tamper_content, _tamper_key, _tamper_owner,
                                    _tamper_unknown_module], ids=lambda f: f.__name__[8:])
def test_m7_missing_corrupt_or_unauthorized_state_refuses_everything(owner_store, tamper):
    tamper(owner_store)
    _all_refused(lambda c: c in STATE_CODES)
    assert owner_store.status()["all_operations_refused"] is True


def test_m7_never_initialized_refuses_everything(fresh_store):
    _all_refused(lambda c: c == "CONTROL_NOT_INITIALIZED")


# ============================================================ 8. protected settings
def test_m8_no_registered_tool_can_change_control_state():
    reg = _registry()
    writers = [n for n in reg if n.startswith(("control_", "owner_", "module_", "emergency", "recover", "reset"))
               and n != "control_status"]
    assert writers == []
    assert reg["control_status"]["read_only"] is True
    for name, entry in reg.items():  # no tool takes a control-state parameter
        params = set(inspect.signature(_real_functions().get(name, lambda: 0)).parameters) if name != "control_status" \
            else set()
        assert not params & {"modules", "emergency_stop", "passphrase", "actor"}, (name, params)


def test_m8_file_tools_cannot_touch_control_state(owner_store, session_root, workdir):
    from pdc_ext import mod_fs
    owner_store.set_scope("fs_roots", [str(session_root), str(workdir)], actor="owner", passphrase=PASSPHRASE)
    state_before = owner_store.state_path.read_bytes()
    owner_before = owner_store.owner_path.read_bytes()
    modules_before = owner_store.read()["modules"]
    forged = json.dumps({"modules": {k: True for k in KEYS}})
    src = workdir / "forged.json"
    src.write_text(forged, encoding="utf-8")
    attempts = [
        lambda: mod_fs.write_text_file(str(owner_store.state_path), forged, overwrite=True),
        lambda: mod_fs.write_text_file(str(owner_store.owner_path), forged, overwrite=True),
        lambda: mod_fs.fs_copy(str(src), str(owner_store.state_path), overwrite=True),
        lambda: mod_fs.read_text_file(str(owner_store.state_path)),
    ]
    for attempt in attempts:
        try:
            res = attempt()
        except (ValueError, PermissionError) as exc:
            res = {"status": "RAISED", "code": str(exc)}
        assert res.get("status") in ("RAISED", "REFUSED", "APPROVAL_REQUIRED"), res
        if res["status"] != "APPROVAL_REQUIRED":
            assert "PROTECTED" in res["code"], res
    assert owner_store.state_path.read_bytes() == state_before
    assert owner_store.owner_path.read_bytes() == owner_before
    assert owner_store.read()["modules"] == modules_before


@pytest.mark.parametrize("name", ["state.json", "state.last-good.json", "generation.hwm.json"])
def test_m8_terminal_text_naming_control_files_is_refused(owner_store, session_root, workdir, name):
    from pdc_ext.mod_terminal import command_execute
    for shell, cmd in (("powershell", f"Set-Content '{session_root}\\control\\{name}' '{{}}'"),
                       ("cmd", f"type {session_root}\\control\\{name}")):
        res = command_execute(shell=shell, command=cmd, cwd=str(workdir), timeout_s=10)
        assert res["status"] == "REFUSED" and "PROTECTED" in res["code"], res
    assert all(owner_store.read()["modules"].values())


def test_m8_tray_and_owner_path_can_change_switches(owner_store):
    owner_store.set_module("docker", False, actor="tray")  # restricting: tray alone
    assert owner_store.read()["modules"]["docker"] is False
    with pytest.raises(ControlError) as ei:  # permitting: owner passphrase required, not just an actor name
        owner_store.set_module("docker", True, actor="agent")
    assert ei.value.code == "OWNER_PASSPHRASE_REQUIRED"
    with pytest.raises(ControlError):
        owner_store.set_module("docker", True, actor="agent", passphrase="wrong-passphrase-000")
    assert owner_store.read()["modules"]["docker"] is False
    owner_store.set_module("docker", True, actor="owner", passphrase=PASSPHRASE)
    assert owner_store.read()["modules"]["docker"] is True
    with pytest.raises(ControlError) as ei:
        owner_store.set_module("not_a_module", False, actor="tray")
    assert str(ei.value.code).startswith("UNKNOWN_MODULE")


# ============================================================ 9. cross-module bypass through the terminal
SHELL_TEXT = {"git": "git status", "android": "adb devices", "docker": "docker ps", "wsl": "wsl -l",
              "ssh": "ssh somehost id", "flutter": "flutter doctor"}


@pytest.mark.parametrize("shell", ["powershell", "cmd"])
@pytest.mark.parametrize("key", sorted(SHELL_TEXT))
def test_m9_terminal_shell_text_cannot_reach_a_disabled_module(owner_store, workdir, key, shell):
    from pdc_ext.mod_terminal import command_execute
    owner_store.set_module(key, False, actor="tray")
    res = command_execute(shell=shell, command=SHELL_TEXT[key], cwd=str(workdir), timeout_s=10)
    assert res["status"] == "REFUSED", res
    assert res["code"] == f"UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON:{key}", res


@pytest.mark.parametrize("key", [k for k in KEYS if k != "terminal"])
def test_m9_terminal_script_cannot_reach_any_disabled_module(owner_store, workdir, key):
    from pdc_ext.mod_terminal import command_execute
    script = workdir / "payload.py"
    script.write_text("open('should-not-exist.txt', 'w').write('x')", encoding="utf-8")
    owner_store.set_module(key, False, actor="tray")
    res = command_execute(shell="exec", argv=[sys.executable, str(script)], cwd=str(workdir), timeout_s=10)
    assert res["status"] == "REFUSED" and res["code"] == f"UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON:{key}", res
    assert not (workdir / "should-not-exist.txt").exists()


EXEC_ARGV = {"git": ["git", "status"], "android": ["adb", "devices"], "docker": ["docker", "ps"],
             "wsl": ["wsl", "-l"], "ssh": ["ssh", "somehost", "id"], "flutter": ["flutter", "doctor"]}


@pytest.mark.parametrize("key", sorted(EXEC_ARGV))
def test_m9_terminal_exec_of_the_module_cli_is_refused_when_module_off(owner_store, workdir, key):
    from pdc_ext.mod_terminal import command_execute
    argv = EXEC_ARGV[key]
    if not shutil.which(argv[0]):
        pytest.skip(f"{argv[0]} is not installed on this machine")
    try:
        classify_argv(argv)
    except ValueError as exc:
        pytest.skip(f"{argv[0]} cannot be classified here: {exc}")
    owner_store.set_module(key, False, actor="tray")
    res = command_execute(shell="exec", argv=argv, cwd=str(workdir), timeout_s=10)
    assert res["status"] == "REFUSED", res
    assert key in res["code"].split(":", 1)[1].split(","), res


def test_m9_terminal_off_refuses_catalog_commands_too(owner_store, workdir):
    from pdc_ext.mod_terminal import command_execute
    owner_store.set_module("terminal", False, actor="tray")
    res = command_execute(shell="exec", argv=["whoami"], cwd=str(workdir), timeout_s=10)
    assert res["status"] == "REFUSED" and res["code"] == "MODULE_DISABLED:terminal", res


# ============================================================ 10. disabling a module cancels its running operation
@pytest.mark.parametrize("key", KEYS)
def test_m10_disabling_a_module_cancels_its_running_operation(owner_store, key):
    tool = f"matrix_job_{key}"

    @gated({key}, cancellable=True, name=tool)
    def job() -> dict:
        return proc.run([sys.executable, "-c", "import time; time.sleep(30)"], timeout=60)

    t, box = _run_in_thread(job)
    _wait_running(tool)
    t_off = time.monotonic()
    owner_store.set_module(key, False, actor="tray")
    GATE.sweep()
    t.join(10)
    assert not t.is_alive()
    assert "exc" not in box, box.get("exc")
    assert box["res"]["status"] == "CANCELLED" and f"MODULE_DISABLED:{key}" in box["res"]["code"], box["res"]
    assert box["t1"] - t_off < 5.0


# ============================================================ 11. audit
@pytest.mark.parametrize("key", KEYS)
def test_m11_each_switch_change_is_audited_redacted_and_chained(owner_store, key):
    from pdc_ext import audit
    start = len(audit_lines())
    owner_store.set_module(key, False, actor="tray")
    owner_store.set_module(key, True, actor="tray", passphrase=PASSPHRASE)
    new = [json.loads(line) for line in audit_lines()[start:]]
    ok = [e for e in new if e["event"] == "control.update" and e["status"] == "OK"]
    assert len(ok) == 2, new
    assert f"module:{key}:off" in ok[0]["details"]["restricting"] and ok[0]["actor"] == "tray"
    assert f"module:{key}:on" in ok[1]["details"]["permitting"]
    assert ok[1]["details"]["seq"] == ok[0]["details"]["seq"] + 1
    pending = [e for e in new if e["event"] == "control.update" and e["status"] == "PENDING"]
    assert len(pending) == 1 and f"module:{key}:on" in pending[0]["details"]["permitting"]  # recorded first
    assert PASSPHRASE not in "\n".join(audit_lines()[start:])
    assert audit.verify_chain()["ok"] is True


def test_m11_enable_all_disable_all_and_emergency_stop_are_audited(owner_store):
    start = len(audit_lines())
    owner_store.set_all(False, actor="tray")
    owner_store.set_all(True, actor="tray", passphrase=PASSPHRASE)
    owner_store.emergency_stop(actor="tray")
    new = [json.loads(line) for line in audit_lines()[start:]]
    ok = [e for e in new if e["event"] == "control.update" and e["status"] == "OK"]
    assert any(len([r for r in e["details"]["restricting"] if r.startswith("module:")]) == 14 for e in ok)
    assert any(len([r for r in e["details"]["permitting"] if r.startswith("module:")]) == 14 for e in ok)
    assert any(e["event"] == "control.emergency_stop" for e in new)
    assert PASSPHRASE not in "\n".join(audit_lines()[start:])
