"""EXT-02 control state: fail closed, owner init, direction rule, concurrency, audit, recovery, reset.

Expected values come from docs/v2_2_ext/03_SPRINT_PLAN.md (C1-C8) and 02_DESIGN.md sections 2.1, 2.2, 5.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from pdc_ext import control
from pdc_ext.control import ControlError, ControlStore
from pdc_ext.gate import gated

from tests_ext.conftest import DESIGN_MODULES, PASSPHRASE, audit_lines

SIDE_EFFECTS: list[str] = []


@gated({"terminal"})
def _probe_terminal() -> dict:
    SIDE_EFFECTS.append("terminal")
    return {"ran": True}


@gated({"filesystem"})
def _probe_filesystem() -> dict:
    SIDE_EFFECTS.append("filesystem")
    return {"ran": True}


def _assert_all_refused(code: str) -> None:
    SIDE_EFFECTS.clear()
    for probe in (_probe_terminal, _probe_filesystem):
        res = probe()
        assert res["status"] == "REFUSED", res
        assert res["code"] == code, res
    assert SIDE_EFFECTS == []


def _raw(st: ControlStore) -> dict:
    return json.loads(st.state_path.read_text(encoding="utf-8"))


def _write_raw(st: ControlStore, data: dict) -> None:
    st.state_path.write_text(json.dumps(data), encoding="utf-8")


# ------------------------------------------------------------------ C1 missing state
def test_c1_missing_state_refuses_every_gated_tool(fresh_store):
    with pytest.raises(ControlError) as ei:
        fresh_store.read()
    assert ei.value.code == "CONTROL_NOT_INITIALIZED"
    _assert_all_refused("CONTROL_NOT_INITIALIZED")
    status = fresh_store.status()
    assert status["state"] == "NOT_INITIALIZED"
    assert status["all_operations_refused"] is True


def test_c1_state_file_deleted_after_init_fails_closed(owner_store):
    owner_store.state_path.unlink()
    with pytest.raises(ControlError) as ei:
        owner_store.read()
    assert ei.value.code in ("CONTROL_NOT_INITIALIZED", "CONTROL_STATE_INVALID")
    _assert_all_refused(ei.value.code)


# ------------------------------------------------------------------ C2 invalid state
def test_c2_unreadable_json_refuses(owner_store):
    owner_store.state_path.write_bytes(b"{ not json")
    _assert_all_refused("CONTROL_STATE_INVALID")
    assert owner_store.status()["state"] == "INVALID"


def test_c2_bad_hmac_refuses(owner_store):
    data = _raw(owner_store)
    data["modules"]["terminal"] = False  # tampered content, old hmac kept
    _write_raw(owner_store, data)
    _assert_all_refused("CONTROL_STATE_INVALID")


def test_c2_forged_hmac_with_wrong_key_refuses(owner_store):
    import hashlib
    import hmac as _hmac
    data = _raw(owner_store)
    body = {k: v for k, v in data.items() if k != "hmac"}
    body["emergency_stop"] = False
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    body["hmac"] = _hmac.new(b"\x00" * 32, canon, hashlib.sha256).hexdigest()
    _write_raw(owner_store, body)
    _assert_all_refused("CONTROL_STATE_INVALID")


def test_c2_unknown_module_key_refuses_even_if_correctly_sealed(owner_store):
    body = {k: v for k, v in _raw(owner_store).items() if k != "hmac"}
    body["modules"]["evil_module"] = True
    _write_raw(owner_store, owner_store._seal(body))  # valid HMAC, so only the key check can refuse
    _assert_all_refused("CONTROL_STATE_INVALID")


def test_c2_missing_module_key_refuses_even_if_correctly_sealed(owner_store):
    body = {k: v for k, v in _raw(owner_store).items() if k != "hmac"}
    del body["modules"]["android"]
    _write_raw(owner_store, owner_store._seal(body))
    _assert_all_refused("CONTROL_STATE_INVALID")


def test_c2_wrong_schema_refuses(owner_store):
    body = {k: v for k, v in _raw(owner_store).items() if k != "hmac"}
    body["schema"] = "pdc-ext-control/999"
    _write_raw(owner_store, owner_store._seal(body))
    _assert_all_refused("CONTROL_STATE_INVALID")


def test_c2_removed_control_key_refuses(owner_store):
    owner_store.read()  # warm the cache: a removed key must still fail closed
    owner_store.key_path.unlink()
    _assert_all_refused("CONTROL_STATE_INVALID")


# ------------------------------------------------------------------ C3 owner init
def test_c3_init_writes_all_14_modules_on(fresh_store):
    fresh_store.initialize(PASSPHRASE, actor="test")
    s = ControlStore(root=fresh_store.root).read()
    assert set(s["modules"]) == set(DESIGN_MODULES)
    assert len(s["modules"]) == 14
    assert all(v is True for v in s["modules"].values())
    assert s["emergency_stop"] is False
    SIDE_EFFECTS.clear()
    assert _probe_terminal() == {"ran": True}


def test_c3_init_refuses_short_passphrase(fresh_store):
    with pytest.raises(ControlError):
        fresh_store.initialize("short", actor="test")


# ------------------------------------------------------------------ C4 re-init refused
def test_c4_reinit_over_valid_state_refused_and_state_kept(owner_store):
    owner_store.set_module("android", False, actor="test")
    before = _raw(owner_store)
    with pytest.raises(ControlError) as ei:
        owner_store.initialize("another-passphrase-123", actor="test")
    assert ei.value.code == "CONTROL_ALREADY_INITIALIZED"
    assert _raw(owner_store) == before
    assert owner_store.read()["modules"]["android"] is False
    owner_store.verify_passphrase(PASSPHRASE)  # old owner credential still in force


# ------------------------------------------------------------------ C5 persistence
def test_c5_off_persists_for_new_store_instance(owner_store):
    owner_store.set_module("desktop", False, actor="test")
    again = ControlStore(root=owner_store.root)
    assert again.read()["modules"]["desktop"] is False


def test_c5_off_persists_across_a_new_process(owner_store, session_root):
    owner_store.set_module("network", False, actor="test")
    code = ("import sys, json; from pdc_ext.control import ControlStore; "
            "s = ControlStore(root=sys.argv[1]).read(); print(json.dumps(s['modules']))")
    env = {**os.environ, "PDC_EXT_STATE_DIR": str(session_root)}
    done = subprocess.run([sys.executable, "-c", code, str(owner_store.root)], capture_output=True, text=True,
                          timeout=60, env=env, cwd=str(Path(__file__).resolve().parents[1]))
    assert done.returncode == 0, done.stderr
    mods = json.loads(done.stdout.strip().splitlines()[-1])
    assert mods["network"] is False
    assert mods["terminal"] is True


# ------------------------------------------------------------------ C6 direction rule
@pytest.mark.parametrize("passphrase,code", [(None, "OWNER_PASSPHRASE_REQUIRED"),
                                             ("wrong-passphrase-000", "OWNER_PASSPHRASE_INVALID")])
def test_c6_permitting_module_on_needs_passphrase(owner_store, passphrase, code):
    owner_store.set_module("git", False, actor="test")
    seq = owner_store.read()["seq"]
    with pytest.raises(ControlError) as ei:
        owner_store.set_module("git", True, actor="test", passphrase=passphrase)
    assert ei.value.code == code
    s = owner_store.read()
    assert s["modules"]["git"] is False
    assert s["seq"] == seq


def test_c6_permitting_module_on_with_passphrase_allowed(owner_store):
    owner_store.set_module("git", False, actor="test")
    owner_store.set_module("git", True, actor="test", passphrase=PASSPHRASE)
    assert owner_store.read()["modules"]["git"] is True


def test_c6_restricting_changes_need_no_passphrase(owner_store):
    owner_store.set_module("docker", False, actor="tray")
    owner_store.set_grant("adb_routine", False, actor="tray")
    s = owner_store.read()
    assert s["modules"]["docker"] is False
    assert s["grants"]["adb_routine"] is False
    owner_store.set_all(False, actor="tray")
    assert not any(owner_store.read()["modules"].values())
    owner_store.emergency_stop(actor="tray")
    assert owner_store.read()["emergency_stop"] is True


@pytest.mark.parametrize("action", ["enable_all", "clear_emergency", "grant_on", "scope_widen"])
def test_c6_other_permitting_changes_need_passphrase(owner_store, action):
    owner_store.set_module("ssh", False, actor="tray")
    owner_store.set_grant("network_diag", False, actor="tray")
    owner_store.emergency_stop(actor="tray")
    before = owner_store.read()
    with pytest.raises(ControlError) as ei:
        if action == "enable_all":
            owner_store.set_all(True, actor="test")
        elif action == "clear_emergency":
            owner_store.clear_emergency(actor="test", passphrase=None)
        elif action == "grant_on":
            owner_store.set_grant("network_diag", True, actor="test")
        else:
            owner_store.set_scope("fs_roots", before["scopes"]["fs_roots"] + ["E:\\"], actor="test")
    assert ei.value.code == "OWNER_PASSPHRASE_REQUIRED"
    assert owner_store.read() == before


def test_c6_mixed_change_needs_passphrase_and_applies_nothing(owner_store):
    owner_store.set_module("wsl", False, actor="test")
    before = owner_store.read()

    def mixed(s):
        s["modules"]["terminal"] = False  # restricting
        s["modules"]["wsl"] = True        # permitting
    with pytest.raises(ControlError) as ei:
        owner_store.update(mixed, actor="test")
    assert ei.value.code == "OWNER_PASSPHRASE_REQUIRED"
    assert owner_store.read() == before
    owner_store.update(mixed, actor="test", passphrase=PASSPHRASE)
    s = owner_store.read()
    assert s["modules"]["terminal"] is False and s["modules"]["wsl"] is True


# ------------------------------------------------------------------ C7 concurrency
def test_c7_concurrent_updates_keep_linear_seq_and_valid_hmac(owner_store):
    keys = [k for k in DESIGN_MODULES if k != "terminal"]  # 13 distinct restricting changes
    seq0 = owner_store.read()["seq"]
    start = len(audit_lines())
    errors: list[BaseException] = []
    barrier = threading.Barrier(len(keys))

    def worker(key: str) -> None:
        st = ControlStore(root=owner_store.root)  # separate instance: only the file lock serializes
        try:
            barrier.wait(10)
            st.set_module(key, False, actor=f"t-{key}")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(k,)) for k in keys]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert errors == []
    final = ControlStore(root=owner_store.root).read()  # verifies the HMAC
    assert final["seq"] == seq0 + len(keys)
    seqs = [e["details"]["seq"] for e in map(json.loads, audit_lines()[start:]) if e["event"] == "control.update"]
    assert sorted(seqs) == list(range(seq0 + 1, seq0 + len(keys) + 1))  # no lost or duplicated seq
    assert all(final["modules"][k] is False for k in keys)
    assert final["modules"]["terminal"] is True


# ------------------------------------------------------------------ C8 audit
def test_c8_every_change_is_audited_with_seq_and_no_secret(owner_store):
    start = len(audit_lines())
    owner_store.set_module("flutter", False, actor="tray")
    owner_store.set_module("flutter", True, actor="tray", passphrase=PASSPHRASE)
    owner_store.emergency_stop(actor="tray")
    final_seq = owner_store.read()["seq"]
    new = [json.loads(line) for line in audit_lines()[start:]]
    # Review fix: a permitting change is first recorded as PENDING (on record before it takes effect),
    # then OK after the write; restrictions write only the OK record.
    pending = [e for e in new if e["event"] == "control.update" and e["status"] == "PENDING"]
    assert len(pending) == 1 and "module:flutter:on" in pending[0]["details"]["permitting"]
    updates = [e for e in new if e["event"] == "control.update" and e["status"] == "OK"]
    assert len(updates) == 3
    assert [e["details"]["seq"] for e in updates] == [final_seq - 2, final_seq - 1, final_seq]
    assert any("module:flutter:off" in e["details"]["restricting"] for e in updates)
    assert any("module:flutter:on" in e["details"]["permitting"] for e in updates)
    assert any(e["event"] == "control.emergency_stop" for e in new)
    raw = "\n".join(audit_lines())
    assert PASSPHRASE not in raw


def test_c8_audit_redacts_secret_keys_and_chain_is_valid(owner_store):
    from pdc_ext import audit
    audit.record("test.event", "OK", actor="test", token="tok-ABCDEF-123456", password="pw-zzz-987654")
    last = json.loads(audit_lines()[-1])
    assert "tok-ABCDEF-123456" not in json.dumps(last)
    assert "pw-zzz-987654" not in json.dumps(last)
    assert audit.verify_chain()["ok"] is True


def test_c8_wrong_passphrase_attempt_is_audited(owner_store):
    start = len(audit_lines())
    owner_store.set_module("git", False, actor="test")
    with pytest.raises(ControlError):
        owner_store.set_module("git", True, actor="test", passphrase="wrong-passphrase-000")
    new = [json.loads(line) for line in audit_lines()[start:]]
    assert any(e["event"] == "control.owner_auth" and e["status"] == "DENIED" for e in new)
    assert "wrong-passphrase-000" not in "\n".join(audit_lines()[start:])


# ------------------------------------------------------------------ recovery and reset
def test_recover_restores_last_good_not_all_on(owner_store):
    owner_store.set_module("android", False, actor="test")
    owner_store.set_module("desktop", False, actor="test")
    owner_store.state_path.write_bytes(b"garbage")
    with pytest.raises(ControlError):
        owner_store.read()
    res = owner_store.recover(PASSPHRASE, actor="test")
    assert res["restored"] == "last_good"
    s = owner_store.read()
    assert s["modules"]["android"] is False and s["modules"]["desktop"] is False
    assert not all(s["modules"].values())


def test_recover_without_valid_last_good_is_all_off_and_stopped(owner_store):
    owner_store.state_path.write_bytes(b"garbage")
    owner_store.last_good.write_bytes(b"garbage")
    res = owner_store.recover(PASSPHRASE, actor="test")
    assert res["restored"] == "safe_default"
    s = owner_store.read()
    assert not any(s["modules"].values())
    assert s["emergency_stop"] is True
    assert not any(s["grants"].values())


def test_recover_needs_the_owner_passphrase(owner_store):
    owner_store.state_path.write_bytes(b"garbage")
    with pytest.raises(ControlError) as ei:
        owner_store.recover("wrong-passphrase-000", actor="test")
    assert ei.value.code == "OWNER_PASSPHRASE_INVALID"
    with pytest.raises(ControlError):
        owner_store.read()


def test_reset_owner_is_all_off_with_emergency_stop(owner_store):
    owner_store.reset_owner("brand-new-passphrase-77", actor="test")
    s = owner_store.read()
    assert not any(s["modules"].values())
    assert s["emergency_stop"] is True
    assert not any(s["grants"].values())
    _assert_all_refused("EMERGENCY_STOP")
    with pytest.raises(ControlError):
        owner_store.verify_passphrase(PASSPHRASE)
    owner_store.verify_passphrase("brand-new-passphrase-77")
