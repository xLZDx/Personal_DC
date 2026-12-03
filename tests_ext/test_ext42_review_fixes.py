"""S4 review-fix functional tests (commit 9f5bd7b): audit status of failed bridged calls, UPSTREAM_OUTCOME_UNKNOWN,
total deadline, bridge concurrency cap, pre-send checkpoint, cancellable long tools, timeout clamping, open-mode
refusal under Emergency Stop, open_mode audit mark, fs_copy overwrite on C:, control_status / tray wording.

Written from the contract text of the task, not from the diff. The "production" side is always a local fake on
an ephemeral loopback port; nothing here touches 18765/18790/18791 (an autouse fixture points the bridge at a dead
loopback port by default).
"""
from __future__ import annotations

import ast
import json
import os
import select
import shutil
import socket
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import pytest

from dc_v2.winops.common import grant_approval
from pdc_ext import mod_prod, server, tray
from pdc_ext.control import ControlError
from pdc_ext.gate import GATE, _result_status, gated
from pdc_ext.mod_fs import fs_copy

from tests_ext.conftest import PASSPHRASE, audit_lines

PRODUCTION_PORTS = {18765, 18790, 18791}


# ------------------------------------------------------------------------------------------ fake upstream
class RawFake:
    """Loopback JSON-RPC fake with hooks. on_init/on_call(handler, body) may send their own response; return
    True when the response was produced, False/None for the default answer. Records every request."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self.on_init: Callable[[Any, dict], Any] | None = None
        self.on_call: Callable[[Any, dict], Any] | None = None
        self.in_flight = 0
        self.release = threading.Event()
        self.entered = threading.Event()
        self.disconnected = threading.Event()
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a: Any) -> None:
                pass

            def send_json(self, obj: Any, status: int = 200) -> None:
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def client_gone(self) -> bool:
                try:
                    r, _, _ = select.select([self.connection], [], [], 0)
                    if r:
                        return self.connection.recv(1, socket.MSG_PEEK) == b""
                except OSError:
                    return True
                return False

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n))
                with outer.lock:
                    outer.requests.append(body)
                try:
                    hook = outer.on_init if body["method"] == "initialize" else outer.on_call
                    if hook and hook(self, body):
                        return
                    if body["method"] == "initialize":
                        return self.send_json({"jsonrpc": "2.0", "id": body["id"], "result": {
                            "protocolVersion": "2025-03-26", "capabilities": {}, "serverInfo": {"name": "f", "version": "0"}}})
                    if body["method"] != "tools/call":
                        self.send_response(202)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    p = body["params"]
                    res = {"content": [{"type": "text", "text": json.dumps({"ok": True})}],
                           "structuredContent": {"ok": True, "tool": p["name"], "args": p["arguments"]},
                           "isError": False}
                    self.send_json({"jsonrpc": "2.0", "id": body["id"], "result": res})
                except OSError:
                    pass

            def hold_until_release(self, limit: float = 30.0) -> None:
                """Block the call; note it when the client goes away."""
                with outer.lock:
                    outer.in_flight += 1
                outer.entered.set()
                end = time.monotonic() + limit
                try:
                    while time.monotonic() < end and not outer.release.is_set():
                        if self.client_gone():
                            outer.disconnected.set()
                            return
                        time.sleep(0.05)
                finally:
                    with outer.lock:
                        outer.in_flight -= 1

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        assert self.port not in PRODUCTION_PORTS
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def calls(self) -> list[dict]:
        with self.lock:
            return [r for r in self.requests if r.get("method") == "tools/call"]

    def inits(self) -> list[dict]:
        with self.lock:
            return [r for r in self.requests if r.get("method") == "initialize"]

    def close(self) -> None:
        self.release.set()
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture(autouse=True)
def _never_production(monkeypatch):
    monkeypatch.setenv("PDC_EXT_PROD_URL", "http://127.0.0.1:1/mcp")
    monkeypatch.delenv("PDC_EXT_PORT", raising=False)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(k, raising=False)
    yield
    GATE.stop_watcher()


@pytest.fixture
def fake(monkeypatch):
    f = RawFake()
    monkeypatch.setenv("PDC_EXT_PROD_URL", f.url)
    yield f
    f.close()


def _records(tool: str, event: str) -> list[dict]:
    out = []
    for line in audit_lines():
        rec = json.loads(line)
        if rec.get("event") == event and (rec.get("details") or {}).get("tool") == tool:
            out.append(rec)
    return out


def _thread(fn: Callable, *a: Any, **k: Any):
    box: dict[str, Any] = {}

    def run() -> None:
        box["t0"] = time.monotonic()
        try:
            box["res"] = fn(*a, **k)
        except BaseException as exc:  # noqa: BLE001
            box["exc"] = exc
        box["t1"] = time.monotonic()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, box


def _open_on(store) -> None:
    store.set_open_mode(True, "test", PASSPHRASE)


# ================================================================================================ A. status
@pytest.mark.parametrize("st", ["UPSTREAM_DOWN", "UPSTREAM_ERROR", "UPSTREAM_BUSY", "UPSTREAM_OUTCOME_UNKNOWN"])
def test_a_upstream_failure_statuses_are_not_ok(st):
    assert _result_status({"status": st, "code": "X"}) == st
    assert _result_status({"status": st.lower()}) == st
    assert _result_status({"status": "COMPLETE"}) == "OK"  # control: an ordinary status stays OK


def test_a_failed_bridged_call_is_audited_as_failed_done_not_ok(owner_store):
    # production URL is the dead loopback port (autouse fixture): nothing is sent -> UPSTREAM_DOWN
    res = mod_prod.health()
    assert res["status"] == "UPSTREAM_DOWN" and res["code"] == "CONNECT_FAILED", res
    done = _records("health", "done")
    assert done, "no done record"
    assert done[-1]["status"] == "UPSTREAM_DOWN", done[-1]


def test_a_unknown_outcome_call_is_audited_as_non_ok_done(owner_store, fake):
    fake.on_call = lambda h, b: _send_raw(h, 500, "text/plain", b"no")
    res = mod_prod.list_projects()
    assert res["status"] == "UPSTREAM_OUTCOME_UNKNOWN", res
    assert _records("list_projects", "done")[-1]["status"] == "UPSTREAM_OUTCOME_UNKNOWN"


def test_a_successful_bridged_call_is_still_done_ok(owner_store, fake):
    assert mod_prod.health()["ok"] is True
    assert _records("health", "done")[-1]["status"] == "OK"


# ================================================================================================ B. statuses
def _send_raw(h, status: int, ctype: str, data: bytes) -> bool:
    h.send_response(status)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(data)))
    h.end_headers()
    h.wfile.write(data)
    return True


def _hold(h, limit: float) -> bool:
    h.hold_until_release(limit)
    return True


def _assert_unknown(res: dict, code: str) -> None:
    assert res["status"] == "UPSTREAM_OUTCOME_UNKNOWN", res
    assert res["code"] == code, res
    assert "may have executed" in res["message"], res


def test_b_read_timeout_after_send_is_outcome_unknown(fake):
    fake.on_call = lambda h, b: _hold(h, 3.0)
    t0 = time.monotonic()
    res = mod_prod.call_production("health", {}, 0.5)
    _assert_unknown(res, "TIMEOUT_AFTER_SEND")
    assert time.monotonic() - t0 < 4.0
    assert len(fake.calls()) == 1


def test_b_connection_reset_after_send_is_outcome_unknown(fake):
    def reset(h, b):
        h.close_connection = True
        h.connection.shutdown(socket.SHUT_RDWR)
        return True
    fake.on_call = reset
    res = mod_prod.call_production("health", {}, 5)
    assert res["status"] == "UPSTREAM_OUTCOME_UNKNOWN", res
    assert res["code"].endswith("_AFTER_SEND"), res
    assert "may have executed" in res["message"]


def test_b_invalid_body_after_send_is_outcome_unknown(fake):
    fake.on_call = lambda h, b: _send_raw(h, 200, "application/json", b"{not json")
    _assert_unknown(mod_prod.call_production("health", {}, 5), "INVALID_RESPONSE_AFTER_SEND")


def test_b_non_200_after_send_is_outcome_unknown(fake):
    fake.on_call = lambda h, b: _send_raw(h, 503, "text/plain", b"busy upstream")
    _assert_unknown(mod_prod.call_production("health", {}, 5), "HTTP_503_AFTER_SEND")


def test_b_oversized_response_after_send_is_outcome_unknown(fake, monkeypatch):
    monkeypatch.setattr(mod_prod, "MAX_RESPONSE_BYTES", 1000)
    fake.on_call = lambda h, b: _send_raw(h, 200, "application/json", b"x" * 5000)
    _assert_unknown(mod_prod.call_production("health", {}, 5), "RESPONSE_TOO_LARGE_AFTER_SEND")


def test_b_connect_failure_is_down_and_nothing_sent():
    res = mod_prod.call_production("health", {}, 5)  # autouse URL: dead port
    assert res == {"status": "UPSTREAM_DOWN", "code": "CONNECT_FAILED"}


@pytest.mark.parametrize("url", ["http://example.com/mcp", "http://127.0.0.1:18765/other", "http://u:p@127.0.0.1:9/mcp"])
def test_b_refused_url_is_down_before_any_request(monkeypatch, url):
    monkeypatch.setenv("PDC_EXT_PROD_URL", url)
    assert mod_prod.call_production("health", {}, 5) == {"status": "UPSTREAM_DOWN", "code": "PROD_URL_REFUSED"}


def test_b_initialize_stage_failures_are_down_and_no_tools_call(fake):
    fake.on_init = lambda h, b: _send_raw(h, 500, "text/plain", b"boom")
    res = mod_prod.call_production("health", {}, 5)
    assert res["status"] == "UPSTREAM_DOWN", res
    fake.on_init = lambda h, b: _send_raw(h, 200, "application/json", b"{broken")
    res = mod_prod.call_production("health", {}, 5)
    assert res["status"] == "UPSTREAM_DOWN", res
    fake.on_init = lambda h, b: _hold(h, 3.0)
    res = mod_prod.call_production("health", {}, 0.5)
    assert res["status"] == "UPSTREAM_DOWN", res
    assert fake.calls() == []


# ================================================================================================ B. deadline
def _drip(h, b) -> bool:
    h.send_response(200)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", "200")
    h.end_headers()
    for _ in range(200):  # a byte every 0.3 s would take 60 s; each gap is far below the read timeout
        h.wfile.write(b" ")
        h.wfile.flush()
        time.sleep(0.3)
    return True


def test_b_slow_drip_response_is_cut_off_by_the_total_deadline(fake, monkeypatch):
    monkeypatch.setattr(mod_prod, "DEADLINE_MARGIN_S", 1.0)
    fake.on_call = _drip
    t0 = time.monotonic()
    res = mod_prod.call_production("health", {}, 1.5)
    elapsed = time.monotonic() - t0
    _assert_unknown(res, "TIMEOUT_AFTER_SEND")
    assert elapsed < 4.0, elapsed


def test_b_slow_drip_during_initialize_is_down_not_unknown(fake, monkeypatch):
    monkeypatch.setattr(mod_prod, "DEADLINE_MARGIN_S", 1.0)
    fake.on_init = _drip
    t0 = time.monotonic()
    res = mod_prod.call_production("health", {}, 1.5)
    assert res["status"] == "UPSTREAM_DOWN", res
    assert time.monotonic() - t0 < 4.0
    assert fake.calls() == []


# ================================================================================================ B. busy
def test_b_fifth_concurrent_call_is_busy_and_never_reaches_upstream(fake):
    def held(h, b):
        h.hold_until_release(20.0)
        return _send_raw(h, 200, "application/json", json.dumps(
            {"jsonrpc": "2.0", "id": b["id"], "result": {"structuredContent": {"held": True}, "content": []}}).encode())
    fake.on_call = held
    threads = [_thread(mod_prod.call_production, "health", {}, 20.0) for _ in range(4)]
    end = time.monotonic() + 10
    while time.monotonic() < end and fake.in_flight < 4:
        time.sleep(0.05)
    assert fake.in_flight == 4
    t0 = time.monotonic()
    fifth = mod_prod.call_production("health", {}, 20.0)
    assert fifth == {"status": "UPSTREAM_BUSY", "code": "BRIDGE_BUSY"}, fifth
    assert time.monotonic() - t0 < 1.0  # non-blocking
    assert len(fake.calls()) == 4 and len(fake.inits()) == 4  # the 5th sent nothing at all
    fake.release.set()
    for t, box in threads:
        t.join(10)
        assert box["res"] == {"held": True}, box
    # slots are free again: 4 simultaneous new calls all succeed
    fake.on_call = None
    results = [_thread(mod_prod.call_production, "health", {}, 5.0) for _ in range(4)]
    for t, box in results:
        t.join(10)
        assert box["res"]["ok"] is True, box


def test_b_slots_are_released_after_errors(fake):
    fake.on_call = lambda h, b: _send_raw(h, 500, "text/plain", b"err")
    for _ in range(10):  # more than 4: a leaked slot per failure would turn these into BUSY
        assert mod_prod.call_production("health", {}, 5)["code"] == "HTTP_500_AFTER_SEND"
    fake.on_init = lambda h, b: _send_raw(h, 500, "text/plain", b"err")
    for _ in range(10):
        assert mod_prod.call_production("health", {}, 5)["code"] == "HTTP_500"


# ================================================================================================ B. checkpoint
def test_b_emergency_stop_during_initialize_sends_no_tools_call(owner_store, fake):
    fake.on_init = lambda h, b: (owner_store.emergency_stop(actor="tray"), False)[-1]
    res = mod_prod.health()
    assert res["status"] in ("CANCELLED", "REFUSED"), res
    assert fake.calls() == []
    assert len(fake.inits()) == 1


def test_b_module_off_during_initialize_sends_no_tools_call(owner_store, fake):
    fake.on_init = lambda h, b: (owner_store.set_module("filesystem", False, actor="tray"), False)[-1]
    res = mod_prod.list_projects()
    assert res["status"] in ("CANCELLED", "REFUSED"), res
    assert fake.calls() == []


def test_b_open_mode_off_during_initialize_sends_no_tools_call(owner_store, fake):
    _open_on(owner_store)
    fake.on_init = lambda h, b: (owner_store.set_open_mode(False, "tray"), False)[-1]
    res = mod_prod.aeve_tools_call(tool_name="aeve.routes.list", arguments={})  # elevated, admitted w/o approval
    assert res["status"] in ("CANCELLED", "REFUSED"), res
    # the stale-generation check fires before OPEN_MODE_OFF (the seq moved): any cancellation reason is fine
    assert res["status"] == "CANCELLED" and res["code"].startswith("OPERATION_CANCELLED:"), res
    assert fake.calls() == []


# ================================================================================================ B. cancel
def _cancel_scenario(store, fake, call: Callable[[], dict], strict: bool = False) -> None:
    fake.on_call = lambda h, b: _hold(h, 30.0)
    GATE.start_watcher(interval=0.5, write_status=False)
    t, box = _thread(call)
    assert fake.entered.wait(10), "the fake never saw tools/call"
    t_stop = time.monotonic()
    store.emergency_stop(actor="tray")
    t.join(8)
    assert not t.is_alive(), "the cancelled bridged call did not return"
    assert "exc" not in box, box.get("exc")
    assert box["t1"] - t_stop < 5.0
    assert fake.disconnected.wait(5), "the fake never saw the connection closed"
    # the cancellation must be visible and the result must not claim success
    assert box["res"].get("cancelled") is True or box["res"]["status"] == "CANCELLED", box["res"]
    assert box["res"]["status"] != "OK" and box["res"].get("ok") is not True, box["res"]
    if strict:  # spec: "the op ends CANCELLED"
        assert box["res"]["status"] == "CANCELLED", box["res"]


def test_b_emergency_stop_cancels_run_project_tests_and_closes_connection(owner_store, fake):
    _open_on(owner_store)
    _cancel_scenario(owner_store, fake,
                     lambda: mod_prod.run_project_tests(project="demo", runner="npm_test", timeout=60))


def test_b_cancelled_bridged_call_reports_cancel_and_audits_non_ok_done(owner_store, fake):
    """Coordinator decision: a cancelled bridged call may end UPSTREAM_OUTCOME_UNKNOWN (it was already sent) or
    CANCELLED, but the result must carry cancelled=True and cancel_reason=EMERGENCY_STOP, and done is not OK."""
    _open_on(owner_store)
    fake.on_call = lambda h, b: _hold(h, 30.0)
    GATE.start_watcher(interval=0.5, write_status=False)
    t, box = _thread(lambda: mod_prod.run_project_tests(project="demo", runner="npm_test", timeout=60))
    assert fake.entered.wait(10)
    owner_store.emergency_stop(actor="tray")
    t.join(8)
    assert not t.is_alive() and "exc" not in box, box
    res = box["res"]
    assert res["status"] in ("UPSTREAM_OUTCOME_UNKNOWN", "CANCELLED"), res
    assert res.get("cancelled") is True and res.get("cancel_reason") == "EMERGENCY_STOP", res
    end = time.monotonic() + 8
    while time.monotonic() < end and not _records("run_project_tests", "done"):
        time.sleep(0.2)  # the done record of a cancelled op may be written by the watcher a moment later
    done = _records("run_project_tests", "done")
    assert done, "no done record for the cancelled call"
    assert done[-1]["status"] != "OK", done[-1]


def test_b_emergency_stop_cancels_aeve_tools_call_and_closes_connection(owner_store, fake):
    _open_on(owner_store)
    _cancel_scenario(owner_store, fake,
                     lambda: mod_prod.aeve_tools_call(tool_name="aeve.routes.list", arguments={}))


def test_b_cancel_of_approved_aeve_call_without_open_mode(owner_store, fake):
    first = mod_prod.aeve_tools_call(tool_name="aeve.routes.list", arguments={})
    assert first["status"] == "APPROVAL_REQUIRED", first
    grant_approval(first["approval_id"], 900, grantor="test")
    _cancel_scenario(owner_store, fake, lambda: mod_prod.aeve_tools_call(
        tool_name="aeve.routes.list", arguments={}, approval_id=first["approval_id"]))


# ================================================================================================ B. timeout
@pytest.mark.parametrize("bad", ["abc", "", True, False, float("nan"), float("inf"), float("-inf"), None, [], {}])
def test_b_run_project_tests_bad_timeout_is_refused_without_upstream_request(owner_store, fake, bad):
    _open_on(owner_store)
    res = mod_prod.run_project_tests(project="demo", runner="npm_test", timeout=bad)
    assert res == {"status": "REFUSED", "code": "BAD_ARGUMENT:timeout"}, res
    assert fake.requests == []


@pytest.mark.parametrize("given,expected", [(0, 1), (-5, 1), (1, 1), (3600, 3600), (3601, 3600), (10**9, 3600),
                                            (60, 60), ("45", 45)])
def test_b_run_project_tests_timeout_is_clamped_to_1_3600(owner_store, fake, given, expected):
    _open_on(owner_store)
    res = mod_prod.run_project_tests(project="demo", runner="npm_test", timeout=given)
    assert res["ok"] is True, res
    assert fake.calls()[0]["params"]["arguments"]["timeout"] == expected


def test_b_run_project_tests_fractional_timeout_is_coerced_to_an_int_in_range(owner_store, fake):
    _open_on(owner_store)
    mod_prod.run_project_tests(project="demo", runner="npm_test", timeout=12.7)
    sent = fake.calls()[0]["params"]["arguments"]["timeout"]
    assert isinstance(sent, int) and sent in (12, 13)


# ================================================================================================ C. open mode
def test_c_open_mode_on_is_refused_while_emergency_stop_is_set(owner_store):
    owner_store.emergency_stop(actor="tray")
    with pytest.raises(ControlError, match="OPEN_MODE_REFUSED_EMERGENCY_STOP"):
        owner_store.set_open_mode(True, "tray", PASSPHRASE)
    assert owner_store.read()["open_mode"] is False
    assert owner_store.read()["emergency_stop"] is True


def test_c_open_mode_on_works_again_after_the_stop_is_cleared(owner_store):
    owner_store.emergency_stop(actor="tray")
    owner_store.clear_emergency("tray", PASSPHRASE)
    owner_store.set_open_mode(True, "tray", PASSPHRASE)
    assert owner_store.read()["open_mode"] is True


def _control_audit_with(marker: str) -> list[dict]:
    return [json.loads(x) for x in audit_lines() if marker in x and "restricting" in x]


def test_c_emergency_stop_audit_lists_open_mode_off_when_it_forced_the_flag(owner_store):
    _open_on(owner_store)
    owner_store.emergency_stop(actor="tray")
    stops = _control_audit_with("emergency_stop:set")
    assert stops, "no emergency stop audit record"
    assert "open_mode:off" in json.dumps(stops[-1]["details"]["restricting"]), stops[-1]
    assert owner_store.read()["open_mode"] is False


def test_c_emergency_stop_audit_does_not_claim_open_mode_off_when_it_was_off(owner_store):
    owner_store.emergency_stop(actor="tray")
    stops = _control_audit_with("emergency_stop:set")
    assert stops
    assert "open_mode:off" not in json.dumps(stops[-1]["details"]["restricting"]), stops[-1]


# ================================================================================================ D. audit mark
@gated({"system"})
def _probe_open_mark() -> dict:
    return {"ok": True}


@pytest.mark.parametrize("on", [True, False])
def test_d_admit_and_done_records_carry_open_mode(owner_store, on):
    if on:
        _open_on(owner_store)
    _probe_open_mark()
    for event in ("admit", "done"):
        recs = _records("_probe_open_mark", event)
        assert recs, event
        assert recs[-1]["details"]["open_mode"] is on, (event, recs[-1])


# ================================================================================================ E. fs_copy on C:
@pytest.fixture
def cwork():
    base = Path(os.environ.get("LOCALAPPDATA", r"C:\Users\Public")) / "Temp"
    if not str(base).upper().startswith("C:"):
        pytest.skip("local app temp is not on C:")
    root = base / f"pdc_s4fix_c_{uuid.uuid4().hex[:10]}"
    root.mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


def _tree(root: Path) -> dict[str, str | None]:
    return {str(p.relative_to(root)): (p.read_text(encoding="utf-8") if p.is_file() else None)
            for p in sorted(root.rglob("*"))}


def test_e_fs_copy_directory_overwrite_on_c_is_refused_before_any_copy(owner_store, cwork):
    owner_store.set_scope("fs_roots", [str(cwork)], actor="tray", passphrase=PASSPHRASE)
    _open_on(owner_store)
    src = cwork / "src"
    (src / "sub").mkdir(parents=True)
    (src / "a.txt").write_text("NEW-a", encoding="utf-8")
    (src / "b.txt").write_text("NEW-b", encoding="utf-8")
    (src / "sub" / "c.txt").write_text("NEW-c", encoding="utf-8")
    dst = cwork / "dst"
    (dst / "sub").mkdir(parents=True)
    (dst / "a.txt").write_text("OLD-a", encoding="utf-8")
    (dst / "keep.txt").write_text("KEEP", encoding="utf-8")
    before_dst, before_src = _tree(dst), _tree(src)
    try:
        res = fs_copy(str(src), str(dst), overwrite=True)
        text = "RETURNED:" + json.dumps(res)
    except Exception as exc:  # noqa: BLE001
        text = f"RAISED:{exc}"
    assert "DELETE_ON_C_DENIED" in text, text
    assert _tree(dst) == before_dst  # not one file copied, nothing replaced, no new file or folder
    assert _tree(src) == before_src


def test_e_fs_copy_directory_overwrite_on_d_is_not_blocked_by_the_c_rule(owner_store):
    if not Path("D:\\").exists():
        pytest.skip("no D:")
    root = Path("D:\\tmp") / f"pdc_s4fix_d_{uuid.uuid4().hex[:10]}"
    try:
        (root / "src").mkdir(parents=True)
        (root / "src" / "a.txt").write_text("NEW", encoding="utf-8")
        (root / "dst").mkdir()
        (root / "dst" / "a.txt").write_text("OLD", encoding="utf-8")
        owner_store.set_scope("fs_roots", [str(root)], actor="tray", passphrase=PASSPHRASE)
        _open_on(owner_store)
        fs_copy(str(root / "src"), str(root / "dst"), overwrite=True)
        assert (root / "dst" / "a.txt").read_text(encoding="utf-8") == "NEW"
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ================================================================================================ F. wording
def _status_text() -> str:
    st = server.control_status()
    return " ".join([st["not_mediated"]["rule"]] + list(st["not_mediated"]["notes"]))


def test_f_control_status_open_mode_wording(owner_store):
    text = " ".join(_status_text().split())
    low = text.lower()
    assert "each call needs an operator approval and is refused while any module is off" not in low
    assert "outside open owner mode" in low  # the approval sentence is now qualified
    assert "no approvals for any risk class" in low
    assert "security tools" in low or "h3_receipt_issue" in low
    assert "only by the dedicated file/process tools" in low
    for name in ("powershell", "cmd", "interpreters", "wsl", "desktop", "flutter", "git", "bridged"):
        assert name in low, name
    assert "python -m pdc_ext.owner open-mode off" in text
    assert "before a rollback" in low
    assert "replace_text on drive c: is refused" in low


def _tray_consts() -> list[str]:
    tree = ast.parse(Path(tray.__file__).read_text(encoding="utf-8"))
    return [" ".join(n.value.split()) for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def test_f_tray_checkbox_label_wording():
    found = [c for c in _tray_consts() if c.startswith("Open owner mode")]
    assert len(found) == 1, found
    label = found[0]
    low = label.lower()
    assert "no approvals for any risk class" in low
    assert "security tools" in low and "aeve_tools_call" in low and "run_project_tests" in low
    assert "only to the dedicated file/process tools" in low
    for name in ("powershell/cmd/interpreters", "wsl", "desktop input", "flutter", "git", "bridged production"):
        assert name in low, name
    assert "replace_text on c: is refused" in low
    assert "emergency stop turns it off" in low
    assert "python -m pdc_ext.owner open-mode off" in label
    assert "no approval prompts; hard denies stay" not in low  # the old, over-reassuring wording is gone


def test_f_tray_permissions_help_is_qualified():
    joined = " ".join(_tray_consts())
    assert "unmediated actions need an operator approval unless open owner mode is on" in joined
    assert "unmediated actions always need an operator approval" not in joined


# ================================================================================================ G. honest bridged cancel (d09690e)
def _hold_then_answer(h, b) -> bool:
    h.hold_until_release(30.0)
    return False  # fall through to the fake's default successful answer (a write to a gone client is ignored)


def _done_details(tool: str, wait: float = 20.0) -> dict:
    """The done record of the LAST admitted op of ``tool`` (the audit log may hold done records of earlier tests).
    A cancelled op with an unsettled cancel is finished by the watcher after up to CANCEL_MAX_ATTEMPTS sweeps."""
    admits = _records(tool, "admit")
    assert admits, f"no admit record for {tool}"
    op_id = admits[-1]["details"]["op"]
    end = time.monotonic() + wait
    while time.monotonic() < end:
        for rec in _records(tool, "done"):
            if rec["details"].get("op") == op_id:
                return rec
        time.sleep(0.2)
    raise AssertionError(f"no done record for {tool} op {op_id}")


def _call_of(name: str, owner_store) -> Callable[[], dict]:
    if name == "h3_evidence_freeze":  # elevated: needs an approval
        first = mod_prod.h3_evidence_freeze(paths=["D:/x/a.pdf"])
        assert first["status"] == "APPROVAL_REQUIRED", first
        grant_approval(first["approval_id"], 900, grantor="test")
        return lambda: mod_prod.h3_evidence_freeze(paths=["D:/x/a.pdf"], approval_id=first["approval_id"])
    if name == "h3_receipt_issue":  # security: needs an approval
        kw = {"freeze_run_id": "fr-1", "source_runs": [["r1", "a" * 64]], "evidence_sha256": "b" * 64,
              "review_decision": "ACCEPT"}
        first = mod_prod.h3_receipt_issue(**kw)
        assert first["status"] == "APPROVAL_REQUIRED", first
        grant_approval(first["approval_id"], 900, grantor="test")
        return lambda: mod_prod.h3_receipt_issue(**kw, approval_id=first["approval_id"])
    if name == "h3_pdf_read":
        return lambda: mod_prod.h3_pdf_read(run_id="run-1", source_sha256="a" * 64)
    return lambda: mod_prod.health()


@pytest.mark.parametrize("name", ["health", "h3_pdf_read", "h3_evidence_freeze", "h3_receipt_issue"])
def test_g_non_cancellable_bridged_call_is_not_interrupted_by_emergency_stop(owner_store, fake, name):
    call = _call_of(name, owner_store)
    fake.on_call = _hold_then_answer
    GATE.start_watcher(interval=0.5, write_status=False)
    t, box = _thread(call)
    assert fake.entered.wait(10), "the fake never saw tools/call"
    owner_store.emergency_stop(actor="tray")
    time.sleep(2.5)  # several watcher sweeps: a registered close callback would have fired by now
    assert t.is_alive(), "the non-cancellable call returned early after Emergency Stop"
    assert not fake.disconnected.is_set(), "the connection was closed although the tool is not cancellable"
    fake.release.set()  # production answers
    t.join(8)
    assert not t.is_alive() and "exc" not in box, box
    res = box["res"]
    assert res.get("ok") is True and res.get("tool") == name, res  # the normal upstream result, not a cancel result
    assert res["status"] != "UPSTREAM_OUTCOME_UNKNOWN" if "status" in res else True
    assert len(fake.calls()) == 1


def _cancel_state_of(tool: str) -> str | None:
    return (_done_details(tool).get("details") or {}).get("cancel_state")


def test_g_cancellable_call_after_send_is_not_confirmed_but_returns_promptly(owner_store, fake):
    _open_on(owner_store)
    fake.on_call = lambda h, b: _hold(h, 30.0)
    GATE.start_watcher(interval=0.5, write_status=False)
    t, box = _thread(lambda: mod_prod.run_project_tests(project="demo", runner="npm_test", timeout=60))
    assert fake.entered.wait(10)
    t_stop = time.monotonic()
    owner_store.emergency_stop(actor="tray")
    t.join(8)
    assert not t.is_alive() and "exc" not in box, box
    assert box["t1"] - t_stop < 5.0
    assert fake.disconnected.wait(5), "the client connection was not closed"
    res = box["res"]
    assert res["status"] == "UPSTREAM_OUTCOME_UNKNOWN", res
    assert res.get("cancelled") is True and res.get("cancel_reason") == "EMERGENCY_STOP", res
    done = _done_details("run_project_tests")
    # STOP_INCOMPLETE is a failed attempt: the cancellation must never be recorded as CONFIRMED
    assert done["details"].get("cancel_state") == "FAILED_FINAL", done  # gate: 5 failed attempts end FAILED_FINAL
    assert any("STOP_INCOMPLETE" in e for e in done["details"].get("cancel_errors", [])), done
    assert done["details"].get("cancel_state") != "CONFIRMED", done
    assert done["status"] == "CANCELLED", done
    assert done["details"].get("raw_status") == "UPSTREAM_OUTCOME_UNKNOWN", done


def test_g_cancel_during_initialize_is_confirmed_and_sends_no_tools_call(owner_store, fake):
    _open_on(owner_store)
    fake.on_init = lambda h, b: (owner_store.emergency_stop(actor="tray"), False)[-1]
    GATE.start_watcher(interval=0.5, write_status=False)
    res = mod_prod.run_project_tests(project="demo", runner="npm_test", timeout=60)
    # the callback closes the client mid-initialize: nothing was sent, so UPSTREAM_DOWN (not OUTCOME_UNKNOWN)
    assert res["status"] in ("CANCELLED", "REFUSED", "UPSTREAM_DOWN"), res
    assert res["status"] != "UPSTREAM_OUTCOME_UNKNOWN", res
    # racy by design: either the closed client surfaces as UPSTREAM_DOWN (+cancelled flag) or the checkpoint raises
    assert (res.get("cancelled") is True and res.get("cancel_reason") == "EMERGENCY_STOP")         or (res["status"] == "CANCELLED" and "EMERGENCY_STOP" in res.get("code", "")), res
    assert fake.calls() == []
    done = _done_details("run_project_tests")
    assert done["details"].get("cancel_state") == "CONFIRMED", done
    assert not done["details"].get("cancel_errors"), done


def test_g_done_record_of_a_normal_ok_call_has_no_raw_status(owner_store, fake):
    assert mod_prod.health()["ok"] is True
    rec = _records("health", "done")[-1]
    assert rec["status"] == "OK"
    assert "raw_status" not in (rec.get("details") or {}), rec


def test_g_done_record_of_a_failed_uncancelled_call_has_no_raw_status(owner_store, fake):
    fake.on_call = lambda h, b: _send_raw(h, 500, "text/plain", b"no")
    assert mod_prod.list_projects()["status"] == "UPSTREAM_OUTCOME_UNKNOWN"
    rec = _records("list_projects", "done")[-1]
    assert "raw_status" not in (rec.get("details") or {}), rec  # raw_status only when cancellation changed it


def test_g_control_status_not_haltable_mentions_bridged_production_calls(owner_store):
    items = " ".join(" ".join(server.control_status()["not_haltable"]).lower().split())
    assert "bridged production tool calls already sent keep running on the production side" in items
    assert "after emergency stop" in items
