"""GPT-PM S4 fixes (commit c2257e3): PM-S4-01 end-to-end deadline of a bridged call and PM-S4-02 outcome
normalisation of aeve_tools_list / aeve_tools_call results.

Written from the contract text. The "production" side is a local raw-socket fake on an ephemeral loopback port;
nothing here touches 18765/18790/18791 (autouse fixture points the bridge at a dead loopback port by default).
The deadline is deadline = read_timeout + mod_prod.DEADLINE_MARGIN_S, so a test sets a tiny margin.
"""
from __future__ import annotations

import asyncio
import gc
import json
import logging
import socket
import sys
import threading
import time
from typing import Any, Callable

import pytest

from pdc_ext import mod_prod
from pdc_ext.gate import GATE
from tests_ext.conftest import PASSPHRASE, audit_lines
from tests_ext.test_ext41_prod_bridge import _aeve_call_answer, _aeve_list_answer, _task_view_payload

PRODUCTION_PORTS = {18765, 18790, 18791}
SLACK = 0.6  # allowed overrun of the wall time over the deadline


# ------------------------------------------------------------------------------------------ raw fake
class RawServer:
    """Raw socket HTTP/1.1 fake. ``behave(conn, body, srv)`` is called per JSON-RPC request; it returns True when
    it produced (or deliberately withheld) the response, False for the default well-formed answer."""

    def __init__(self, behave: Callable | None = None, stall_after_init: bool = False) -> None:
        self.behave = behave
        self.stall_after_init = stall_after_init
        self.methods: list[str] = []
        self.tools: list[str] = []
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.conns: list[socket.socket] = []
        self.peer_closed: list[float] = []
        self.call_result: Any = {"ok": True}
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        assert self.port not in PRODUCTION_PORTS
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        self.sock.settimeout(0.2)
        while not self.stop.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.conns.append(c)
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c: socket.socket) -> None:
        c.settimeout(0.2)
        buf = b""
        try:
            while not self.stop.is_set():
                while b"\r\n\r\n" not in buf:
                    try:
                        d = c.recv(65536)
                    except socket.timeout:
                        if self.stop.is_set():
                            return
                        continue
                    if not d:
                        return
                    buf += d
                head, _, rest = buf.partition(b"\r\n\r\n")
                n = 0
                for ln in head.split(b"\r\n"):
                    if ln.lower().startswith(b"content-length:"):
                        n = int(ln.split(b":")[1])
                while len(rest) < n:
                    try:
                        d = c.recv(1 << 20)
                    except socket.timeout:
                        if self.stop.is_set():
                            return
                        continue
                    if not d:
                        return
                    rest += d
                body = json.loads(rest[:n])
                buf = rest[n:]
                with self.lock:
                    self.methods.append(body["method"])
                    if body["method"] == "tools/call":
                        self.tools.append(body["params"]["name"])
                handled = bool(self.behave and self.behave(c, body, self))
                if not handled:
                    self.send(c, body)
                if self.stall_after_init and body["method"] == "initialize":
                    self.stop.wait(30)  # never reads again: the next request's transmission stalls
                    return
        except OSError:
            return

    def send(self, c: socket.socket, body: dict) -> None:
        if body["method"] == "initialize":
            obj = {"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-03-26", "capabilities": {},
                                                                    "serverInfo": {"name": "f", "version": "0"}}}
        else:
            r = self.call_result
            obj = {"jsonrpc": "2.0", "id": body["id"], "result": {
                "content": [{"type": "text", "text": json.dumps(r)}], "structuredContent": r, "isError": False}}
        data = json.dumps(obj).encode()
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(data)).encode()
                  + b"\r\n\r\n" + data)

    def calls(self) -> list[str]:
        with self.lock:
            return [m for m in self.methods if m == "tools/call"]

    def close(self) -> None:
        self.stop.set()
        for c in self.conns:
            try:
                c.close()
            except OSError:
                pass
        self.sock.close()


def dribble_headers(only: str | None, gap: float = 0.08, count: int = 100):
    def behave(c, body, srv):
        if only and body["method"] != only:
            return False
        c.sendall(b"HTTP/1.1 200 OK\r\n")
        for i in range(count):
            try:
                c.sendall(f"X-Pad-{i}: v\r\n".encode())
            except OSError:
                return True
            time.sleep(gap)
        return True
    return behave


def drip_body(only: str | None, gap: float = 0.08):
    def behave(c, body, srv):
        if only and body["method"] != only:
            return False
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 400\r\n\r\n")
        for _ in range(400):
            try:
                c.sendall(b" ")
            except OSError:
                return True
            time.sleep(gap)
        return True
    return behave


@pytest.fixture(autouse=True)
def _never_production(monkeypatch):
    monkeypatch.setenv("PDC_EXT_PROD_URL", "http://127.0.0.1:1/mcp")
    monkeypatch.delenv("PDC_EXT_PORT", raising=False)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(k, raising=False)
    yield
    GATE.stop_watcher()


def _wait_peer_close(c: socket.socket, srv: "RawServer") -> None:
    """Withhold the answer; note on the server when the client tears the connection down."""
    while not srv.stop.is_set():
        try:
            if not c.recv(65536):
                break
        except socket.timeout:
            continue
        except OSError:
            break
    if not srv.stop.is_set():
        srv.peer_closed.append(time.monotonic())


def silent(only: str, tool: str | None = None):
    """Read the whole request, then never send a single byte of the response."""
    def behave(c, body, srv):
        if body["method"] != only or (tool and body["params"]["name"] != tool):
            return False
        _wait_peer_close(c, srv)
        return True
    return behave


def dribble_header_bytes(c, body, srv):
    if body["method"] != "tools/call":
        return False
    for byte in b"HTTP/1.1 200 OK\r\n" + b"X-Pad: vvvvvvvvvvvvvvvv\r\n" * 200:
        try:
            c.sendall(bytes([byte]))
        except OSError:
            break
        if srv.stop.wait(0.03):
            break
    return True


class LeakWatch:
    def __init__(self) -> None:
        self.unraisable: list[str] = []
        self.logged: list[str] = []
        self.thread_errors: list[str] = []

    def assert_clean(self) -> None:
        gc.collect()
        assert self.unraisable == []
        assert self.logged == []
        assert self.thread_errors == []


@pytest.fixture
def leak_watch(monkeypatch):
    gc.collect()  # garbage of earlier tests is not attributed to this one
    w = LeakWatch()
    monkeypatch.setattr(sys, "unraisablehook", lambda u: w.unraisable.append(f"{u.exc_value!r} {u.object!r}"[:300]))
    monkeypatch.setattr(threading, "excepthook", lambda a: w.thread_errors.append(repr(a.exc_value)))

    class H(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            w.logged.append(record.getMessage()[:300])

    h = H(level=logging.WARNING)
    logging.getLogger("asyncio").addHandler(h)
    yield w
    logging.getLogger("asyncio").removeHandler(h)


def new_threads(base: set, wait: float = 3.0) -> list[str]:
    end = time.monotonic() + wait
    while True:
        left = [t.name for t in threading.enumerate() if t not in base and t.is_alive()]
        if not left or time.monotonic() > end:
            return left
        time.sleep(0.05)


@pytest.fixture
def servers():
    made: list[RawServer] = []
    yield made
    for s in made:
        s.close()


def make_server(monkeypatch, servers, behave=None, **kw) -> RawServer:
    s = RawServer(behave, **kw)
    servers.append(s)
    monkeypatch.setenv("PDC_EXT_PROD_URL", s.url)
    return s


def timed_call(monkeypatch, deadline: float, read: float, tool="health", args=None):
    monkeypatch.setattr(mod_prod, "DEADLINE_MARGIN_S", deadline - read)
    t0 = time.monotonic()
    res = mod_prod.call_production(tool, args or {}, read)
    return res, time.monotonic() - t0


# ================================================================================ PM-S4-01 deadline
def test_a_slow_headers_total_exceeds_deadline_though_each_read_is_short(monkeypatch, servers):
    make_server(monkeypatch, servers, dribble_headers("tools/call"))
    res, el = timed_call(monkeypatch, 0.5, 0.3)
    assert res["status"] == "UPSTREAM_OUTCOME_UNKNOWN" and res["code"] == "TIMEOUT_AFTER_SEND", res
    assert 0.3 < el <= 0.5 + SLACK, el


def test_b_slow_body_drip_is_cut_at_the_deadline(monkeypatch, servers):
    srv = make_server(monkeypatch, servers, drip_body("tools/call"))
    res, el = timed_call(monkeypatch, 0.5, 0.3)
    assert res["status"] == "UPSTREAM_OUTCOME_UNKNOWN" and res["code"] == "TIMEOUT_AFTER_SEND", res
    assert el <= 0.5 + SLACK, el
    assert srv.calls() == ["tools/call"]


@pytest.mark.parametrize("mode", ["headers", "body"])
def test_c_initialize_stage_consumes_budget_no_tools_call_reaches_fake(monkeypatch, servers, mode):
    b = dribble_headers("initialize") if mode == "headers" else drip_body("initialize")
    srv = make_server(monkeypatch, servers, b)
    res, el = timed_call(monkeypatch, 0.4, 0.2)
    assert res == {"status": "UPSTREAM_DOWN", "code": "TIMEOUT"}, res
    assert el <= 0.4 + SLACK, el
    time.sleep(0.2)
    assert srv.calls() == []


def test_c_initialize_never_answered_at_all(monkeypatch, servers):
    srv = make_server(monkeypatch, servers, lambda c, b, s: (time.sleep(5), True)[-1])
    res, el = timed_call(monkeypatch, 0.4, 0.2)
    assert res == {"status": "UPSTREAM_DOWN", "code": "TIMEOUT"}, res
    assert el <= 0.4 + SLACK, el
    assert srv.calls() == []


def test_d_stalled_request_transmission_times_out_within_deadline(monkeypatch, servers):
    make_server(monkeypatch, servers, None, stall_after_init=True)
    big = {"blob": "x" * (24 * 1024 * 1024)}
    res, el = timed_call(monkeypatch, 0.6, 0.3, tool="aeve_tools_call", args={"tool_name": "t", "arguments": big})
    assert res["status"] in ("UPSTREAM_OUTCOME_UNKNOWN", "UPSTREAM_DOWN"), res
    assert res["code"] in ("TIMEOUT_AFTER_SEND", "TIMEOUT"), res
    assert el <= 0.6 + SLACK, el


def test_e_after_send_is_unknown_and_before_send_is_down(monkeypatch, servers):
    s1 = make_server(monkeypatch, servers, dribble_headers("tools/call"))
    r1, _ = timed_call(monkeypatch, 0.4, 0.2)
    assert (r1["status"], r1["code"]) == ("UPSTREAM_OUTCOME_UNKNOWN", "TIMEOUT_AFTER_SEND")
    assert s1.calls() == ["tools/call"]
    s2 = make_server(monkeypatch, servers, dribble_headers("initialize"))
    r2, _ = timed_call(monkeypatch, 0.4, 0.2)
    assert (r2["status"], r2["code"]) == ("UPSTREAM_DOWN", "TIMEOUT")
    assert s2.calls() == []


def test_f_four_expired_calls_release_all_slots_and_fifth_is_not_busy(monkeypatch, servers):
    make_server(monkeypatch, servers, dribble_headers("tools/call"))
    for _ in range(4):
        r, _el = timed_call(monkeypatch, 0.3, 0.15)
        assert r["code"] == "TIMEOUT_AFTER_SEND", r
    assert mod_prod._SLOTS._value == mod_prod.MAX_CONCURRENT_CALLS
    make_server(monkeypatch, servers)
    r5 = mod_prod.call_production("health", {}, 5.0)
    assert r5 == {"ok": True}, r5


def test_f_four_concurrent_expired_calls_release_slots_and_fifth_concurrent_is_busy(monkeypatch, servers):
    make_server(monkeypatch, servers, dribble_headers("tools/call"))
    monkeypatch.setattr(mod_prod, "DEADLINE_MARGIN_S", 0.3)
    out: list[Any] = []
    ts = [threading.Thread(target=lambda: out.append(mod_prod.call_production("health", {}, 0.3))) for _ in range(4)]
    for t in ts:
        t.start()
    time.sleep(0.15)
    assert mod_prod.call_production("health", {}, 0.3) == {"status": "UPSTREAM_BUSY", "code": "BRIDGE_BUSY"}
    for t in ts:
        t.join(3)
    assert len(out) == 4 and all(o["code"] == "TIMEOUT_AFTER_SEND" for o in out), out
    assert mod_prod._SLOTS._value == mod_prod.MAX_CONCURRENT_CALLS


def test_f_finished_calls_leave_no_thread_task_or_slot_behind(monkeypatch, servers, leak_watch):
    make_server(monkeypatch, servers)
    base = set(threading.enumerate())
    for _ in range(5):
        # deadline 0.3 s; the call finishes at once, then we outlive the would-be deadline
        r, _el = timed_call(monkeypatch, 0.3, 0.1)
        assert r == {"ok": True}, r
    time.sleep(0.6)
    assert new_threads(base) == []
    leak_watch.assert_clean()
    assert mod_prod._SLOTS._value == mod_prod.MAX_CONCURRENT_CALLS


def test_f_no_thread_or_task_leak_after_expired_calls(monkeypatch, servers, leak_watch):
    make_server(monkeypatch, servers, silent("tools/call"))
    base = set(threading.enumerate())
    for _ in range(3):
        r, _el = timed_call(monkeypatch, 0.3, 0.15)
        assert r["code"] == "TIMEOUT_AFTER_SEND", r
    assert new_threads(base) == []
    leak_watch.assert_clean()
    assert mod_prod._SLOTS._value == mod_prod.MAX_CONCURRENT_CALLS


def test_g_gptpm_reproduction_deadline_022_read_015_incremental_headers(monkeypatch, servers):
    make_server(monkeypatch, servers, dribble_headers("tools/call", gap=0.1))
    res, el = timed_call(monkeypatch, 0.22, 0.15)
    assert res["status"] in ("UPSTREAM_OUTCOME_UNKNOWN", "UPSTREAM_DOWN"), res
    assert res["code"] in ("TIMEOUT_AFTER_SEND", "TIMEOUT"), res
    assert el <= 0.22 + 0.4, el


def test_default_deadline_margin_is_5s():
    assert mod_prod.DEADLINE_MARGIN_S == 5.0


# ================================================================================ PM-S4-02 outcome
OK_LIST = {**_aeve_list_answer([{"name": "aeve.x"}]), "operation_status": "COMPLETE",
           "transport_status": "RECEIVED", "mcp_result_status": "COMPLETE"}
TASK_ARGS = {"task_id": "a" * 32}
TASK_OK = _aeve_call_answer("aeve.task.get", _task_view_payload(TASK_ARGS["task_id"]))
# profile_runtime.finish_task success payload
FINISH_OK = _aeve_call_answer("aeve.task.finish", {"status": "COMPLETE", "task_id": TASK_ARGS["task_id"],
                                                   "host_reasoning_status": "NOT_VERIFIED", "tool_calls": 0})


def _records(tool: str, event: str) -> list[dict]:
    out = []
    for line in audit_lines():
        rec = json.loads(line)
        if rec.get("event") == event and (rec.get("details") or {}).get("tool") == tool:
            out.append(rec)
    return out


def _events(tool: str) -> list[str]:
    recs = [json.loads(x) for x in audit_lines()]
    return [r.get("event") for r in recs if (r.get("details") or {}).get("tool") == tool]


# (outer tool, case) -> (success envelope, requested AEVE tool name)
SUCCESS = {
    ("aeve_tools_list", "plain"): ({**_aeve_list_answer([]), "result": {"a": 1}}, None),
    ("aeve_tools_list", "full"): (OK_LIST, None),
    ("aeve_tools_call", "plain"): ({**FINISH_OK, "result": {"a": 1}}, "aeve.task.finish"),
    ("aeve_tools_call", "full"): (TASK_OK, "aeve.task.get"),
}


@pytest.mark.parametrize("tool,name", list(SUCCESS), ids=[f"{t}-{n}" for t, n in SUCCESS])
def test_n_success_unchanged(tool, name):
    payload, requested = SUCCESS[(tool, name)]
    assert mod_prod._normalize_outcome(tool, dict(payload), requested, TASK_ARGS) == payload


@pytest.mark.parametrize("shape", ["bare", "enveloped"])
@pytest.mark.parametrize("tool", ["aeve_tools_list", "aeve_tools_call"])
def test_n_lowercase_complete_is_not_success(tool, shape):
    """PDC-AEVE-02: success requires the real bridge envelope; a lowercase "complete" is not it."""
    base, requested = SUCCESS[(tool, "full")]
    lower = {"status": "complete", "operation_status": "complete"}
    payload = lower if shape == "bare" else {**base, **lower}
    out = mod_prod._normalize_outcome(tool, dict(payload), requested, TASK_ARGS)
    assert out["status"] == "UPSTREAM_OUTCOME_UNKNOWN" and out["code"].startswith("AEVE_"), out
    assert out["upstream"]["status"] == "complete" and out["upstream"]["operation_status"] == "complete"


FAIL_ERR = [
    ("blocked_catalog", {"status": "BLOCKED", "operation_status": "NOT_RUN",
                         "code": "AEVE_TOOL_NOT_IN_ALLOWED_CATALOG"}, "AEVE_BLOCKED"),
    ("busy", {"status": "BUSY"}, "AEVE_BUSY"),
    ("invalid", {"status": "INVALID", "operation_status": "NOT_RUN"}, "AEVE_INVALID"),
    ("error", {"status": "ERROR", "message": "x"}, "AEVE_ERROR"),
    ("timeout", {"status": "TIMEOUT"}, "AEVE_TIMEOUT"),
    ("not_run", {"status": "NOT_RUN"}, "AEVE_NOT_RUN"),
    ("op_not_complete", {"status": "COMPLETE", "operation_status": "ERROR"}, "AEVE_ERROR"),
    ("bridge_error", {"status": "COMPLETE", "bridge_status": "ERROR"}, None),
    ("transport_not_received", {"status": "COMPLETE", "transport_status": "SENT"}, None),
    ("mcp_error", {"status": "COMPLETE", "mcp_result_status": "ERROR"}, None),
    ("is_error", {"status": "COMPLETE", "isError": True}, None),
    ("error_key", {"status": "COMPLETE", "error": {"message": "boom"}}, None),
    ("nested_mcp_error", {"status": "COMPLETE", "operation_status": "COMPLETE", "mcp_result_status": "ERROR",
                          "result": {"isError": True}}, None),
]
FAIL_UNKNOWN = [
    ("unreported", {"status": "UNREPORTED"}, "AEVE_UNREPORTED"),
    ("unknown", {"status": "UNKNOWN"}, "AEVE_UNKNOWN"),
    ("uncertain", {"status": "UNCERTAIN"}, "AEVE_UNCERTAIN"),
    ("quarantined_bridge", {"status": "COMPLETE", "bridge_status": "QUARANTINED"}, "AEVE_QUARANTINED"),
    ("op_unreported", {"status": "COMPLETE", "operation_status": "UNREPORTED"}, "AEVE_UNREPORTED"),
    ("missing_status", {"tools": []}, None),
    ("none_status", {"status": None}, None),
    ("int_status", {"status": 7}, None),
    ("list_status", {"status": ["COMPLETE"]}, None),
    ("empty_status", {"status": ""}, None),
]


@pytest.mark.parametrize("tool", ["aeve_tools_list", "aeve_tools_call"])
@pytest.mark.parametrize("name,payload,code", FAIL_ERR, ids=[s[0] for s in FAIL_ERR])
def test_n_failures_become_upstream_error(tool, name, payload, code):
    out = mod_prod._normalize_outcome(tool, dict(payload))
    assert out["status"] == "UPSTREAM_ERROR", out
    assert isinstance(out["code"], str) and out["code"].startswith("AEVE_"), out
    if code:
        assert out["code"] == code
    assert out["message"]
    for k, v in payload.items():
        if k in ("status", "operation_status"):
            assert out["upstream"][k] == v  # original status and operation_status preserved


@pytest.mark.parametrize("tool", ["aeve_tools_list", "aeve_tools_call"])
@pytest.mark.parametrize("name,payload,code", FAIL_UNKNOWN, ids=[s[0] for s in FAIL_UNKNOWN])
def test_n_unknown_outcomes(tool, name, payload, code):
    out = mod_prod._normalize_outcome(tool, dict(payload))
    assert out["status"] == "UPSTREAM_OUTCOME_UNKNOWN", out
    assert out["code"].startswith("AEVE_"), out
    if code:
        assert out["code"] == code
    assert out["upstream"] == payload


def test_n_upstream_is_truncated():
    big = {"status": "ERROR", "text": "y" * 100000, "items": list(range(1000))}
    out = mod_prod._normalize_outcome("aeve_tools_call", big)
    assert out["status"] == "UPSTREAM_ERROR"
    assert len(out["upstream"]["text"]) <= 2000
    assert len(out["upstream"]["items"]) <= 25
    assert len(json.dumps(out)) < 20000


def test_n_upstream_is_redacted():
    secret = "Bearer abcdefghijklmnopqrstuvwxyz0123456789"
    out = mod_prod._normalize_outcome("aeve_tools_call", {"status": "ERROR", "detail": f"auth {secret}"})
    assert "abcdefghijklmnopqrstuvwxyz0123456789" not in json.dumps(out), out


@pytest.mark.parametrize("tool", ["health", "list_projects", "recent_audit_log", "h3_pdf_read", "h3_csv_read",
                                  "h3_evidence_freeze", "h3_receipt_issue", "h3_receipt_signer_public_key",
                                  "run_project_tests"])
@pytest.mark.parametrize("payload", [{"status": "BLOCKED", "operation_status": "NOT_RUN"}, {"status": "ERROR"},
                                     {"no_status": 1}, {"status": "UNKNOWN"}])
def test_n_other_tools_unchanged(tool, payload):
    assert mod_prod._normalize_outcome(tool, dict(payload)) == payload


# ---- real tool-call path + audit
def _open_on(store) -> None:
    store.set_open_mode(True, "test", PASSPHRASE)


AUDIT_FAIL = ([(n, p, "UPSTREAM_ERROR") for n, p, _ in FAIL_ERR]
              + [(n, p, "UPSTREAM_OUTCOME_UNKNOWN") for n, p, _ in FAIL_UNKNOWN])


@pytest.mark.parametrize("name,payload,expected", AUDIT_FAIL, ids=[a[0] for a in AUDIT_FAIL])
def test_p_audit_status_non_ok_for_failures_via_real_call_path(owner_store, monkeypatch, servers, name, payload,
                                                                expected):
    _open_on(owner_store)
    srv = make_server(monkeypatch, servers)
    srv.call_result = payload
    res = mod_prod.aeve_tools_call(tool_name="aeve.routes.list", arguments={})
    assert res["status"] == expected, res
    done = _records("aeve_tools_call", "done")
    assert done and done[-1]["status"] == expected, done[-1:]
    assert done[-1]["status"] != "OK"
    ev = _events("aeve_tools_call")
    assert "done" in ev and "exception" not in ev and "error" not in ev, ev


def test_p_audit_ok_for_complete_and_list_path(owner_store, monkeypatch, servers):
    srv = make_server(monkeypatch, servers)
    srv.call_result = OK_LIST
    assert mod_prod.aeve_tools_list() == OK_LIST
    assert _records("aeve_tools_list", "done")[-1]["status"] == "OK"
    _open_on(owner_store)
    srv.call_result = TASK_OK  # aeve.routes.list never reports COMPLETE; aeve.task.get does
    r = mod_prod.aeve_tools_call(tool_name="aeve.task.get", arguments=TASK_ARGS)
    assert r == srv.call_result
    assert _records("aeve_tools_call", "done")[-1]["status"] == "OK"


def test_p_aeve_tools_list_failure_audited_non_ok(owner_store, monkeypatch, servers):
    srv = make_server(monkeypatch, servers)
    srv.call_result = {"status": "BLOCKED", "operation_status": "NOT_RUN"}
    res = mod_prod.aeve_tools_list()
    assert res["status"] == "UPSTREAM_ERROR" and res["code"] == "AEVE_BLOCKED"
    assert res["upstream"]["status"] == "BLOCKED" and res["upstream"]["operation_status"] == "NOT_RUN"
    assert _records("aeve_tools_list", "done")[-1]["status"] == "UPSTREAM_ERROR"


def test_p_other_tools_returned_unchanged_through_real_path(owner_store, monkeypatch, servers):
    srv = make_server(monkeypatch, servers)
    srv.call_result = {"status": "BLOCKED", "operation_status": "NOT_RUN"}
    assert mod_prod.health() == {"status": "BLOCKED", "operation_status": "NOT_RUN"}
    srv.call_result = {"run_id": "r", "status": "FROZEN"}
    assert mod_prod.h3_receipt_signer_public_key() == {"run_id": "r", "status": "FROZEN"}
    srv.call_result = {"projects": [{"alias": "a", "exists": True}]}
    assert mod_prod.list_projects() == {"projects": [{"alias": "a", "exists": True}]}


# ================================================================== PM-S4-01 bounded termination, measured
BOUND = 0.35  # allowed overrun of call_production() over its total deadline
BIG_BYTES = 4 * 1024 * 1024
HUGE_BYTES = 16 * 1024 * 1024
UNKNOWN = ("UPSTREAM_OUTCOME_UNKNOWN", "TIMEOUT_AFTER_SEND")
DOWN = ("UPSTREAM_DOWN", "TIMEOUT")


def measured(monkeypatch, deadline: float, read: float, tool: str, args: dict):
    """time.monotonic() immediately around the single call_production() call."""
    monkeypatch.setattr(mod_prod, "DEADLINE_MARGIN_S", deadline - read)
    t0 = time.monotonic()
    res = mod_prod.call_production(tool, args, read)
    t1 = time.monotonic()
    return res, t1 - t0


def _stall_transmission(state: dict):
    """Answer initialize, then do not read the connection until the test releases it; then count what arrived."""
    def behave(c, body, srv):
        if body["method"] != "initialize":
            return False
        srv.send(c, body)
        state["release"].wait(30)
        got = 0
        end = time.monotonic() + 5
        while time.monotonic() < end:
            try:
                d = c.recv(1 << 20)
            except OSError:  # includes the recv timeout and a reset
                break
            if not d:
                break
            got += len(d)
        state["received"] = got
        state["drained"].set()
        srv.stop.wait(30)
        return True
    return behave


def force_pending_send(monkeypatch) -> list:
    """Windows loopback accepts a whole multi-MiB send into kernel memory even if the peer never reads. With a zero
    send buffer on the client socket the overlapped send stays pending until the peer reads, like on a congested
    link. Returns (future, completed at issue) for every large write that was issued; a large body still queued
    behind a pending header write is never issued at all."""
    base = asyncio.proactor_events.BaseProactorEventLoop
    real_make = base._make_socket_transport

    def make(self, sock, *a, **k):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 0)
        return real_make(self, sock, *a, **k)

    monkeypatch.setattr(base, "_make_socket_transport", make)
    writer = asyncio.proactor_events._ProactorBaseWritePipeTransport
    real_write = writer._loop_writing
    big: list = []

    def loop_writing(self, f=None, data=None):
        size = len(data) if data is not None else len(self._buffer or b"")
        real_write(self, f, data)
        if size > 1 << 20:
            big.append((self._write_fut, self._write_fut is None or self._write_fut.done()))

    monkeypatch.setattr(writer, "_loop_writing", loop_writing)
    return big


SCENARIOS = {
    "a_headers_never_sent": (lambda: silent("tools/call"), UNKNOWN, 1),
    "b_headers_byte_by_byte": (lambda: dribble_header_bytes, UNKNOWN, 1),
    "c_body_dribbled": (lambda: drip_body("tools/call", gap=0.05), UNKNOWN, 1),
    "d_stalled_transmission": (None, UNKNOWN, 0),
    "e_initialize_hang": (lambda: silent("initialize"), DOWN, 0),
}


@pytest.mark.parametrize("httpx_timeouts", ["as_shipped", "disabled"])
@pytest.mark.parametrize("deadline", [0.22, 1.0])
@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_h_call_production_terminates_within_deadline(monkeypatch, servers, leak_watch, scenario, deadline,
                                                      httpx_timeouts):
    """read timeout (5 s) is far above the deadline, so only the total deadline can end the call. In the
    'disabled' variant every per-phase httpx timeout is removed too: only task cancellation is left."""
    factory, expected, fake_calls = SCENARIOS[scenario]
    state: dict[str, Any] = {"release": threading.Event(), "drained": threading.Event()}
    srv = make_server(monkeypatch, servers, factory() if factory else _stall_transmission(state))
    if httpx_timeouts == "disabled":
        real = mod_prod.httpx.Timeout
        monkeypatch.setattr(mod_prod.httpx, "Timeout", lambda *a, **k: real(None))
    tool, args = "health", {}
    big_writes: list = []
    if scenario == "d_stalled_transmission":
        big_writes = force_pending_send(monkeypatch)
        tool, args = "aeve_tools_call", {"tool_name": "t", "arguments": {"blob": "x" * BIG_BYTES}}
    base = set(threading.enumerate())
    try:
        res, el = measured(monkeypatch, deadline, 5.0, tool, args)
    finally:
        state["release"].set()
    print(f"MEASURED {scenario} deadline={deadline} httpx_timeouts={httpx_timeouts} elapsed={el:.3f} "
          f"result={res.get('status')}/{res.get('code')}")
    assert (res.get("status"), res.get("code")) == expected, res
    assert deadline - 0.05 <= el <= deadline + BOUND, el
    assert len(srv.calls()) == fake_calls, srv.methods
    assert mod_prod._SLOTS._value == mod_prod.MAX_CONCURRENT_CALLS
    if scenario == "d_stalled_transmission":
        assert state["drained"].wait(8)
        print(f"MEASURED d bytes received by the never-reading fake: {state['received']} (payload {BIG_BYTES})")
        assert state["received"] < BIG_BYTES, "the request was fully transmitted: nothing was stalled"
        assert not any(done for _, done in big_writes), f"a large send completed at once: {big_writes}"
    else:
        if scenario in ("a_headers_never_sent", "e_initialize_hang"):
            end = time.monotonic() + 2
            while not srv.peer_closed and time.monotonic() < end:
                time.sleep(0.02)
            assert srv.peer_closed, "the client did not tear the connection down"
        assert new_threads(base) == []
    leak_watch.assert_clean()


@pytest.mark.parametrize("deadline", [0.22, 1.0])
def test_h_huge_unread_payload_is_bounded_as_shipped(monkeypatch, servers, leak_watch, deadline):
    """16 MiB arguments, peer never reads, no socket tweaks: the whole call including request encoding."""
    state: dict[str, Any] = {"release": threading.Event(), "drained": threading.Event()}
    make_server(monkeypatch, servers, _stall_transmission(state))
    args = {"tool_name": "t", "arguments": {"blob": "x" * HUGE_BYTES}}
    try:
        res, el = measured(monkeypatch, deadline, 5.0, "aeve_tools_call", args)
    finally:
        state["release"].set()
    print(f"MEASURED huge_16MiB deadline={deadline} elapsed={el:.3f} result={res.get('status')}/{res.get('code')}")
    assert (res.get("status"), res.get("code")) == UNKNOWN, res
    assert el <= deadline + BOUND, el
    assert mod_prod._SLOTS._value == mod_prod.MAX_CONCURRENT_CALLS
    leak_watch.assert_clean()


@pytest.mark.parametrize("deadline", [0.22, 1.0])
def test_i_four_silent_calls_return_in_time_fifth_is_busy_and_slots_recover(monkeypatch, servers, leak_watch,
                                                                            deadline):
    srv = make_server(monkeypatch, servers, silent("tools/call", tool="hang"))
    read = 5.0
    monkeypatch.setattr(mod_prod, "DEADLINE_MARGIN_S", deadline - read)
    before = mod_prod._SLOTS._value
    assert before == mod_prod.MAX_CONCURRENT_CALLS == 4
    base = set(threading.enumerate())
    out: list[tuple[Any, float]] = []

    def one() -> None:
        t0 = time.monotonic()
        r = mod_prod.call_production("hang", {}, read)
        out.append((r, time.monotonic() - t0))

    ts = [threading.Thread(target=one, daemon=True) for _ in range(4)]
    for t in ts:
        t.start()
    end = time.monotonic() + deadline
    while mod_prod._SLOTS._value != 0 and time.monotonic() < end:
        time.sleep(0.005)
    t0 = time.monotonic()
    fifth = mod_prod.call_production("health", {}, read)
    fifth_el = time.monotonic() - t0
    for t in ts:
        t.join(deadline + 3)
    after = mod_prod.call_production("health", {}, read)  # immediately after: a slot must be free
    print(f"MEASURED slots deadline={deadline} four={[round(e, 3) for _, e in out]} fifth={fifth_el:.3f}")
    assert fifth == {"status": "UPSTREAM_BUSY", "code": "BRIDGE_BUSY"}, fifth
    assert fifth_el < 0.2, fifth_el
    assert len(out) == 4, out
    for r, el in out:
        assert (r["status"], r["code"]) == UNKNOWN, r
        assert el <= deadline + BOUND, el
    assert after == {"ok": True}, after
    assert mod_prod._SLOTS._value == before
    # one "health" call only (the recovery one): the busy one sent nothing. A hung call may expire between being
    # marked as sent and the bytes arriving, so the "hang" count is only bounded from above.
    assert srv.tools.count("health") == 1 and srv.tools.count("hang") <= 4, srv.tools
    assert new_threads(base) == []
    leak_watch.assert_clean()


def test_i_leak_watch_detects_a_destroyed_pending_task(leak_watch):
    """Control: the capture used above is not vacuous."""
    loop = asyncio.new_event_loop()

    async def forever():
        await asyncio.sleep(100)

    task = loop.create_task(forever())
    loop.run_until_complete(asyncio.sleep(0))
    loop.close()
    del task
    gc.collect()
    assert any("Task was destroyed" in m for m in leak_watch.logged), leak_watch.logged


def test_i_localhost_name_resolution_path_is_bounded_and_leaks_nothing(monkeypatch, servers, leak_watch):
    srv = make_server(monkeypatch, servers, silent("tools/call"))
    monkeypatch.setenv("PDC_EXT_PROD_URL", f"http://localhost:{srv.port}/mcp")
    base = set(threading.enumerate())
    res, el = measured(monkeypatch, 1.0, 5.0, "health", {})
    print(f"MEASURED localhost deadline=1.0 elapsed={el:.3f} result={res.get('status')}/{res.get('code')}")
    assert (res["status"], res["code"]) == UNKNOWN, res
    assert el <= 1.0 + BOUND, el
    assert new_threads(base) == []
    leak_watch.assert_clean()


@pytest.mark.parametrize("answered", [True, False], ids=["after_success", "after_expiry"])
def test_i_hanging_client_close_is_bounded_by_cleanup_budget(monkeypatch, servers, answered):
    make_server(monkeypatch, servers, None if answered else silent("tools/call"))

    async def never(self):
        await asyncio.sleep(100)

    monkeypatch.setattr(mod_prod.httpx.AsyncClient, "aclose", never)
    deadline = 1.0
    res, el = measured(monkeypatch, deadline, 5.0, "health", {})
    print(f"MEASURED hanging aclose answered={answered} elapsed={el:.3f}")
    if answered:
        assert res == {"ok": True}, res
        assert el <= mod_prod.CLEANUP_S + BOUND, el
    else:
        assert (res["status"], res["code"]) == UNKNOWN, res
        assert el <= deadline + mod_prod.CLEANUP_S + BOUND, el
    assert mod_prod._SLOTS._value == mod_prod.MAX_CONCURRENT_CALLS


# ------------------------------------------------------------------------------ cancellation and running loop
def test_j_emergency_stop_during_silent_headers_returns_promptly_with_cancel_flag(owner_store, monkeypatch,
                                                                                  servers, leak_watch):
    _open_on(owner_store)
    entered = threading.Event()
    hold = silent("tools/call")

    def behave(c, body, srv):
        if body["method"] == "tools/call":
            entered.set()
        return hold(c, body, srv)

    srv = make_server(monkeypatch, servers, behave)
    GATE.start_watcher(interval=0.5, write_status=False)
    box: dict[str, Any] = {}

    def run() -> None:
        box["res"] = mod_prod.run_project_tests(project="demo", runner="npm_test", timeout=60)
        box["t1"] = time.monotonic()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    assert entered.wait(10)
    t_stop = time.monotonic()
    owner_store.emergency_stop(actor="tray")
    t.join(8)
    assert not t.is_alive() and "res" in box, box
    el = box["t1"] - t_stop
    print(f"MEASURED emergency stop -> return {el:.3f}")
    assert el < 2.0, el
    res = box["res"]
    assert res.get("cancelled") is True and res.get("cancel_reason") == "EMERGENCY_STOP", res
    assert res["status"] == "UPSTREAM_OUTCOME_UNKNOWN", res
    end = time.monotonic() + 3
    while not srv.peer_closed and time.monotonic() < end:
        time.sleep(0.02)
    assert srv.peer_closed
    assert mod_prod._SLOTS._value == mod_prod.MAX_CONCURRENT_CALLS
    leak_watch.assert_clean()


def test_j_running_event_loop_is_refused_and_nothing_is_sent(monkeypatch, servers, leak_watch):
    srv = make_server(monkeypatch, servers)

    async def inside():
        return mod_prod.call_production("health", {}, 5.0)

    assert asyncio.run(inside()) == {"status": "UPSTREAM_DOWN", "code": "EVENT_LOOP_RUNNING"}
    time.sleep(0.3)
    assert srv.methods == [] and srv.conns == []
    assert mod_prod._SLOTS._value == mod_prod.MAX_CONCURRENT_CALLS

    async def offloaded():  # the way the server calls tools
        return await asyncio.to_thread(mod_prod.call_production, "health", {}, 5.0)

    assert asyncio.run(offloaded()) == {"ok": True}
    leak_watch.assert_clean()
