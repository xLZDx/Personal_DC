"""GPT-PM S4 fixes (commit c2257e3): PM-S4-01 end-to-end deadline of a bridged call and PM-S4-02 outcome
normalisation of aeve_tools_list / aeve_tools_call results.

Written from the contract text. The "production" side is a local raw-socket fake on an ephemeral loopback port;
nothing here touches 18765/18790/18791 (autouse fixture points the bridge at a dead loopback port by default).
The deadline is deadline = read_timeout + mod_prod.DEADLINE_MARGIN_S, so a test sets a tiny margin.
"""
from __future__ import annotations

import json
import socket
import threading
import time
from typing import Any, Callable

import pytest

from pdc_ext import mod_prod
from tests_ext.conftest import PASSPHRASE, audit_lines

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
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.conns: list[socket.socket] = []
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


@pytest.fixture(autouse=True)
def _fast_client(monkeypatch):
    """httpx.Client() loads the TLS trust store (~0.5 s on this host) before the first byte; the fake is plain
    http, so skip it. Otherwise a sub-second deadline is consumed by the constructor alone, not the behaviour."""
    import httpx
    real = httpx.Client

    class Fast(real):  # type: ignore[misc, valid-type]
        def __init__(self, *a: Any, **k: Any) -> None:
            k.setdefault("verify", False)
            super().__init__(*a, **k)

    monkeypatch.setattr(httpx, "Client", Fast)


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


def test_f_timer_after_finished_call_is_noop_and_leaks_no_thread(monkeypatch, servers):
    make_server(monkeypatch, servers)
    errors: list[Any] = []
    monkeypatch.setattr(threading, "excepthook", lambda a: errors.append(a))
    time.sleep(0.3)
    base = threading.active_count()
    names0 = {t.name for t in threading.enumerate()}
    for _ in range(5):
        # deadline 0.3 s; the call finishes at once, then we outlive the would-be firing time
        r, _el = timed_call(monkeypatch, 0.3, 0.1)
        assert r == {"ok": True}, r
    time.sleep(0.6)
    assert errors == []
    for _ in range(20):
        if threading.active_count() <= base + 1:  # +1: the fake's per-connection server thread
            break
        time.sleep(0.1)
    left = [t.name for t in threading.enumerate() if t.name not in names0 and t.is_alive()]
    assert threading.active_count() <= base + 1, left
    timers = [t for t in threading.enumerate() if isinstance(t, threading.Timer)]
    assert timers == []
    assert mod_prod._SLOTS._value == mod_prod.MAX_CONCURRENT_CALLS


def test_f_no_timer_or_client_thread_leak_after_expired_calls(monkeypatch, servers):
    srv = make_server(monkeypatch, servers, dribble_headers("tools/call"))
    for _ in range(3):
        timed_call(monkeypatch, 0.3, 0.15)
    time.sleep(0.3)
    assert [t for t in threading.enumerate() if isinstance(t, threading.Timer) and t.is_alive()] == []
    srv.close()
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
OK_LIST = {"status": "COMPLETE", "operation_status": "COMPLETE", "bridge_status": "COMPLETE",
           "transport_status": "RECEIVED", "mcp_result_status": "COMPLETE", "tools": [{"name": "aeve.x"}]}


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


SUCCESS = [
    ("plain", {"status": "COMPLETE", "tool_name": "t", "result": {"a": 1}}),
    ("full", OK_LIST),
    ("lowercase", {"status": "complete", "operation_status": "complete"}),
]


@pytest.mark.parametrize("name,payload", SUCCESS, ids=[s[0] for s in SUCCESS])
@pytest.mark.parametrize("tool", ["aeve_tools_list", "aeve_tools_call"])
def test_n_success_unchanged(tool, name, payload):
    assert mod_prod._normalize_outcome(tool, dict(payload)) == payload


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
    srv.call_result = {"status": "COMPLETE", "operation_status": "COMPLETE", "tool_name": "aeve.routes.list"}
    r = mod_prod.aeve_tools_call(tool_name="aeve.routes.list", arguments={})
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
