"""Functional tests for pdc_ext.tunnel_proxy (loopback forwarder that adds the backend bearer token).

Expected values come from the acceptance criteria (not from the implementation). State is isolated: the
conftest pins PDC_EXT_STATE_DIR to a temp dir, and token tests re-point it to their own tmp_path. No test
touches ports 18765/18080/18790/18791, the real extension state, or any running server. Real sockets are
only ephemeral loopback ports.
"""
from __future__ import annotations

import asyncio
import socket
import threading
import time

import httpx
import pytest

from dc_v2.winops.common import dpapi_protect
from pdc_ext import tunnel_proxy as tp

TOKEN = "ab" * 32  # 64 lowercase hex, test-only value
UP = "http://127.0.0.1:18790/mcp"


@pytest.fixture(autouse=True)
def _restore_proxy_logger():
    """main()/setup_logging() attach a file handler and set propagate=False on a process-wide logger: undo it
    after every test so caplog tests and tmp-dir cleanup (open file handle on Windows) do not depend on order."""
    import logging
    log = logging.getLogger("pdc_ext.tunnel_proxy")
    handlers, level, propagate = list(log.handlers), log.level, log.propagate
    yield
    for h in list(log.handlers):
        if h not in handlers:
            log.removeHandler(h)
            h.close()
    log.setLevel(level)
    log.propagate = propagate


# ------------------------------------------------------------------ ASGI driver
HOST = "127.0.0.1:18791"


def make_scope(path="/mcp", method="POST", headers=None, client=("127.0.0.1", 5000), host=HOST):
    """ASGI scope. A valid Host is added unless the caller supplies its own `host` header or passes host=None."""
    hdrs = list(headers or [])
    if host is not None and not any(k.lower() == "host" for k, _ in hdrs):
        hdrs.append(("host", host))
    return {"type": "http", "path": path, "method": method, "client": client,
            "headers": [(k.lower().encode(), v.encode()) for k, v in hdrs]}


class Result:
    def __init__(self):
        self.messages = []

    @property
    def status(self):
        return next(m["status"] for m in self.messages if m["type"] == "http.response.start")

    @property
    def headers(self):
        return {k.decode(): v.decode() for k, v in
                next(m["headers"] for m in self.messages if m["type"] == "http.response.start")}

    @property
    def chunks(self):
        return [m["body"] for m in self.messages if m["type"] == "http.response.body"]

    @property
    def body(self):
        return b"".join(self.chunks)

    @property
    def started(self):
        return any(m["type"] == "http.response.start" for m in self.messages)


async def call(app, scope, body=b"", chunks=None, disconnect_after=None):
    """Drive the ASGI app once. `chunks` = list of body pieces; disconnect_after = deliver N pieces then disconnect."""
    pieces = chunks if chunks is not None else [body]
    queue = []
    for i, p in enumerate(pieces):
        if disconnect_after is not None and i >= disconnect_after:
            break
        queue.append({"type": "http.request", "body": p, "more_body": i < len(pieces) - 1})
    if disconnect_after is not None:
        queue.append({"type": "http.disconnect"})
    res = Result()

    async def receive():
        if queue:
            return queue.pop(0)
        await asyncio.sleep(3600)

    async def send(msg):
        res.messages.append(msg)

    await app(scope, receive, send)
    return res


class ChunkStream(httpx.AsyncByteStream):
    def __init__(self, parts):
        self.parts = parts

    async def __aiter__(self):
        for p in self.parts:
            await asyncio.sleep(0)
            yield p


def R(status=200, content=b"", headers=None, json_body=None):
    """Streaming httpx.Response (MockTransport pre-reads content=/json= responses, which a streaming proxy cannot re-read)."""
    import json as _j
    if json_body is not None:
        content = _j.dumps(json_body).encode()
        headers = {"content-type": "application/json", **(headers or {})}
    return httpx.Response(status, headers=headers, stream=ChunkStream([content] if content else []))


class Upstream:
    """Records requests seen by the fake httpx transport and answers with a configurable response."""

    def __init__(self, respond=None):
        self.requests: list[httpx.Request] = []
        self.respond = respond or (lambda req: R(200, json_body={"ok": 1}))

    async def __call__(self, request: httpx.Request):
        self.requests.append(request)
        r = self.respond(request)
        if asyncio.iscoroutine(r):
            r = await r
        return r


def forwarder(up: Upstream) -> tp.Forwarder:
    return tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(up))


def run(coro):
    return asyncio.run(coro)


# ------------------------------------------------------------------ 1. token injection / no leak
def test_forwarded_request_carries_exactly_the_bearer_token():
    up = Upstream()
    res = run(call(forwarder(up), make_scope(headers=[("content-type", "application/json")]), b'{"a":1}'))
    assert res.status == 200
    assert len(up.requests) == 1
    req = up.requests[0]
    assert req.headers.get_list("authorization") == [f"Bearer {TOKEN}"]
    assert req.content == b'{"a":1}'
    assert str(req.url) == UP
    assert req.method == "POST"


@pytest.mark.parametrize("hdr", ["Authorization", "authorization", "AUTHORIZATION"])
def test_caller_authorization_is_not_forwarded_or_overriding(hdr):
    up = Upstream()
    run(call(forwarder(up), make_scope(headers=[(hdr, "Bearer attacker")]), b"{}"))
    assert up.requests[0].headers.get_list("authorization") == [f"Bearer {TOKEN}"]
    assert "attacker" not in str(up.requests[0].headers)


def test_token_never_appears_in_any_response_body_or_header():
    def respond(req):
        # a hostile/buggy upstream that echoes request headers back in response headers
        return R(200, b"ok", headers={
            "content-type": "text/plain", "x-echo-auth": req.headers["authorization"],
            "www-authenticate": f"Bearer {TOKEN}", "set-cookie": f"t={TOKEN}"})
    app = forwarder(Upstream(respond))
    outs = [
        run(call(app, make_scope(), b"{}")),
        run(call(app, make_scope(path="/healthz", method="GET"))),
        run(call(app, make_scope(path="/nope", method="GET"))),
        run(call(app, make_scope(method="PUT"))),
        run(call(app, make_scope(client=("10.0.0.5", 1)))),
    ]
    for r in outs:
        blob = r.body + str(r.headers).encode()
        assert TOKEN.encode() not in blob
        assert b"Bearer" not in blob


# ------------------------------------------------------------------ 2. routing
def test_healthz_answers_without_contacting_upstream():
    up = Upstream()
    res = run(call(forwarder(up), make_scope(path="/healthz", method="GET")))
    assert res.status == 200
    import json
    assert json.loads(res.body) == {"ok": True, "proxy": True}
    assert up.requests == []


@pytest.mark.parametrize("path", ["/", "/mcp/", "/mcp/x", "/MCP", "/healthz/", "/admin", "/mcp?x=1", ""])
def test_other_paths_are_404_and_never_forwarded(path):
    up = Upstream()
    res = run(call(forwarder(up), make_scope(path=path, method="GET")))
    assert res.status == 404
    assert up.requests == []


def test_healthz_with_non_get_is_404_not_forwarded():
    up = Upstream()
    res = run(call(forwarder(up), make_scope(path="/healthz", method="POST")))
    assert res.status == 404
    assert up.requests == []


@pytest.mark.parametrize("method", ["PUT", "PATCH", "OPTIONS", "HEAD", "TRACE", "CONNECT"])
def test_methods_outside_post_get_delete_are_405(method):
    up = Upstream()
    res = run(call(forwarder(up), make_scope(method=method)))
    assert res.status == 405
    assert up.requests == []


@pytest.mark.parametrize("method", ["POST", "GET", "DELETE"])
def test_allowed_methods_are_forwarded_with_same_method(method):
    up = Upstream()
    res = run(call(forwarder(up), make_scope(method=method), b"" if method != "POST" else b"{}"))
    assert res.status == 200
    assert up.requests[0].method == method


@pytest.mark.parametrize("client", [("10.1.2.3", 1), ("::1", 1), ("localhost", 1), ("127.0.0.2", 1), ("", 0), None])
def test_non_loopback_client_is_403_even_for_healthz(client):
    up = Upstream()
    for path, method in (("/mcp", "POST"), ("/healthz", "GET")):
        scope = make_scope(path=path, method=method)
        scope["client"] = client
        res = run(call(forwarder(up), scope, b"{}"))
        assert res.status == 403
    assert up.requests == []


# ------------------------------------------------------------------ 3. header allow-lists
def test_request_header_allow_list():
    up = Upstream()
    sent = [("accept", "text/event-stream"), ("content-type", "application/json"),
            ("mcp-protocol-version", "2025-06-18"), ("mcp-session-id", "sess-1"), ("last-event-id", "7"),
            ("cookie", "sid=1"), ("x-forwarded-for", "9.9.9.9"),
            ("x-pdc-owner", "yes"), ("x-pdc-anything", "1"), ("user-agent", "curl")]
    res = run(call(forwarder(up), make_scope(headers=sent), b"{}"))
    assert res.status == 200
    h = up.requests[0].headers
    assert h["accept"] == "text/event-stream"
    assert h["content-type"] == "application/json"
    assert h["mcp-protocol-version"] == "2025-06-18"
    assert h["mcp-session-id"] == "sess-1"
    assert h["last-event-id"] == "7"
    for bad in ("cookie", "x-forwarded-for", "origin", "x-pdc-owner", "x-pdc-anything"):
        assert bad not in h, bad
    assert h["host"] == "127.0.0.1:18790"  # the upstream's own host, never the caller's 18791
    assert h.get("user-agent") != "curl"  # httpx's own UA may exist; the caller's must not pass
    assert "9.9.9.9" not in str(h) and "sid=1" not in str(h)


# ------------------------------------------------------------------ 3a. PM-S2-01 Host / Origin judged by the forwarder
def _rejected(res, up, status, code):
    import json
    assert res.status == status
    assert json.loads(res.body) == {"error": code}
    assert up.requests == []  # upstream is never called
    blob = res.body + str(res.headers).encode()
    assert TOKEN.encode() not in blob and b"Bearer" not in blob


@pytest.mark.parametrize("host", ["evil.example", "evil.example:18791", "127.0.0.1:9999", "127.0.0.1:18790",
                                  "localhost:18790", "127.0.0.1:18791.evil.example", "0.0.0.0:18791",
                                  "[::1]:18791", "127.0.0.2:18791", " "])
def test_disallowed_host_is_403_host_not_allowed(host):
    up = Upstream()
    _rejected(run(call(forwarder(up), make_scope(host=host), b"{}")), up, 403, "HOST_NOT_ALLOWED")


def test_missing_host_is_403_host_not_allowed():
    up = Upstream()
    _rejected(run(call(forwarder(up), make_scope(host=None), b"{}")), up, 403, "HOST_NOT_ALLOWED")


@pytest.mark.parametrize("host", ["127.0.0.1:18791", "localhost:18791", "127.0.0.1", "localhost",
                                  "LOCALHOST:18791", "LocalHost", "127.0.0.1:18791 "])
def test_default_hosts_are_accepted_case_insensitively(host):
    up = Upstream()
    res = run(call(forwarder(up), make_scope(host=host), b"{}"))
    assert res.status == 200
    assert len(up.requests) == 1


@pytest.mark.parametrize("method", ["POST", "GET", "DELETE"])
def test_host_check_applies_to_every_allowed_method(method):
    up = Upstream()
    _rejected(run(call(forwarder(up), make_scope(method=method, host="evil.example"), b"")), up, 403,
              "HOST_NOT_ALLOWED")


@pytest.mark.parametrize("origin", ["http://evil.example", "https://127.0.0.1:18791", "http://localhost:18791",
                                    "null", "http://127.0.0.1:18791"])
def test_any_origin_is_403_by_default_even_with_a_valid_host(origin):
    up = Upstream()
    _rejected(run(call(forwarder(up), make_scope(headers=[("origin", origin)]), b"{}")), up, 403,
              "ORIGIN_NOT_ALLOWED")


def test_absent_origin_is_accepted():
    up = Upstream()
    assert run(call(forwarder(up), make_scope(), b"{}")).status == 200


def test_allowed_origin_via_constructor_is_accepted_case_insensitively_and_not_forwarded():
    up = Upstream()
    app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(up),
                       allowed_origins={"https://tunnel.example"})
    res = run(call(app, make_scope(headers=[("origin", "HTTPS://Tunnel.Example")]), b"{}"))
    assert res.status == 200
    assert "origin" not in up.requests[0].headers
    other = run(call(app, make_scope(headers=[("origin", "https://evil.example")]), b"{}"))
    assert other.status == 403 and b"ORIGIN_NOT_ALLOWED" in other.body
    assert len(up.requests) == 1


def test_allowed_origin_does_not_widen_the_host_allow_list():
    up = Upstream()
    app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(up), allowed_origins={"https://t.example"})
    res = run(call(app, make_scope(host="evil.example", headers=[("origin", "https://t.example")]), b"{}"))
    _rejected(res, up, 403, "HOST_NOT_ALLOWED")


def test_constructor_allowed_hosts_replace_the_defaults():
    up = Upstream()
    app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(up), allowed_hosts={"Tunnel.Example:443"})
    assert run(call(app, make_scope(host="tunnel.example:443"), b"{}")).status == 200
    assert run(call(app, make_scope(host="127.0.0.1:18791"), b"{}")).status == 403
    assert len(up.requests) == 1


def test_env_configured_extra_hosts_and_origins(monkeypatch):
    monkeypatch.setenv("PDC_EXT_PROXY_ALLOWED_HOSTS", " Tunnel.Example:443 , other.example ,")
    monkeypatch.setenv("PDC_EXT_PROXY_ALLOWED_ORIGINS", "https://Tunnel.Example")
    up = Upstream()
    app = forwarder(up)
    for host in ("tunnel.example:443", "OTHER.example", "127.0.0.1:18791", "localhost"):
        assert run(call(app, make_scope(host=host), b"{}")).status == 200, host
    n = len(up.requests)
    assert n == 4
    res = run(call(app, make_scope(host="evil.example"), b"{}"))
    assert res.status == 403 and b"HOST_NOT_ALLOWED" in res.body
    unlisted_port = run(call(app, make_scope(host="tunnel.example"), b"{}"))
    assert unlisted_port.status == 403 and b"HOST_NOT_ALLOWED" in unlisted_port.body
    ok = run(call(app, make_scope(host="tunnel.example:443", headers=[("origin", "https://tunnel.example")]), b"{}"))
    assert ok.status == 200
    bad = run(call(app, make_scope(host="tunnel.example:443", headers=[("origin", "https://evil.example")]), b"{}"))
    assert bad.status == 403 and b"ORIGIN_NOT_ALLOWED" in bad.body
    assert len(up.requests) == n + 1


def test_env_hosts_are_not_in_effect_without_the_variable(monkeypatch):
    monkeypatch.delenv("PDC_EXT_PROXY_ALLOWED_HOSTS", raising=False)
    up = Upstream()
    _rejected(run(call(forwarder(up), make_scope(host="tunnel.example:443"), b"{}")), up, 403, "HOST_NOT_ALLOWED")


@pytest.mark.parametrize("name,values", [
    ("host", ["127.0.0.1:18791", "127.0.0.1:18791"]),
    ("host", ["127.0.0.1:18791", "localhost:18791"]),
    ("origin", ["https://t.example", "https://t.example"]),
    ("authorization", ["Bearer a", "Bearer b"]),
    ("Authorization", ["Bearer a", "bearer b"]),
    ("content-length", ["2", "2"]),
    ("content-type", ["application/json", "application/json"]),
    ("Content-Type", ["application/json", "text/plain"]),
])
def test_duplicate_security_headers_are_400_duplicate_header(name, values):
    up = Upstream()
    app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(up), allowed_origins={"https://t.example"})
    res = run(call(app, make_scope(headers=[(name, v) for v in values]), b"{}"))
    _rejected(res, up, 400, "DUPLICATE_HEADER")


def test_healthz_and_loopback_check_do_not_depend_on_host_or_origin():
    up = Upstream()
    app = forwarder(up)
    for host in (None, "evil.example"):
        res = run(call(app, make_scope(path="/healthz", method="GET", host=host, headers=[("origin", "http://e")])))
        assert res.status == 200
    bad_client = make_scope(host="evil.example")
    bad_client["client"] = ("10.0.0.5", 1)
    res = run(call(app, bad_client, b"{}"))
    assert res.status == 403 and b"LOOPBACK_ONLY" in res.body
    assert up.requests == []


def test_rejection_log_never_contains_the_token(caplog):
    import logging
    up = Upstream()
    with caplog.at_level(logging.DEBUG, logger="pdc_ext.tunnel_proxy"):
        res = run(call(forwarder(up), make_scope(host="evil.example\r\nX-Injected: 1",
                                                 headers=[("authorization", f"Bearer {TOKEN}")]), b"{}"))
    assert res.status == 403
    records = [r for r in caplog.records if r.name == "pdc_ext.tunnel_proxy"]
    assert records, "a rejection must be logged so the owner can find the exact tunnel Host"
    text = caplog.text + "".join(r.getMessage() for r in records)
    assert "HOST_NOT_ALLOWED" in text and "evil.example" in text
    assert TOKEN not in text and "Bearer" not in text
    assert all("\n" not in r.getMessage() and "\r" not in r.getMessage() for r in records)


def test_origin_rejection_log_never_contains_the_token(caplog):
    import logging
    up = Upstream()
    with caplog.at_level(logging.DEBUG, logger="pdc_ext.tunnel_proxy"):
        res = run(call(forwarder(up), make_scope(headers=[("origin", "http://evil.example"),
                                                          ("authorization", f"Bearer {TOKEN}")]), b"{}"))
    assert res.status == 403
    assert "ORIGIN_NOT_ALLOWED" in caplog.text and TOKEN not in caplog.text


def test_a_flood_of_rejections_is_log_throttled():
    import logging
    up = Upstream()
    app = forwarder(up)
    seen = []

    class H(logging.Handler):
        def emit(self, record):
            seen.append(record)

    h = H()
    log = logging.getLogger("pdc_ext.tunnel_proxy")
    log.addHandler(h)
    try:
        for _ in range(50):
            assert run(call(app, make_scope(host="evil.example"), b"{}")).status == 403
    finally:
        log.removeHandler(h)
    assert 1 <= len(seen) <= 3  # 50 rejections within well under 3 s must not write 50 lines
    assert up.requests == []


def test_documented_log_value_is_the_observed_host(caplog):
    import logging
    with caplog.at_level(logging.WARNING, logger="pdc_ext.tunnel_proxy"):
        run(call(forwarder(Upstream()), make_scope(host="Tunnel.Example:443"), b"{}"))
    assert any("HOST_NOT_ALLOWED" in r.getMessage() and "tunnel.example:443" in r.getMessage()
               for r in caplog.records)


def test_proxy_requests_identity_encoding_so_relayed_body_is_never_undecodable():
    """Response content-encoding is not on the response allow-list and the body is relayed raw, so the proxy
    must never negotiate a compressed upstream body (the caller would get compressed bytes with no header)."""
    up = Upstream()
    run(call(forwarder(up), make_scope(headers=[("accept", "application/json")]), b"{}"))
    assert up.requests[0].headers.get("accept-encoding") == "identity"


def test_response_header_allow_list():
    def respond(req):
        return R(200, b"x", headers={
            "content-type": "application/json", "cache-control": "no-store", "mcp-session-id": "sess-9",
            "set-cookie": "a=b", "server": "uvicorn", "x-pdc-secret": "s", "location": "http://evil",
            "www-authenticate": "Bearer", "access-control-allow-origin": "*"})
    res = run(call(forwarder(Upstream(respond)), make_scope(), b"{}"))
    assert res.headers["content-type"] == "application/json"
    assert res.headers["cache-control"] == "no-store"
    assert res.headers["mcp-session-id"] == "sess-9"
    assert set(res.headers) <= {"content-type", "cache-control", "mcp-session-id"}


# ------------------------------------------------------------------ 4. body cap and disconnect
def test_body_over_8mib_is_413_and_upstream_not_called():
    up = Upstream()
    big = b"x" * (8 * 1024 * 1024 + 1)
    res = run(call(forwarder(up), make_scope(), big))
    assert res.status == 413
    assert up.requests == []


def test_body_exactly_8mib_is_forwarded():
    up = Upstream()
    res = run(call(forwarder(up), make_scope(), b"x" * (8 * 1024 * 1024)))
    assert res.status == 200
    assert len(up.requests[0].content) == 8 * 1024 * 1024


def test_chunked_body_exceeding_cap_is_413_before_upstream():
    up = Upstream()
    piece = b"y" * (1024 * 1024)
    res = run(call(forwarder(up), make_scope(), chunks=[piece] * 9))
    assert res.status == 413
    assert up.requests == []


def test_multi_chunk_body_is_reassembled_in_order():
    up = Upstream()
    run(call(forwarder(up), make_scope(), chunks=[b"AA", b"BB", b"CC"]))
    assert up.requests[0].content == b"AABBCC"


def test_disconnect_before_body_complete_forwards_nothing():
    up = Upstream()
    app = forwarder(up)
    res = run(call(app, make_scope(), chunks=[b"part1", b"part2"], disconnect_after=1))
    assert up.requests == []
    assert not res.started  # nothing to send to a gone client
    # the slot was released: 16 further requests still all pass
    assert app._active == 0


# ------------------------------------------------------------------ 5. concurrency cap
async def _hold_17(app, gate: asyncio.Event, entered: list):
    tasks = [asyncio.create_task(call(app, make_scope(), b"{}")) for _ in range(16)]
    for _ in range(500):
        if len(entered) == 16:
            break
        await asyncio.sleep(0.01)
    assert len(entered) == 16
    seventeenth = await call(app, make_scope(), b"{}")
    gate.set()
    done = await asyncio.gather(*tasks)
    return seventeenth, done


def test_17th_simultaneous_request_is_429_and_slots_released_after_success():
    async def scenario():
        gate, entered = asyncio.Event(), []

        async def handler(request):
            entered.append(1)
            await gate.wait()
            return R(200, json_body={"ok": 1})

        app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(handler))
        seventeenth, done = await _hold_17(app, gate, entered)
        assert seventeenth.status == 429
        assert b"RATE_LIMITED" in seventeenth.body
        assert [r.status for r in done] == [200] * 16
        assert len(entered) == 16  # the rejected one never reached upstream
        # no leak: a full new wave of 16 is admitted again
        again = await asyncio.gather(*[call(app, make_scope(), b"{}") for _ in range(16)])
        assert [r.status for r in again] == [200] * 16
        return app

    run(scenario())


def test_slots_released_after_upstream_error_status_and_httpx_error():
    async def scenario():
        mode = {"m": "500"}

        async def handler(request):
            if mode["m"] == "500":
                return R(500, json_body={"e": 1})
            raise httpx.ConnectError("down")

        app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(handler))
        for m, expect in (("500", 500), ("err", 502)):
            mode["m"] = m
            for _ in range(5):  # 5 waves x 10 = 50 > 16 only works if every slot is released
                rs = await asyncio.gather(*[call(app, make_scope(), b"{}") for _ in range(10)])
                assert [r.status for r in rs] == [expect] * 10
        mode["m"] = "ok"

        async def ok(request):
            return R(200)
        app._client = httpx.AsyncClient(transport=httpx.MockTransport(ok))
        rs = await asyncio.gather(*[call(app, make_scope(), b"{}") for _ in range(16)])
        assert [r.status for r in rs] == [200] * 16
    run(scenario())


def test_slot_released_after_unexpected_exception():
    async def scenario():
        async def boom(request):
            raise RuntimeError("not an httpx error")

        app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(boom))
        for _ in range(20):  # 20 > 16: a leaked slot per failure would end in 429
            with pytest.raises(RuntimeError):
                await call(app, make_scope(), b"{}")
        async def ok(request):
            return R(200)
        app._client = httpx.AsyncClient(transport=httpx.MockTransport(ok))
        r = await call(app, make_scope(), b"{}")
        assert r.status == 200
    run(scenario())


def test_slots_released_after_413_and_disconnect_and_405():
    async def scenario():
        up = Upstream()
        app = forwarder(up)
        for _ in range(20):
            assert (await call(app, make_scope(), b"x" * (8 * 1024 * 1024 + 1))).status == 413
            await call(app, make_scope(), chunks=[b"a", b"b"], disconnect_after=1)
        assert (await call(app, make_scope(), b"{}")).status == 200
    run(scenario())


# ------------------------------------------------------------------ 6. upstream failures, passthrough, streaming
@pytest.mark.parametrize("exc", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow"),
                                 httpx.RemoteProtocolError("bad"), httpx.ConnectTimeout("t")])
def test_httpx_errors_become_502_upstream_unavailable(exc):
    async def handler(request):
        raise exc
    app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(handler))
    res = run(call(app, make_scope(), b"{}"))
    import json
    assert res.status == 502
    assert json.loads(res.body) == {"error": "UPSTREAM_UNAVAILABLE"}


@pytest.mark.parametrize("status,body", [(401, b'{"error":"UNAUTHORIZED"}'), (500, b"boom"), (429, b"slow"), (404, b"nf")])
def test_upstream_status_and_body_passed_through_unchanged(status, body):
    up = Upstream(lambda req: R(status, body, headers={"content-type": "application/json"}))
    res = run(call(forwarder(up), make_scope(), b"{}"))
    assert res.status == status
    assert res.body == body


def test_streamed_sse_response_arrives_complete_and_in_order():
    parts = [b"event: message\ndata: 1\n\n", b"event: message\ndata: 2\n\n", b"event: message\ndata: 3\n\n"]
    up = Upstream(lambda req: httpx.Response(200, headers={"content-type": "text/event-stream",
                                                           "cache-control": "no-cache"},
                                             stream=ChunkStream(parts)))
    res = run(call(forwarder(up), make_scope(method="GET"), b""))
    assert res.status == 200
    assert res.headers["content-type"] == "text/event-stream"
    assert res.body == b"".join(parts)
    data_chunks = [c for c in res.chunks if c]
    assert data_chunks == parts  # chunk boundaries and order preserved, not buffered into one
    last = res.messages[-1]
    assert last["body"] == b"" and not last.get("more_body", False)  # stream is properly terminated
    assert all(m.get("more_body") for m in res.messages[1:-1])


def test_redirects_are_not_followed():
    calls = []

    async def handler(request):
        calls.append(str(request.url))
        return R(302, headers={"location": "http://127.0.0.1:1/other"})
    app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(handler))
    res = run(call(app, make_scope(), b"{}"))
    assert res.status == 302
    assert calls == [UP]
    assert "location" not in res.headers


# ------------------------------------------------------------------ 7. read_token / main
@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("PDC_EXT_STATE_DIR", str(tmp_path))
    (tmp_path / "secrets").mkdir()
    return tmp_path


def test_read_token_missing_file(state):
    with pytest.raises(tp.ProxyError, match="CLIENT_TOKEN_MISSING"):
        tp.read_token()


def test_read_token_round_trips_valid_dpapi_token(state):
    (state / "secrets" / "client-token.dpapi").write_bytes(dpapi_protect(TOKEN.encode("ascii")))
    assert tp.read_token() == TOKEN


@pytest.mark.parametrize("bad", ["short", "A" * 64, "g" * 64, "ab" * 31, "ab" * 33, "ab" * 32 + "\n", ""])
def test_read_token_invalid_format(state, bad):
    (state / "secrets" / "client-token.dpapi").write_bytes(dpapi_protect(bad.encode("ascii")))
    with pytest.raises(tp.ProxyError, match="CLIENT_TOKEN_INVALID"):
        tp.read_token()


def _no_uvicorn(monkeypatch):
    import uvicorn
    started = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: started.append((a, k)))
    return started


@pytest.mark.parametrize("port", [18765, 18080, 18082, 18766, 18790])
def test_main_refuses_forbidden_ports_without_starting_uvicorn(monkeypatch, port):
    started = _no_uvicorn(monkeypatch)
    probes = []
    monkeypatch.setattr(tp, "_port_free", lambda p: probes.append(p) or True)
    monkeypatch.setattr(tp, "PROXY_PORT", port)
    with pytest.raises(SystemExit) as ei:
        tp.main()
    assert "REFUSED" in str(ei.value)
    assert started == []


def test_forbidden_port_set_matches_spec():
    assert tp.FORBIDDEN_PORTS == {18765, 18080, 18082, 18766, 18790}


def test_main_refuses_when_port_in_use(monkeypatch, state):
    started = _no_uvicorn(monkeypatch)
    (state / "secrets" / "client-token.dpapi").write_bytes(dpapi_protect(TOKEN.encode("ascii")))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        monkeypatch.setattr(tp, "PROXY_PORT", s.getsockname()[1])
        with pytest.raises(SystemExit) as ei:
            tp.main()
    assert "in use" in str(ei.value)
    assert started == []


def test_main_refuses_when_token_missing(monkeypatch, state):
    started = _no_uvicorn(monkeypatch)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        free = s.getsockname()[1]
    monkeypatch.setattr(tp, "PROXY_PORT", free)
    with pytest.raises(SystemExit) as ei:
        tp.main()
    assert "CLIENT_TOKEN_MISSING" in str(ei.value)
    assert started == []


def test_main_starts_uvicorn_on_loopback_only_with_forwarder(monkeypatch, state):
    started = _no_uvicorn(monkeypatch)
    (state / "secrets" / "client-token.dpapi").write_bytes(dpapi_protect(TOKEN.encode("ascii")))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        free = s.getsockname()[1]
    monkeypatch.setattr(tp, "PROXY_PORT", free)
    tp.main()
    (args, kwargs), = started
    assert isinstance(args[0], tp.Forwarder)
    assert kwargs["host"] == "127.0.0.1" and kwargs["port"] == free
    assert kwargs["limit_concurrency"] == 96  # MAX_READING 64 + MAX_ACTIVE 16 + headroom for /healthz
    assert kwargs["timeout_keep_alive"] == 5
    assert kwargs["proxy_headers"] is False


# ------------------------------------------------------------------ real sockets (ephemeral loopback ports)
class ServerThread:
    def __init__(self, app):
        import uvicorn
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.server = uvicorn.Server(uvicorn.Config(app, log_level="error", proxy_headers=False))
        self.thread = threading.Thread(target=lambda: self.server.run(sockets=[self.sock]), daemon=True)

    def __enter__(self):
        self.thread.start()
        for _ in range(300):
            if self.server.started:
                return self
            time.sleep(0.02)
        raise RuntimeError("server did not start")

    def __exit__(self, *a):
        self.server.should_exit = True
        self.thread.join(10)
        self.sock.close()


class EchoUpstream:
    """Real ASGI upstream: requires the exact bearer token, echoes what it saw."""
    seen: list = []

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                m = await receive()
                if m["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                else:
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        hdrs = {k.decode(): v.decode() for k, v in scope["headers"]}
        body = b""
        while True:
            m = await receive()
            body += m.get("body", b"")
            if not m.get("more_body"):
                break
        self.seen.append((scope["path"], scope["method"], hdrs, body))
        if hdrs.get("authorization") != f"Bearer {TOKEN}":
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"error":"UNAUTHORIZED"}'})
            return
        if scope["method"] == "GET":
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"text/event-stream"), (b"set-cookie", b"a=b"),
                                    (b"mcp-session-id", b"s1")]})
            for i in range(3):
                await send({"type": "http.response.body", "body": f"data: {i}\n\n".encode(), "more_body": True})
                await asyncio.sleep(0.02)
            await send({"type": "http.response.body", "body": b""})
            return
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", b"application/json"), (b"x-pdc-leak", b"1")]})
        await send({"type": "http.response.body", "body": b'{"got":' + str(len(body)).encode() + b"}"})


def test_real_sockets_end_to_end_with_token_enforcing_upstream():
    EchoUpstream.seen = []
    with ServerThread(EchoUpstream()) as up:
        fwd = tp.Forwarder(TOKEN, upstream=f"http://127.0.0.1:{up.port}/mcp")
        with ServerThread(fwd) as px:
            base = f"http://127.0.0.1:{px.port}"
            with httpx.Client(timeout=10) as c:
                r = c.post(f"{base}/mcp", content=b'{"jsonrpc":"2.0"}', headers={
                    "content-type": "application/json", "authorization": "Bearer attacker", "cookie": "k=v",
                    "host": HOST})
                assert r.status_code == 200 and r.json() == {"got": 17}
                assert "x-pdc-leak" not in r.headers
                assert TOKEN not in r.text and TOKEN not in str(r.headers)
                seen = EchoUpstream.seen[-1]
                assert seen[2]["authorization"] == f"Bearer {TOKEN}"
                assert "cookie" not in seen[2]
                assert seen[3] == b'{"jsonrpc":"2.0"}'

                with c.stream("GET", f"{base}/mcp", headers={"accept": "text/event-stream", "host": HOST}) as s:
                    assert s.status_code == 200
                    assert s.headers["mcp-session-id"] == "s1"
                    assert "set-cookie" not in s.headers
                    assert "".join(s.iter_text()) == "data: 0\n\ndata: 1\n\ndata: 2\n\n"

                h = c.get(f"{base}/healthz")
                assert h.json() == {"ok": True, "proxy": True}
                assert c.get(f"{base}/other").status_code == 404
                assert c.put(f"{base}/mcp", content=b"x", headers={"host": HOST}).status_code == 405


def test_real_sockets_wrong_proxy_token_yields_upstream_401_passthrough():
    EchoUpstream.seen = []
    with ServerThread(EchoUpstream()) as up:
        fwd = tp.Forwarder("cd" * 32, upstream=f"http://127.0.0.1:{up.port}/mcp")
        with ServerThread(fwd) as px:
            r = httpx.post(f"http://127.0.0.1:{px.port}/mcp", content=b"{}", timeout=10,
                           headers={"authorization": f"Bearer {TOKEN}", "host": HOST})  # caller's "right" token must not help
            assert r.status_code == 401
            assert r.json() == {"error": "UNAUTHORIZED"}


def test_real_sockets_unreachable_upstream_is_502():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]  # closed again: nothing listens
    fwd = tp.Forwarder(TOKEN, upstream=f"http://127.0.0.1:{dead}/mcp")
    with ServerThread(fwd) as px:
        r = httpx.post(f"http://127.0.0.1:{px.port}/mcp", content=b"{}", timeout=10, headers={"host": HOST})
        assert r.status_code == 502
        assert r.json() == {"error": "UPSTREAM_UNAVAILABLE"}


def test_real_sockets_oversize_body_is_413_and_upstream_untouched():
    EchoUpstream.seen = []
    with ServerThread(EchoUpstream()) as up:
        fwd = tp.Forwarder(TOKEN, upstream=f"http://127.0.0.1:{up.port}/mcp")
        with ServerThread(fwd) as px:
            r = httpx.post(f"http://127.0.0.1:{px.port}/mcp", content=b"z" * (8 * 1024 * 1024 + 10), timeout=30,
                           headers={"host": HOST})
            assert r.status_code == 413
    assert EchoUpstream.seen == []


# ------------------------------------------------------------------ 8. composition with the real BearerGuard
def test_composes_with_real_bearer_guard_inside_tmp_state():
    """Real pdc_ext.server.BearerGuard (token check, header strip, loopback) behind the forwarder, over an
    in-process ASGI transport. The MCP delegate is replaced by an echo app: the real FastMCP app needs a
    lifespan task group and registers real tools, which is outside this unit's contract."""
    from pdc_ext.server import BearerGuard

    seen = []

    async def delegate(scope, receive, send):
        seen.append({k.decode(): v.decode() for k, v in scope["headers"]})
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b'{"through":true}'})

    guard = BearerGuard(delegate, TOKEN)
    good = tp.Forwarder(TOKEN, upstream="http://127.0.0.1:18790/mcp", transport=httpx.ASGITransport(app=guard))
    bad = tp.Forwarder("00" * 32, upstream="http://127.0.0.1:18790/mcp", transport=httpx.ASGITransport(app=guard))
    ok = run(call(good, make_scope(headers=[("content-type", "application/json")]), b"{}"))
    assert ok.status == 200 and ok.body == b'{"through":true}'
    assert "authorization" not in seen[0]
    denied = run(call(bad, make_scope(), b"{}"))
    assert denied.status == 401
    assert len(seen) == 1


def test_real_sockets_evil_host_and_origin_are_rejected_and_upstream_untouched():
    EchoUpstream.seen = []
    with ServerThread(EchoUpstream()) as up:
        fwd = tp.Forwarder(TOKEN, upstream=f"http://127.0.0.1:{up.port}/mcp")
        with ServerThread(fwd) as px:
            url = f"http://127.0.0.1:{px.port}/mcp"
            r = httpx.post(url, content=b"{}", timeout=10, headers={"host": "evil.example"})
            assert r.status_code == 403 and r.json() == {"error": "HOST_NOT_ALLOWED"}
            r = httpx.post(url, content=b"{}", timeout=10, headers={"host": HOST, "origin": "http://evil.example"})
            assert r.status_code == 403 and r.json() == {"error": "ORIGIN_NOT_ALLOWED"}
            # the rebinding case: a browser page on evil.example resolved to 127.0.0.1 sends this Host
            r = httpx.post(url, content=b"{}", timeout=10, headers={"host": f"evil.example:{px.port}"})
            assert r.status_code == 403
            assert TOKEN not in r.text and TOKEN not in str(r.headers)
    assert EchoUpstream.seen == []


# ------------------------------------------------------------------ 9. PM-S2-02 environment proxy must not carry the token
def test_client_never_trusts_the_environment():
    assert forwarder(Upstream())._client.trust_env is False


def test_env_proxy_is_ignored_request_goes_directly_to_the_upstream(monkeypatch):
    EchoUpstream.seen = []
    with socket.socket() as fake_proxy:
        fake_proxy.bind(("127.0.0.1", 0))
        fake_proxy.listen(8)
        fake_proxy.setblocking(False)
        purl = f"http://127.0.0.1:{fake_proxy.getsockname()[1]}"
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            monkeypatch.setenv(name, purl)
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        with ServerThread(EchoUpstream()) as up:
            app = tp.Forwarder(TOKEN, upstream=f"http://127.0.0.1:{up.port}/mcp")  # real transport
            res = run(call(app, make_scope(headers=[("content-type", "application/json")]), b'{"a":1}'))
            assert res.status == 200 and res.body == b'{"got":7}'
            assert len(EchoUpstream.seen) == 1
            assert EchoUpstream.seen[0][2]["authorization"] == f"Bearer {TOKEN}"
        with pytest.raises(BlockingIOError):
            fake_proxy.accept()  # nobody connected to the proxy: the token never went there


# ------------------------------------------------------------------ 10. PM-S2-03 stalled uploads
async def _stalled_call(app, scope, started: asyncio.Event | None = None):
    """Client sends one body piece (more to come) and then goes silent, never disconnecting."""
    sent_first = []

    async def receive():
        if not sent_first:
            sent_first.append(1)
            return {"type": "http.request", "body": b"part", "more_body": True}
        await asyncio.sleep(3600)

    res = Result()

    async def send(msg):
        res.messages.append(msg)

    await app(scope, receive, send)
    return res


async def _wait_until(pred, limit=5.0):
    end = time.monotonic() + limit
    while not pred():
        assert time.monotonic() < end, "condition not reached"
        await asyncio.sleep(0.005)


def test_stalled_upload_is_408_body_timeout_and_counters_are_released(monkeypatch):
    monkeypatch.setattr(tp, "BODY_DEADLINE", 0.2)

    async def scenario():
        up = Upstream()
        app = forwarder(up)
        t0 = time.monotonic()
        res = await _stalled_call(app, make_scope())
        assert time.monotonic() - t0 < 3
        import json
        assert res.status == 408 and json.loads(res.body) == {"error": "BODY_TIMEOUT"}
        assert up.requests == []
        assert app._reading == 0 and app._active == 0
        ok = await call(app, make_scope(), b"{}")
        assert ok.status == 200 and len(up.requests) == 1
    run(scenario())


def test_16_stalled_uploads_do_not_starve_a_legitimate_request(monkeypatch):
    monkeypatch.setattr(tp, "BODY_DEADLINE", 1.5)

    async def scenario():
        up = Upstream()
        app = forwarder(up)
        stalled = [asyncio.create_task(_stalled_call(app, make_scope())) for _ in range(tp.MAX_ACTIVE)]
        await _wait_until(lambda: app._reading == tp.MAX_ACTIVE)
        assert app._active == 0  # upload phase holds no upstream slot
        legit = await call(app, make_scope(), b"{}")
        assert legit.status == 200
        done = await asyncio.gather(*stalled)
        assert [r.status for r in done] == [408] * tp.MAX_ACTIVE
        assert app._reading == 0 and app._active == 0
    run(scenario())


def test_65th_concurrent_upload_is_429_and_counters_return_to_zero(monkeypatch):
    monkeypatch.setattr(tp, "BODY_DEADLINE", 1.5)
    assert tp.MAX_READING == 64

    async def scenario():
        up = Upstream()
        app = forwarder(up)
        stalled = [asyncio.create_task(_stalled_call(app, make_scope())) for _ in range(64)]
        await _wait_until(lambda: app._reading == 64)
        extra = await call(app, make_scope(), b"{}")
        import json
        assert extra.status == 429 and json.loads(extra.body) == {"error": "RATE_LIMITED"}
        assert up.requests == []
        assert app._reading == 64  # the rejected one did not take or leak a reading slot
        done = await asyncio.gather(*stalled)
        assert [r.status for r in done] == [408] * 64
        assert app._reading == 0 and app._active == 0
        assert (await call(app, make_scope(), b"{}")).status == 200
    run(scenario())


def test_slow_but_complete_upload_within_deadline_is_forwarded(monkeypatch):
    monkeypatch.setattr(tp, "BODY_DEADLINE", 2.0)

    async def scenario():
        up = Upstream()
        app = forwarder(up)
        queue = [{"type": "http.request", "body": b"AA", "more_body": True},
                 {"type": "http.request", "body": b"BB", "more_body": False}]
        res = Result()

        async def receive():
            if queue:
                await asyncio.sleep(0.05)
                return queue.pop(0)
            await asyncio.sleep(3600)

        async def send(msg):
            res.messages.append(msg)

        await app(make_scope(), receive, send)
        assert res.status == 200 and up.requests[0].content == b"AABB"
    run(scenario())


def test_body_deadline_default_limits_are_the_documented_ones():
    assert (tp.MAX_ACTIVE, tp.MAX_READING, tp.BODY_DEADLINE, tp.MAX_STREAM_SECONDS) == (16, 64, 60.0, 900.0)


# ------------------------------------------------------------------ 11. PM-S2-04 disconnect and post-commit failures
class HangingStream(httpx.AsyncByteStream):
    """Yields `first` then waits forever (or raises `then`); records whether it was closed."""

    def __init__(self, first=b"data: 0\n\n", then=None):
        self.first, self.then, self.closed = first, then, False

    async def __aiter__(self):
        yield self.first
        if self.then is not None:
            await asyncio.sleep(0.02)
            raise self.then
        await asyncio.sleep(3600)

    async def aclose(self):
        self.closed = True


def _hang_upstream(stream):
    return Upstream(lambda req: httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=stream))


def test_caller_disconnect_cancels_upstream_stream_sends_nothing_more_and_releases_slot():
    async def scenario():
        stream = HangingStream()
        up = _hang_upstream(stream)
        app = forwarder(up)
        res = Result()
        state = {"body_sent": False}
        gone = asyncio.Event()

        async def receive():
            if not state["body_sent"]:
                state["body_sent"] = True
                return {"type": "http.request", "body": b"", "more_body": False}
            await gone.wait()
            return {"type": "http.disconnect"}

        async def send(msg):
            res.messages.append(msg)

        task = asyncio.create_task(app(make_scope(method="GET"), receive, send))
        await _wait_until(lambda: len(res.messages) >= 2)  # start + first chunk relayed
        assert app._active == 1 and not stream.closed
        before = list(res.messages)
        gone.set()
        await asyncio.wait_for(task, 5)  # returns normally, no exception
        assert stream.closed, "upstream stream must be cancelled/closed on caller disconnect"
        assert res.messages == before, "nothing may be sent after the disconnect"
        assert [m["type"] for m in res.messages].count("http.response.start") == 1
        assert app._active == 0 and app._reading == 0
        # slot reusable: a full wave of 16 passes afterwards
        up.respond = lambda req: R(200, json_body={"ok": 1})
        rs = await asyncio.gather(*[call(app, make_scope(), b"{}") for _ in range(16)])
        assert [r.status for r in rs] == [200] * 16
    run(scenario())


def test_httpx_error_after_response_start_aborts_without_second_start_or_502():
    async def scenario():
        stream = HangingStream(then=httpx.ReadError("reset"))
        up = _hang_upstream(stream)
        app = forwarder(up)
        res = Result()
        queue = [{"type": "http.request", "body": b"", "more_body": False}]

        async def receive():
            if queue:
                return queue.pop(0)
            await asyncio.sleep(3600)

        async def send(msg):
            res.messages.append(msg)

        with pytest.raises(RuntimeError) as ei:
            await app(make_scope(method="GET"), receive, send)
        assert str(ei.value).startswith("UPSTREAM_STREAM_ABORTED")
        starts = [m for m in res.messages if m["type"] == "http.response.start"]
        assert len(starts) == 1 and starts[0]["status"] == 200  # no 502 appended to a started 200
        assert not any(m.get("body", b"") and b"UPSTREAM_UNAVAILABLE" in m["body"] for m in res.messages)
        assert stream.closed
        assert app._active == 0 and app._reading == 0
    run(scenario())


def test_httpx_error_before_response_start_still_502_and_releases_slot():
    async def scenario():
        async def handler(request):
            raise httpx.ConnectError("down")
        app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(handler))
        for _ in range(20):
            res = await call(app, make_scope(), b"{}")
            assert res.status == 502 and b"UPSTREAM_UNAVAILABLE" in res.body
            assert [m["type"] for m in res.messages].count("http.response.start") == 1
        assert app._active == 0
    run(scenario())


def test_stream_lifetime_exceeded_before_start_is_504_upstream_timeout(monkeypatch):
    monkeypatch.setattr(tp, "MAX_STREAM_SECONDS", 0.2)

    async def scenario():
        async def handler(request):
            await asyncio.sleep(3600)  # headers never arrive
        app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(handler))
        t0 = time.monotonic()
        res = await call(app, make_scope(), b"{}")
        assert time.monotonic() - t0 < 3
        import json
        assert res.status == 504 and json.loads(res.body) == {"error": "UPSTREAM_TIMEOUT"}
        assert [m["type"] for m in res.messages].count("http.response.start") == 1
        assert app._active == 0
    run(scenario())


def test_stream_lifetime_exceeded_after_start_aborts_and_closes_upstream(monkeypatch):
    monkeypatch.setattr(tp, "MAX_STREAM_SECONDS", 0.2)

    async def scenario():
        stream = HangingStream()
        app = forwarder(_hang_upstream(stream))
        res = Result()
        queue = [{"type": "http.request", "body": b"", "more_body": False}]

        async def receive():
            if queue:
                return queue.pop(0)
            await asyncio.sleep(3600)

        async def send(msg):
            res.messages.append(msg)

        with pytest.raises(RuntimeError) as ei:
            await app(make_scope(method="GET"), receive, send)
        assert str(ei.value).startswith("UPSTREAM_STREAM_ABORTED")
        assert [m["type"] for m in res.messages].count("http.response.start") == 1
        assert res.status == 200 and stream.closed
        assert app._active == 0 and app._reading == 0
    run(scenario())


def test_short_lived_streams_are_not_cut_by_the_lifetime_limit(monkeypatch):
    monkeypatch.setattr(tp, "MAX_STREAM_SECONDS", 5.0)
    parts = [b"a", b"b", b"c"]
    up = Upstream(lambda req: httpx.Response(200, headers={"content-type": "text/event-stream"},
                                             stream=ChunkStream(parts)))
    res = run(call(forwarder(up), make_scope(method="GET"), b""))
    assert res.status == 200 and res.body == b"abc"


# ------------------------------------------------------------------ 12. PM-S2-05 documented supervisor procedure
def test_migration_doc_keeps_the_supervisor_procedure():
    from pathlib import Path
    doc = (Path(__file__).resolve().parents[1] / "docs" / "v2_2_ext" / "05_MIGRATION_AND_ROLLBACK.md").read_text(
        encoding="utf-8")
    for needle in ("supervisor", "personal-dc.yaml", "personal-dc.yaml.bak-before-ext", "/healthz",
                   "PDC_EXT_PROXY_ALLOWED_HOSTS", "PDC_EXT_PROXY_ALLOWED_ORIGINS", "18791", "18790",
                   "Personal_DC_Ext_Proxy", "Rollback B", "trust_env=False"):
        assert needle in doc, needle


def _doc_norm(name):
    import re
    from pathlib import Path
    t = (Path(__file__).resolve().parents[1] / "docs" / "v2_2_ext" / name).read_text(encoding="utf-8")
    return re.sub(r"\s+", " ", t)


def test_migration_doc_orders_backup_before_cutover_and_backend_before_proxy():
    # whitespace-normalised: the phrases wrap across lines in the markdown source
    doc = _doc_norm("05_MIGRATION_AND_ROLLBACK.md")
    sec = doc[doc.index("Option B"):]
    assert sec.index("Start the backend first") < sec.index("then the proxy")
    assert sec.index("copy `personal-dc.yaml` to `personal-dc.yaml.bak-before-ext`") < sec.index("Rollback B:")
    assert "never wildcards" in sec
    assert "stop only the tunnel-client" in sec


def _rollback_b_section():
    doc = _doc_norm("05_MIGRATION_AND_ROLLBACK.md")
    start = doc.index("4. Rollback B:")
    return doc[start:doc.index("Forwarder limits", start)]


def test_migration_doc_treats_rejection_log_as_untrusted_and_requires_independent_confirmation():
    doc = _doc_norm("05_MIGRATION_AND_ROLLBACK.md")
    sec = doc[doc.index("3. Cutover"):doc.index("4. Rollback B:")]
    assert "HOST_NOT_ALLOWED" in sec and "ORIGIN_NOT_ALLOWED" in sec
    assert "UNTRUSTED" in sec
    assert "Never add a value because it appears in the log" in sec
    assert "only after independent confirmation" in sec
    assert "legitimate tunnel transport" in sec
    assert sec.index("Add an authority to `PDC_EXT_PROXY_ALLOWED_HOSTS`") < sec.index("only after independent confirmation")
    assert "PDC_EXT_PROXY_ALLOWED_ORIGINS" in sec


def test_migration_doc_forbids_wildcards_and_opaque_null_origin_and_points_to_rollback_b():
    doc = _doc_norm("05_MIGRATION_AND_ROLLBACK.md")
    sec = doc[doc.index("3. Cutover"):doc.index("4. Rollback B:")]
    assert "exact values" in sec
    assert "never wildcards" in sec
    assert "never `null`" in sec and "opaque Origin" in sec
    assert "If safe compatibility cannot be established, run Rollback B" in sec


def test_rollback_b_stops_forwarder_and_verifies_port_18791_is_free():
    sec = _rollback_b_section()
    assert "stop the running forwarder" in sec
    assert "Get-NetTCPConnection -LocalPort 18791" in sec
    assert "nothing listens on 18791" in sec
    assert "tokenless local access" in sec


def test_rollback_b_says_disabling_a_task_does_not_end_the_process():
    sec = _rollback_b_section()
    assert "stopping the process, not only disabling the task" in sec
    assert "a disabled scheduled task does not end its running process" in sec
    assert "disable the two Ext tasks" in sec


def test_rollback_b_stops_extension_backend_18790_unless_option_a_is_kept():
    sec = _rollback_b_section()
    assert "stop the extension backend on 18790" in sec
    assert "unless you deliberately keep it under Option A" in sec


def test_review_packet_backlog_16f_mentions_stateless_http_and_drops_session_id_protection_claim():
    doc = _doc_norm("08_REVIEW_PACKET.md")
    start = doc.index("(f) a browser request without Origin")
    f = doc[start:doc.index("|", start)]
    assert "stateless_http=True" in f
    assert "pdc_ext/server.py" in f
    assert "WRONG" in f
    # the only mention of Mcp-Session-Id must be the retraction of the old rationale
    assert "needs Mcp-Session-Id" in f and "was WRONG" in f
    assert "Mcp-Session-Id protects" not in f
    assert "protected by Mcp-Session-Id" not in f


# ------------------------------------------------------------------ 13. real FastMCP backend behind the forwarder
def test_real_fastmcp_backend_through_forwarder_in_tmp_state():
    """pdc_ext.server.create_app (real BearerGuard + real FastMCP streamable app, real lifespan) on an ephemeral
    port with a token that only exists in this test, called through the forwarder. State dir is the conftest
    tmp dir; no fixed port is used."""
    from pdc_ext.server import create_app

    with ServerThread(create_app(TOKEN)) as be:
        fwd = tp.Forwarder(TOKEN, upstream=f"http://127.0.0.1:{be.port}/mcp")
        with ServerThread(fwd) as px:
            url = f"http://127.0.0.1:{px.port}/mcp"
            hdr = {"host": HOST, "accept": "application/json, text/event-stream",
                   "content-type": "application/json"}
            # direct call without the token proves the backend is really enforcing it
            direct = httpx.post(f"http://127.0.0.1:{be.port}/mcp", content=b"{}", timeout=15)
            assert direct.status_code == 401
            init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
            r = httpx.post(url, json=init, headers=hdr, timeout=30)
            assert r.status_code == 200, r.text[:300]
            assert TOKEN not in r.text and TOKEN not in str(r.headers)
            assert '"result"' in r.text and "serverInfo" in r.text
            bad = httpx.post(url, json=init, headers={**hdr, "host": "evil.example"}, timeout=30)
            assert bad.status_code == 403


# ------------------------------------------------------------------ 14. rejection log file (pythonw has no stderr)
def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _flush_proxy_log():
    import logging
    for h in logging.getLogger("pdc_ext.tunnel_proxy").handlers:
        h.flush()


def _start_main(monkeypatch, state):
    started = _no_uvicorn(monkeypatch)
    (state / "secrets" / "client-token.dpapi").write_bytes(dpapi_protect(TOKEN.encode("ascii")))
    port = _free_port()
    monkeypatch.setattr(tp, "PROXY_PORT", port)
    tp.main()
    return started, port


def test_log_path_is_under_the_state_dir_not_the_repo(state):
    from pathlib import Path
    p = tp.log_path()
    assert p == state / "run" / "tunnel-proxy.log"
    repo = Path(__file__).resolve().parents[1]
    assert repo not in p.resolve().parents


def test_main_creates_log_file_and_rejected_host_lands_in_it_without_secrets(monkeypatch, state):
    _, port = _start_main(monkeypatch, state)
    log = tp.log_path()
    assert log.is_file()
    up = Upstream()
    res = run(call(forwarder(up), make_scope(host="evil.example", headers=[
        ("authorization", f"Bearer {TOKEN}"), ("cookie", "sid=SECRETCOOKIE")]), b"{}"))
    assert res.status == 403 and up.requests == []
    _flush_proxy_log()
    text = log.read_text(encoding="utf-8")
    assert f"forwarder starting on 127.0.0.1:{port}" in text
    assert text.count("rejected HOST_NOT_ALLOWED") == 1
    assert "evil.example" in text
    low = text.lower()
    assert TOKEN not in text and "bearer" not in low and "authorization" not in low
    assert "SECRETCOOKIE" not in text and "cookie" not in low


def test_repeated_main_and_setup_logging_do_not_duplicate_rejection_lines(monkeypatch, state):
    for _ in range(3):
        _start_main(monkeypatch, state)
    tp.setup_logging()
    tp.setup_logging()
    res = run(call(forwarder(Upstream()), make_scope(host="evil.example"), b"{}"))
    assert res.status == 403
    _flush_proxy_log()
    text = tp.log_path().read_text(encoding="utf-8")
    assert text.count("rejected HOST_NOT_ALLOWED") == 1, text
    import logging
    files = [h for h in logging.getLogger("pdc_ext.tunnel_proxy").handlers if isinstance(h, logging.FileHandler)]
    assert len(files) == 1


def test_setup_logging_does_not_leak_into_root_logger(state, capsys):
    import logging
    tp.setup_logging()
    assert logging.getLogger("pdc_ext.tunnel_proxy").propagate is False
    run(call(forwarder(Upstream()), make_scope(host="evil.example"), b"{}"))
    assert "rejected" not in capsys.readouterr().err


# ------------------------------------------------------------------ 15. Option B procedure guidance cannot be removed silently
def _option_b():
    doc = _doc_norm("05_MIGRATION_AND_ROLLBACK.md")
    return doc[doc.index("## Option B"):]


def _step(a, b):
    sec = _option_b()
    return sec[sec.index(a):sec.index(b)]


def test_doc_step1_requires_clean_ports_listener_identity_log_and_token_restart_and_names_silent_outage():
    s = _step("1. Own lifecycle", "2. Readiness")
    assert "nothing listens on 18790 or 18791" in s or "require that nothing listens on 18790 or 18791" in s
    assert "Get-NetTCPConnection -LocalPort 18790,18791 -State Listen" in s
    assert "PID, start time and command line `-m pdc_ext.tunnel_proxy`" in s
    assert "%LOCALAPPDATA%\\Personal_DC_Ext\\run\\tunnel-proxy.log" in s
    assert "reads the backend token only when it starts" in s
    assert "restart the proxy task after every backend token change and after `owner init`" in s
    assert 'stays "ready"' in s and "without any alarm" in s and "502/401" in s
    assert "The supervisor does not watch these two tasks" in s
    assert s.index("nothing listens on 18790 or 18791") < s.index("Start the backend first")


def test_doc_step3_cutover_backup_hash_url_pid_and_pass_criteria():
    s = _step("3. Cutover", "4. Rollback B:")
    assert "refuse to continue if `personal-dc.yaml.bak-before-ext` already exists" in s
    assert "SHA-256" in s and "http://127.0.0.1:18765/mcp" in s
    assert "tunnel-client PID and start time" in s
    assert "read the file back and confirm the new url" in s
    assert "NEW PID" in s and "`tunnel_ready`" in s
    assert "extension-only tool (for example `control_status`)" in s
    assert "97 tools" in s
    assert "/readyz" in s and "status-autostart.ps1" in s
    assert "these two pass on either target, so they are not proof" in s
    assert s.index("refuse to continue") < s.index("copy `personal-dc.yaml`") < s.index("Change only that `url`")
    assert s.index("SHA-256") < s.index("Change only that `url`")


def test_doc_rollback_b_restores_verifies_hash_url_new_pid_and_production_tool():
    s = _rollback_b_section()
    assert "copy `personal-dc.yaml.bak-before-ext` over `personal-dc.yaml`" in s
    assert "assert that the file hash equals the recorded one" in s
    assert "the url is `http://127.0.0.1:18765/mcp`" in s
    assert "NEW tunnel-client PID" in s and "`tunnel_ready`" in s
    assert "production-only tool (an H3/AEVE tool) answers through the tunnel" in s


def test_doc_abandoned_promotion_disables_tasks_before_stopping_forwarder_and_rechecks_after_90s():
    s = _rollback_b_section()
    assert "in this order, because the tasks restart on failure" in s
    first = s.index("first disable the two Ext tasks")
    stop = s.index("then stop the running forwarder")
    assert first < stop
    assert s.index("Get-NetTCPConnection -LocalPort 18791 -State Listen") > first
    assert "Repeat the listener check after 90 seconds to prove that nothing restarted" in s
    assert s.index("Repeat the listener check after 90 seconds") > stop
