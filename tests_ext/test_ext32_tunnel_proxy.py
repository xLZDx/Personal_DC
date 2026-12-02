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
    """main()/setup_logging() attach a file handler and set propagate=False on process-wide loggers (the proxy
    logger plus uvicorn and uvicorn.error): undo it after every test so caplog tests and tmp-dir cleanup (open
    file handle on Windows) do not depend on order."""
    import logging
    names = ("pdc_ext.tunnel_proxy", "uvicorn", "uvicorn.error")
    saved = {n: (list(logging.getLogger(n).handlers), logging.getLogger(n).level, logging.getLogger(n).propagate)
             for n in names}
    yield
    for n in names:
        log = logging.getLogger(n)
        handlers, level, propagate = saved[n]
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
    assert "Stop only the tunnel-client child" in sec
    assert "Stop the tunnel-client only if the destination exists" in sec
    assert "The stop goes through a fresh identity check made immediately before it" in sec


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
    assert "`run\\tunnel-proxy.log`" in s
    assert "reads the backend token only when it starts" in s
    assert "restart the proxy task after every backend token change and after `owner init`" in s
    assert 'stays "ready"' in s and "without any alarm" in s and "502/401" in s
    assert "The supervisor does not watch these two tasks" in s
    assert s.index("nothing listens on 18790 or 18791") < s.index("Start the backend first")


def test_doc_step3_cutover_backup_hash_url_pid_and_pass_criteria():
    s = _step("3. Cutover", "4. Rollback B:")
    assert "refuse to continue if `personal-dc.yaml.bak-before-ext` already exists" in s
    assert "SHA-256" in s and "http://127.0.0.1:18765/mcp" in s
    assert "PID, process creation time, executable path" in s
    assert "Read the destination back and confirm the new url" in s
    assert "NEW PID" in s and "`tunnel_ready`" in s
    assert "extension-only tool (for example `control_status`)" in s
    assert "97 tools" in s
    assert "/readyz" in s and "status-autostart.ps1" in s
    assert "these two pass on either target, so they are not proof" in s
    assert s.index("refuse to continue") < s.index("copy `personal-dc.yaml`") < s.index("write the complete new text")
    assert s.index("SHA-256") < s.index("write the complete new text")


def test_doc_rollback_b_restores_verifies_hash_url_new_pid_and_production_tool():
    s = _rollback_b_section()
    assert "replace the file with the backup" in s
    assert "that the hash equals the recorded original" in s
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


# ------------------------------------------------------------------ 16. runlog: pythonw has no stdout/stderr
def _drop_log(logger_names, tag):
    import logging
    for n in logger_names:
        lg = logging.getLogger(n)
        for h in [h for h in lg.handlers if getattr(h, tag, False)]:
            lg.removeHandler(h)
            h.close()


def test_ensure_std_streams_gives_working_streams_when_pythonw_has_none(monkeypatch):
    import sys
    from pdc_ext import runlog
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    runlog.ensure_std_streams()
    created = (sys.stdout, sys.stderr)
    try:
        assert created[0] is not None and created[1] is not None
        print("x", flush=True)                       # raised AttributeError on None before the fix
        print("y", file=sys.stderr, flush=True)
        assert callable(sys.stdout.isatty) and callable(sys.stderr.isatty)  # uvicorn's log config calls it
    finally:
        for st in created:
            if st is not None:
                st.close()


def test_ensure_std_streams_leaves_real_streams_untouched(monkeypatch):
    import io
    import sys
    from pdc_ext import runlog
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    runlog.ensure_std_streams()
    assert sys.stdout is out and sys.stderr is err


def test_ensure_std_streams_replaces_only_the_missing_one(monkeypatch):
    import io
    import sys
    from pdc_ext import runlog
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", None)
    runlog.ensure_std_streams()
    try:
        assert sys.stdout is out and sys.stderr is not None
    finally:
        sys.stderr.close()


def test_uvicorn_default_logging_config_works_after_ensure_std_streams_without_streams(monkeypatch):
    """The real crash: uvicorn's dictConfig builds a StreamHandler on sys.stdout/stderr and asks isatty()."""
    import logging.config
    import sys
    from uvicorn.config import LOGGING_CONFIG
    from pdc_ext import runlog
    import copy
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    runlog.ensure_std_streams()
    created = (sys.stdout, sys.stderr)
    try:
        cfg = copy.deepcopy(LOGGING_CONFIG)
        logging.config.dictConfig(cfg)  # ValueError on None streams
    finally:
        for st in created:
            st.close()
        # dictConfig replaced uvicorn's handlers with ones on the closed streams: drop them again
        for n in ("uvicorn", "uvicorn.error", "uvicorn.access"):
            logging.getLogger(n).handlers.clear()


def test_setup_file_log_creates_directory_writes_to_given_path_and_rotates_1mb_x3(tmp_path):
    import logging
    from pdc_ext import runlog
    path = tmp_path / "a" / "b" / "x.log"
    names = ("pdc_test_runlog_a",)
    try:
        runlog.setup_file_log(names, path, "_pdc_test_tag")
        handlers = [h for h in logging.getLogger(names[0]).handlers if getattr(h, "_pdc_test_tag", False)]
        assert len(handlers) == 1
        h = handlers[0]
        assert h.maxBytes == 1_000_000 and h.backupCount == 3
        assert h.baseFilename == str(path)
        assert path.parent.is_dir()
        logging.getLogger(names[0]).warning("hello-line")
        h.flush()
        assert "hello-line" in path.read_text(encoding="utf-8")
    finally:
        _drop_log(names, "_pdc_test_tag")


def test_setup_file_log_is_idempotent_per_tag_and_shared_across_loggers(tmp_path):
    import logging
    from pdc_ext import runlog
    path = tmp_path / "x.log"
    names = ("pdc_test_runlog_b1", "pdc_test_runlog_b2")
    try:
        for _ in range(3):
            runlog.setup_file_log(names, path, "_pdc_test_tag2")
        for n in names:
            assert len([h for h in logging.getLogger(n).handlers if getattr(h, "_pdc_test_tag2", False)]) == 1
        assert (logging.getLogger(names[0]).handlers[0] is logging.getLogger(names[1]).handlers[0])
        logging.getLogger(names[0]).warning("only-once")
        logging.getLogger(names[0]).handlers[0].flush()
        assert path.read_text(encoding="utf-8").count("only-once") == 1
    finally:
        _drop_log(names, "_pdc_test_tag2")


def test_setup_file_log_keeps_foreign_handlers_and_other_tags(tmp_path):
    import logging
    from pdc_ext import runlog
    lg = logging.getLogger("pdc_test_runlog_c")
    foreign = logging.NullHandler()
    lg.addHandler(foreign)
    try:
        runlog.setup_file_log(("pdc_test_runlog_c",), tmp_path / "1.log", "_pdc_test_tag3")
        runlog.setup_file_log(("pdc_test_runlog_c",), tmp_path / "2.log", "_pdc_test_tag4")
        assert foreign in lg.handlers
        assert len([h for h in lg.handlers if getattr(h, "_pdc_test_tag3", False)]) == 1
        assert len([h for h in lg.handlers if getattr(h, "_pdc_test_tag4", False)]) == 1
    finally:
        _drop_log(("pdc_test_runlog_c",), "_pdc_test_tag3")
        _drop_log(("pdc_test_runlog_c",), "_pdc_test_tag4")
        lg.removeHandler(foreign)


def test_setup_file_log_raises_when_directory_cannot_be_created(tmp_path):
    from pdc_ext import runlog
    (tmp_path / "run").write_text("a file where the directory should be")
    with pytest.raises(OSError):
        runlog.setup_file_log(("pdc_test_runlog_d",), tmp_path / "run" / "x.log", "_pdc_test_tag5")


def test_write_startup_error_writes_one_line_in_temp_and_truncates_to_500(tmp_path, monkeypatch):
    import tempfile
    from pdc_ext import runlog
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    runlog.write_startup_error("tunnel_proxy", "REFUSED: " + "z" * 2000)
    f = tmp_path / "pdc_ext_tunnel_proxy_startup_error.txt"  # name given in the migration doc
    text = f.read_text(encoding="utf-8")
    assert text.endswith("\n") and text.count("\n") == 1
    assert len(text.rstrip("\n")) == 500 and text.startswith("REFUSED: zzz")
    runlog.write_startup_error("server", "short")
    assert (tmp_path / "pdc_ext_server_startup_error.txt").read_text(encoding="utf-8") == "short\n"


def test_write_startup_error_never_raises_when_directory_is_not_writable(tmp_path, monkeypatch):
    import tempfile
    from pdc_ext import runlog
    a_file = tmp_path / "plain-file"
    a_file.write_text("x")
    for bad in (str(a_file), str(tmp_path / "missing" / "deeper")):
        monkeypatch.setattr(tempfile, "gettempdir", lambda bad=bad: bad)
        runlog.write_startup_error("tunnel_proxy", "msg")  # must not raise
    monkeypatch.setattr(tempfile, "gettempdir", lambda: (_ for _ in ()).throw(OSError("no temp")))
    runlog.write_startup_error("tunnel_proxy", "msg")


# ------------------------------------------------------------------ 17. main(): log setup and refusals reach the log file
def _flush_all_proxy_handlers():
    import logging
    for n in ("pdc_ext.tunnel_proxy", "uvicorn", "uvicorn.error"):
        for h in logging.getLogger(n).handlers:
            h.flush()


def test_setup_logging_attaches_the_shared_handler_to_proxy_uvicorn_and_uvicorn_error(state):
    import logging
    tp.setup_logging()
    shared = [h for h in logging.getLogger("pdc_ext.tunnel_proxy").handlers if getattr(h, "_pdc_proxy_file", False)]
    assert len(shared) == 1
    for n in ("uvicorn", "uvicorn.error"):
        assert shared[0] in logging.getLogger(n).handlers
    logging.getLogger("uvicorn.error").error("uvicorn-boom")
    _flush_all_proxy_handlers()
    assert "uvicorn-boom" in tp.log_path().read_text(encoding="utf-8")


def test_main_with_unusable_log_path_refuses_log_setup_failed_and_never_starts_uvicorn(monkeypatch, state, tmp_path):
    import tempfile
    started = _no_uvicorn(monkeypatch)
    (state / "secrets" / "client-token.dpapi").write_bytes(dpapi_protect(TOKEN.encode("ascii")))
    (state / "run").write_text("a file where the log directory should be")
    tmpdir = tmp_path / "tmpdir"
    tmpdir.mkdir()
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmpdir))
    monkeypatch.setattr(tp, "PROXY_PORT", _free_port())
    with pytest.raises(SystemExit) as ei:
        tp.main()
    assert str(ei.value).startswith("REFUSED: LOG_SETUP_FAILED")
    assert started == []
    line = (tmpdir / "pdc_ext_tunnel_proxy_startup_error.txt").read_text(encoding="utf-8")
    assert line.startswith("REFUSED: LOG_SETUP_FAILED") and line.count("\n") == 1


def _refusal(monkeypatch, state, port):
    started = _no_uvicorn(monkeypatch)
    monkeypatch.setattr(tp, "PROXY_PORT", port)
    with pytest.raises(SystemExit) as ei:
        tp.main()
    assert started == []
    _flush_all_proxy_handlers()
    return str(ei.value), tp.log_path().read_text(encoding="utf-8")


@pytest.mark.parametrize("port", [18765, 18790])
def test_forbidden_port_refusal_is_also_in_the_log_file(monkeypatch, state, port):
    msg, text = _refusal(monkeypatch, state, port)
    assert msg.startswith("REFUSED: port") and msg in text and "ERROR" in text


def test_port_in_use_refusal_is_also_in_the_log_file(monkeypatch, state):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        msg, text = _refusal(monkeypatch, state, s.getsockname()[1])
    assert "in use" in msg and msg in text


def test_token_missing_refusal_is_also_in_the_log_file(monkeypatch, state):
    msg, text = _refusal(monkeypatch, state, _free_port())
    assert "CLIENT_TOKEN_MISSING" in msg and msg in text


def test_token_invalid_refusal_is_also_in_the_log_file(monkeypatch, state):
    (state / "secrets" / "client-token.dpapi").write_bytes(dpapi_protect(b"not-a-token"))
    msg, text = _refusal(monkeypatch, state, _free_port())
    assert "CLIENT_TOKEN_INVALID" in msg and msg in text
    assert "not-a-token" not in text and "not-a-token" not in msg


def test_token_unreadable_names_the_class_only_and_is_logged(monkeypatch, state):
    def boom():
        raise OSError("SECRET-DETAIL-C:\\Users\\x\\token")
    monkeypatch.setattr(tp, "read_token", boom)
    msg, text = _refusal(monkeypatch, state, _free_port())
    assert msg == "REFUSED: CLIENT_TOKEN_UNREADABLE OSError"
    assert msg in text and "SECRET-DETAIL" not in text and "SECRET-DETAIL" not in msg


def test_refusal_does_not_log_forwarder_starting(monkeypatch, state):
    _, text = _refusal(monkeypatch, state, _free_port())  # token missing
    assert "forwarder starting" not in text


# ------------------------------------------------------------------ 18. logging behaviour of the forwarder
class _Capture:
    """Collect formatted messages of the proxy logger regardless of propagate/level state."""

    def __enter__(self):
        import logging
        self.records = []
        outer = self

        class H(logging.Handler):
            def emit(self, record):
                outer.records.append(record)

        self.h, self.log = H(), logging.getLogger("pdc_ext.tunnel_proxy")
        self.old_level = self.log.level
        self.log.setLevel(logging.DEBUG)
        self.log.addHandler(self.h)
        return self

    def __exit__(self, *exc):
        self.log.removeHandler(self.h)
        self.log.setLevel(self.old_level)

    @property
    def messages(self):
        return [r.getMessage() for r in self.records]

    @property
    def text(self):
        return "\n".join(self.messages)


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now


@pytest.mark.parametrize("raw,escaped", [("evil\r\nX-Injected: 1", "\\r\\n"), ("evil\x00host", "\\x00"),
                                         ("evil\x1bhost", "\\x1b")])
def test_rejected_host_control_characters_are_logged_escaped_never_raw(raw, escaped):
    with _Capture() as cap:
        res = run(call(forwarder(Upstream()), make_scope(host=raw), b"{}"))
    assert res.status == 403
    line, = cap.messages
    assert escaped in line
    assert all(ch not in line for ch in ("\r", "\n", "\x00", "\x1b"))


def test_rejected_origin_control_characters_and_non_ascii_are_logged_escaped():
    with _Capture() as cap:
        res = run(call(forwarder(Upstream()), make_scope(headers=[("origin", "http://\u00e9vil\r\n.example")]), b"{}"))
    assert res.status == 403
    line, = cap.messages
    assert "ORIGIN_NOT_ALLOWED" in line and line.isascii()
    assert "\r" not in line and "\n" not in line and "\\r\\n" in line


def test_non_ascii_host_is_logged_ascii_only():
    with _Capture() as cap:
        run(call(forwarder(Upstream()), make_scope(host="\u00e9.example"), b"{}"))
    line, = cap.messages
    assert line.isascii() and "HOST_NOT_ALLOWED" in line and "\u00e9" not in line


def test_host_with_trailing_nul_is_rejected_and_not_shown_as_the_plain_allowed_value():
    up = Upstream()
    with _Capture() as cap:
        res = run(call(forwarder(up), make_scope(host="127.0.0.1:18791\x00"), b"{}"))
    assert res.status == 403 and up.requests == []
    line, = cap.messages
    assert "\x00" not in line and "\\x00" in line
    assert "'127.0.0.1:18791'" not in line and '"127.0.0.1:18791"' not in line  # not displayed as the allowed value


def test_rejected_host_value_is_quoted_and_cut_to_80_characters():
    with _Capture() as cap:
        run(call(forwarder(Upstream()), make_scope(host="h" * 500), b"{}"))
    line, = cap.messages
    assert "h" * 80 in line and "h" * 81 not in line


def test_throttle_is_per_kind_a_host_flood_does_not_hide_an_origin_rejection():
    app = forwarder(Upstream())
    with _Capture() as cap:
        for _ in range(30):
            assert run(call(app, make_scope(host="evil.example"), b"{}")).status == 403
        assert run(call(app, make_scope(headers=[("origin", "http://evil.example")]), b"{}")).status == 403
    assert sum("HOST_NOT_ALLOWED" in m for m in cap.messages) == 1
    assert sum("ORIGIN_NOT_ALLOWED" in m for m in cap.messages) == 1


def test_next_written_line_carries_the_suppressed_count(monkeypatch):
    import types
    clock = _Clock()
    monkeypatch.setattr(tp, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    app = forwarder(Upstream())
    with _Capture() as cap:
        for _ in range(5):
            run(call(app, make_scope(host="evil.example"), b"{}"))
        assert len(cap.messages) == 1 and "suppressed" not in cap.messages[0]
        clock.now += 2.0  # rejection interval is 1 s
        run(call(app, make_scope(host="evil.example"), b"{}"))
        assert len(cap.messages) == 2
        assert cap.messages[1].endswith("(+4 suppressed)")
        clock.now += 2.0
        run(call(app, make_scope(host="evil.example"), b"{}"))
    assert len(cap.messages) == 3 and "suppressed" not in cap.messages[2]  # counter was reset


def test_suppressed_counters_are_independent_per_kind(monkeypatch):
    import types
    clock = _Clock()
    monkeypatch.setattr(tp, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    app = forwarder(Upstream())
    with _Capture() as cap:
        for _ in range(3):
            run(call(app, make_scope(host="evil.example"), b"{}"))
        run(call(app, make_scope(headers=[("origin", "http://evil.example")]), b"{}"))
        clock.now += 2.0
        run(call(app, make_scope(headers=[("origin", "http://evil.example")]), b"{}"))
    origin_lines = [m for m in cap.messages if "ORIGIN_NOT_ALLOWED" in m]
    assert len(origin_lines) == 2 and "suppressed" not in origin_lines[1]


def test_upstream_401_and_403_are_logged_with_status_rate_limited_and_without_token_or_headers():
    for status in (401, 403):
        up = Upstream(lambda req, s=status: R(s, b'{"error":"UNAUTHORIZED"}'))
        app = forwarder(up)
        with _Capture() as cap:
            for _ in range(15):
                assert run(call(app, make_scope(headers=[("authorization", "Bearer " + "c" * 64),
                                                        ("mcp-session-id", "SESSIONSECRET")]), b"{}")).status == status
        assert len(cap.messages) == 1, cap.messages
        assert f"upstream status {status}" in cap.messages[0]
        low = cap.text.lower()
        assert TOKEN not in cap.text and "c" * 64 not in cap.text and "bearer" not in low
        assert "SESSIONSECRET" not in cap.text and "authorization" not in low


def test_upstream_200_and_other_statuses_write_no_log_line():
    for status in (200, 404, 500):
        up = Upstream(lambda req, s=status: R(s, b"x"))
        with _Capture() as cap:
            run(call(forwarder(up), make_scope(), b"{}"))
        assert cap.messages == [], (status, cap.messages)


def test_upstream_unavailable_502_is_logged_with_exception_class_name_only_and_rate_limited():
    async def scenario():
        async def handler(request):
            raise httpx.ConnectError("secret-detail http://127.0.0.1:18790/mcp Bearer " + TOKEN)
        app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(handler))
        for _ in range(10):
            assert (await call(app, make_scope(), b"{}")).status == 502
    with _Capture() as cap:
        run(scenario())
    assert len(cap.messages) == 1
    assert "UPSTREAM_UNAVAILABLE" in cap.messages[0] and "ConnectError" in cap.messages[0]
    assert "secret-detail" not in cap.text and TOKEN not in cap.text and "Bearer" not in cap.text


def test_upstream_timeout_504_is_logged(monkeypatch):
    monkeypatch.setattr(tp, "MAX_STREAM_SECONDS", 0.2)

    async def scenario():
        async def handler(request):
            await asyncio.sleep(3600)
        app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(handler))
        assert (await call(app, make_scope(), b"{}")).status == 504
    with _Capture() as cap:
        run(scenario())
    assert len(cap.messages) == 1 and "UPSTREAM_TIMEOUT" in cap.messages[0]
    assert TOKEN not in cap.text


def test_stream_abort_after_response_start_is_logged_for_error_and_lifetime(monkeypatch):
    async def drive(app):
        queue = [{"type": "http.request", "body": b"", "more_body": False}]

        async def receive():
            if queue:
                return queue.pop(0)
            await asyncio.sleep(3600)

        async def send(msg):
            pass

        with pytest.raises(RuntimeError):
            await app(make_scope(method="GET"), receive, send)

    with _Capture() as cap:
        run(drive(forwarder(_hang_upstream(HangingStream(then=httpx.ReadError("reset-detail"))))))
    assert len(cap.messages) == 1 and "stream aborted" in cap.messages[0] and "ReadError" in cap.messages[0]
    assert "reset-detail" not in cap.text

    monkeypatch.setattr(tp, "MAX_STREAM_SECONDS", 0.2)
    with _Capture() as cap:
        run(drive(forwarder(_hang_upstream(HangingStream()))))
    assert len(cap.messages) == 1 and "stream aborted" in cap.messages[0] and "lifetime" in cap.messages[0]


def test_refused_413_408_429_are_logged_as_refused_lines(monkeypatch):
    app = forwarder(Upstream())
    with _Capture() as cap:
        assert run(call(app, make_scope(), b"x" * (8 * 1024 * 1024 + 1))).status == 413
    assert len(cap.messages) == 1 and "refused BODY_TOO_LARGE" in cap.messages[0]

    monkeypatch.setattr(tp, "BODY_DEADLINE", 0.2)
    with _Capture() as cap:
        assert run(_stalled_call(forwarder(Upstream()), make_scope())).status == 408
    assert len(cap.messages) == 1 and "refused BODY_TIMEOUT" in cap.messages[0]

    monkeypatch.setattr(tp, "BODY_DEADLINE", 1.5)

    async def flood():
        app = forwarder(Upstream())
        stalled = [asyncio.create_task(_stalled_call(app, make_scope())) for _ in range(tp.MAX_READING)]
        await _wait_until(lambda: app._reading == tp.MAX_READING)
        extra = [await call(app, make_scope(), b"{}") for _ in range(5)]
        await asyncio.gather(*stalled)
        return extra
    with _Capture() as cap:
        extra = run(flood())
    assert [r.status for r in extra] == [429] * 5
    rl = [m for m in cap.messages if "refused RATE_LIMITED" in m]
    assert len(rl) == 1 and "upload cap" in rl[0]


def test_no_log_line_ever_contains_the_token_across_a_mixed_workload():
    async def scenario():
        calls = {"n": 0}

        async def handler(request):
            calls["n"] += 1
            if calls["n"] % 3 == 0:
                raise httpx.ConnectError("x")
            return R(401 if calls["n"] % 3 == 1 else 200, b"x")
        app = tp.Forwarder(TOKEN, upstream=UP, transport=httpx.MockTransport(handler))
        for i in range(9):
            await call(app, make_scope(headers=[("authorization", "Bearer " + TOKEN)]), b"{}")
            await call(app, make_scope(host="evil.example", headers=[("authorization", "Bearer " + TOKEN)]), b"{}")
            await call(app, make_scope(headers=[("origin", "http://evil.example")]), b"{}")
    with _Capture() as cap:
        run(scenario())
    assert cap.messages and TOKEN not in cap.text and "Bearer" not in cap.text


# ------------------------------------------------------------------ 19. Option B guidance added for pythonw / rollback
def test_doc_step1_delayed_proxy_task_and_one_minute_restart_interval():
    s = _step("1. Own lifecycle", "2. Readiness")
    assert "restart on failure with a 1-minute interval" in s
    assert "`Personal_DC_Ext_Proxy`" in s and "with a start delay of at least 60 seconds" in s
    assert "so the backend has created the token file first" in s
    assert "CLIENT_TOKEN_MISSING" in s and "the task retries" in s


def test_doc_step1_pythonw_log_files_state_dir_and_temp_startup_error_line():
    s = _step("1. Own lifecycle", "2. Readiness")
    assert "pythonw" in s and "no stdout/stderr" in s
    assert r"`run\tunnel-proxy.log`" in s and r"`run\server.log`" in s
    assert "`PDC_EXT_STATE_DIR` if set" in s and r"`%LOCALAPPDATA%\Personal_DC_Ext`" in s
    assert "the process refuses to start" in s
    assert r"%TEMP%\pdc_ext_tunnel_proxy_startup_error.txt" in s and "_server_" in s


def test_doc_step1_says_no_automatic_probe_is_shipped_and_names_the_manual_alternative():
    s = _step("1. Own lifecycle", "2. Readiness")
    assert "No automatic probe is shipped" in s
    assert "manual checks after every reboot and every restart" in s
    assert "PDC_EXT_PORT=18791 python scripts_v2/ext_mcp_client.py list" in s


def test_doc_step3_sidecar_record_with_hash_original_url_backup_folder_and_pid():
    s = _step("3. Cutover", "4. Rollback B:")
    assert "`personal-dc.yaml.bak-before-ext.json`" in s
    rec = s[s.index("`personal-dc.yaml.bak-before-ext.json`"):s.index("Change the `url`")]
    assert "SHA-256 of the original file" in rec
    assert "original `mcp.server_urls[0].url`" in rec and "http://127.0.0.1:18765/mcp" in rec
    assert "new backup folder name" in rec
    assert "PID, process creation time, executable path" in rec
    assert "the PID of its parent" in rec
    assert "supervisor's PowerShell running `scripts/start-autostart.ps1`" in rec
    assert "Get-CimInstance Win32_Process" in rec and "Other tunnel-client processes are not touched" in s


def test_doc_step3_bom_free_write_keeping_line_endings_then_read_back():
    s = _step("3. Cutover", "4. Rollback B:")
    assert "BOM-free, same line endings" in s
    assert "UTF8Encoding $false" in s
    assert s.index("BOM-free") < s.index("Read the destination back and confirm the new url")


def test_doc_step3_five_minute_rollback_trigger_includes_supervisor_fatal_and_malformed_yaml():
    s = _step("3. Cutover", "4. Rollback B:")
    assert "within 5 minutes" in s
    trig = s[s.index("If any pass criterion is not met within 5 minutes"):s.index("The forwarder rejects")]
    assert "the tunnel-client exits at start (a malformed yaml)" in trig
    assert "`supervisor_fatal`" in trig and "loops in its backoff" in trig
    assert "run Rollback B immediately" in trig


def test_doc_rollback_b_restores_only_the_url_when_the_file_changed_and_renames_the_backup_afterwards():
    s = _rollback_b_section()
    assert ("If the record's expected post-edit hash equals the current file hash, "
            "replace the file with the backup copy") in s
    assert ("if the current hash differs, or the cutover was interrupted so that the expected hash never appeared, "
            "change only the `url` back to the recorded original") in s
    assert s.index("replace the file with the backup") < s.index("change only the `url` back")
    assert "(and, for a whole-file restore, that the hash equals the recorded original)" in s
    ren = s[s.index("Afterwards rename"):]
    assert "rename `personal-dc.yaml.bak-before-ext` and its `.json` record with a timestamp" in ren
    assert "keep every `personal-dc.yaml.replace-backup-*` file as evidence" in ren
    assert 'the "refuse if it exists" guard' in ren
    assert s.index("Pass criteria") < s.index("Afterwards rename")


def test_doc_rollback_b_stops_only_the_recorded_tunnel_client_pid():
    s = _rollback_b_section()
    assert "Stop only the tunnel-client child" in s


# ------------------------------------------------------------------ 19b. GPT-PM round 3: atomic replace, record, verified stop, rollback B hash logic
def _step3():
    return _step("3. Cutover", "4. Rollback B:")


def test_doc_step3_atomic_replace_via_temp_file_validate_replace_read_back_record_in_order():
    s = _step3()
    assert "write the complete new text to a temporary file in the same directory" in s
    assert "BOM-free, same line endings" in s
    assert "a line-by-line comparison with the original shows exactly one changed line, the url" in s
    assert "equals `http://127.0.0.1:18791/mcp` and every other key equals the original's parsed value" in s
    assert ("`[IO.File]::Replace(temp, personal-dc.yaml, personal-dc.yaml.replace-backup-<UTC timestamp>)`"
            in s)
    assert "If anything fails before the replace, stop: nothing was changed" in s
    i_temp = s.index("write the complete new text to a temporary file")
    i_val = s.index("validate the temporary file")
    i_rehash = s.index("re-hash the destination and abort if it differs from the recorded original hash")
    i_exp = s.index("compute the SHA-256 of the VALIDATED temporary file")
    i_rec = s.index("now create the record described above")
    i_rep = s.index("[IO.File]::Replace(temp")
    i_after = s.index("After the replace hash the destination")
    i_sddl = s.index("with the value taken before")
    i_back = s.index("Read the destination back")
    assert i_temp < i_val < i_rehash < i_exp < i_rec < i_rep < i_after < i_sddl < i_back


def test_doc_step3_does_not_call_the_plain_write_atomic():
    s = _step3()
    assert "atomic" not in s
    assert s.index("WriteAllText(temp, text") < s.index("[IO.File]::Replace(temp")


def test_doc_step3_record_lists_every_identity_field_and_the_expected_post_edit_hash_and_backup_name():
    s = _step3()
    rec = s[s.index("`personal-dc.yaml.bak-before-ext.json`"):s.index("Change the `url`")]
    for needle in ("SHA-256 of the original file", "http://127.0.0.1:18765/mcp", "new backup folder name",
                   "PID, process creation time, executable path", "the PID of its parent",
                   "scripts/start-autostart.ps1"):
        assert needle in rec, needle
    assert "expected post-edit hash" in rec and "name of the cutover's replace-backup" in rec
    assert "written ONCE as a NEW file right before the replace" in s


def test_doc_step3_stops_tunnel_client_only_through_a_fresh_verified_identity_check():
    s = _step3()
    for needle in (
        "a fresh identity check made immediately before it",
        "creation time, executable path (`tunnel-client.exe`) and parent PID equal the record",
        "the parent's command line is the supervisor script",
        "stop the process object returned by that very check (not a PID typed earlier",
        "which Windows may have reused after a supervisor recycle",
        "refuse to stop anything, refresh the process inventory and the record",
    ):
        assert needle in s, needle
    assert s.index("[IO.File]::Replace(temp") < s.index("fresh identity check")


def test_doc_rollback_b_stop_uses_the_same_verified_identity_check():
    s = _rollback_b_section()
    assert "same fresh identity check as in step 3" in s
    assert "creation time, `tunnel-client.exe` path, parent PID, parent command line" in s
    assert "stop the object returned by the check" in s
    assert "refuse and refresh on any mismatch" in s


def test_doc_rollback_b_verifies_backup_hash_and_uses_the_same_temp_replace_procedure():
    s = _rollback_b_section()
    assert "Then verify the backup" in s
    assert "must equal the original hash in the record" in s
    assert "otherwise do not use it for a whole-file restore (restore only the url from the record" in s
    assert "same temporary-file procedure as the cutover" in s
    assert ("validate it with the named parser, re-hash the destination right before, "
            "then `[IO.File]::Replace(temp, personal-dc.yaml, <new backup name>)`, BOM-free, same line endings, "
            "temporary file deleted in a `finally`") in s
    assert "the record's expected post-edit hash equals the current file hash" in s
    assert s.index("Then verify the backup") < s.index("[IO.File]::Replace") < s.index("Then assert that the url")
    assert s.index("Then assert that the url") < s.index("Stop only the tunnel-client child") < s.index("Pass criteria")
    assert s.index("Pass criteria") < s.index("Afterwards rename")


# ------------------------------------------------------------------ 19c. sprint review of 05b6951: six procedure gaps fixed
def test_doc_step3_preconditions_step2_passed_and_supervisor_with_tunnel_client_child():
    s = _step3()
    pre = s[:s.index("Before: refuse to continue")]
    assert "Preconditions: step 2 passed" in pre
    assert "the supervisor is running with a tunnel-client child" in pre
    assert "scripts\\status-autostart.ps1" in pre
    assert "kill-on-close job of the supervisor" in pre
    assert "with no supervisor there is no child to stop and no cutover" in pre


def test_doc_selection_rule_is_defined_in_step3_and_reused_for_refresh_and_rollback_b():
    s = _step3()
    rule = s[s.index("Selection rule"):s.index("Change the `url`")]
    assert "used for the capture, for every refresh and in Rollback B" in rule
    assert "`tunnel-client.exe` process whose parent's command line contains `start-autostart.ps1`" in rule
    assert "whose own command line contains `--profile personal-dc`" in rule
    assert "exactly one process must match, otherwise stop and investigate" in rule
    assert s.index("Selection rule") < s.index("refresh the process inventory and the record under the selection rule")
    rb = _rollback_b_section()
    assert "re-capture the identity under the selection rule before the stop (never reuse the old PID)" in rb


def test_doc_step3_validation_names_parser_compares_every_key_and_doctor_is_only_a_post_check():
    s = _step3()
    assert "named parser (Python `yaml.safe_load`, or PowerShell `ConvertFrom-Yaml`)" in s
    assert "the parsed `mcp.server_urls[0].url` equals `http://127.0.0.1:18791/mcp`" in s
    assert "every other key equals the original's parsed value" in s
    assert "`tunnel-client doctor --profile personal-dc` reads the LIVE profile" in s
    assert "it can only be a post-check after the replace, never the gate" in s
    assert s.index("validate the temporary file") < s.index("tunnel-client doctor") < s.index("[IO.File]::Replace(temp")


def test_doc_step3_order_temp_validate_rehash_replace_readback_record_via_temp_and_finally_cleanup():
    s = _step3()
    order = [
        "write the complete new text to a temporary file",
        "validate the temporary file",
        "re-hash the destination",
        "compute the SHA-256 of the VALIDATED temporary file",
        "now create the record described above",
        "[IO.File]::Replace(temp",
        "After the replace hash the destination",
        "with the value taken before",
        "Read the destination back",
        "Delete the temporary file in a `finally` block on every path",
    ]
    idx = [s.index(x) for x in order]
    assert idx == sorted(idx), idx
    assert "abort if it differs from the recorded original hash (someone edited it meanwhile)" in s


def test_doc_step3_failure_before_replace_stops_and_failure_after_replace_runs_rollback_b():
    s = _step3()
    assert "If anything fails before the replace, stop: nothing was changed" in s
    assert "or the replace itself throws, stop" not in s
    after = s[s.index("If anything fails AFTER a successful replace"):s.index("Stop the tunnel-client only if")]
    assert "(hash check, ACL comparison, read-back)" in after
    assert "record update" not in s
    assert "treat it as a cutover failure and run Rollback B before leaving this step" in after
    assert "the next supervisor recycle" in after and "would otherwise cut over unattended" in after
    assert s.index("If anything fails before the replace") < s.index("If anything fails AFTER a successful replace")


def test_doc_step3_stop_rechecks_creation_time_on_get_process_and_states_the_residual_window():
    s = _step3()
    st = s[s.index("The stop goes through a fresh identity check"):s.index("Pass criteria")]
    assert "stop the process object returned by that very check" in st
    assert "check the creation time once more on `Get-Process -Id`" in st
    assert "Immediately before `Stop-Process -InputObject`" in st
    assert "a window of milliseconds remains (the check narrows it, it does not remove it)" in st
    assert "On any mismatch refuse to stop anything" in st
    assert st.index("fresh identity check") < st.index("Stop-Process -InputObject") < st.index("a window of milliseconds")


def test_doc_rollback_b_dead_supervisor_branch_restores_then_starts_through_the_task_and_has_pass_criteria():
    s = _rollback_b_section()
    br = s[s.index("If no supervisor is running"):s.index("Afterwards rename")]
    assert "(no tunnel-client child exists), there is nothing to stop" in br
    assert "restore the file, then start the supervisor through its scheduled task" in br
    assert "`Personal_DC_V2_Tunnel`" in br and "recovery task `Personal_DC_V2_Tunnel_Recovery`" in br
    assert "a NEW tunnel-client PID" in br and "`tunnel_ready`" in br
    assert "production-only tool (an H3/AEVE tool)" in br
    assert s.index("Then assert that the url") < s.index("If no supervisor is running")


def test_doc_rollback_b_url_only_also_when_record_lacks_post_edit_hash_and_backup_hash_is_checked_first():
    s = _rollback_b_section()
    assert "or the cutover was interrupted so that the expected hash never appeared" in s
    assert "otherwise do not use it for a whole-file restore (restore only the url from the record" in s
    assert s.index("must equal the original hash in the record") < s.index("replace the file with the backup")
    assert s.index("re-capture the identity under the selection rule") < s.index("Stop only the tunnel-client child")


def test_review_packet_item_18_says_the_six_findings_were_fixed_in_the_procedure():
    doc = _doc_norm("08_REVIEW_PACKET.md")
    row = doc[doc.index("| 18 |"):]
    row = row[:row.index(" | 19 |")] if " | 19 |" in row else row
    assert "Fixed in the procedure" in row
    assert "0 BLOCKER / 0 MAJOR / 6 MINOR" in row
    for needle in ("names a parser", "`tunnel-client doctor` reads the live profile",
                   "a failure after a successful replace triggers Rollback B",
                   "re-hashed right before the replace", "removed in a finally block",
                   "selection rule", "`--profile personal-dc`", "exactly one match",
                   "checked again right before `Stop-Process`", "residual millisecond window",
                   "a branch for a dead supervisor"):
        assert needle in row, needle


def test_review_packet_item_17_says_b_and_f_were_promoted_and_fixed_and_others_stay_backlog():
    doc = _doc_norm("08_REVIEW_PACKET.md")
    row = doc[doc.index("| 17 |"):]
    row = row[:row.index(" | 18 |")] if " | 18 |" in row else row
    assert "GPT-PM round 3 promoted (b) and (f) to MAJOR and they are FIXED" in row
    assert "(a), (c), (d), (e) stay backlog" in row
    assert (row.index("(a) pdc_ext/server.py") < row.index("(c) the %TEMP%")
            < row.index("(d) RotatingFileHandler") < row.index("(e) the per-kind throttle"))
    assert "post-edit hash recorded" in row and "`[IO.File]::Replace`" in row
    assert "backup hash verified before use" in row
    assert "fresh identity check" in row


# ------------------------------------------------------------------ 19d. GPT-PM round 4 (PM-S2-05-R4-01): replace-backup, expected hash first, inspect after a throw
def test_doc_step3_replace_uses_a_replacement_time_backup_never_null_and_names_error_1176():
    s = _step3()
    call = s[s.index("[IO.File]::Replace(temp"):]
    call = call[:call.index(")") + 1]
    assert "personal-dc.yaml.replace-backup-<UTC timestamp>" in call
    assert "$null" not in call
    assert "$null, " not in s and "personal-dc.yaml, $null" not in s
    assert "The backup argument is NOT `$null`" in s
    assert "ERROR_UNABLE_TO_MOVE_REPLACEMENT (1176)" in s
    assert "leave the destination missing" in s
    assert "(refuse if it exists; never reuse a name, never overwrite or delete a replace-backup" in s


def test_doc_step3_expected_hash_is_of_the_validated_temp_file_recorded_before_the_replace_and_checked_after():
    s = _step3()
    assert "compute the SHA-256 of the VALIDATED temporary file" in s
    assert "(the expected post-edit hash; it comes from the temporary file, never from the live file)" in s
    i_val = s.index("validate the temporary file")
    i_exp = s.index("now create the record described above")
    i_rep = s.index("[IO.File]::Replace(temp")
    i_after = s.index("After the replace hash the destination")
    assert i_val < s.index("VALIDATED temporary file") < i_exp < i_rep < i_after
    assert "with every field" in s[i_exp:i_rep]
    after = s[i_after:s.index("Read the destination back")]
    assert "it must equal the expected hash" in after
    assert "otherwise someone changed the file in between and this is a cutover failure" in after
    assert "add the post-edit SHA-256 to the record" not in s


def test_doc_step3_after_a_throwing_replace_inspects_the_real_destination_in_three_cases():
    s = _step3()
    assert "If the replace throws, do NOT assume that nothing changed; inspect the real destination" in s
    i0 = s.index("do NOT assume that nothing changed")
    c1 = s.index("(i) it exists and its hash equals the recorded original: unchanged, delete the temporary file; the step ends, no cutover", i0)
    c2 = s.index("(ii) it is missing: recover it first", c1)
    c3 = s.index("(iii) it exists with any other hash: treat it as a cutover failure and run Rollback B", c2)
    assert c1 < c2 < c3
    case2 = s[c2:c3]
    assert case2.index("the newest `personal-dc.yaml.replace-backup-*`") < case2.index("`personal-dc.yaml.bak-before-ext`")
    assert "use the first whose SHA-256 equals the recorded original" in case2
    assert "copy it to a temporary file in the same directory, then move it into place" in case2
    assert "confirm that the destination hash equals the recorded original before anything else happens" in case2
    assert "If anything fails before the replace, stop: nothing was changed" in s
    assert s.index("If anything fails before the replace") < i0 < s.index("If anything fails AFTER a successful replace")


def test_doc_rollback_b_first_checks_the_file_exists_and_recovers_before_anything_else():
    s = _rollback_b_section()
    assert s.startswith("4. Rollback B: first check that `personal-dc.yaml` exists")
    assert "if it is missing, recover it before anything else" in s
    assert "with the recovery rule of step 3 (ii)" in s
    assert s.index("first check that `personal-dc.yaml` exists") < s.index("Then verify the backup") < s.index("[IO.File]::Replace")


def test_doc_rollback_b_failed_restore_never_stops_or_restarts_tunnel_client_or_starts_supervisor():
    s = _rollback_b_section()
    assert ("If the restore, the url assertion or the hash verification fails or cannot be completed, "
            "do NOT stop or restart the tunnel-client and do not start the supervisor") in s
    assert "repeat the restore and escalate to the owner" in s
    assert "stop the tunnel-client only after the restore is verified" in s
    i_guard = s.index("do NOT stop or restart the tunnel-client")
    assert (s.index("Then assert that the url") < i_guard < s.index("Stop only the tunnel-client child")
            < s.index("Pass criteria") < s.index("Afterwards rename"))
    assert i_guard < s.index("start the supervisor through its scheduled task")


def test_review_packet_item_20_records_r4_01_as_fixed_and_item_19_keeps_a_and_c_as_backlog():
    doc = _doc_norm("08_REVIEW_PACKET.md")
    row = doc[doc.index("| 20 |"):]
    assert "PM-S2-05-R4-01" in row and "Fixed in the procedure" in row
    for needle in ("ERROR_UNABLE_TO_MOVE_REPLACEMENT", "personal-dc.yaml.replace-backup", "not `$null`",
                   "recorded BEFORE the replace", "Rollback B first checks that the file exists",
                   "neither stopped nor restarted"):
        assert needle in row, needle
    assert "item 19(a), (c)" in row and "stay MINOR backlog" in row
    r19 = doc[doc.index("| 19 |"):doc.index("| 20 |")]
    assert "Open (backlog" in r19 and "(a) Rollback B says" in r19 and "(c) after a cutover aborted" in r19


# ------------------------------------------------------------------ 19e. sprint review: unique replace-backup, new-file record, gate, recovery, SDDL
def test_doc_step3_every_replace_uses_a_new_unique_utc_backup_name_never_reused_or_deleted():
    s = _step3()
    assert "Every `[IO.File]::Replace` in this procedure uses a NEW unique replacement-time backup name" in s
    assert "`personal-dc.yaml.replace-backup-<UTC yyyyMMddTHHmmssZ>`" in s
    seg = s[s.index("Every `[IO.File]::Replace`"):s.index("The backup argument is NOT `$null`")]
    assert "refuse if it exists" in seg
    assert "never reuse a name, never overwrite or delete a replace-backup" in seg
    assert "the good copy of the original always survives" in seg
    tail = s[s.index("The backup argument is NOT `$null`"):s.index("Replace the destination with")]
    assert "ERROR_UNABLE_TO_MOVE_REPLACEMENT (1176)" in tail and "leave the destination missing" in tail
    # no fixed (non-unique) backup name is left anywhere in step 3
    assert "personal-dc.yaml.replace-backup`" not in s and "personal-dc.yaml.replace-backup)" not in s


def test_doc_rollback_b_uses_its_own_new_backup_name_and_keeps_every_replace_backup():
    s = _rollback_b_section()
    assert "with a NEW unique backup name of its own" in s
    assert "`personal-dc.yaml.replace-backup-<UTC timestamp>`; refuse if it exists; never touch the name the cutover used" in s
    assert "`[IO.File]::Replace(temp, personal-dc.yaml, <new backup name>)`" in s
    assert "$null" not in s
    assert "never delete or overwrite any replace-backup" in s
    ren = s[s.index("Afterwards rename"):]
    assert "keep every `personal-dc.yaml.replace-backup-*` file as evidence" in ren
    only = ren[:ren.index("keep every")]
    assert "replace-backup" not in only  # only bak-before-ext and its .json record are renamed
    assert "`personal-dc.yaml.bak-before-ext` and its `.json` record" in only


def test_doc_step3_record_is_a_new_file_written_once_before_the_replace_never_updated():
    s = _step3()
    rec = s[s.index("prepare a record"):s.index("Selection rule")]
    assert "written ONCE as a NEW file right before the replace" in rec
    assert "refuse if it exists; it is never replaced or updated, so no replace can lose it" in rec
    assert "the expected post-edit hash and the name of the cutover's replace-backup" in rec
    assert "record update" not in s
    assert s.index("now create the record described above") < s.index("[IO.File]::Replace(temp")


def test_doc_step3_stop_is_gated_on_destination_expected_hash_and_read_back():
    s = _step3()
    gate = ("Stop the tunnel-client only if the destination exists, its hash equals the expected hash "
            "and the read-back is confirmed; otherwise do not stop anything.")
    assert gate in s
    assert s.index("Read the destination back") < s.index(gate) < s.index("The stop goes through a fresh identity check")
    assert s.index("If anything fails AFTER a successful replace") < s.index(gate)


def test_doc_step3_missing_destination_recovery_order_escalation_status_check_and_end_of_step():
    s = _step3()
    c1 = s.index("(i) it exists")
    c2 = s.index("(ii) it is missing: recover it first")
    c3 = s.index("(iii) it exists with any other hash")
    case2 = s[c2:c3]
    assert case2.index("the newest `personal-dc.yaml.replace-backup-*`") < case2.index("`personal-dc.yaml.bak-before-ext`")
    assert "whose SHA-256 equals the recorded original" in case2
    assert "If no candidate verifies, escalate to the owner and do not stop or restart anything" in case2
    assert "run `scripts\\status-autostart.ps1` and look for `supervisor_fatal`" in case2
    assert case2.index("supervisor_fatal") < case2.index("`Personal_DC_V2_Tunnel_Recovery`")
    assert "if the supervisor gave up and the file is verified, start it through the recovery task" in case2
    assert case2.rstrip().endswith("the step ends, no cutover;")
    assert "the step ends, no cutover" in s[c1:c2]
    assert s[c3:].startswith("(iii) it exists with any other hash: treat it as a cutover failure and run Rollback B")


def test_doc_step3_compares_sddl_before_and_after_the_replace_and_a_difference_is_a_cutover_failure():
    s = _step3()
    assert s.count("(Get-Acl personal-dc.yaml).Sddl") == 2
    i_before = s.index("compare `(Get-Acl personal-dc.yaml).Sddl` for later")
    i_rep = s.index("[IO.File]::Replace(temp")
    i_after = s.index("Compare `(Get-Acl personal-dc.yaml).Sddl` with the value taken before")
    assert i_before < i_rep < i_after < s.index("Read the destination back")
    seg = s[i_after:s.index("Read the destination back")]
    assert "a difference is a cutover failure" in seg
    assert "(hash check, ACL comparison, read-back)" in s


def test_doc_rollback_b_dead_supervisor_branch_requires_ready_running_or_queued_task():
    s = _rollback_b_section()
    br = s[s.index("If no supervisor is running"):s.index("Afterwards rename")]
    assert "the task must be Ready, Running or Queued, a Disabled task has to be enabled by the owner first" in br
    assert br.index("Personal_DC_V2_Tunnel_Recovery") < br.index("Disabled task")


def test_review_packet_item_21_says_fixed_names_unique_backup_and_new_file_record_and_19a_wording():
    doc = _doc_norm("08_REVIEW_PACKET.md")
    row = doc[doc.index("| 21 |"):]
    assert row.startswith("| 21 | Fixed in the procedure")
    for needle in ("`personal-dc.yaml.replace-backup-<UTC timestamp>`",
                   "the record is a NEW file written once",
                   'no record replace, no later "record update"',
                   "a gate before the stop",
                   "`supervisor_fatal`", "the SDDL is compared before and after the replace",
                   "a Disabled task has to be enabled first",
                   'item 19(a) wording corrected ("stopped or was about to stop")'):
        assert needle in row, needle
    assert "stopped or was about to stop" in _rollback_b_section()


# ------------------------------------------------------------------ 20. real pythonw processes (isolated tmp state, ephemeral port)
def _pythonw():
    import os
    import sys
    from pathlib import Path
    exe = Path(sys.executable).with_name("pythonw.exe")
    return exe if os.name == "nt" and exe.is_file() else None


needs_pythonw = pytest.mark.skipif(_pythonw() is None, reason="pythonw.exe not found next to sys.executable")


def _pyw_env(state_dir, **extra):
    import os
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("PDC_EXT_", "PDC_V2_")) and k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")}
    env["PDC_EXT_STATE_DIR"] = str(state_dir)
    env.update({k: str(v) for k, v in extra.items()})
    return env


def _spawn_pyw(module, env):
    import subprocess
    from pathlib import Path
    repo = Path(__file__).resolve().parents[1]
    return subprocess.Popen([str(_pythonw()), "-m", module], cwd=str(repo), env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _kill(proc):
    import subprocess
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)


def _wait_listening(port, proc, limit=15.0):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if proc.poll() is not None:
            return False
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


@needs_pythonw
def test_pythonw_tunnel_proxy_starts_serves_healthz_and_writes_its_log(tmp_path):
    import json as _json
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "client-token.dpapi").write_bytes(dpapi_protect(TOKEN.encode("ascii")))
    port = _free_port()
    assert port not in tp.FORBIDDEN_PORTS and port != 18791
    proc = _spawn_pyw("pdc_ext.tunnel_proxy", _pyw_env(tmp_path, PDC_EXT_PROXY_PORT=port))
    try:
        assert _wait_listening(port, proc), f"pythonw proxy did not listen (exit={proc.poll()})"
        r = httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=5, trust_env=False)
        assert r.status_code == 200 and _json.loads(r.content) == {"ok": True, "proxy": True}
        assert TOKEN not in r.text
    finally:
        _kill(proc)
    log = tmp_path / "run" / "tunnel-proxy.log"
    assert log.is_file()
    text = log.read_text(encoding="utf-8")
    assert "forwarder starting" in text and TOKEN not in text


@needs_pythonw
def test_pythonw_tunnel_proxy_with_forbidden_port_exits_nonzero_without_listening_and_logs_refused(tmp_path):
    import subprocess
    proc = _spawn_pyw("pdc_ext.tunnel_proxy", _pyw_env(tmp_path, PDC_EXT_PROXY_PORT=18765))
    try:
        t0 = time.monotonic()
        try:
            code = proc.wait(15)
        except subprocess.TimeoutExpired:
            pytest.fail("forbidden-port start did not exit")
        assert time.monotonic() - t0 < 15 and code != 0
    finally:
        _kill(proc)
    text = (tmp_path / "run" / "tunnel-proxy.log").read_text(encoding="utf-8")
    assert "REFUSED: port 18765" in text


@needs_pythonw
def test_pythonw_tunnel_proxy_without_token_file_refuses_with_logged_reason(tmp_path):
    import subprocess
    proc = _spawn_pyw("pdc_ext.tunnel_proxy", _pyw_env(tmp_path, PDC_EXT_PROXY_PORT=_free_port()))
    try:
        assert proc.wait(15) != 0
    except subprocess.TimeoutExpired:
        pytest.fail("start without token did not exit")
    finally:
        _kill(proc)
    assert "CLIENT_TOKEN_MISSING" in (tmp_path / "run" / "tunnel-proxy.log").read_text(encoding="utf-8")


@needs_pythonw
def test_pythonw_server_in_tmp_state_does_not_crash_at_start_with_stream_errors(tmp_path):
    """pythonw -m pdc_ext.server with a tmp state dir and an ephemeral port. It may start or may refuse; what it
    must not do is die from AttributeError/ValueError on the missing std streams. The file log is created before
    any other work, so its presence proves the stream/log setup ran."""
    import subprocess
    port = _free_port()
    assert port not in (18765, 18790, 18791, 18080)
    proc = _spawn_pyw("pdc_ext.server", _pyw_env(tmp_path, PDC_EXT_PORT=port))
    try:
        listening = _wait_listening(port, proc, 20.0)
        if not listening:
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                pass
        log = tmp_path / "run" / "server.log"
        assert log.is_file(), "stream/log setup did not run (process died before main set up the log)"
        text = log.read_text(encoding="utf-8")
        assert "AttributeError" not in text and "ValueError" not in text, text[:500]
        if listening:
            assert proc.poll() is None
    finally:
        _kill(proc)


def test_uvicorn_run_kwargs_from_main_keep_the_file_handler_so_uvicorn_errors_reach_the_log(monkeypatch, state):
    """uvicorn.run builds uvicorn.Config(**kwargs); with its default log_config it dictConfig()s the uvicorn
    loggers, which REMOVES the file handler setup_logging attached (uvicorn errors then vanish under pythonw)."""
    import logging
    import uvicorn
    seen = []

    def fake_run(app, **kwargs):
        uvicorn.Config(app, **kwargs)  # what uvicorn.run does first; configures logging
        seen.append(kwargs)
    monkeypatch.setattr(uvicorn, "run", fake_run)
    (state / "secrets" / "client-token.dpapi").write_bytes(dpapi_protect(TOKEN.encode("ascii")))
    monkeypatch.setattr(tp, "PROXY_PORT", _free_port())
    tp.main()
    assert seen
    logging.getLogger("uvicorn.error").error("uvicorn-error-line-xyz")
    _flush_all_proxy_handlers()
    text = tp.log_path().read_text(encoding="utf-8")
    assert text.count("uvicorn-error-line-xyz") == 1, text  # present (handler kept) and not duplicated (propagation)
