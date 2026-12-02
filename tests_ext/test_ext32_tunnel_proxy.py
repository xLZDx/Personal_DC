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


# ------------------------------------------------------------------ ASGI driver
def make_scope(path="/mcp", method="POST", headers=None, client=("127.0.0.1", 5000)):
    return {"type": "http", "path": path, "method": method, "client": client,
            "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or [])]}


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
    run(call(forwarder(up), make_scope(headers=[(hdr, "Bearer attacker"), (hdr, "Basic zzz")]), b"{}"))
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
            ("cookie", "sid=1"), ("x-forwarded-for", "9.9.9.9"), ("origin", "http://evil"),
            ("host", "evil.example"), ("x-pdc-owner", "yes"), ("x-pdc-anything", "1"), ("user-agent", "curl")]
    run(call(forwarder(up), make_scope(headers=sent), b"{}"))
    h = up.requests[0].headers
    assert h["accept"] == "text/event-stream"
    assert h["content-type"] == "application/json"
    assert h["mcp-protocol-version"] == "2025-06-18"
    assert h["mcp-session-id"] == "sess-1"
    assert h["last-event-id"] == "7"
    for bad in ("cookie", "x-forwarded-for", "origin", "x-pdc-owner", "x-pdc-anything"):
        assert bad not in h, bad
    assert h["host"] == "127.0.0.1:18790"  # the upstream's own host, never the caller's
    assert "evil" not in str(h)
    assert h.get("user-agent") != "curl"  # httpx's own UA may exist; the caller's must not pass
    assert "9.9.9.9" not in str(h) and "sid=1" not in str(h)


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
                    "content-type": "application/json", "authorization": "Bearer attacker", "cookie": "k=v"})
                assert r.status_code == 200 and r.json() == {"got": 17}
                assert "x-pdc-leak" not in r.headers
                assert TOKEN not in r.text and TOKEN not in str(r.headers)
                seen = EchoUpstream.seen[-1]
                assert seen[2]["authorization"] == f"Bearer {TOKEN}"
                assert "cookie" not in seen[2]
                assert seen[3] == b'{"jsonrpc":"2.0"}'

                with c.stream("GET", f"{base}/mcp", headers={"accept": "text/event-stream"}) as s:
                    assert s.status_code == 200
                    assert s.headers["mcp-session-id"] == "s1"
                    assert "set-cookie" not in s.headers
                    assert "".join(s.iter_text()) == "data: 0\n\ndata: 1\n\ndata: 2\n\n"

                h = c.get(f"{base}/healthz")
                assert h.json() == {"ok": True, "proxy": True}
                assert c.get(f"{base}/other").status_code == 404
                assert c.put(f"{base}/mcp", content=b"x").status_code == 405


def test_real_sockets_wrong_proxy_token_yields_upstream_401_passthrough():
    EchoUpstream.seen = []
    with ServerThread(EchoUpstream()) as up:
        fwd = tp.Forwarder("cd" * 32, upstream=f"http://127.0.0.1:{up.port}/mcp")
        with ServerThread(fwd) as px:
            r = httpx.post(f"http://127.0.0.1:{px.port}/mcp", content=b"{}", timeout=10,
                           headers={"authorization": f"Bearer {TOKEN}"})  # caller's "right" token must not help
            assert r.status_code == 401
            assert r.json() == {"error": "UNAUTHORIZED"}


def test_real_sockets_unreachable_upstream_is_502():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]  # closed again: nothing listens
    fwd = tp.Forwarder(TOKEN, upstream=f"http://127.0.0.1:{dead}/mcp")
    with ServerThread(fwd) as px:
        r = httpx.post(f"http://127.0.0.1:{px.port}/mcp", content=b"{}", timeout=10)
        assert r.status_code == 502
        assert r.json() == {"error": "UPSTREAM_UNAVAILABLE"}


def test_real_sockets_oversize_body_is_413_and_upstream_untouched():
    EchoUpstream.seen = []
    with ServerThread(EchoUpstream()) as up:
        fwd = tp.Forwarder(TOKEN, upstream=f"http://127.0.0.1:{up.port}/mcp")
        with ServerThread(fwd) as px:
            r = httpx.post(f"http://127.0.0.1:{px.port}/mcp", content=b"z" * (8 * 1024 * 1024 + 10), timeout=30)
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
