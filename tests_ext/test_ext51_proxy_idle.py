"""EXT-PROXY-01: ``pdc_ext.tunnel_proxy.Forwarder`` across idle gaps and backend connection drops.

Contract: calls separated by idle gaps around the backend keep-alive timeout succeed; the forwarder never
retries or resends a request; a backend failure is reported as 502 UPSTREAM_UNAVAILABLE. Timeouts are scaled
to 0.2 s. Only ephemeral loopback ports and a dummy token are used.
"""
from __future__ import annotations

import asyncio
import json
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from pdc_ext import tunnel_proxy as tp

TOKEN = "ab" * 32  # dummy value
HOST = "127.0.0.1:18791"  # Host header the forwarder accepts by default; no socket uses this port
KEEP_ALIVE = 0.2
GAPS = [0.05, 0.15, 0.18, 0.19, 0.2, 0.21, 0.22, 0.25, 0.4]
UNAVAILABLE = {"error": "UPSTREAM_UNAVAILABLE"}


class ServerThread:
    def __init__(self, app, **config):
        import uvicorn
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.server = uvicorn.Server(uvicorn.Config(app, log_level="error", proxy_headers=False, **config))
        self.thread = threading.Thread(target=lambda: self.server.run(sockets=[self.sock]), daemon=True)

    def __enter__(self):
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            assert time.monotonic() < deadline, "server did not start"
            time.sleep(0.01)
        return self

    def __exit__(self, *exc):
        self.server.should_exit = True
        self.thread.join(10)
        self.sock.close()


class RawBackend:
    """HTTP/1.1 backend over plain sockets that records every request it fully receives.

    ``plan(index_on_connection, idle_seconds)`` decides what happens to a received request: "ok" (200, keep the
    connection), "fin" / "rst" (drop without a response), "partial" (half a status line, then drop) or an int
    status code.
    """

    def __init__(self, plan):
        self.plan = plan
        self.received: list[tuple[int, str, bytes, str]] = []  # (connection, method, body, authorization)
        self.connections = 0
        self._open: list[socket.socket] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]

    def __enter__(self):
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def __exit__(self, *exc):
        for s in [self.sock, *self._open]:
            try:
                s.close()
            except OSError:
                pass

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            self._open.append(conn)
            threading.Thread(target=self._serve, args=(conn, self.connections), daemon=True).start()

    def _serve(self, conn, number):
        buf, index, last = b"", 0, None
        try:
            while True:
                while b"\r\n\r\n" not in buf:
                    data = conn.recv(65536)
                    if not data:
                        return conn.close()
                    buf += data
                arrived = time.monotonic()
                head, buf = buf.split(b"\r\n\r\n", 1)
                lines = head.decode("latin-1").split("\r\n")
                headers = {k.strip().lower(): v.strip() for k, v in (x.split(":", 1) for x in lines[1:])}
                length = int(headers.get("content-length", "0"))
                while len(buf) < length:
                    data = conn.recv(65536)
                    if not data:
                        return conn.close()
                    buf += data
                body, buf = buf[:length], buf[length:]
                self.received.append((number, lines[0].split()[0], body, headers.get("authorization", "")))
                action = self.plan(index, 0.0 if last is None else arrived - last)
                index += 1
                if action == "rst":
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("HH", 1, 0))
                    return conn.close()
                if action in ("fin", "partial"):
                    if action == "partial":
                        conn.sendall(b"HTTP/1.1 2")
                    conn.shutdown(socket.SHUT_RDWR)
                    return conn.close()
                status = 200 if action == "ok" else action
                conn.sendall(b"HTTP/1.1 %d X\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}" % status)
                last = time.monotonic()
        except OSError:
            return


def proxy_for(port: int) -> ServerThread:
    return ServerThread(tp.Forwarder(TOKEN, upstream=f"http://127.0.0.1:{port}/mcp"))


def send(client: httpx.Client, proxy: ServerThread, method="POST", body=b"{}") -> httpx.Response:
    return client.request(method, f"http://127.0.0.1:{proxy.port}/mcp", content=body or None,
                          headers={"host": HOST, "content-type": "application/json"})


def client() -> httpx.Client:
    return httpx.Client(timeout=10, trust_env=False)


def settle():
    time.sleep(0.5)  # any delayed resend would have reached the loopback backend by now


# ---------------------------------------------------------------- idle gaps
def test_calls_across_gaps_around_a_short_keep_alive_succeed_once_each():
    seen: list[bytes] = []

    async def backend(scope, receive, send_):
        if scope["type"] != "http":
            return
        body = b""
        while True:
            msg = await receive()
            body += msg.get("body", b"")
            if not msg.get("more_body"):
                break
        seen.append(body)
        await send_({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
        await send_({"type": "http.response.body", "body": b"ok"})

    sent = []
    with ServerThread(backend, timeout_keep_alive=KEEP_ALIVE, lifespan="off") as up, proxy_for(up.port) as px, \
            client() as c:
        for n, gap in enumerate(GAPS * 3):
            time.sleep(gap)
            body = b'{"n":%d}' % n
            r = send(c, px, body=body)
            assert (r.status_code, r.content) == (200, b"ok"), (n, gap, r.text)
            sent.append(body)
        settle()
    assert seen == sent


def closes_connection_idle_past_keep_alive(index, idle):
    """The close crossing the request: a reused connection that was idle for the timeout is dropped on arrival."""
    return "fin" if index > 0 and idle >= KEEP_ALIVE else "ok"


@pytest.mark.parametrize("method", ["POST", "GET", "DELETE"])
def test_request_after_the_keep_alive_gap_is_not_lost_to_a_closing_connection(method):
    with RawBackend(closes_connection_idle_past_keep_alive) as up, proxy_for(up.port) as px, client() as c:
        statuses = []
        for gap in (0.0, 0.3, 0.3, 0.0, 0.3):
            time.sleep(gap)
            statuses.append(send(c, px, method, b"{}" if method == "POST" else b"").status_code)
        settle()
        assert statuses == [200] * 5
        assert [m for _, m, _, _ in up.received] == [method] * 5
        assert {a for _, _, _, a in up.received} == {f"Bearer {TOKEN}"}


def test_concurrent_calls_before_and_after_a_gap_each_arrive_exactly_once():
    with RawBackend(closes_connection_idle_past_keep_alive) as up, proxy_for(up.port) as px, client() as c:
        sent = []
        with ThreadPoolExecutor(8) as pool:
            for wave in range(3):
                bodies = [b'{"id":"%d-%d"}' % (wave, i) for i in range(8)]
                assert [r.status_code for r in pool.map(lambda b: send(c, px, body=b), bodies)] == [200] * 8
                sent += bodies
                time.sleep(0.3)
        settle()
        assert sorted(b for _, _, b, _ in up.received) == sorted(sent)


# ---------------------------------------------------------------- failures: one attempt, 502
@pytest.mark.parametrize("action", ["fin", "rst", "partial"])
@pytest.mark.parametrize("method", ["POST", "GET", "DELETE"])
def test_backend_dropping_a_received_request_gives_502_and_exactly_one_attempt(action, method):
    with RawBackend(lambda i, idle: action) as up, proxy_for(up.port) as px, client() as c:
        body = b'{"once":1}' if method == "POST" else b""
        r = send(c, px, method, body)
        settle()
        assert (r.status_code, r.json()) == (502, UNAVAILABLE)
        assert TOKEN not in r.text and TOKEN not in str(r.headers)
        assert [(m, b) for _, m, b, _ in up.received] == [(method, body)]
        assert up.connections == 1


@pytest.mark.parametrize("action", ["fin", "rst"])
def test_drop_after_an_earlier_success_is_not_resent(action):
    plan = iter(["ok", action, "ok"])
    with RawBackend(lambda i, idle: next(plan)) as up, proxy_for(up.port) as px, client() as c:
        first = send(c, px, body=b"1")
        time.sleep(0.3)
        second = send(c, px, body=b"2")
        settle()
        assert [b for _, _, b, _ in up.received] == [b"1", b"2"]
        third = send(c, px, body=b"3")
        settle()
        assert (first.status_code, second.status_code, third.status_code) == (200, 502, 200)
        assert second.json() == UNAVAILABLE
        assert [b for _, _, b, _ in up.received] == [b"1", b"2", b"3"]


def test_repeated_drops_never_resend_and_never_exhaust_the_request_slots():
    state = {"action": "fin"}
    with RawBackend(lambda i, idle: state["action"]) as up, proxy_for(up.port) as px, client() as c:
        bodies = [b"%d" % n for n in range(20)]  # more than the 16 active slots
        assert [send(c, px, body=b).status_code for b in bodies] == [502] * 20
        state["action"] = "ok"
        assert send(c, px, body=b"after").status_code == 200
        settle()
        assert [b for _, _, b, _ in up.received] == bodies + [b"after"]


@pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 504])
def test_backend_error_status_is_relayed_without_a_retry(status):
    with RawBackend(lambda i, idle: status) as up, proxy_for(up.port) as px, client() as c:
        r = send(c, px)
        settle()
        assert (r.status_code, r.content) == (status, b"{}")
        assert len(up.received) == 1


def test_nothing_listening_is_502():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    with proxy_for(dead) as px, client() as c:
        r = send(c, px)
    assert (r.status_code, json.loads(r.content)) == (502, UNAVAILABLE)
