"""Loopback forwarder that lets the tunnel client reach the authenticated extension backend.

    python -m pdc_ext.tunnel_proxy      # 127.0.0.1:18791 (PDC_EXT_PROXY_PORT) -> 127.0.0.1:18790/mcp

Why it exists: tunnel-client (v0.0.16) cannot add an ``Authorization`` header to the requests it forwards,
and the extension backend refuses every ``/mcp`` request without ``Bearer <token>``. This process reads the
backend token from its DPAPI file (it never creates, prints or logs it) and adds it to each forwarded request.
It adds no authority of its own: the backend still applies the module switches, grants and approvals.

Trust boundary (stated, not hidden): any local process can call this port without a token, exactly like the
production forwarder on 18765. Remote callers can only arrive through the tunnel. It forwards ``/mcp`` only,
with the methods and headers MCP streamable HTTP needs, a body cap and a concurrency cap.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import sys
import threading
import time

from . import runlog
from typing import Any

import httpx

import pdc_ext
from pdc_ext import DEFAULT_PORT, PRODUCTION_PORT, state_root

from dc_v2.winops.common import dpapi_unprotect

PROXY_PORT = int(os.environ.get("PDC_EXT_PROXY_PORT", "18791"))
UPSTREAM = f"http://127.0.0.1:{DEFAULT_PORT}/mcp"
FORBIDDEN_PORTS = {PRODUCTION_PORT, 18080, 18082, 18766, DEFAULT_PORT}
METHODS = {"POST", "GET", "DELETE"}
MAX_BODY = 8 * 1024 * 1024
MAX_ACTIVE = 16
PASS_REQUEST = (b"accept", b"content-type", b"mcp-protocol-version", b"mcp-session-id", b"last-event-id")
PASS_RESPONSE = {b"content-type", b"cache-control", b"mcp-session-id"}
MAX_READING = 64          # requests whose body is still being uploaded
BODY_DEADLINE = 60.0      # seconds allowed for the whole request body
MAX_STREAM_SECONDS = 900.0  # overall lifetime of one upstream exchange
UNIQUE_HEADERS = (b"host", b"origin", b"authorization", b"content-length", b"content-type")
LOG = logging.getLogger("pdc_ext.tunnel_proxy")


def _env_list(name: str) -> set[str]:
    return {v.strip().lower() for v in os.environ.get(name, "").split(",") if v.strip()}


def default_hosts(port: int = PROXY_PORT) -> set[str]:
    return {f"127.0.0.1:{port}", f"localhost:{port}", "127.0.0.1", "localhost"}


class ProxyError(RuntimeError):
    pass


def read_token() -> str:
    path = state_root() / "secrets" / "client-token.dpapi"
    if not path.is_file():
        raise ProxyError("CLIENT_TOKEN_MISSING: start pdc_ext.server once so it creates the token")
    token = dpapi_unprotect(path.read_bytes()).decode("ascii")
    if len(token) != 64 or any(c not in "0123456789abcdef" for c in token):
        raise ProxyError("CLIENT_TOKEN_INVALID")
    return token


class Forwarder:
    def __init__(self, token: str, upstream: str = UPSTREAM, transport: Any = None,
                 allowed_hosts: set[str] | None = None, allowed_origins: set[str] | None = None) -> None:
        self._auth = f"Bearer {token}".encode("ascii")
        self._upstream = upstream
        # trust_env=False: never route the injected credential through HTTP(S)_PROXY / ALL_PROXY / NO_PROXY.
        # No idle connection reuse: the backend closes idle connections after 5 s, the same as httpx's default pool
        # expiry, and a request written to a connection being closed fails. It is never resent (not idempotent).
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(30.0, read=300.0), follow_redirects=False,
                                         trust_env=False, transport=transport,
                                         limits=httpx.Limits(max_connections=100, max_keepalive_connections=0))
        # Browser-origin defence (DNS rebinding): the backend never sees the original Host/Origin, so they are
        # judged here. Extra tunnel authorities are an owner decision (PDC_EXT_PROXY_ALLOWED_HOSTS/_ORIGINS).
        self._hosts = {h.lower() for h in (allowed_hosts if allowed_hosts is not None
                                           else default_hosts() | _env_list("PDC_EXT_PROXY_ALLOWED_HOSTS"))}
        self._origins = {o.lower() for o in (allowed_origins if allowed_origins is not None
                                             else _env_list("PDC_EXT_PROXY_ALLOWED_ORIGINS"))}
        self._lock = threading.Lock()
        self._active = 0
        self._reading = 0
        self._last_note: dict[str, tuple[float | None, int]] = {}

    def _reject_reason(self, headers: list) -> tuple[str, str] | None:
        seen: dict[bytes, list[bytes]] = {}
        for k, v in headers:
            seen.setdefault(k.lower(), []).append(v)
        if any(len(seen.get(k, [])) > 1 for k in UNIQUE_HEADERS):
            return "DUPLICATE_HEADER", ""
        host = seen.get(b"host", [b""])[0].decode("latin-1").strip().lower()
        if host not in self._hosts:
            return "HOST_NOT_ALLOWED", host
        origin = seen.get(b"origin", [None])[0]
        if origin is not None and origin.decode("latin-1").strip().lower() not in self._origins:
            return "ORIGIN_NOT_ALLOWED", origin.decode("latin-1")
        return None

    def _log_reject(self, reason: str, value: str) -> None:
        self._note(f"rejected {reason}", ascii(value[:80]), 1.0)

    def _note(self, kind: str, detail: str = "", interval: float = 10.0) -> None:
        """Rate-limited warning per kind; the next written line says how many were suppressed meanwhile."""
        now = time.monotonic()
        with self._lock:
            last, hidden = self._last_note.get(kind, (None, 0))
            if last is not None and now - last < interval:
                self._last_note[kind] = (last, hidden + 1)
                return
            self._last_note[kind] = (now, 0)
        suffix = f" (+{hidden} suppressed)" if hidden else ""
        LOG.warning("%s %s%s", kind, detail, suffix)

    @staticmethod
    async def _json(send: Any, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"), (b"cache-control", b"no-store"),
                                (b"content-length", str(len(raw)).encode())]})
        await send({"type": "http.response.body", "body": raw})

    async def _body(self, receive: Any) -> bytes | None:
        chunks, size = [], 0
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return None
            part = msg.get("body", b"")
            size += len(part)
            if size > MAX_BODY:
                raise ProxyError("BODY_TOO_LARGE")
            chunks.append(part)
            if not msg.get("more_body"):
                return b"".join(chunks)

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await self._client.aclose()
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        client = scope.get("client") or ("", 0)
        if client[0] != "127.0.0.1":
            await self._json(send, 403, {"error": "LOOPBACK_ONLY"})
            return
        path, method = scope.get("path"), scope.get("method")
        if path == "/healthz" and method == "GET":
            await self._json(send, 200, {"ok": True, "proxy": True})
            return
        if path != "/mcp":
            await self._json(send, 404, {"error": "NOT_FOUND"})
            return
        if method not in METHODS:
            await self._json(send, 405, {"error": "METHOD_NOT_ALLOWED"})
            return
        reason = self._reject_reason(scope.get("headers", []))
        if reason is not None:
            self._log_reject(*reason)
            await self._json(send, 400 if reason[0] == "DUPLICATE_HEADER" else 403, {"error": reason[0]})
            return
        with self._lock:
            reading = self._reading < MAX_READING
            if reading:
                self._reading += 1
        if not reading:
            self._note("refused RATE_LIMITED", "upload cap")
            await self._json(send, 429, {"error": "RATE_LIMITED"})
            return
        try:
            try:
                body = await asyncio.wait_for(self._body(receive), BODY_DEADLINE)
            except ProxyError:
                self._note("refused BODY_TOO_LARGE")
                await self._json(send, 413, {"error": "BODY_TOO_LARGE"})
                return
            except asyncio.TimeoutError:
                self._note("refused BODY_TIMEOUT")
                await self._json(send, 408, {"error": "BODY_TIMEOUT"})
                return
        finally:
            with self._lock:
                self._reading -= 1
        if body is None:
            return
        with self._lock:
            admitted = self._active < MAX_ACTIVE
            if admitted:
                self._active += 1
        if not admitted:
            self._note("refused RATE_LIMITED", "active cap")
            await self._json(send, 429, {"error": "RATE_LIMITED"})
            return
        try:
            await self._forward(method, scope, body, receive, send)
        finally:
            with self._lock:
                self._active -= 1

    async def _forward(self, method: str, scope: dict, body: bytes, receive: Any, send: Any) -> None:
        sent = {k.lower(): v for k, v in scope.get("headers", [])}
        headers = [(k.decode(), sent[k].decode("latin-1")) for k in PASS_REQUEST if k in sent]
        headers.append(("authorization", self._auth.decode("ascii")))
        # The body is relayed raw and content-encoding is not on the response allow-list, so never ask for
        # a compressed upstream body (the caller would receive bytes it cannot decode).
        headers.append(("accept-encoding", "identity"))
        started = False

        async def pump() -> None:
            nonlocal started
            async with self._client.stream(method, self._upstream, headers=headers, content=body) as resp:
                out = [(k.lower(), v) for k, v in resp.headers.raw if k.lower() in PASS_RESPONSE]
                if resp.status_code in (401, 403):
                    self._note("upstream status", str(resp.status_code) + " (stale or wrong backend token?)")
                await send({"type": "http.response.start", "status": resp.status_code, "headers": out})
                started = True
                async for chunk in resp.aiter_raw():
                    await send({"type": "http.response.body", "body": chunk, "more_body": True})
                await send({"type": "http.response.body", "body": b""})

        async def watch() -> None:
            while (await receive())["type"] != "http.disconnect":
                pass

        work, gone = asyncio.ensure_future(pump()), asyncio.ensure_future(watch())
        try:
            await asyncio.wait({work, gone}, timeout=MAX_STREAM_SECONDS, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in (work, gone):
                if not task.done():
                    task.cancel()
            await asyncio.gather(work, gone, return_exceptions=True)
        if work.cancelled():
            if gone.done() and not gone.cancelled():
                return  # the caller went away: the upstream stream is closed, the slot is released
            if not started:
                self._note("upstream", "UPSTREAM_TIMEOUT")
                await self._json(send, 504, {"error": "UPSTREAM_TIMEOUT"})
                return
            self._note("upstream", "stream aborted at the lifetime limit")
            raise RuntimeError("UPSTREAM_STREAM_ABORTED: lifetime limit")
        exc = work.exception()
        if exc is None:
            return
        if isinstance(exc, httpx.HTTPError):
            if not started:
                self._note("upstream", "UPSTREAM_UNAVAILABLE " + type(exc).__name__)
                await self._json(send, 502, {"error": "UPSTREAM_UNAVAILABLE"})
                return
            self._note("upstream", "stream aborted after the response started " + type(exc).__name__)
            raise RuntimeError("UPSTREAM_STREAM_ABORTED: upstream failed after the response started") from exc
        raise exc


def log_path():
    return state_root() / "run" / "tunnel-proxy.log"


def setup_logging() -> None:
    """Write the forwarder's own warnings (and uvicorn's errors) to a file: under pythonw there is no stderr."""
    runlog.setup_file_log(("pdc_ext.tunnel_proxy", "uvicorn", "uvicorn.error"), log_path(), "_pdc_proxy_file")
    LOG.setLevel(logging.INFO)
    LOG.propagate = False
    # uvicorn.error also propagates to uvicorn, which carries the same handler: no duplicate lines.
    logging.getLogger("uvicorn.error").propagate = False


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def main() -> None:
    import uvicorn

    runlog.ensure_std_streams()  # pythonw: no stdout/stderr
    if os.name != "nt":
        raise SystemExit("Windows only")
    try:
        setup_logging()
    except Exception as exc:
        message = f"REFUSED: LOG_SETUP_FAILED {type(exc).__name__}: {exc}"
        runlog.write_startup_error("tunnel_proxy", message)
        raise SystemExit(message)

    def refuse(message: str) -> None:
        LOG.error(message)
        raise SystemExit(message)

    if PROXY_PORT in FORBIDDEN_PORTS:
        refuse(f"REFUSED: port {PROXY_PORT} belongs to production, the tunnel or the backend")
    if not _port_free(PROXY_PORT):
        refuse(f"REFUSED: port {PROXY_PORT} is in use")
    try:
        token = read_token()
    except ProxyError as exc:
        refuse(f"REFUSED: {exc}")
    except Exception as exc:  # DPAPI/profile problems: name the class, never the content
        refuse(f"REFUSED: CLIENT_TOKEN_UNREADABLE {type(exc).__name__}")
    LOG.info("forwarder starting on 127.0.0.1:%d", PROXY_PORT)
    uvicorn.run(Forwarder(token), host="127.0.0.1", port=PROXY_PORT, log_level="warning", proxy_headers=False,
                limit_concurrency=96, timeout_keep_alive=5, log_config=None)


if __name__ == "__main__":
    sys.exit(main())
