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

import json
import os
import socket
import sys
import threading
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
    def __init__(self, token: str, upstream: str = UPSTREAM, transport: Any = None) -> None:
        self._auth = f"Bearer {token}".encode("ascii")
        self._upstream = upstream
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(30.0, read=300.0), follow_redirects=False,
                                         transport=transport)
        self._lock = threading.Lock()
        self._active = 0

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
        with self._lock:
            admitted = self._active < MAX_ACTIVE
            if admitted:
                self._active += 1
        if not admitted:
            await self._json(send, 429, {"error": "RATE_LIMITED"})
            return
        try:
            try:
                body = await self._body(receive)
            except ProxyError:
                await self._json(send, 413, {"error": "BODY_TOO_LARGE"})
                return
            if body is None:
                return
            sent = {k.lower(): v for k, v in scope.get("headers", [])}
            headers = [(k.decode(), sent[k].decode("latin-1")) for k in PASS_REQUEST if k in sent]
            headers.append(("authorization", self._auth.decode("ascii")))
            # The body is relayed raw and content-encoding is not on the response allow-list, so never ask for
            # a compressed upstream body (the caller would receive bytes it cannot decode).
            headers.append(("accept-encoding", "identity"))
            try:
                async with self._client.stream(method, self._upstream, headers=headers, content=body) as resp:
                    out = [(k.lower(), v) for k, v in resp.headers.raw if k.lower() in PASS_RESPONSE]
                    await send({"type": "http.response.start", "status": resp.status_code, "headers": out})
                    async for chunk in resp.aiter_raw():
                        await send({"type": "http.response.body", "body": chunk, "more_body": True})
                    await send({"type": "http.response.body", "body": b""})
            except httpx.HTTPError:
                await self._json(send, 502, {"error": "UPSTREAM_UNAVAILABLE"})
        finally:
            with self._lock:
                self._active -= 1


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def main() -> None:
    import uvicorn

    if os.name != "nt":
        raise SystemExit("Windows only")
    if PROXY_PORT in FORBIDDEN_PORTS:
        raise SystemExit(f"REFUSED: port {PROXY_PORT} belongs to production, the tunnel or the backend")
    if not _port_free(PROXY_PORT):
        raise SystemExit(f"REFUSED: port {PROXY_PORT} is in use")
    try:
        token = read_token()
    except ProxyError as exc:
        raise SystemExit(f"REFUSED: {exc}")
    uvicorn.run(Forwarder(token), host="127.0.0.1", port=PROXY_PORT, log_level="warning", proxy_headers=False)


if __name__ == "__main__":
    sys.exit(main())
