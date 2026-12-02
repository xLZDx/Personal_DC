"""Authorized MCP client for the experimental Personal DC extension profile (live acceptance).

    python scripts_v2/ext_mcp_client.py list
    python scripts_v2/ext_mcp_client.py call <tool> '<json arguments>'
    python scripts_v2/ext_mcp_client.py raw-noauth          # expects HTTP 401

The bearer token is read from the DPAPI file of the extension state (never printed).
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pdc_ext  # noqa: E402  (pins state dir)
from pdc_ext import DEFAULT_PORT, state_root  # noqa: E402

from dc_v2.winops.common import dpapi_unprotect  # noqa: E402

PORT = int(os.environ.get("PDC_EXT_PORT", str(DEFAULT_PORT)))
URL = f"http://127.0.0.1:{PORT}/mcp"


def token() -> str:
    return dpapi_unprotect((state_root() / "secrets" / "client-token.dpapi").read_bytes()).decode("ascii")


async def session_call(fn):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    async with streamablehttp_client(URL, headers={"Authorization": f"Bearer {token()}"}, timeout=3600,
                                    sse_read_timeout=3600) as (r, w, _):
        async with ClientSession(r, w) as session:
            await session.initialize()
            return await fn(session)


async def main(argv: list[str]) -> int:
    cmd = argv[0] if argv else "list"
    if cmd == "raw-noauth":
        import httpx
        for hdr in ({}, {"Authorization": "Bearer " + "0" * 64}):
            r = httpx.post(URL, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=hdr)
            print(json.dumps({"auth_header": bool(hdr), "status": r.status_code, "body": r.text[:200]}))
        r = httpx.get(f"http://127.0.0.1:{PORT}/healthz")
        print(json.dumps({"healthz": r.status_code, "body": r.json()}))
        return 0
    if cmd == "list":
        async def f(s):
            res = await s.list_tools()
            return [{"name": t.name, "params": sorted((t.inputSchema or {}).get("properties", {}).keys()),
                     "readOnly": bool(t.annotations and t.annotations.readOnlyHint),
                     "description": (t.description or "").split("\n")[0][:110]} for t in res.tools]
        tools = await session_call(f)
        print(json.dumps({"count": len(tools), "tools": tools}, indent=1))
        return 0
    if cmd == "call":
        name = argv[1]
        args = json.loads(argv[2]) if len(argv) > 2 else {}

        async def f(s):
            res = await s.call_tool(name, args)
            body = None
            if res.structuredContent is not None:
                body = res.structuredContent
            else:
                body = [getattr(c, "text", str(c)) for c in res.content]
            return {"isError": res.isError, "result": body}
        print(json.dumps(await session_call(f), indent=1, ensure_ascii=False, default=str)[:60000])
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1:])))
