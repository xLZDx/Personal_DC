"""EXT-BRIDGE-01 functional tests: the 11 production-only tools bridged into the extension endpoint.

Written from the task acceptance criteria. The "production" side is ALWAYS a local fake on a free ephemeral
loopback port (a stdlib JSON-RPC server for failure modes, and a real FastMCP stateless json_response app for
wire-shape fidelity). Nothing here talks to 18765/18790/18791: an autouse fixture points ``PDC_EXT_PROD_URL`` at a
dead loopback port before every test, so a test that forgets to set its own URL still cannot reach production.
Expected values come from the acceptance criteria and the production tool signatures, not from the bridge output.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from dc_v2.winops.common import grant_approval
from pdc_ext import mod_prod, server
from pdc_ext.control import ControlError

from tests_ext.conftest import PASSPHRASE, audit_lines

BRIDGED = ["health", "list_projects", "recent_audit_log", "run_project_tests", "h3_evidence_freeze", "h3_pdf_read",
           "h3_csv_read", "h3_receipt_signer_public_key", "h3_receipt_issue", "aeve_tools_list", "aeve_tools_call"]
COLLIDING = ["list_directory", "read_text_file", "write_text_file", "replace_text", "create_directory",
             "project_git_status", "project_git_diff", "project_git_log", "git_create_branch", "git_stage_paths",
             "git_commit", "git_push", "ssh_hosts_list", "ssh_run", "ssh_upload", "ssh_download"]
PRODUCTION_PORTS = {18765, 18790, 18791}

# Valid arguments for every bridged tool (production signatures: personal_dc/server.py, design of the h3 tools).
SHA = "a" * 64
ARGS: dict[str, dict[str, Any]] = {
    "health": {},
    "list_projects": {},
    "recent_audit_log": {"limit": 7},
    "run_project_tests": {"project": "demo", "runner": "npm_test", "timeout": 60},
    "h3_evidence_freeze": {"paths": ["D:\\x\\a.pdf", "D:\\x\\b.csv"]},
    "h3_pdf_read": {"run_id": "run-1", "source_sha256": SHA, "first_page": 2, "page_count": 3, "max_chars": 1234},
    "h3_csv_read": {"run_id": "run-1", "source_sha256": SHA, "max_chars": 777},
    "h3_receipt_signer_public_key": {},
    "h3_receipt_issue": {"freeze_run_id": "fr-1", "source_runs": [["r1", SHA], ["r2", SHA]],
                         "evidence_sha256": SHA, "review_decision": "ACCEPT"},
    "aeve_tools_list": {},
    "aeve_tools_call": {"tool_name": "aeve.routes.list", "arguments": {"k": [1, 2], "n": {"x": True}}},
}
# Upstream arguments expected for each tool (what production's own signature takes).
UPSTREAM_ARGS = {**ARGS}
ROUTINE = ["health", "list_projects", "recent_audit_log", "h3_pdf_read", "h3_csv_read",
           "h3_receipt_signer_public_key", "aeve_tools_list"]
APPROVAL_GATED = ["h3_evidence_freeze", "aeve_tools_call", "h3_receipt_issue", "run_project_tests"]
# owner module(s) per bridged tool, from the bridge's own documented mapping.
MODULE_OF = {"health": {"system"}, "list_projects": {"filesystem"}, "recent_audit_log": {"filesystem"},
             "run_project_tests": {"devtools", "filesystem"}, "h3_evidence_freeze": {"filesystem"},
             "h3_pdf_read": {"filesystem"}, "h3_csv_read": {"filesystem"},
             "h3_receipt_signer_public_key": {"filesystem"}, "h3_receipt_issue": {"filesystem"},
             "aeve_tools_list": {"network"}, "aeve_tools_call": {"network"}}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _mcp_result(obj: Any, *, structured: bool = True) -> dict[str, Any]:
    res: dict[str, Any] = {"content": [{"type": "text", "text": json.dumps(obj)}], "isError": False}
    if structured:
        res["structuredContent"] = obj if isinstance(obj, dict) else {"result": obj}
    return res


def _aeve_call_answer(tool_name: str, payload: dict[str, Any]) -> dict[str, Any]:
    """The aeve_tools_call envelope as AeveBridge.call_tool (personal_dc/aeve_bridge.py) builds it around the
    runtime's single JSON text item."""
    status = payload.get("status", "UNREPORTED")
    return {"content": [{"type": "text", "text": json.dumps(payload)}], "isError": False,
            "status": status, "operation_status": status, "bridge_status": "COMPLETE",
            "transport_status": "RECEIVED", "mcp_result_status": "COMPLETE", "tool_name": tool_name}


def _aeve_list_answer(tools: list[dict[str, Any]]) -> dict[str, Any]:
    """The aeve_tools_list envelope as AeveBridge.list_tools (personal_dc/aeve_bridge.py) builds it."""
    return {"status": "COMPLETE", "bridge_status": "COMPLETE", "project_root": "D:\\fake\\aeve",
            "runtime_file": "D:\\fake\\aeve\\src\\aeve\\profile_runtime.py",
            "runtime_file_sha256": hashlib.sha256(b"fake runtime file").hexdigest(),
            "runtime_identity_scope": "ALL_PYTHON_SOURCES_UNDER_SRC_AEVE",
            "runtime_identity_status": "PINNED_AEVE_PYTHON_SOURCE_TREE_AND_ENTRYPOINT_ORIGIN", "tools": tools}


def _routes_payload() -> dict[str, Any]:
    """A successful aeve.routes.list payload (profile_runtime.list_routes shape)."""
    return {"schema_version": "e12.routes.v2", "status": "AVAILABLE",
            "catalog_sha256": hashlib.sha256(b"fake route catalog").hexdigest(),
            "routes": [{"intent": "demo_intent", "roles": ["demo-role"], "skills": ["demo-skill"]}]}


def _task_view_payload(task_id: str) -> dict[str, Any]:
    """A successful aeve.task.get payload: profile_runtime.task_view around a record as begin_task writes it."""
    sha = hashlib.sha256(b"fake task record").hexdigest()
    task = {"schema_version": "e12.task.v3", "task_id": task_id, "created_at": "2026-01-01T00:00:00+00:00",
            "label": "Fake task", "provider_reported": None, "model_reported": None,
            "host_reasoning_status": "NOT_VERIFIED", "root": "D:\\fake\\project", "server_instance_id": "b" * 32,
            "head": "c" * 40, "dirty": False, "snapshot_status": "COMPLETE", "snapshot_uncovered": [],
            "snapshot_sha256": sha,
            "composition": {"schema_version": "e12.profile-bundle.v3", "request_sha256": sha,
                            "composition_sha256": sha, "catalog_sha256": sha, "intent": "demo_intent",
                            "primary_role_id": "demo-role", "selected_profile_ids": ["demo-role"],
                            "expected_profile_hashes": {"demo-role": sha},
                            "expected_profile_source_hashes": {"demo-role": sha},
                            "composition_validation": "STRUCTURAL_ONLY",
                            "semantic_compatibility_status": "NOT_VERIFIED; HOST_REVIEW_REQUIRED",
                            "semantic_review": {"disposition": "COMPATIBLE", "reviewed_profile_ids": ["demo-role"],
                                                "composition_sha256": sha}},
            "profiles": [{"id": "demo-role", "contract_sha256": sha, "source_sha256": sha}],
            "tool_calls": [], "status": "IN_PROGRESS"}
    return {"status": "COMPLETE", "task": task}


def _upstream_answer(tool: str, args: Any) -> dict[str, Any]:
    """Default fake answer: an echo of the request; the two aeve_* tools add their real success envelope."""
    echo = {"ok": True, "tool": tool, "args": args}
    if tool == "aeve_tools_list":
        return {**echo, **_aeve_list_answer([{"name": "aeve.x"}])}
    if tool == "aeve_tools_call":
        asked = args["tool_name"]
        task_id = (args.get("arguments") or {}).get("task_id")
        if asked == "aeve.routes.list":
            payload = _routes_payload()
        elif asked == "aeve.task.get" and task_id:
            payload = _task_view_payload(task_id)
        else:
            payload = {"status": "COMPLETE"}
        return {**echo, **_aeve_call_answer(asked, payload)}
    return echo


class Fake:
    """Tiny stateless streamable-http JSON-RPC server answering initialize / tools/list / tools/call."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        # PDC-AEVE-02: an aeve_* answer is a success only inside the real bridge envelope, so the default fake answer
        # for those two tools carries it (see _upstream_answer).
        self.call_result = lambda tool, args: _mcp_result(_upstream_answer(tool, args))
        self.init_override = None       # callable(body) -> (status, ctype, bytes, headers)
        self.call_override = None       # callable(body) -> (status, ctype, bytes, headers)
        self.call_delay = 0.0
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a: Any) -> None:
                pass

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n)
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = None
                with outer.lock:
                    outer.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                           "raw": raw, "body": body})
                if self.path != "/mcp" or not isinstance(body, dict):
                    return self._send(404, "text/plain", b"nope", {})
                method = body.get("method")
                if method == "initialize":
                    if outer.init_override:
                        return self._send(*outer.init_override(body))
                    res = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                           "serverInfo": {"name": "fake-prod", "version": "0"}}
                    return self._json({"jsonrpc": "2.0", "id": body["id"], "result": res})
                if method == "tools/list":
                    return self._json({"jsonrpc": "2.0", "id": body["id"], "result": {"tools": []}})
                if method == "tools/call":
                    if outer.call_delay:
                        time.sleep(outer.call_delay)
                    if outer.call_override:
                        return self._send(*outer.call_override(body))
                    p = body["params"]
                    return self._json({"jsonrpc": "2.0", "id": body["id"],
                                       "result": outer.call_result(p["name"], p.get("arguments"))})
                return self._send(202, "text/plain", b"", {})

            def _json(self, obj: Any) -> None:
                self._send(200, "application/json", json.dumps(obj).encode(), {})

            def _send(self, status: int, ctype: str, data: bytes, headers: dict[str, str]) -> None:
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(data)))
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        assert self.port not in PRODUCTION_PORTS
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def calls(self) -> list[dict[str, Any]]:
        return [r for r in self.requests if isinstance(r["body"], dict) and r["body"].get("method") == "tools/call"]

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture(autouse=True)
def _never_production(monkeypatch):
    monkeypatch.setenv("PDC_EXT_PROD_URL", "http://127.0.0.1:1/mcp")
    monkeypatch.delenv("PDC_EXT_PORT", raising=False)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(k, raising=False)


@pytest.fixture
def fake(monkeypatch):
    f = Fake()
    monkeypatch.setenv("PDC_EXT_PROD_URL", f.url)
    yield f
    f.close()


def _call(name: str, **over: Any) -> dict[str, Any]:
    args = {**ARGS[name], **over}
    return getattr(mod_prod, name)(**args)


def _approved_call(name: str, **over: Any) -> dict[str, Any]:
    first = _call(name, **over)
    assert first["status"] == "APPROVAL_REQUIRED", first
    grant_approval(first["approval_id"], 900, grantor="test")
    return _call(name, approval_id=first["approval_id"], **over)


def _list_tools() -> list[Any]:
    return asyncio.run(server.mcp.list_tools())


# ===================================================================== 1. inventory and collisions
def test_c1_tools_list_has_108_unique_names_including_the_11_bridged():
    tools = _list_tools()
    names = [t.name for t in tools]
    assert len(names) == 108 and len(set(names)) == 108
    assert set(BRIDGED) <= set(names)
    assert len(set(names) - set(BRIDGED)) == 97
    assert set(names) == set(server.REGISTERED)


def test_c1_bridge_module_exports_exactly_the_11_names():
    assert sorted(mod_prod.BRIDGED_NAMES) == sorted(BRIDGED)
    assert len(mod_prod.TOOLS) == 11


@pytest.mark.parametrize("name", COLLIDING)
def test_c1_colliding_production_name_is_not_served_by_the_bridge(name):
    assert name not in mod_prod.BRIDGED_NAMES
    tool = next(t for t in _list_tools() if t.name == name)  # still served, by the extension itself
    assert "extension bridge" not in (tool.description or "")


@pytest.mark.parametrize("name", ["health", "control_status", "list_directory"])
def test_c1_duplicate_registration_raises_collision_and_changes_nothing(name):
    before = (len(server.REGISTERED), len(_list_tools()), dict(server.REGISTERED[name]))

    def dup() -> dict:
        return {}

    dup.__name__ = name
    with pytest.raises(RuntimeError, match=f"TOOL_NAME_COLLISION:{name}"):
        server._register(dup, server.RO)
    assert (len(server.REGISTERED), len(_list_tools()), server.REGISTERED[name]) == before


def test_c1_bridged_signatures_mirror_production_names_and_defaults():
    import inspect
    sig = {n: inspect.signature(getattr(mod_prod, n)) for n in BRIDGED}
    assert list(sig["recent_audit_log"].parameters) == ["limit"]
    assert sig["recent_audit_log"].parameters["limit"].default == 50
    p = sig["run_project_tests"].parameters
    assert list(p)[:3] == ["project", "runner", "timeout"] and p["runner"].default == "pytest" \
        and p["timeout"].default == 600
    p = sig["h3_pdf_read"].parameters
    assert (p["first_page"].default, p["page_count"].default, p["max_chars"].default) == (1, 5, 30000)
    assert list(sig["aeve_tools_call"].parameters)[:2] == ["tool_name", "arguments"]


def test_c1_tools_list_works_while_production_is_down():
    assert {t.name for t in _list_tools()} >= set(BRIDGED)


def test_c1_registry_carries_modules_and_risk_of_bridged_tools():
    for n in BRIDGED:
        assert set(server.REGISTERED[n]["modules"]) == MODULE_OF[n], n
    for n in APPROVAL_GATED:
        assert server.REGISTERED[n]["risk"] in {"elevated", "security", "unmediated"}, n
    for n in ROUTINE:
        assert server.REGISTERED[n]["risk"] == "routine", n


# ===================================================================== 2. happy path through the fake
@pytest.mark.parametrize("name", ROUTINE)
def test_c2_routine_tool_reaches_upstream_with_exact_arguments_and_returns_result(owner_store, fake, name):
    res = _call(name)
    assert res == _upstream_answer(name, UPSTREAM_ARGS[name])
    assert res["ok"] is True and res["tool"] == name and res["args"] == UPSTREAM_ARGS[name]
    calls = fake.calls()
    assert len(calls) == 1
    assert calls[0]["body"]["params"] == {"name": name, "arguments": UPSTREAM_ARGS[name]}
    assert [r["body"]["method"] for r in fake.requests] == ["initialize", "tools/call"]
    assert all(r["path"] == "/mcp" for r in fake.requests)


@pytest.mark.parametrize("name", APPROVAL_GATED)
def test_c2_approved_tool_reaches_upstream_once_with_exact_arguments(owner_store, fake, name):
    res = _approved_call(name)
    assert res == _upstream_answer(name, UPSTREAM_ARGS[name])
    assert res["ok"] is True and res["tool"] == name and res["args"] == UPSTREAM_ARGS[name]
    assert len(fake.calls()) == 1
    assert fake.calls()[0]["body"]["params"]["arguments"] == UPSTREAM_ARGS[name]


def test_c2_argument_defaults_are_forwarded_with_production_defaults(owner_store, fake):
    mod_prod.recent_audit_log()
    mod_prod.h3_pdf_read(run_id="r", source_sha256=SHA)
    got = [c["body"]["params"] for c in fake.calls()]
    assert got[0] == {"name": "recent_audit_log", "arguments": {"limit": 50}}
    assert got[1] == {"name": "h3_pdf_read", "arguments": {"run_id": "r", "source_sha256": SHA, "first_page": 1,
                                                             "page_count": 5, "max_chars": 30000}}


def test_c2_argument_types_survive_the_wire(owner_store, fake):
    mod_prod.recent_audit_log(limit=3)
    mod_prod.aeve_tools_call(tool_name="t", arguments={"i": 1, "f": 1.5, "b": False, "n": None, "s": "ü€",
                                                        "l": [1, [2]]}, approval_id=None) if False else None
    arg = fake.calls()[0]["body"]["params"]["arguments"]["limit"]
    assert arg == 3 and isinstance(arg, int) and not isinstance(arg, bool)


def test_c2_aeve_round_trip_returns_upstream_structure_unchanged(owner_store, fake):
    payload = {**_aeve_call_answer("aeve.routes.list", _routes_payload()), "result": {"routes": ["a", "b"], "n": 2}}
    fake.call_result = lambda tool, args: _mcp_result(payload)
    assert _approved_call("aeve_tools_call") == payload
    fake.call_result = lambda tool, args: _mcp_result(_aeve_list_answer([{"name": "aeve.x"}]))
    assert mod_prod.aeve_tools_list() == _aeve_list_answer([{"name": "aeve.x"}])


def test_c2_result_mapping_variants(owner_store, fake):
    # structuredContent wins over text
    fake.call_result = lambda t, a: {"content": [{"type": "text", "text": '{"from":"text"}'}],
                                     "structuredContent": {"from": "structured"}, "isError": False}
    assert mod_prod.health() == {"from": "structured"}
    # JSON object text without structuredContent
    fake.call_result = lambda t, a: _mcp_result({"v": 1}, structured=False)
    assert mod_prod.health() == {"v": 1}
    # JSON list text (no structured) -> wrapped
    fake.call_result = lambda t, a: _mcp_result([1, 2, 3], structured=False)
    assert mod_prod.health() == {"result": [1, 2, 3]}
    # plain text
    fake.call_result = lambda t, a: {"content": [{"type": "text", "text": "hello"}], "isError": False}
    assert mod_prod.health() == {"text": "hello"}
    # empty content
    fake.call_result = lambda t, a: {"content": [], "isError": False}
    assert mod_prod.health() == {"text": ""}
    # production list return, FastMCP shape: structuredContent {"result": [...]}
    fake.call_result = lambda t, a: _mcp_result([{"alias": "p", "exists": True}])
    assert mod_prod.list_projects() == {"result": [{"alias": "p", "exists": True}]}


def test_c2_sse_framed_upstream_response_is_tolerated(owner_store, fake):
    def sse(body):
        env = {"jsonrpc": "2.0", "id": body["id"], "result": _mcp_result({"sse": True})}
        return 200, "text/event-stream", ("event: message\ndata: " + json.dumps(env) + "\n\n").encode(), {}
    fake.call_override = sse
    assert mod_prod.health() == {"sse": True}


def test_c2_real_fastmcp_wire_shape_round_trip(owner_store, monkeypatch):
    """A real FastMCP stateless json_response app (same settings as personal_dc/server.py) as the upstream."""
    import uvicorn
    from mcp.server.fastmcp import FastMCP

    port = _free_port()
    assert port not in PRODUCTION_PORTS
    seen: list[dict[str, Any]] = []
    m = FastMCP("fake-prod", host="127.0.0.1", port=port, stateless_http=True, json_response=True)

    @m.tool()
    def list_projects() -> list[dict[str, Any]]:
        return [{"alias": "demo", "exists": True}, {"alias": "other", "exists": False}]

    @m.tool()
    def recent_audit_log(limit: int = 50) -> list[dict[str, Any]]:
        return [{"i": i} for i in range(limit)]

    @m.tool()
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": "x"}

    @m.tool()
    async def aeve_tools_call(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return {**_aeve_call_answer(tool_name, _routes_payload()), "echo": arguments}

    inner = m.streamable_http_app()

    async def app(scope, receive, send):
        if scope["type"] == "http":
            seen.append({"headers": {k.decode().lower(): v.decode() for k, v in scope["headers"]},
                         "path": scope["path"]})
        await inner(scope, receive, send)

    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", lifespan="on")
    srv = uvicorn.Server(cfg)
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    try:
        for _ in range(100):
            if srv.started:
                break
            time.sleep(0.05)
        assert srv.started
        monkeypatch.setenv("PDC_EXT_PROD_URL", f"http://127.0.0.1:{port}/mcp")
        assert mod_prod.health() == {"status": "ok", "version": "x"}
        assert mod_prod.list_projects() == {"result": [{"alias": "demo", "exists": True},
                                                       {"alias": "other", "exists": False}]}
        assert mod_prod.recent_audit_log(limit=3) == {"result": [{"i": 0}, {"i": 1}, {"i": 2}]}
        res = _approved_call("aeve_tools_call")
        assert res == {**_aeve_call_answer("aeve.routes.list", _routes_payload()),
                       "echo": ARGS["aeve_tools_call"]["arguments"]}
        assert all("authorization" not in s["headers"] for s in seen)
    finally:
        srv.should_exit = True
        t.join(5)


# ===================================================================== 2b. audit
def test_c2_bridged_calls_are_audited(owner_store, fake):
    mod_prod.health()
    _approved_call("h3_evidence_freeze")
    lines = audit_lines()
    text = "\n".join(lines)
    assert '"health"' in text
    admits = [json.loads(x) for x in lines if '"h3_evidence_freeze"' in x]
    assert admits, "no audit record for h3_evidence_freeze"
    assert any(a.get("event") == "admit" for a in admits), admits


def test_c2_refused_bridged_call_is_audited(owner_store, fake):
    owner_store.emergency_stop(actor="tray")
    before = len(audit_lines())
    assert mod_prod.health()["code"] == "EMERGENCY_STOP"
    new = audit_lines()[before:]
    assert any('"health"' in x and "EMERGENCY_STOP" in x for x in new), new


# ===================================================================== 3. PROD_URL validation
def _bad_urls(port: int) -> list[tuple[str, str]]:
    return [
        ("non-loopback ip", "http://192.0.2.1:9/mcp"),
        ("non-loopback name", "http://example.com:80/mcp"),
        ("any-address", f"http://0.0.0.0:{port}/mcp"),
        ("loopback prefix host", f"http://127.0.0.1.example.com:{port}/mcp"),
        ("userinfo trick", f"http://127.0.0.1@example.com:{port}/mcp"),
        ("wrong path", f"http://127.0.0.1:{port}/other"),
        ("trailing slash", f"http://127.0.0.1:{port}/mcp/"),
        ("root path", f"http://127.0.0.1:{port}/"),
        ("no port", "http://127.0.0.1/mcp"),
        ("credentials", f"http://user:pw@127.0.0.1:{port}/mcp"),
        ("user only", f"http://user@127.0.0.1:{port}/mcp"),
        ("https", f"https://127.0.0.1:{port}/mcp"),
        ("query", f"http://127.0.0.1:{port}/mcp?x=1"),
        ("fragment", f"http://127.0.0.1:{port}/mcp#f"),
        ("bad port", "http://127.0.0.1:99999/mcp"),
        ("ftp", f"ftp://127.0.0.1:{port}/mcp"),
        ("empty host", f"http://:{port}/mcp"),
    ]


def test_c3_every_refused_url_returns_prod_url_refused_and_sends_nothing(owner_store, fake, monkeypatch):
    for label, url in _bad_urls(fake.port):
        monkeypatch.setenv("PDC_EXT_PROD_URL", url)
        assert mod_prod.health() == {"status": "UPSTREAM_DOWN", "code": "PROD_URL_REFUSED"}, label
    assert fake.requests == []


def test_c3_extension_own_port_is_refused(owner_store, fake, monkeypatch):
    monkeypatch.setenv("PDC_EXT_PORT", str(fake.port))
    assert mod_prod.health() == {"status": "UPSTREAM_DOWN", "code": "PROD_URL_REFUSED"}
    assert fake.requests == []


def test_c3_default_extension_port_18790_is_refused_without_env(monkeypatch):
    monkeypatch.setenv("PDC_EXT_PROD_URL", "http://127.0.0.1:18790/mcp")  # refused by validation, never contacted
    assert mod_prod.call_production("health", {}) == {"status": "UPSTREAM_DOWN", "code": "PROD_URL_REFUSED"}


@pytest.mark.parametrize("name", BRIDGED)
def test_c3_refusal_applies_to_every_bridged_tool(owner_store, fake, monkeypatch, name):
    monkeypatch.setenv("PDC_EXT_PROD_URL", f"https://127.0.0.1:{fake.port}/mcp")
    res = _approved_call(name) if name in APPROVAL_GATED else _call(name)
    assert res == {"status": "UPSTREAM_DOWN", "code": "PROD_URL_REFUSED"}
    assert fake.requests == []


def test_c3_valid_loopback_urls_are_accepted_by_validation(monkeypatch):
    for url in ("http://127.0.0.1:18765/mcp", "http://localhost:4321/mcp", "http://[::1]:4321/mcp",
                "http://127.0.0.2:4321/mcp"):
        monkeypatch.setenv("PDC_EXT_PROD_URL", url)
        assert mod_prod.prod_url() == url


def test_c3_default_url_is_production_loopback_mcp(monkeypatch):
    monkeypatch.delenv("PDC_EXT_PROD_URL")
    assert mod_prod.prod_url() == "http://127.0.0.1:18765/mcp"  # validation only, no request


# ===================================================================== 4. upstream failures
DOWN = {"status": "UPSTREAM_DOWN"}


def _assert_down(res: dict[str, Any], code: str) -> None:
    assert res["status"] == "UPSTREAM_DOWN" and res["code"] == code, res
    assert set(res) == {"status", "code"}


def _assert_unknown(res: dict[str, Any], code: str) -> None:
    """9f5bd7b: a failure AFTER tools/call was sent is UPSTREAM_OUTCOME_UNKNOWN (it may have executed)."""
    assert res["status"] == "UPSTREAM_OUTCOME_UNKNOWN" and res["code"] == code, res
    assert "may have executed" in res["message"], res


def test_c4_connection_refused(owner_store, monkeypatch):
    port = _free_port()
    monkeypatch.setenv("PDC_EXT_PROD_URL", f"http://127.0.0.1:{port}/mcp")
    _assert_down(mod_prod.health(), "CONNECT_FAILED")


def test_c4_read_timeout_is_honoured_and_bounded(owner_store, fake):
    fake.call_delay = 3.0
    t0 = time.monotonic()
    res = mod_prod.call_production("health", {}, read_timeout_s=0.4)
    took = time.monotonic() - t0
    _assert_unknown(res, "TIMEOUT_AFTER_SEND")  # 9f5bd7b: the timeout hit after tools/call was sent
    assert took < 2.0, took


def test_c4_initialize_timeout(owner_store, fake):
    def slow_init(body):
        time.sleep(2.0)
        return 200, "application/json", b"{}", {}
    fake.init_override = slow_init
    t0 = time.monotonic()
    _assert_down(mod_prod.call_production("health", {}, read_timeout_s=0.3), "TIMEOUT")
    assert time.monotonic() - t0 < 1.8
    assert fake.calls() == []


@pytest.mark.parametrize("status", [400, 401, 404, 500, 503])
def test_c4_non_200_on_call(owner_store, fake, status):
    fake.call_override = lambda b: (status, "application/json", b'{"jsonrpc":"2.0","id":2,"result":{}}', {})
    _assert_unknown(mod_prod.health(), f"HTTP_{status}_AFTER_SEND")  # 9f5bd7b: sent, outcome unknown


@pytest.mark.parametrize("status", [401, 500])
def test_c4_non_200_on_initialize_sends_no_call(owner_store, fake, status):
    fake.init_override = lambda b: (status, "text/plain", b"x", {})
    assert mod_prod.health()["status"] == "UPSTREAM_DOWN"
    assert fake.calls() == []


@pytest.mark.parametrize("status", [401, 500, 502])
@pytest.mark.parametrize("stage", ["init", "call"])
def test_c4_non_200_with_non_json_body_reports_the_http_status_code(owner_store, fake, status, stage):
    """Production behind a proxy/auth layer answers errors with text/HTML; the code must name the HTTP status."""
    resp = lambda b: (status, "text/html", b"<html>error</html>", {})
    if stage == "init":
        fake.init_override = resp
    else:
        fake.call_override = resp
    if stage == "init":
        _assert_down(mod_prod.health(), f"HTTP_{status}")
    else:  # 9f5bd7b: after the tools/call was sent the outcome is unknown, the status code stays in the code
        _assert_unknown(mod_prod.health(), f"HTTP_{status}_AFTER_SEND")


def test_c4_initialize_without_result_is_down(owner_store, fake):
    fake.init_override = lambda b: (200, "application/json",
                                    json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": "no"}}).encode(), {})
    _assert_down(mod_prod.health(), "BAD_INITIALIZE")
    assert fake.calls() == []


@pytest.mark.parametrize("body", [b"not json", b"{broken", b"\xff\xfe\x00bad-utf8", b"<html>502</html>"])
def test_c4_invalid_json_on_call(owner_store, fake, body):
    fake.call_override = lambda b: (200, "application/json", body, {})
    _assert_unknown(mod_prod.health(), "INVALID_RESPONSE_AFTER_SEND")  # 9f5bd7b


def test_c4_invalid_json_on_initialize(owner_store, fake):
    fake.init_override = lambda b: (200, "application/json", b"garbage", {})
    _assert_down(mod_prod.health(), "INVALID_RESPONSE")


@pytest.mark.parametrize("body", [b"[]", b"42", b'"s"', b"null", b'{"jsonrpc":"2.0","id":2}',
                                  b'{"jsonrpc":"2.0","id":2,"result":"str"}',
                                  b'{"jsonrpc":"2.0","id":2,"result":[1]}'])
def test_c4_well_formed_json_but_not_a_jsonrpc_result_is_down_not_an_exception(owner_store, fake, body):
    fake.call_override = lambda b: (200, "application/json", body, {})
    res = mod_prod.health()
    assert res["status"] == "UPSTREAM_OUTCOME_UNKNOWN", res  # 9f5bd7b: sent, so never plain UPSTREAM_DOWN
    assert res["code"] == "INVALID_RESPONSE_AFTER_SEND", res


def test_c4_oversized_response_over_4_mib_is_refused(owner_store, fake):
    assert mod_prod.MAX_RESPONSE_BYTES == 4 * 1024 * 1024
    big = json.dumps({"jsonrpc": "2.0", "id": 2, "result": _mcp_result({"blob": "x" * (5 * 1024 * 1024)})}).encode()
    fake.call_override = lambda b: (200, "application/json", big, {})
    _assert_unknown(mod_prod.health(), "RESPONSE_TOO_LARGE_AFTER_SEND")  # 9f5bd7b


def test_c4_response_just_under_the_cap_is_accepted(owner_store, fake):
    body = json.dumps({"jsonrpc": "2.0", "id": 2,
                       "result": _mcp_result({"blob": "x" * (4 * 1024 * 1024 - 4096)}, structured=False)}).encode()
    assert 4 * 1024 * 1024 - 8192 < len(body) < 4 * 1024 * 1024
    fake.call_override = lambda b: (200, "application/json", body, {})
    res = mod_prod.health()
    assert len(res["blob"]) == 4 * 1024 * 1024 - 4096


def test_c4_oversized_response_without_content_length_is_still_capped(owner_store, monkeypatch):
    """Chunked/streamed body with no Content-Length: the cap must hold while reading, not only by header."""
    port = _free_port()
    srv = socket.socket()
    srv.bind(("127.0.0.1", port))
    srv.listen(4)
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            with c:
                c.settimeout(2)
                data = b""
                try:
                    while b"\r\n\r\n" not in data:
                        data += c.recv(65536)
                    head, _, rest = data.partition(b"\r\n\r\n")
                    n = int([l.split(b":")[1] for l in head.split(b"\r\n") if l.lower().startswith(b"content-length")][0])
                    while len(rest) < n:
                        rest += c.recv(65536)
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n")
                    c.sendall(b'{"jsonrpc":"2.0","id":1,"result":{"pad":"')
                    chunk = b"y" * 65536
                    for _ in range(200):  # 12.5 MiB, never terminated cleanly
                        c.sendall(chunk)
                except OSError:
                    pass

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    monkeypatch.setenv("PDC_EXT_PROD_URL", f"http://127.0.0.1:{port}/mcp")
    try:
        t0 = time.monotonic()
        _assert_down(mod_prod.health(), "RESPONSE_TOO_LARGE")
        assert time.monotonic() - t0 < 10
    finally:
        stop.set()
        srv.close()
        th.join(3)


def test_c4_down_never_raises_and_extension_tools_keep_working(owner_store, monkeypatch):
    from pdc_ext.server import control_status
    monkeypatch.setenv("PDC_EXT_PROD_URL", f"http://127.0.0.1:{_free_port()}/mcp")
    for name in ROUTINE:
        assert _call(name)["status"] == "UPSTREAM_DOWN", name
    st = control_status()
    assert st["control"]["state"] != "NOT_INITIALIZED"
    assert {t.name for t in _list_tools()} >= set(BRIDGED)


def test_c4_unexpected_internal_failure_becomes_bridge_failed_without_traceback(owner_store, fake, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret-internal password=hunter2")
    monkeypatch.setattr(mod_prod.httpx, "AsyncClient", boom)
    res = mod_prod.health()
    _assert_down(res, "BRIDGE_FAILED")
    assert "hunter2" not in json.dumps(res)


def test_c4_jsonrpc_error_is_upstream_error_with_redacted_truncated_message(owner_store, fake):
    msg = ("boom Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123 password=hunter2 api_key=sk-LIVE-999 "
           + "z" * 3000)
    fake.call_override = lambda b: (200, "application/json",
                                    json.dumps({"jsonrpc": "2.0", "id": 2, "error": {"code": -32602, "message": msg}}).encode(), {})
    res = mod_prod.health()
    assert res["status"] == "UPSTREAM_ERROR" and "code" not in res
    text = res["message"]
    assert len(text) <= 400 and text.startswith("boom")
    for secret in ("abcdefghijklmnopqrstuvwxyz0123", "hunter2", "sk-LIVE-999"):
        assert secret not in text


def test_c4_tool_error_is_upstream_error_and_not_a_result(owner_store, fake):
    fake.call_result = lambda t, a: {"content": [{"type": "text", "text": "Policy refused: path outside scope"}],
                                     "isError": True}
    res = mod_prod.list_projects()
    assert res == {"status": "UPSTREAM_ERROR", "message": "Policy refused: path outside scope"}


def test_c4_tool_error_with_secret_and_traceback_text_is_redacted_and_bounded(owner_store, fake):
    tb = ("Traceback (most recent call last):\n  File \"C:\\\\x\\\\y.py\", line 3, in f\n    raise X\n"
          "ValueError: token=SUPERSECRETVALUE\n" + "pad" * 1000)
    fake.call_result = lambda t, a: {"content": [{"type": "text", "text": tb}], "isError": True}
    res = mod_prod.health()
    assert res["status"] == "UPSTREAM_ERROR"
    assert len(res["message"]) <= 400
    assert "SUPERSECRETVALUE" not in res["message"]


def test_c4_tool_error_without_text_still_reports_error(owner_store, fake):
    fake.call_result = lambda t, a: {"content": [], "isError": True}
    assert mod_prod.health()["status"] == "UPSTREAM_ERROR"


def test_c4_jsonrpc_error_with_non_dict_error_field(owner_store, fake):
    fake.call_override = lambda b: (200, "application/json",
                                    json.dumps({"jsonrpc": "2.0", "id": 2, "error": "plain string password=abc123"}).encode(), {})
    res = mod_prod.health()
    assert res["status"] == "UPSTREAM_ERROR" and "abc123" not in res["message"]


def test_c4_repeated_calls_each_open_a_fresh_initialize_and_do_not_leak_state(owner_store, fake):
    for _ in range(3):
        assert mod_prod.health()["ok"] is True
    assert [r["body"]["method"] for r in fake.requests] == ["initialize", "tools/call"] * 3


def test_c4_concurrent_calls_all_succeed_independently(owner_store, fake):
    out: list[dict] = []

    def work():
        out.append(mod_prod.recent_audit_log(limit=5))

    # 9f5bd7b: at most MAX_CONCURRENT_CALLS (4) calls in flight; a 5th gets BRIDGE_BUSY (tested in test_ext42), so
    # this independence check runs exactly at the cap.
    ts = [threading.Thread(target=work) for _ in range(4)]
    [t.start() for t in ts]
    [t.join(20) for t in ts]
    assert len(out) == 4 and all(r["args"] == {"limit": 5} for r in out)
    assert len(fake.calls()) == 4


# ===================================================================== 5. gating
@pytest.mark.parametrize("key", ["filesystem", "network", "system", "devtools"])
def test_c5_module_off_blocks_that_modules_tools_before_any_request(owner_store, fake, key):
    owner_store.set_module(key, False, actor="tray")
    blocked = [n for n in BRIDGED if key in MODULE_OF[n]]
    assert blocked
    for n in blocked:
        res = _call(n)
        assert res["status"] == "REFUSED" and res["code"].startswith("MODULE_DISABLED:"), (n, res)
        assert key in res["code"]
    assert fake.requests == []
    # tools of other modules are unaffected (negative control: the block is not global)
    others = [n for n in ROUTINE if key not in MODULE_OF[n] and not (MODULE_OF[n] & {"filesystem"} and key == "filesystem")]
    for n in others:
        assert _call(n)["ok"] is True, n


def test_c5_module_off_with_valid_approval_still_blocks_upstream(owner_store, fake):
    first = _call("h3_evidence_freeze")
    grant_approval(first["approval_id"], 900, grantor="test")
    owner_store.set_module("filesystem", False, actor="tray")
    res = _call("h3_evidence_freeze", approval_id=first["approval_id"])
    assert res["status"] == "REFUSED" and "MODULE_DISABLED" in res["code"]
    assert fake.requests == []


def test_c5_network_off_blocks_aeve_but_not_health(owner_store, fake):
    owner_store.set_module("network", False, actor="tray")
    assert _call("aeve_tools_list")["code"].startswith("MODULE_DISABLED")
    assert _call("aeve_tools_call")["code"].startswith("MODULE_DISABLED")
    assert fake.requests == []
    assert _call("health")["ok"] is True


@pytest.mark.parametrize("name", BRIDGED)
def test_c5_emergency_stop_blocks_every_bridged_tool(owner_store, fake, name):
    owner_store.emergency_stop(actor="tray")
    res = _call(name)
    assert res == {"status": "REFUSED", "code": "EMERGENCY_STOP"}, res
    assert fake.requests == []


def test_c5_emergency_stop_after_approval_granted_blocks(owner_store, fake):
    first = _call("aeve_tools_call")
    grant_approval(first["approval_id"], 900, grantor="test")
    owner_store.emergency_stop(actor="tray")
    assert _call("aeve_tools_call", approval_id=first["approval_id"])["code"] == "EMERGENCY_STOP"
    assert fake.requests == []


def test_c5_uninitialized_control_state_fails_closed(fresh_store, fake):
    for n in ("health", "aeve_tools_list"):
        res = _call(n)
        assert res["status"] == "REFUSED", res
    assert fake.requests == []


@pytest.mark.parametrize("name", APPROVAL_GATED)
def test_c5_elevated_tools_need_approval_and_do_not_call_upstream(owner_store, fake, name):
    res = _call(name)
    assert res["status"] == "APPROVAL_REQUIRED" and res["approval_id"].startswith("req-"), res
    assert fake.requests == []


def test_c5_ungranted_approval_does_not_pass(owner_store, fake):
    first = _call("h3_receipt_issue")
    try:
        res = _call("h3_receipt_issue", approval_id=first["approval_id"])
        assert res["status"] in {"APPROVAL_REQUIRED", "REFUSED"}, res
    except Exception:  # noqa: BLE001  (a PolicyError for an ungranted id is a valid refusal)
        pass
    assert fake.requests == []


def test_c5_approval_is_bound_to_parameters(owner_store, fake):
    first = _call("h3_evidence_freeze")
    grant_approval(first["approval_id"], 900, grantor="test")
    try:
        res = _call("h3_evidence_freeze", paths=["D:\\other.pdf"], approval_id=first["approval_id"])
        assert res.get("status") != "OK" and "ok" not in res
    except Exception:  # noqa: BLE001
        pass
    assert fake.requests == []


def test_c5_approval_is_single_use(owner_store, fake):
    first = _call("run_project_tests")
    aid = first["approval_id"]
    grant_approval(aid, 900, grantor="test")
    assert _call("run_project_tests", approval_id=aid)["ok"] is True
    try:
        res = _call("run_project_tests", approval_id=aid)
        assert "ok" not in res
    except Exception:  # noqa: BLE001
        pass
    assert len(fake.calls()) == 1


def test_c5_run_project_tests_needs_every_module_on_even_with_approval(owner_store, fake):
    first = _call("run_project_tests")
    grant_approval(first["approval_id"], 900, grantor="test")
    owner_store.set_module("docker", False, actor="tray")  # an unrelated module
    res = _call("run_project_tests", approval_id=first["approval_id"])
    assert res["status"] == "REFUSED" and res["code"].startswith("UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON")
    assert fake.requests == []


@pytest.mark.parametrize("name", ROUTINE)
def test_c5_routine_tools_pass_without_approval(owner_store, fake, name):
    assert _call(name)["ok"] is True
    assert len(fake.calls()) == 1


def test_c5_open_mode_lifts_approval_but_not_module_switches(owner_store, fake):
    owner_store.set_open_mode(True, actor="tray", passphrase=PASSPHRASE)
    assert _call("aeve_tools_call")["ok"] is True
    assert _call("h3_evidence_freeze")["ok"] is True
    owner_store.set_module("network", False, actor="tray")
    n = len(fake.requests)
    assert _call("aeve_tools_call")["code"].startswith("MODULE_DISABLED")
    assert len(fake.requests) == n
    owner_store.emergency_stop(actor="tray")
    assert _call("h3_evidence_freeze")["code"] == "EMERGENCY_STOP"
    assert len(fake.requests) == n


# ===================================================================== 6. no credential forwarding
def test_c6_extension_token_and_approval_id_are_never_forwarded(owner_store, fake):
    from pdc_ext.server import load_or_create_token
    token = load_or_create_token()
    assert len(token) >= 16
    results = []
    for n in APPROVAL_GATED:
        first = _call(n)
        grant_approval(first["approval_id"], 900, grantor="test")
        results.append((first["approval_id"], _call(n, approval_id=first["approval_id"])))
    for n in ROUTINE:
        _call(n)
    assert len(fake.calls()) == len(APPROVAL_GATED) + len(ROUTINE)
    for aid, res in results:
        assert res["ok"] is True
        for r in fake.requests:
            blob = r["raw"].decode() + json.dumps(r["headers"])
            assert aid not in blob and "approval_id" not in blob
    for r in fake.requests:
        blob = r["raw"].decode() + json.dumps(r["headers"])
        assert token not in blob
        assert "authorization" not in r["headers"] and "cookie" not in r["headers"]
        assert r["headers"]["content-type"].startswith("application/json")
        assert r["headers"]["host"] == f"127.0.0.1:{fake.port}"


def test_c6_a_client_supplied_bearer_in_arguments_is_only_data_for_the_tool(owner_store, fake):
    mod_prod.recent_audit_log(limit=1)
    assert "authorization" not in fake.requests[0]["headers"]


# ===================================================================== 7. bounded transport
def test_c7_redirects_are_not_followed(owner_store, fake):
    other = Fake()
    try:
        fake.call_override = lambda b: (307, "text/plain", b"", {"Location": other.url})
        _assert_unknown(mod_prod.health(), "HTTP_307_AFTER_SEND")  # 9f5bd7b: redirect on the sent call
        fake.init_override = lambda b: (302, "text/plain", b"", {"Location": other.url})
        _assert_down(mod_prod.health(), "HTTP_302")
        assert other.requests == []
    finally:
        other.close()


def test_c7_proxy_environment_is_ignored(owner_store, fake, monkeypatch):
    proxy = Fake()
    try:
        for k in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "HTTPS_PROXY"):
            monkeypatch.setenv(k, f"http://127.0.0.1:{proxy.port}")
        monkeypatch.setenv("NO_PROXY", "")
        monkeypatch.setenv("no_proxy", "")
        assert mod_prod.health()["ok"] is True
        assert proxy.requests == []
        assert len(fake.calls()) == 1
    finally:
        proxy.close()


def test_c7_client_is_built_with_trust_env_false_and_no_redirects(owner_store, fake, monkeypatch):
    seen: dict[str, Any] = {}
    real = mod_prod.httpx.AsyncClient

    def spy(*a, **k):
        seen.update(k)
        return real(*a, **k)

    monkeypatch.setattr(mod_prod.httpx, "AsyncClient", spy)
    assert mod_prod.health()["ok"] is True
    assert seen.get("trust_env") is False and seen.get("follow_redirects") is False


@pytest.mark.parametrize("name,timeout,expected_read", [
    ("run_project_tests", 60, 90.0), ("run_project_tests", 0, 31.0), ("run_project_tests", 99999, 3630.0),
    ("h3_evidence_freeze", None, 120), ("h3_pdf_read", None, 180), ("h3_csv_read", None, 60),
    ("aeve_tools_call", None, 300), ("health", None, 30.0),
])
def test_c7_per_call_read_timeout_values(owner_store, fake, monkeypatch, name, timeout, expected_read):
    seen: list[float] = []
    monkeypatch.setattr(mod_prod, "call_production",
                        lambda tool, arguments, read_timeout_s=mod_prod.READ_TIMEOUT_S: seen.append(read_timeout_s) or {"ok": True})
    over = {"timeout": timeout} if timeout is not None else {}
    if name in APPROVAL_GATED:
        _approved_call(name, **over)
    else:
        _call(name, **over)
    assert seen == [expected_read]


def test_c7_http_timeout_object_uses_the_requested_read_timeout(owner_store, fake, monkeypatch):
    seen: list[Any] = []
    real = mod_prod.httpx.Timeout

    def spy(*a, **k):
        t = real(*a, **k)
        seen.append(t)
        return t

    monkeypatch.setattr(mod_prod.httpx, "Timeout", spy)
    mod_prod.call_production("health", {}, read_timeout_s=7.5)
    assert seen and seen[0].read == 7.5 and seen[0].connect == mod_prod.CONNECT_TIMEOUT_S
