"""PDC-AEVE-02 / PM-S6-01: successful AEVE results must not be reported as failures by the extension bridge.

Written from acceptance criteria V1-V5. The response dicts are REAL: the production ``AeveBridge`` runs in-process
over the pinned runtime clone (read only) for the read-only AEVE tools; ``aeve.task.begin`` is never called against
a runtime. Those dicts then travel over a real FastMCP stateless json_response app (settings of
personal_dc/server.py) or the local JSON-RPC fake of test_ext41, through the gated ``aeve_tools_call``, so both the
returned value and the audit classification are observed. Nothing here talks to 18765/18790/18791.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Iterator
from unittest import mock

import pytest

from personal_dc import aeve_bridge
from pdc_ext import mod_prod
from tests_ext.conftest import audit_lines
from tests_ext.test_ext41_prod_bridge import PRODUCTION_PORTS, Fake, _approved_call, _free_port, _mcp_result

CLONE = Path(r"D:\Repo\AEVE_runtime\6787c8db")
BRIDGE_CONFIG = json.loads((Path(__file__).resolve().parents[1] / "config" / "aeve_bridge.json").read_text("utf-8-sig"))
BUNDLE_LIMIT = 750_000  # composition_contract.task_composition_protocol.max_contract_bytes_per_bundle

# tool -> (bridge status on success, payload schema, required payload fields) -- from criteria + runtime source
LISTED = {
    "aeve.routes.list": ("AVAILABLE", "e12.routes.v2", ("routes", "catalog_sha256")),
    "aeve.profile.get": ("AVAILABLE", "e12.profile-contract.v2", ("contract_utf8", "contract_sha256")),
    "aeve.profiles.compose": ("AVAILABLE", "e12.profile-bundle.v3", ("bundle", "composition_sha256")),
    "aeve.profiles.list": ("UNREPORTED", "e12.profiles.v1", ("profiles", "count")),
}
NON_OK_FOR = {"AVAILABLE": "UPSTREAM_ERROR", "UNREPORTED": "UPSTREAM_OUTCOME_UNKNOWN"}
UNLISTED = ["aeve.task.begin", "aeve.task.get", "aeve.task.finish", "aeve.project.snapshot", "aeve.no.such.tool"]


# ------------------------------------------------------------------------------------------ real runtime
@contextlib.contextmanager
def _runtime(root: Path) -> Iterator[aeve_bridge.AeveBridge]:
    """A real AeveBridge over ``root``; only configuration lookup is patched. Import state is restored."""
    def aeve_names() -> list[str]:
        return [n for n in sys.modules if n == "aeve" or n.startswith("aeve.")]

    saved = {n: sys.modules.pop(n) for n in aeve_names()}
    saved_pins = dict(aeve_bridge._PINNED_AEVE_MODULES)
    aeve_bridge._PINNED_AEVE_MODULES.clear()
    meta = [f for f in sys.meta_path if not isinstance(f, aeve_bridge._AevePinnedFinder)]
    try:
        with mock.patch.object(sys, "meta_path", meta), \
                mock.patch.object(aeve_bridge, "load_json", lambda name: dict(BRIDGE_CONFIG)), \
                mock.patch.object(aeve_bridge, "projects_config", lambda: {"projects": {"AEVE": str(root)}}), \
                mock.patch.object(aeve_bridge, "project_path", lambda raw: Path(raw)):
            yield aeve_bridge.AeveBridge()
    finally:
        for n in aeve_names():
            sys.modules.pop(n)
        sys.modules.update(saved)
        aeve_bridge._PINNED_AEVE_MODULES.clear()
        aeve_bridge._PINNED_AEVE_MODULES.update(saved_pins)


def _catalog() -> dict[str, Any]:
    return json.loads((CLONE / "config" / "profile_routes.json").read_text("utf-8"))


def _compose_request(route: dict[str, Any], role: str, matched: bool = False,
                     candidates: bool = False) -> dict[str, Any]:
    binding = _catalog()["composition_contract"]["role_bindings"].get(role, {"conditional_skills": []})
    ids = sorted({c["condition_id"] for c in binding["conditional_skills"]})
    request: dict[str, Any] = {
        "intent": route["intent"], "primary_role_id": role, "selection_reason": "Functional test selection.",
        "condition_results": [{"condition_id": i, "matched": matched, "reason": "Test fact."} for i in ids]}
    if candidates:
        blocked = {c["skill_id"] for c in binding["conditional_skills"] if not matched}
        request["route_skill_candidates"] = [{"skill_id": s, "reason": "Test candidate."}
                                             for s in route["skills"] if s not in blocked][:2]
    return request


MAIN_ROUTE = _catalog()["routes"][0]
MAIN_ROLE = MAIN_ROUTE["roles"][0]
ARGUMENTS: dict[str, dict[str, Any]] = {
    "aeve.routes.list": {},
    "aeve.profiles.list": {},
    "aeve.profile.get": {"profile_id": MAIN_ROLE},
    "aeve.profiles.compose": _compose_request(MAIN_ROUTE, MAIN_ROLE),
}


@pytest.fixture(scope="module")
def real() -> dict[str, Any]:
    out: dict[str, Any] = {}
    with _runtime(CLONE) as bridge:
        out["tools_list"] = bridge.list_tools()
        assert out["tools_list"]["status"] == "COMPLETE", out["tools_list"]
        for tool, args in ARGUMENTS.items():
            out[tool] = bridge.call_tool(tool, args)
        out["fail.unknown_profile"] = bridge.call_tool("aeve.profile.get", {"profile_id": "no-such-profile"})
        out["fail.unknown_intent"] = bridge.call_tool(
            "aeve.profiles.compose", {**ARGUMENTS["aeve.profiles.compose"], "intent": "no_such_intent"})
        out["fail.unknown_field"] = bridge.call_tool(
            "aeve.profiles.compose", {**ARGUMENTS["aeve.profiles.compose"], "surprise": 1})
        out["fail.unknown_tool"] = bridge.call_tool("aeve.no.such.tool", {})
        out["fail.excluded_tool"] = bridge.call_tool("aeve.source.read", {})
        # sweep of every registered profile and every route/role composition
        sweep: list[tuple[str, str, dict[str, Any]]] = []
        listed = json.loads(out["aeve.profiles.list"]["content"][0]["text"])
        for p in listed["profiles"]:
            sweep.append(("aeve.profile.get", p["id"], bridge.call_tool("aeve.profile.get", {"profile_id": p["id"]})))
        for route in _catalog()["routes"]:
            for role in route["roles"]:
                for matched in (False, True):
                    for cand in (False, True):
                        res = bridge.call_tool("aeve.profiles.compose", _compose_request(route, role, matched, cand))
                        sweep.append(("aeve.profiles.compose", f"{route['intent']}/{role}/{matched}/{cand}", res))
        out["sweep"] = sweep
    return out


def _payload(result: dict[str, Any]) -> Any:
    return json.loads(result["content"][0]["text"])


def _with_payload(result: dict[str, Any], payload: Any) -> dict[str, Any]:
    out = copy.deepcopy(result)
    out["content"][0]["text"] = json.dumps(payload)
    return out


# ------------------------------------------------------------------------------------------ servers
@pytest.fixture(autouse=True)
def _never_production(monkeypatch):
    monkeypatch.setenv("PDC_EXT_PROD_URL", "http://127.0.0.1:1/mcp")
    monkeypatch.delenv("PDC_EXT_PORT", raising=False)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(k, raising=False)


@pytest.fixture(scope="module")
def fastmcp_server():
    """A real FastMCP app; ``holder['result']`` is what the production tool function returns."""
    import uvicorn
    from mcp.server.fastmcp import FastMCP

    holder: dict[str, Any] = {"calls": []}
    port = _free_port()
    assert port not in PRODUCTION_PORTS
    m = FastMCP("fake-prod", host="127.0.0.1", port=port, stateless_http=True, json_response=True)

    @m.tool()
    async def aeve_tools_call(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        holder["calls"].append((tool_name, arguments))
        return holder["result"]

    @m.tool()
    def aeve_tools_list() -> dict[str, Any]:
        return holder["result"]

    srv = uvicorn.Server(uvicorn.Config(m.streamable_http_app(), host="127.0.0.1", port=port,
                                        log_level="error", lifespan="on"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    assert srv.started
    holder["url"] = f"http://127.0.0.1:{port}/mcp"
    yield holder
    srv.should_exit = True
    thread.join(5)


@pytest.fixture
def wire(fastmcp_server, monkeypatch, owner_store):
    monkeypatch.setenv("PDC_EXT_PROD_URL", fastmcp_server["url"])
    fastmcp_server["calls"].clear()
    return fastmcp_server


@pytest.fixture
def fake(monkeypatch, owner_store):
    f = Fake()
    monkeypatch.setenv("PDC_EXT_PROD_URL", f.url)
    yield f
    f.close()


def _bridged(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return _approved_call("aeve_tools_call", tool_name=tool, arguments=arguments)


def _done(tool: str) -> list[dict[str, Any]]:
    records = [json.loads(x) for x in audit_lines()]
    return [r for r in records if r.get("event") == "done" and (r.get("details") or {}).get("tool") == tool]


def _assert_audited(tool: str, before: int, status: str) -> None:
    new = _done(tool)[before:]
    assert [r["status"] for r in new] == [status], new


# ------------------------------------------------------------------------------------------ real shapes
@pytest.mark.parametrize("tool", list(LISTED))
def test_real_success_shape_matches_the_criteria(real, tool):
    status, schema, fields = LISTED[tool]
    res = real[tool]
    assert (res["status"], res["operation_status"]) == (status, status)
    assert (res["bridge_status"], res["transport_status"], res["mcp_result_status"]) == (
        "COMPLETE", "RECEIVED", "COMPLETE")
    assert res["tool_name"] == tool and res.get("isError") is False and len(res["content"]) == 1
    payload = _payload(res)
    assert payload["schema_version"] == schema and set(fields) <= set(payload)
    assert ("status" in payload) is (status == "AVAILABLE")


# ------------------------------------------------------------------------------------------ V1 / V2
@pytest.mark.parametrize("tool", list(LISTED))
def test_v1_v2_real_success_over_fastmcp_is_unchanged_and_audited_ok(real, wire, tool):
    wire["result"] = real[tool]
    before = len(_done("aeve_tools_call"))
    got = _bridged(tool, ARGUMENTS[tool])
    assert got == real[tool]
    assert wire["calls"] == [(tool, ARGUMENTS[tool])]
    _assert_audited("aeve_tools_call", before, "OK")


@pytest.mark.parametrize("tool", list(LISTED))
def test_v1_v2_text_only_wire_shape_is_unchanged_and_audited_ok(real, fake, tool):
    fake.call_result = lambda t, a: _mcp_result(real[tool], structured=False)
    before = len(_done("aeve_tools_call"))
    assert _bridged(tool, ARGUMENTS[tool]) == real[tool]
    _assert_audited("aeve_tools_call", before, "OK")


def test_v1_profile_get_body_matches_its_hash_after_the_wire(real, wire):
    wire["result"] = real["aeve.profile.get"]
    payload = _payload(_bridged("aeve.profile.get", ARGUMENTS["aeve.profile.get"]))
    assert hashlib.sha256(payload["contract_utf8"].encode("utf-8")).hexdigest() == payload["contract_sha256"]


def test_v1_every_real_profile_and_composition_is_classified_by_its_runtime_status(real):
    seen = {"AVAILABLE": 0, "other": 0}
    wrong = []
    for tool, label, res in real["sweep"]:
        status = _payload(res)["status"]
        got = mod_prod._normalize_outcome("aeve_tools_call", copy.deepcopy(res), tool)
        if status == "AVAILABLE":
            seen["AVAILABLE"] += 1
            if got != res:
                wrong.append((tool, label, got.get("status")))
        else:
            seen["other"] += 1
            if got["status"] != "UPSTREAM_ERROR" or got["code"] != "AEVE_" + status:
                wrong.append((tool, label, status, got.get("status")))
    print("sweep:", seen)
    assert seen["AVAILABLE"] > 50
    assert not wrong, wrong[:10]


# ------------------------------------------------------------------------------------------ V3
@pytest.fixture(scope="module")
def big() -> Iterator[dict[str, Any]]:
    """A private copy of the runtime with the three contracts of the main composition inflated; the pinned Python
    sources are byte-identical, so the real runtime composes the large bundle itself."""
    tmp = Path(tempfile.mkdtemp(prefix="pdc_aeve02_big_"))
    try:
        root = tmp / "runtime"
        shutil.copytree(CLONE, root, ignore=shutil.ignore_patterns(".git", "__pycache__", "reports"))
        request = _compose_request(MAIN_ROUTE, MAIN_ROLE, matched=True)
        with _runtime(root) as bridge:
            small = _payload(bridge.call_tool("aeve.profiles.compose", request))
            assert small["status"] == "AVAILABLE", small
            count = len(small["bundle"])
            assert count >= 3, count
            used = sum(len(i["contract_utf8"].encode("utf-8")) for i in small["bundle"])
            extra = (BUNDLE_LIMIT - 1000 - used) // count
            line = 'Rule: keep "quoted" text, paths C:\\x\\y, password: hunter2 and Cyrillic \u043f\u0440\u0430\u0432\u0438\u043b\u043e unchanged.\n'
            filler = line * (extra // len(line.encode("utf-8")))
            for item in small["bundle"]:
                with (root / item["contract_path"]).open("ab") as fh:
                    fh.write(("\n" + filler).encode("utf-8"))
            ok = bridge.call_tool("aeve.profiles.compose", request)
            single = bridge.call_tool("aeve.profile.get", {"profile_id": MAIN_ROLE})
            for item in small["bundle"]:
                with (root / item["contract_path"]).open("ab") as fh:
                    fh.write(("x" * 2000 + "\n").encode("utf-8"))
            over = bridge.call_tool("aeve.profiles.compose", request)
        yield {"request": request, "ok": ok, "single": single, "over": over}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _bundle_bytes(result: dict[str, Any]) -> int:
    return sum(len(i["contract_utf8"].encode("utf-8")) for i in _payload(result)["bundle"])


def test_v3_near_limit_bundle_over_fastmcp_is_byte_identical_and_audited_ok(big, wire):
    size = _bundle_bytes(big["ok"])
    assert BUNDLE_LIMIT - 5000 < size <= BUNDLE_LIMIT, size
    wire["result"] = big["ok"]
    before = len(_done("aeve_tools_call"))
    got = _bridged("aeve.profiles.compose", big["request"])
    wire_len = len(json.dumps(big["ok"]).encode("utf-8"))
    print("bundle bytes:", size, "serialized result bytes:", wire_len)
    assert got.get("status") == "AVAILABLE", {k: got.get(k) for k in ("status", "code")}
    assert got["content"][0]["text"] == big["ok"]["content"][0]["text"]
    assert got == big["ok"]
    for item in _payload(got)["bundle"]:
        assert hashlib.sha256(item["contract_utf8"].encode("utf-8")).hexdigest() == item["contract_sha256"]
    _assert_audited("aeve_tools_call", before, "OK")


def test_v3_long_single_profile_is_unchanged(big, wire):
    assert len(big["single"]["content"][0]["text"]) > 100_000
    wire["result"] = big["single"]
    assert _bridged("aeve.profile.get", {"profile_id": MAIN_ROLE}) == big["single"]


def test_v3_real_over_limit_composition_stays_an_error(big, wire):
    assert _payload(big["over"])["reason"] == "PROFILE_BUNDLE_SIZE_LIMIT"
    wire["result"] = big["over"]
    before = len(_done("aeve_tools_call"))
    got = _bridged("aeve.profiles.compose", big["request"])
    assert (got["status"], got["code"]) == ("UPSTREAM_ERROR", "AEVE_NOT_COVERED")
    _assert_audited("aeve_tools_call", before, "UPSTREAM_ERROR")


# ------------------------------------------------------------------------------------------ V4
@pytest.mark.parametrize("requested", UNLISTED)
@pytest.mark.parametrize("source", ["aeve.routes.list", "aeve.profiles.list"])
def test_v4_listed_success_shape_under_an_unlisted_tool_is_not_ok(real, wire, source, requested):
    """The fake answers for the unlisted name; no runtime call of that tool is ever made."""
    wire["result"] = {**real[source], "tool_name": requested}
    expected = NON_OK_FOR[LISTED[source][0]]
    before = len(_done("aeve_tools_call"))
    assert _bridged(requested, {})["status"] == expected
    _assert_audited("aeve_tools_call", before, expected)


@pytest.mark.parametrize("requested,answered", [(a, b) for a in LISTED for b in LISTED if a != b])
def test_v4_answer_of_another_listed_tool_is_not_ok(real, requested, answered):
    expected = NON_OK_FOR[LISTED[answered][0]]
    # the whole answer belongs to another tool
    got = mod_prod._normalize_outcome("aeve_tools_call", copy.deepcopy(real[answered]), requested)
    assert got["status"] == expected
    # the envelope claims the requested tool but carries the other tool's payload and status
    relabelled = {**copy.deepcopy(real[answered]), "tool_name": requested}
    assert mod_prod._normalize_outcome("aeve_tools_call", relabelled, requested)["status"] == expected


@pytest.mark.parametrize("requested", [None, "", 7, ["aeve.routes.list"], "AEVE.ROUTES.LIST", "aeve.routes.list "])
def test_v4_missing_or_inexact_requested_name_is_not_ok(real, requested):
    got = mod_prod._normalize_outcome("aeve_tools_call", copy.deepcopy(real["aeve.routes.list"]), requested)
    assert got["status"] == "UPSTREAM_ERROR"


_DROP = object()
ENVELOPE = [
    ("tool_name", "aeve.task.get"), ("tool_name", _DROP),
    ("bridge_status", "ERROR"), ("bridge_status", "BLOCKED"), ("bridge_status", _DROP),
    ("transport_status", "ERROR"), ("transport_status", "NOT_RUN"), ("transport_status", _DROP),
    ("mcp_result_status", "ERROR"), ("mcp_result_status", _DROP),
    ("operation_status", "NOT_RUN"), ("operation_status", _DROP),
    ("isError", True), ("isError", "false"),
    ("error", {"message": "boom"}), ("error", None),
]


@pytest.mark.parametrize("key,value", ENVELOPE, ids=[f"{k}-{'drop' if v is _DROP else v}" for k, v in ENVELOPE])
@pytest.mark.parametrize("tool", list(LISTED))
def test_v4_broken_envelope_is_not_ok(real, tool, key, value):
    res = copy.deepcopy(real[tool])
    if value is _DROP:
        del res[key]
    else:
        res[key] = value
    assert mod_prod._normalize_outcome("aeve_tools_call", res, tool)["status"] == NON_OK_FOR[LISTED[tool][0]]


def _broken_payloads(tool: str, result: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    status, _, fields = LISTED[tool]
    good = _payload(result)
    yield "wrong schema", _with_payload(result, {**good, "schema_version": good["schema_version"] + "0"})
    yield "no schema", _with_payload(result, {k: v for k, v in good.items() if k != "schema_version"})
    yield "error in payload", _with_payload(result, {**good, "error": "boom"})
    for name in fields:
        yield f"missing {name}", _with_payload(result, {k: v for k, v in good.items() if k != name})
        for bad in (None, {}, 1.5, True):
            yield f"{name}={bad!r}", _with_payload(result, {**good, name: bad})
    if status == "UNREPORTED":
        for bad in ("UNREPORTED", "AVAILABLE", "COMPLETE", "ERROR", None):
            yield f"status present {bad}", _with_payload(result, {**good, "status": bad})
    else:
        yield "payload status missing", _with_payload(result, {k: v for k, v in good.items() if k != "status"})
        for bad in ("ERROR", "COMPLETE", "available", None):
            yield f"payload status {bad}", _with_payload(result, {**good, "status": bad})
    yield "payload is a list", _with_payload(result, [good])
    text = result["content"][0]
    for label, content in (
            ("non-JSON", [{**text, "text": "not json"}]), ("truncated JSON", [{**text, "text": text["text"][:-5]}]),
            ("deep JSON", [{**text, "text": "[" * 200_000}]), ("two items", [text, text]), ("no items", []),
            ("not a list", text), ("wrong type", [{**text, "type": "image"}]),
            ("text not str", [{"type": "text", "text": good}]), ("item not dict", [text["text"]])):
        yield label, {**result, "content": content}
    yield "content missing", {k: v for k, v in result.items() if k != "content"}


@pytest.mark.parametrize("tool", list(LISTED))
def test_v4_malformed_payload_is_not_ok(real, tool):
    wrong = []
    for label, res in _broken_payloads(tool, real[tool]):
        got = mod_prod._normalize_outcome("aeve_tools_call", copy.deepcopy(res), tool)["status"]
        if got != NON_OK_FOR[LISTED[tool][0]]:
            wrong.append((label, got))
    assert not wrong, wrong


@pytest.mark.parametrize("tool", list(LISTED))
def test_v4_wrong_schema_over_fastmcp_is_audited_non_ok(real, wire, tool):
    wire["result"] = _with_payload(real[tool], {**_payload(real[tool]), "schema_version": "e12.other.v9"})
    expected = NON_OK_FOR[LISTED[tool][0]]
    before = len(_done("aeve_tools_call"))
    assert _bridged(tool, ARGUMENTS[tool])["status"] == expected
    _assert_audited("aeve_tools_call", before, expected)


@pytest.mark.parametrize("source", ["aeve.routes.list", "aeve.profiles.list"])
def test_v4_tools_list_never_accepts_a_listed_shape(real, wire, source):
    wire["result"] = real[source]
    expected = NON_OK_FOR[LISTED[source][0]]
    before = len(_done("aeve_tools_list"))
    assert mod_prod.aeve_tools_list()["status"] == expected
    _assert_audited("aeve_tools_list", before, expected)
    assert mod_prod._normalize_outcome("aeve_tools_list", copy.deepcopy(real[source]), source)["status"] == expected


# ------------------------------------------------------------------------------------------ V5
REAL_FAILURES = [
    ("fail.unknown_profile", "aeve.profile.get", "AEVE_NOT_FOUND"),
    ("fail.unknown_intent", "aeve.profiles.compose", "AEVE_NOT_COVERED"),
    ("fail.unknown_field", "aeve.profiles.compose", "AEVE_INVALID"),
    ("fail.unknown_tool", "aeve.no.such.tool", "AEVE_BLOCKED"),
    ("fail.excluded_tool", "aeve.source.read", "AEVE_BLOCKED"),
]


@pytest.mark.parametrize("key,tool,code", REAL_FAILURES, ids=[f[0] for f in REAL_FAILURES])
def test_v5_real_failure_stays_an_error(real, wire, key, tool, code):
    wire["result"] = real[key]
    before = len(_done("aeve_tools_call"))
    got = _bridged(tool, {})
    assert (got["status"], got["code"]) == ("UPSTREAM_ERROR", code)
    _assert_audited("aeve_tools_call", before, "UPSTREAM_ERROR")


@pytest.mark.parametrize("kind,expected", [
    (aeve_bridge._AeveDispatchTimedOut, "UPSTREAM_OUTCOME_UNKNOWN"),
    (aeve_bridge._AeveDispatchQuarantined, "UPSTREAM_OUTCOME_UNKNOWN"),
    (aeve_bridge._AeveDispatchBusy, "UPSTREAM_ERROR"),
])
def test_v5_real_dispatch_state_shapes(wire, kind, expected):
    wire["result"] = aeve_bridge.AeveBridge()._dispatch_state_error(kind("x"))
    before = len(_done("aeve_tools_call"))
    assert _bridged("aeve.routes.list", {})["status"] == expected
    _assert_audited("aeve_tools_call", before, expected)


def test_v5_real_tools_list_complete_is_unchanged_and_ok(real, wire):
    wire["result"] = real["tools_list"]
    before = len(_done("aeve_tools_list"))
    assert mod_prod.aeve_tools_list() == real["tools_list"]
    _assert_audited("aeve_tools_list", before, "OK")


@pytest.mark.parametrize("tool", ["aeve.task.get", "aeve.routes.list", "aeve.profiles.list"])
def test_v5_complete_success_is_unchanged_and_ok(wire, tool):
    wire["result"] = {"status": "COMPLETE", "operation_status": "COMPLETE", "bridge_status": "COMPLETE",
                      "transport_status": "RECEIVED", "mcp_result_status": "COMPLETE", "tool_name": tool,
                      "content": [{"type": "text", "text": "y" * 5000}], "isError": False}
    before = len(_done("aeve_tools_call"))
    assert _bridged(tool, {}) == wire["result"]
    _assert_audited("aeve_tools_call", before, "OK")


@pytest.mark.parametrize("status", ["AVAILABLE", "UNREPORTED", "BLOCKED"])
def test_v5_non_aeve_tool_is_not_normalised(real, fake, status):
    body = {"status": status, "tool_name": "aeve.routes.list", "long": "z" * 5000}
    fake.call_result = lambda t, a: _mcp_result(body)
    assert mod_prod.health() == body
    assert mod_prod._normalize_outcome("h3_csv_read", dict(body), "aeve.routes.list") == body
