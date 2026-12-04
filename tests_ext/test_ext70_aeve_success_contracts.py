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
from pdc_ext import gate, mod_prod
from tests_ext.conftest import PASSPHRASE, audit_lines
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


def _complete_non_json(tool: str) -> dict[str, Any]:
    return {"status": "COMPLETE", "operation_status": "COMPLETE", "bridge_status": "COMPLETE",
            "transport_status": "RECEIVED", "mcp_result_status": "COMPLETE", "tool_name": tool,
            "content": [{"type": "text", "text": "y" * 5000}], "isError": False}


def _complete_json(tool: str) -> dict[str, Any]:
    # profile_runtime.task_view success shape with a long field
    payload = {"status": "COMPLETE", "task": {"task_id": "a" * 32, "label": "y" * 5000}}
    return {**_complete_non_json(tool), "content": [{"type": "text", "text": json.dumps(payload)}]}


@pytest.mark.parametrize("tool", ["aeve.task.get"])
def test_v5_complete_success_is_unchanged_and_ok(wire, tool):
    wire["result"] = _complete_json(tool)
    before = len(_done("aeve_tools_call"))
    assert _bridged(tool, {}) == wire["result"]
    _assert_audited("aeve_tools_call", before, "OK")


@pytest.mark.parametrize("tool", ["aeve.task.get", "aeve.routes.list", "aeve.profiles.list"])
def test_v5_complete_non_json_is_rejected(wire, tool):
    wire["result"] = _complete_non_json(tool)
    before = len(_done("aeve_tools_call"))
    got = _bridged(tool, {})
    assert got["status"] == "UPSTREAM_OUTCOME_UNKNOWN", got
    _assert_audited("aeve_tools_call", before, "UPSTREAM_OUTCOME_UNKNOWN")


@pytest.mark.parametrize("status", ["AVAILABLE", "UNREPORTED", "BLOCKED"])
def test_v5_non_aeve_tool_is_not_normalised(real, fake, status):
    body = {"status": status, "tool_name": "aeve.routes.list", "long": "z" * 5000}
    fake.call_result = lambda t, a: _mcp_result(body)
    assert mod_prod.health() == body
    assert mod_prod._normalize_outcome("h3_csv_read", dict(body), "aeve.routes.list") == body


# ------------------------------------------------------------------------------------------ criterion 1
def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


OTHER_SHA = _sha("some other text")
BAD_HASHES = [("empty", ""), ("short", OTHER_SHA[:63]), ("long", OTHER_SHA + "0"), ("not hex", "z" * 64),
              ("prefixed", "sha256:" + OTHER_SHA), ("word", "not-a-hash")]


def _invalid_profile_get(p: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    body = p["contract_utf8"]
    yield "sha of another text", {**p, "contract_sha256": OTHER_SHA}
    yield "sha of utf-16 bytes", {**p, "contract_sha256": hashlib.sha256(body.encode("utf-16")).hexdigest()}
    yield "body altered", {**p, "contract_utf8": body + "x"}
    yield "body truncated", {**p, "contract_utf8": body[:-1]}
    for label, bad in BAD_HASHES:
        yield f"sha {label}", {**p, "contract_sha256": bad}


def _invalid_compose(p: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    bundle, ids = p["bundle"], p["selected_profile_ids"]
    first, rest = bundle[0], bundle[1:]
    name = first["profile_id"]
    yield "empty bundle", {**p, "bundle": []}
    yield "empty bundle, ids and hashes emptied too", {
        **p, "bundle": [], "selected_profile_ids": [], "expected_profile_hashes": {},
        "expected_profile_source_hashes": {}}
    yield "body altered", {**p, "bundle": [{**first, "contract_utf8": first["contract_utf8"] + "x"}, *rest]}
    yield "item and expected hash agree but both wrong", {
        **p, "bundle": [{**first, "contract_sha256": OTHER_SHA}, *rest],
        "expected_profile_hashes": {**p["expected_profile_hashes"], name: OTHER_SHA}}
    yield "expected hash differs", {**p, "expected_profile_hashes": {**p["expected_profile_hashes"], name: OTHER_SHA}}
    yield "expected source hash differs", {
        **p, "expected_profile_source_hashes": {**p["expected_profile_source_hashes"], name: OTHER_SHA}}
    yield "expected hashes empty", {**p, "expected_profile_hashes": {}}
    yield "selected ids reversed", {**p, "selected_profile_ids": ids[::-1]}
    yield "selected ids short", {**p, "selected_profile_ids": ids[:-1]}
    yield "selected ids extra", {**p, "selected_profile_ids": [*ids, "ghost"]}
    yield "other primary role", {**p, "primary_role_id": "ghost"}
    yield "item id unknown to the id list", {**p, "bundle": [first, *rest[:-1], {**rest[-1], "profile_id": "ghost"}]}
    yield "duplicate item", {**p, "bundle": [*bundle, bundle[-1]], "selected_profile_ids": [*ids, ids[-1]]}
    yield "item missing from bundle", {**p, "bundle": bundle[:-1]}
    yield "item not an object", {**p, "bundle": [name]}
    for label, bad in BAD_HASHES:
        yield f"composition sha {label}", {**p, "composition_sha256": bad}


def _invalid_profiles_list(p: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    n = len(p["profiles"])
    yield "negative count", {**p, "count": -1}
    yield "negative count, no profiles", {**p, "count": -1, "profiles": []}
    yield "negated count", {**p, "count": -n}
    yield "count zero", {**p, "count": 0}
    yield "count one more", {**p, "count": n + 1}
    yield "count one less", {**p, "count": n - 1}
    yield "profile dropped", {**p, "profiles": p["profiles"][:-1]}


def _invalid_routes(p: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    good = p["routes"][0]
    others = p["routes"][1:]
    for label, bad in (
            ("a number", 1), ("a string", "route"), ("a list", []), ("an empty object", {}),
            ("blank intent", {**good, "intent": " "}), ("numeric intent", {**good, "intent": 5}),
            ("no intent", {k: v for k, v in good.items() if k != "intent"}),
            ("empty roles", {**good, "roles": []}), ("roles a string", {**good, "roles": "role"}),
            ("numeric role", {**good, "roles": [1]}), ("blank role", {**good, "roles": [""]}),
            ("no roles", {k: v for k, v in good.items() if k != "roles"}),
            ("skills a string", {**good, "skills": "skill"}), ("numeric skill", {**good, "skills": [2]})):
        yield f"route is {label}", {**p, "routes": [bad, *others]}
        yield f"last route is {label}", {**p, "routes": [*p["routes"], bad]}
    yield "duplicate intent", {**p, "routes": [*p["routes"], good]}
    for label, bad in BAD_HASHES:
        yield f"catalog sha {label}", {**p, "catalog_sha256": bad}


INVALID = {"aeve.profile.get": _invalid_profile_get, "aeve.profiles.compose": _invalid_compose,
           "aeve.profiles.list": _invalid_profiles_list, "aeve.routes.list": _invalid_routes}


def test_c1_real_digests_agree_with_hashlib(real):
    """Control: the genuine results satisfy the independently computed digests the negatives break."""
    routes = _payload(real["aeve.routes.list"])
    assert routes["catalog_sha256"] == hashlib.sha256((CLONE / "config" / "profile_routes.json").read_bytes()).hexdigest()
    profile = _payload(real["aeve.profile.get"])
    assert profile["contract_sha256"] == _sha(profile["contract_utf8"])
    bundle = _payload(real["aeve.profiles.compose"])["bundle"]
    assert len(bundle) >= 2 and all(i["contract_sha256"] == _sha(i["contract_utf8"]) for i in bundle)
    listed = _payload(real["aeve.profiles.list"])
    assert listed["count"] == len(listed["profiles"]) > 0


@pytest.mark.parametrize("tool", list(INVALID))
def test_c1_typed_but_invalid_evidence_is_not_ok(real, tool):
    wrong = []
    for label, payload in INVALID[tool](_payload(real[tool])):
        res = _with_payload(real[tool], payload)
        got = mod_prod._normalize_outcome("aeve_tools_call", copy.deepcopy(res), tool)["status"]
        if got != NON_OK_FOR[LISTED[tool][0]]:
            wrong.append((label, got))
    assert not wrong, wrong


@pytest.mark.parametrize("tool", list(INVALID))
def test_c1_invalid_evidence_over_fastmcp_is_audited_non_ok(real, wire, tool):
    label, payload = next(INVALID[tool](_payload(real[tool])))
    wire["result"] = _with_payload(real[tool], payload)
    expected = NON_OK_FOR[LISTED[tool][0]]
    before = len(_done("aeve_tools_call"))
    assert _bridged(tool, ARGUMENTS[tool])["status"] == expected, label
    _assert_audited("aeve_tools_call", before, expected)


# ------------------------------------------------------------------------------------------ criterion 2
NOT_SUCCESS = ("UPSTREAM_ERROR", "UPSTREAM_OUTCOME_UNKNOWN")
TASK_TOOL = "aeve.task.finish"
# profile_runtime.finish_task success shape
FINISHED = {"status": "COMPLETE", "task_id": "a" * 32, "host_reasoning_status": "NOT_VERIFIED", "tool_calls": 0}


def _through_bridge(tool: str, *payloads: dict[str, Any], is_error: bool = False) -> dict[str, Any]:
    """The production AeveBridge.call_tool builds the envelope; only the runtime dispatch is replaced, so no
    runtime task tool ever runs."""
    bridge = aeve_bridge.AeveBridge()
    bridge._tools = {tool: {"name": tool}}
    wire_result = {"content": [{"type": "text", "text": json.dumps(p)} for p in payloads], "isError": is_error}
    with mock.patch.object(bridge, "_initialize", lambda: None), \
            mock.patch.object(bridge, "_dispatch", lambda *a, **k: {"result": copy.deepcopy(wire_result)}):
        return bridge.call_tool(tool, {})


def _assert_not_ok_over_wire(wire, requested: str, result: dict[str, Any]) -> None:
    wire["result"] = result
    before = len(_done("aeve_tools_call"))
    got = _bridged(requested, {})
    assert got["status"] in NOT_SUCCESS and got["code"].startswith("AEVE_"), got
    _assert_audited("aeve_tools_call", before, got["status"])


@pytest.mark.parametrize("extra", [0, 600_000], ids=["small", "large"])
def test_c3_unlisted_tool_success_from_the_real_envelope_is_unchanged_and_ok(wire, extra):
    result = _through_bridge(TASK_TOOL, {**FINISHED, "note": "q" * extra} if extra else FINISHED)
    assert (result["status"], result["tool_name"]) == ("COMPLETE", TASK_TOOL)
    wire["result"] = result
    before = len(_done("aeve_tools_call"))
    assert _bridged(TASK_TOOL, {}) == result
    _assert_audited("aeve_tools_call", before, "OK")


def test_c2_mismatched_tool_name_is_not_ok(wire):
    _assert_not_ok_over_wire(wire, TASK_TOOL, _through_bridge("aeve.task.get", FINISHED))


@pytest.mark.parametrize("result", [{"status": "COMPLETE"}, {"status": "COMPLETE", "tool_name": TASK_TOOL},
                                    {"status": "COMPLETE", "operation_status": "COMPLETE"}],
                         ids=["bare", "bare-with-name", "two-statuses"])
def test_c2_bare_complete_is_not_ok(wire, result):
    _assert_not_ok_over_wire(wire, TASK_TOOL, result)


CALL_FIELDS = ["status", "operation_status", "bridge_status", "transport_status", "mcp_result_status", "tool_name",
               "content"]


@pytest.mark.parametrize("field", CALL_FIELDS)
def test_c2_missing_call_envelope_field_is_not_ok(wire, field):
    result = _through_bridge(TASK_TOOL, FINISHED)
    del result[field]
    _assert_not_ok_over_wire(wire, TASK_TOOL, result)


@pytest.mark.parametrize("field,value", [
    ("operation_status", "OK"), ("bridge_status", "OK"), ("transport_status", "SENT"), ("mcp_result_status", "OK"),
    ("tool_name", TASK_TOOL.upper()), ("tool_name", ""), ("content", []), ("content", "text"), ("content", None),
    ("content", [{"type": "image", "data": "x"}]), ("isError", "false"), ("error", "boom")])
def test_c2_wrong_call_envelope_value_is_not_ok(field, value):
    result = {**_through_bridge(TASK_TOOL, FINISHED), field: value}
    got = mod_prod._normalize_outcome("aeve_tools_call", result, TASK_TOOL)
    assert got["status"] in NOT_SUCCESS, got


APP_FAILURES = {
    "error key in payload": ([{**FINISHED, "error": "boom"}], False),
    "second item ERROR": ([FINISHED, {"status": "ERROR", "reason": "x"}], False),
    "second item BLOCKED": ([FINISHED, {"status": "BLOCKED"}], False),
    "second item NOT_FOUND": ([FINISHED, {"status": "NOT_FOUND"}], False),
    "second item has only error": ([FINISHED, {"error": "boom"}], False),
    "isError with COMPLETE payload": ([FINISHED], True),
}


@pytest.mark.parametrize("case", list(APP_FAILURES))
def test_c2_application_failure_inside_a_complete_envelope_is_not_ok(wire, case):
    payloads, is_error = APP_FAILURES[case]
    result = _through_bridge(TASK_TOOL, *payloads, is_error=is_error)
    assert result["status"] == "COMPLETE" and result["bridge_status"] == "COMPLETE"  # as the real bridge reports it
    _assert_not_ok_over_wire(wire, TASK_TOOL, result)


LIST_FIELDS = ["status", "bridge_status", "project_root", "runtime_file", "runtime_file_sha256",
               "runtime_identity_scope", "runtime_identity_status", "tools"]


def test_c2_real_list_envelope_has_exactly_the_checked_fields(real):
    assert sorted(real["tools_list"]) == sorted(LIST_FIELDS)


def _assert_list_not_ok(wire, result: dict[str, Any]) -> None:
    wire["result"] = result
    before = len(_done("aeve_tools_list"))
    got = mod_prod.aeve_tools_list()
    assert got["status"] in NOT_SUCCESS and got["code"].startswith("AEVE_"), got
    _assert_audited("aeve_tools_list", before, got["status"])


@pytest.mark.parametrize("field", LIST_FIELDS)
def test_c2_missing_list_envelope_field_is_not_ok(real, wire, field):
    _assert_list_not_ok(wire, {k: v for k, v in real["tools_list"].items() if k != field})


@pytest.mark.parametrize("field,value", [
    ("bridge_status", "OK"), ("project_root", ""), ("runtime_file", ""), ("runtime_file_sha256", "not-a-hash"),
    ("runtime_identity_scope", "OTHER"), ("runtime_identity_status", "UNVERIFIED"), ("tools", "aeve.x"),
    ("tools", None), ("tools", ["aeve.x"]), ("tools", [{}]), ("tools", [{"name": 5}]), ("error", "boom"),
    ("isError", True)])
def test_c2_wrong_list_envelope_value_is_not_ok(real, wire, field, value):
    _assert_list_not_ok(wire, {**real["tools_list"], field: value})


def test_c2_bare_complete_list_is_not_ok(wire):
    _assert_list_not_ok(wire, {"status": "COMPLETE"})


# ------------------------------------------------------------------------------------------ criterion 4
def _digest_from_producer(request: dict[str, Any], payload: dict[str, Any]) -> str:
    """composition_identity of profile_runtime.compose_profiles, built from the request, the catalog file bytes,
    the returned bodies and the contract files of the pinned runtime."""
    bundle = payload["bundle"]
    identity = {
        "catalog_sha256": hashlib.sha256((CLONE / "config" / "profile_routes.json").read_bytes()).hexdigest(),
        "intent": request["intent"], "primary_role_id": request["primary_role_id"],
        "selection_reason": request["selection_reason"],
        "condition_results": sorted(request["condition_results"], key=lambda c: c["condition_id"]),
        "route_skill_candidates": request.get("route_skill_candidates", []),
        "selected_profile_ids": [i["profile_id"] for i in bundle],
        "expected_profile_hashes": {i["profile_id"]: _sha(i["contract_utf8"]) for i in bundle},
        "expected_profile_source_hashes": {
            i["profile_id"]: hashlib.sha256((CLONE / i["contract_path"]).read_bytes()).hexdigest() for i in bundle},
    }
    return _sha(json.dumps(identity, ensure_ascii=False, sort_keys=True, separators=(",", ":")))


ODD_TEXT = 'Причина: "quoted" C:\\x\\y\n\ttab, 中文, \U0001f600, é vs e\u0301, </script>'


def _rich_request() -> dict[str, Any]:
    """A composition with at least two conditions and two route candidates, all reasons non-ASCII."""
    bindings = _catalog()["composition_contract"]["role_bindings"]
    for route in _catalog()["routes"]:
        for role in route["roles"]:
            request = _compose_request(route, role, matched=True, candidates=True)
            if len(request["condition_results"]) >= 2 and len(request["route_skill_candidates"]) >= 2:
                assert role in bindings
                request["selection_reason"] = ODD_TEXT
                for n, item in enumerate(request["condition_results"]):
                    item["reason"] = f"{ODD_TEXT} condition {n}"
                for n, item in enumerate(request["route_skill_candidates"]):
                    item["reason"] = f"{ODD_TEXT} candidate {n}"
                return request
    raise AssertionError("no route/role with two conditions and two candidates in the pinned catalog")


@pytest.fixture(scope="module")
def rich() -> dict[str, Any]:
    request = _rich_request()
    omitted = {k: v for k, v in request.items() if k != "route_skill_candidates"}
    with _runtime(CLONE) as bridge:
        full = bridge.call_tool("aeve.profiles.compose", copy.deepcopy(request))
        bare = bridge.call_tool("aeve.profiles.compose", copy.deepcopy(omitted))
    assert full["status"] == bare["status"] == "AVAILABLE", (_payload(full), _payload(bare))
    return {"request": request, "full": full, "omitted": omitted, "bare": bare}


def _classify(result: dict[str, Any], tool: str, sent: Any) -> Any:
    return mod_prod._normalize_outcome("aeve_tools_call", copy.deepcopy(result), tool, copy.deepcopy(sent))


def _assert_ok_over_wire(wire, tool: str, sent: dict[str, Any], result: dict[str, Any]) -> None:
    wire["result"] = result
    before = len(_done("aeve_tools_call"))
    assert _bridged(tool, sent) == result
    assert wire["calls"][-1] == (tool, sent)
    _assert_audited("aeve_tools_call", before, "OK")


def _assert_unbound_over_wire(wire, tool: str, sent: dict[str, Any], result: dict[str, Any]) -> None:
    wire["result"] = result
    before = len(_done("aeve_tools_call"))
    assert _bridged(tool, sent)["status"] == "UPSTREAM_ERROR"
    assert wire["calls"][-1] == (tool, sent)
    _assert_audited("aeve_tools_call", before, "UPSTREAM_ERROR")


@pytest.mark.parametrize("which", ["full", "bare"])
def test_c4_independent_digest_matches_the_real_runtime(rich, which):
    request = rich["request" if which == "full" else "omitted"]
    payload = _payload(rich[which])
    assert payload["composition_sha256"] == _digest_from_producer(request, payload)


@pytest.mark.parametrize("variant", ["as sent", "conditions reversed", "candidates omitted", "candidates empty"])
def test_c4_genuine_matching_answer_is_unchanged_and_ok(rich, wire, variant):
    if variant in ("as sent", "conditions reversed"):
        sent, result = copy.deepcopy(rich["request"]), rich["full"]
        if variant == "conditions reversed":
            sent["condition_results"].reverse()
            assert sent != rich["request"]
    else:
        sent, result = copy.deepcopy(rich["omitted"]), rich["bare"]
        if variant == "candidates empty":
            sent["route_skill_candidates"] = []
    _assert_ok_over_wire(wire, "aeve.profiles.compose", sent, result)


def test_c4_every_real_profile_and_composition_matches_its_own_request(real):
    routes = {r["intent"]: r for r in _catalog()["routes"]}
    wrong, composed = [], 0
    for tool, label, res in real["sweep"]:
        if _payload(res)["status"] != "AVAILABLE":
            continue
        if tool == "aeve.profile.get":
            sent = {"profile_id": label}
        else:
            intent, role, matched, cand = label.split("/")
            sent = _compose_request(routes[intent], role, matched == "True", cand == "True")
            composed += 1
        if _classify(res, tool, sent) != res:
            wrong.append((tool, label))
    assert composed > 20
    assert not wrong, wrong[:10]


def _other_requests(r: dict[str, Any]) -> Iterator[tuple[str, Any]]:
    conditions, candidates = r["condition_results"], r["route_skill_candidates"]
    c0, k0 = conditions[0], candidates[0]
    for key in ("intent", "primary_role_id", "selection_reason"):
        yield f"other {key}", {**r, key: r[key] + "x"}
        yield f"no {key}", {k: v for k, v in r.items() if k != key}
    yield "selection reason NFC/NFD differs", {**r, "selection_reason": r["selection_reason"].replace("é", "e\u0301")}
    yield "no condition_results", {k: v for k, v in r.items() if k != "condition_results"}
    yield "condition flipped", {**r, "condition_results": [{**c0, "matched": not c0["matched"]}, *conditions[1:]]}
    yield "condition matched as int", {**r, "condition_results": [{**c0, "matched": 1}, *conditions[1:]]}
    yield "condition reason", {**r, "condition_results": [{**c0, "reason": "other"}, *conditions[1:]]}
    yield "condition id", {**r, "condition_results": [{**c0, "condition_id": "ghost"}, *conditions[1:]]}
    yield "condition dropped", {**r, "condition_results": conditions[1:]}
    yield "condition added", {**r, "condition_results": [*conditions, {**c0, "condition_id": "ghost"}]}
    yield "candidates omitted", {k: v for k, v in r.items() if k != "route_skill_candidates"}
    yield "candidates empty", {**r, "route_skill_candidates": []}
    yield "candidate dropped", {**r, "route_skill_candidates": candidates[1:]}
    yield "candidate added", {**r, "route_skill_candidates": [*candidates, {"skill_id": "ghost", "reason": "r"}]}
    yield "candidate reason", {**r, "route_skill_candidates": [{**k0, "reason": "other"}, *candidates[1:]]}
    yield "candidate id", {**r, "route_skill_candidates": [{**k0, "skill_id": "ghost"}, *candidates[1:]]}
    yield "candidates reordered", {**r, "route_skill_candidates": candidates[::-1]}
    yield "extra argument", {**r, "surprise": 1}
    yield "empty arguments", {}
    yield "arguments null", None
    yield "arguments a list", [r]


def test_c4_compose_answer_to_other_arguments_is_not_ok(rich):
    wrong = [label for label, sent in _other_requests(rich["request"])
             if _classify(rich["full"], "aeve.profiles.compose", sent).get("status") != "UPSTREAM_ERROR"]
    assert not wrong, wrong


@pytest.mark.parametrize("field", ["composition_sha256", "catalog_sha256"])
def test_c4_wrong_well_formed_digest_is_not_ok(rich, wire, field):
    result = _with_payload(rich["full"], {**_payload(rich["full"]), field: OTHER_SHA})
    _assert_unbound_over_wire(wire, "aeve.profiles.compose", rich["request"], result)


def test_c4_source_hashes_changed_consistently_break_the_composition_digest(rich):
    payload = _payload(rich["full"])
    first = {**payload["bundle"][0], "source_sha256": OTHER_SHA}
    payload["bundle"][0] = first
    payload["expected_profile_source_hashes"][first["profile_id"]] = OTHER_SHA
    got = _classify(_with_payload(rich["full"], payload), "aeve.profiles.compose", rich["request"])
    assert got["status"] == "UPSTREAM_ERROR", got


def test_c4_echo_rewritten_to_the_sent_request_with_a_stale_digest_is_not_ok(rich):
    sent = {**rich["request"], "intent": rich["request"]["intent"] + "x"}
    result = _with_payload(rich["full"], {**_payload(rich["full"]), "intent": sent["intent"]})
    assert _classify(result, "aeve.profiles.compose", sent)["status"] == "UPSTREAM_ERROR"


@pytest.mark.parametrize("change", ["intent", "primary_role_id", "selection_reason", "condition_results",
                                    "route_skill_candidates", "extra argument", "empty arguments"])
def test_c4_mismatched_compose_over_the_gated_call_is_audited_non_ok(rich, wire, change):
    sent = copy.deepcopy(rich["request"])
    if change == "condition_results":
        sent[change][0]["matched"] = not sent[change][0]["matched"]
    elif change == "route_skill_candidates":
        sent[change] = sent[change][1:]
    elif change == "extra argument":
        sent["surprise"] = 1
    elif change == "empty arguments":
        sent = {}
    else:
        sent[change] += "x"
    _assert_unbound_over_wire(wire, "aeve.profiles.compose", sent, rich["full"])


@pytest.mark.parametrize("sent", [{"profile_id": "other-profile"}, {"profile_id": MAIN_ROLE.upper()},
                                  {"profile_id": MAIN_ROLE + " "}, {}],
                         ids=["other", "case", "trailing-space", "empty"])
def test_c4_profile_answer_for_another_id_is_not_ok(real, wire, sent):
    _assert_unbound_over_wire(wire, "aeve.profile.get", sent, real["aeve.profile.get"])


@pytest.mark.parametrize("sent", [None, [], "x"], ids=["null", "list", "string"])
def test_c4_profile_answer_without_an_arguments_object_is_not_ok(real, sent):
    assert _classify(real["aeve.profile.get"], "aeve.profile.get", sent)["status"] == "UPSTREAM_ERROR"


# ------------------------------------------------------------------------------------------ criterion 6
GOOD = json.dumps(FINISHED)
TRACEBACK = 'Traceback (most recent call last):\n  File "x.py", line 1, in f\nValueError: boom\n'
BROKEN_TEXTS = {
    "traceback": TRACEBACK,
    "plain text": "y" * 5000,
    "empty text": "",
    "truncated JSON": GOOD[:-5],
    "JSON followed by garbage": GOOD + " boom",
    "oversized integer": '{"status": "COMPLETE", "n": ' + "9" * 5000 + "}",
    "deep nesting": "[" * 200_000,
    "deep nesting inside COMPLETE": '{"status": "COMPLETE", "d": ' + "[" * 200_000 + "]" * 200_000 + "}",
    "JSON list": "[" + GOOD + "]",
    "JSON string": '"COMPLETE"',
    "JSON null": "null",
    "JSON number": "42",
}
NOT_COMPLETE_TEXTS = {
    "missing status": json.dumps({k: v for k, v in FINISHED.items() if k != "status"}),
    "empty object": "{}",
    "lowercase status": json.dumps({**FINISHED, "status": "complete"}),
    "mixed case status": json.dumps({**FINISHED, "status": "Complete"}),
    "padded status": json.dumps({**FINISHED, "status": " COMPLETE "}),
    "null status": json.dumps({**FINISHED, "status": None}),
    "numeric status": json.dumps({**FINISHED, "status": 1}),
}
SINGLE = {**BROKEN_TEXTS, **NOT_COMPLETE_TEXTS}
FOLLOWERS = {**BROKEN_TEXTS, **{k: v for k, v in NOT_COMPLETE_TEXTS.items()
                                if k not in ("missing status", "empty object")}}


def _bridge_texts(tool: str, *texts: str) -> dict[str, Any]:
    """Like _through_bridge, with raw content texts: the production call_tool derives the envelope."""
    bridge = aeve_bridge.AeveBridge()
    bridge._tools = {tool: {"name": tool}}
    wire_result = {"content": [{"type": "text", "text": t} for t in texts], "isError": False}
    with mock.patch.object(bridge, "_initialize", lambda: None), \
            mock.patch.object(bridge, "_dispatch", lambda *a, **k: {"result": copy.deepcopy(wire_result)}):
        return bridge.call_tool(tool, {})


def _complete_around(*texts: str) -> dict[str, Any]:
    """A COMPLETE envelope for TASK_TOOL whose content is replaced by ``texts``."""
    return {**_through_bridge(TASK_TOOL, FINISHED), "content": [{"type": "text", "text": t} for t in texts]}


@pytest.mark.parametrize("case", list(SINGLE))
def test_c6_single_unverifiable_item_in_a_complete_envelope_is_not_ok(wire, case):
    _assert_not_ok_over_wire(wire, TASK_TOOL, _complete_around(SINGLE[case]))


@pytest.mark.parametrize("order", ["good first", "good last"])
@pytest.mark.parametrize("case", list(FOLLOWERS))
def test_c6_a_good_item_does_not_cover_a_broken_one(wire, case, order):
    texts = (GOOD, FOLLOWERS[case]) if order == "good first" else (FOLLOWERS[case], GOOD)
    result = _bridge_texts(TASK_TOOL, *texts)
    if order == "good first":
        assert result["status"] == "COMPLETE"  # what the real bridge reports for it
    elif result["status"] != "COMPLETE":
        result = _complete_around(*texts)
    _assert_not_ok_over_wire(wire, TASK_TOOL, result)


@pytest.mark.parametrize("content", [[], [{"type": "text", "text": GOOD}, {"type": "image", "data": "x"}],
                                     [{"type": "text", "text": GOOD}, {"type": "text"}],
                                     [{"type": "text", "text": GOOD}, "text"]],
                         ids=["no items", "image item", "item without text", "item not an object"])
def test_c6_content_that_is_not_all_json_text_is_not_ok(wire, content):
    _assert_not_ok_over_wire(wire, TASK_TOOL, {**_through_bridge(TASK_TOOL, FINISHED), "content": content})


PLAIN_OBJECT = json.dumps({"detail": "Traceback is only a word here"})
GENUINE = {
    "one item": (GOOD,),
    "two complete items": (GOOD, GOOD),
    "object without status after": (GOOD, PLAIN_OBJECT),
    "object without status before": (PLAIN_OBJECT, GOOD),
    "non-ASCII and large": (json.dumps({**FINISHED, "note": ODD_TEXT * 3000}, ensure_ascii=False),),
    "whitespace around JSON": ("\n  " + GOOD + "\n",),
}


@pytest.mark.parametrize("case", list(GENUINE))
def test_c6_genuine_json_success_is_unchanged_and_ok(wire, case):
    result = _bridge_texts(TASK_TOOL, *GENUINE[case])
    assert result["status"] == "COMPLETE"
    _assert_ok_over_wire(wire, TASK_TOOL, {}, result)


# ------------------------------------------------------------------------------------------ criterion 5
BRIDGED_CALLS = {
    "aeve_tools_call empty arguments": lambda: mod_prod.aeve_tools_call(tool_name="aeve.task.get", arguments={}),
    "aeve_tools_call listed, empty arguments": lambda: mod_prod.aeve_tools_call(
        tool_name="aeve.routes.list", arguments={}),
    "aeve_tools_call with arguments": lambda: mod_prod.aeve_tools_call(
        tool_name="aeve.task.get", arguments={"task_id": "a" * 32}),
    "run_project_tests (no arguments key)": lambda: mod_prod.run_project_tests(
        project="demo", runner="npm_test", timeout=60),
}


@pytest.mark.parametrize("case", list(BRIDGED_CALLS))
def test_c5_cancel_after_a_completed_exchange_is_not_a_verified_stop(fake, owner_store, monkeypatch, case):
    owner_store.set_open_mode(True, "test", PASSPHRASE)
    registered: list[Any] = []
    real_on_cancel = gate.Op.on_cancel

    def spy(op, cb):
        registered.append(cb)
        real_on_cancel(op, cb)

    monkeypatch.setattr(gate.Op, "on_cancel", spy)
    res = BRIDGED_CALLS[case]()
    assert res["ok"] is True, res  # the exchange completed
    assert len(fake.calls()) == 1
    assert len(registered) == 1, registered
    verdict = registered[0]()
    assert verdict == {"status": "STOP_INCOMPLETE"}, verdict
    assert gate.cancel_confirmed(verdict) is False
