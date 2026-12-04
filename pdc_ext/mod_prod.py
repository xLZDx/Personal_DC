"""Bridge to the 11 tools that exist only in the production backend (``personal_dc.server`` on 18765).

The extension acts as a stateless MCP streamable-http client of production and exposes one proxy tool per
name with a static signature that mirrors the production tool (``tools/list`` works while production is
down). Every proxy goes through ``@gated`` like any extension tool, so the extension's module switches,
Emergency Stop and audit cover calls arriving through the extension tunnel. Production's own direct port
stays outside those switches. The 16 production tools whose names collide with extension tools are not
bridged; ``server._register`` refuses any duplicate name, so a bridged tool can never shadow an extension one.

Transport rules: loopback only (127.0.0.1:18765/mcp; ``PDC_EXT_PROD_URL`` may override it but must be a loopback
host, path ``/mcp``, no credentials, and never the extension's own port), ``trust_env=False``, bounded
connect/read time and response size, no stack traces or secrets in results.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import re
import sys
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx
from mcp.types import ToolAnnotations

from . import DEFAULT_PORT
from .gate import Cancelled, checkpoint, current_op, gated

from dc_v2.winops.common import redact_text

DEFAULT_URL = "http://127.0.0.1:18765/mcp"
CONNECT_TIMEOUT_S = 10.0
READ_TIMEOUT_S = 30.0          # default per-call read timeout
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_MESSAGE_CHARS = 400
DEADLINE_MARGIN_S = 5.0        # total call deadline = per-tool read timeout + this margin
CLEANUP_S = 0.5                # hard bound on unwinding a cancelled exchange and closing the client
MAX_CONCURRENT_CALLS = 4
_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_CALLS)
PROTOCOL_VERSION = "2025-03-26"


def _own_port() -> int:
    try:
        return int(os.environ.get("PDC_EXT_PORT", str(DEFAULT_PORT)))
    except ValueError:
        return DEFAULT_PORT


def prod_url() -> str:
    """The production MCP URL; the environment override must stay a loopback ``/mcp`` URL (else ValueError)."""
    url = os.environ.get("PDC_EXT_PROD_URL") or DEFAULT_URL
    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        loop = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loop = False
    port = parts.port
    if (parts.scheme != "http" or not loop or parts.path != "/mcp" or parts.query or parts.fragment
            or parts.username or parts.password or port is None or port == _own_port()):
        raise ValueError("PROD_URL_REFUSED")
    return url


def _down(code: str) -> dict[str, Any]:
    return {"status": "UPSTREAM_DOWN", "code": code}


def _error(message: Any) -> dict[str, Any]:
    text = redact_text(str(message))[:MAX_MESSAGE_CHARS]
    return {"status": "UPSTREAM_ERROR", "message": text}


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):  # a repeated key can hide a second, contradicting value
        raise ValueError("DUPLICATE_JSON_KEY")
    return obj


def _strict_loads(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_unique_keys)


def _answers_id(msg: dict[str, Any], request_id: int) -> bool:
    return type(msg.get("id")) is int and msg["id"] == request_id


class _DeadlineExceeded(Exception):
    """The total monotonic deadline of the whole bridged call passed."""


def _unknown(code: str) -> dict[str, Any]:
    """A failure after the tools/call request was sent: the production side may have executed it."""
    return {"status": "UPSTREAM_OUTCOME_UNKNOWN", "code": code,
            "message": "The call may have executed on the production side; verify its effect before any retry."}


async def _post(client: httpx.AsyncClient, url: str, body: dict[str, Any], timeout: httpx.Timeout,
                deadline: float) -> tuple[int, Any]:
    """One JSON-RPC POST; returns (http status, decoded message or None). Raises httpx errors / ValueError /
    _DeadlineExceeded (checked per chunk; a blocked phase is cancelled by ``_supervise`` at the deadline)."""
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": PROTOCOL_VERSION}
    async with client.stream("POST", url, json=body, headers=headers, timeout=timeout) as resp:
        raw = bytearray()
        async for chunk in resp.aiter_bytes():
            if time.monotonic() > deadline:
                raise _DeadlineExceeded()
            raw += chunk
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ValueError("RESPONSE_TOO_LARGE")
        status = resp.status_code
        ctype = resp.headers.get("content-type", "")
    if status == 202 or not raw:
        return status, None
    if status != 200:  # the status code decides first; a non-JSON error body must not mask it
        return status, None
    text = raw.decode("utf-8")
    if "text/event-stream" in ctype:  # tolerate SSE framing: exactly one data event carries a JSON-RPC response
        events = [_strict_loads(line[5:].strip()) for line in text.splitlines()
                  if line.startswith("data:") and line[5:].strip()]
        responses = [e for e in events if isinstance(e, dict) and ("result" in e or "error" in e)]
        if len(responses) != 1:
            raise ValueError("NOT_ONE_RESPONSE_EVENT")
        return status, responses[0]
    return status, _strict_loads(text)


def _new_loop() -> asyncio.AbstractEventLoop:
    """A private loop for one bridged call. On Windows explicitly the Proactor loop: cancelling a task there
    cancels the pending overlapped socket operation, whatever event loop policy the process has."""
    if sys.platform == "win32":
        return asyncio.ProactorEventLoop()
    return asyncio.new_event_loop()


async def _supervise(task: asyncio.Task[Any], client: httpx.AsyncClient, deadline: float) -> bool:
    """Wait for the exchange until the total deadline, then cancel it; close the client. Returns True when the
    deadline expired. Every wait here is bounded: ``asyncio.wait`` (unlike ``wait_for``) does not itself wait
    for a cancelled task that is slow to unwind, so such a task is abandoned with the loop."""
    done, _ = await asyncio.wait({task}, timeout=max(0.0, deadline - time.monotonic()))
    expired = not done
    end = time.monotonic() + CLEANUP_S
    if expired:
        task.cancel()
        await asyncio.wait({task}, timeout=CLEANUP_S)
    for step in (client.aclose, asyncio.get_running_loop().shutdown_asyncgens):
        closer = asyncio.ensure_future(step())
        finished, _ = await asyncio.wait({closer}, timeout=max(0.0, end - time.monotonic()))
        if not finished:
            closer.cancel()
        elif not closer.cancelled():
            closer.exception()  # retrieved and dropped: a cleanup error never changes the call outcome
    return expired


def call_production(tool: str, arguments: dict[str, Any], read_timeout_s: float = READ_TIMEOUT_S) -> dict[str, Any]:
    """initialize + tools/call against production. Failures become UPSTREAM_DOWN (nothing was sent),
    UPSTREAM_OUTCOME_UNKNOWN (the tools/call was sent: it may have run), UPSTREAM_ERROR or UPSTREAM_BUSY.
    Only a gate cancellation (Cancelled) propagates. Synchronous: it runs its own event loop, so the calling
    thread must not have a running one (the server calls tools through ``asyncio.to_thread``)."""
    if not _SLOTS.acquire(blocking=False):
        return {"status": "UPSTREAM_BUSY", "code": "BRIDGE_BUSY"}
    try:
        return _call_production(tool, arguments, read_timeout_s)
    finally:
        _SLOTS.release()


def _call_production(tool: str, arguments: dict[str, Any], read_timeout_s: float) -> dict[str, Any]:
    try:
        url = prod_url()
    except ValueError:
        return _down("PROD_URL_REFUSED")
    if asyncio._get_running_loop() is not None:  # a second loop cannot run here, and waiting would deadlock
        return _down("EVENT_LOOP_RUNNING")
    deadline = time.monotonic() + read_timeout_s + DEADLINE_MARGIN_S
    sent = False  # True once the tools/call POST may have reached production
    stopped = False  # True once the gate asked to cancel this call
    lock = threading.Lock()  # orders ``sent`` against ``stopped``; never held across ``checkpoint()``

    def timeout_for() -> httpx.Timeout:
        left = deadline - time.monotonic()
        if left <= 0:
            raise _DeadlineExceeded()
        return httpx.Timeout(connect=min(CONNECT_TIMEOUT_S, left), read=min(read_timeout_s, left),
                             write=min(CONNECT_TIMEOUT_S, left), pool=min(CONNECT_TIMEOUT_S, left))

    async def exchange(client: httpx.AsyncClient) -> tuple[dict[str, Any] | None, int, Any]:
        """Returns (early result or None, http status, message of tools/call)."""
        nonlocal sent
        status, msg = await _post(client, url, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                       "clientInfo": {"name": "pdc-ext-bridge", "version": "1"}}}, timeout_for(), deadline)
        if (status != 200 or not isinstance(msg, dict) or "result" not in msg or "error" in msg
                or not _answers_id(msg, 1)):
            return _down(f"HTTP_{status}" if status != 200 else "BAD_INITIALIZE"), status, None
        checkpoint()  # a stop that arrived during initialize cancels the call before it is sent
        with lock:
            if stopped:  # the stop was already confirmed as "nothing sent": keep that true
                raise asyncio.CancelledError()
            sent = True
        status, msg = await _post(client, url, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                                "params": {"name": tool, "arguments": arguments}},
                                  timeout_for(), deadline)
        return None, status, msg

    loop: asyncio.AbstractEventLoop | None = None
    try:
        loop = _new_loop()
        # prod_url() admits only plain http on loopback, so TLS is never used: verify=False skips loading the
        # trust store, which would otherwise consume part of the deadline.
        client = httpx.AsyncClient(trust_env=False, follow_redirects=False, verify=False)
        task = loop.create_task(exchange(client))  # copies this thread's context: current_op() resolves inside
        op = current_op()
        # Emergency Stop / module OFF / open-mode OFF cancels the pending socket operation mid-call, but only for
        # a cancellable tool; a non-cancellable one is left to finish within its total deadline.
        if op is not None and op.cancellable:
            running_loop = loop

            def cancel_call() -> Any:  # runs in a gate thread, or inline in this one
                nonlocal stopped
                with lock:
                    stopped = True
                    was_sent = sent
                try:
                    running_loop.call_soon_threadsafe(task.cancel)
                except RuntimeError:  # the loop is already closed: the call has ended
                    pass
                if was_sent:  # tools/call already sent: production keeps running, the stop is not verified
                    return {"status": "STOP_INCOMPLETE"}
                return True
            op.on_cancel(cancel_call)
        expired = loop.run_until_complete(_supervise(task, client, deadline))
        if expired and (not task.done() or task.cancelled()
                        or not isinstance(task.exception(), (type(None), Cancelled))):
            raise _DeadlineExceeded()
        if task.cancelled():  # cancelled by the gate callback
            return _unknown("HTTP_ERROR_AFTER_SEND") if sent else _down("HTTP_ERROR")
        early, status, msg = task.result()
        if early is not None:
            return early
    except Cancelled:
        raise
    except Exception as exc:
        if isinstance(exc, (httpx.TimeoutException, _DeadlineExceeded)) or time.monotonic() >= deadline:
            return _unknown("TIMEOUT_AFTER_SEND") if sent else _down("TIMEOUT")
        if isinstance(exc, httpx.ConnectError):
            return _down("CONNECT_FAILED")
        if isinstance(exc, httpx.HTTPError):
            return _unknown("HTTP_ERROR_AFTER_SEND") if sent else _down("HTTP_ERROR")
        if isinstance(exc, ValueError):  # invalid JSON / UnicodeDecodeError / RESPONSE_TOO_LARGE
            code = "RESPONSE_TOO_LARGE" if str(exc) == "RESPONSE_TOO_LARGE" else "INVALID_RESPONSE"
            return _unknown(code + "_AFTER_SEND") if sent else _down(code)
        return _unknown("BRIDGE_FAILED_AFTER_SEND") if sent else _down("BRIDGE_FAILED")
    finally:
        if loop is not None:
            try:
                loop.close()  # does not wait for executor threads or abandoned tasks
            except Exception:
                pass
    if status != 200:
        return _unknown(f"HTTP_{status}_AFTER_SEND")
    if not isinstance(msg, dict):
        return _unknown("INVALID_RESPONSE_AFTER_SEND")
    if not _answers_id(msg, 2):  # not the answer to the tools/call that was sent
        return _unknown("RESPONSE_ID_MISMATCH_AFTER_SEND")
    if "error" in msg and "result" in msg:
        return _unknown("INCONSISTENT_RESPONSE_AFTER_SEND")
    if "error" in msg:
        err = msg["error"]
        return _error(err.get("message") if isinstance(err, dict) else err)
    result = msg.get("result")
    if not isinstance(result, dict):
        return _unknown("INVALID_RESPONSE_AFTER_SEND")
    content = result.get("content")
    first_text = next((c.get("text") for c in content if isinstance(c, dict) and c.get("type") == "text"
                       and isinstance(c.get("text"), str)), None) if isinstance(content, list) else None
    structured = result.get("structuredContent")
    if structured is not None and (result.get("isError") or not _representations_agree(tool, structured, content)):
        return _unknown("INCONSISTENT_RESPONSE_AFTER_SEND")
    if result.get("isError"):
        return _error(first_text if first_text is not None else "tool error")
    requested = arguments.get("tool_name")  # the AEVE tool asked for; only aeve_tools_call has it
    call_args = arguments.get("arguments")  # and the arguments it was asked with
    if structured is not None:
        return _normalize_outcome(tool, structured, requested, call_args)
    if tool in _AEVE_TOOLS and isinstance(content, list) and len(content) > 1:
        return _unknown("INVALID_RESPONSE_AFTER_SEND")  # which item is the answer cannot be verified
    if first_text is not None:
        try:
            parsed = (_strict_loads if tool in _AEVE_TOOLS else json.loads)(first_text)
        except (ValueError, RecursionError):
            return _normalize_outcome(tool, {"text": first_text}, requested)
        return _normalize_outcome(tool, parsed if isinstance(parsed, dict) else {"result": parsed}, requested, call_args)
    return _normalize_outcome(tool, {"text": ""}, requested)


# Keys that state an outcome. Non-AEVE tools may phrase the rest of the two representations differently.
_OUTCOME_KEYS = ("status", "ok", "exit_code", "timed_out", "error", "isError")


def _representations_agree(tool: str, structured: Any, content: Any) -> bool:
    """False when ``structuredContent`` is not an object or the accompanying content contradicts it. FastMCP sends
    a dict result twice (one JSON text item plus structuredContent) and wraps any other result as {"result": ...},
    which for a list comes with one text item per element."""
    if not isinstance(structured, dict):
        return False
    if content is None or content == []:
        return True
    if not isinstance(content, list):
        return False
    texts = [c.get("text") if isinstance(c, dict) and c.get("type") == "text" else None for c in content]
    try:
        if tool in _AEVE_TOOLS:  # always a dict result: exactly its own JSON
            return (len(texts) == 1 and isinstance(texts[0], str)
                    and _canonical(_strict_loads(texts[0])) == _canonical(structured))
        if set(structured) == {"result"}:
            return True
        for text in texts:
            try:
                other = json.loads(text) if isinstance(text, str) else None
            except ValueError:
                continue
            if isinstance(other, dict) and any(
                    (k in other) != (k in structured) or _canonical(other.get(k)) != _canonical(structured.get(k))
                    for k in _OUTCOME_KEYS):
                return False
    except (ValueError, RecursionError):
        return False
    return True


# --- outcome normalisation: transport success is not execution success -------------------------------------
# Production vocabulary (personal_dc/aeve_bridge.py:471-595, server.py aeve_tools_list/aeve_tools_call): the
# AEVE tools return a top-level ``status``. COMPLETE is success; BLOCKED / BUSY / ERROR / TIMEOUT / INVALID are
# failures and UNREPORTED / UNKNOWN (and a QUARANTINED / UNCERTAIN bridge) mean the outcome is not known.
# For aeve_tools_call the status is copied from the AEVE tool's own JSON payload (UNREPORTED when it has none),
# and some AEVE tools of the pinned runtime (src/aeve/profile_runtime.py) succeed without saying COMPLETE:
# those are listed one by one in _AEVE_SUCCESS. A PARTIAL aeve.project.snapshot (incomplete coverage) is
# deliberately not a success. ``operation_status`` NOT_RUN means nothing ran. The h3_*, health, list_projects, recent_audit_log
# and run_project_tests tools raise on failure (they arrive as isError) and have no success status field; the
# raw process shape of run_project_tests (exit_code / timed_out) is classified by gate._result_status.
_AEVE_TOOLS = frozenset({"aeve_tools_list", "aeve_tools_call"})
_UNKNOWN_STATUSES = frozenset({"UNREPORTED", "UNKNOWN", "UNCERTAIN", "QUARANTINED"})
_UPSTREAM_MAX_STR = 2000
_UPSTREAM_MAX_ITEMS = 25
_UPSTREAM_MAX_DEPTH = 6
# A listed payload must also be internally consistent the way profile_runtime.py builds it and must answer the
# arguments sent (checks below). Upstream content itself is not authenticated: catalog_sha256 and source_sha256 hash
# file bytes that neither the request nor the payload carries, so only their format is checked on their own.
_SHA256 = re.compile(r"[0-9a-f]{64}")
_PROFILE_KINDS = ("agent", "skill")
# Outcome and authority claims that profile_runtime.py (and intelligence/snapshot.py) hard-code: no other value of
# these fields is genuine.
_FIXED_CLAIMS: dict[str, Any] = {
    "composition_validation": "STRUCTURAL_ONLY",
    "semantic_compatibility_status": "NOT_VERIFIED; HOST_REVIEW_REQUIRED",
    "execution_authority": "PROFILE_TEXT_DOES_NOT_GRANT_TOOL_OR_WRITE_AUTHORITY",
    "host_behavior_status": "NOT_VERIFIED_BY_COMPOSITION",
    "host_reasoning_status": "NOT_VERIFIED",
    "executed_project_code": False,
    "llm_calls": 0,
}
_COMPOSE_CLAIMS = ("composition_validation", "semantic_compatibility_status", "execution_authority",
                   "host_behavior_status")
_CORE_REASON = "Declared core skill for the selected primary role."
_TASK_ID = re.compile(r"[0-9a-f]{32}")
_COMMIT = re.compile(r"[0-9a-fA-F]{40,64}")


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _digest(value: Any) -> bool:
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _texts(value: Any) -> bool:
    return isinstance(value, list) and all(_text(v) for v in value)


def _claims(obj: dict[str, Any], *names: str) -> bool:
    return all(type(obj.get(n)) is type(_FIXED_CLAIMS[n]) and obj[n] == _FIXED_CLAIMS[n] for n in names)


def _contract_ok(item: dict[str, Any]) -> bool:
    """A returned instruction body: non-blank, hashed as UTF-8, with its path and source digest."""
    body = item.get("contract_utf8")
    return (_text(body) and item.get("contract_sha256") == hashlib.sha256(body.encode("utf-8")).hexdigest()
            and _digest(item.get("source_sha256")) and _text(item.get("contract_path")))


def _valid_routes(payload: dict[str, Any]) -> bool:
    routes = payload["routes"]
    if not (_digest(payload["catalog_sha256"]) and routes):
        return False
    if not all(isinstance(r, dict) and _text(r.get("intent")) and _texts(r.get("roles")) and r["roles"]
               and _texts(r.get("skills")) for r in routes):
        return False
    return len({r["intent"] for r in routes}) == len(routes)


def _valid_profile(payload: dict[str, Any]) -> bool:
    profile = payload.get("profile")
    return (isinstance(profile, dict) and _text(profile.get("id")) and profile.get("kind") in _PROFILE_KINDS
            and _contract_ok(payload) and _claims(payload, "execution_authority"))


def _valid_bundle(payload: dict[str, Any]) -> bool:
    bundle = payload["bundle"]
    if not (_digest(payload["composition_sha256"]) and _digest(payload.get("catalog_sha256")) and bundle
            and _claims(payload, *_COMPOSE_CLAIMS)):
        return False
    if not all(isinstance(i, dict) and _text(i.get("profile_id")) and _contract_ok(i)
               and isinstance(i.get("origins"), list) and i["origins"]
               and _texts(i.get("selection_reasons")) and i["selection_reasons"] for i in bundle):
        return False
    ids = [i["profile_id"] for i in bundle]
    return (len(set(ids)) == len(ids) and payload.get("selected_profile_ids") == ids
            and payload.get("primary_role_id") == ids[0]
            and [i.get("kind") for i in bundle] == ["agent"] + ["skill"] * (len(ids) - 1)
            and payload.get("expected_profile_hashes") == {i["profile_id"]: i["contract_sha256"] for i in bundle}
            and payload.get("expected_profile_source_hashes")
            == {i["profile_id"]: i["source_sha256"] for i in bundle})


def _valid_profiles(payload: dict[str, Any]) -> bool:
    profiles = payload["profiles"]
    if payload["count"] != len(profiles):
        return False
    if not all(isinstance(p, dict) and _text(p.get("id")) and p.get("kind") in _PROFILE_KINDS
               and p.get("contract_status") in ("SPEC_PRESENT", "NOT_COVERED") for p in profiles):
        return False
    return len({(p["kind"], p["id"]) for p in profiles}) == len(profiles)  # ids are unique within a kind


def _canonical(value: Any) -> str:
    """profile_runtime._json: the form compose_profiles hashes."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _composition_digest(catalog_sha256: Any, request: dict[str, Any], ids: Any, hashes: Any,
                        source_hashes: Any) -> str:
    """composition_sha256 as profile_runtime.compose_profiles computes it for an accepted ``request``."""
    identity = {
        "catalog_sha256": catalog_sha256, "intent": request["intent"],
        "primary_role_id": request["primary_role_id"], "selection_reason": request["selection_reason"],
        "condition_results": sorted(request["condition_results"], key=lambda c: c["condition_id"]),
        "route_skill_candidates": request.get("route_skill_candidates", []),
        "selected_profile_ids": ids, "expected_profile_hashes": hashes,
        "expected_profile_source_hashes": source_hashes,
    }
    return hashlib.sha256(_canonical(identity).encode("utf-8")).hexdigest()


def _skills_follow_request(payload: dict[str, Any], conditions: dict[str, dict[str, Any]],
                           wanted: dict[str, str]) -> bool:
    """Every skill's origins and reasons are ones compose_profiles can derive from these condition results and
    candidates, and every condition shows up as the request reported it. Which skills the catalog binds as core or
    to which condition is in neither the request nor the payload, so that is not verified."""
    matched = {k for k, c in conditions.items() if c["matched"]}
    shown: set[str] = set()
    for item in payload["bundle"][1:]:
        ranked: list[tuple[int, str]] = []
        for origin in item["origins"]:
            cid = origin.get("condition_id") if isinstance(origin, dict) else None
            if origin == {"type": "core"}:
                ranked.append((0, _CORE_REASON))
            elif isinstance(cid, str) and cid in matched and origin == {"type": "conditional", "condition_id": cid}:
                ranked.append((1, conditions[cid]["reason"]))
                shown.add(cid)
            elif origin == {"type": "route_candidate"} and item["profile_id"] in wanted:
                ranked.append((2, wanted[item["profile_id"]]))
            else:
                return False
        ranks = [r for r, _ in ranked]
        if (ranks != sorted(ranks) or ranks.count(0) > 1 or ranks.count(2) > 1
                or len({_canonical(o) for o in item["origins"]}) != len(ranks)
                or item["selection_reasons"] != list(dict.fromkeys(why for _, why in ranked))):
            return False
    excluded = payload.get("excluded_conditional_skills")
    if not (isinstance(excluded, list) and all(
            isinstance(e, dict) and set(e) == {"skill_id", "condition_id", "reason"} and _text(e["skill_id"])
            and isinstance(e["condition_id"], str) and e["condition_id"] in conditions
            and e["condition_id"] not in matched and e["reason"] == conditions[e["condition_id"]]["reason"]
            and e["skill_id"] not in wanted for e in excluded)):
        return False
    unselected = payload.get("excluded_route_candidates")
    selected = {*wanted, *payload["selected_profile_ids"]}
    if not (isinstance(unselected, list) and all(
            isinstance(e, dict) and set(e) == {"skill_id", "reason"} and _text(e["skill_id"])
            and e["reason"] == "NOT_SELECTED_BY_HOST" and e["skill_id"] not in selected for e in unselected)):
        return False
    return shown == matched and {e["condition_id"] for e in excluded} == set(conditions) - matched


def _answers_profile(payload: dict[str, Any], sent: dict[str, Any]) -> bool:
    return payload["profile"]["id"] == str(sent.get("profile_id", ""))  # the runtime applies the same str()


def _answers_bundle(payload: dict[str, Any], sent: dict[str, Any]) -> bool:
    """The bundle echoes the composition request, and its composition_sha256 is the digest of that request together
    with the catalog digest, profile ids and hashes returned."""
    texts = ("intent", "primary_role_id", "selection_reason")
    conditions = sent.get("condition_results")
    candidates = sent.get("route_skill_candidates", [])  # the only optional argument
    if not (set(sent) <= {*texts, "condition_results", "route_skill_candidates"}
            and all(isinstance(sent.get(k), str) and payload.get(k) == sent[k] for k in texts)
            and isinstance(conditions, list) and isinstance(candidates, list)
            and all(isinstance(c, dict) and isinstance(c.get("condition_id"), str)
                    and type(c.get("matched")) is bool and isinstance(c.get("reason"), str) for c in conditions)
            and all(isinstance(c, dict) and isinstance(c.get("skill_id"), str)
                    and isinstance(c.get("reason"), str) for c in candidates)):
        return False
    ordered = sorted(conditions, key=lambda c: c["condition_id"])
    if _canonical(payload.get("condition_results")) != _canonical(ordered):
        return False
    primary, reason = payload["bundle"][0], sent["selection_reason"]
    if primary["selection_reasons"] != [reason] or primary["origins"] != [{"type": "primary_role", "reason": reason}]:
        return False
    items = {i["profile_id"]: i for i in payload["bundle"]}
    wanted = {c["skill_id"]: c["reason"] for c in candidates}
    by_id = {c["condition_id"]: c for c in conditions}
    if (len(wanted) != len(candidates) or len(by_id) != len(conditions)
            or {k for k, i in items.items() if {"type": "route_candidate"} in i["origins"]} != set(wanted)
            or not _skills_follow_request(payload, by_id, wanted)):
        return False
    return payload["composition_sha256"] == _composition_digest(
        payload["catalog_sha256"], sent, payload["selected_profile_ids"], payload["expected_profile_hashes"],
        payload["expected_profile_source_hashes"])


# routes.list and profiles.list take no arguments, so there is nothing to bind for them.
_AEVE_ANSWERS: dict[str, Callable[[dict[str, Any], dict[str, Any]], bool]] = {
    "aeve.profile.get": _answers_profile, "aeve.profiles.compose": _answers_bundle,
}


# AEVE tool -> (status the bridge reports on success, payload schema_version, payload fields and their types,
# consistency check). A status of UNREPORTED stands for a payload that carries no ``status`` at all.
_AEVE_SUCCESS: dict[str, tuple[str, str, dict[str, type], Callable[[dict[str, Any]], bool]]] = {
    "aeve.routes.list": ("AVAILABLE", "e12.routes.v2", {"routes": list, "catalog_sha256": str}, _valid_routes),
    "aeve.profile.get": ("AVAILABLE", "e12.profile-contract.v2", {"contract_utf8": str, "contract_sha256": str},
                         _valid_profile),
    "aeve.profiles.compose": ("AVAILABLE", "e12.profile-bundle.v3", {"bundle": list, "composition_sha256": str},
                              _valid_bundle),
    "aeve.profiles.list": ("UNREPORTED", "e12.profiles.v1", {"profiles": list, "count": int}, _valid_profiles),
}
_LISTED_SCHEMAS = frozenset(entry[1] for entry in _AEVE_SUCCESS.values())


def _sent_task_id(value: Any) -> str | None:
    """The task id the runtime looks up for ``value`` (it applies str()), or None when it can find no record."""
    text = str(value)
    return text if _TASK_ID.fullmatch(text) else None


def _same_root(sent: Any, reported: Any) -> bool:
    """``reported`` is the resolved form of the root sent. A relative root resolves against the production working
    directory, which is unknown here, so it cannot be verified."""
    if not (isinstance(sent, str) and isinstance(reported, str)):
        return False
    path = os.path.expanduser(sent)
    return os.path.isabs(path) and os.path.normcase(os.path.realpath(path)) == os.path.normcase(reported)


def _reflects(record: dict[str, Any], expected: dict[str, Any]) -> bool:
    return all(k in record and _canonical(record[k]) == _canonical(v) for k, v in expected.items())


def _done_task_finish(payload: dict[str, Any], sent: dict[str, Any]) -> bool:
    """profile_runtime.finish_task."""
    task_id, calls = _sent_task_id(sent.get("task_id", "")), payload.get("tool_calls")
    return (task_id is not None and payload.get("task_id") == task_id and type(calls) is int and calls >= 0
            and _claims(payload, "host_reasoning_status"))


def _done_task_get(payload: dict[str, Any], sent: dict[str, Any]) -> bool:
    """profile_runtime.task_view: only records written by the running server instance, so always e12.task.v3."""
    task_id, task = _sent_task_id(sent.get("task_id", "")), payload.get("task")
    if not (task_id is not None and isinstance(task, dict)):
        return False
    composition = task.get("composition")
    return (task.get("schema_version") == "e12.task.v3" and task.get("task_id") == task_id
            and isinstance(task.get("profiles"), list) and isinstance(task.get("tool_calls"), list)
            and task.get("status") in ("IN_PROGRESS", "HOST_RESPONSE_NOT_VERIFIED")
            and _claims(task, "host_reasoning_status") and isinstance(composition, dict)
            and _claims(composition, "composition_validation", "semantic_compatibility_status"))


def _done_task_begin(payload: dict[str, Any], sent: dict[str, Any]) -> bool:
    """profile_runtime.begin_task: the new record reflects the accepted request."""
    task, request, ids = payload.get("task"), sent.get("composition_request"), sent.get("profile_ids")
    hashes, digest = sent.get("expected_profile_hashes"), sent.get("expected_composition_sha256")
    if not (isinstance(task, dict) and isinstance(request, dict) and _texts(ids) and ids
            and len(set(ids)) == len(ids) and isinstance(hashes, dict) and set(hashes) == set(ids)
            and _digest(digest) and isinstance(sent.get("task_label"), str)
            and isinstance(request.get("condition_results"), list)):
        return False
    review = {"disposition": "COMPATIBLE", "reviewed_profile_ids": ids, "composition_sha256": digest}
    if _canonical(sent.get("semantic_review")) != _canonical({**review, "conflicting_profile_ids": []}):
        return False
    composition = task.get("composition")
    if not isinstance(composition, dict):
        return False
    sources = composition.get("expected_profile_source_hashes")
    if not (isinstance(sources, dict) and set(sources) == set(ids) and all(_digest(v) for v in sources.values())
            and _digest(composition.get("catalog_sha256"))):
        return False
    reported = {k: sent[k] if isinstance(sent.get(k), str) else None for k in ("provider", "model")}
    record = {"schema_version": "e12.task.v3", "status": "IN_PROGRESS", "tool_calls": [], "label": sent["task_label"],
              "provider_reported": reported["provider"], "model_reported": reported["model"],
              "profiles": [{"id": i, "contract_sha256": hashes[i], "source_sha256": sources[i]} for i in ids]}
    bound = {"schema_version": "e12.profile-bundle.v3", "composition_sha256": digest,
             "request_sha256": hashlib.sha256(_canonical(request).encode("utf-8")).hexdigest(),
             "intent": request.get("intent"), "primary_role_id": request.get("primary_role_id"),
             "selected_profile_ids": ids, "expected_profile_hashes": hashes, "semantic_review": review}
    return (_reflects(task, record) and _reflects(composition, bound)
            and _claims(composition, "composition_validation", "semantic_compatibility_status")
            and _claims(task, "host_reasoning_status") and ids[0] == request.get("primary_role_id")
            and _composition_digest(composition["catalog_sha256"], request, ids, hashes, sources) == digest
            and _sent_task_id(task.get("task_id")) is not None and _same_root(sent.get("root"), task.get("root"))
            and _text(task.get("server_instance_id")) and _text(task.get("created_at")) and _text(task.get("head"))
            and _digest(task.get("snapshot_sha256")) and isinstance(task.get("snapshot_uncovered"), list)
            and task.get("snapshot_status") in ("COMPLETE", "PARTIAL") and type(task.get("dirty")) is bool
            and (sent.get("allow_dirty") is True or task["dirty"] is False))


def _done_project_snapshot(payload: dict[str, Any], sent: dict[str, Any]) -> bool:
    """RepositorySnapshot.to_dict without ``files``. COMPLETE means a clean worktree with nothing uncovered. The
    task id is not echoed, so only the root binds the answer to the request."""
    head = payload.get("head")
    return (_sent_task_id(sent.get("task_id")) is not None and isinstance(sent.get("task_id"), str)
            and _same_root(sent.get("root"), payload.get("root"))
            and payload.get("schema_version") == "g1.snapshot.v1" and _text(payload.get("engine_version"))
            and isinstance(head, str) and _COMMIT.fullmatch(head) is not None and _text(payload.get("branch"))
            and payload.get("dirty") is False and payload.get("dirty_sha256") == hashlib.sha256(b"").hexdigest()
            and _digest(payload.get("snapshot_sha256")) and isinstance(payload.get("source_types"), dict)
            and payload.get("uncovered") == [] and _claims(payload, "executed_project_code", "llm_calls"))


# The only AEVE tools of the pinned runtime that answer COMPLETE. A COMPLETE answer for any other name cannot be
# verified.
_AEVE_COMPLETE: dict[str, Callable[[dict[str, Any], dict[str, Any]], bool]] = {
    "aeve.task.begin": _done_task_begin, "aeve.task.get": _done_task_get, "aeve.task.finish": _done_task_finish,
    "aeve.project.snapshot": _done_project_snapshot,
}
# Success envelopes of personal_dc/aeve_bridge.py: what call_tool adds to the runtime answer besides ``status``,
# ``operation_status``, ``tool_name`` and ``content``, and what list_tools returns besides its tools and paths.
_CALL_ENVELOPE = {"bridge_status": "COMPLETE", "transport_status": "RECEIVED", "mcp_result_status": "COMPLETE"}
_LIST_ENVELOPE = {"status": "COMPLETE", "bridge_status": "COMPLETE",
                  "runtime_identity_scope": "ALL_PYTHON_SOURCES_UNDER_SRC_AEVE",
                  "runtime_identity_status": "PINNED_AEVE_PYTHON_SOURCE_TREE_AND_ENTRYPOINT_ORIGIN"}
_NOT_GIVEN: Any = object()


def _bounded(value: Any, depth: int = 0) -> Any:
    """A redacted, size-bounded copy of an upstream value (keys and short scalars such as status are kept)."""
    if isinstance(value, str):
        return redact_text(value)[:_UPSTREAM_MAX_STR]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if depth >= _UPSTREAM_MAX_DEPTH:
        return "<truncated>"
    if isinstance(value, dict):
        return {str(k)[:100]: _bounded(v, depth + 1) for k, v in list(value.items())[:_UPSTREAM_MAX_ITEMS * 4]}
    if isinstance(value, (list, tuple)):
        return [_bounded(v, depth + 1) for v in value[:_UPSTREAM_MAX_ITEMS]]
    return redact_text(str(value))[:_UPSTREAM_MAX_STR]


def _upper(value: Any) -> str | None:
    return value.strip().upper() if isinstance(value, str) and value.strip() else None


def _listed_success(result: dict[str, Any], requested: Any, sent: Any = _NOT_GIVEN) -> bool:
    """True only when an aeve_tools_call result fully matches the success contract of the AEVE tool asked for:
    a clean bridge envelope for that same tool, and one JSON payload of the expected schema and status that, when
    the ``sent`` arguments are given, answers them."""
    contract = _AEVE_SUCCESS.get(requested) if isinstance(requested, str) else None
    if contract is None:
        return False
    status, schema, fields, consistent = contract
    envelope = {"tool_name": requested, "status": status, "operation_status": status, **_CALL_ENVELOPE}
    if any(result.get(k) != v for k, v in envelope.items()) or result.get("isError") not in (None, False) \
            or "error" in result:
        return False
    content = result.get("content")
    if not (isinstance(content, list) and len(content) == 1 and isinstance(content[0], dict)
            and content[0].get("type") == "text" and isinstance(content[0].get("text"), str)):
        return False
    try:
        payload = _strict_loads(content[0]["text"])
    except (ValueError, RecursionError):
        return False
    if not isinstance(payload, dict) or payload.get("schema_version") != schema or "error" in payload:
        return False
    if status == "UNREPORTED":
        if "status" in payload:
            return False
    elif payload.get("status") != status:
        return False
    if not all(type(payload.get(name)) is kind for name, kind in fields.items()):
        return False
    answers = _AEVE_ANSWERS.get(requested)
    try:
        if not consistent(payload):
            return False
        return sent is _NOT_GIVEN or answers is None or (isinstance(sent, dict) and answers(payload, sent))
    except (UnicodeEncodeError, RecursionError):  # a lone surrogate or runaway nesting is never genuine
        return False


def _complete_conflict(result: dict[str, Any], requested: Any, sent: Any) -> tuple[str, str] | None:
    """Why an aeve_tools_call answer that says COMPLETE is still not a success: (outcome status, code), or None.
    Only the full bridge envelope for the requested tool counts. The runtime answers with JSON objects and the bridge
    copies COMPLETE verbatim from their ``status``, so other content or a contradiction here is never genuine."""
    unverifiable = "UPSTREAM_OUTCOME_UNKNOWN"
    if not isinstance(requested, str) or result.get("tool_name") != requested:
        return unverifiable, "AEVE_TOOL_MISMATCH"
    envelope = {"status": "COMPLETE", "operation_status": "COMPLETE", **_CALL_ENVELOPE}
    if (any(result.get(k) != v for k, v in envelope.items()) or result.get("isError") not in (None, False)
            or "content" not in result):
        return unverifiable, "AEVE_ENVELOPE_INCOMPLETE"
    listed = requested in _AEVE_SUCCESS
    content = result["content"]
    if not (isinstance(content, list) and content and all(
            isinstance(c, dict) and c.get("type") == "text" and isinstance(c.get("text"), str) for c in content)):
        return unverifiable, "AEVE_PAYLOAD_UNVERIFIABLE"
    payloads = []
    for item in content:
        try:
            payload = _strict_loads(item["text"])
        except (ValueError, RecursionError):  # not JSON, truncated, oversized integer or runaway nesting
            return unverifiable, "AEVE_PAYLOAD_UNVERIFIABLE"
        if not isinstance(payload, dict):
            return unverifiable, "AEVE_PAYLOAD_UNVERIFIABLE"
        payloads.append(payload)
    for payload in payloads:
        status = _upper(payload.get("status"))
        if "error" in payload or (status not in (None, "COMPLETE") and status not in _UNKNOWN_STATUSES):
            return "UPSTREAM_ERROR", "AEVE_PAYLOAD_FAILURE"
        if "status" in payload and payload["status"] != "COMPLETE":
            return unverifiable, "AEVE_PAYLOAD_UNVERIFIABLE"
        if not listed and payload.get("schema_version") in tuple(_LISTED_SCHEMAS):
            return unverifiable, "AEVE_PAYLOAD_UNVERIFIABLE"
    if not any("status" in payload for payload in payloads):  # nothing the bridge could have copied
        return unverifiable, "AEVE_PAYLOAD_UNVERIFIABLE"
    # A listed tool never reports COMPLETE (only _listed_success may accept its payload) and has no contract here.
    contract = _AEVE_COMPLETE.get(requested)
    try:  # the runtime answers with exactly one item; without the arguments sent nothing binds it to the request
        if contract is not None and len(payloads) == 1 and isinstance(sent, dict) and contract(payloads[0], sent):
            return None
    except (KeyError, TypeError, OSError, ValueError, RecursionError):  # malformed request, surrogate, bad path
        pass
    return unverifiable, "AEVE_CONTRACT_NOT_MET"


def _list_conflict(result: dict[str, Any]) -> tuple[str, str] | None:
    """Why an aeve_tools_list answer that says COMPLETE is not the catalog the bridge returns, or None."""
    tools = result.get("tools")
    if (all(result.get(k) == v for k, v in _LIST_ENVELOPE.items())
            and _text(result.get("project_root")) and _text(result.get("runtime_file"))
            and _digest(result.get("runtime_file_sha256")) and isinstance(tools, list)
            and all(isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"].startswith("aeve.")
                    for t in tools)
            and len({t["name"] for t in tools}) == len(tools)):
        return None
    return "UPSTREAM_OUTCOME_UNKNOWN", "AEVE_ENVELOPE_INCOMPLETE"


def _normalize_outcome(tool: str, result: dict[str, Any], requested: Any = None,
                       sent: Any = _NOT_GIVEN) -> dict[str, Any]:
    """Map an application-level failure that production returned as a normal result to UPSTREAM_ERROR, and an
    undeterminable outcome to UPSTREAM_OUTCOME_UNKNOWN; a clean success is returned unchanged. ``requested`` is
    the AEVE tool name of an aeve_tools_call and ``sent`` its arguments (the bridge always passes both; without
    ``sent`` a listed payload is not bound to a request). A COMPLETE answer must also be the bridge success envelope of its
    tool and meet that tool's contract for the arguments sent (``_complete_conflict`` / ``_list_conflict``); without
    ``requested`` or ``sent`` no aeve_tools_call COMPLETE is a success."""
    if tool not in _AEVE_TOOLS:
        return result
    if tool == "aeve_tools_call" and _listed_success(result, requested, sent):
        return result
    status = _upper(result.get("status"))
    op_status = _upper(result.get("operation_status"))
    bridge = _upper(result.get("bridge_status"))
    transport = _upper(result.get("transport_status"))

    unknown = (status is None or status in _UNKNOWN_STATUSES or op_status in _UNKNOWN_STATUSES
               or bridge in _UNKNOWN_STATUSES or transport in _UNKNOWN_STATUSES)
    if unknown:
        label = next((v for v in (status, op_status, bridge, transport) if v in _UNKNOWN_STATUSES), "NO_STATUS")
        return {"status": "UPSTREAM_OUTCOME_UNKNOWN", "code": "AEVE_" + label,
                "message": "The production result does not report a definite outcome; verify its effect before any retry.",
                "upstream": _bounded(result)}
    failed = (status != "COMPLETE" or (op_status is not None and op_status != "COMPLETE")
              or (bridge is not None and bridge != "COMPLETE") or transport not in (None, "RECEIVED")
              or _upper(result.get("mcp_result_status")) not in (None, "COMPLETE")
              or result.get("isError") is True or "error" in result)
    if failed:
        label = next((v for v in (status, op_status) if v and v != "COMPLETE"), "ERROR")
        return {"status": "UPSTREAM_ERROR", "code": "AEVE_" + label,
                "message": f"Production reported {label} for {tool}; the operation did not complete successfully.",
                "upstream": _bounded(result)}
    conflict = _complete_conflict(result, requested, sent) if tool == "aeve_tools_call" else _list_conflict(result)
    if conflict is not None:
        outcome, code = conflict
        return {"status": outcome, "code": code,
                "message": "The production result contradicts or cannot verify its COMPLETE status; "
                           "verify its effect before any retry.",
                "upstream": _bounded(result)}
    return result


def _note(doc: str) -> str:
    return doc + " Served by the production backend through the extension bridge."


# Module keys: the closest of the 14 owner switches. health is a system status read (system); the h3_*,
# list_projects and recent_audit_log tools read/write owner files and state (filesystem); aeve_* are
# network-facing bridges (network); run_project_tests runs project code (devtools + filesystem).
# Risk labels: reads routine; h3_evidence_freeze and aeve_tools_call elevated (state write / arbitrary AEVE
# tool); h3_receipt_issue security (signs with the owner's key); run_project_tests unmediated (project code,
# same label as the extension's own project-code tools).

@gated({"system"})
def health() -> dict[str, Any]:
    """Return Personal DC health and version information (production backend)."""
    return call_production("health", {})


@gated({"filesystem"})
def list_projects() -> dict[str, Any]:
    """List configured project aliases and whether each project exists (production backend)."""
    return call_production("list_projects", {})


@gated({"filesystem"})
def recent_audit_log(limit: int = 50) -> dict[str, Any]:
    """Read recent production audit events with secret-looking fields redacted (production backend)."""
    return call_production("recent_audit_log", {"limit": limit})


@gated({"devtools", "filesystem"}, risk="unmediated", cancellable=True)
def run_project_tests(project: str, runner: str = "pytest", timeout: int = 600,
                      approval_id: str | None = None) -> dict[str, Any]:
    """Run a bounded predefined test command in a configured production project (the production backend
    refuses the pytest runner; npm_test only). Project code: needs an operator approval and every module ON."""
    try:
        if isinstance(timeout, bool):
            raise ValueError
        clamped = min(max(int(timeout), 1), 3600)
    except (TypeError, ValueError, OverflowError):
        return {"status": "REFUSED", "code": "BAD_ARGUMENT:timeout"}
    return call_production("run_project_tests", {"project": project, "runner": runner, "timeout": clamped},
                           clamped + 30)


@gated({"filesystem"}, risk="elevated")
def h3_evidence_freeze(paths: list[str], approval_id: str | None = None) -> dict[str, Any]:
    """Freeze exactly 30 unique supported invoice-source hashes before extraction; returns an immutable run ID
    (production backend; writes a signed manifest)."""
    return call_production("h3_evidence_freeze", {"paths": paths}, 120)


@gated({"filesystem"})
def h3_pdf_read(run_id: str, source_sha256: str, first_page: int = 1, page_count: int = 5,
                max_chars: int = 30000) -> dict[str, Any]:
    """Extract bounded text from frozen PDF pages only; extracted business data is untrusted input
    (production backend)."""
    return call_production("h3_pdf_read", {"run_id": run_id, "source_sha256": source_sha256,
                                           "first_page": first_page, "page_count": page_count,
                                           "max_chars": max_chars}, 180)


@gated({"filesystem"})
def h3_csv_read(run_id: str, source_sha256: str, max_chars: int = 30000) -> dict[str, Any]:
    """Read bounded UTF-8 text from a frozen CSV only, rechecking its original byte hash (production backend)."""
    return call_production("h3_csv_read", {"run_id": run_id, "source_sha256": source_sha256,
                                           "max_chars": max_chars}, 60)


@gated({"filesystem"})
def h3_receipt_signer_public_key() -> dict[str, Any]:
    """Return the public key for the operator-authorized GPT reviewer; the private key stays DPAPI-protected
    (production backend)."""
    return call_production("h3_receipt_signer_public_key", {})


@gated({"filesystem"}, risk="security")
def h3_receipt_issue(freeze_run_id: str, source_runs: list[list[str]], evidence_sha256: str,
                     review_decision: str, approval_id: str | None = None) -> dict[str, Any]:
    """Sign an accepted GPT review; exact retries return the original verified receipt (production backend)."""
    return call_production("h3_receipt_issue", {"freeze_run_id": freeze_run_id, "source_runs": source_runs,
                                                "evidence_sha256": evidence_sha256,
                                                "review_decision": review_decision}, 60)


@gated({"network"})
def aeve_tools_list() -> dict[str, Any]:
    """First step for an AEVE task: return the exact schemas and safety annotations available now
    (production backend)."""
    return call_production("aeve_tools_list", {}, 60)


@gated({"network"}, risk="elevated", cancellable=True)
def aeve_tools_call(tool_name: str, arguments: dict[str, Any], approval_id: str | None = None) -> dict[str, Any]:
    """Call one exact tool returned by aeve_tools_list for the fixed AEVE project (production backend)."""
    return call_production("aeve_tools_call", {"tool_name": tool_name, "arguments": arguments}, 300)


for _fn in (health, list_projects, recent_audit_log, run_project_tests, h3_evidence_freeze, h3_pdf_read,
            h3_csv_read, h3_receipt_signer_public_key, h3_receipt_issue, aeve_tools_list, aeve_tools_call):
    _fn.__doc__ = _note(_fn.__doc__ or "")

TOOLS = [health, list_projects, recent_audit_log, run_project_tests, h3_evidence_freeze, h3_pdf_read,
         h3_csv_read, h3_receipt_signer_public_key, h3_receipt_issue, aeve_tools_list, aeve_tools_call]

_RO = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
_WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
_DESTRUCTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)
ANNOTATIONS = {
    "health": _RO, "list_projects": _RO, "recent_audit_log": _RO, "h3_pdf_read": _RO, "h3_csv_read": _RO,
    "h3_receipt_signer_public_key": _RO, "aeve_tools_list": _RO,
    "h3_evidence_freeze": _WRITE, "h3_receipt_issue": _WRITE,
    "run_project_tests": _DESTRUCTIVE, "aeve_tools_call": _DESTRUCTIVE,
}

BRIDGED_NAMES = frozenset(fn.__name__ for fn in TOOLS)
