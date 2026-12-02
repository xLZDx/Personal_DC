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

import ipaddress
import json
import os
import threading
import time
from typing import Any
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


class _DeadlineExceeded(Exception):
    """The total monotonic deadline of the whole bridged call passed."""


def _unknown(code: str) -> dict[str, Any]:
    """A failure after the tools/call request was sent: the production side may have executed it."""
    return {"status": "UPSTREAM_OUTCOME_UNKNOWN", "code": code,
            "message": "The call may have executed on the production side; verify its effect before any retry."}


def _post(client: httpx.Client, url: str, body: dict[str, Any], timeout: httpx.Timeout,
          deadline: float) -> tuple[int, Any]:
    """One JSON-RPC POST; returns (http status, decoded message or None). Raises httpx errors / ValueError /
    _DeadlineExceeded (the monotonic ``deadline`` is checked per received chunk, so a slow drip is bounded)."""
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": PROTOCOL_VERSION}
    with client.stream("POST", url, json=body, headers=headers, timeout=timeout) as resp:
        raw = bytearray()
        for chunk in resp.iter_bytes():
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
    if "text/event-stream" in ctype:  # tolerate SSE framing: first data event carrying a JSON-RPC response
        for line in text.splitlines():
            if line.startswith("data:"):
                return status, json.loads(line[5:].strip())
        raise ValueError("NO_DATA_EVENT")
    return status, json.loads(text)


def call_production(tool: str, arguments: dict[str, Any], read_timeout_s: float = READ_TIMEOUT_S) -> dict[str, Any]:
    """initialize + tools/call against production. Failures become UPSTREAM_DOWN (nothing was sent),
    UPSTREAM_OUTCOME_UNKNOWN (the tools/call was sent: it may have run), UPSTREAM_ERROR or UPSTREAM_BUSY.
    Only a gate cancellation (Cancelled) propagates."""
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
    deadline = time.monotonic() + read_timeout_s + DEADLINE_MARGIN_S
    sent = False  # True once the tools/call POST may have reached production

    def timeout_for() -> httpx.Timeout:
        left = max(0.1, deadline - time.monotonic())
        return httpx.Timeout(connect=CONNECT_TIMEOUT_S, read=min(read_timeout_s, left), write=CONNECT_TIMEOUT_S,
                             pool=CONNECT_TIMEOUT_S)

    try:
        with httpx.Client(trust_env=False, follow_redirects=False) as client:
            op = current_op()
            # Emergency Stop / module OFF / open-mode OFF closes the connection mid-call, but only for a
            # cancellable tool; a non-cancellable one is left to finish within its total deadline.
            if op is not None and op.cancellable:
                def close_client() -> Any:
                    client.close()
                    if sent:  # tools/call already sent: production keeps running, the stop is not verified
                        return {"status": "STOP_INCOMPLETE"}
                    return True
                op.on_cancel(close_client)
            status, msg = _post(client, url, {
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                           "clientInfo": {"name": "pdc-ext-bridge", "version": "1"}}}, timeout_for(), deadline)
            if status != 200 or not isinstance(msg, dict) or "result" not in msg:
                return _down(f"HTTP_{status}" if status != 200 else "BAD_INITIALIZE")
            checkpoint()  # a stop that arrived during initialize cancels the call before it is sent
            sent = True
            status, msg = _post(client, url, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                              "params": {"name": tool, "arguments": arguments}},
                                timeout_for(), deadline)
    except Cancelled:
        raise
    except httpx.ConnectError:
        return _down("CONNECT_FAILED")
    except (httpx.TimeoutException, _DeadlineExceeded):
        return _unknown("TIMEOUT_AFTER_SEND") if sent else _down("TIMEOUT")
    except httpx.HTTPError:
        return _unknown("HTTP_ERROR_AFTER_SEND") if sent else _down("HTTP_ERROR")
    except ValueError as exc:  # invalid JSON / UnicodeDecodeError / RESPONSE_TOO_LARGE
        code = "RESPONSE_TOO_LARGE" if str(exc) == "RESPONSE_TOO_LARGE" else "INVALID_RESPONSE"
        return _unknown(code + "_AFTER_SEND") if sent else _down(code)
    except Exception:
        return _unknown("BRIDGE_FAILED_AFTER_SEND") if sent else _down("BRIDGE_FAILED")
    if status != 200:
        return _unknown(f"HTTP_{status}_AFTER_SEND")
    if not isinstance(msg, dict):
        return _unknown("INVALID_RESPONSE_AFTER_SEND")
    if "error" in msg:
        err = msg["error"]
        return _error(err.get("message") if isinstance(err, dict) else err)
    result = msg.get("result")
    if not isinstance(result, dict):
        return _unknown("INVALID_RESPONSE_AFTER_SEND")
    content = result.get("content")
    first_text = next((c.get("text") for c in content if isinstance(c, dict) and c.get("type") == "text"
                       and isinstance(c.get("text"), str)), None) if isinstance(content, list) else None
    if result.get("isError"):
        return _error(first_text if first_text is not None else "tool error")
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        return structured
    if first_text is not None:
        try:
            parsed = json.loads(first_text)
        except ValueError:
            return {"text": first_text}
        return parsed if isinstance(parsed, dict) else {"result": parsed}
    return {"text": ""}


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
