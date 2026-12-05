from __future__ import annotations

import asyncio
import base64
import contextlib
import functools
import hashlib
import hmac
import inspect
import json
import os
import re
import platform
import secrets
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from . import __version__
from .aeve_bridge import (
    aeve_tools_call as aeve_tools_call_impl,
    aeve_tools_list as aeve_tools_list_impl,
)
from .audit import recent, record
from .config import policy_config
from .executor import MAX_CAPTURE, check_remote_path, feed, query, run, run_scp, run_ssh
from .gitguard import DIFF_FLAGS, add_listing, check_stage_request, diff_exclusions, refuse_staging, verify_diff
from .policy import Policy, PolicyError, check_file_destination, check_file_modification, refuse_sensitive_read
from .projects import describe_projects, project_path, project_spelling
from dc_v2.winops import procs
from dc_v2.winops.common import dpapi_protect, dpapi_unprotect, file_lock, secret_path, state_dir

mcp = FastMCP(
    "Personal DC",
    instructions=(
        "Private Windows workstation gateway. Respect policy errors. "
        "Deletion is intentionally unavailable. Prefer read-only tools before write tools."
    ),
    host="127.0.0.1",
    port=int(os.environ.get("PERSONAL_DC_PORT", "18765")),
    stateless_http=True,
    json_response=True,
)

READ_ONLY = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
LOCAL_WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)
LOCAL_ADDITIVE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)
OPEN_WORLD_WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)
AEVE_BRIDGE_CALL = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)


def _tool(annotations: ToolAnnotations):
    """Register an MCP tool. Sync tools run in a worker thread.

    FastMCP calls a sync tool inline on the event loop, so one slow git/ssh/file call froze the health probe;
    the supervisor then restarted the backend AND the tunnel and every client saw errors (rate-limited retries).
    The returned function stays the plain sync one so direct callers and tests are unchanged.
    """
    def decorate(fn):
        if inspect.iscoroutinefunction(fn):
            mcp.tool(annotations=annotations)(fn)
            return fn

        @functools.wraps(fn)
        async def threaded(*args, **kwargs):
            return await asyncio.to_thread(fn, *args, **kwargs)

        mcp.tool(annotations=annotations)(threaded)
        return fn

    return decorate


def _bounded(value: str, limit: int, maximum: int = 100000) -> str:
    safe_limit = max(100, min(int(limit), maximum))
    return value[:safe_limit]


@_tool(READ_ONLY)
def health() -> dict[str, Any]:
    """Return Personal DC health and version information."""
    return {
        "ok": True,
        "name": "Personal DC",
        "version": os.environ.get("PERSONAL_DC_PRODUCT_VERSION", __version__),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "deletion_tool_exposed": False,
    }


@_tool(READ_ONLY)
def list_projects() -> list[dict[str, Any]]:
    """List configured project aliases and whether each project exists."""
    return describe_projects()


@_tool(READ_ONLY)
def list_directory(path: str, limit: int = 250) -> list[dict[str, Any]]:
    """List a directory inside allowed roots. Protected paths are rejected."""
    policy = Policy()
    safe = policy.resolve_path(path)
    refuse_sensitive_read(safe)
    if not safe.is_dir():
        raise NotADirectoryError(str(safe))
    result: list[dict[str, Any]] = []
    skipped = 0

    def order(child: Path) -> tuple[bool, str]:
        try:
            return not child.is_dir(), child.name.casefold()
        except OSError:
            return True, child.name.casefold()

    for child in sorted(safe.iterdir(), key=order):
        try:
            if policy.is_internal_path(child):
                continue
            if child.name.casefold() in policy.protected_components or policy.is_protected_name(child.name):
                continue
            child.name.encode("utf-8")  # an unencodable name would break the whole response
            is_dir = child.is_dir()
            size = child.stat().st_size if child.is_file() else None
        except (OSError, RuntimeError, ValueError):
            skipped += 1  # dangling link / loop / access error: skip the entry, keep listing the rest
            continue
        result.append(
            {
                "name": child.name,
                "path": str(child),
                "type": "directory" if is_dir else "file",
                "size": size,
            }
        )
        if len(result) >= max(1, min(int(limit), 1000)):
            break
    record("fs.list", "OK", path=str(safe), count=len(result), skipped=skipped)
    return result


def _content_path(policy: Policy, raw: str) -> Path:
    """Resolve a file whose content a tool reads. The requested spelling is judged too: resolving a junctioned
    ``.claude`` folder loses the name that marks its settings."""
    safe = policy.resolve_path(raw)  # first: it rejects unsafe syntax before any filesystem call
    refuse_sensitive_read(Path(os.path.abspath(os.path.expanduser(str(raw)))))
    refuse_sensitive_read(safe)
    return safe


@_tool(READ_ONLY)
def read_text_file(path: str, max_chars: int = 30000) -> dict[str, Any]:
    """Read a UTF-8 text file inside allowed roots with a bounded response."""
    safe = _content_path(Policy(), path)
    if not safe.is_file():
        raise FileNotFoundError(str(safe))
    if safe.stat().st_size > 10 * 1024 * 1024:
        raise ValueError("File is larger than the 10 MiB read limit.")
    data = safe.read_text(encoding="utf-8", errors="replace")
    content = _bounded(data, max_chars)
    record("fs.read", "OK", path=str(safe), size=len(data))
    return {"path": str(safe), "content": content, "truncated": len(content) < len(data)}


_H3_STATE = state_dir() / "h3"
_H3_LOCK = threading.RLock()
_H3_MAX_SOURCE_BYTES = 64 * 1024 * 1024
_H3_MAX_PAGES_PER_READ = 5
_H3_MAX_TEXT_CHARS = 30000
_H3_PARSER_MEMORY_BYTES = 256 * 1024 * 1024
_H3_PARSER_TIMEOUT_S = 20
_H3_PARSER_SLOT_WAIT_S = 25
_H3_PARSER_SLOTS = threading.BoundedSemaphore(1)
_H3_SOURCE_FORMATS = {".pdf": "pdf", ".csv": "csv", ".xlsx": "xlsx",
                      ".png": "image", ".jpg": "image", ".jpeg": "image"}


def _stable_source_bytes(path: str) -> tuple[Path, bytes, str, str]:
    safe = _content_path(Policy(), path)
    file_format = _H3_SOURCE_FORMATS.get(safe.suffix.casefold())
    if file_format is None or not safe.is_file():
        raise ValueError("UNSUPPORTED_H3_SOURCE_FILE")
    before = safe.stat()
    if before.st_size <= 0 or before.st_size > _H3_MAX_SOURCE_BYTES:
        raise ValueError("H3_SOURCE_SIZE_OUT_OF_RANGE")
    with safe.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_size, opened.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
            raise ValueError("PDF_CHANGED_BEFORE_READ")
        data = stream.read(_H3_MAX_SOURCE_BYTES + 1)
        after = os.fstat(stream.fileno())
    final = safe.stat()
    identity = lambda row: (row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns)
    if len(data) != before.st_size or identity(opened) != identity(after) or identity(after) != identity(final):
        raise ValueError("PDF_CHANGED_DURING_READ")
    return safe, data, hashlib.sha256(data).hexdigest(), file_format


def _h3_manifest_path(run_id: str) -> Path:
    if not re.fullmatch(r"h3-[0-9a-f]{32}", run_id or ""):
        raise ValueError("INVALID_H3_RUN_ID")
    return _H3_STATE / f"{run_id}.json"


def _h3_audit(action: str, status: str, **details: Any) -> None:
    """Audit on a failure path: a broken log must not replace the original error."""
    with contextlib.suppress(OSError):
        record(action, status, **details)


def _h3_publish_new(target: Path, data: bytes) -> bool:
    """Write a temp file, fsync it and publish it atomically. False when ``target`` exists (never replaced)."""
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(6)}.tmp")
    try:
        with tmp.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            if os.name == "nt":
                os.rename(tmp, target)  # Windows rename fails when the target exists
            else:
                os.link(tmp, target)
        except FileExistsError:
            return False
        return True
    finally:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)


def _h3_quarantine(path: Path, reason: str) -> None:
    """Move an unusable leftover aside (kept as evidence, nothing is deleted)."""
    aside = path.with_name(f"{path.name}.corrupt-{secrets.token_hex(6)}")
    os.rename(path, aside)
    record("h3.file.quarantine", "OK", file=path.name, moved_to=aside.name, reason=reason)


def _h3_load_key(name: str, generate: Callable[[], bytes], invalid_code: str,
                 recover_blank: bool = True) -> bytes:
    """Load a 32-byte DPAPI-protected key, creating it atomically when absent.

    Recovery: an empty or all-zero file (an interrupted write) never held a key, so with ``recover_blank`` it is
    moved aside and a key is created. Any other unreadable content may be a valid key (for example a DPAPI
    failure): it is never replaced automatically; the call fails until the owner moves the file aside. Without
    ``recover_blank`` a blank file fails the same way.
    """
    path = secret_path(name)
    with _H3_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(path.with_suffix(".lock")):
            if path.exists() and not path.read_bytes().strip(b"\0"):
                if not recover_blank:
                    # A new signing key is a new signer identity: only the owner may decide that.
                    _h3_audit("h3.key.load", "ERROR", key_name=name, reason=invalid_code)
                    raise RuntimeError(invalid_code)
                _h3_quarantine(path, "BLANK_KEY_FILE")
            if not path.exists() and _h3_publish_new(path, dpapi_protect(generate())):
                record("h3.key.create", "OK", key_name=name)
            try:
                key = dpapi_unprotect(path.read_bytes())
            except (OSError, PolicyError) as exc:
                _h3_audit("h3.key.load", "ERROR", key_name=name, reason=str(exc)[:200])
                raise
    if len(key) != 32:
        _h3_audit("h3.key.load", "ERROR", key_name=name, reason=invalid_code)
        raise RuntimeError(invalid_code)
    return key


def _h3_manifest_key() -> bytes:
    return _h3_load_key("h3-manifest-key", lambda: secrets.token_bytes(32), "H3_MANIFEST_KEY_INVALID")


def _h3_manifest_mac(body: dict[str, Any]) -> str:
    payload = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(_h3_manifest_key(), payload, hashlib.sha256).hexdigest()


def _read_h3_manifest(run_id: str) -> dict[str, Any]:
    manifest_path = _h3_manifest_path(run_id)
    with _H3_LOCK:
        if manifest_path.stat().st_size > 64 * 1024:
            raise ValueError("H3_FREEZE_MANIFEST_TOO_LARGE")
        with manifest_path.open("rb") as stream:
            manifest_bytes = stream.read(64 * 1024 + 1)
    if len(manifest_bytes) > 64 * 1024:
        raise ValueError("H3_FREEZE_MANIFEST_TOO_LARGE")
    try:
        manifest = json.loads(manifest_bytes)
    except (ValueError, RecursionError) as exc:
        _h3_audit("h3.manifest.read", "ERROR", run_id=run_id, reason="H3_FREEZE_MANIFEST_INVALID")
        raise ValueError("H3_FREEZE_MANIFEST_INVALID") from exc
    if not isinstance(manifest, dict):
        raise ValueError("H3_FREEZE_MANIFEST_INVALID")
    stored_mac = manifest.pop("integrity_hmac_sha256", None)
    if not isinstance(stored_mac, str) or not hmac.compare_digest(stored_mac, _h3_manifest_mac(manifest)):
        raise ValueError("H3_FREEZE_MANIFEST_INTEGRITY_FAILED")
    if (manifest.get("schema") != "personal-dc-h3-freeze-v1" or manifest.get("run_id") != run_id
            or not isinstance(manifest.get("sources"), list) or len(manifest["sources"]) != 30):
        raise ValueError("H3_FREEZE_MANIFEST_INVALID")
    return manifest


def _h3_signing_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    def generate() -> bytes:
        return Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )

    return Ed25519PrivateKey.from_private_bytes(
        _h3_load_key("h3-gpt-reviewer-ed25519", generate, "H3_SIGNING_KEY_INVALID", recover_blank=False))


def _h3_signer_identity() -> tuple[str, str, bytes]:
    from cryptography.hazmat.primitives import serialization

    public = _h3_signing_key().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    key_id = "gpt-pdc-" + hashlib.sha256(public).hexdigest()[:16]
    return "gpt-authorized-reviewer", key_id, public


def _parse_pdf_isolated(data: bytes, first_page: int, page_count: int, max_chars: int) -> dict[str, Any]:
    if os.name != "nt":
        raise RuntimeError("PDF_PARSER_REQUIRES_WINDOWS_JOB_ISOLATION")
    worker = Path(__file__).with_name("pdf_worker.py")
    env_names = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA")
    env = {name: os.environ[name] for name in env_names if os.environ.get(name)}
    job = procs.Job(memory_limit_bytes=_H3_PARSER_MEMORY_BYTES, max_active=1, kill_on_close=True)
    process = None
    try:
        flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP | procs.CREATE_SUSPENDED
        process = subprocess.Popen(
            # -E -P instead of -I: -I also drops the user site-packages, where pypdf may be installed.
            [sys.executable, "-E", "-P", str(worker), str(first_page), str(page_count), str(max_chars)],
            cwd=str(worker.parent.parent), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, shell=False, creationflags=flags,
        )
        if not job.assign(int(process._handle)):
            process.kill()
            process.wait(timeout=5)
            raise RuntimeError("PDF_PARSER_JOB_ASSIGNMENT_FAILED")
        procs.resume_process(int(process._handle))
        output, _ = process.communicate(input=data, timeout=_H3_PARSER_TIMEOUT_S)
        if process.returncode == 3:
            raise RuntimeError("PDF_PARSER_DEPENDENCY_MISSING")
        if process.returncode != 0 or len(output) > _H3_MAX_TEXT_CHARS * 8:
            raise RuntimeError("PDF_PARSER_FAILED")
        try:
            parsed = json.loads(output.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise RuntimeError("PDF_PARSER_OUTPUT_INVALID") from exc
        if not isinstance(parsed, dict) or not isinstance(parsed.get("pages"), list):
            raise RuntimeError("PDF_PARSER_OUTPUT_INVALID")
        return parsed
    except subprocess.TimeoutExpired as exc:
        job.terminate()
        if process is not None:
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=5)
        raise RuntimeError("PDF_PARSER_TIMEOUT") from exc
    finally:
        try:
            if process is not None and process.poll() is None:
                job.terminate()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=5)
        finally:
            job.close()
            if process is not None:
                for pipe in (process.stdin, process.stdout):
                    if pipe is not None:
                        with contextlib.suppress(OSError):
                            pipe.close()


@_tool(LOCAL_ADDITIVE)
def h3_evidence_freeze(paths: list[str]) -> dict[str, Any]:
    """Freeze exactly 30 unique supported invoice-source hashes before extraction; returns an immutable run ID."""
    if not isinstance(paths, list) or len(paths) != 30 or any(not isinstance(item, str) for item in paths):
        raise ValueError("H3_REQUIRES_EXACTLY_30_UNIQUE_SOURCES")
    files = []
    seen_paths: set[str] = set()
    seen_hashes: set[str] = set()
    for raw in paths:
        safe, _data, digest, file_format = _stable_source_bytes(raw)
        normalized = str(safe).casefold()
        if normalized in seen_paths or digest in seen_hashes:
            raise ValueError("H3_DUPLICATE_SOURCE")
        seen_paths.add(normalized)
        seen_hashes.add(digest)
        files.append({"path": str(safe), "file_format": file_format, "source_sha256": digest})
    run_id = "h3-" + uuid.uuid4().hex
    record_data = {"schema": "personal-dc-h3-freeze-v1", "run_id": run_id,
                   "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "sources": files}
    record_data["integrity_hmac_sha256"] = _h3_manifest_mac(record_data)
    target = _h3_manifest_path(run_id)
    with _H3_LOCK:
        _H3_STATE.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(record_data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(payload) > 64 * 1024:  # the reader refuses a larger manifest, so none is ever published
            raise ValueError("H3_FREEZE_MANIFEST_TOO_LARGE")
        if not _h3_publish_new(target, payload):
            raise FileExistsError("H3_FREEZE_MANIFEST_EXISTS")
    record("h3.pdf.freeze", "OK", run_id=run_id, source_count=30,
           sources_sha256=hashlib.sha256(payload).hexdigest())
    return record_data


@_tool(READ_ONLY)
def h3_pdf_read(run_id: str, source_sha256: str, first_page: int = 1,
                page_count: int = 5, max_chars: int = 30000) -> dict[str, Any]:
    """Extract bounded text from frozen PDF pages only; extracted business data is untrusted input."""
    if not re.fullmatch(r"[0-9a-f]{64}", source_sha256 or ""):
        raise ValueError("INVALID_SOURCE_SHA256")
    if type(first_page) is not int or first_page < 1 or type(page_count) is not int \
            or not 1 <= page_count <= _H3_MAX_PAGES_PER_READ:
        raise ValueError("PDF_PAGE_RANGE_OUT_OF_RANGE")
    max_chars = max(100, min(int(max_chars), _H3_MAX_TEXT_CHARS))
    manifest = _read_h3_manifest(run_id)
    source = next((row for row in manifest["sources"]
                   if isinstance(row, dict) and row.get("source_sha256") == source_sha256), None)
    if source is None:
        raise ValueError("SOURCE_NOT_IN_H3_RUN")
    if source.get("file_format") != "pdf":
        raise ValueError("SOURCE_IS_NOT_PDF")
    if not _H3_PARSER_SLOTS.acquire(timeout=_H3_PARSER_SLOT_WAIT_S):
        raise RuntimeError("PDF_PARSER_CAPACITY_EXCEEDED")
    try:
        safe, data, digest, _file_format = _stable_source_bytes(source.get("path", ""))
        if digest != source_sha256:
            raise ValueError("FROZEN_SOURCE_HASH_MISMATCH")
        try:
            parsed = _parse_pdf_isolated(data, first_page, page_count, max_chars)
            total_pages = parsed.get("page_count")
            pages = parsed.get("pages")
            if (type(total_pages) is not int or total_pages > 1000 or not isinstance(pages, list)
                    or any(not isinstance(item, dict) or type(item.get("page")) is not int for item in pages)):
                raise ValueError("PDF_PARSER_OUTPUT_INVALID")
        except Exception as exc:
            _h3_audit("h3.pdf.read", "ERROR", run_id=run_id, source_sha256=digest, reason=str(exc)[:200])
            raise
        if first_page > total_pages:
            raise ValueError("PDF_PAGE_COUNT_OUT_OF_RANGE")
        returned = [item["page"] for item in pages]
        requested = range(first_page, min(first_page + page_count - 1, total_pages) + 1)
        omitted = [number for number in requested if number not in returned]
        truncated = bool(omitted) or any(item.get("truncated") for item in pages)
        record("h3.pdf.read", "OK", run_id=run_id, source_sha256=digest,
               pages=returned, omitted_pages=omitted,
               output_chars=sum(len(item.get("text", "")) for item in pages))
        return {"run_id": run_id, "source_path": str(safe), "source_sha256": digest,
                "page_count": total_pages, "pages": pages,
                "omitted_pages": omitted, "truncated": truncated,
                "extracted_text_is_untrusted_data": True}
    finally:
        _H3_PARSER_SLOTS.release()


@_tool(READ_ONLY)
def h3_csv_read(run_id: str, source_sha256: str, max_chars: int = 30000) -> dict[str, Any]:
    """Read bounded UTF-8 text from a frozen CSV only, rechecking its original byte hash."""
    if not re.fullmatch(r"[0-9a-f]{64}", source_sha256 or ""):
        raise ValueError("INVALID_SOURCE_SHA256")
    if type(max_chars) is not int:
        raise ValueError("INVALID_TEXT_LIMIT")
    max_chars = max(100, min(max_chars, _H3_MAX_TEXT_CHARS))
    manifest = _read_h3_manifest(run_id)
    source = next((row for row in manifest["sources"]
                   if isinstance(row, dict) and row.get("source_sha256") == source_sha256), None)
    if source is None:
        raise ValueError("SOURCE_NOT_IN_H3_RUN")
    if source.get("file_format") != "csv":
        raise ValueError("SOURCE_IS_NOT_CSV")
    safe, data, digest, _file_format = _stable_source_bytes(source.get("path", ""))
    if digest != source_sha256:
        raise ValueError("FROZEN_SOURCE_HASH_MISMATCH")
    text = data.decode("utf-8-sig", errors="strict")
    content = text[:max_chars]
    record("h3.csv.read", "OK", run_id=run_id, source_sha256=digest, output_chars=len(content))
    return {"run_id": run_id, "source_path": str(safe), "source_sha256": digest,
            "content": content, "truncated": len(content) < len(text),
            "extracted_text_is_untrusted_data": True}


@_tool(READ_ONLY)
def h3_receipt_signer_public_key() -> dict[str, str]:
    """Return the public key for the operator-authorized GPT reviewer; the private key stays DPAPI-protected."""
    signer_id, key_id, public = _h3_signer_identity()
    return {"signer_id": signer_id, "key_id": key_id,
            "algorithm": "Ed25519", "public_key_base64": base64.b64encode(public).decode("ascii")}


def _h3_receipt_issue_enabled() -> bool:
    """Only an explicit boolean ``true`` set by the owner in config/policy.json enables signing."""
    try:
        return policy_config().get("h3_receipt_issue_enabled") is True
    except (OSError, ValueError, AttributeError):
        return False


@_tool(ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False,
))
def h3_receipt_issue(freeze_run_id: str, source_runs: list[list[str]],
                     evidence_sha256: str, review_decision: str) -> dict[str, Any]:
    """Sign an accepted GPT review; exact retries return the original verified receipt.

    Disabled unless the owner set ``h3_receipt_issue_enabled`` to true in config/policy.json.
    """
    if not _h3_receipt_issue_enabled():
        _h3_audit("h3.receipt.issue", "DENIED", reason="H3_RECEIPT_ISSUE_DISABLED")
        raise PolicyError("H3_RECEIPT_ISSUE_DISABLED")
    if not re.fullmatch(r"[0-9a-f]{64}", evidence_sha256 or ""):
        raise ValueError("INVALID_H3_EVIDENCE_SHA256")
    if review_decision != "ACCEPTED":
        raise ValueError("H3_RECEIPT_REQUIRES_ACCEPTED_REVIEW")
    manifest = _read_h3_manifest(freeze_run_id)
    frozen_hashes = {row.get("source_sha256") for row in manifest["sources"] if isinstance(row, dict)}
    if (not isinstance(source_runs, list) or len(source_runs) != 30
            or any(not isinstance(pair, list) or len(pair) != 2 for pair in source_runs)):
        raise ValueError("H3_SOURCE_RUN_PAIRS_INVALID")
    source_hashes = [pair[0] for pair in source_runs]
    if (any(not isinstance(pair[0], str) or not re.fullmatch(r"[0-9a-f]{64}", pair[0])
            or pair[0] not in frozen_hashes or not isinstance(pair[1], str) or not pair[1]
            for pair in source_runs)
            or len(set(source_hashes)) != 30):
        raise ValueError("H3_SOURCE_RUN_PAIRS_INVALID")
    signer_id, key_id, _public = _h3_signer_identity()
    payload = {
        "schema": "erp-mcp-s17-06-h3-receipt-v1",
        "domain": "ERP_MCP/S17-06/H3_RECEIPT/v1",
        "signer_id": signer_id,
        "key_id": key_id,
        "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "freeze_run_id": freeze_run_id,
        "source_runs": source_runs,
        "review_decision": review_decision,
        "evidence_sha256": evidence_sha256,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    signature = base64.b64encode(_h3_signing_key().sign(canonical)).decode("ascii")
    receipt = {**payload, "signature_ed25519_base64": signature}
    target = _H3_STATE / "receipts" / f"{freeze_run_id}-{evidence_sha256}.json"
    with _H3_LOCK, file_lock(_H3_STATE / "receipts.lock"):
        target.parent.mkdir(parents=True, exist_ok=True)
        stored: bytes | None = None
        previous: Any = None
        if target.exists():
            try:
                stored = target.read_bytes()
            except OSError as exc:
                raise ValueError("H3_RECEIPT_RECOVERY_FAILED") from exc
            if len(stored) > 64 * 1024:
                raise ValueError("H3_RECEIPT_TOO_LARGE")
            try:
                previous = json.loads(stored)
            except ValueError:
                # Empty or truncated: no strict prefix of a receipt object parses, so this was never a complete
                # receipt. Keep it aside and issue again after the full source re-verification below.
                _h3_quarantine(target, "UNPARSEABLE_RECEIPT")
                stored = None
            except RecursionError as exc:
                raise ValueError("H3_RECEIPT_RECOVERY_FAILED") from exc
        if stored is not None:
            try:
                if (not isinstance(previous, dict)
                        or set(previous) != set(payload) | {"signature_ed25519_base64"}
                        or {key: value for key, value in previous.items()
                            if key not in {"issued_at", "signature_ed25519_base64"}}
                        != {key: value for key, value in payload.items() if key != "issued_at"}):
                    raise ValueError("H3_RECEIPT_REPLAY_CONFLICT")
                previous_payload = {
                    key: value for key, value in previous.items() if key != "signature_ed25519_base64"
                }
                issued_at = previous_payload.get("issued_at")
                if not isinstance(issued_at, str) or not issued_at.endswith("Z"):
                    raise ValueError("H3_RECEIPT_RECOVERY_FAILED")
                datetime.strptime(issued_at, "%Y-%m-%dT%H:%M:%SZ")
                previous_canonical = json.dumps(
                    previous_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                ).encode("ascii")
                signature_bytes = base64.b64decode(
                    previous["signature_ed25519_base64"], validate=True,
                )
                _h3_signing_key().public_key().verify(signature_bytes, previous_canonical)
                record("h3.receipt.issue", "OK", run_id=freeze_run_id,
                       evidence_sha256=evidence_sha256, key_id=key_id, replay=True)
                return previous
            except Exception as exc:
                if isinstance(exc, ValueError) and str(exc) == "H3_RECEIPT_REPLAY_CONFLICT":
                    raise
                raise ValueError("H3_RECEIPT_RECOVERY_FAILED") from exc
        for row in manifest["sources"]:
            if not isinstance(row, dict) or not isinstance(row.get("path"), str):
                raise ValueError("H3_FROZEN_SOURCE_SET_INVALID")
            safe, _data, current_hash, current_format = _stable_source_bytes(row["path"])
            if (current_hash != row.get("source_sha256") or current_format != row.get("file_format")
                    or os.path.normcase(str(safe)) != os.path.normcase(row["path"])):
                raise ValueError("FROZEN_SOURCE_HASH_MISMATCH")
        data = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("ascii")
        if len(data) > 64 * 1024:  # an exact retry could never read a larger receipt back
            raise ValueError("H3_RECEIPT_TOO_LARGE")
        if not _h3_publish_new(target, data):
            raise ValueError("H3_RECEIPT_REPLAY_CONFLICT")
    record("h3.receipt.issue", "OK", run_id=freeze_run_id,
           evidence_sha256=evidence_sha256, key_id=key_id)
    return receipt


@_tool(READ_ONLY)
def project_git_status(project: str) -> dict[str, Any]:
    """Return git status for a configured project alias or allowed path."""
    return run("git", ["status", "--short", "--branch"], project_path(project), 30)


@_tool(READ_ONLY)
def project_git_diff(project: str, staged: bool = False, max_chars: int = 40000) -> dict[str, Any]:
    """Return a bounded git diff for a configured project. Protected and secret files are left out and named
    in ``excluded_protected_paths``."""
    args = ["diff", "--cached"] if staged else ["diff"]
    cwd = project_path(project)
    top = query("git", ["rev-parse", "--show-toplevel"], cwd)
    if top["exit_code"] != 0:
        return top
    args += DIFF_FLAGS
    listing = query("git", [*args, "--name-status", "-z"], cwd)
    if listing["exit_code"] != 0:
        return listing
    excludes, excluded, allowed = diff_exclusions(Path(top["stdout"].strip()), listing["stdout"])
    if excluded and not allowed:
        result = {**listing, "stdout": ""}
    else:
        result = query("git", [*args, "--", *excludes] if excludes else args, cwd)
        if result["exit_code"] != 0:  # timed out or failed: incomplete output is not returned
            result["stdout"] = ""
        else:
            verify_diff(result.get("stdout", ""), allowed)
    if excluded:
        result["excluded_protected_paths"] = excluded
    text = result.get("stdout", "").replace("\r\n", "\n")
    result["stdout"] = _bounded(text[-MAX_CAPTURE:], max_chars)
    result["stderr"] = _bounded(result.get("stderr", ""), 10000)
    return result


@_tool(READ_ONLY)
def project_git_log(project: str, limit: int = 20) -> dict[str, Any]:
    """Return recent git history for a configured project."""
    count = max(1, min(int(limit), 100))
    return run(
        "git",
        ["log", f"-{count}", "--date=iso", "--pretty=format:%h%x09%ad%x09%an%x09%s"],
        project_path(project),
        30,
    )


@_tool(READ_ONLY)
def recent_audit_log(limit: int = 50) -> list[dict[str, Any]]:
    """Read recent Personal DC audit events with secret-looking fields redacted."""
    return recent(limit)


@_tool(READ_ONLY)
def aeve_tools_list() -> dict[str, Any]:
    """First step for an AEVE task: return the exact schemas and safety annotations available now.

    Use only tools in this result. For a task, call aeve.routes.list, match the request to a route,
    then call aeve.profiles.compose with its primary role and applicable skill conditions. AEVE
    supplies profile/skill instructions and evidence plumbing; the connected model performs the
    reasoning. Source, analyzer, and global-memory tools are hidden in the current configuration
    pending provider-host authentication. Tool visibility or composition is not a behavior pass.
    """
    result = aeve_tools_list_impl()
    record(
        "aeve.tools.list",
        "OK" if result.get("status") == "COMPLETE" else "BLOCKED",
        count=len(result.get("tools", [])) if isinstance(result.get("tools"), list) else 0,
    )
    return result


@_tool(AEVE_BRIDGE_CALL)
async def aeve_tools_call(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Call one exact tool returned by aeve_tools_list for the fixed AEVE project.

    Use aeve.routes.list → aeve.profiles.compose → aeve.task.begin → aeve.project.snapshot, then
    finish and retain the ledger. Read source only when an appropriate source tool appears in the
    live catalog. In the current local configuration source and analyzer tools are hidden, so this
    route cannot establish a source-based review; global memory is hidden too. Do not claim this
    tool or a profile is a separate AI agent. No shell or arbitrary commands are accepted.
    """
    result = await asyncio.to_thread(aeve_tools_call_impl, tool_name, arguments)
    logged_tool_name = result.get("tool_name")
    if not isinstance(logged_tool_name, str):
        logged_tool_name = "<not-invoked>"
    record(
        "aeve.tools.call",
        "OK" if result.get("status") == "COMPLETE" else result.get("status", "ERROR"),
        tool_name=logged_tool_name,
    )
    return result


@_tool(LOCAL_WRITE)
def write_text_file(path: str, content: str, overwrite: bool = False) -> dict[str, Any]:
    """Create a text file, or replace one only when overwrite=true."""
    safe = Policy().resolve_path(path, write=True)
    check_file_destination(safe)
    exists = safe.exists()
    if exists and not overwrite:
        raise FileExistsError("File exists; pass overwrite=true to replace it.")
    check_file_modification(safe)
    safe.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive create when nothing was there: a file that appears meanwhile is never overwritten.
    with safe.open("w" if exists else "x", encoding="utf-8") as stream:
        stream.write(content)
    record("fs.write", "OK", path=str(safe), chars=len(content), overwrite=overwrite)
    return {"ok": True, "path": str(safe), "chars": len(content)}


@_tool(LOCAL_WRITE)
def replace_text(path: str, old: str, new: str, expected_replacements: int = 1) -> dict[str, Any]:
    """Replace exact text in a UTF-8 file, only when the expected match count agrees."""
    if not old:
        raise ValueError("old must not be empty.")
    expected = max(1, min(int(expected_replacements), 1000))
    safe = Policy().resolve_path(path, write=True)
    check_file_destination(safe)
    if not safe.is_file():
        raise FileNotFoundError(str(safe))
    check_file_modification(safe)
    _content_path(Policy(), path)  # the match count would reveal the content
    if safe.stat().st_size > 10 * 1024 * 1024:
        raise ValueError("File is larger than the 10 MiB edit limit.")
    data = safe.read_text(encoding="utf-8", errors="strict")
    actual = data.count(old)
    if actual != expected:
        raise ValueError(f"Expected {expected} matches, found {actual}.")
    updated = data.replace(old, new)
    safe.write_text(updated, encoding="utf-8")
    record("fs.replace", "OK", path=str(safe), replacements=actual)
    return {"ok": True, "path": str(safe), "replacements": actual}


@_tool(LOCAL_ADDITIVE)
def create_directory(path: str) -> dict[str, Any]:
    """Create a directory inside allowed roots. Existing directories remain intact."""
    safe = Policy().resolve_path(path, write=True)
    check_file_destination(safe)
    safe.mkdir(parents=True, exist_ok=True)
    record("fs.mkdir", "OK", path=str(safe))
    return {"ok": True, "path": str(safe)}


def _writable_project(project: str) -> Path:
    """Project folder for a tool that changes it: it must pass the write checks, not only the read checks."""
    return Policy().resolve_path(project_spelling(project), write=True)


@_tool(LOCAL_ADDITIVE)
def git_create_branch(project: str, branch: str) -> dict[str, Any]:
    """Create and switch to a new git branch. No branch is deleted."""
    if not branch or any(ch in branch for ch in (" ", "..", "~", "^", ":", "?", "*", "[", "\\")):
        raise ValueError("Invalid branch name.")
    return run("git", ["switch", "-c", branch], _writable_project(project), 30)


@_tool(LOCAL_ADDITIVE)
def git_stage_paths(project: str, paths: list[str]) -> dict[str, Any]:
    """Stage selected files inside a configured git project. The call is refused, naming the files, when git
    would stage a protected or secret file (also one found below a directory)."""
    if not paths or len(paths) > 200:
        raise ValueError("Provide between 1 and 200 paths.")
    cwd = _writable_project(project)
    base = Path(project_spelling(project)).expanduser()
    relative_paths: list[str] = []
    for raw in paths:
        candidate = Path(raw) if Path(raw).is_absolute() else base / raw
        safe = check_stage_request(candidate)
        try:
            relative = safe.relative_to(cwd)
        except ValueError as exc:
            raise ValueError(f"Stage path must be inside project: {raw}") from exc
        relative_paths.append(str(relative))
    # Literal pathspecs: git must not expand "[.]env" or ".en?" into a file the checks above would refuse.
    listing = query("git", ["add", "--dry-run", "--", *relative_paths], cwd, literal_pathspecs=True)
    if listing["exit_code"] not in (0, 1):  # 1: an ignored path was named, the others are still listed
        return listing
    entries = add_listing(listing["stdout"])
    names = [name for name, _removed in entries]
    added = [name for name, removed in entries if not removed]
    if added:
        top = query("git", ["rev-parse", "--show-toplevel"], cwd)
        if top["exit_code"] != 0:
            return top
        refuse_staging(Path(top["stdout"].strip()), added)
    files = [item for item in relative_paths if (cwd / item).is_file()]
    if len(files) == len(relative_paths):
        return run("git", ["add", "--", *relative_paths], cwd, 60, literal_pathspecs=True)
    # A directory would let git pick up files that appeared after the check: stage exactly the checked names.
    specs = [f":(literal){item}" for item in files] + [f":(top,literal){name}" for name in names]
    if not specs:
        return listing
    return feed("git", ["add", "--pathspec-from-file=-", "--pathspec-file-nul"], cwd, "\0".join(specs))


@_tool(LOCAL_ADDITIVE)
def git_commit(project: str, message: str) -> dict[str, Any]:
    """Commit changes that are already staged by the user or another approved workflow."""
    if not message.strip():
        raise ValueError("Commit message must not be empty.")
    return run("git", ["commit", "-m", message], _writable_project(project), 120)


@_tool(OPEN_WORLD_WRITE)
def git_push(project: str, remote: str = "origin", branch: str = "HEAD") -> dict[str, Any]:
    """Perform a normal git push. This tool does not expose force options."""
    cwd = _writable_project(project)
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,60}", remote) or (branch != "HEAD" and not re.fullmatch(r"[A-Za-z0-9._/-]{1,120}", branch)):
        raise ValueError("Invalid remote or branch.")
    if branch.startswith("-") or branch.startswith("/") or ".." in branch:
        raise ValueError("Invalid remote or branch.")
    # Only a remote NAME configured in the repository is accepted (never a URL or path), and the
    # push is always a plain `<remote> <branch>`: no refspec deletes (`:x`) and no force (`+x`).
    names = run("git", ["remote"], cwd, 30).get("stdout", "").split()
    if remote not in names:
        raise ValueError("Remote is not configured in this project.")
    return run("git", ["push", remote, branch], cwd, 300)


@_tool(LOCAL_WRITE)
def run_project_tests(project: str, runner: str = "pytest", timeout: int = 600) -> dict[str, Any]:
    """Run a bounded predefined test command in a configured project.

    The pytest runner is disabled in the production backend (operator 2026-10-28): the suite ran inside this
    process on a worker that blocked the health probe, the supervisor killed the backend, and the suite's own
    test server (which inherits PERSONAL_DC_TRANSPORT/PORT) then took port 18765 and kept it, so the backend
    could no longer bind and the tunnel flapped for the rest of the day (see core/LESSONS_LOG.md).
    """
    cwd = _writable_project(project)
    if runner == "pytest":
        raise ValueError(
            "pytest is disabled in the production backend: running the suite here blocks the MCP health probe "
            "and leaves a test server on the production port. Run tests outside this process."
        )
    if runner == "npm_test":
        return run("npm.cmd", ["test"], cwd, timeout)
    raise ValueError("runner must be 'pytest' or 'npm_test'")


@_tool(READ_ONLY)
def ssh_hosts_list() -> list[dict[str, Any]]:
    """List the SSH host aliases this gateway may reach (alias, host, user, port). Keys are never returned."""
    policy = Policy()
    return [
        {"alias": alias, "host": e.get("host"), "user": e.get("user"), "port": int(e.get("port", 22))}
        for alias, e in sorted(policy.ssh_hosts.items())
    ]


@_tool(OPEN_WORLD_WRITE)
def ssh_run(host: str, command: str, timeout: int = 120) -> dict[str, Any]:
    """Run one command on an allowlisted SSH host (see ssh_hosts_list).

    Key authentication only, no prompts, no port forwarding, strict host-key checking. Destructive commands
    (rm, dd, mkfs, shutdown/reboot, docker prune/rm, git clean/reset --hard, DROP/TRUNCATE) are refused.
    """
    return run_ssh(host, command, timeout)


@_tool(OPEN_WORLD_WRITE)
def ssh_upload(host: str, local_path: str, remote_path: str, overwrite: bool = False, timeout: int = 600) -> dict[str, Any]:
    """Copy one local file (inside the allowed roots) to an allowlisted SSH host with scp."""
    policy = Policy()
    local = _content_path(policy, local_path)
    if not local.is_file():
        raise ValueError("local_path must be an existing file.")
    check_remote_path(remote_path)
    if not overwrite:
        probe = run_ssh(host, f"test ! -e {remote_path}", 30)
        if probe.get("exit_code") != 0:
            raise ValueError("Remote path already exists or cannot be checked; pass overwrite=true to replace it.")
    return run_scp(host, local, remote_path, upload=True, timeout=timeout)


@_tool(OPEN_WORLD_WRITE)
def ssh_download(host: str, remote_path: str, local_path: str, overwrite: bool = False, timeout: int = 600) -> dict[str, Any]:
    """Copy one file from an allowlisted SSH host into the allowed local roots with scp."""
    policy = Policy()
    local = policy.resolve_path(local_path, write=True)
    check_file_destination(local)
    if local.exists() and not overwrite:
        raise ValueError("local_path already exists; pass overwrite=true to replace it.")
    if local.is_dir():
        # scp puts the file INSIDE a folder under the remote name: that final path must pass the policy too.
        name = check_remote_path(remote_path).rsplit("/", 1)[-1]
        if name in ("", ".", "~"):
            raise ValueError("Invalid remote path.")
        # Join onto the requested spelling, so a junctioned folder name still reaches the name-based refusals.
        # The folder is made absolute first: a remote name beginning with "~" must never read as a home reference.
        local = policy.resolve_path(Path(os.path.abspath(Path(local_path).expanduser())) / name, write=True)
        check_file_destination(local)
        if local.is_dir():
            raise ValueError("local_path must be a file path.")
    check_file_modification(local)
    return run_scp(host, local, remote_path, upload=False, timeout=timeout)


def main() -> None:
    transport = os.environ.get("PERSONAL_DC_TRANSPORT", "stdio").strip().lower()
    if transport not in {"stdio", "streamable-http", "sse"}:
        raise SystemExit(f"Unsupported PERSONAL_DC_TRANSPORT={transport!r}")
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
