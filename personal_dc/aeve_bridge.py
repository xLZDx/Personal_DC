from __future__ import annotations

import hashlib
import importlib
import importlib.abc
import importlib.machinery
import json
import os
import queue
import sys
import threading
from pathlib import Path
from typing import Any

from .config import load_json, projects_config
from .projects import project_path

_AEVE_IMPORT_LOCK = threading.RLock()
_PINNED_AEVE_MODULES: dict[str, tuple[Any, str, str, Path]] = {}


class AeveBridgeError(RuntimeError):
    """A fail-closed error while loading or calling the configured AEVE runtime."""


class _AeveDispatchBusy(AeveBridgeError):
    pass


class _AeveDispatchTimedOut(AeveBridgeError):
    pass


class _AeveDispatchQuarantined(AeveBridgeError):
    pass


class _AevePinnedLoader(importlib.abc.Loader):
    """Compile one Python file only when it still matches the verified pin."""

    def __init__(
        self, path: Path, source_sha256: str, manifest_sha256: str, is_package: bool,
    ) -> None:
        self._path = path
        self._source_sha256 = source_sha256
        self._manifest_sha256 = manifest_sha256
        self._is_package = is_package

    def create_module(self, _spec: Any) -> None:
        return None

    def exec_module(self, module: Any) -> None:
        source = self._path.read_bytes()
        if hashlib.sha256(source).hexdigest() != self._source_sha256:
            raise ImportError("AEVE_PINNED_SOURCE_CHANGED")
        module.__file__ = str(self._path)
        module.__aeve_bridge_source_sha256__ = self._source_sha256
        module.__aeve_bridge_manifest_sha256__ = self._manifest_sha256
        if self._is_package:
            module.__path__ = [str(self._path.parent)]
        code = compile(source, str(self._path), "exec", dont_inherit=True)
        identity = (module, self._manifest_sha256, self._source_sha256, self._path)
        _PINNED_AEVE_MODULES[module.__name__] = identity
        try:
            exec(code, module.__dict__)
        except Exception:
            if _PINNED_AEVE_MODULES.get(module.__name__) == identity:
                _PINNED_AEVE_MODULES.pop(module.__name__, None)
            raise


class _AevePinnedFinder(importlib.abc.MetaPathFinder):
    """Resolve AEVE modules exclusively from one verified source manifest."""

    def __init__(self, source_map: dict[str, tuple[Path, str, bool]], manifest_sha256: str) -> None:
        self.source_map = source_map
        self.manifest_sha256 = manifest_sha256

    def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> Any:
        if fullname != "aeve" and not fullname.startswith("aeve."):
            return None
        source = self.source_map.get(fullname)
        if source is None:
            # Do not let a later finder satisfy a missing/unpinned AEVE import.
            raise ModuleNotFoundError(f"AEVE module is absent from the pinned manifest: {fullname}")
        file_path, source_sha256, is_package = source
        loader = _AevePinnedLoader(
            file_path, source_sha256, self.manifest_sha256, is_package
        )
        spec = importlib.machinery.ModuleSpec(
            fullname, loader, origin=str(file_path), is_package=is_package
        )
        if is_package:
            spec.submodule_search_locations = [str(file_path.parent)]
        return spec


class AeveBridge:
    """Keep one fixed-root AEVE MCP runtime alive for this Personal DC process."""

    _dispatch_timeout_seconds = 180
    _allowed_tool_prefix = "aeve."
    # This Showcase route deliberately exposes no source, analyzer, or memory
    # channel, regardless of optional AEVE runtime configuration.
    _excluded_tool_prefixes = ("aeve.source", "aeve.analyzer", "aeve.memory")
    _windows_file_attribute_reparse_point = 0x0400

    @classmethod
    def _is_excluded_tool(cls, name: Any) -> bool:
        return isinstance(name, str) and any(
            name == prefix or name.startswith(f"{prefix}.")
            for prefix in cls._excluded_tool_prefixes
        )

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._dispatch_state_lock = threading.Lock()
        self._dispatch_inflight = False
        self._quarantined = False
        self._server: Any | None = None
        self._tools: dict[str, dict[str, Any]] | None = None
        self._root: Path | None = None
        self._runtime_sha256: str | None = None
        self._runtime_path: str | None = None
        self._runtime_identity_status: str | None = None
        self._finder: _AevePinnedFinder | None = None
        self._owns_finder = False
        self._request_id = 0

    def _run_bounded(self, operation: Any) -> Any:
        """Run sync runtime work with a finite caller wait and uncertain-state quarantine."""
        with self._dispatch_state_lock:
            if self._quarantined:
                raise _AeveDispatchQuarantined("AEVE_RUNTIME_INSTANCE_QUARANTINED")
            if self._dispatch_inflight:
                raise _AeveDispatchBusy("AEVE_RUNTIME_OPERATION_IN_PROGRESS")
            self._dispatch_inflight = True

        completed = threading.Event()
        outcome: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

        def invoke() -> None:
            try:
                with self._lock:
                    outcome.put((True, operation()))
            except Exception as exc:
                outcome.put((False, exc))
            finally:
                with self._dispatch_state_lock:
                    self._dispatch_inflight = False
                    completed.set()

        worker = threading.Thread(
            target=invoke,
            name="PersonalDC-AEVE-dispatch",
            daemon=True,
        )
        try:
            worker.start()
        except Exception:
            with self._dispatch_state_lock:
                self._dispatch_inflight = False
            raise

        if not completed.wait(self._dispatch_timeout_seconds):
            with self._dispatch_state_lock:
                if not completed.is_set():
                    self._quarantined = True
            if not completed.is_set():
                raise _AeveDispatchTimedOut("AEVE_DISPATCH_TIMEOUT_STATE_UNCERTAIN")

        succeeded, value = outcome.get_nowait()
        if succeeded:
            return value
        raise value

    def _dispatch(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any] | None:
        if self._server is None:
            raise AeveBridgeError("AEVE_RUNTIME_NOT_INITIALIZED")
        if (method == "tools/call" and isinstance(params, dict)
                and self._is_excluded_tool(params.get("name"))):
            raise AeveBridgeError("AEVE_TOOL_EXCLUDED_BY_BRIDGE_POLICY")
        self._request_id += 1
        message: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": self._request_id,
            "method": method,
        }
        if params is not None:
            message["params"] = params
        response = self._server.dispatch(message)
        if response is None:
            return None
        if not isinstance(response, dict) or "error" in response:
            raise AeveBridgeError("AEVE_RUNTIME_PROTOCOL_ERROR")
        return response

    def _reset(self) -> None:
        self._server = None
        self._tools = None
        self._root = None
        self._runtime_sha256 = None
        self._runtime_path = None
        self._runtime_identity_status = None

    def _remove_owned_finder(self) -> None:
        if self._owns_finder and self._finder in sys.meta_path:
            sys.meta_path.remove(self._finder)
        self._finder = None
        self._owns_finder = False

    @staticmethod
    def _remove_new_aeve_modules(previous_names: set[str]) -> None:
        """Remove modules left behind by an unsuccessful AEVE import."""
        for name in tuple(sys.modules):
            if ((name == "aeve" or name.startswith("aeve."))
                    and name not in previous_names):
                sys.modules.pop(name, None)
                _PINNED_AEVE_MODULES.pop(name, None)

    @staticmethod
    def _source_manifest(package_root: Path) -> tuple[dict[str, tuple[Path, str, bool]], str]:
        """Build the stable tree pin and module map from Python source bytes."""
        source_map: dict[str, tuple[Path, str, bool]] = {}
        records: list[tuple[str, str]] = []
        for path in sorted(package_root.rglob("*.py"), key=lambda item: item.relative_to(package_root.parent).as_posix()):
            relative = path.relative_to(package_root.parent)
            if "__pycache__" in relative.parts:
                continue
            source = path.read_bytes()
            digest = hashlib.sha256(source).hexdigest()
            records.append((relative.as_posix(), digest))

            module_parts = list(relative.with_suffix("").parts)
            is_package = module_parts[-1] == "__init__"
            if is_package:
                module_parts.pop()
            module_name = ".".join(module_parts)
            if module_name in source_map:
                raise AeveBridgeError("AEVE_SOURCE_MODULE_MAPPING_AMBIGUOUS")
            source_map[module_name] = (path.resolve(strict=True), digest, is_package)

        manifest_bytes = bytearray(b"aeve-python-source-tree-v1\n")
        for relative, digest in records:
            manifest_bytes.extend(relative.encode("utf-8"))
            manifest_bytes.extend(b"\0")
            manifest_bytes.extend(digest.encode("ascii"))
            manifest_bytes.extend(b"\n")
        return source_map, hashlib.sha256(manifest_bytes).hexdigest()

    @staticmethod
    def _assert_aeve_modules_within(
        source_map: dict[str, tuple[Path, str, bool]], manifest_sha256: str,
    ) -> None:
        for name, module in tuple(sys.modules.items()):
            if name != "aeve" and not name.startswith("aeve."):
                continue
            expected = source_map.get(name)
            if expected is None:
                raise AeveBridgeError("AEVE_PRELOADED_MODULE_NOT_IN_PINNED_MANIFEST")
            expected_path, expected_hash, is_package = expected
            module_path = getattr(module, "__file__", None)
            if not isinstance(module_path, str):
                raise AeveBridgeError("AEVE_PACKAGE_IMPORT_ORIGIN_MISSING")
            if Path(module_path).resolve(strict=True) != expected_path:
                raise AeveBridgeError("AEVE_PACKAGE_IMPORT_IDENTITY_MISMATCH")
            if (getattr(module, "__aeve_bridge_manifest_sha256__", None) != manifest_sha256
                    or getattr(module, "__aeve_bridge_source_sha256__", None) != expected_hash):
                raise AeveBridgeError("AEVE_PRELOADED_MODULE_NOT_IN_PINNED_MANIFEST")
            if _PINNED_AEVE_MODULES.get(name) != (
                module, manifest_sha256, expected_hash, expected_path
            ):
                raise AeveBridgeError("AEVE_PRELOADED_MODULE_NOT_IN_PINNED_MANIFEST")
            module_paths = getattr(module, "__path__", None)
            if is_package:
                resolved_paths = [Path(value).resolve(strict=True) for value in module_paths or ()]
                if resolved_paths != [expected_path.parent]:
                    raise AeveBridgeError("AEVE_PACKAGE_IMPORT_IDENTITY_MISMATCH")
            elif module_paths:
                raise AeveBridgeError("AEVE_PACKAGE_IMPORT_IDENTITY_MISMATCH")

    @staticmethod
    def _assert_package_has_no_symlinks(package_root: Path) -> None:
        for current, directories, filenames in os.walk(package_root, followlinks=False):
            for name in (*directories, *filenames):
                candidate = Path(current) / name
                metadata = candidate.lstat()
                is_reparse_point = bool(
                    getattr(metadata, "st_file_attributes", 0)
                    & AeveBridge._windows_file_attribute_reparse_point
                )
                if candidate.is_symlink() or is_reparse_point:
                    raise AeveBridgeError("AEVE_PACKAGE_REPARSE_POINT_NOT_ALLOWED")

    def _initialize(self) -> None:
        if self._server is not None:
            return

        with _AEVE_IMPORT_LOCK:
            previous_aeve_modules = {
                name for name in sys.modules
                if name == "aeve" or name.startswith("aeve.")
            }
            try:
                self._initialize_runtime(previous_aeve_modules)
            except Exception as exc:
                self._reset()
                self._remove_owned_finder()
                self._remove_new_aeve_modules(previous_aeve_modules)
                if isinstance(exc, AeveBridgeError):
                    raise
                raise AeveBridgeError("AEVE_RUNTIME_INITIALIZE_FAILED") from exc

    def _initialize_runtime(self, previous_aeve_modules: set[str]) -> None:

        config = load_json("aeve_bridge.json")
        if config.get("enabled") is not True:
            raise AeveBridgeError("AEVE_BRIDGE_DISABLED")
        projects = projects_config().get("projects", {})
        if not isinstance(projects, dict):
            raise AeveBridgeError("AEVE_PROJECT_ALIAS_INVALID")
        alias_path = next(
            (
                raw_path
                for alias, raw_path in projects.items()
                if isinstance(alias, str) and alias.casefold() == "aeve"
            ),
            None,
        )
        if not isinstance(alias_path, str) or not alias_path:
            raise AeveBridgeError("AEVE_PROJECT_ALIAS_MISSING")
        root = project_path(alias_path).resolve(strict=True)
        source_root = (root / "src").resolve(strict=True)
        try:
            source_root.relative_to(root)
        except ValueError as exc:
            raise AeveBridgeError("AEVE_SOURCE_ROOT_OUTSIDE_CONFIGURED_PROJECT") from exc
        package_root = (source_root / "aeve").resolve(strict=True)
        try:
            package_root.relative_to(source_root)
        except ValueError as exc:
            raise AeveBridgeError("AEVE_PACKAGE_OUTSIDE_CONFIGURED_SOURCE") from exc
        self._assert_package_has_no_symlinks(package_root)
        if not (package_root / "__init__.py").is_file():
            raise AeveBridgeError("AEVE_REGULAR_PACKAGE_REQUIRED")
        runtime_path = (package_root / "profile_runtime.py").resolve(strict=True)
        try:
            runtime_path.relative_to(source_root)
        except ValueError as exc:
            raise AeveBridgeError("AEVE_RUNTIME_OUTSIDE_CONFIGURED_PROJECT") from exc

        expected_runtime_sha256 = config.get("expected_runtime_file_sha256")
        if (
            not isinstance(expected_runtime_sha256, str)
            or len(expected_runtime_sha256) != 64
            or any(char not in "0123456789abcdef" for char in expected_runtime_sha256)
        ):
            raise AeveBridgeError("AEVE_RUNTIME_IDENTITY_PIN_MISSING_OR_INVALID")
        runtime_sha256 = hashlib.sha256(runtime_path.read_bytes()).hexdigest()
        if runtime_sha256 != expected_runtime_sha256:
            raise AeveBridgeError("AEVE_RUNTIME_IDENTITY_PIN_MISMATCH")
        source_map, manifest_sha256 = self._source_manifest(package_root)
        expected_tree_sha256 = config.get("expected_aeve_source_tree_sha256")
        if (
            not isinstance(expected_tree_sha256, str)
            or len(expected_tree_sha256) != 64
            or any(char not in "0123456789abcdef" for char in expected_tree_sha256)
        ):
            raise AeveBridgeError("AEVE_SOURCE_TREE_IDENTITY_PIN_MISSING_OR_INVALID")
        if manifest_sha256 != expected_tree_sha256:
            raise AeveBridgeError("AEVE_SOURCE_TREE_IDENTITY_PIN_MISMATCH")
        runtime_source = source_map.get("aeve.profile_runtime")
        if runtime_source is None or runtime_source[1] != expected_runtime_sha256:
            raise AeveBridgeError("AEVE_RUNTIME_IDENTITY_PIN_MISMATCH")

        try:
            with _AEVE_IMPORT_LOCK:
                existing_finders = [
                    finder for finder in sys.meta_path
                    if isinstance(finder, _AevePinnedFinder)
                ]
                if existing_finders:
                    if any(
                        finder.manifest_sha256 != manifest_sha256
                        or set(finder.source_map) != set(source_map)
                        or any(
                            finder.source_map[name][:2] != source_map[name][:2]
                            for name in source_map
                        )
                        for finder in existing_finders
                    ):
                        raise AeveBridgeError("AEVE_PINNED_IMPORT_FINDER_CONFLICT")
                    finder = existing_finders[0]
                else:
                    finder = _AevePinnedFinder(source_map, manifest_sha256)
                    sys.meta_path.insert(0, finder)
                    self._owns_finder = True
                self._finder = finder
                self._assert_aeve_modules_within(source_map, manifest_sha256)
                try:
                    runtime_module = importlib.import_module("aeve.profile_runtime")
                except Exception as exc:
                    if isinstance(exc, AeveBridgeError):
                        raise
                    raise AeveBridgeError("AEVE_RUNTIME_IMPORT_FAILED") from exc
                self._assert_aeve_modules_within(source_map, manifest_sha256)
        except Exception:
            self._remove_new_aeve_modules(previous_aeve_modules)
            raise

        runtime_file = getattr(runtime_module, "__file__", None)
        if not isinstance(runtime_file, str) or not runtime_file:
            raise AeveBridgeError("AEVE_RUNTIME_IMPORT_ORIGIN_MISSING")
        loaded_path = Path(runtime_file).resolve(strict=True)
        try:
            if loaded_path != runtime_path:
                raise ValueError("loaded runtime origin differs from configured entrypoint")
            loaded_path.relative_to(source_root)
        except ValueError as exc:
            raise AeveBridgeError("AEVE_RUNTIME_IMPORT_IDENTITY_MISMATCH") from exc

        if hashlib.sha256(runtime_path.read_bytes()).hexdigest() != expected_runtime_sha256:
            raise AeveBridgeError("AEVE_RUNTIME_IDENTITY_CHANGED_DURING_IMPORT")

        server_type = getattr(runtime_module, "MCPServer", None)
        if server_type is None:
            raise AeveBridgeError("AEVE_RUNTIME_ENTRYPOINT_MISSING")

        server = server_type(
            root=root,
            allow_dirty=False,
            # The bridge route excludes these capabilities independently of
            # local optional configuration.
            enable_memory=False,
            allow_source_disclosure=False,
        )
        self._server = server
        self._root = root
        self._runtime_sha256 = runtime_sha256
        self._runtime_path = str(loaded_path)
        self._runtime_identity_status = "PINNED_AEVE_PYTHON_SOURCE_TREE_AND_ENTRYPOINT_ORIGIN"

        try:
            initialized = self._dispatch("initialize", {"protocolVersion": "2025-11-25"})
            if not isinstance(initialized, dict) or not isinstance(initialized.get("result"), dict):
                raise AeveBridgeError("AEVE_RUNTIME_INITIALIZE_FAILED")
            self._dispatch("notifications/initialized")
            listed = self._dispatch("tools/list")
            result = listed.get("result") if isinstance(listed, dict) else None
            tools = result.get("tools") if isinstance(result, dict) else None
            if not isinstance(tools, list):
                raise AeveBridgeError("AEVE_RUNTIME_TOOL_CATALOG_INVALID")

            catalog: dict[str, dict[str, Any]] = {}
            for tool in tools:
                if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                    raise AeveBridgeError("AEVE_RUNTIME_TOOL_CATALOG_INVALID")
                name = tool["name"]
                if not name.startswith(self._allowed_tool_prefix):
                    raise AeveBridgeError("AEVE_RUNTIME_TOOL_CATALOG_INVALID")
                if self._is_excluded_tool(name):
                    continue
                catalog[name] = tool
            self._tools = catalog
        except Exception as exc:
            self._reset()
            if isinstance(exc, AeveBridgeError):
                raise
            raise AeveBridgeError("AEVE_RUNTIME_INITIALIZE_FAILED") from exc

    def _list_tools_sync(self) -> dict[str, Any]:
        try:
            self._initialize()
        except (OSError, AeveBridgeError) as exc:
            return {
                "status": "BLOCKED",
                "bridge_status": "BLOCKED",
                "reason": str(exc) or type(exc).__name__,
            }
        return {
            "status": "COMPLETE",
            "bridge_status": "COMPLETE",
            "project_root": str(self._root),
            "runtime_file": self._runtime_path,
            "runtime_file_sha256": self._runtime_sha256,
            "runtime_identity_scope": "ALL_PYTHON_SOURCES_UNDER_SRC_AEVE",
            "runtime_identity_status": self._runtime_identity_status,
            "tools": list((self._tools or {}).values()),
        }

    def _call_tool_sync(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            self._initialize()
        except (OSError, AeveBridgeError) as exc:
            return {
                "status": "BLOCKED",
                "bridge_status": "BLOCKED",
                "transport_status": "NOT_RUN",
                "operation_status": "NOT_RUN",
                "reason": str(exc) or type(exc).__name__,
            }

        if self._is_excluded_tool(tool_name):
            return {
                "status": "BLOCKED",
                "bridge_status": "BLOCKED",
                "transport_status": "NOT_RUN",
                "operation_status": "NOT_RUN",
                "reason": "AEVE_TOOL_EXCLUDED_BY_BRIDGE_POLICY",
            }
        if tool_name not in (self._tools or {}):
            return {
                "status": "BLOCKED",
                "bridge_status": "BLOCKED",
                "operation_status": "NOT_RUN",
                "reason": "AEVE_TOOL_NOT_IN_ALLOWED_CATALOG",
            }
        try:
            response = self._dispatch(
                "tools/call",
                {"name": tool_name, "arguments": arguments},
            )
        except Exception:
            return {
                "status": "ERROR",
                "bridge_status": "ERROR",
                "transport_status": "ERROR",
                "operation_status": "NOT_RUN",
                "reason": "AEVE_RUNTIME_CALL_FAILED",
            }
        result = response.get("result") if isinstance(response, dict) else None
        if not isinstance(result, dict):
            return {
                "status": "ERROR",
                "bridge_status": "ERROR",
                "transport_status": "ERROR",
                "operation_status": "NOT_RUN",
                "reason": "AEVE_TOOL_RESPONSE_INVALID",
            }
        operation_status = None
        content = result.get("content", [])
        if not isinstance(content, list):
            content = []
        for item in content:
            if not isinstance(item, dict) or not isinstance(item.get("text"), str):
                continue
            try:
                decoded = json.loads(item["text"])
            except (TypeError, json.JSONDecodeError):
                continue
            if isinstance(decoded, dict) and isinstance(decoded.get("status"), str):
                operation_status = decoded["status"]
                break
        if not isinstance(operation_status, str):
            operation_status = "UNREPORTED"
        return {
            **result,
            # A valid MCP response is not an AEVE operation success without its own status.
            "status": operation_status,
            "operation_status": operation_status,
            "bridge_status": "COMPLETE",
            "transport_status": "RECEIVED",
            "mcp_result_status": "ERROR" if result.get("isError") is True else "COMPLETE",
            "tool_name": tool_name,
        }

    def _dispatch_state_error(self, exc: AeveBridgeError) -> dict[str, Any]:
        if isinstance(exc, _AeveDispatchTimedOut):
            return {
                "status": "TIMEOUT",
                "bridge_status": "QUARANTINED",
                "transport_status": "UNCERTAIN",
                "operation_status": "UNKNOWN",
                "reason": "AEVE_DISPATCH_TIMEOUT_STATE_UNCERTAIN",
                "retry_allowed": False,
                "recovery": "Inspect the AEVE run ledger and restart Personal DC before retrying.",
            }
        if isinstance(exc, _AeveDispatchBusy):
            return {
                "status": "BUSY",
                "bridge_status": "BUSY",
                "transport_status": "NOT_RUN",
                "operation_status": "NOT_RUN",
                "reason": "AEVE_RUNTIME_OPERATION_IN_PROGRESS",
                "retry_allowed": True,
            }
        return {
            "status": "BLOCKED",
            "bridge_status": "QUARANTINED",
            "transport_status": "NOT_RUN",
            "operation_status": "UNKNOWN",
            "reason": "AEVE_RUNTIME_INSTANCE_QUARANTINED",
            "retry_allowed": False,
            "recovery": "Inspect the AEVE run ledger and restart Personal DC before retrying.",
        }

    def list_tools(self) -> dict[str, Any]:
        try:
            return self._run_bounded(self._list_tools_sync)
        except AeveBridgeError as exc:
            return self._dispatch_state_error(exc)
        except Exception:
            return {
                "status": "ERROR",
                "bridge_status": "ERROR",
                "reason": "AEVE_RUNTIME_CALL_FAILED",
            }

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return {
                "status": "INVALID",
                "bridge_status": "INVALID",
                "transport_status": "NOT_RUN",
                "operation_status": "NOT_RUN",
                "reason": "TOOL_NAME_AND_OBJECT_ARGUMENTS_REQUIRED",
            }
        try:
            return self._run_bounded(
                lambda: self._call_tool_sync(tool_name, arguments)
            )
        except AeveBridgeError as exc:
            return self._dispatch_state_error(exc)
        except Exception:
            return {
                "status": "ERROR",
                "bridge_status": "ERROR",
                "transport_status": "ERROR",
                "operation_status": "NOT_RUN",
                "reason": "AEVE_RUNTIME_CALL_FAILED",
            }


_bridge = AeveBridge()


def aeve_tools_list() -> dict[str, Any]:
    return _bridge.list_tools()


def aeve_tools_call(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return _bridge.call_tool(tool_name, arguments)
