from __future__ import annotations

import asyncio
import sys
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock

from personal_dc import aeve_bridge


class _FakeRuntimeServer:
    def __init__(
        self,
        tools: list[dict[str, object]],
        call_result: dict[str, object] | None = None,
    ) -> None:
        self.tools = tools
        self.call_result = call_result or {
            "content": [{"type": "text", "text": "ok"}],
        }
        self.calls: list[dict[str, object]] = []

    def dispatch(self, message: dict[str, object]) -> dict[str, object] | None:
        self.calls.append(message)
        method = message["method"]
        if method == "initialize":
            return {"result": {"protocolVersion": "2025-11-25"}}
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {"result": {"tools": self.tools}}
        if method == "tools/call":
            return {"result": self.call_result}
        raise AssertionError(f"Unexpected runtime method: {method}")


class AeveBridgeTests(unittest.TestCase):
    @contextmanager
    def _configure_project(self, root: Path):
        with ExitStack() as stack:
            patched = stack.enter_context(mock.patch.multiple(
                aeve_bridge,
                load_json=mock.DEFAULT,
                projects_config=mock.DEFAULT,
                project_path=mock.DEFAULT,
            ))
            # Keep temporary import finders from leaking across otherwise isolated tests.
            stack.enter_context(mock.patch.object(sys, "meta_path", sys.meta_path.copy()))
            yield patched

    def _write_pinned_runtime(self, root: Path, runtime_source: str) -> tuple[Path, str, str]:
        """Create a minimal regular AEVE package and return its two independent pins."""
        package_root = root / "src" / "aeve"
        package_root.mkdir(parents=True)
        (package_root / "__init__.py").write_text("", encoding="utf-8")
        runtime_path = package_root / "profile_runtime.py"
        runtime_path.write_text(runtime_source, encoding="utf-8")
        source_map, tree_sha256 = aeve_bridge.AeveBridge._source_manifest(package_root)
        return runtime_path, source_map["aeve.profile_runtime"][1], tree_sha256

    def _install_pinned_config(
        self, patched: dict[str, mock.MagicMock], root: Path,
        runtime_sha256: str, tree_sha256: str,
        *, allow_source_disclosure: bool = False, enable_memory: bool = False,
    ) -> None:
        patched["load_json"].return_value = {
            "enabled": True,
            "expected_runtime_file_sha256": runtime_sha256,
            "expected_aeve_source_tree_sha256": tree_sha256,
            "allow_source_disclosure": allow_source_disclosure,
            "enable_memory": enable_memory,
        }
        patched["projects_config"].return_value = {"projects": {"AEVE": str(root)}}
        patched["project_path"].return_value = root

    def _pin_existing_package(
        self, patched: dict[str, mock.MagicMock], root: Path,
        *, allow_source_disclosure: bool = False, enable_memory: bool = False,
    ) -> None:
        source_map, tree_sha256 = aeve_bridge.AeveBridge._source_manifest(
            root / "src" / "aeve"
        )
        self._install_pinned_config(
            patched,
            root,
            source_map["aeve.profile_runtime"][1],
            tree_sha256,
            allow_source_disclosure=allow_source_disclosure,
            enable_memory=enable_memory,
        )

    def _clear_aeve_modules(self) -> dict[str, ModuleType]:
        """Remove pre-existing AEVE imports for an isolated real pinned-loader case."""
        previous = {
            name: module for name, module in sys.modules.items()
            if name == "aeve" or name.startswith("aeve.")
        }
        self._previous_pinned_metadata = {
            name: value for name, value in aeve_bridge._PINNED_AEVE_MODULES.items()
            if name == "aeve" or name.startswith("aeve.")
        }
        for name in previous:
            sys.modules.pop(name, None)
            aeve_bridge._PINNED_AEVE_MODULES.pop(name, None)
        return previous

    def _restore_aeve_modules(self, previous: dict[str, ModuleType]) -> None:
        for name in tuple(sys.modules):
            if name == "aeve" or name.startswith("aeve."):
                sys.modules.pop(name, None)
                aeve_bridge._PINNED_AEVE_MODULES.pop(name, None)
        sys.modules.update(previous)
        aeve_bridge._PINNED_AEVE_MODULES.update(
            getattr(self, "_previous_pinned_metadata", {})
        )

    def _mock_runtime_bridge(
        self, root: Path, tools: list[dict[str, object]],
        call_result: dict[str, object], *,
        allow_source_disclosure: bool = False, enable_memory: bool = False,
    ) -> tuple[aeve_bridge.AeveBridge, _FakeRuntimeServer, SimpleNamespace, mock._patch,
               str, str]:
        _, runtime_sha256, tree_sha256 = self._write_pinned_runtime(root, "# pinned runtime\n")
        runtime_path = root / "src" / "aeve" / "profile_runtime.py"
        runtime_server = _FakeRuntimeServer(tools, call_result)
        runtime_module = SimpleNamespace(
            __file__=str(runtime_path),
            MCPServer=lambda **_kwargs: runtime_server,
        )
        bridge = aeve_bridge.AeveBridge()
        patches = self._configure_project(root)
        return bridge, runtime_server, runtime_module, patches, runtime_sha256, tree_sha256

    def test_family_denied_tools_are_hidden_and_direct_calls_are_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            excluded = [
                "aeve.source.read",
                "aeve.analyzer.run",
                "aeve.memory.search",
            ]
            tools = [{"name": name} for name in ["aeve.routes.list", *excluded]]
            bridge, runtime, runtime_module, patches, runtime_sha, tree_sha = (
                self._mock_runtime_bridge(
                    root,
                    tools,
                    {"content": [{"type": "text", "text": '{"status":"COMPLETE"}'}]},
                    allow_source_disclosure=True,
                    enable_memory=True,
                )
            )
            with patches as patched:
                self._install_pinned_config(
                    patched, root, runtime_sha, tree_sha,
                    allow_source_disclosure=True,
                    enable_memory=True,
                )
                with (
                    mock.patch.object(aeve_bridge.importlib, "import_module", return_value=runtime_module),
                    mock.patch.object(aeve_bridge.AeveBridge, "_assert_aeve_modules_within"),
                ):
                    listed = bridge.list_tools()
                    blocked = [bridge.call_tool(name, {}) for name in excluded]

            self.assertEqual("COMPLETE", listed["status"])
            self.assertEqual(["aeve.routes.list"], [item["name"] for item in listed["tools"]])
            self.assertEqual(["BLOCKED"] * len(excluded), [item["status"] for item in blocked])
            self.assertTrue(all(item["bridge_status"] == "BLOCKED" for item in blocked))
            self.assertTrue(all(item["operation_status"] == "NOT_RUN" for item in blocked))
            self.assertEqual(["initialize", "notifications/initialized", "tools/list"],
                             [item["method"] for item in runtime.calls])

    def test_runtime_and_tree_pin_mismatches_fail_closed_before_import(self) -> None:
        for mismatched_pin, expected_reason in (
            ("runtime", "AEVE_RUNTIME_IDENTITY_PIN_MISMATCH"),
            ("tree", "AEVE_SOURCE_TREE_IDENTITY_PIN_MISMATCH"),
        ):
            with self.subTest(pin=mismatched_pin), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                _, runtime_sha, tree_sha = self._write_pinned_runtime(root, "# pinned\n")
                bridge = aeve_bridge.AeveBridge()
                with self._configure_project(root) as patched:
                    configured_runtime = "0" * 64 if mismatched_pin == "runtime" else runtime_sha
                    configured_tree = "0" * 64 if mismatched_pin == "tree" else tree_sha
                    self._install_pinned_config(
                        patched, root, configured_runtime, configured_tree
                    )
                    with mock.patch.object(
                        aeve_bridge.importlib, "import_module"
                    ) as import_module:
                        result = bridge.list_tools()

                self.assertEqual("BLOCKED", result["status"])
                self.assertEqual(expected_reason, result["reason"])
                import_module.assert_not_called()
                self.assertIsNone(bridge._server)

    def test_real_pinned_loader_executes_manifest_bytes_without_changing_sys_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            runtime_source = """\
PINNED_MARKER = 'from-exact-pinned-bytes'
class MCPServer:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
    def dispatch(self, message):
        method = message['method']
        if method == 'initialize':
            return {'result': {'protocolVersion': '2025-11-25'}}
        if method == 'notifications/initialized':
            return None
        if method == 'tools/list':
            return {'result': {'tools': [{'name': 'aeve.routes.list'}]}}
        raise AssertionError(method)
"""
            _, runtime_sha, tree_sha = self._write_pinned_runtime(root, runtime_source)
            bridge = aeve_bridge.AeveBridge()
            original_path_object = sys.path
            original_path = list(sys.path)
            original_modules = self._clear_aeve_modules()
            try:
                with self._configure_project(root) as patched:
                    self._install_pinned_config(patched, root, runtime_sha, tree_sha)
                    result = bridge.list_tools()
                self.assertEqual("COMPLETE", result["status"])
                self.assertEqual(
                    "from-exact-pinned-bytes",
                    sys.modules["aeve.profile_runtime"].PINNED_MARKER,
                )
                self.assertEqual(runtime_sha, result["runtime_file_sha256"])
                self.assertIs(original_path_object, sys.path)
                self.assertEqual(original_path, sys.path)
            finally:
                bridge._remove_owned_finder()
                self._restore_aeve_modules(original_modules)

    def test_preloaded_module_with_configured_path_but_without_pin_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            package_root = root / "src" / "aeve"
            _, runtime_sha, tree_sha = self._write_pinned_runtime(root, "class MCPServer: pass\n")
            init_path = package_root / "__init__.py"
            bridge = aeve_bridge.AeveBridge()
            fake_package = ModuleType("aeve")
            fake_package.__file__ = str(init_path)
            fake_package.__path__ = [str(package_root)]
            with self._configure_project(root) as patched:
                self._install_pinned_config(patched, root, runtime_sha, tree_sha)
                with mock.patch.dict(sys.modules, {"aeve": fake_package}):
                    result = bridge.list_tools()

            self.assertEqual("BLOCKED", result["status"])
            self.assertEqual("AEVE_PRELOADED_MODULE_NOT_IN_PINNED_MANIFEST", result["reason"])
            self.assertIsNone(bridge._server)
            self.assertIsNone(bridge._finder)

    def test_source_changed_after_manifest_is_rejected_and_import_state_is_cleaned(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            runtime_path, runtime_sha, tree_sha = self._write_pinned_runtime(
                root, "class MCPServer: pass\n"
            )
            bridge = aeve_bridge.AeveBridge()
            original_path_object = sys.path
            original_path = list(sys.path)
            original_modules = self._clear_aeve_modules()
            original_manifest = aeve_bridge.AeveBridge._source_manifest

            def manifest_then_mutate(package_root: Path):
                manifest = original_manifest(package_root)
                runtime_path.write_text("class MCPServer: pass\n# changed after pin\n", encoding="utf-8")
                return manifest

            try:
                with (
                    self._configure_project(root) as patched,
                    mock.patch.object(
                        aeve_bridge.AeveBridge,
                        "_source_manifest",
                        side_effect=manifest_then_mutate,
                    ),
                ):
                    self._install_pinned_config(patched, root, runtime_sha, tree_sha)
                    result = bridge.list_tools()

                self.assertEqual("BLOCKED", result["status"])
                self.assertEqual("AEVE_RUNTIME_IMPORT_FAILED", result["reason"])
                self.assertIsNone(bridge._server)
                self.assertIsNone(bridge._finder)
                self.assertFalse(bridge._owns_finder)
                self.assertFalse(any(
                    name == "aeve" or name.startswith("aeve.") for name in sys.modules
                ))
                self.assertIs(original_path_object, sys.path)
                self.assertEqual(original_path, sys.path)
            finally:
                bridge._remove_owned_finder()
                self._restore_aeve_modules(original_modules)

    def test_constructor_and_initialize_errors_are_bounded_and_clean_partial_state(self) -> None:
        runtime_templates = (
            "class MCPServer:\n    def __init__(self, **kwargs):\n        raise RuntimeError('secret detail')\n",
            "class MCPServer:\n    def __init__(self, **kwargs): self.partial = True\n"
            "    def dispatch(self, message): raise RuntimeError('secret detail')\n",
        )
        for runtime_source in runtime_templates:
            with self.subTest(constructor_error="raise RuntimeError" in runtime_source), \
                    tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                _, runtime_sha, tree_sha = self._write_pinned_runtime(root, runtime_source)
                bridge = aeve_bridge.AeveBridge()
                original_modules = self._clear_aeve_modules()
                try:
                    with self._configure_project(root) as patched:
                        self._install_pinned_config(patched, root, runtime_sha, tree_sha)
                        result = bridge.list_tools()
                    self.assertEqual("BLOCKED", result["status"])
                    self.assertEqual("AEVE_RUNTIME_INITIALIZE_FAILED", result["reason"])
                    self.assertEqual("BLOCKED", result["bridge_status"])
                    self.assertIsNone(bridge._server)
                    self.assertIsNone(bridge._finder)
                    self.assertFalse(bridge._owns_finder)
                    self.assertFalse(any(
                        name == "aeve" or name.startswith("aeve.") for name in sys.modules
                    ))
                finally:
                    bridge._remove_owned_finder()
                    self._restore_aeve_modules(original_modules)

    def test_mcp_error_and_unreported_operation_status_remain_distinct(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            bridge, runtime, runtime_module, patches, runtime_sha, tree_sha = (
                self._mock_runtime_bridge(
                    root,
                    [{"name": "aeve.routes.list"}],
                    {
                        "isError": True,
                        "content": [{"type": "text", "text": "transport rejected"}],
                    },
                )
            )
            with patches as patched:
                self._install_pinned_config(patched, root, runtime_sha, tree_sha)
                with (
                    mock.patch.object(aeve_bridge.importlib, "import_module", return_value=runtime_module),
                    mock.patch.object(aeve_bridge.AeveBridge, "_assert_aeve_modules_within"),
                ):
                    result = bridge.call_tool("aeve.routes.list", {})

            self.assertEqual("UNREPORTED", result["status"])
            self.assertEqual("COMPLETE", result["bridge_status"])
            self.assertEqual("RECEIVED", result["transport_status"])
            self.assertEqual("UNREPORTED", result["operation_status"])
            self.assertEqual("ERROR", result["mcp_result_status"])
            self.assertEqual("aeve.routes.list", result["tool_name"])

    def test_operation_blocked_text_is_preserved_separately_from_mcp_success(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            bridge, runtime, runtime_module, patches, runtime_sha, tree_sha = (
                self._mock_runtime_bridge(
                    root,
                    [{"name": "aeve.routes.list"}],
                    {
                        "content": [{"type": "text", "text": '{"status":"BLOCKED"}'}],
                    },
                )
            )
            with patches as patched:
                self._install_pinned_config(patched, root, runtime_sha, tree_sha)
                with (
                    mock.patch.object(aeve_bridge.importlib, "import_module", return_value=runtime_module),
                    mock.patch.object(aeve_bridge.AeveBridge, "_assert_aeve_modules_within"),
                ):
                    result = bridge.call_tool("aeve.routes.list", {})

            self.assertEqual("BLOCKED", result["status"])
            self.assertEqual("COMPLETE", result["bridge_status"])
            self.assertEqual("RECEIVED", result["transport_status"])
            self.assertEqual("BLOCKED", result["operation_status"])
            self.assertEqual("COMPLETE", result["mcp_result_status"])

    def test_initialize_dispatch_timeout_quarantines_and_rejects_later_calls(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            bridge, runtime, runtime_module, patches, runtime_sha, tree_sha = (
                self._mock_runtime_bridge(
                    root,
                    [{"name": "aeve.routes.list"}],
                    {"content": [{"type": "text", "text": '{"status":"COMPLETE"}'}]},
                )
            )
            started = threading.Event()
            release = threading.Event()
            dispatch_completed = threading.Event()
            original_dispatch = runtime.dispatch

            def block_initialization(message: dict[str, object]):
                if message["method"] == "initialize":
                    started.set()
                    release.wait()
                response = original_dispatch(message)
                if message["method"] == "tools/list":
                    dispatch_completed.set()
                return response

            bridge._dispatch_timeout_seconds = 0.05
            with patches as patched:
                self._install_pinned_config(patched, root, runtime_sha, tree_sha)
                with (
                    mock.patch.object(aeve_bridge.importlib, "import_module", return_value=runtime_module),
                    mock.patch.object(aeve_bridge.AeveBridge, "_assert_aeve_modules_within"),
                    mock.patch.object(runtime, "dispatch", side_effect=block_initialization),
                ):
                    result = bridge.list_tools()
                    self.assertTrue(started.wait(0.2), "initialize dispatch never started")
                    quarantined = bridge.call_tool("aeve.routes.list", {})
                    release.set()
                    self.assertTrue(dispatch_completed.wait(1), "timed-out initializer did not exit")
                    self._wait_for_bridge_worker_idle(bridge)

            self.assertEqual("TIMEOUT", result["status"])
            self.assertEqual("QUARANTINED", result["bridge_status"])
            self.assertEqual("UNCERTAIN", result["transport_status"])
            self.assertEqual("UNKNOWN", result["operation_status"])
            self.assertEqual("AEVE_DISPATCH_TIMEOUT_STATE_UNCERTAIN", result["reason"])
            self.assertFalse(result["retry_allowed"])
            self.assertEqual("BLOCKED", quarantined["status"])
            self.assertEqual("QUARANTINED", quarantined["bridge_status"])
            self.assertEqual("AEVE_RUNTIME_INSTANCE_QUARANTINED", quarantined["reason"])
            self.assertFalse(quarantined["retry_allowed"])
            self.assertTrue(bridge._quarantined)

    def test_tool_dispatch_timeout_is_bounded_and_leaves_no_worker_after_release(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            bridge, runtime, runtime_module, patches, runtime_sha, tree_sha = (
                self._mock_runtime_bridge(
                    root,
                    [{"name": "aeve.routes.list"}],
                    {"content": [{"type": "text", "text": '{"status":"COMPLETE"}'}]},
                )
            )
            started = threading.Event()
            release = threading.Event()
            call_completed = threading.Event()
            original_dispatch = runtime.dispatch

            def block_tool_call(message: dict[str, object]):
                if message["method"] == "tools/call":
                    started.set()
                    release.wait()
                    call_completed.set()
                return original_dispatch(message)

            bridge._dispatch_timeout_seconds = 0.05
            with patches as patched:
                self._install_pinned_config(patched, root, runtime_sha, tree_sha)
                with (
                    mock.patch.object(aeve_bridge.importlib, "import_module", return_value=runtime_module),
                    mock.patch.object(aeve_bridge.AeveBridge, "_assert_aeve_modules_within"),
                    mock.patch.object(runtime, "dispatch", side_effect=block_tool_call),
                ):
                    result = bridge.call_tool("aeve.routes.list", {})
                    self.assertTrue(started.wait(0.2), "tool-call dispatch never started")
                    release.set()
                    self.assertTrue(call_completed.wait(1), "timed-out tool call did not exit")
                    self._wait_for_bridge_worker_idle(bridge)

            self.assertEqual("TIMEOUT", result["status"])
            self.assertEqual("QUARANTINED", result["bridge_status"])
            self.assertEqual("UNCERTAIN", result["transport_status"])
            self.assertEqual("UNKNOWN", result["operation_status"])
            self.assertEqual("AEVE_DISPATCH_TIMEOUT_STATE_UNCERTAIN", result["reason"])
            self.assertTrue(bridge._quarantined)

    def test_concurrent_request_returns_busy_while_tool_call_is_in_flight(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            bridge, runtime, runtime_module, patches, runtime_sha, tree_sha = (
                self._mock_runtime_bridge(
                    root,
                    [{"name": "aeve.routes.list"}],
                    {"content": [{"type": "text", "text": '{"status":"COMPLETE"}'}]},
                )
            )
            started = threading.Event()
            release = threading.Event()
            caller_done = threading.Event()
            original_dispatch = runtime.dispatch

            def block_tool_call(message: dict[str, object]):
                if message["method"] == "tools/call":
                    started.set()
                    release.wait()
                return original_dispatch(message)

            bridge._dispatch_timeout_seconds = 1
            call_result: dict[str, object] = {}
            caller: threading.Thread | None = None
            with patches as patched:
                self._install_pinned_config(patched, root, runtime_sha, tree_sha)
                with (
                    mock.patch.object(aeve_bridge.importlib, "import_module", return_value=runtime_module),
                    mock.patch.object(aeve_bridge.AeveBridge, "_assert_aeve_modules_within"),
                    mock.patch.object(runtime, "dispatch", side_effect=block_tool_call),
                ):
                    def first_request() -> None:
                        call_result.update(bridge.call_tool("aeve.routes.list", {}))
                        caller_done.set()

                    caller = threading.Thread(target=first_request, daemon=True)
                    caller.start()
                    try:
                        self.assertTrue(started.wait(1), "first tool-call dispatch never started")
                        second_done = threading.Event()
                        second_result: dict[str, object] = {}

                        def concurrent_request() -> None:
                            second_result.update(bridge.list_tools())
                            second_done.set()

                        second = threading.Thread(target=concurrent_request, daemon=True)
                        second.start()
                        self.assertTrue(second_done.wait(0.2), "concurrent request waited on runtime lock")
                        self.assertEqual("BUSY", second_result["status"])
                        self.assertEqual("BUSY", second_result["bridge_status"])
                        self.assertEqual("NOT_RUN", second_result["transport_status"])
                        self.assertEqual("AEVE_RUNTIME_OPERATION_IN_PROGRESS", second_result["reason"])
                    finally:
                        release.set()
                        self.assertTrue(caller_done.wait(1), "first request did not complete after release")
                        if caller is not None:
                            caller.join(timeout=0.2)
                        self._wait_for_bridge_worker_idle(bridge)

            self.assertEqual("COMPLETE", call_result["status"])
            self.assertFalse(bridge._quarantined)

    def test_normal_result_is_returned_before_deadline_and_default_is_180_seconds(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            bridge, runtime, runtime_module, patches, runtime_sha, tree_sha = (
                self._mock_runtime_bridge(
                    root,
                    [{"name": "aeve.routes.list"}],
                    {"content": [{"type": "text", "text": '{"status":"COMPLETE"}'}]},
                )
            )
            self.assertEqual(180, bridge._dispatch_timeout_seconds)
            with patches as patched:
                self._install_pinned_config(patched, root, runtime_sha, tree_sha)
                with (
                    mock.patch.object(aeve_bridge.importlib, "import_module", return_value=runtime_module),
                    mock.patch.object(aeve_bridge.AeveBridge, "_assert_aeve_modules_within"),
                ):
                    result = bridge.call_tool("aeve.routes.list", {})

            self.assertEqual("COMPLETE", result["status"])
            self.assertEqual("COMPLETE", result["bridge_status"])
            self.assertEqual("RECEIVED", result["transport_status"])
            self.assertEqual("COMPLETE", result["operation_status"])

    def _wait_for_bridge_worker_idle(self, bridge: aeve_bridge.AeveBridge) -> None:
        deadline = time.monotonic() + 1
        while bridge._dispatch_inflight and time.monotonic() < deadline:
            threading.Event().wait(0.001)
        self.assertFalse(bridge._dispatch_inflight, "bridge worker remains in flight")
        self.assertFalse(
            any(thread.name == "PersonalDC-AEVE-dispatch" for thread in threading.enumerate()),
            "AEVE dispatch worker thread remains alive after release",
        )

    def test_missing_aeve_alias_is_rejected_before_import(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            bridge = aeve_bridge.AeveBridge()
            with self._configure_project(root) as patched:
                patched["load_json"].return_value = {"enabled": True}
                patched["projects_config"].return_value = {"projects": {"Other": str(root)}}
                with mock.patch.object(aeve_bridge.importlib, "import_module") as import_module:
                    result = bridge.list_tools()

            self.assertEqual("BLOCKED", result["status"])
            self.assertEqual("BLOCKED", result["bridge_status"])
            self.assertEqual("AEVE_PROJECT_ALIAS_MISSING", result["reason"])
            import_module.assert_not_called()

    def test_preloaded_originless_aeve_package_is_rejected_before_import(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project_root = Path(temp_dir)
            package_root = project_root / "src" / "aeve"
            package_root.mkdir(parents=True)
            (package_root / "__init__.py").write_text("", encoding="utf-8")
            (package_root / "profile_runtime.py").write_text("", encoding="utf-8")
            bridge = aeve_bridge.AeveBridge()
            isolated_modules = {
                name: module
                for name, module in sys.modules.items()
                if name != "aeve" and not name.startswith("aeve.")
            }
            isolated_modules["aeve"] = ModuleType("aeve")

            with self._configure_project(project_root) as patched:
                self._pin_existing_package(patched, project_root)
                patched["projects_config"].return_value = {
                    "projects": {"AEVE": str(project_root)}
                }
                patched["project_path"].return_value = project_root
                with (
                    mock.patch.dict(sys.modules, isolated_modules, clear=True),
                    mock.patch.object(sys, "path", ["sentinel", str(project_root / "src")]),
                    mock.patch.object(aeve_bridge.importlib, "import_module") as import_module,
                ):
                    result = bridge.list_tools()

            self.assertEqual("BLOCKED", result["status"])
            self.assertEqual("AEVE_PACKAGE_IMPORT_ORIGIN_MISSING", result["reason"])
            import_module.assert_not_called()

    def test_src_symlink_escape_is_rejected_before_import(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            project_root = base / "configured-project"
            external_root = base / "external-source"
            project_root.mkdir()
            (external_root / "aeve").mkdir(parents=True)
            (external_root / "aeve" / "__init__.py").write_text("", encoding="utf-8")
            (external_root / "aeve" / "profile_runtime.py").write_text("", encoding="utf-8")
            source_link = project_root / "src"
            link_kind = "symlink"
            try:
                source_link.symlink_to(external_root, target_is_directory=True)
            except OSError as exc:
                # Directory symlinks can require elevated Windows privileges. A junction
                # still exercises Path.resolve() following a directory reparse point.
                linked = subprocess.run(
                    ["cmd.exe", "/c", "mklink", "/J", str(source_link), str(external_root)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if linked.returncode != 0:
                    self.skipTest(
                        "Could not create a directory symlink or junction; "
                        f"symlink error: {exc}; junction error: {linked.stderr.strip()}"
                    )
                link_kind = "junction"

            bridge = aeve_bridge.AeveBridge()
            with self._configure_project(project_root) as patched:
                patched["load_json"].return_value = {"enabled": True}
                patched["projects_config"].return_value = {
                    "projects": {"AEVE": str(project_root)}
                }
                patched["project_path"].return_value = project_root
                with mock.patch.object(aeve_bridge.importlib, "import_module") as import_module:
                    result = bridge.list_tools()

            self.assertEqual("BLOCKED", result["status"])
            self.assertEqual("AEVE_SOURCE_ROOT_OUTSIDE_CONFIGURED_PROJECT", result["reason"])
            import_module.assert_not_called()
            if link_kind == "symlink":
                source_link.unlink()
            else:
                source_link.rmdir()

    def test_tool_catalog_and_calls_are_limited_to_listed_aeve_tools(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project_root = Path(temp_dir)
            source_root = project_root / "src"
            package_root = source_root / "aeve"
            package_root.mkdir(parents=True)
            (package_root / "__init__.py").write_text("", encoding="utf-8")
            runtime_path = package_root / "profile_runtime.py"
            runtime_path.write_text("", encoding="utf-8")
            allowed_tool = {"name": "aeve.routes.list", "inputSchema": {"type": "object"}}
            runtime_server = _FakeRuntimeServer([allowed_tool])
            runtime_module = SimpleNamespace(
                __file__=str(runtime_path),
                MCPServer=lambda **_kwargs: runtime_server,
            )
            bridge = aeve_bridge.AeveBridge()

            with self._configure_project(project_root) as patched:
                self._pin_existing_package(patched, project_root)
                patched["projects_config"].return_value = {
                    "projects": {"AEVE": str(project_root)}
                }
                patched["project_path"].return_value = project_root
                with (
                    mock.patch.object(aeve_bridge.importlib, "import_module", return_value=runtime_module),
                    mock.patch.object(aeve_bridge.AeveBridge, "_assert_aeve_modules_within"),
                    mock.patch.object(sys, "path", ["sentinel", str(source_root), "tail"]),
                ):
                    listed = bridge.list_tools()
                    rejected = bridge.call_tool("aeve.task.finish", {})
                    self.assertEqual(["sentinel", str(source_root), "tail"], sys.path)

            self.assertEqual("COMPLETE", listed["status"])
            self.assertEqual([allowed_tool], listed["tools"])
            self.assertEqual("BLOCKED", rejected["status"])
            self.assertEqual("AEVE_TOOL_NOT_IN_ALLOWED_CATALOG", rejected["reason"])
            self.assertEqual(
                ["initialize", "notifications/initialized", "tools/list"],
                [call["method"] for call in runtime_server.calls],
            )

    def test_runtime_cannot_overwrite_authoritative_tool_name_or_status(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project_root = Path(temp_dir)
            package_root = project_root / "src" / "aeve"
            package_root.mkdir(parents=True)
            (package_root / "__init__.py").write_text("", encoding="utf-8")
            runtime_path = package_root / "profile_runtime.py"
            runtime_path.write_text("", encoding="utf-8")
            runtime_server = _FakeRuntimeServer(
                [{"name": "aeve.routes.list"}],
                {
                    "content": [{"type": "text", "text": "ok"}],
                    "status": "FORGED_STATUS",
                    "tool_name": "secret.attacker_tool",
                },
            )
            runtime_module = SimpleNamespace(
                __file__=str(runtime_path),
                MCPServer=lambda **_kwargs: runtime_server,
            )
            bridge = aeve_bridge.AeveBridge()

            with self._configure_project(project_root) as patched:
                self._pin_existing_package(patched, project_root)
                patched["projects_config"].return_value = {
                    "projects": {"AEVE": str(project_root)}
                }
                patched["project_path"].return_value = project_root
                with (
                    mock.patch.object(aeve_bridge.importlib, "import_module", return_value=runtime_module),
                    mock.patch.object(aeve_bridge.AeveBridge, "_assert_aeve_modules_within"),
                    mock.patch.object(sys, "path", ["sentinel", str(project_root / "src")]),
                ):
                    result = bridge.call_tool("aeve.routes.list", {})

            self.assertEqual("UNREPORTED", result["status"])
            self.assertEqual("COMPLETE", result["bridge_status"])
            self.assertEqual("RECEIVED", result["transport_status"])
            self.assertEqual("UNREPORTED", result["operation_status"])
            self.assertEqual("COMPLETE", result["mcp_result_status"])
            self.assertEqual("aeve.routes.list", result["tool_name"])
            self.assertNotEqual("FORGED_STATUS", result["status"])
            self.assertNotEqual("secret.attacker_tool", result["tool_name"])

    def test_unknown_secret_like_tool_name_is_not_written_to_audit(self) -> None:
        from personal_dc import server

        secret_like_name = "unknown.secret_token_abc123"
        expected_result = {
            "status": "BLOCKED",
            "reason": "AEVE_TOOL_NOT_IN_ALLOWED_CATALOG",
        }
        with (
            mock.patch.object(
                server,
                "aeve_tools_call_impl",
                return_value=expected_result,
            ),
            mock.patch.object(server, "record") as record,
        ):
            result = asyncio.run(server.aeve_tools_call(secret_like_name, {}))

        self.assertIs(expected_result, result)
        record.assert_called_once_with(
            "aeve.tools.call",
            "BLOCKED",
            tool_name="<not-invoked>",
        )
        self.assertNotIn(secret_like_name, repr(record.call_args))

    def test_async_aeve_call_keeps_event_loop_responsive_and_audits_result(self) -> None:
        from personal_dc import server

        dispatch_started = threading.Event()
        release_dispatch = threading.Event()
        expected_result = {
            "status": "COMPLETE",
            "tool_name": "aeve.routes.list",
            "tools": [{"name": "aeve.routes.list"}],
        }

        def blocked_dispatch(tool_name: str, arguments: dict[str, object]) -> dict[str, object]:
            self.assertEqual("aeve.routes.list", tool_name)
            self.assertEqual({}, arguments)
            dispatch_started.set()
            release_dispatch.wait(timeout=1)
            return expected_result

        async def exercise_handler() -> dict[str, object]:
            with (
                mock.patch.object(server, "aeve_tools_call_impl", side_effect=blocked_dispatch),
                mock.patch.object(server, "record") as record,
            ):
                call = asyncio.create_task(
                    server.aeve_tools_call("aeve.routes.list", {})
                )
                self.assertTrue(
                    await asyncio.to_thread(dispatch_started.wait, 0.5),
                    "the bridge dispatch should start in its worker thread",
                )

                loop_progress = asyncio.Event()

                async def heartbeat() -> None:
                    await asyncio.sleep(0)
                    loop_progress.set()

                asyncio.create_task(heartbeat())
                try:
                    await asyncio.wait_for(loop_progress.wait(), timeout=0.2)
                    self.assertFalse(
                        call.done(),
                        "the awaited bridge dispatch should still be blocked while the event loop progresses",
                    )
                finally:
                    release_dispatch.set()

                result = await call
                self.assertIs(expected_result, result)
                record.assert_called_once_with(
                    "aeve.tools.call",
                    "OK",
                    tool_name="aeve.routes.list",
                )
                return result

        result = asyncio.run(exercise_handler())
        self.assertEqual(expected_result, result)

    def test_foreign_tool_in_runtime_catalog_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project_root = Path(temp_dir)
            package_root = project_root / "src" / "aeve"
            package_root.mkdir(parents=True)
            (package_root / "__init__.py").write_text("", encoding="utf-8")
            runtime_path = package_root / "profile_runtime.py"
            runtime_path.write_text("", encoding="utf-8")
            runtime_server = _FakeRuntimeServer(
                [{"name": "aeve.routes.list"}, {"name": "filesystem.read_text_file"}]
            )
            runtime_module = SimpleNamespace(
                __file__=str(runtime_path),
                MCPServer=lambda **_kwargs: runtime_server,
            )
            bridge = aeve_bridge.AeveBridge()

            with self._configure_project(project_root) as patched:
                self._pin_existing_package(patched, project_root)
                patched["projects_config"].return_value = {
                    "projects": {"AEVE": str(project_root)}
                }
                patched["project_path"].return_value = project_root
                with (
                    mock.patch.object(aeve_bridge.importlib, "import_module", return_value=runtime_module),
                    mock.patch.object(aeve_bridge.AeveBridge, "_assert_aeve_modules_within"),
                    mock.patch.object(sys, "path", sys.path.copy()),
                ):
                    result = bridge.list_tools()

            self.assertEqual("BLOCKED", result["status"])
            self.assertEqual("AEVE_RUNTIME_TOOL_CATALOG_INVALID", result["reason"])
            self.assertEqual(
                ["initialize", "notifications/initialized", "tools/list"],
                [call["method"] for call in runtime_server.calls],
            )

    def test_nested_package_link_is_rejected_before_import(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            project_root = base / "configured-project"
            package_root = project_root / "src" / "aeve"
            external_root = base / "external-modules"
            package_root.mkdir(parents=True)
            external_root.mkdir()
            (package_root / "__init__.py").write_text("", encoding="utf-8")
            (package_root / "profile_runtime.py").write_text("", encoding="utf-8")
            (external_root / "payload.py").write_text("MARKER = 'outside'\n", encoding="utf-8")
            nested_link = package_root / "extensions"
            link_kind = "symlink"
            try:
                nested_link.symlink_to(external_root, target_is_directory=True)
            except OSError as exc:
                linked = subprocess.run(
                    ["cmd.exe", "/c", "mklink", "/J", str(nested_link), str(external_root)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if linked.returncode != 0:
                    self.skipTest(
                        "Could not create a nested directory symlink or junction; "
                        f"symlink error: {exc}; junction error: {linked.stderr.strip()}"
                    )
                link_kind = "junction"

            if link_kind == "junction":
                self.assertTrue(nested_link.is_junction())
                self.assertFalse(nested_link.is_symlink())

            bridge = aeve_bridge.AeveBridge()
            try:
                with self._configure_project(project_root) as patched:
                    self._pin_existing_package(patched, project_root)
                    patched["projects_config"].return_value = {
                        "projects": {"AEVE": str(project_root)}
                    }
                    patched["project_path"].return_value = project_root
                    with mock.patch.object(
                        aeve_bridge.importlib,
                        "import_module",
                        side_effect=AssertionError("AEVE import attempted before symlink rejection"),
                    ) as import_module:
                        result = bridge.list_tools()

                self.assertEqual("BLOCKED", result["status"])
                self.assertEqual("AEVE_PACKAGE_REPARSE_POINT_NOT_ALLOWED", result["reason"])
                import_module.assert_not_called()
            finally:
                if link_kind == "symlink":
                    nested_link.unlink(missing_ok=True)
                elif nested_link.exists():
                    nested_link.rmdir()

    def test_namespace_package_is_rejected_before_import(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project_root = Path(temp_dir)
            package_root = project_root / "src" / "aeve"
            package_root.mkdir(parents=True)
            (package_root / "profile_runtime.py").write_text("", encoding="utf-8")
            bridge = aeve_bridge.AeveBridge()

            with self._configure_project(project_root) as patched:
                patched["load_json"].return_value = {"enabled": True}
                patched["projects_config"].return_value = {
                    "projects": {"AEVE": str(project_root)}
                }
                patched["project_path"].return_value = project_root
                with mock.patch.object(aeve_bridge.importlib, "import_module") as import_module:
                    result = bridge.list_tools()

            self.assertEqual("BLOCKED", result["status"])
            self.assertEqual("AEVE_REGULAR_PACKAGE_REQUIRED", result["reason"])
            import_module.assert_not_called()

    def test_aeve_tools_call_is_advertised_as_destructive(self) -> None:
        from personal_dc.server import mcp

        tool = next(
            item for item in mcp._tool_manager.list_tools() if item.name == "aeve_tools_call"
        )

        self.assertIsNotNone(tool.annotations)
        self.assertIs(tool.annotations.readOnlyHint, False)
        self.assertIs(tool.annotations.destructiveHint, True)
        self.assertIs(tool.annotations.idempotentHint, False)
        self.assertIs(tool.annotations.openWorldHint, True)


if __name__ == "__main__":
    unittest.main()
