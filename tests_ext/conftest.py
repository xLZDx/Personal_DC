"""Isolated state for the Personal DC v2.2 extension tests (sprint S1, EXT-02/03/04/06).

``pdc_ext`` pins ``PDC_V2_STATE_DIR`` from ``PDC_EXT_STATE_DIR`` once, at import. So the session state root is
created and exported here, at conftest import time, BEFORE anything imports ``pdc_ext`` or ``dc_v2``.
Every test then gets a fresh ``ControlStore`` on its own subfolder (``pdc_ext.control._STORE`` is replaced)
and a fresh work folder for file-system tests. Nothing touches ``%LOCALAPPDATA%\\Personal_DC_Ext``,
``%LOCALAPPDATA%\\Personal_DC_V2``, ports 18765/18790, the phones or ``D:\\tmp\\pdc_ext_live``.
"""
from __future__ import annotations

import os
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

if sys.platform != "win32":
    collect_ignore_glob = ["test_*.py"]

_SESSION_ROOT = Path(tempfile.mkdtemp(prefix="pdc_ext_test_state_")).resolve()
_WORK_ROOT = Path(tempfile.mkdtemp(prefix="pdc_ext_test_work_")).resolve()
os.environ["PDC_EXT_STATE_DIR"] = str(_SESSION_ROOT)
os.environ.pop("PDC_V2_STATE_DIR", None)

_PROD_MARKERS = ("personal_dc_ext", "personal_dc_v2")
assert not any(m in str(_SESSION_ROOT).casefold() for m in _PROD_MARKERS), _SESSION_ROOT

import pdc_ext  # noqa: E402  (must come after the env pin)

assert Path(os.environ["PDC_V2_STATE_DIR"]).resolve() == _SESSION_ROOT / "v2state"

from dc_v2.winops.common import init_approval_key, state_dir  # noqa: E402

assert state_dir() == _SESSION_ROOT / "v2state"
init_approval_key()  # signs approvals inside the temp state only

from pdc_ext import control  # noqa: E402
from pdc_ext.gate import GATE  # noqa: E402

PASSPHRASE = "test-owner-passphrase-42"

# The 14 switches of design section 2.1 (key -> parent), written from the design table, not from the code.
DESIGN_MODULES = {
    "terminal": None, "filesystem": None, "android": None, "desktop": None, "system": None,
    "devtools": None, "network": None, "software_install": "system", "file_deletion": "filesystem",
    "ssh": "network", "git": "devtools", "docker": "devtools", "wsl": "devtools", "flutter": "devtools",
}


@pytest.fixture(scope="session")
def session_root() -> Path:
    return _SESSION_ROOT


@pytest.fixture
def store_root() -> Path:
    root = _SESSION_ROOT / "stores" / uuid.uuid4().hex[:10]
    root.mkdir(parents=True)
    return root


@pytest.fixture
def fresh_store(store_root):
    """Uninitialized store installed as the module-level store the gate and scope use."""
    old = control._STORE
    st = control.ControlStore(root=store_root)
    control._STORE = st
    yield st
    control._STORE = old


@pytest.fixture
def owner_store(fresh_store):
    """Initialized store: all 14 modules ON (owner init)."""
    fresh_store.initialize(PASSPHRASE, actor="test")
    return fresh_store


@pytest.fixture
def workdir() -> Path:
    d = _WORK_ROOT / uuid.uuid4().hex[:10]
    d.mkdir(parents=True)
    return d


@pytest.fixture(autouse=True)
def _clean_gate():
    """No operation of one test may survive into the next."""
    yield
    with GATE.lock:
        leftovers = list(GATE.ops.values())
    for op in leftovers:
        GATE.cancel(op, "TEST_TEARDOWN")
    with GATE.lock:
        GATE.ops.clear()


def audit_lines() -> list[str]:
    path = _SESSION_ROOT / "audit" / "ext-audit.jsonl"
    if not path.is_file():
        return []
    return path.read_text(encoding="utf-8").splitlines()
