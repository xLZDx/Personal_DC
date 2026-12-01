"""Personal DC v2.2 extension: module control center and extended workstation tools.

Importing this package pins every reused dc_v2 component to the extension's own state directory, so
approvals, managed processes, uploads and the dc_v2 audit never touch production state
(``%LOCALAPPDATA%\\Personal_DC_V2``). It must be imported before any ``dc_v2`` module is used.
"""
from __future__ import annotations

import os
from pathlib import Path

PRODUCT = "Personal DC"
VERSION = "2.2"
PROFILE = "personal-dc-ext (experimental)"
DEFAULT_PORT = 18790
PRODUCTION_PORT = 18765


def state_root() -> Path:
    override = os.environ.get("PDC_EXT_STATE_DIR")
    if override:
        return Path(override).resolve()
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(base) / "Personal_DC_Ext"


def _pin_dc_v2_state() -> None:
    target = str(state_root() / "v2state")
    os.environ["PDC_V2_STATE_DIR"] = target


def _redirect_v1_audit() -> None:
    """Reused personal_dc functions audit into the extension state, never into production's logs/."""
    import personal_dc.audit as v1audit

    target = state_root() / "logs" / "v1-audit.jsonl"

    def audit_path() -> Path:
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    v1audit.audit_path = audit_path


_pin_dc_v2_state()
_redirect_v1_audit()
