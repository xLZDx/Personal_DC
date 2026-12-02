"""Initialize or drive a TEST control state for live acceptance (never the owner's real state).

    $env:PDC_EXT_STATE_DIR = "D:\\tmp\\pdc_ext_live"
    python scripts_v2/ext_test_state.py init|status|module <key> on|off|all on|off|estop|clear-estop|grant <g> on|off|trust <path>|scope <name> <v>...

Refuses unless PDC_EXT_STATE_DIR is set and lies under D:\\tmp (the owner's state in
%LOCALAPPDATA%\\Personal_DC_Ext is only ever initialized by the owner with ``python -m pdc_ext.owner init``).
The test passphrase is random, DPAPI-protected in the test state dir and never printed.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ROOT = os.environ.get("PDC_EXT_STATE_DIR", "")
if not ROOT or not os.path.normcase(os.path.abspath(ROOT)).startswith(os.path.normcase("D:\\tmp\\")):
    raise SystemExit("REFUSED: set PDC_EXT_STATE_DIR to a test folder under D:\\tmp")

import pdc_ext  # noqa: E402
from pdc_ext.control import store  # noqa: E402

from dc_v2.winops.common import dpapi_protect, dpapi_unprotect  # noqa: E402

PASS_FILE = Path(ROOT) / "test-owner-passphrase.dpapi"
ACTOR = "test-harness"


def passphrase() -> str:
    return dpapi_unprotect(PASS_FILE.read_bytes()).decode()


def main(a: list[str]) -> int:
    s = store()
    cmd = a[0] if a else "status"
    if cmd == "init":
        pw = secrets.token_urlsafe(18)
        Path(ROOT).mkdir(parents=True, exist_ok=True)
        PASS_FILE.write_bytes(dpapi_protect(pw.encode()))
        out = s.initialize(pw, ACTOR)
    elif cmd == "status":
        out = s.status()
    elif cmd == "module":
        out = s.set_module(a[1], a[2] == "on", ACTOR, passphrase())
    elif cmd == "all":
        out = s.set_all(a[1] == "on", ACTOR, passphrase())
    elif cmd == "estop":
        out = s.emergency_stop(ACTOR)
    elif cmd == "clear-estop":
        out = s.clear_emergency(ACTOR, passphrase())
    elif cmd == "grant":
        out = s.set_grant(a[1], a[2] == "on", ACTOR, passphrase())
    elif cmd == "trust":
        cur = s.read()["scopes"]["trusted_projects"]
        out = s.set_scope("trusted_projects", cur + [a[1]], ACTOR, passphrase())
        from pdc_ext.mod_dev import record_trust_manifest
        out = {"scope": out, "trust_manifest": record_trust_manifest(a[1])}
    elif cmd == "scope":  # replace one scope list, e.g. scope android_device_dirs /storage/emulated/0/Download/pdc_test
        out = s.set_scope(a[1], a[2:], ACTOR, passphrase())
    elif cmd == "approve":  # test-only: grant an approval request in the TEST state dir
        from dc_v2.winops.common import grant_approval
        out = grant_approval(a[1], 900, grantor="test-harness")
    else:
        print(__doc__)
        return 2
    out = {k: v for k, v in out.items() if k != "scopes"} if isinstance(out, dict) else out
    print(json.dumps(out, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
