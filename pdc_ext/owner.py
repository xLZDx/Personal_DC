"""Owner console for the Module Control Center.

    python -m pdc_ext.owner status
    python -m pdc_ext.owner init                 # first time: set passphrase, all 14 modules ON
    python -m pdc_ext.owner module <key> on|off
    python -m pdc_ext.owner all on|off
    python -m pdc_ext.owner estop | clear-estop
    python -m pdc_ext.owner grant <name> on|off
    python -m pdc_ext.owner open-mode on|off     # open owner mode: no approvals except hard denies
    python -m pdc_ext.owner scope <name> <value> [<value> ...]
    python -m pdc_ext.owner recover | reset
    python -m pdc_ext.owner audit-rotate         # AUDIT_CHAIN_CORRUPT: keep the broken log, start a new chain

recover always restores into a stopped state (all modules OFF, Emergency Stop ON, grants OFF); only the
scopes of a valid last-good copy are kept. Restricting changes (OFF, estop, grant off, narrower scope) need only local presence; anything that permits
more asks for the owner passphrase. Every command refuses to run without an interactive console or under
the extension backend.
"""
from __future__ import annotations

import getpass
import json
import sys

import pdc_ext  # noqa: F401  (pins dc_v2 state to the extension)
from .control import ControlError, ControlStore, store
from .localowner import require_local_owner_console

ACTOR = "owner-console"


def _ask(prompt: str = "Owner passphrase: ") -> str:
    return getpass.getpass(prompt)


def _record_trust(projects: list[str]) -> dict[str, str]:
    """Bind each newly trusted project to its current content manifest (owner side only)."""
    from .mod_dev import record_trust_manifest

    out: dict[str, str] = {}
    for proj in projects:
        try:
            record_trust_manifest(proj)
            out[proj] = "recorded"
        except Exception as exc:  # reported, never hidden: the project then needs approvals
            out[proj] = f"NOT_RECORDED: {type(exc).__name__}: {exc}"[:200]
    return out


def _apply(fn, needs_pass: bool) -> dict:
    try:
        return fn(None)
    except ControlError as exc:
        if exc.code != "OWNER_PASSPHRASE_REQUIRED" or not needs_pass:
            raise
        return fn(_ask())


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd = args[0]
    s: ControlStore = store()
    if cmd == "status":
        print(json.dumps(s.status(), indent=1))
        return 0
    require_local_owner_console()
    try:
        if cmd == "init":
            p1 = _ask("New owner passphrase (min 8 chars): ")
            if p1 != _ask("Repeat passphrase: "):
                print("Passphrases differ.")
                return 2
            out = s.initialize(p1, ACTOR)
        elif cmd == "module" and len(args) == 3:
            out = _apply(lambda p: s.set_module(args[1], args[2] == "on", ACTOR, p), True)
        elif cmd == "all" and len(args) == 2:
            out = _apply(lambda p: s.set_all(args[1] == "on", ACTOR, p), True)
        elif cmd == "estop":
            out = s.emergency_stop(ACTOR)
        elif cmd == "clear-estop":
            out = s.clear_emergency(ACTOR, _ask())
        elif cmd == "grant" and len(args) == 3:
            out = _apply(lambda p: s.set_grant(args[1], args[2] == "on", ACTOR, p), True)
        elif cmd == "open-mode" and len(args) == 2 and args[1] in ("on", "off"):
            out = _apply(lambda p: s.set_open_mode(args[1] == "on", ACTOR, p), True)
        elif cmd == "scope" and len(args) >= 3:
            out = _apply(lambda p: s.set_scope(args[1], args[2:], ACTOR, p), True)
            if args[1] == "trusted_projects" and isinstance(out, dict):
                out = {**out, "trust_manifests": _record_trust(args[2:])}
        elif cmd == "recover":
            out = s.recover(_ask(), ACTOR)
        elif cmd == "audit-rotate":
            from . import audit

            s.verify_passphrase(_ask())
            out = audit.rotate_corrupt(ACTOR)
        elif cmd == "reset":
            print("Reset sets every module OFF, Emergency Stop ON and wipes grants and trusted projects.")
            if input("Type RESET to continue: ").strip() != "RESET":
                return 2
            p1 = _ask("New owner passphrase: ")
            if p1 != _ask("Repeat passphrase: "):
                print("Passphrases differ.")
                return 2
            out = s.reset_owner(p1, ACTOR)
        else:
            print(__doc__)
            return 2
    except ControlError as exc:
        print(f"REFUSED: {exc.code}")
        return 1
    except Exception as exc:  # never a traceback: the owner gets one clean line
        print(f"REFUSED: {type(exc).__name__}: {exc}"[:300])
        return 1
    print(json.dumps(out, indent=1))
    if isinstance(out, dict) and (out.get("audit_error") or out.get("approvals_deny_failed")
                                  or out.get("last_good_error")):
        return 3  # the change is in effect but its record, backup copy or approval denial is incomplete
    return 0


if __name__ == "__main__":
    sys.exit(main())
