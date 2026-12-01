"""Operator approvals for the extension: ``python -m pdc_ext.approve list|show|grant|deny <id>``.

Same CLI as ``dc_v2.winops.approve`` but bound to the extension state directory, so a grant never lands in
production's ``Personal_DC_V2`` (design review m3). Refuses to run under the extension backend.
"""
from __future__ import annotations

import sys

import pdc_ext  # noqa: F401  (pins PDC_V2_STATE_DIR before dc_v2 is imported)
from .localowner import require_local_owner_console


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("grant", "deny", "init", "set-odata-credential"):
        require_local_owner_console()
    from dc_v2.winops.approve import main as dc_main

    return dc_main(args)


if __name__ == "__main__":
    sys.exit(main())
