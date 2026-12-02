"""Helper process for the audit-chain concurrency test (not collected: no ``test_`` prefix).

Usage: python -m tests_ext._audit_worker <state_dir> <count> <tag>
Pins the extension state to <state_dir> before importing pdc_ext, then appends <count> audit records.
"""
from __future__ import annotations

import os
import sys


def main() -> int:
    state_dir, count, tag = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    os.environ["PDC_EXT_STATE_DIR"] = state_dir
    os.environ.pop("PDC_V2_STATE_DIR", None)
    from pdc_ext import audit

    for i in range(count):
        audit.record("test.concurrent", "OK", actor=tag, n=i)
    return 0


if __name__ == "__main__":
    sys.exit(main())
