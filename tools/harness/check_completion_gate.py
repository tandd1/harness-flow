#!/usr/bin/env python3
"""
TOMBSTONED: tools/harness/check_completion_gate.py (ISSUE-154 / WP-DM-3)
Completion gate verification is now enforced directly by `harness.cmd complete` and `tools/harness/import_trace.py`.
"""
from __future__ import annotations
import sys


def main() -> int:
    print(
        "[TOMBSTONED] tools/harness/check_completion_gate.py is retired under ISSUE-154 (WP-DM-3).\n"
        "Use `harness.cmd complete` and `python tools/harness/import_trace.py` instead.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
