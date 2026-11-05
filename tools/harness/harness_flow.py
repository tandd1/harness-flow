#!/usr/bin/env python3
"""
tools/harness/harness_flow.py

RETIRED_WP12_TOMBSTONE: This legacy wrapper has been formally retired in WP12.
Use harness-cli as the sole canonical public entrypoint.
"""
import sys

MESSAGE = (
    "❌ [RETIRED_WP12_TOMBSTONE] tools/harness/harness_flow.py is retired and no longer active.\n"
    "Please use 'harness-cli' as the single canonical public entrypoint for all control, "
    "preflight, phase validation, and execution operations."
)

def main():
    print(MESSAGE, file=sys.stderr)
    sys.exit(1)

if __name__ == "__main__":
    main()
