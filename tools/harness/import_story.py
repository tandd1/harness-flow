#!/usr/bin/env python3
"""
tools/harness/import_story.py

RETIRED_WP1_TOMBSTONE: This legacy story importer has been formally retired in WP-1 (GAP-12).
Use harness.cmd / harness-cli as the sole canonical public entrypoint for story lifecycle operations.
"""
import sys

MESSAGE = (
    "[RETIRED_WP1_TOMBSTONE] tools/harness/import_story.py is retired and no longer active.\n"
    "Please use 'harness.cmd' / 'harness-cli' as the single canonical public entrypoint for all "
    "story creation, registration, and lifecycle operations."
)


def import_story(*args, **kwargs) -> bool:
    print(MESSAGE, file=sys.stderr)
    sys.exit(1)


def main():
    print(MESSAGE, file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
