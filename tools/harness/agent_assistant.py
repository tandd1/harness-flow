#!/usr/bin/env python3
"""
tools/harness/agent_assistant.py

RETIRED_WP1_TOMBSTONE: This legacy wrapper has been formally retired in WP-1 (GAP-12).
Use harness.cmd / harness-cli as the sole canonical public entrypoint.
"""
import sys

DOCS_ROOT = None
OBSIDIAN_HARNESS_DIR = None
MESSAGE = (
    "[RETIRED_WP1_TOMBSTONE] tools/harness/agent_assistant.py is retired and no longer active.\n"
    "Please use 'harness.cmd' / 'harness-cli' as the single canonical public entrypoint."
)


def generate_story(*args, **kwargs):
    from nautilus_harness_runtime.errors import PolicyViolationError
    raise PolicyViolationError("LEGACY_ID_GENERATOR_FORBIDDEN: RETIRED_WP1_TOMBSTONE", "LEGACY_ID_GENERATOR_FORBIDDEN")


def main():
    print(MESSAGE, file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
