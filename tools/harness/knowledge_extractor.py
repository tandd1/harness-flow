#!/usr/bin/env python3
"""
TOMBSTONED: tools/harness/knowledge_extractor.py (ISSUE-154 / WP-DM-3)
Single authoritative Gate 5 knowledge extraction and synchronization now runs through:
  - harness/src/nautilus_harness_runtime/application/trace_closeout_service.py (learning_record.json + context_snapshots)
  - tools/harness/import_trace.py (sync_hsm8_registry_to_postgres + RecipeEngine.process_task_verdict)
"""
from __future__ import annotations

import os
import sys
import psycopg2


def get_connection():
    """Legacy connection helper delegating to resolve_harness_runtime_dsn on os_services_v2_clean."""
    from tools.harness.import_trace import resolve_harness_runtime_dsn
    dsn = resolve_harness_runtime_dsn()
    if dsn:
        return psycopg2.connect(dsn)
    return psycopg2.connect(
        host=os.getenv("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.getenv("POSTGRES_PORT", "5432")),
        dbname=os.getenv("HARNESS_DB_NAME", "os_services_v2_clean"),
        user=os.getenv("POSTGRES_USER", "postgres"),
        password=os.getenv("POSTGRES_PASSWORD", ""),
    )


def main() -> int:
    print(
        "[TOMBSTONED] tools/harness/knowledge_extractor.py is retired under ISSUE-154 (WP-DM-3).\n"
        "Use `python tools/harness/import_trace.py <trace.md>` or `harness.cmd complete` instead.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
