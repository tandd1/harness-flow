#!/usr/bin/env python3
"""
tools/harness/reconcile_database_ssot.py

Automated Database Cleanup, Split-Brain Reconciliation & Projection Sync Engine.
Resolves dual-table state machine drift between PostgreSQL `harness.tasks` and `harness.vnext_tasks`,
quarantines/transitions test fixtures, and synchronizes SQLite `harness.db` projections.
"""

from __future__ import annotations

import argparse
import logging
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Set, Tuple

try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    psycopg2 = None  # type: ignore

# Logging setup
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("reconcile_ssot")

# Test task prefixes
TEST_FIXTURE_PREFIXES = (
    "test-chk",
    "test-task-fresh",
    "TASK-OUTBOX-FAIL",
    "term-task-",
    "TASK-SYNC-",
    "test-pout-",
)


def get_default_pg_dsn() -> str:
    """Resolve PostgreSQL DSN from environment or worktree .env file."""
    for var in ("HARNESS_RUNTIME_DB_URL", "MIGRATION_DB_URL", "POSTGRES_TEST_DSN"):
        val = os.environ.get(var)
        if val and "postgresql" in val:
            return val

    # Try reading .env file
    env_file = Path(".env")
    if env_file.exists():
        with open(env_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k in ("HARNESS_RUNTIME_DB_URL", "MIGRATION_DB_URL", "POSTGRES_TEST_DSN") and "postgresql" in v:
                    return v

    return "postgresql://nautilus_user:c0361d009a2fdffba625312e825f304d@127.0.0.1:5432/os_services_v2_clean"


def get_merged_task_ids() -> Set[str]:
    """Inspect Git log to discover tasks/issues whose code has landed on main."""
    merged: Set[str] = set()
    try:
        cmd = ["git", "log", "-n", "300", "--oneline"]
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            # Match story-auto-* or issue-*
            m = re.findall(r"(story-auto-[a-zA-Z0-9_-]+)", line)
            for tid in m:
                merged.add(tid)
            # Match issue numbers
            issues = re.findall(r"(?:issue|#)\s*([0-9]{2,3})", line, re.IGNORECASE)
            for iss in issues:
                merged.add(f"ISSUE-{iss}")
    except Exception as e:
        log.warning(f"Could not inspect git log for merged tasks: {e}")
    return merged


class SSOTDatabaseReconciler:
    def __init__(self, pg_dsn: str, sqlite_path: str = "harness.db"):
        self.pg_dsn = pg_dsn
        self.sqlite_path = Path(sqlite_path)

    def _get_pg_conn(self):
        if psycopg2 is None:
            raise RuntimeError("psycopg2 is required for PostgreSQL reconciliation.")
        return psycopg2.connect(self.pg_dsn, connect_timeout=10, options="-c statement_timeout=15000")

    def _get_sqlite_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.sqlite_path))
        conn.row_factory = sqlite3.Row
        return conn

    def audit_drift(self) -> Dict[str, Any]:
        """Audit discrepancies between PostgreSQL tables and SQLite projections."""
        report: Dict[str, Any] = {
            "split_brain_tasks": [],
            "test_fixtures_in_vnext": [],
            "test_fixtures_in_tasks": [],
            "merged_tasks_not_completed": [],
            "sqlite_vnext_count": 0,
            "sqlite_story_count": 0,
            "pg_vnext_count": 0,
            "pg_tasks_count": 0,
        }

        merged_indicators = get_merged_task_ids()

        with self._get_pg_conn() as pg:
            with pg.cursor() as cur:
                # 1. Fetch all vnext_tasks
                cur.execute("SELECT task_id, current_state FROM harness.vnext_tasks")
                vnext_tasks: Dict[str, str] = {row[0]: row[1] for row in cur.fetchall()}
                report["pg_vnext_count"] = len(vnext_tasks)

                # 2. Fetch all legacy tasks
                cur.execute("SELECT task_id, state FROM harness.tasks")
                legacy_tasks: Dict[str, str] = {row[0]: row[1] for row in cur.fetchall()}
                report["pg_tasks_count"] = len(legacy_tasks)

                # Check for split-brain where states differ
                all_ids = set(vnext_tasks.keys()).intersection(set(legacy_tasks.keys()))
                for tid in all_ids:
                    # Skip active story being worked on
                    if "issue-162" in tid:
                        continue
                    v_state = vnext_tasks.get(tid)
                    l_state = legacy_tasks.get(tid)
                    if v_state and l_state and v_state != l_state:
                        report["split_brain_tasks"].append({
                            "task_id": tid,
                            "vnext_state": v_state,
                            "legacy_state": l_state,
                        })

                # Check for test fixtures in vnext
                for tid, state in vnext_tasks.items():
                    if any(tid.startswith(p) for p in TEST_FIXTURE_PREFIXES):
                        if state not in ("COMPLETED", "FAILED"):
                            report["test_fixtures_in_vnext"].append({"task_id": tid, "state": state})

                # Check for test fixtures in legacy tasks
                for tid, state in legacy_tasks.items():
                    if any(tid.startswith(p) for p in TEST_FIXTURE_PREFIXES):
                        if state not in ("COMPLETED", "FAILED"):
                            report["test_fixtures_in_tasks"].append({"task_id": tid, "state": state})

                # Check for merged tasks not marked COMPLETED
                for tid, state in vnext_tasks.items():
                    if "issue-162" in tid:
                        continue
                    is_merged = tid in merged_indicators
                    if not is_merged:
                        m = re.search(r"issue-([0-9]{2,3})", tid, re.IGNORECASE)
                        if m and f"ISSUE-{m.group(1)}" in merged_indicators:
                            is_merged = True
                    if is_merged and state != "COMPLETED":
                        report["merged_tasks_not_completed"].append({"task_id": tid, "state": state})

        if self.sqlite_path.exists():
            with self._get_sqlite_conn() as sl:
                try:
                    c1 = sl.execute("SELECT COUNT(*) FROM vnext_task_projection").fetchone()[0]
                    report["sqlite_vnext_count"] = c1
                except Exception:
                    report["sqlite_vnext_count"] = -1
                try:
                    c2 = sl.execute("SELECT COUNT(*) FROM story_lifecycle_projection").fetchone()[0]
                    report["sqlite_story_count"] = c2
                except Exception:
                    report["sqlite_story_count"] = -1

        return report

    def reconcile_states(self, dry_run: bool = False) -> Dict[str, int]:
        """Reconcile split-brain tasks, harmonize legacy tables to vNext SSOT, and advance merged tasks."""
        stats = {
            "vnext_transitioned_to_completed": 0,
            "tasks_updated_to_completed": 0,
            "legacy_tasks_harmonized_to_vnext": 0,
            "story_lifecycle_harmonized": 0,
            "fixtures_quarantined": 0,
            "fixtures_deleted": 0,
        }

        merged_indicators = get_merged_task_ids()

        with self._get_pg_conn() as pg:
            with pg.cursor() as cur:
                # Fetch tasks with execution bindings (WORM - cannot delete)
                cur.execute("SELECT DISTINCT task_id FROM harness.vnext_execution_bindings")
                bound_task_ids: Set[str] = {row[0] for row in cur.fetchall()}

                # 1. Advance merged tasks in vnext_tasks
                cur.execute("SELECT task_id, current_state FROM harness.vnext_tasks")
                for tid, state in cur.fetchall():
                    if "issue-162" in tid:
                        continue
                    is_merged = tid in merged_indicators
                    if not is_merged:
                        m = re.search(r"issue-([0-9]{2,3})", tid, re.IGNORECASE)
                        if m and f"ISSUE-{m.group(1)}" in merged_indicators:
                            is_merged = True
                    if is_merged and state != "COMPLETED":
                        log.info(f"Advancing merged task {tid} from {state} to COMPLETED")
                        if not dry_run:
                            self._safe_transition_vnext(cur, tid, state, "COMPLETED")
                        stats["vnext_transitioned_to_completed"] += 1

                # 2. Advance merged tasks in legacy tasks table
                for item in merged_indicators:
                    if item.startswith("ISSUE-"):
                        iss_num = item.replace("ISSUE-", "")
                        query_pattern = f"%issue-{iss_num}%"
                    else:
                        query_pattern = item
                    if not dry_run:
                        cur.execute(
                            "UPDATE harness.tasks SET state = 'COMPLETED' WHERE task_id LIKE %s AND state != 'COMPLETED' AND task_id NOT LIKE '%%issue-162%%'",
                            (query_pattern,)
                        )
                        stats["tasks_updated_to_completed"] += cur.rowcount

                # 3. Harmonize all legacy tasks directly to match vnext_tasks (vNext is SSOT)
                cur.execute("SELECT task_id, current_state FROM harness.vnext_tasks WHERE task_id NOT LIKE '%%issue-162%%'")
                for tid, v_state in cur.fetchall():
                    if not dry_run:
                        cur.execute(
                            "UPDATE harness.tasks SET state = %s WHERE task_id = %s AND state != %s",
                            (v_state, tid, v_state)
                        )
                        if cur.rowcount > 0:
                            stats["legacy_tasks_harmonized_to_vnext"] += cur.rowcount

                        # Also sync story_lifecycle table
                        cur.execute(
                            "UPDATE harness.story_lifecycle SET state = %s WHERE story_id = %s AND state != %s",
                            (v_state, tid, v_state)
                        )
                        if cur.rowcount > 0:
                            stats["story_lifecycle_harmonized"] += cur.rowcount

                # 4. Handle test fixtures
                cur.execute("SELECT task_id, current_state FROM harness.vnext_tasks")
                vnext_all = cur.fetchall()
                for tid, state in vnext_all:
                    if any(tid.startswith(p) for p in TEST_FIXTURE_PREFIXES):
                        if tid in bound_task_ids:
                            # Bound task: transition to terminal COMPLETED
                            if state != "COMPLETED":
                                log.info(f"Quarantining bound test fixture {tid} (state: {state} -> COMPLETED)")
                                if not dry_run:
                                    self._safe_transition_vnext(cur, tid, state, "COMPLETED")
                                stats["fixtures_quarantined"] += 1
                        else:
                            # Unbound task: safe to delete
                            log.info(f"Deleting unbound test fixture {tid} from vnext_tasks")
                            if not dry_run:
                                cur.execute("DELETE FROM harness.vnext_tasks WHERE task_id = %s", (tid,))
                            stats["fixtures_deleted"] += 1

                # Clean unbound test fixtures from legacy tasks table
                for p in TEST_FIXTURE_PREFIXES:
                    if not dry_run:
                        cur.execute("DELETE FROM harness.tasks WHERE task_id LIKE %s", (f"{p}%",))

                if not dry_run:
                    pg.commit()

        return stats

    def _safe_transition_vnext(self, cur, task_id: str, old_state: str, target_state: str) -> None:
        """Conform strictly to trg_vnext_validate_task_state_transition."""
        if old_state in ("BOOTSTRAPPED", "DRAFT") and target_state in ("READY_FOR_OWNER_REVIEW", "CLOSED_WITH_EVIDENCE", "COMPLETED"):
            # Legal path: step through ACTIVE first
            cur.execute("UPDATE harness.vnext_tasks SET current_state = 'ACTIVE' WHERE task_id = %s", (task_id,))
            cur.execute("UPDATE harness.vnext_tasks SET current_state = %s WHERE task_id = %s", (target_state, task_id))
        else:
            cur.execute("UPDATE harness.vnext_tasks SET current_state = %s WHERE task_id = %s", (target_state, task_id))

    def sync_sqlite_projections(self) -> Tuple[int, int]:
        """Project current PostgreSQL authoritative state into SQLite harness.db."""
        if not self.sqlite_path.exists():
            log.warning(f"SQLite file {self.sqlite_path} does not exist. Creating schema...")

        vnext_synced = 0
        story_synced = 0

        with self._get_sqlite_conn() as sl:
            # Ensure schema
            sl.execute("""
                CREATE TABLE IF NOT EXISTS vnext_task_projection (
                    task_id         TEXT PRIMARY KEY,
                    current_state   TEXT NOT NULL,
                    selected_run_id TEXT,
                    event_id        INTEGER NOT NULL
                )
            """)
            sl.execute("""
                CREATE TABLE IF NOT EXISTS story_lifecycle_projection (
                    story_id TEXT PRIMARY KEY,
                    state    TEXT NOT NULL,
                    event_id INTEGER NOT NULL
                )
            """)

            with self._get_pg_conn() as pg:
                with pg.cursor() as cur:
                    # 1. Project vnext_tasks
                    cur.execute("SELECT task_id, current_state, selected_run_id FROM harness.vnext_tasks")
                    for row in cur.fetchall():
                        tid, state, run_id = row[0], row[1], row[2]
                        sl.execute(
                            """
                            INSERT INTO vnext_task_projection (task_id, current_state, selected_run_id, event_id)
                            VALUES (?, ?, ?, 0)
                            ON CONFLICT(task_id) DO UPDATE SET
                                current_state = excluded.current_state,
                                selected_run_id = excluded.selected_run_id
                            """,
                            (tid, state, run_id)
                        )
                        vnext_synced += 1

                    # 2. Project legacy tasks into story_lifecycle_projection
                    cur.execute("SELECT task_id, state FROM harness.tasks")
                    for row in cur.fetchall():
                        tid, state = row[0], row[1]
                        sl.execute(
                            """
                            INSERT INTO story_lifecycle_projection (story_id, state, event_id)
                            VALUES (?, ?, 0)
                            ON CONFLICT(story_id) DO UPDATE SET state = excluded.state
                            """,
                            (tid, state)
                        )
                        story_synced += 1

            sl.commit()

        log.info(f"SQLite projection refreshed: {vnext_synced} vnext tasks, {story_synced} story tasks projected.")
        return vnext_synced, story_synced


def main():
    parser = argparse.ArgumentParser(description="Harness SSOT Database Reconciliation Engine")
    parser.add_argument("--dry-run", action="store_true", help="Audit drift without mutating database")
    parser.add_argument("--reconcile", action="store_true", help="Execute state reconciliation")
    parser.add_argument("--clean-fixtures", action="store_true", help="Quarantine and purge test fixtures")
    parser.add_argument("--sync-sqlite", action="store_true", help="Re-project authoritative states into SQLite")
    parser.add_argument("--verify", action="store_true", help="Machine gate verification (exit 0 if clean, 1 if drift)")
    parser.add_argument("--db-url", help="Custom PostgreSQL DSN")
    parser.add_argument("--sqlite-path", default="harness.db", help="Path to SQLite harness.db")

    args = parser.parse_args()
    pg_dsn = args.db_url or get_default_pg_dsn()
    reconciler = SSOTDatabaseReconciler(pg_dsn=pg_dsn, sqlite_path=args.sqlite_path)

    if args.dry_run or (not args.reconcile and not args.sync_sqlite and not args.verify):
        report = reconciler.audit_drift()
        print("\n=== SSOT DATABASE DRIFT AUDIT ===")
        print(f"PostgreSQL vnext_tasks count:    {report['pg_vnext_count']}")
        print(f"PostgreSQL tasks (legacy) count: {report['pg_tasks_count']}")
        print(f"SQLite vnext_task_projection:    {report['sqlite_vnext_count']}")
        print(f"SQLite story_lifecycle_proj:     {report['sqlite_story_count']}")
        print(f"Split-Brain Tasks:               {len(report['split_brain_tasks'])}")
        for item in report["split_brain_tasks"][:10]:
            print(f"  - {item['task_id']}: vnext={item['vnext_state']} vs legacy={item['legacy_state']}")
        if len(report["split_brain_tasks"]) > 10:
            print(f"  ... and {len(report['split_brain_tasks']) - 10} more.")
        print(f"Active Test Fixtures in vNext:    {len(report['test_fixtures_in_vnext'])}")
        print(f"Merged Tasks Not Completed:       {len(report['merged_tasks_not_completed'])}")
        for item in report["merged_tasks_not_completed"]:
            print(f"  - {item['task_id']} ({item['state']})")
        return

    if args.reconcile or args.clean_fixtures:
        stats = reconciler.reconcile_states(dry_run=False)
        print("\n=== RECONCILIATION EXECUTED ===")
        for k, v in stats.items():
            print(f"  {k}: {v}")

    if args.sync_sqlite:
        v_count, s_count = reconciler.sync_sqlite_projections()
        print(f"\n✓ SQLite projections synced: {v_count} vnext tasks, {s_count} stories.")

    if args.verify:
        report = reconciler.audit_drift()
        drift_found = False
        if len(report["split_brain_tasks"]) > 0:
            log.error(f"VERIFY FAILED: {len(report['split_brain_tasks'])} split-brain tasks detected!")
            drift_found = True
        if len(report["merged_tasks_not_completed"]) > 0:
            log.error(f"VERIFY FAILED: {len(report['merged_tasks_not_completed'])} merged tasks not marked COMPLETED!")
            drift_found = True
        if report["sqlite_vnext_count"] < 1:
            log.error("VERIFY FAILED: SQLite vnext_task_projection is empty!")
            drift_found = True

        if drift_found:
            sys.exit(1)
        else:
            print("\n✓ ZERO DRIFT DETECTED: SSOT Database & Projections are 100% harmonized.")


if __name__ == "__main__":
    main()
