"""
platform/nautilus_harness_runtime/repositories/harness_repository.py

Repository pattern interface for Harness schema database queries and updates.
"""

import os
import json
import logging
from pathlib import Path
from typing import Any, Dict, Optional
import psycopg2


log = logging.getLogger("harness.runtime.repository")


class HarnessRepository:
    def __init__(self, root_dir: Optional[Path] = None):
        import sys
        import yaml
        if root_dir:
            self.root_dir = root_dir
        else:
            if getattr(sys, 'frozen', False):
                self.root_dir = Path(os.getcwd())
            else:
                self.root_dir = Path(__file__).resolve().parents[4]
        self.project_id = self._resolve_project_id()

    def _resolve_project_id(self) -> str:
        import yaml
        profile_path = self.root_dir / "harness" / "config" / "project_profile.yaml"
        if profile_path.is_file():
            try:
                data = yaml.safe_load(profile_path.read_text(encoding="utf-8")) or {}
                if data.get("repository_id"):
                    return str(data["repository_id"])
            except Exception:
                pass
        return self.root_dir.name

    def require_fresh_projection(self) -> None:
        """Verify that the SQLite projection cache is fresh and consistent with PostgreSQL.

        Enforces fail-closed barrier with automatic catch-up sync and atomic rebuild/swap recovery.
        """
        sqlite_path = self.root_dir / "harness.db"
        from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer, resolve_harness_runtime_dsn
        from nautilus_harness_runtime.errors import PhaseBoundaryError

        try:
            runtime_dsn = resolve_harness_runtime_dsn()
        except Exception as e:
            raise PhaseBoundaryError(f"PROJECTION_FRESHNESS_CHECK_FAILED: {e}")

        syncer = SQLiteProjectionSynchronizer(sqlite_path, runtime_dsn)
        try:
            syncer.sync_or_rebuild_fresh_barrier()
        except Exception as err:
            raise PhaseBoundaryError(f"PROJECTION_BARRIER_FAILED: {err}") from err


    def _get_sqlite_story(self, story_id: str) -> Optional[Dict[str, Any]]:
        sqlite_path = self.root_dir / "harness.db"
        if not sqlite_path.exists():
            return None
        import sqlite3
        conn = sqlite3.connect(str(sqlite_path))
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT id, title, risk_lane, notes, status FROM story WHERE id = ?",
                (story_id,)
            ).fetchone()
            if not row:
                row = conn.execute(
                    "SELECT story_id as id, 'Story' as title, 'normal' as risk_lane, 'Objective' as notes, state as status FROM story_lifecycle_projection WHERE story_id = ?",
                    (story_id,)
                ).fetchone()
            if row:
                status_map = {
                    "planned": "open", "in_progress": "in_progress",
                    "implemented": "completed", "retired": "cancelled"
                }
                return {
                    "story_id": row["id"],
                    "title": row["title"],
                    "project": self.project_id,
                    "risk_lane": row["risk_lane"],
                    "objective": row["notes"],
                    "status": status_map.get(row["status"], "open")
                }
            return None
        finally:
            conn.close()

    def _get_sqlite_trace(self, trace_id: str) -> Optional[Dict[str, Any]]:
        sqlite_path = self.root_dir / "harness.db"
        if not sqlite_path.exists():
            return None
        import sqlite3
        conn = sqlite3.connect(str(sqlite_path))
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT id, story_id, outcome, task_summary, notes FROM trace WHERE id = ?",
                (trace_id,)
            ).fetchone()
            if row:
                risk_lane = "normal"
                if row["notes"] and row["notes"].startswith("Risk lane: "):
                    risk_lane = row["notes"].replace("Risk lane: ", "")
                return {
                    "trace_id": row["id"],
                    "story_id": row["story_id"],
                    "risk_lane": risk_lane,
                    "outcome": row["outcome"],
                    "summary": row["task_summary"]
                }
            return None
        finally:
            conn.close()

    def _get_pg_story(self, story_id: str) -> Optional[Dict[str, Any]]:
        conn = self._get_pg_conn()
        if not conn:
            return None
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT story_id, title, project, risk_lane, objective, status FROM harness.story_packets WHERE story_id = %s;",
                        (story_id,)
                    )
                    row = cur.fetchone()
                    if row:
                        return {
                            "story_id": row[0],
                            "title": row[1],
                            "project": row[2],
                            "risk_lane": row[3],
                            "objective": row[4],
                            "status": row[5]
                        }
                    return None
        finally:
            if conn:
                conn.close()

    def _get_pg_trace(self, trace_id: str) -> Optional[Dict[str, Any]]:
        conn = self._get_pg_conn()
        if not conn:
            return None
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT trace_id, story_id, risk_lane, outcome, summary FROM harness.traces WHERE trace_id = %s;",
                        (trace_id,)
                    )
                    row = cur.fetchone()
                    if row:
                        return {
                            "trace_id": row[0],
                            "story_id": row[1],
                            "risk_lane": row[2],
                            "outcome": row[3],
                            "summary": row[4]
                        }
                    return None
        finally:
            if conn:
                conn.close()

    def get_story(self, story_id: str, consistency: str = "cached") -> Optional[Dict[str, Any]]:
        """Fetch a story packet by ID."""
        if consistency == "fresh_required":
            self.require_fresh_projection()
            return self._get_sqlite_story(story_id)
        
        # default cached path: try SQLite, fallback to PG
        res = self._get_sqlite_story(story_id)
        if res:
            return res
        return self._get_pg_story(story_id)

    def _get_pg_conn(self):
        from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
        return psycopg2.connect(resolve_harness_runtime_dsn(), connect_timeout=10, options="-c statement_timeout=15000")

    def require_pg_conn(self):
        conn = self._get_pg_conn()
        if conn is None:
            raise RuntimeError("HARNESS_RUNTIME_DB_UNAVAILABLE")
        return conn

    def commit_ready_terminal(
        self,
        identity,
        snapshot_path: str,
        snapshot_sha256: str,
        payload_sha256: str,
        runtime_release_id: str,
    ) -> int:
        self.require_fresh_projection()
        conn = self.require_pg_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT state
                        FROM harness.story_lifecycle
                        WHERE story_id = %s
                        FOR UPDATE
                        """,
                        (identity.task_id,),
                    )
                    row = cur.fetchone()

                    if not row:
                        raise RuntimeError("TERMINAL_SOURCE_STATE_NOT_FOUND")

                    if row[0] == "READY_FOR_OWNER_REVIEW":
                        cur.execute(
                            """
                            SELECT event_id
                            FROM harness.projection_outbox
                            WHERE aggregate_type = 'vnext_task'
                              AND aggregate_id = %s
                              AND event_type = 'TERMINAL_SNAPSHOT'
                              AND payload->>'run_id' = %s
                            LIMIT 1;
                            """,
                            (identity.task_id, identity.run_id),
                        )
                        event_row = cur.fetchone()
                        if not event_row:
                            raise RuntimeError(f"TERMINAL_OUTBOX_EVENT_MISSING: No TERMINAL_SNAPSHOT event found for task {identity.task_id} run {identity.run_id}")
                        return int(event_row[0])

                    if row[0] != "VERIFYING":
                        raise RuntimeError(f"TERMINAL_SOURCE_STATE_NOT_VERIFYING: State is '{row[0]}'")

                    cur.execute(
                        """
                        UPDATE harness.story_lifecycle
                        SET state = 'READY_FOR_OWNER_REVIEW', updated_at = NOW()
                        WHERE story_id = %s
                        """,
                        (identity.task_id,),
                    )

                    cur.execute(
                        """
                        UPDATE harness.story_packets
                        SET status = 'in_progress'
                        WHERE story_id = %s
                        """,
                        (identity.task_id,),
                    )

                    cur.execute(
                        """
                        UPDATE harness.vnext_tasks
                        SET current_state = 'READY_FOR_OWNER_REVIEW', updated_at = NOW()
                        WHERE task_id = %s
                        """,
                        (identity.task_id,),
                    )

                    cur.execute(
                        """
                        INSERT INTO harness.canonical_ledger (
                            task_id, run_id, stage, event_type, artifact_kind,
                            artifact_path, file_sha256, payload_sha256,
                            actor_id, runtime_release_id
                        )
                        VALUES (
                            %s, %s, 'completed', 'TERMINAL_SNAPSHOT',
                            'TERMINAL_SNAPSHOT', %s, %s, %s,
                            'trusted-terminal-finalizer', %s
                        )
                        ON CONFLICT (task_id, run_id, stage, artifact_path) DO NOTHING;
                        """,
                        (
                            identity.task_id,
                            identity.run_id,
                            snapshot_path,
                            snapshot_sha256,
                            payload_sha256,
                            runtime_release_id,
                        ),
                    )

                    cur.execute(
                        """
                        INSERT INTO harness.projection_outbox (
                            aggregate_type, aggregate_id, event_type, event_kind, payload_schema_version, idempotency_key, payload
                        ) VALUES (
                            'story_lifecycle', %s, 'STORY_LIFECYCLE_TRANSITION', 'SNAPSHOT', '1.0', %s, %s::jsonb
                        )
                        ON CONFLICT (idempotency_key) DO UPDATE SET aggregate_id = EXCLUDED.aggregate_id;
                        """,
                        (
                            identity.task_id,
                            f"outbox:story_lifecycle:{identity.task_id}:{identity.run_id}:READY_FOR_OWNER_REVIEW",
                            json.dumps({
                                "story_id": identity.task_id,
                                "state": "READY_FOR_OWNER_REVIEW",
                                "run_id": identity.run_id,
                            }),
                        ),
                    )

                    cur.execute(
                        """
                        INSERT INTO harness.projection_outbox (
                            aggregate_type, aggregate_id, event_type, event_kind, payload_schema_version, idempotency_key, payload
                        ) VALUES (
                            'vnext_task', %s, 'TERMINAL_SNAPSHOT', 'SNAPSHOT', '1.0', %s, %s::jsonb
                        )
                        ON CONFLICT (idempotency_key) DO UPDATE SET aggregate_id = EXCLUDED.aggregate_id
                        RETURNING event_id;
                        """,
                        (
                            identity.task_id,
                            f"outbox:vnext_task:{identity.task_id}:{identity.run_id}:TERMINAL_SNAPSHOT",
                            json.dumps({
                                "task_id": identity.task_id,
                                "run_id": identity.run_id,
                                "candidate_sha": identity.candidate_commit,
                                "snapshot_path": snapshot_path,
                                "snapshot_sha256": snapshot_sha256,
                            }),
                        ),
                    )
                    outbox_row = cur.fetchone()
                    if not outbox_row:
                        raise RuntimeError("TERMINAL_OUTBOX_INSERT_FAILED")
                    return int(outbox_row[0])
        finally:
            conn.close()

    def get_story_lifecycle_state(self, story_id: str) -> str:
        """Fetch the lifecycle state of a story."""
        conn = self._get_pg_conn()
        if not conn:
            return "open"
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT state FROM harness.story_lifecycle WHERE story_id = %s;", (story_id,))
                    row = cur.fetchone()
                    return row[0] if row else "open"
        finally:
            if conn:
                conn.close()

    def update_story_lifecycle_state(self, story_id: str, state: str):
        """Update or insert story lifecycle state."""
        self.require_fresh_projection()
        conn = self._get_pg_conn()
        if not conn:
            return
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO harness.story_lifecycle (story_id, state, updated_at)
                        VALUES (%s, %s, NOW())
                        ON CONFLICT (story_id) DO UPDATE SET state = EXCLUDED.state, updated_at = NOW();
                    """, (story_id, state))
                    import uuid
                    cur.execute("""
                        INSERT INTO harness.projection_outbox (
                            aggregate_type, aggregate_id, event_type, event_kind, payload_schema_version, idempotency_key, payload
                        ) VALUES (
                            'story_lifecycle', %s, 'STORY_LIFECYCLE_TRANSITION', 'SNAPSHOT', '1.0', %s, %s::jsonb
                        )
                        ON CONFLICT (idempotency_key) DO UPDATE SET aggregate_id = EXCLUDED.aggregate_id;
                    """, (
                        story_id,
                        f"outbox:story_lifecycle:{story_id}:{state}:{uuid.uuid4().hex[:8]}",
                        json.dumps({"story_id": story_id, "state": state}),
                    ))
        finally:
            if conn:
                conn.close()

    def update_story_status(self, story_id: str, status: str):
        """Update story status in story_packets."""
        self.require_fresh_projection()
        status_map = {
            "PREPARED": "in_progress",
            "EXECUTING": "in_progress",
            "ANALYZED": "in_progress",
            "SPECIFIED": "in_progress",
            "READY_FOR_OWNER_REVIEW": "in_progress",
            "COMPLETED": "completed",
            "CANCELLED": "cancelled",
        }
        valid_status = status_map.get(status, status if status in ("open", "in_progress", "completed", "cancelled") else "in_progress")
        conn = self._get_pg_conn()
        if not conn:
            return
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        UPDATE harness.story_packets
                        SET status = %s
                        WHERE story_id = %s;
                    """, (valid_status, story_id))
        finally:
            if conn:
                conn.close()

    def save_story_packet(self, story_id: str, title: str, project: Optional[str] = None, github_issue: str = 'N/A', risk_lane: str = 'normal', status: str = 'open', objective: str = '', obsidian_path: str = ''):
        """P3E Consolidated Write: Save or update story_packets record."""
        project = project or self.project_id
        self.require_fresh_projection()
        conn = self._get_pg_conn()
        if not conn:
            return
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO harness.story_packets (
                            story_id, title, project, github_issue, risk_lane, status, objective, obsidian_path, created_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NOW())
                        ON CONFLICT (story_id) DO UPDATE SET
                            title = EXCLUDED.title,
                            status = EXCLUDED.status,
                            objective = COALESCE(NULLIF(EXCLUDED.objective, ''), harness.story_packets.objective);
                    """, (story_id, title, project, github_issue, risk_lane, status, objective, obsidian_path))
        finally:
            if conn:
                conn.close()

    def record_task_alias(self, alias_id: str, canonical_task_id: str, phase_id: str, plan_sha256: str):
        """P3E Consolidated Write: Record task identity alias mapping."""
        conn = self._get_pg_conn()
        if not conn:
            return
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO harness.task_identity_aliases (
                            alias_id, canonical_task_id, phase_id, plan_sha256
                        ) VALUES (%s, %s, %s, %s)
                        ON CONFLICT (alias_id) DO UPDATE SET canonical_task_id = EXCLUDED.canonical_task_id;
                    """, (alias_id, canonical_task_id, phase_id, plan_sha256))
        finally:
            if conn:
                conn.close()

    def record_trace(self, trace_id: str, story_id: str, risk_lane: str, outcome: str, summary: str):
        """P3E Consolidated Write: Insert trace record into harness.traces."""
        conn = self._get_pg_conn()
        if not conn:
            return
        try:
            with conn:
                with conn.cursor() as cur:
                    try:
                        cur.execute("SAVEPOINT sp_trace;")
                        cur.execute("""
                            INSERT INTO harness.traces (
                                trace_id, project, story_id, risk_lane, outcome, summary
                            ) VALUES (%s, %s, %s, %s, %s, %s)
                            ON CONFLICT (trace_id) DO UPDATE SET
                                story_id = COALESCE(EXCLUDED.story_id, harness.traces.story_id),
                                risk_lane = EXCLUDED.risk_lane,
                                outcome = EXCLUDED.outcome,
                                summary = COALESCE(NULLIF(EXCLUDED.summary, ''), harness.traces.summary);
                        """, (trace_id, self.project_id, story_id, risk_lane, outcome, summary))
                        cur.execute("RELEASE SAVEPOINT sp_trace;")
                    except (psycopg2.Error, ValueError, TypeError, RuntimeError) as err:
                        cur.execute("ROLLBACK TO SAVEPOINT sp_trace;")
                        log.warning(f"record_trace bypassed: {err}")
        except (psycopg2.Error, OSError, ValueError, TypeError, RuntimeError) as e:
            log.warning("Trace record insertion bypassed: %s", e)
        finally:
            if conn:
                conn.close()

    def get_trace(self, trace_id: str, consistency: str = "cached") -> Optional[Dict[str, Any]]:
        """Fetch a trace by ID."""
        if consistency == "fresh_required":
            self.require_fresh_projection()
            return self._get_sqlite_trace(trace_id)
        
        # default cached path: try SQLite, fallback to PG
        res = self._get_sqlite_trace(trace_id)
        if res:
            return res
        return self._get_pg_trace(trace_id)


    def verify_successor_dependencies(self, contract: dict):
        """Verifies that all predecessor dependencies listed in the contract are closed."""
        deps = contract.get("successor_dependencies", [])
        if not deps:
            return

        conn = self._get_pg_conn()
        if not conn:
            log.warning("Database connection failed. Skipping predecessor dependency verification.")
            return
        try:
            with conn:
                with conn.cursor() as cur:
                    for dep in deps:
                        phase_id = dep.get("phase_id")
                        if not phase_id:
                            continue
                        
                        # P3B Exact canonical identity & alias lookup
                        target_id = phase_id.strip()
                        cur.execute("SELECT story_id FROM harness.story_packets WHERE story_id = %s;", (target_id,))
                        row = cur.fetchone()
                        if not row:
                            # Resolve via exact alias equality
                            cur.execute("SELECT canonical_task_id FROM harness.task_identity_aliases WHERE alias_id = %s;", (target_id,))
                            alias_row = cur.fetchone()
                            if alias_row:
                                cur.execute("SELECT story_id FROM harness.story_packets WHERE story_id = %s;", (alias_row[0],))
                                row = cur.fetchone()

                        if not row:
                            log.warning(f"Predecessor phase {target_id} not found in story_packets. Skipping dependency check.")
                            continue
                        
                        story_id = row[0]
                        cur.execute("SELECT state FROM harness.story_lifecycle WHERE story_id = %s;", (story_id,))
                        state_row = cur.fetchone()
                        state = state_row[0] if state_row else "planned"
                        
                        # Canonical CLOSED/COMPLETED states check
                        if state not in ("CLOSED", "CLOSED_WITH_EVIDENCE", "CLOSED_WITH_EVIDENCE_AND_REGISTERED_GAPS", "COMPLETED"):
                            from nautilus_harness_runtime.errors import PhaseBoundaryError
                            raise PhaseBoundaryError(
                                f"Predecessor phase {phase_id} ({story_id}) is in status '{state}'. "
                                "Previous phase must be finalized before starting the next phase."
                            )
        finally:
            if conn:
                conn.close()

    def get_active_runtime_release_id(self) -> str:
        """Dynamically resolve active runtime release ID from runtime_registry.yaml."""
        registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
        if registry_path.exists():
            try:
                import yaml
                with open(registry_path, "r", encoding="utf-8") as f:
                    reg = yaml.safe_load(f) or {}
                    active = reg.get("active_runtime")
                    if active:
                        return str(active)
            except (OSError, ValueError, TypeError) as reg_err:
                log.warning("Failed to read runtime_registry.yaml: %s", reg_err)
        return "NHR-1.3.2"

