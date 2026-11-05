"""
harness/src/nautilus_harness_runtime/repositories/admin_close_repository.py

PostgreSQL-authoritative repository for administrative offline-merged package reconciliation and closeout.
Encapsulates all atomic database transactions, advisory locks, audit lineage (decisions, traces),
and projection sync for administrative closeouts.
"""

import logging
import hashlib
from pathlib import Path
from typing import Any, Callable, Dict

from nautilus_harness_runtime.errors import PolicyViolationError

log = logging.getLogger("harness.runtime.admin_close_repository")


class AdminCloseRepository:
    """Dedicated repository for administrative merge closeout operations."""

    def __init__(self, get_conn_fn: Callable[[], Any], project_id: str = ""):
        self.get_conn_fn = get_conn_fn
        self.project_id = project_id or Path.cwd().name

    @staticmethod
    def _compute_advisory_lock_key(task_id: str) -> int:
        """Compute a deterministic 64-bit integer advisory lock key from task_id."""
        digest = hashlib.sha256(task_id.encode("utf-8")).hexdigest()
        return int(digest[:15], 16) & 0x7FFFFFFFFFFFFFFF

    def reconcile_and_close_task(
        self,
        task_id: str,
        title: str,
        risk_lane: str,
        objective: str,
        contract_path: str,
        candidate_sha: str,
        approval_nonce: str,
        approved_by: str,
        approved_at_utc: str,
        waiver_sha: str,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Execute atomic administrative reconciliation and closeout.

        If dry_run is True, validates authority reachability and current state,
        returning the prospective operation plan without writing any records.
        """
        conn = self.get_conn_fn()
        if not conn:
            raise ConnectionError("DATABASE_CONNECTION_UNAVAILABLE: Cannot execute admin closeout without DB connection.")

        lock_key = self._compute_advisory_lock_key(task_id)
        operation_id = f"op_admin_close_{task_id}_{approval_nonce}"
        decision_id = f"DEC-{approval_nonce}"
        trace_id = f"TRACE-{task_id[:16]}-{candidate_sha[:8]}"

        try:
            with conn:
                with conn.cursor() as cur:
                    # 1. Acquire transaction-level advisory lock for deterministic concurrency protection
                    cur.execute("SELECT pg_advisory_xact_lock(%s);", (lock_key,))

                    # 2. Check current story record in harness.story_packets
                    cur.execute(
                        "SELECT story_id, title, risk_lane, status, objective FROM harness.story_packets WHERE story_id = %s;",
                        (task_id,)
                    )
                    existing_story = cur.fetchone()

                    # 3. Check for existing decision record with this approval nonce
                    cur.execute(
                        "SELECT decision_id, trace_id, status, context FROM harness.decisions WHERE decision_id = %s;",
                        (decision_id,)
                    )
                    existing_decision = cur.fetchone()

                    # Verify nonce integrity: if decision already exists for another task or context, fail closed
                    if existing_decision:
                        dec_ctx = existing_decision[3] or ""
                        if task_id not in dec_ctx:
                            raise PolicyViolationError(
                                f"APPROVAL_NONCE_ALREADY_CONSUMED: Approval nonce '{approval_nonce}' was previously consumed for another operation: {dec_ctx}",
                                "NONCE_CONFLICT"
                            )

                    # Verify authority identity consistency
                    if existing_story:
                        existing_status = existing_story[3]
                        if existing_status in ("completed", "CLOSED_WITH_EVIDENCE"):
                            # If already closed, verify retry candidate and decision bindings match identically
                            if existing_decision and candidate_sha not in (existing_decision[3] or ""):
                                raise PolicyViolationError(
                                    f"CONFLICTING_RETRY_BINDING: Task '{task_id}' is closed under different candidate/decision: {existing_decision[3]}",
                                    "RETRY_BINDING_MISMATCH"
                                )
                            return {
                                "operation_id": operation_id,
                                "task_id": task_id,
                                "status": "CLOSED_WITH_EVIDENCE",
                                "story_status": "completed",
                                "action": "ALREADY_CLOSED_IDEMPOTENT",
                                "decision_id": decision_id,
                                "trace_id": trace_id,
                                "dry_run": dry_run,
                            }

                    if dry_run:
                        # Return dry run execution plan with ZERO mutations
                        return {
                            "operation_id": operation_id,
                            "task_id": task_id,
                            "existing_story_registered": bool(existing_story),
                            "status": "CLOSED_WITH_EVIDENCE",
                            "target_status": "CLOSED_WITH_EVIDENCE",
                            "target_story_status": "completed",
                            "decision_id": decision_id,
                            "trace_id": trace_id,
                            "planned_decision_type": "process",
                            "semantic_action": "ADMINISTRATIVE_CLOSEOUT",
                            "action": "DRY_RUN_PLAN_VALIDATED",
                            "dry_run": True,
                        }

                    # 4. Insert story packet if missing (idempotent registration)
                    if not existing_story:
                        cur.execute(
                            """
                            INSERT INTO harness.story_packets (
                                story_id, title, project, github_issue, risk_lane, status, objective, obsidian_path, created_at
                            ) VALUES (
                                %s, %s, %s, 'N/A', %s, 'open', %s, %s, NOW()
                            ) ON CONFLICT (story_id) DO NOTHING;
                            """,
                            (task_id, title, self.project_id, risk_lane, objective, contract_path)
                        )

                    # 5. Insert terminal trace record
                    cur.execute(
                        """
                        INSERT INTO harness.traces (
                            trace_id, project, story_id, github_issue, agent, risk_lane, trace_tier, outcome, summary, created_at
                        ) VALUES (
                            %s, %s, %s, 'N/A', 'harness-cli', %s, 'detailed', 'completed', %s, NOW()
                        ) ON CONFLICT (trace_id) DO NOTHING;
                        """,
                        (trace_id, self.project_id, task_id, risk_lane, f"Administrative offline merge closeout for {task_id} @ {candidate_sha}")
                    )

                    # 6. Insert audit decision record
                    decision_context = f"[ADMINISTRATIVE_CLOSEOUT] Administrative closeout for {task_id} merged at commit {candidate_sha}."
                    decision_text = f"Administrative merge closeout authorized for candidate {candidate_sha} with waiver {waiver_sha}."
                    reason_text = f"Merged into main as authorized by {approved_by} at {approved_at_utc}. Approval nonce: {approval_nonce}."
                    cur.execute(
                        """
                        INSERT INTO harness.decisions (
                            decision_id, trace_id, status, project, decision_type, context, decision, reason, created_at
                        ) VALUES (
                            %s, %s, 'accepted', %s, 'process', %s, %s, %s, NOW()
                        ) ON CONFLICT (decision_id) DO NOTHING;
                        """,
                        (decision_id, trace_id, self.project_id, decision_context, decision_text, reason_text)
                    )

                    # 7. Update terminal story status (schema enforces status IN ('open', 'in_progress', 'completed', 'cancelled'))
                    cur.execute(
                        "UPDATE harness.story_packets SET status = 'completed', closed_at = NOW() WHERE story_id = %s;",
                        (task_id,)
                    )

            # Transaction commits automatically on exit of `with conn:`
            return {
                "operation_id": operation_id,
                "task_id": task_id,
                "status": "CLOSED_WITH_EVIDENCE",
                "story_status": "completed",
                "action": "RECONCILED_AND_CLOSED",
                "semantic_action": "ADMINISTRATIVE_CLOSEOUT",
                "decision_type": "process",
                "decision_id": decision_id,
                "trace_id": trace_id,
                "dry_run": False,
            }
        finally:
            conn.close()

    @staticmethod
    def verify_sqlite_projection(sqlite_path: Path, task_id: str) -> bool:
        """Verify that SQLite projection cache reflects terminal status."""
        import sqlite3
        if not sqlite_path.exists():
            return False
        conn_sq = sqlite3.connect(str(sqlite_path))
        try:
            row = conn_sq.execute("SELECT status FROM story WHERE id = ?", (task_id,)).fetchone()
            return bool(row and row[0] in ("implemented", "CLOSED_WITH_EVIDENCE", "completed"))
        finally:
            conn_sq.close()
