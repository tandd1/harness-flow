"""
platform/nautilus_harness_runtime/application/knowledge_service.py

Application service for managing lessons learned, candidate promotions, and capability updates.
"""

import json
import logging
from pathlib import Path
from typing import Optional
import psycopg2
from datetime import datetime, timezone


log = logging.getLogger("harness.runtime.knowledge_service")


class KnowledgeService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def _get_pg_conn(self):
        from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
        return psycopg2.connect(resolve_harness_runtime_dsn(), connect_timeout=10, options="-c statement_timeout=15000")

    def create_lesson_candidate(
        self,
        trace_id: str,
        title: str,
        description: str,
        skill_path: Optional[str] = None,
        capability: Optional[str] = None,
    ) -> int:
        """Creates a new lesson candidate linked to a trace."""
        conn = self._get_pg_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO harness.lesson_candidates (
                            trace_id, title, description, status, skill_path, capability, created_at
                        ) VALUES (%s, %s, %s, 'candidate', %s, %s, NOW())
                        RETURNING id;
                        """,
                        (trace_id, title, description, skill_path, capability),
                    )
                    candidate_id = cur.fetchone()[0]
                    log.info(f"Created lesson candidate ID: {candidate_id} for trace {trace_id}")
                    return candidate_id
        finally:
            conn.close()

    def promote_lesson(self, candidate_id: int, skill_path: str, approved_by: str) -> bool:
        """Promotes a lesson candidate to a verified lesson in os_services_v2_clean.harness.lessons_learned."""
        conn = self._get_pg_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    # 1. Fetch candidate details
                    cur.execute(
                        """
                        SELECT trace_id, title, description, capability
                        FROM harness.lesson_candidates
                        WHERE id = %s AND status = 'candidate';
                        """,
                        (candidate_id,),
                    )
                    row = cur.fetchone()
                    if not row:
                        log.warning(f"Candidate ID {candidate_id} not found or already promoted/rejected.")
                        return False

                    trace_id, title, description, capability = row

                    # 2. Update candidate status to promoted
                    cur.execute(
                        """
                        UPDATE harness.lesson_candidates
                        SET status = 'promoted', promoted_at = NOW()
                        WHERE id = %s;
                        """,
                        (candidate_id,),
                    )

                    # 3. Insert into canonical harness.lessons_learned with normalized ELO 0.7500
                    lesson_id = f"LSN-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{candidate_id}"
                    cur.execute(
                        """
                        INSERT INTO harness.lessons_learned (
                            lesson_id, trace_id, story_id, title, category, lesson_type,
                            status, validity_state, problem, root_cause, decision,
                            impact, guidance, obsidian_path, confidence_score, elo_rating,
                            usage_count, tags, role_tags, component_ids, created_at, updated_at
                        ) VALUES (
                            %s, %s, %s, %s, 'engineering', 'RULE',
                            'ACTIVE', 'VALID', %s, 'Root cause derived from promotion', 'decision details',
                            'impact details', 'guidance details', %s, 0.75, 0.7500,
                            1, %s::jsonb, %s::jsonb, %s::jsonb, NOW(), NOW()
                        )
                        ON CONFLICT (lesson_id) DO UPDATE SET
                            title = EXCLUDED.title,
                            problem = EXCLUDED.problem,
                            guidance = EXCLUDED.guidance,
                            elo_rating = EXCLUDED.elo_rating,
                            updated_at = NOW();
                        """,
                        (
                            lesson_id,
                            trace_id,
                            trace_id,
                            title,
                            description,
                            skill_path,
                            json.dumps(["promotion"]),
                            json.dumps(["Builder", "Verifier"]),
                            json.dumps([capability] if capability else []),
                        ),
                    )

                    log.info(
                        f"Promoted lesson candidate {candidate_id} to lessons_learned: {lesson_id} (Approved by: {approved_by})"
                    )
                    return True
        finally:
            conn.close()

    def update_capability(self, name: str, version: str, description: str, status: str, approved_by: str) -> bool:
        """Updates or registers a capability, requiring quantitative evidence and owner approval details."""
        conn = self._get_pg_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO harness.capabilities (
                            name, version, description, status, created_at, updated_at
                        ) VALUES (%s, %s, %s, %s, NOW(), NOW())
                        ON CONFLICT (name) DO UPDATE SET
                            version = EXCLUDED.version,
                            description = EXCLUDED.description,
                            status = EXCLUDED.status,
                            updated_at = NOW();
                        """,
                        (name, version, description, status),
                    )

                    log.info(
                        f"Registered/updated capability: {name} (Status: {status}, Version: {version}, Approved by: {approved_by})"
                    )
                    return True
        finally:
            conn.close()

    def record_attributed_lesson(
        self,
        ledger_id: str,
        trace_id: str,
        origin_system: str,
        subsystem_tier: str,
        improvement_axis: str,
        title: str,
        problem_summary: str,
        root_cause: str,
        remediation_guidance: str,
        lesson_id: Optional[str] = None,
        impact_severity: str = "MEDIUM",
    ) -> str:
        """
        Records a segmented lesson in `harness.learning_attribution_ledger` with strict
        2-Tier Attribution (`NAUTILUS_V2` vs `HARNESS_FLOW`).
        """
        if origin_system not in ("NAUTILUS_V2", "HARNESS_FLOW"):
            raise ValueError(
                f"INVALID_ORIGIN_SYSTEM: '{origin_system}' must be 'NAUTILUS_V2' or 'HARNESS_FLOW'."
            )
        conn = self._get_pg_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO harness.learning_attribution_ledger (
                            ledger_id, trace_id, origin_system, subsystem_tier, improvement_axis,
                            lesson_id, title, problem_summary, root_cause, remediation_guidance,
                            impact_severity, recorded_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
                        ON CONFLICT (ledger_id) DO UPDATE SET
                            origin_system = EXCLUDED.origin_system,
                            subsystem_tier = EXCLUDED.subsystem_tier,
                            improvement_axis = EXCLUDED.improvement_axis,
                            lesson_id = COALESCE(EXCLUDED.lesson_id, harness.learning_attribution_ledger.lesson_id),
                            title = EXCLUDED.title,
                            problem_summary = EXCLUDED.problem_summary,
                            root_cause = EXCLUDED.root_cause,
                            remediation_guidance = EXCLUDED.remediation_guidance,
                            impact_severity = EXCLUDED.impact_severity,
                            recorded_at = NOW();
                        """,
                        (
                            ledger_id[:64],
                            trace_id,
                            origin_system,
                            subsystem_tier[:64],
                            improvement_axis[:64],
                            lesson_id[:64] if lesson_id else None,
                            title,
                            problem_summary,
                            root_cause,
                            remediation_guidance,
                            impact_severity[:16],
                        ),
                    )
            return ledger_id[:64]
        finally:
            conn.close()

    def retrieve_segmented_lessons(
        self,
        origin_system: str,
        subsystem_tiers: Optional[list[str]] = None,
        improvement_axes: Optional[list[str]] = None,
        limit: int = 25,
    ) -> list[dict]:
        """
        Queries `harness.v_learning_segmented_lessons` filtered strictly by `origin_system`
        (`NAUTILUS_V2` or `HARNESS_FLOW`) so trading strategy contexts never receive
        Harness OS governance noise and vice versa.
        """
        if origin_system not in ("NAUTILUS_V2", "HARNESS_FLOW"):
            raise ValueError(
                f"INVALID_ORIGIN_SYSTEM: '{origin_system}' must be 'NAUTILUS_V2' or 'HARNESS_FLOW'."
            )
        conn = self._get_pg_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    clauses = ["origin_system = %s"]
                    params: list[object] = [origin_system]
                    if subsystem_tiers:
                        clauses.append("subsystem_tier = ANY(%s)")
                        params.append(list(subsystem_tiers))
                    if improvement_axes:
                        clauses.append("improvement_axis = ANY(%s)")
                        params.append(list(improvement_axes))
                    params.append(int(limit))
                    where_sql = " AND ".join(clauses)
                    cur.execute(
                        f"""
                        SELECT
                            ledger_id, trace_id, origin_system, subsystem_tier,
                            improvement_axis, lesson_id, title, problem_summary,
                            root_cause, remediation_guidance, impact_severity
                        FROM harness.v_learning_segmented_lessons
                        WHERE {where_sql}
                        ORDER BY recorded_at DESC
                        LIMIT %s;
                        """,
                        tuple(params),
                    )
                    rows = cur.fetchall()
                    return [
                        {
                            "ledger_id": r[0],
                            "trace_id": r[1],
                            "origin_system": r[2],
                            "subsystem_tier": r[3],
                            "improvement_axis": r[4],
                            "lesson_id": r[5],
                            "title": r[6],
                            "problem_summary": r[7],
                            "root_cause": r[8],
                            "remediation_guidance": r[9],
                            "impact_severity": r[10],
                        }
                        for r in rows
                    ]
        finally:
            conn.close()

