"""
harness/src/nautilus_harness_runtime/repositories/work_node_repository.py

Repository for Work Identity and Lineage domain objects backed by
Schema 101 (harness.work_* tables and analytical projections).
Enforces Invariant I1 (Work Identity & Lineage Immutability) and
RFC 8785 provenance tracking.
"""

import json
from typing import Any, Dict, List, Optional


class WorkNodeRepository:
    """
    CRUD and query interface for canonical work nodes, relationships,
    external references, worktrees, artifacts, and hierarchy projections.
    """

    def create_work_node(
        self,
        conn,
        work_id: str,
        canonical_key: str,
        work_kind: str = "TASK",
        title: str = "Task",
        project_id: Optional[str] = None,
        phase_id: Optional[str] = None,
        task_id: Optional[str] = None,
        status: str = "DRAFT",
        classification: str = "BUSINESS",
        evidence_level: str = "PROPOSED",
        generation: int = 1,
        system_key: Optional[str] = None,
        domain_key: Optional[str] = None,
        workstream_key: Optional[str] = None,
        phase_key: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        # Backward compatibility aliases
        work_type: Optional[str] = None,
        state: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Insert a canonical work node into harness.work_nodes."""
        from pathlib import Path
        project_id = project_id or Path.cwd().name
        actual_kind = (work_type or work_kind).upper()
        actual_status = (state or status).upper()
        meta_json = json.dumps(metadata or {})

        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO harness.work_nodes (
                    work_id, canonical_key, project_id, phase_id, task_id,
                    work_kind, title, status, classification, evidence_level,
                    generation, system_key, domain_key, workstream_key, phase_key, metadata
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                RETURNING work_id, canonical_key, project_id, phase_id, task_id,
                          work_kind, title, status, classification, evidence_level,
                          generation, system_key, domain_key, workstream_key, phase_key,
                          created_at, updated_at;
                """,
                (
                    work_id,
                    canonical_key,
                    project_id,
                    phase_id,
                    task_id,
                    actual_kind,
                    title,
                    actual_status,
                    classification,
                    evidence_level,
                    generation,
                    system_key,
                    domain_key,
                    workstream_key,
                    phase_key,
                    meta_json,
                ),
            )
            row = cur.fetchone()
            return {
                "work_id": row[0],
                "canonical_key": row[1],
                "project_id": row[2],
                "phase_id": row[3],
                "task_id": row[4],
                "work_kind": row[5],
                "work_type": row[5],  # Alias
                "title": row[6],
                "status": row[7],
                "state": row[7],  # Alias
                "classification": row[8],
                "evidence_level": row[9],
                "generation": row[10],
                "system_key": row[11],
                "domain_key": row[12],
                "workstream_key": row[13],
                "phase_key": row[14],
                "created_at": row[15],
                "updated_at": row[16],
            }

    def get_work_node(self, conn, work_id: str) -> Optional[Dict[str, Any]]:
        """Fetch a single work node by work_id."""
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT work_id, canonical_key, project_id, phase_id, task_id,
                       work_kind, title, status, classification, evidence_level,
                       generation, system_key, domain_key, workstream_key, phase_key,
                       created_at, updated_at
                FROM harness.work_nodes
                WHERE work_id = %s;
                """,
                (work_id,),
            )
            row = cur.fetchone()
            if not row:
                return None
            return {
                "work_id": row[0],
                "canonical_key": row[1],
                "project_id": row[2],
                "phase_id": row[3],
                "task_id": row[4],
                "work_kind": row[5],
                "work_type": row[5],
                "title": row[6],
                "status": row[7],
                "state": row[7],
                "classification": row[8],
                "evidence_level": row[9],
                "generation": row[10],
                "system_key": row[11],
                "domain_key": row[12],
                "workstream_key": row[13],
                "phase_key": row[14],
                "created_at": row[15],
                "updated_at": row[16],
            }

    def update_work_status(self, conn, work_id: str, new_status: str) -> bool:
        """Update the lifecycle status of a work node."""
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE harness.work_nodes
                SET status = %s, updated_at = clock_timestamp()
                WHERE work_id = %s;
                """,
                (new_status.upper(), work_id),
            )
            return cur.rowcount > 0

    update_work_state = update_work_status

    def add_relationship(
        self,
        conn,
        source_work_id: str,
        target_work_id: str,
        relation_type: str = "PARENT_OF",
        status: str = "ACTIVE",
        evidence_source: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Create a directed edge between two work nodes."""
        meta_json = json.dumps(metadata or {})
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO harness.work_relationships (
                    source_work_id, target_work_id, relation_type, status, evidence_source, metadata
                ) VALUES (%s, %s, %s, %s, %s, %s::jsonb)
                RETURNING relation_id;
                """,
                (source_work_id, target_work_id, relation_type.upper(), status.upper(), evidence_source, meta_json),
            )
            row = cur.fetchone()
            return int(row[0])

    def link_external_issue(
        self,
        conn,
        work_id: str,
        issue_key: str,
        provider: str = "GITHUB",
        relation_role: str = "TRACKS",
        is_primary: bool = False,
        title: Optional[str] = None,
        url: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Link a work node to an external issue via external_references catalog."""
        ref_id = f"ref_{provider.lower()}_{issue_key.replace('#', '').strip()}"
        meta_json = json.dumps(metadata or {})
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO harness.external_references (
                    reference_id, provider, reference_type, external_key, title, url, metadata
                ) VALUES (%s, %s, 'ISSUE', %s, %s, %s, %s::jsonb)
                ON CONFLICT (provider, reference_type, external_key)
                DO UPDATE SET title = COALESCE(EXCLUDED.title, external_references.title)
                RETURNING reference_id;
                """,
                (ref_id, provider.upper(), issue_key, title or f"Issue {issue_key}", url, meta_json),
            )
            actual_ref_id = cur.fetchone()[0]

            cur.execute(
                """
                INSERT INTO harness.work_external_refs (
                    work_id, reference_id, relation_role, is_primary, metadata
                ) VALUES (%s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (work_id, reference_id, relation_role)
                DO UPDATE SET is_primary = EXCLUDED.is_primary
                RETURNING link_id;
                """,
                (work_id, actual_ref_id, relation_role.upper(), is_primary, meta_json),
            )
            return int(cur.fetchone()[0])

    def register_worktree(
        self,
        conn,
        worktree_id: str,
        work_id: str,
        worktree_path: str,
        branch_name: str,
        base_sha: str,
        head_sha: Optional[str] = None,
        status: str = "ACTIVE",
    ) -> Dict[str, Any]:
        """Register a dedicated worktree bound to a work node."""
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO harness.work_worktrees (
                    worktree_id, work_id, worktree_path, branch_name, base_sha, head_sha, status
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING worktree_id, work_id, worktree_path, branch_name, base_sha, head_sha, status, created_at;
                """,
                (worktree_id, work_id, worktree_path, branch_name, base_sha, head_sha, status),
            )
            row = cur.fetchone()
            return {
                "worktree_id": row[0],
                "work_id": row[1],
                "worktree_path": row[2],
                "branch_name": row[3],
                "base_sha": row[4],
                "head_sha": row[5],
                "status": row[6],
                "created_at": row[7],
            }

    def update_worktree_status(
        self,
        conn,
        worktree_id: str,
        status: str,
        head_sha: Optional[str] = None,
    ) -> bool:
        """Update status and optionally head_sha of an allocated worktree."""
        with conn.cursor() as cur:
            if head_sha:
                cur.execute(
                    """
                    UPDATE harness.work_worktrees
                    SET status = %s, head_sha = %s
                    WHERE worktree_id = %s;
                    """,
                    (status, head_sha, worktree_id),
                )
            else:
                cur.execute(
                    """
                    UPDATE harness.work_worktrees
                    SET status = %s
                    WHERE worktree_id = %s;
                    """,
                    (status, worktree_id),
                )
            return cur.rowcount > 0

    def register_artifact(
        self,
        conn,
        work_id: str,
        worktree_id: str,
        relative_path: str,
        artifact_id: Optional[str] = None,
        sha256: Optional[str] = None,
        git_blob_sha: Optional[str] = None,
        kind: str = "DELIVERABLE",
        lifecycle_state: str = "PLANNED",
        created_by_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Register an artifact produced or planned within a work context."""
        with conn.cursor() as cur:
            if artifact_id:
                cur.execute(
                    """
                    INSERT INTO harness.work_artifacts (
                        artifact_id, work_id, worktree_id, relative_path, sha256,
                        git_blob_sha, kind, lifecycle_state, created_by_agent
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING artifact_id, work_id, worktree_id, relative_path, sha256,
                              git_blob_sha, kind, lifecycle_state, state, created_by_agent, created_at;
                    """,
                    (
                        artifact_id,
                        work_id,
                        worktree_id,
                        relative_path,
                        sha256,
                        git_blob_sha,
                        kind,
                        lifecycle_state,
                        created_by_agent,
                    ),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO harness.work_artifacts (
                        work_id, worktree_id, relative_path, sha256,
                        git_blob_sha, kind, lifecycle_state, created_by_agent
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING artifact_id, work_id, worktree_id, relative_path, sha256,
                              git_blob_sha, kind, lifecycle_state, state, created_by_agent, created_at;
                    """,
                    (
                        work_id,
                        worktree_id,
                        relative_path,
                        sha256,
                        git_blob_sha,
                        kind,
                        lifecycle_state,
                        created_by_agent,
                    ),
                )
            row = cur.fetchone()
            return {
                "artifact_id": str(row[0]),
                "work_id": row[1],
                "worktree_id": row[2],
                "relative_path": row[3],
                "sha256": row[4],
                "git_blob_sha": row[5],
                "kind": row[6],
                "lifecycle_state": row[7],
                "state": row[8],
                "created_by_agent": row[9],
                "created_at": row[10],
            }

    def update_artifact_state(self, conn, artifact_id: str, new_state: str, sha256: Optional[str] = None) -> bool:
        """Update artifact state and optionally its cryptographic sha256."""
        with conn.cursor() as cur:
            if sha256:
                cur.execute(
                    """
                    UPDATE harness.work_artifacts
                    SET lifecycle_state = %s, sha256 = %s, updated_at = clock_timestamp()
                    WHERE artifact_id = %s;
                    """,
                    (new_state, sha256, artifact_id),
                )
            else:
                cur.execute(
                    """
                    UPDATE harness.work_artifacts
                    SET lifecycle_state = %s, updated_at = clock_timestamp()
                    WHERE artifact_id = %s;
                    """,
                    (new_state, artifact_id),
                )
            return cur.rowcount > 0

    def get_hierarchy(self, conn, root_work_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Query v_work_hierarchy analytical projection."""
        with conn.cursor() as cur:
            if root_work_id:
                cur.execute(
                    """
                    SELECT work_id, canonical_key, project_id, phase_id, task_id,
                           title, work_kind, status, parent_work_id, root_work_id,
                           depth, lineage_display_path
                    FROM harness.v_work_hierarchy
                    WHERE work_id = %s OR root_work_id = %s
                    ORDER BY depth, work_id;
                    """,
                    (root_work_id, root_work_id),
                )
            else:
                cur.execute(
                    """
                    SELECT work_id, canonical_key, project_id, phase_id, task_id,
                           title, work_kind, status, parent_work_id, root_work_id,
                           depth, lineage_display_path
                    FROM harness.v_work_hierarchy
                    ORDER BY depth, work_id;
                    """
                )
            rows = cur.fetchall()
            return [
                {
                    "work_id": r[0],
                    "canonical_key": r[1],
                    "project_id": r[2],
                    "phase_id": r[3],
                    "task_id": r[4],
                    "title": r[5],
                    "work_kind": r[6],
                    "work_type": r[6],  # Alias
                    "status": r[7],
                    "state": r[7],  # Alias
                    "parent_work_id": r[8],
                    "root_work_id": r[9],
                    "depth": r[10],
                    "lineage_display_path": r[11],
                }
                for r in rows
            ]

    def get_issue_mappings(
        self,
        conn,
        work_id: Optional[str] = None,
        issue_key: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Query v_work_issue_mapping projection."""
        with conn.cursor() as cur:
            query = """
                SELECT github_issue, work_id, canonical_key, project_id, phase_id,
                       task_id, work_kind, title, work_status, relation_role, is_primary
                FROM harness.v_work_issue_mapping
            """
            conditions = []
            params = []
            if work_id:
                conditions.append("work_id = %s")
                params.append(work_id)
            if issue_key:
                conditions.append("github_issue = %s")
                params.append(issue_key)
            if conditions:
                query += " WHERE " + " AND ".join(conditions)
            cur.execute(query, tuple(params))
            rows = cur.fetchall()
            return [
                {
                    "github_issue": r[0],
                    "issue_key": r[0],
                    "work_id": r[1],
                    "canonical_key": r[2],
                    "project_id": r[3],
                    "phase_id": r[4],
                    "task_id": r[5],
                    "work_kind": r[6],
                    "title": r[7],
                    "work_status": r[8],
                    "relation_role": r[9],
                    "is_primary": r[10],
                }
                for r in rows
            ]

    def get_active_leases(self, conn, work_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Query v_active_work_leases projection."""
        with conn.cursor() as cur:
            query = """
                SELECT work_id, project_id, phase_id, task_id, generation,
                       worktree_id, worktree_path, branch_name, base_sha, worktree_status,
                       lease_id, agent_id, session_id, lease_owner, lease_status,
                       acquired_at, expires_at, heartbeat_at, manifest_sha256
                FROM harness.v_active_work_leases
            """
            params = []
            if work_id:
                query += " WHERE work_id = %s"
                params.append(work_id)
            cur.execute(query, tuple(params))
            rows = cur.fetchall()
            return [
                {
                    "work_id": r[0],
                    "project_id": r[1],
                    "phase_id": r[2],
                    "task_id": r[3],
                    "generation": r[4],
                    "worktree_id": r[5],
                    "worktree_path": r[6],
                    "branch_name": r[7],
                    "base_sha": r[8],
                    "worktree_status": r[9],
                    "lease_id": str(r[10]),
                    "agent_id": r[11],
                    "session_id": r[12],
                    "lease_owner": r[13],
                    "lease_status": r[14],
                    "acquired_at": r[15],
                    "expires_at": r[16],
                    "heartbeat_at": r[17],
                    "manifest_sha256": r[18],
                }
                for r in rows
            ]

    def get_artifact_provenance(self, conn, work_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Query v_work_artifact_provenance projection."""
        with conn.cursor() as cur:
            query = """
                SELECT artifact_id, work_id, relative_path, sha256, git_blob_sha, kind,
                       lifecycle_state, state, created_by_agent, created_at,
                       updated_at, branch_name, worktree_path, project_id, phase_id, task_id, worktree_id
                FROM harness.v_work_artifact_provenance
            """
            params = []
            if work_id:
                query += " WHERE work_id = %s"
                params.append(work_id)
            cur.execute(query, tuple(params))
            rows = cur.fetchall()
            return [
                {
                    "artifact_id": str(r[0]),
                    "work_id": r[1],
                    "relative_path": r[2],
                    "sha256": r[3],
                    "git_blob_sha": r[4],
                    "kind": r[5],
                    "lifecycle_state": r[6],
                    "state": r[7],
                    "created_by_agent": r[8],
                    "created_at": r[9],
                    "updated_at": r[10],
                    "branch_name": r[11],
                    "worktree_path": r[12],
                    "project_id": r[13],
                    "phase_id": r[14],
                    "task_id": r[15],
                    "worktree_id": r[16],
                }
                for r in rows
            ]
