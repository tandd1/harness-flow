"""
harness/tests/governance/test_p1a_database_schema_integration.py

Phase P1-A Database Schema Migration & Integration Test Suite.
Validates:
  1. Schema Preflight & Transactional DDL 101 Execution
  2. Work Registry Service (WorkNodeRepository: nodes, relationships, refs, worktrees, artifacts)
  3. Analytical Projections (v_work_hierarchy, v_work_issue_mapping, v_active_work_leases, v_work_artifact_provenance)
  4. Lease Manager Database Persistence (Acquisition, Concurrency Conflict, Heartbeat, Generation Guard, Release)
  5. Context Manifest Database Persistence (RFC 8785 Hash Verification, Tamper Detection, Generations)
  6. Migration Rollback Cleanliness (Zero residue, clean teardown)

CRITICAL INVARIANT:
  All tests run in isolated transactions with guaranteed conn.rollback() at teardown.
  Zero live database mutations persist.
"""

import json
import os
import uuid
import datetime
from pathlib import Path
from typing import Generator
import pytest
import psycopg2
import yaml

from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
from nautilus_harness_runtime.guardrails.database_target_guard import (
    APPROVED_P1A_TARGET_DATABASES,
    extract_database_name_from_dsn,
    install_psycopg2_driver_guard,
    uninstall_psycopg2_driver_guard,
)
from nautilus_harness_runtime.repositories.work_node_repository import WorkNodeRepository
from nautilus_harness_runtime.lease.lease_manager import LeaseManager
from nautilus_harness_runtime.context.context_resolver import ContextResolver, ContextManifest
from nautilus_harness_runtime.errors import (
    LeaseExpiredOrStaleError,
    ManifestIntegrityCompromisedError,
    PolicyViolationError,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
MIGRATION_101_SQL = REPO_ROOT / "sql" / "migrations" / "101_work_identity_and_lineage_schema.sql"
ROLLBACK_101_SQL = REPO_ROOT / "sql" / "migrations" / "101_work_identity_and_lineage_schema_rollback.sql"
EXAMPLE_MANIFEST_PATH = REPO_ROOT / "docs" / "governance" / "schemas" / "context_manifest.example.yaml"


def strip_outer_tx(sql: str) -> str:
    """Strip outermost BEGIN and COMMIT statements so DDL runs cleanly inside test transaction."""
    lines = []
    for line in sql.splitlines():
        trimmed = line.strip().upper()
        if trimmed in ("BEGIN;", "COMMIT;"):
            continue
        lines.append(line)
    return "\n".join(lines)


@pytest.fixture(scope="session", autouse=True)
def enforce_sandbox_driver_guard():
    """Enforce driver-level target guard intercepting 100% of psycopg2.connect calls."""
    install_psycopg2_driver_guard(enforce_sandbox_only=True)
    yield
    uninstall_psycopg2_driver_guard()


@pytest.fixture(scope="module")
def runtime_dsn() -> str:
    """Resolve database connection DSN safely via canonical resolver with strict sandbox enforcement."""
    import dotenv
    from nautilus_harness_runtime.guardrails.database_target_guard import validate_database_target

    env_path = REPO_ROOT / ".env"
    if env_path.is_file():
        dotenv.load_dotenv(str(env_path), override=False)

    # Resolve DSN via canonical sources without silent string modification:
    raw_dsn = (
        os.environ.get("HARNESS_SANDBOX_DB_URL", "").strip()
        or resolve_harness_runtime_dsn(enforce_sandbox=True)
    )

    # Strictly validate target and host fail-closed without silent string mutation
    dsn = validate_database_target(raw_dsn, enforce_sandbox_only=True)
    target_db = extract_database_name_from_dsn(dsn)
    assert target_db in APPROVED_P1A_TARGET_DATABASES, (
        f"Target database '{target_db}' must be in approved P1-A sandbox allowlist {sorted(list(APPROVED_P1A_TARGET_DATABASES))}"
    )
    return dsn


@pytest.fixture
def db_conn(runtime_dsn: str) -> Generator:
    """
    Yields an active database connection in an isolated transaction.
    Applies Migration 101 DDL, executes tests, and unconditionally rolls back.
    Ensures ZERO persistent mutation in the live database.
    """
    conn = psycopg2.connect(runtime_dsn)
    conn.autocommit = False

    try:
        # Apply Migration 101 DDL inside the transaction without committing
        with conn.cursor() as cur:
            ddl_sql = strip_outer_tx(MIGRATION_101_SQL.read_text(encoding="utf-8"))
            cur.execute(ddl_sql)
        yield conn
    finally:
        # Guarantee 100% rollback
        conn.rollback()
        conn.close()


@pytest.fixture
def repo() -> WorkNodeRepository:
    return WorkNodeRepository()


@pytest.fixture
def lease_mgr() -> LeaseManager:
    return LeaseManager()


@pytest.fixture
def context_resolver() -> ContextResolver:
    return ContextResolver()


class TestP1ASchemaPreflight:
    """Validates schema compatibility and clean DDL execution."""

    def test_schema_objects_created(self, db_conn):
        """Verify that all 8 tables and 4 views exist in harness schema."""
        expected_tables = {
            "work_nodes",
            "work_relationships",
            "external_references",
            "work_external_refs",
            "work_worktrees",
            "work_leases",
            "work_context_manifests",
            "work_artifacts",
        }
        expected_views = {
            "v_work_hierarchy",
            "v_work_issue_mapping",
            "v_active_work_leases",
            "v_work_artifact_provenance",
        }

        with db_conn.cursor() as cur:
            cur.execute(
                """
                SELECT table_name FROM information_schema.tables
                WHERE table_schema = 'harness' AND table_type = 'BASE TABLE';
                """
            )
            tables = {r[0] for r in cur.fetchall()}
            assert expected_tables.issubset(tables), f"Missing tables: {expected_tables - tables}"

            cur.execute(
                """
                SELECT table_name FROM information_schema.views
                WHERE table_schema = 'harness';
                """
            )
            views = {r[0] for r in cur.fetchall()}
            assert expected_views.issubset(views), f"Missing views: {expected_views - views}"


class TestP1AWorkNodeRepository:
    """Validates Work Registry service functionality and projections."""

    def test_work_node_lifecycle_and_hierarchy(self, db_conn, repo):
        # 1. Create Root Domain
        root = repo.create_work_node(
            db_conn,
            work_id="wrk_test_dom_001",
            canonical_key="nautilus-v2:domain:governance",
            work_kind="DOMAIN",
            title="Governance Domain",
            status="ACTIVE",
        )
        assert root["work_id"] == "wrk_test_dom_001"
        assert root["status"] == "ACTIVE"

        # 2. Create Child Phase
        phase = repo.create_work_node(
            db_conn,
            work_id="wrk_test_phase_p1a",
            canonical_key="nautilus-v2:phase:p1a",
            work_kind="PHASE",
            title="Phase P1-A Database Migration",
            phase_id="P1-A",
            status="ACTIVE",
        )
        repo.add_relationship(
            db_conn,
            source_work_id="wrk_test_dom_001",
            target_work_id="wrk_test_phase_p1a",
            relation_type="PARENT_OF",
        )

        # 3. Create Child Task
        task = repo.create_work_node(
            db_conn,
            work_id="wrk_test_task_101",
            canonical_key="nautilus-v2:task:p1a_sub",
            work_kind="TASK",
            title="P1-A Schema Verification",
            phase_id="P1-A",
            task_id="task-101",
            status="IN_PROGRESS",
        )
        repo.add_relationship(
            db_conn,
            source_work_id="wrk_test_phase_p1a",
            target_work_id="wrk_test_task_101",
            relation_type="PARENT_OF",
        )

        # 4. Check Hierarchy Projection
        hierarchy = repo.get_hierarchy(db_conn, root_work_id="wrk_test_dom_001")
        assert len(hierarchy) == 3
        # Root
        assert hierarchy[0]["work_id"] == "wrk_test_dom_001"
        assert hierarchy[0]["depth"] == 1
        # Phase
        assert hierarchy[1]["work_id"] == "wrk_test_phase_p1a"
        assert hierarchy[1]["depth"] == 2
        # Task
        assert hierarchy[2]["work_id"] == "wrk_test_task_101"
        assert hierarchy[2]["depth"] == 3

        # 5. Update Status
        updated = repo.update_work_status(db_conn, "wrk_test_task_101", "COMPLETED")
        assert updated is True
        node = repo.get_work_node(db_conn, "wrk_test_task_101")
        assert node["status"] == "COMPLETED"

    def test_relationships_and_external_refs(self, db_conn, repo):
        # Create work node
        repo.create_work_node(
            db_conn,
            work_id="wrk_test_issue_node",
            canonical_key="nautilus-v2:task:issue_131",
            work_kind="TASK",
            title="Issue 131 Task",
            status="ACTIVE",
        )

        # Link to GitHub issue
        link_id = repo.link_external_issue(
            db_conn,
            work_id="wrk_test_issue_node",
            issue_key="#131",
            provider="GITHUB",
            relation_role="TRACKS",
            is_primary=True,
            title="Phase P1-A Database Schema",
        )
        assert link_id is not None

        # Verify mapping projection
        mappings = repo.get_issue_mappings(db_conn, issue_key="#131")
        assert len(mappings) == 1
        assert mappings[0]["work_id"] == "wrk_test_issue_node"
        assert mappings[0]["github_issue"] == "#131"
        assert mappings[0]["is_primary"] is True

    def test_worktree_and_artifact_provenance(self, db_conn, repo):
        # Create work node
        repo.create_work_node(
            db_conn,
            work_id="wrk_test_art_node",
            canonical_key="nautilus-v2:task:art_node",
            work_kind="TASK",
            title="Artifact Provenance Task",
            status="ACTIVE",
        )

        # Register worktree
        wt = repo.register_worktree(
            db_conn,
            worktree_id="wt_test_art_01",
            work_id="wrk_test_art_node",
            worktree_path="D:/nautilus-wt-test",
            branch_name="harness/test-art",
            base_sha="48b0385500000000000000000000000000000000",
            status="ACTIVE",
        )
        assert wt["worktree_id"] == "wt_test_art_01"

        # Register artifact with automatic UUID
        art1 = repo.register_artifact(
            db_conn,
            work_id="wrk_test_art_node",
            worktree_id="wt_test_art_01",
            relative_path="src/new_module.py",
            kind="DELIVERABLE",
            lifecycle_state="PRODUCED",
            created_by_agent="test_agent",
        )
        assert art1["artifact_id"] is not None
        assert art1["lifecycle_state"] == "PRODUCED"
        assert art1["state"] == "PRODUCED"  # Synchronized via trigger

        # Register artifact with explicit artifact_id
        art2 = repo.register_artifact(
            db_conn,
            artifact_id="art_custom_id_002",
            work_id="wrk_test_art_node",
            worktree_id="wt_test_art_01",
            relative_path="sql/schema.sql",
            sha256="1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            kind="DELIVERABLE",
            lifecycle_state="COMMITTED",
        )
        assert art2["artifact_id"] == "art_custom_id_002"

        # Update artifact state
        repo.update_artifact_state(db_conn, "art_custom_id_002", "VERIFIED")

        # Query provenance view
        prov = repo.get_artifact_provenance(db_conn, work_id="wrk_test_art_node")
        assert len(prov) == 2
        paths = {p["relative_path"]: p for p in prov}
        assert "sql/schema.sql" in paths
        assert paths["sql/schema.sql"]["lifecycle_state"] == "VERIFIED"
        assert paths["sql/schema.sql"]["state"] == "VERIFIED"


class TestP1ALeaseManagerIntegration:
    """Validates LeaseManager integration against PostgreSQL database."""

    def test_lease_acquisition_and_concurrency_conflict(self, db_conn, repo, lease_mgr):
        # Create work node & worktree
        repo.create_work_node(
            db_conn,
            work_id="wrk_test_lease_01",
            canonical_key="nautilus-v2:task:lease_01",
            work_kind="TASK",
            title="Lease Test Task",
            status="ACTIVE",
        )
        repo.register_worktree(
            db_conn,
            worktree_id="wt_test_lease_01",
            work_id="wrk_test_lease_01",
            worktree_path="D:/nautilus-wt-lease-1",
            branch_name="harness/test-lease-1",
            base_sha="48b0385500000000000000000000000000000000",
            status="ACTIVE",
        )

        # 1. Acquire lease
        lease = lease_mgr.acquire(
            db_conn,
            work_id="wrk_test_lease_01",
            worktree_id="wt_test_lease_01",
            agent_id="agent_alpha",
            session_id="sess_001",
            duration_seconds=300,
            generation=1,
            lease_owner="SYSTEM",
        )
        assert lease["lease_id"] is not None
        assert lease["status"] == "ACQUIRED"
        assert lease["lease_owner"] == "SYSTEM"

        # 2. Concurrency Conflict: Attempt to acquire another lease on same work_id
        with pytest.raises(LeaseExpiredOrStaleError) as exc_info:
            lease_mgr.acquire(
                db_conn,
                work_id="wrk_test_lease_01",
                worktree_id="wt_test_lease_01",
                agent_id="agent_beta",
                session_id="sess_002",
            )
        assert exc_info.value.code == "LEASE_CONCURRENCY_CONFLICT"

        # 3. Heartbeat Renewal
        renewed = lease_mgr.heartbeat(
            db_conn,
            lease_id=lease["lease_id"],
            expected_generation=1,
            extend_seconds=600,
        )
        assert renewed["status"] == "RENEWED"
        assert renewed["generation"] == 1

        # 4. Heartbeat Generation Mismatch Fail-Closed
        with pytest.raises(LeaseExpiredOrStaleError) as exc_info:
            lease_mgr.heartbeat(
                db_conn,
                lease_id=lease["lease_id"],
                expected_generation=999,
            )
        assert exc_info.value.code == "LEASE_EXPIRED_OR_STALE"

        # 5. Validation Check
        assert lease_mgr.validate(db_conn, lease["lease_id"], expected_generation=1) is True

        # 6. Check Active Leases View
        active_leases = repo.get_active_leases(db_conn, work_id="wrk_test_lease_01")
        assert len(active_leases) == 1
        assert active_leases[0]["lease_id"] == lease["lease_id"]
        assert active_leases[0]["lease_status"] == "RENEWED"

        # 7. Release Lease
        released = lease_mgr.release(db_conn, lease["lease_id"], expected_generation=1)
        assert released is True

        # After release, it is no longer in active leases view
        active_after = repo.get_active_leases(db_conn, work_id="wrk_test_lease_01")
        assert len(active_after) == 0


class TestP1AContextManifestPersistence:
    """Validates Context Manifest persistence, RFC 8785 canonical verification, and tampering detection."""

    def test_context_manifest_db_roundtrip_and_tamper_detection(self, db_conn, repo, context_resolver):
        # Setup work node
        repo.create_work_node(
            db_conn,
            work_id="wrk_test_manifest_01",
            canonical_key="nautilus-v2:task:manifest_01",
            work_kind="TASK",
            title="Manifest Test Task",
            status="ACTIVE",
        )

        with open(EXAMPLE_MANIFEST_PATH, "r", encoding="utf-8") as f:
            manifest_data = yaml.safe_load(f)

        manifest_data["work_id"] = "wrk_test_manifest_01"
        manifest_data["generation"] = 1
        sealed = ContextResolver.seal_manifest(manifest_data)

        # 1. Persist to DB
        manifest_id = context_resolver.persist_manifest(db_conn, sealed)
        assert manifest_id is not None

        # 2. Load from DB & Verify RFC 8785
        loaded = context_resolver.load_from_db(db_conn, work_id="wrk_test_manifest_01", generation=1)
        assert loaded.work_id == "wrk_test_manifest_01"
        assert loaded.generation == 1
        assert loaded.integrity["manifest_sha256"] == sealed["integrity"]["manifest_sha256"]

        # 3. Tamper Detection: Tamper with DB JSON content without updating hash
        with db_conn.cursor() as cur:
            cur.execute(
                """
                UPDATE harness.work_context_manifests
                SET manifest_content = jsonb_set(manifest_content, '{scope,allowed_paths}', '["tampered/path/**"]'::jsonb)
                WHERE work_id = 'wrk_test_manifest_01' AND generation = 1;
                """
            )

        with pytest.raises(ManifestIntegrityCompromisedError):
            context_resolver.load_from_db(db_conn, work_id="wrk_test_manifest_01", generation=1)


class TestP1ARollbackCleanliness:
    """Validates that running rollback cleans up 100% of objects."""

    def test_rollback_script_cleans_all_objects(self, runtime_dsn):
        conn = psycopg2.connect(runtime_dsn)
        conn.autocommit = False

        try:
            # 1. Apply DDL
            with conn.cursor() as cur:
                cur.execute(strip_outer_tx(MIGRATION_101_SQL.read_text(encoding="utf-8")))

            # 2. Apply Rollback DDL
            with conn.cursor() as cur:
                cur.execute(strip_outer_tx(ROLLBACK_101_SQL.read_text(encoding="utf-8")))

            # 3. Verify no remaining objects in harness schema
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT table_name FROM information_schema.tables
                    WHERE table_schema = 'harness'
                      AND table_name IN (
                        'work_nodes', 'work_relationships', 'external_references',
                        'work_external_refs', 'work_worktrees', 'work_leases',
                        'work_context_manifests', 'work_artifacts'
                      );
                    """
                )
                remaining_tables = cur.fetchall()
                assert len(remaining_tables) == 0, f"Remaining tables: {remaining_tables}"

                cur.execute(
                    """
                    SELECT table_name FROM information_schema.views
                    WHERE table_schema = 'harness'
                      AND table_name IN (
                        'v_work_hierarchy', 'v_work_issue_mapping',
                        'v_active_work_leases', 'v_work_artifact_provenance'
                      );
                    """
                )
                remaining_views = cur.fetchall()
                assert len(remaining_views) == 0, f"Remaining views: {remaining_views}"
        finally:
            conn.rollback()
            conn.close()
