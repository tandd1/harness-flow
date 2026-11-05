import time
import uuid
import pytest
import sqlite3
import subprocess
import psycopg2
from pathlib import Path

from nautilus_harness_runtime.application.identity_reconciliation_service import IdentityReconciliationService
from nautilus_harness_runtime.errors import (
    TaskAliasCycleError,
    ManyToOneConflictError,
    StaleAliasError,
    OrphanEvidenceError,
    QuarantinedTaskCanonicalVetoError,
    ImmutableEvidenceHashMismatchError,
)

ROOT = Path(__file__).resolve().parents[3]
MIGRATION_V38_PATH = ROOT / "sql" / "migrations" / "v38_task_identity_aliases.sql"


@pytest.fixture(scope="module")
def disposable_pg_container():
    """
    Spins up a unique disposable PostgreSQL Docker container on a random port.
    Guarantees clean tear down after test execution. Never touches live databases.
    """
    container_name = f"nhr_p7_test_pg_{uuid.uuid4().hex[:8]}"
    cmd = [
        "docker", "run", "--name", container_name, "-d", "--rm",
        "-p", "0:5432",
        "-e", "POSTGRES_PASSWORD=postgres",
        "-e", "POSTGRES_DB=os_services_v2_clean",
        "postgres:15-alpine"
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        pytest.skip(f"Docker postgres container creation failed: {res.stderr}")

    # Inspect assigned host port
    insp = subprocess.run(["docker", "port", container_name, "5432"], capture_output=True, text=True)
    lines = [l.strip() for l in insp.stdout.strip().splitlines() if l.strip()]
    port = lines[0].split(":")[-1]
    dsn = f"postgresql://postgres:postgres@127.0.0.1:{port}/os_services_v2_clean"

    # Wait for PostgreSQL readiness
    ready = False
    for _ in range(120):
        try:
            conn = psycopg2.connect(dsn)
            conn.close()
            ready = True
            break
        except Exception:
            time.sleep(0.5)

    if not ready:
        subprocess.run(["docker", "stop", container_name], capture_output=True)
        pytest.fail("Disposable PostgreSQL container failed to become ready.")

    yield dsn

    # Cleanup container in finally block
    subprocess.run(["docker", "stop", container_name], capture_output=True)


@pytest.fixture
def disposable_db_conn(disposable_pg_container):
    """
    Provides a clean disposable PostgreSQL database connection with harness schema initialized.
    """
    conn = psycopg2.connect(disposable_pg_container)
    conn.autocommit = True
    with conn.cursor() as cur:
        cur.execute("CREATE SCHEMA IF NOT EXISTS harness;")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS harness.tasks (
                task_id VARCHAR(191) PRIMARY KEY,
                state VARCHAR(64) NOT NULL,
                state_version INT NOT NULL DEFAULT 1,
                contract_hash VARCHAR(128) NOT NULL DEFAULT '',
                plan_hash VARCHAR(128) NOT NULL DEFAULT '',
                command_generation INT NOT NULL DEFAULT 1,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS harness.task_lifecycle_events (
                event_id BIGSERIAL PRIMARY KEY,
                task_id VARCHAR(191) NOT NULL REFERENCES harness.tasks(task_id) ON DELETE CASCADE,
                command VARCHAR(64) NOT NULL,
                source_state VARCHAR(64) NOT NULL,
                target_state VARCHAR(64) NOT NULL,
                idempotency_key VARCHAR(191) NOT NULL,
                payload_hash VARCHAR(128) NOT NULL,
                command_generation INT NOT NULL DEFAULT 1,
                result_code INT NOT NULL DEFAULT 0,
                result_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
                state_version_before INT NOT NULL DEFAULT 0,
                state_version_after INT NOT NULL DEFAULT 1,
                completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS harness.outbox (
                outbox_id BIGSERIAL PRIMARY KEY,
                task_id VARCHAR(191) NOT NULL,
                event_type VARCHAR(128) NOT NULL,
                payload JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
        """)

    conn.autocommit = False
    yield conn

    # Clean tables after each test
    conn.rollback()
    conn.autocommit = True
    with conn.cursor() as cur:
        cur.execute("DROP TABLE IF EXISTS harness.task_identity_aliases CASCADE;")
        cur.execute("TRUNCATE harness.outbox, harness.task_lifecycle_events, harness.tasks CASCADE;")
    conn.close()


def test_nhr_p7_schema_migration(disposable_db_conn):
    """Verify v38_task_identity_aliases.sql applies cleanly on disposable PostgreSQL."""
    assert MIGRATION_V38_PATH.exists()
    sql_script = MIGRATION_V38_PATH.read_text(encoding="utf-8")

    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute(sql_script)

        with disposable_db_conn.cursor() as cur:
            cur.execute("""
                SELECT column_name, data_type 
                FROM information_schema.columns 
                WHERE table_schema = 'harness' AND table_name = 'task_identity_aliases';
            """)
            cols = {row[0]: row[1] for row in cur.fetchall()}
            assert "alias_id" in cols
            assert "alias_task_id" in cols
            assert "canonical_task_id" in cols
            assert "alias_type" in cols


def test_nhr_p7_dry_run_inventory(disposable_db_conn):
    """Test dry_run_inventory scan on disposable DB with seeded task variants."""
    svc = IdentityReconciliationService(ROOT)

    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES ('nva-2c-canonical-1', 'COMPLETED');")
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES ('story-auto-20260717-nva-2c---native-data,-history-', 'COMPLETED');")
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES ('issue-issue-invalid-1', 'CLOSED_WITH_EVIDENCE');")

    inv = svc.dry_run_inventory(disposable_db_conn)
    assert inv["total_tasks"] == 3
    assert inv["quarantined_ids_count"] == 1
    assert "issue-issue-invalid-1" in inv["quarantined_ids"]


def test_nhr_p7_successful_alias_reconciliation(disposable_db_conn):
    """Test successful identity reconciliation for valid task aliases."""
    svc = IdentityReconciliationService(ROOT)

    canonical_id = "nva-2c-native-data-history-b738d9"
    alias_id = "story-auto-20260717-nva-2c---native-data,-history-"

    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES (%s, 'COMPLETED');", (canonical_id,))

    proposed = [{
        "alias_task_id": alias_id,
        "canonical_task_id": canonical_id,
        "alias_type": "TRUNCATED",
        "provenance": "MANUAL_RECONCILIATION"
    }]

    res = svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=proposed, dry_run=False)
    assert res["reconciliation_status"] == "SUCCESS"
    assert res["aliases_inserted"] == 1

    # Verify PostgreSQL row inserted
    with disposable_db_conn.cursor() as cur:
        cur.execute("SELECT alias_task_id, canonical_task_id FROM harness.task_identity_aliases;")
        rows = cur.fetchall()
        assert len(rows) == 1
        assert rows[0] == (alias_id, canonical_id)


def test_nhr_p7_quarantined_task_canonical_veto(disposable_db_conn):
    """Failure-injection: Quarantined task cannot become canonical target."""
    svc = IdentityReconciliationService(ROOT)

    proposed = [{
        "alias_task_id": "valid-alias-1",
        "canonical_task_id": "issue-issue-quarantined-invalid-task",
        "alias_type": "DEPRECATED_ALIAS"
    }]

    with pytest.raises(QuarantinedTaskCanonicalVetoError) as exc_info:
        svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=proposed, dry_run=False)
    assert "QUARANTINED_TASK_CANONICAL_VETO" in str(exc_info.value)


def test_nhr_p7_alias_cycle_veto(disposable_db_conn):
    """Failure-injection: Alias graph cycle (A -> B -> A) raises TaskAliasCycleError."""
    svc = IdentityReconciliationService(ROOT)

    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES ('task-node-a', 'COMPLETED');")
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES ('task-node-b', 'COMPLETED');")

    proposed = [
        {"alias_task_id": "task-node-a", "canonical_task_id": "task-node-b", "alias_type": "DEPRECATED_ALIAS"},
        {"alias_task_id": "task-node-b", "canonical_task_id": "task-node-a", "alias_type": "DEPRECATED_ALIAS"}
    ]

    with pytest.raises(TaskAliasCycleError) as exc_info:
        svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=proposed, dry_run=False)
    assert "TASK_ALIAS_CYCLE" in str(exc_info.value)


def test_nhr_p7_stale_alias_veto(disposable_db_conn):
    """Failure-injection: Alias pointing to non-existent canonical task raises StaleAliasError."""
    svc = IdentityReconciliationService(ROOT)

    proposed = [{
        "alias_task_id": "orphaned-alias-1",
        "canonical_task_id": "non-existent-canonical-task-999",
        "alias_type": "DEPRECATED_ALIAS"
    }]

    with pytest.raises(StaleAliasError) as exc_info:
        svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=proposed, dry_run=False)
    assert "STALE_ALIAS" in str(exc_info.value)


def test_nhr_p7_orphan_evidence_veto(disposable_db_conn):
    """Failure-injection: Lifecycle event referencing unmapped task raises OrphanEvidenceError."""
    svc = IdentityReconciliationService(ROOT)

    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES ('valid-task-1', 'COMPLETED');")

    # Insert event for non-existent unmapped task (bypass FK constraint temporarily for test)
    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute("ALTER TABLE harness.task_lifecycle_events DROP CONSTRAINT task_lifecycle_events_task_id_fkey;")
            cur.execute("INSERT INTO harness.task_lifecycle_events (task_id, command, source_state, target_state, idempotency_key, payload_hash) VALUES ('orphan-task-x', 'prepare', 'BOOTSTRAPPED', 'PREPARED', 'idem1', 'MOCK_HASH');")

    with pytest.raises(OrphanEvidenceError) as exc_info:
        svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=[], dry_run=False)
    assert "ORPHAN_EVIDENCE" in str(exc_info.value)


def test_nhr_p7_immutable_evidence_hash_mismatch_veto(disposable_db_conn):
    """Failure-injection: Mismatched payload_hash raises ImmutableEvidenceHashMismatchError."""
    svc = IdentityReconciliationService(ROOT)

    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES ('task-hash-check', 'COMPLETED');")
            cur.execute("""
                INSERT INTO harness.task_lifecycle_events 
                    (task_id, command, source_state, target_state, idempotency_key, payload_hash, result_payload) 
                VALUES 
                    ('task-hash-check', 'prepare', 'BOOTSTRAPPED', 'PREPARED', 'idem2', 'WRONG_PAYLOAD_HASH', '{"data": 123}'::jsonb);
            """)

    with pytest.raises(ImmutableEvidenceHashMismatchError) as exc_info:
        svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=[], dry_run=False)
    assert "IMMUTABLE_EVIDENCE_HASH_MISMATCH" in str(exc_info.value)


def test_nhr_p7_many_to_one_conflict_veto(disposable_db_conn):
    """Failure-injection: Alias tasks with conflicting states (COMPLETED vs EXECUTION_FAILED) raise ManyToOneConflictError."""
    svc = IdentityReconciliationService(ROOT)

    canonical_id = "target-canonical-1"
    alias_a = "alias-task-a"
    alias_b = "alias-task-b"

    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES (%s, 'COMPLETED');", (canonical_id,))
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES (%s, 'COMPLETED');", (alias_a,))
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES (%s, 'EXECUTION_FAILED');", (alias_b,))

    proposed = [
        {"alias_task_id": alias_a, "canonical_task_id": canonical_id, "alias_type": "DEPRECATED_ALIAS"},
        {"alias_task_id": alias_b, "canonical_task_id": canonical_id, "alias_type": "DEPRECATED_ALIAS"}
    ]

    with pytest.raises(ManyToOneConflictError) as exc_info:
        svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=proposed, dry_run=False)
    assert "MANY_TO_ONE_CONFLICT" in str(exc_info.value)


def test_nhr_p7_crash_mid_migration_rollback(disposable_db_conn):
    """Failure-injection: Exception mid-reconciliation triggers transaction rollback."""
    svc = IdentityReconciliationService(ROOT)

    # Pre-apply schema so table exists before test transaction
    sql_script = MIGRATION_V38_PATH.read_text(encoding="utf-8")
    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute(sql_script)

    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES ('canonical-crash-test', 'COMPLETED');")

    proposed = [
        {"alias_task_id": "valid-alias-crash", "canonical_task_id": "canonical-crash-test", "alias_type": "DEPRECATED_ALIAS"},
        {"alias_task_id": "stale-alias-crash", "canonical_task_id": "non-existent-task-crash", "alias_type": "DEPRECATED_ALIAS"}
    ]

    with pytest.raises(StaleAliasError):
        svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=proposed, dry_run=False)

    # Verify no rows were committed to task_identity_aliases
    with disposable_db_conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM harness.task_identity_aliases;")
        count = cur.fetchone()[0]
        assert count == 0


def test_nhr_p7_rerun_idempotency(disposable_db_conn):
    """Verify executing identity reconciliation twice is idempotent."""
    svc = IdentityReconciliationService(ROOT)

    canonical_id = "canonical-idempotent-1"
    alias_id = "alias-idempotent-1"

    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES (%s, 'COMPLETED');", (canonical_id,))

    proposed = [{
        "alias_task_id": alias_id,
        "canonical_task_id": canonical_id,
        "alias_type": "TRUNCATED"
    }]

    # Run 1
    r1 = svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=proposed, dry_run=False)
    assert r1["reconciliation_status"] == "SUCCESS"

    # Run 2
    r2 = svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=proposed, dry_run=False)
    assert r2["reconciliation_status"] == "SUCCESS"

    with disposable_db_conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM harness.task_identity_aliases;")
        count = cur.fetchone()[0]
        assert count == 1


def test_nhr_p7_nva2f_mandatory_fixture_reconciliation(disposable_db_conn):
    """Verify historical NVA-2F fixture task IDs reconcile cleanly."""
    svc = IdentityReconciliationService(ROOT)

    canonical_nva2f = "nva-2f-native-cache-portfolio-risk-b738d9"
    truncated_nva2f = "story-auto-20260719-nva-2f---native-cache,-portfol"

    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES (%s, 'CLOSED_WITH_EVIDENCE');", (canonical_nva2f,))

    proposed = [{
        "alias_task_id": truncated_nva2f,
        "canonical_task_id": canonical_nva2f,
        "alias_type": "TRUNCATED",
        "provenance": "NVA2F_MANDATORY_FIXTURE"
    }]

    res = svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=proposed, dry_run=False)
    assert res["reconciliation_status"] == "SUCCESS"


def test_nhr_p7_canonical_sqlite_projection_rebuild(disposable_db_conn, tmp_path):
    """Verify rebuilding canonical SQLite projection from PostgreSQL SOT into a temporary SQLite file."""
    svc = IdentityReconciliationService(ROOT)

    canonical_id = "nva-proj-canonical-1"
    alias_id = "nva-proj-alias-1"

    with disposable_db_conn:
        with disposable_db_conn.cursor() as cur:
            cur.execute("INSERT INTO harness.tasks (task_id, state) VALUES (%s, 'COMPLETED');", (canonical_id,))
            cur.execute("""
                INSERT INTO harness.task_lifecycle_events 
                    (task_id, command, source_state, target_state, idempotency_key, payload_hash) 
                VALUES 
                    (%s, 'complete', 'CLOSED_WITH_EVIDENCE', 'COMPLETED', 'idem-proj-1', 'MOCK_HASH');
            """, (canonical_id,))

    proposed = [{
        "alias_task_id": alias_id,
        "canonical_task_id": canonical_id,
        "alias_type": "TRUNCATED"
    }]
    svc.reconcile_task_identities(disposable_db_conn, proposed_aliases=proposed, dry_run=False)

    temp_sqlite_file = tmp_path / "temp_harness_projection.db"
    res = svc.rebuild_sqlite_projection(disposable_db_conn, temp_sqlite_file)

    assert res["projection_rebuild_status"] == "SUCCESS"
    assert temp_sqlite_file.exists()

    # Query temporary SQLite file to confirm data integrity
    sq_conn = sqlite3.connect(str(temp_sqlite_file))
    try:
        cur = sq_conn.cursor()
        cur.execute("SELECT task_id, state FROM tasks;")
        tasks = cur.fetchall()
        assert len(tasks) == 1
        assert tasks[0] == (canonical_id, "COMPLETED")

        cur.execute("SELECT alias_task_id, canonical_task_id FROM task_identity_aliases;")
        aliases = cur.fetchall()
        assert len(aliases) == 1
        assert aliases[0] == (alias_id, canonical_id)
    finally:
        sq_conn.close()
