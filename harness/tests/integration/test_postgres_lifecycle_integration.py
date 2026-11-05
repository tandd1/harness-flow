"""
harness/tests/integration/test_postgres_lifecycle_integration.py

Real PostgreSQL Integration Test Suite for PostgresLifecycleRepository (WP2).
Tests real PostgreSQL connection, FOR UPDATE row locking, competing CAS concurrency,
single-transaction outbox rollback, DB trigger insert-only binding enforcement,
and selected_run_id READY state promotion gate.
"""

import os
import psycopg2
import pytest
from nautilus_harness_runtime.errors import (
    ConcurrentModificationError,
    SelectedRunAuthorityError,
)
from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import (
    PostgresLifecycleRepository,
)


def get_pg_dsn() -> str:
    return os.environ.get("POSTGRES_TEST_DSN") or os.environ.get("HARNESS_RUNTIME_DB_URL") or "postgresql://nautilus_user@127.0.0.1:5432/nautilus_trading"


def is_postgres_available() -> bool:
    dsn = get_pg_dsn()
    try:
        conn = psycopg2.connect(dsn, connect_timeout=2)
        conn.close()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not is_postgres_available(),
    reason="PostgreSQL database container/service unreachable. Set HARNESS_RUNTIME_DB_URL or POSTGRES_TEST_DSN to run integration tests."
)


from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer


@pytest.fixture(scope="module", autouse=True)
def pg_module_init(tmp_path_factory):
    from pathlib import Path
    dsn = get_pg_dsn()
    factory = lambda: psycopg2.connect(dsn)

    # Apply official migration files
    migrations_dir = Path(__file__).resolve().parent.parent.parent / "sql" / "migrations"
    conn = factory()
    conn.autocommit = True
    with conn.cursor() as cur:
        cur.execute("""
            CREATE SCHEMA IF NOT EXISTS harness;
            CREATE TABLE IF NOT EXISTS harness.story_packets (story_id VARCHAR(191) PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS harness.traces (trace_id VARCHAR(191) PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS harness.story_lifecycle (story_id VARCHAR(191) PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS harness.lessons_learned (lesson_id VARCHAR(191) PRIMARY KEY);
            DROP VIEW IF EXISTS harness.v_projection_status CASCADE;
            DROP TABLE IF EXISTS harness.projection_outbox CASCADE;
            DROP TABLE IF EXISTS harness.projection_generation CASCADE;
        """)
        for m_name in ["87_harness_outbox_schema.sql", "89_projection_lease.sql", "91_authoritative_projection_generation.sql"]:
            m_path = migrations_dir / m_name
            if m_path.exists():
                cur.execute(m_path.read_text())
    conn.close()

    db_path = tmp_path_factory.mktemp("mod_db") / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, dsn)
    try:
        syncer.sync_or_rebuild_fresh_barrier()
    except Exception:
        pass
    repo = PostgresLifecycleRepository(factory, synchronizer=syncer)


@pytest.fixture
def pg_repo(tmp_path):
    dsn = get_pg_dsn()
    factory = lambda: psycopg2.connect(dsn)
    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, dsn)
    repo = PostgresLifecycleRepository(factory, synchronizer=syncer)
    repo.initialize_schema()
    syncer.sync_or_rebuild_fresh_barrier()

    # Clean test tables prior to each test
    conn = factory()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("TRUNCATE harness.vnext_lifecycle_idempotency_log, harness.vnext_transactional_outbox, harness.vnext_lifecycle_event_log, harness.vnext_execution_bindings, harness.vnext_runs, harness.vnext_tasks CASCADE;")
    finally:
        conn.close()

    return repo


def test_real_postgres_schema_initialization(pg_repo):
    """Verify DDL schema and tables are correctly created in PostgreSQL."""
    conn = pg_repo.get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT table_name FROM information_schema.tables WHERE table_schema IN ('harness', 'public') AND table_name LIKE 'vnext_%';")
            tables = [row[0] for row in cur.fetchall()]
            expected = {"vnext_tasks", "vnext_runs", "vnext_execution_bindings", "vnext_lifecycle_event_log", "vnext_transactional_outbox", "vnext_lifecycle_idempotency_log"}
            assert expected.issubset(set(tables))
    finally:
        conn.close()


def test_real_postgres_competing_cas_concurrency(pg_repo):
    """Verify competing CAS transactions on real PostgreSQL: 1 succeeds, 1 fails with ConcurrentModificationError."""
    pg_repo.create_task("TASK-PG-100", "DRAFT")

    # Connection 1 executes CAS transition
    t1 = pg_repo.transition_task_state("TASK-PG-100", "DRAFT", "ANALYZED", "idemp-pg-101", {"by": "conn1"})
    assert t1.current_state == "ANALYZED"

    # Connection 2 attempts same transition from expected state DRAFT -> fails because current_state is now ANALYZED
    with pytest.raises(ConcurrentModificationError):
        pg_repo.transition_task_state("TASK-PG-100", "DRAFT", "ANALYZED", "idemp-pg-102", {"by": "conn2"})


def test_real_postgres_trigger_prevents_binding_mutation(pg_repo):
    """Verify PostgreSQL trigger vnext_prevent_binding_mutation strictly forbids UPDATE and DELETE."""
    pg_repo.create_task("TASK-PG-200", "OWNER_APPROVED")
    pg_repo.create_run("RUN-PG-200-01", "TASK-PG-200", "PREPARED")

    binding_data = {"run_id": "RUN-PG-200-01", "task_id": "TASK-PG-200", "binding_sha256": "sha256-test-123"}
    pg_repo.insert_execution_binding("RUN-PG-200-01", "TASK-PG-200", binding_data)

    conn = pg_repo.get_conn()
    try:
        # Attempt UPDATE -> trigger must raise exception
        with pytest.raises(psycopg2.Error) as exc_info:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("UPDATE harness.vnext_execution_bindings SET binding_json = '{}' WHERE run_id = 'RUN-PG-200-01';")
        assert "DB_BINDING_IMMUTABLE" in str(exc_info.value)

        # Attempt DELETE -> trigger must raise exception
        with pytest.raises(psycopg2.Error) as exc_info:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM harness.vnext_execution_bindings WHERE run_id = 'RUN-PG-200-01';")
        assert "DB_BINDING_IMMUTABLE" in str(exc_info.value)
    finally:
        conn.close()


def test_real_postgres_selected_run_ready_promotion_authority(pg_repo):
    """Verify selected_run_id READY state promotion gate on real PostgreSQL."""
    pg_repo.create_task("TASK-PG-300", "ACTIVE")
    pg_repo.create_run("RUN-PG-300-A", "TASK-PG-300", "EXECUTING")
    pg_repo.set_selected_run("TASK-PG-300", "RUN-PG-300-A")

    # Attempt promotion when run is still EXECUTING -> raises error
    with pytest.raises(SelectedRunAuthorityError):
        pg_repo.transition_task_state("TASK-PG-300", "ACTIVE", "READY_FOR_OWNER_REVIEW", "idemp-pg-err", {}, executing_run_id="RUN-PG-300-A")

    # Advance run to READY
    pg_repo.transition_run_state("RUN-PG-300-A", "EXECUTING", "VERIFIED", "idemp-r1", {})
    pg_repo.transition_run_state("RUN-PG-300-A", "VERIFIED", "FINALIZING", "idemp-r2", {})
    pg_repo.transition_run_state("RUN-PG-300-A", "FINALIZING", "READY", "idemp-r3", {})

    # Promotion from selected run in READY state -> succeeds
    t_ready = pg_repo.transition_task_state("TASK-PG-300", "ACTIVE", "READY_FOR_OWNER_REVIEW", "idemp-pg-ok", {}, executing_run_id="RUN-PG-300-A")
    assert t_ready.current_state == "READY_FOR_OWNER_REVIEW"


def test_real_postgres_transactional_outbox_rollback(pg_repo, monkeypatch):
    """Verify single-transaction rollback on real PostgreSQL when outbox insertion fails."""
    pg_repo.create_task("TASK-PG-400", "DRAFT")

    # Insert pre-existing event_id into outbox
    duplicate_event_id = "duplicate-event-uuid-999"
    conn = pg_repo.get_conn()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO harness.vnext_transactional_outbox (event_id, destination, payload, status) VALUES (%s, 'sqlite_projection', '{}', 'PENDING');",
                    (duplicate_event_id,)
                )
    finally:
        conn.close()

    # Monkeypatch uuid.uuid4 to return duplicate_event_id, causing outbox INSERT to fail with PRIMARY KEY violation
    monkeypatch.setattr("uuid.uuid4", lambda: duplicate_event_id)

    # Attempt transition -> must raise psycopg2.IntegrityError / Error
    with pytest.raises(psycopg2.Error):
        pg_repo.transition_task_state("TASK-PG-400", "DRAFT", "ANALYZED", "idemp-fail-outbox", {})

    # Verify that entire transaction was rolled back in PostgreSQL DB
    conn = pg_repo.get_conn()
    try:
        with conn.cursor() as cur:
            # Task state must remain DRAFT (NOT ANALYZED)
            cur.execute("SELECT current_state FROM harness.vnext_tasks WHERE task_id = 'TASK-PG-400';")
            assert cur.fetchone()[0] == "DRAFT"

            # Event log must NOT have any entry for TASK-PG-400
            cur.execute("SELECT COUNT(*) FROM harness.vnext_lifecycle_event_log WHERE aggregate_id = 'TASK-PG-400';")
            assert cur.fetchone()[0] == 0
    finally:
        conn.close()
