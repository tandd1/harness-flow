"""
harness/tests/unit/test_sqlite_projection_recovery_barrier.py

Unit tests for Work Package 7: SQLite Projection Recovery Barrier in Nautilus Harness OS.
Verifies fail-closed freshness checks, mandatory generation ID & watermark verification,
resilient atomic rebuild and swap, row count validation, and backup restoration.
"""

import os
import sqlite3
import uuid
import pytest
from pathlib import Path
from unittest.mock import MagicMock, patch

from nautilus_harness_runtime.sqlite_projection import (
    SQLiteProjectionSynchronizer,
    ProjectionStaleError,
    ProjectionGenerationMismatchError,
    ProjectionRebuildRequiredError,
)
from nautilus_harness_runtime.application.lifecycle_command_service import LifecycleCommandService
from nautilus_harness_runtime.errors import PhaseBoundaryError


@pytest.fixture
def test_dsn():
    dsn = os.getenv("POSTGRES_TEST_DSN") or os.getenv("MIGRATION_DB_URL") or os.getenv("HARNESS_RUNTIME_DB_URL")
    if not dsn:
        pytest.skip("PostgreSQL test DSN not available")
    return dsn


@pytest.fixture(autouse=True)
def init_harness_schema_for_barrier_tests(test_dsn):
    import psycopg2
    conn = psycopg2.connect(test_dsn)
    conn.autocommit = True
    migrations_dir = Path(__file__).resolve().parent.parent.parent.parent / "sql" / "migrations"
    with conn.cursor() as cur:
        cur.execute("""
            DROP VIEW IF EXISTS harness.v_projection_status CASCADE;
            DROP TABLE IF EXISTS harness.projection_outbox CASCADE;
            DROP TYPE IF EXISTS harness.projection_outbox CASCADE;
            DROP SEQUENCE IF EXISTS harness.projection_outbox_event_id_seq CASCADE;
            DROP TABLE IF EXISTS harness.projection_generation CASCADE;
            CREATE SCHEMA IF NOT EXISTS harness;

            CREATE TABLE IF NOT EXISTS harness.story_packets (
                story_id VARCHAR(191) PRIMARY KEY,
                title TEXT,
                project VARCHAR(64) DEFAULT 'nautilus-v2',
                github_issue VARCHAR(64) DEFAULT 'N/A',
                risk_lane VARCHAR(32) DEFAULT 'normal',
                status VARCHAR(64) DEFAULT 'open',
                objective TEXT,
                obsidian_path TEXT,
                created_at TIMESTAMPTZ DEFAULT NOW(),
                updated_at TIMESTAMPTZ DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS harness.traces (
                trace_id VARCHAR(191) PRIMARY KEY,
                story_id VARCHAR(191),
                agent VARCHAR(64),
                summary TEXT,
                outcome VARCHAR(32),
                risk_lane VARCHAR(32),
                created_at TIMESTAMPTZ DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS harness.architecture_decisions (
                decision_id VARCHAR(191) PRIMARY KEY,
                title TEXT,
                status VARCHAR(32)
            );

            CREATE TABLE IF NOT EXISTS harness.story_lifecycle (
                story_id VARCHAR(191) PRIMARY KEY,
                state VARCHAR(64) NOT NULL,
                updated_at TIMESTAMPTZ DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS harness.lessons_learned (
                lesson_id VARCHAR(191) PRIMARY KEY
            );

            CREATE TABLE IF NOT EXISTS harness.capabilities (
                name VARCHAR(191) PRIMARY KEY
            );

            CREATE TABLE IF NOT EXISTS harness.context_snapshots (
                snapshot_id VARCHAR(191) PRIMARY KEY
            );
        """)

        # Execute official migrations exclusively
        for m_name in ["87_harness_outbox_schema.sql", "89_projection_lease.sql", "91_authoritative_projection_generation.sql"]:
            m_path = migrations_dir / m_name
            if m_path.exists():
                cur.execute(m_path.read_text())
        cur.execute("GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA harness TO postgres, nautilus_migration_user, harness_runtime_user;")
        cur.execute("GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA harness TO postgres, nautilus_migration_user, harness_runtime_user;")
    conn.close()


def test_strict_freshness_check_rejects_missing_or_mismatched_checkpoint(tmp_path, test_dsn):
    """Verify that an uninitialized or pending_reconciliation projection checkpoint is strictly rejected as not fresh."""
    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, test_dsn)

    # Set pending_reconciliation = 1 -> fresh=False
    conn = syncer._get_sqlite_conn()
    conn.execute("UPDATE projection_checkpoint SET pending_reconciliation = 1 WHERE projection_name = 'harness_sqlite';")
    conn.commit()
    conn.close()

    status = syncer.check_projection_freshness()
    assert status["fresh"] is False
    assert len(status["issues"]) > 0

    with pytest.raises((ProjectionRebuildRequiredError, ProjectionStaleError, ProjectionGenerationMismatchError)):
        syncer.require_fresh_barrier()


def test_freshness_check_rejects_stale_watermark_and_generation_mismatch(tmp_path, test_dsn):
    """Verify that watermarks behind high-water or generation mismatches are flagged as stale."""
    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, test_dsn)

    # Initialize schema with stale watermark 0 and mismatched generation
    conn = syncer._get_sqlite_conn()
    syncer._ensure_sqlite_schema(conn)
    conn.execute(
        "UPDATE projection_checkpoint SET last_contiguous_event_id = 0, "
        "projection_schema_version = '1.0', generation_id = 'INVALID_GEN' "
        "WHERE projection_name = 'harness_sqlite'"
    )
    conn.commit()
    conn.close()

    with patch.object(syncer, '_query_pg_status', return_value={"high_water_event_id": 0, "projection_schema_version": "1.0", "generation_id": "gen-canonical"}):
        status = syncer.check_projection_freshness()
        assert status["fresh"] is False
        assert any("GENERATION" in issue or "STALE" in issue for issue in status["issues"])

        with pytest.raises((ProjectionStaleError, ProjectionGenerationMismatchError)):
            syncer.require_fresh_barrier()


def test_sync_or_rebuild_fresh_barrier_recovers_stale_projection(tmp_path, test_dsn):
    """Verify that sync_or_rebuild_fresh_barrier auto-rebuilds and establishes a fresh state."""
    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, test_dsn)

    barrier = syncer.sync_or_rebuild_fresh_barrier()
    assert barrier["current_watermark"] >= 0
    assert "barrier_token" in barrier

    # Verify freshness status after recovery
    status = syncer.check_projection_freshness()
    assert status["fresh"] is True
    assert len(status["issues"]) == 0


def test_fail_closed_lifecycle_transition_barrier(tmp_path, test_dsn, monkeypatch):
    """Verify that LifecycleCommandService enforces fail-closed projection barrier before DB mutation."""
    monkeypatch.setenv("HARNESS_RUNTIME_DB_URL", test_dsn)
    
    service = LifecycleCommandService(tmp_path)
    
    # Remove harness.db to force projection barrier failure
    db_path = tmp_path / "harness.db"
    if db_path.exists():
        db_path.unlink()

    # Artificially point DSN to invalid database to simulate barrier failure
    monkeypatch.setenv("HARNESS_RUNTIME_DB_URL", "postgresql://invalid_user:bad_pass@127.0.0.1:5432/non_existent_db")
    
    with pytest.raises(PhaseBoundaryError) as exc_info:
        service.transition_task("TASK-WP7-TEST", "PREPARED")
    assert "PROJECTION" in str(exc_info.value)


def test_query_failure_fails_closed_without_fake_fallbacks(tmp_path):
    """Verify that status query errors fail closed with PROJECTION_QUERY_FAILED and no fake fallbacks."""
    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, "postgresql://invalid_user@127.0.0.1:5432/invalid_db")

    status = syncer.check_projection_freshness()
    assert status["fresh"] is False
    assert any("PROJECTION_QUERY_FAILED" in issue for issue in status["issues"])

    with pytest.raises(Exception):
        syncer.require_fresh_barrier()


def test_vnext_repository_enforces_barrier_before_mutation(tmp_path, test_dsn, monkeypatch):
    """Verify that PostgresLifecycleRepository invokes projection barrier before executing DB mutations."""
    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository
    import uuid
    from nautilus_harness_runtime.errors import ProjectionBarrierError
    from unittest.mock import MagicMock

    mock_syncer = MagicMock()
    mock_syncer.require_fresh_barrier.side_effect = ProjectionBarrierError("PROJECTION_BARRIER_FAILED: Stale projection mock")
    mock_syncer.sync_or_rebuild_fresh_barrier.side_effect = ProjectionBarrierError("PROJECTION_BARRIER_FAILED: Stale projection mock")

    def mock_get_conn():
        import psycopg2
        return psycopg2.connect(test_dsn)

    repo = PostgresLifecycleRepository(mock_get_conn, synchronizer=mock_syncer)

    task_id = f"TASK-FAIL-CLOSED-{uuid.uuid4().hex[:6]}"
    with pytest.raises(ProjectionBarrierError) as exc:
        repo.create_task(task_id)
    assert "PROJECTION_BARRIER_FAILED" in str(exc.value)
    assert mock_syncer.require_fresh_barrier.called or mock_syncer.sync_or_rebuild_fresh_barrier.called


def test_fault_injection_backup_restoration_on_validation_failure(tmp_path, test_dsn):
    """Verify that a post-swap validation failure restores active database from backup cleanly."""
    from nautilus_harness_runtime.errors import ProjectionRebuildValidationFailedError

    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, test_dsn)

    conn = syncer._get_sqlite_conn()
    syncer._ensure_sqlite_schema(conn)
    conn.execute(
        "UPDATE projection_checkpoint SET last_contiguous_event_id = 999, "
        "projection_schema_version = '1.0', generation_id = 'gen-999' "
        "WHERE projection_name = 'harness_sqlite'"
    )
    conn.commit()
    conn.close()

    mock_status = {"high_water_event_id": 999, "projection_schema_version": "1.0", "generation_id": "gen-999"}

    with patch.object(syncer, '_query_pg_status', return_value=mock_status):
        orig_replace = os.replace
        def corrupt_rebuild_on_swap(src, dst):
            with open(src, "wb") as f:
                f.write(b"CORRUPTED REBUILD DB DATA")
            orig_replace(src, dst)

        with patch("os.replace", side_effect=corrupt_rebuild_on_swap):
            with pytest.raises(ProjectionRebuildValidationFailedError):
                syncer.rebuild_projection_with_atomic_swap()

        # Active DB must be restored from backup with valid integrity
        assert sqlite_path.exists()
        verify_conn = sqlite3.connect(str(sqlite_path))
        try:
            row = verify_conn.execute("PRAGMA integrity_check;").fetchone()
            assert row[0] == "ok"
            cp = verify_conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'").fetchone()
            assert cp[0] == 999
        finally:
            verify_conn.close()


def test_v_projection_status_null_or_query_error_fails_closed(tmp_path):
    """Verify that null/missing generation_id or status query errors fail closed without fake status fallback."""
    from unittest.mock import MagicMock
    from nautilus_harness_runtime.errors import ProjectionQueryFailedError

    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, "postgresql://mock")

    # Sub-case 1: Status query returns row with NULL generation_id
    mock_conn1 = MagicMock()
    mock_cur1 = MagicMock()
    mock_cur1.fetchone.return_value = {"high_water_event_id": 10, "projection_schema_version": "1.0", "generation_id": None}
    mock_conn1.cursor.return_value.__enter__.return_value = mock_cur1

    with patch.object(syncer, '_get_pg_conn', return_value=mock_conn1):
        with pytest.raises(ProjectionQueryFailedError) as exc_info:
            syncer._query_pg_status(mock_conn1)
        assert "PROJECTION_QUERY_FAILED" in str(exc_info.value)

    # Sub-case 2: Status query returns row with NULL high_water_event_id
    mock_conn2 = MagicMock()
    mock_cur2 = MagicMock()
    mock_cur2.fetchone.return_value = {"high_water_event_id": None, "projection_schema_version": "1.0", "generation_id": "gen-10"}
    mock_conn2.cursor.return_value.__enter__.return_value = mock_cur2

    with patch.object(syncer, '_get_pg_conn', return_value=mock_conn2):
        with pytest.raises(ProjectionQueryFailedError) as exc_info:
            syncer._query_pg_status(mock_conn2)
        assert "PROJECTION_QUERY_FAILED" in str(exc_info.value)

    # Sub-case 3: Status query raises exception
    mock_conn3 = MagicMock()
    mock_cur3 = MagicMock()
    mock_cur3.execute.side_effect = Exception("SIMULATED_DB_QUERY_FAILURE")
    mock_conn3.cursor.return_value.__enter__.return_value = mock_cur3

    with patch.object(syncer, '_get_pg_conn', return_value=mock_conn3):
        with pytest.raises(ProjectionQueryFailedError) as exc_info:
            syncer._query_pg_status(mock_conn3)
        assert "PROJECTION_QUERY_FAILED" in str(exc_info.value)

        status = syncer.check_projection_freshness()
        assert status["fresh"] is False

    # Sub-case 4: A short tuple must fail closed without fabricated defaults.
    mock_conn4 = MagicMock()
    mock_cur4 = MagicMock()
    mock_cur4.fetchone.return_value = (10,)
    mock_conn4.cursor.return_value.__enter__.return_value = mock_cur4

    with pytest.raises(ProjectionQueryFailedError) as exc_info4:
        syncer._query_pg_status(mock_conn4)
    assert "PROJECTION_QUERY_FAILED" in str(exc_info4.value)
    assert "Expected 5 status columns, got 1" in str(exc_info4.value)

    # Sub-case 5: Advisory lock tuple (True,) must fail closed without fake status branch.
    mock_conn5 = MagicMock()
    mock_cur5 = MagicMock()
    mock_cur5.fetchone.return_value = (True,)
    mock_conn5.cursor.return_value.__enter__.return_value = mock_cur5

    with pytest.raises(ProjectionQueryFailedError) as exc_info5:
        syncer._query_pg_status(mock_conn5)
    assert "PROJECTION_QUERY_FAILED" in str(exc_info5.value)
    assert "Expected 5 status columns, got 1" in str(exc_info5.value)


def test_outbox_insert_failure_causes_full_transaction_rollback(tmp_path, test_dsn):
    """Verify that outbox write failure forces full transaction rollback without state mutation."""
    import uuid
    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository
    import psycopg2

    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, test_dsn)
    syncer.sync_or_rebuild_fresh_barrier()

    def raw_get_conn():
        return psycopg2.connect(test_dsn)

    class FailingCursor:
        def __init__(self, real_cur):
            self.real_cur = real_cur
        def execute(self, query, vars=None):
            if "harness.projection_outbox" in str(query):
                raise psycopg2.DatabaseError("SIMULATED_OUTBOX_INSERT_FAILURE")
            return self.real_cur.execute(query, vars)
        def fetchone(self):
            return self.real_cur.fetchone()
        def fetchall(self):
            return self.real_cur.fetchall()
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc_val, exc_tb):
            return self.real_cur.__exit__(exc_type, exc_val, exc_tb)

    class FailingConnWrapper:
        def __init__(self, real_conn):
            self.real_conn = real_conn
        def cursor(self, *args, **kwargs):
            return FailingCursor(self.real_conn.cursor(*args, **kwargs))
        def commit(self):
            return self.real_conn.commit()
        def rollback(self):
            return self.real_conn.rollback()
        def close(self):
            return self.real_conn.close()
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc_val, exc_tb):
            return self.real_conn.__exit__(exc_type, exc_val, exc_tb)

    task_id = f"TASK-OUTBOX-FAIL-{uuid.uuid4().hex[:6]}"
    repo_init = PostgresLifecycleRepository(raw_get_conn, synchronizer=syncer)
    repo_init.create_task(task_id, "DRAFT")

    repo_failing = PostgresLifecycleRepository(lambda: FailingConnWrapper(raw_get_conn()), synchronizer=syncer)
    idemp = f"idemp-rb-{uuid.uuid4().hex[:6]}"
    with pytest.raises(psycopg2.DatabaseError):
        repo_failing.transition_task_state(task_id, "DRAFT", "ANALYZED", idemp, {})

    # Task state in PostgreSQL must remain DRAFT (transaction rolled back)
    check_conn = raw_get_conn()
    try:
        with check_conn.cursor() as cur:
            cur.execute("SET search_path TO harness, public;")
            cur.execute("SELECT current_state FROM harness.vnext_tasks WHERE task_id = %s", (task_id,))
            assert cur.fetchone()[0] == "DRAFT"
    finally:
        check_conn.close()


def test_rebuild_authoritative_read_failure_aborts_rebuild_and_preserves_active_db(tmp_path, test_dsn):
    """Verify that authoritative read error halts rebuild and preserves existing active SQLite database."""
    import psycopg2
    from unittest.mock import MagicMock
    from nautilus_harness_runtime.errors import ProjectionRebuildFailedError

    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, test_dsn)
    syncer.sync_or_rebuild_fresh_barrier()

    # Verify initial valid active DB
    assert sqlite_path.exists()
    init_conn = sqlite3.connect(str(sqlite_path))
    try:
        row = init_conn.execute("PRAGMA integrity_check;").fetchone()
        assert row[0] == "ok"
    finally:
        init_conn.close()

    # Simulate query failure during authoritative story_packets read
    with patch.object(syncer, '_query_pg_status', return_value={"high_water_event_id": 1, "projection_schema_version": "1.0", "generation_id": "gen-1"}):
        with patch("psycopg2.extras.RealDictCursor.execute") as mock_ex:
            def fail_stories(query, vars=None):
                if "harness.story_packets" in str(query):
                    raise psycopg2.DatabaseError("SIMULATED_AUTHORITATIVE_READ_FAILURE")
                return MagicMock()

            with patch.object(psycopg2.extras.RealDictCursor, 'execute', side_effect=fail_stories):
                with pytest.raises(ProjectionRebuildFailedError) as exc_info:
                    syncer.rebuild_projection_with_atomic_swap()
                assert "Authoritative story_packets query failed" in str(exc_info.value) or "SIMULATED" in str(exc_info.value)

    # Active DB must be completely preserved and healthy
    assert sqlite_path.exists()
    check_conn = sqlite3.connect(str(sqlite_path))
    try:
        row = check_conn.execute("PRAGMA integrity_check;").fetchone()
        assert row[0] == "ok"
    finally:
        check_conn.close()


def test_transition_outbox_sync_exact_freshness(tmp_path, test_dsn):
    """Verify that state transition produces valid SNAPSHOT outbox event, sync_once processes it cleanly, and freshness is verified."""
    import uuid
    import psycopg2
    import sqlite3
    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository

    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, test_dsn)
    syncer.sync_or_rebuild_fresh_barrier()

    def get_conn():
        return psycopg2.connect(test_dsn)

    repo = PostgresLifecycleRepository(get_conn, synchronizer=syncer)
    task_id = f"TASK-SYNC-{uuid.uuid4().hex[:6]}"
    repo.create_task(task_id, "DRAFT")

    # Perform transition
    idemp = f"idemp-sync-{uuid.uuid4().hex[:6]}"
    repo.transition_task_state(task_id, "DRAFT", "ANALYZED", idemp, {"note": "testing sync"})

    # Check that outbox contains valid SNAPSHOT event_kind
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT event_id, event_kind, aggregate_type, processed_at FROM harness.projection_outbox "
                "WHERE aggregate_id = %s ORDER BY event_id DESC LIMIT 1",
                (task_id,)
            )
            row = cur.fetchone()
            assert row is not None
            assert row[1] == "SNAPSHOT"
            assert row[2] == "vnext_task"
            assert row[3] is None  # Unprocessed before sync
    finally:
        conn.close()

    # Sync outbox event
    count = syncer.sync_once()
    assert count >= 1

    # Check freshness after sync and verify exact matching generation_id
    fresh_status = syncer.check_projection_freshness()
    assert fresh_status["fresh"] is True
    assert len(fresh_status["issues"]) == 0
    assert fresh_status["generation_id"] is not None
    assert fresh_status["generation_id"].startswith("gen-")

    # Verify SQLite checkpoint has matching generation_id
    conn_sq = sqlite3.connect(str(db_path))
    try:
        sq_gen = conn_sq.execute(
            "SELECT generation_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'"
        ).fetchone()[0]
        assert sq_gen == fresh_status["generation_id"]
    finally:
        conn_sq.close()


def test_story_lifecycle_query_failure_aborts_rebuild(tmp_path, test_dsn):
    """Verify that error during harness.story_lifecycle query halts rebuild with ProjectionRebuildFailedError."""
    import psycopg2
    from unittest.mock import MagicMock
    from nautilus_harness_runtime.errors import ProjectionRebuildFailedError

    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, test_dsn)
    syncer.sync_or_rebuild_fresh_barrier()

    # Simulate query failure specifically during harness.story_lifecycle query
    orig_conn = syncer._get_pg_migration_conn()
    try:
        with patch.object(syncer, '_get_pg_migration_conn') as mock_conn_fn:
            mock_conn = MagicMock()
            mock_cursor = MagicMock()

            def cur_side_effect(*args, **kwargs):
                cur = orig_conn.cursor()
                orig_ex = cur.execute
                def side_effect(query, vars=None):
                    if "harness.story_lifecycle" in str(query):
                        raise psycopg2.DatabaseError("SIMULATED_STORY_LIFECYCLE_QUERY_FAILURE")
                    return orig_ex(query, vars)
                cur.execute = side_effect
                return cur

            mock_conn.cursor = cur_side_effect
            mock_conn_fn.return_value = mock_conn

            with pytest.raises(ProjectionRebuildFailedError) as exc_info:
                syncer.rebuild_projection_with_atomic_swap()
            assert "story_lifecycle" in str(exc_info.value) or "SIMULATED" in str(exc_info.value)
    finally:
        orig_conn.close()


def test_clean_db_migration_chain_and_watermark_vs_generation_independence(tmp_path, test_dsn):
    """Verify clean database initialized via migration chain has valid v_projection_status and adding events changes watermark without changing stable generation_id."""
    import psycopg2
    import uuid

    # 1. Query v_projection_status directly from PostgreSQL
    conn = psycopg2.connect(test_dsn)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT high_water_event_id, projection_schema_version, generation_id FROM harness.v_projection_status;")
            row = cur.fetchone()
            assert row is not None
            hw_initial, schema_ver, gen_initial = row
            assert schema_ver == "1.0"
            assert gen_initial == "gen-vnext-001"
    finally:
        conn.close()

    # 2. Setup synchronizer and ensure initial barrier
    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, test_dsn)
    barrier = syncer.sync_or_rebuild_fresh_barrier()
    assert barrier["generation_id"] == "gen-vnext-001"

    # 3. Insert outbox events into PostgreSQL (advancing watermark)
    conn2 = psycopg2.connect(test_dsn)
    try:
        with conn2.cursor() as cur:
            cur.execute("SET search_path TO harness, public;")
            cur.execute("""
                INSERT INTO harness.projection_outbox (aggregate_type, aggregate_id, event_type, event_kind, payload, idempotency_key)
                VALUES ('vnext_task', %s, 'UPDATED', 'SNAPSHOT', '{}'::jsonb, %s)
            """, (f"TASK-{uuid.uuid4().hex[:6]}", f"idemp-{uuid.uuid4().hex[:6]}"))
        conn2.commit()
    finally:
        conn2.close()

    # 4. Sync outbox event to SQLite
    syncer.sync_once()

    # 5. Check freshness: watermark advanced, BUT generation_id remains unchanged ('gen-vnext-001')
    status = syncer.check_projection_freshness()
    assert status["fresh"] is True
    assert status["generation_id"] == "gen-vnext-001"


def test_processed_outbox_empty_sqlite_triggers_rebuild_and_populates_data(tmp_path, test_dsn):
    """Verify that when PostgreSQL outbox has processed events (pending=0, high_water>0) and SQLite is empty/behind, sync_or_rebuild_fresh_barrier rebuilds read-model data into SQLite instead of just jumping the watermark."""
    import psycopg2
    import uuid

    story_id = f"s_proc_{uuid.uuid4().hex[:6]}"
    title = f"Processed Story {story_id}"

    # 1. Insert story packet and processed outbox event in PostgreSQL
    conn = psycopg2.connect(test_dsn)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO harness.story_packets (story_id, title, risk_lane, status) VALUES (%s, %s, %s, %s) "
                    "ON CONFLICT(story_id) DO UPDATE SET title = EXCLUDED.title;",
                    (story_id, title, "normal", "planned")
                )
                cur.execute(
                    "INSERT INTO harness.projection_outbox (aggregate_type, aggregate_id, event_type, event_kind, payload, processed_at, idempotency_key) "
                    "VALUES ('story_packets', %s, 'CREATED', 'SNAPSHOT', %s, NOW(), %s);",
                    (story_id, f'{{"story_id": "{story_id}", "title": "{title}"}}', f"idemp-proc-{uuid.uuid4().hex[:6]}")
                )
    finally:
        conn.close()

    # 2. Initialize fresh, empty SQLite database (watermark = 0, no story rows)
    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, test_dsn)
    sq_conn = syncer._get_sqlite_conn()
    try:
        sq_conn.execute("UPDATE projection_checkpoint SET last_contiguous_event_id = 0 WHERE projection_name = 'harness_sqlite';")
        sq_conn.commit()
    finally:
        sq_conn.close()

    # 3. Call sync_or_rebuild_fresh_barrier()
    barrier = syncer.sync_or_rebuild_fresh_barrier()
    assert barrier["generation_id"] == "gen-vnext-001"

    # 4. Verify SQLite story table was actually populated via rebuild
    sq_check = sqlite3.connect(str(db_path))
    try:
        row = sq_check.execute("SELECT id, title FROM story WHERE id = ?", (story_id,)).fetchone()
        assert row is not None
        assert row[0] == story_id
        assert row[1] == title
    finally:
        sq_check.close()


def test_sync_once_query_status_failure_aborts_without_apply_or_ack(tmp_path, test_dsn):
    """Verify that when PostgreSQL status query fails during sync_once, sync_once fails closed without applying to SQLite, advancing watermark, or ACK-ing outbox."""
    import psycopg2
    import uuid
    from nautilus_harness_runtime.errors import ProjectionQueryFailedError

    story_id = f"s_fail_{uuid.uuid4().hex[:6]}"
    idemp_key = f"idemp-fail-{uuid.uuid4().hex[:6]}"

    # 1. Insert pending outbox event in PostgreSQL
    conn = psycopg2.connect(test_dsn)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO harness.projection_outbox (aggregate_type, aggregate_id, event_type, event_kind, payload, idempotency_key) "
                    "VALUES ('story_packets', %s, 'CREATED', 'SNAPSHOT', %s, %s) RETURNING event_id;",
                    (story_id, f'{{"story_id": "{story_id}"}}', idemp_key)
                )
                ev_id = cur.fetchone()[0]
                # Drop view to simulate status query failure
                cur.execute("DROP VIEW IF EXISTS harness.v_projection_status CASCADE;")
    finally:
        conn.close()

    # 2. Call sync_once() and assert it raises ProjectionQueryFailedError
    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, test_dsn)
    with pytest.raises(ProjectionQueryFailedError):
        syncer.sync_once()

    # 3. Verify event in PostgreSQL outbox was NOT ACKed (processed_at is still NULL)
    conn2 = psycopg2.connect(test_dsn)
    try:
        with conn2.cursor() as cur:
            cur.execute("SELECT processed_at FROM harness.projection_outbox WHERE event_id = %s;", (ev_id,))
            row = cur.fetchone()
            assert row is not None
            assert row[0] is None
    finally:
        conn2.close()

    # 4. Verify SQLite watermark is still 0 and event was NOT applied
    sq_check = sqlite3.connect(str(db_path))
    try:
        wm_row = sq_check.execute("SELECT last_contiguous_event_id, generation_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'").fetchone()
        assert wm_row is not None
        assert wm_row[0] == 0
        app_count = sq_check.execute("SELECT COUNT(*) FROM projection_applied_events WHERE event_id = ?", (ev_id,)).fetchone()[0]
        assert app_count == 0
    finally:
        sq_check.close()


def test_sync_once_generation_mismatch_aborts_before_claim_apply_or_ack(
    tmp_path,
    test_dsn,
):
    """A direct sync_once caller must not relabel an old SQLite generation."""

    import psycopg2
    from psycopg2.extras import Json

    story_id = f"story-gen-mismatch-{uuid.uuid4().hex[:8]}"
    idempotency_key = f"idemp-gen-mismatch-{uuid.uuid4().hex}"

    pg_conn = psycopg2.connect(test_dsn)
    try:
        with pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO harness.story_packets (
                        story_id,
                        title,
                        risk_lane,
                        status
                    )
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (story_id) DO UPDATE
                    SET title = EXCLUDED.title
                    """,
                    (story_id, "Generation mismatch", "normal", "planned"),
                )
                cur.execute(
                    """
                    INSERT INTO harness.projection_outbox (
                        aggregate_type,
                        aggregate_id,
                        event_type,
                        event_kind,
                        payload,
                        idempotency_key
                    )
                    VALUES (
                        'story_packets',
                        %s,
                        'CREATED',
                        'SNAPSHOT',
                        %s,
                        %s
                    )
                    RETURNING event_id
                    """,
                    (
                        story_id,
                        Json(
                            {
                                "story_id": story_id,
                                "title": "Generation mismatch",
                                "risk_lane": "normal",
                                "status": "planned",
                            }
                        ),
                        idempotency_key,
                    ),
                )
                event_id = cur.fetchone()[0]
    finally:
        pg_conn.close()

    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, test_dsn)

    sqlite_conn = syncer._get_sqlite_conn()
    try:
        sqlite_conn.execute(
            """
            UPDATE projection_checkpoint
            SET last_contiguous_event_id = 0,
                projection_schema_version = '1.0',
                generation_id = 'gen-old-database'
            WHERE projection_name = 'harness_sqlite'
            """
        )
        sqlite_conn.commit()
    finally:
        sqlite_conn.close()

    with pytest.raises(ProjectionGenerationMismatchError):
        syncer.sync_once()

    pg_check = psycopg2.connect(test_dsn)
    try:
        with pg_check.cursor() as cur:
            cur.execute(
                """
                SELECT processed_at, claim_token, claimed_by
                FROM harness.projection_outbox
                WHERE event_id = %s
                """,
                (event_id,),
            )
            outbox_row = cur.fetchone()
            assert outbox_row == (None, None, None)
    finally:
        pg_check.close()

    sqlite_check = sqlite3.connect(str(db_path))
    try:
        checkpoint = sqlite_check.execute(
            """
            SELECT last_contiguous_event_id, generation_id
            FROM projection_checkpoint
            WHERE projection_name = 'harness_sqlite'
            """
        ).fetchone()
        assert checkpoint == (0, "gen-old-database")

        applied_count = sqlite_check.execute(
            """
            SELECT COUNT(*)
            FROM projection_applied_events
            WHERE event_id = ?
            """,
            (event_id,),
        ).fetchone()[0]
        assert applied_count == 0
    finally:
        sqlite_check.close()


def test_generation_mismatch_with_pending_event_forces_atomic_rebuild(
    tmp_path,
    test_dsn,
    monkeypatch,
):
    """Generation mismatch must rebuild, never incrementally sync and relabel."""

    import psycopg2
    from psycopg2.extras import Json

    story_id = f"story-rebuild-{uuid.uuid4().hex[:8]}"
    idempotency_key = f"idemp-rebuild-{uuid.uuid4().hex}"
    legacy_story_id = f"legacy-only-{uuid.uuid4().hex[:8]}"

    pg_conn = psycopg2.connect(test_dsn)
    try:
        with pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO harness.story_packets (
                        story_id,
                        title,
                        risk_lane,
                        status
                    )
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (story_id) DO UPDATE
                    SET title = EXCLUDED.title
                    """,
                    (story_id, "Authoritative story", "normal", "planned"),
                )
                cur.execute(
                    """
                    INSERT INTO harness.projection_outbox (
                        aggregate_type,
                        aggregate_id,
                        event_type,
                        event_kind,
                        payload,
                        idempotency_key
                    )
                    VALUES (
                        'story_packets',
                        %s,
                        'CREATED',
                        'SNAPSHOT',
                        %s,
                        %s
                    )
                    RETURNING event_id
                    """,
                    (
                        story_id,
                        Json(
                            {
                                "story_id": story_id,
                                "title": "Authoritative story",
                                "risk_lane": "normal",
                                "status": "planned",
                            }
                        ),
                        idempotency_key,
                    ),
                )
                event_id = cur.fetchone()[0]

                cur.execute(
                    """
                    SELECT generation_id
                    FROM harness.v_projection_status
                    """
                )
                expected_generation = cur.fetchone()[0]
    finally:
        pg_conn.close()

    db_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(db_path, test_dsn)

    sqlite_conn = syncer._get_sqlite_conn()
    try:
        sqlite_conn.execute(
            """
            UPDATE projection_checkpoint
            SET last_contiguous_event_id = 0,
                projection_schema_version = '1.0',
                generation_id = 'gen-old-database'
            WHERE projection_name = 'harness_sqlite'
            """
        )
        sqlite_conn.execute(
            """
            INSERT INTO story (
                id,
                title,
                created_at,
                risk_lane,
                status
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                legacy_story_id,
                "Must disappear after rebuild",
                "2026-01-01 00:00:00",
                "normal",
                "planned",
            ),
        )
        sqlite_conn.commit()
    finally:
        sqlite_conn.close()

    incremental_sync = MagicMock(return_value=0)
    monkeypatch.setattr(syncer, "sync_once", incremental_sync)

    barrier = syncer.sync_or_rebuild_fresh_barrier()

    # Generation mismatch must skip incremental synchronization entirely.
    incremental_sync.assert_not_called()

    assert barrier["generation_id"] == expected_generation
    assert "rebuild_recovery" in barrier

    sqlite_check = sqlite3.connect(str(db_path))
    try:
        authoritative_row = sqlite_check.execute(
            "SELECT id, title FROM story WHERE id = ?",
            (story_id,),
        ).fetchone()
        assert authoritative_row == (story_id, "Authoritative story")

        legacy_row = sqlite_check.execute(
            "SELECT id FROM story WHERE id = ?",
            (legacy_story_id,),
        ).fetchone()
        assert legacy_row is None

        checkpoint_generation = sqlite_check.execute(
            """
            SELECT generation_id
            FROM projection_checkpoint
            WHERE projection_name = 'harness_sqlite'
            """
        ).fetchone()[0]
        assert checkpoint_generation == expected_generation
    finally:
        sqlite_check.close()

    # Rebuild does not pretend it incrementally claimed or ACK-ed the event.
    pg_check = psycopg2.connect(test_dsn)
    try:
        with pg_check.cursor() as cur:
            cur.execute(
                """
                SELECT processed_at, claim_token
                FROM harness.projection_outbox
                WHERE event_id = %s
                """,
                (event_id,),
            )
            assert cur.fetchone() == (None, None)
    finally:
        pg_check.close()


@pytest.mark.parametrize(
    ("method_name", "method_args"),
    [
        (
            "_pg_claim_batch",
            (uuid.UUID("00000000-0000-0000-0000-000000000001"), "worker-1"),
        ),
        (
            "_pg_ack",
            (1, uuid.UUID("00000000-0000-0000-0000-000000000001")),
        ),
        (
            "_pg_nack",
            (
                1,
                uuid.UUID("00000000-0000-0000-0000-000000000001"),
                "failure",
                30,
            ),
        ),
        (
            "_pg_dead_letter",
            (
                1,
                uuid.UUID("00000000-0000-0000-0000-000000000001"),
                "failure",
            ),
        ),
    ],
    ids=["claim", "ack", "nack", "dead-letter"],
)
def test_missing_v2_outbox_function_fails_closed_without_direct_dml(
    tmp_path,
    method_name,
    method_args,
):
    syncer = SQLiteProjectionSynchronizer(
        tmp_path / "harness.db",
        "postgresql://unused",
    )

    pg_conn = MagicMock()
    cursor_context = MagicMock()
    cursor = cursor_context.__enter__.return_value
    pg_conn.cursor.return_value = cursor_context

    cursor.execute.side_effect = RuntimeError(
        "function harness.runtime_projection_v2 does not exist"
    )

    method = getattr(syncer, method_name)

    with pytest.raises(RuntimeError, match="does not exist"):
        method(pg_conn, *method_args)

    # Only the SECURITY DEFINER function call is permitted.
    assert cursor.execute.call_count == 1
    executed_sql = cursor.execute.call_args.args[0].upper()
    assert "UPDATE HARNESS.PROJECTION_OUTBOX" not in executed_sql

    pg_conn.rollback.assert_called_once_with()
    pg_conn.commit.assert_not_called()
