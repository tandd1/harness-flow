import uuid
import sqlite3
import pytest
import psycopg2
import psycopg2.extras
from unittest.mock import MagicMock

from nautilus_harness_runtime.sqlite_projection import (
    SQLiteProjectionSynchronizer,
    LeaseOwnershipLostError
)
from nautilus_harness_runtime.errors import PhaseBoundaryError


@pytest.fixture
def pg_conns(test_db_urls):
    # Setup PG connections for test database
    migration_conn = psycopg2.connect(test_db_urls["migration"])
    migration_conn.autocommit = True
    
    runtime_conn = psycopg2.connect(
        test_db_urls["runtime"],
        cursor_factory=psycopg2.extras.RealDictCursor
    )
    runtime_conn.autocommit = True
    
    yield {"migration": migration_conn, "runtime": runtime_conn}
    
    migration_conn.close()
    runtime_conn.close()


@pytest.fixture(autouse=True)
def clean_tables(pg_conns):
    # Clean PostgreSQL outbox & authoritative tables before each test
    with pg_conns["migration"].cursor() as cur:
        cur.execute("TRUNCATE harness.projection_outbox RESTART IDENTITY CASCADE;")
        cur.execute("TRUNCATE harness.story_packets CASCADE;")
        cur.execute("TRUNCATE harness.traces CASCADE;")
        cur.execute("TRUNCATE harness.story_lifecycle CASCADE;")


@pytest.fixture
def sqlite_db(tmp_path):
    # Temporary SQLite DB path for testing
    sqlite_path = tmp_path / "harness.db"
    return sqlite_path


def insert_outbox_row(conn, aggregate_type, aggregate_id, event_type, event_kind, payload, idempotency_key=None, claim_expires_at=None, next_attempt_at=None, dead_lettered_at=None, failure_count=0):
    if not idempotency_key:
        idempotency_key = f"{aggregate_type}:{aggregate_id}:{event_type}:{uuid.uuid4()}"
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO harness.projection_outbox (
                aggregate_type, aggregate_id, event_type, event_kind, payload, idempotency_key,
                claim_expires_at, next_attempt_at, dead_lettered_at, failure_count
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING event_id;
        """, (
            aggregate_type, aggregate_id, event_type, event_kind,
            psycopg2.extras.Json(payload), idempotency_key,
            claim_expires_at, next_attempt_at, dead_lettered_at, failure_count
        ))
        return cur.fetchone()[0]


# ===========================================================================
# PG Function and View Tests (1 to 13)
# ===========================================================================

def test_claim_returns_eligible_events(pg_conns):
    insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT", {"story_id": "S-1"})
    
    with pg_conns["runtime"].cursor() as cur:
        cur.execute("SELECT * FROM harness.runtime_claim_projection_batch_v2(10, %s, 'worker-1')", (str(uuid.uuid4()),))
        rows = cur.fetchall()
        assert len(rows) == 1
        assert rows[0]["aggregate_id"] == "S-1"
        assert rows[0]["event_kind"] == "SNAPSHOT"


def test_claim_validation_limit(pg_conns):
    with pytest.raises(psycopg2.Error) as exc:
        with pg_conns["runtime"].cursor() as cur:
            cur.execute("SELECT * FROM harness.runtime_claim_projection_batch_v2(0, %s, 'worker-1')", (str(uuid.uuid4()),))
    assert "p_limit must be between 1 and 100" in str(exc.value)


def test_claim_validation_token(pg_conns):
    with pytest.raises(psycopg2.Error) as exc:
        with pg_conns["runtime"].cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
            cur.execute("SELECT * FROM harness.runtime_claim_projection_batch_v2(10, NULL, 'worker-1')")
    assert "p_claim_token must not be NULL" in str(exc.value)


def test_claim_validation_worker_id(pg_conns):
    with pytest.raises(psycopg2.Error) as exc:
        with pg_conns["runtime"].cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
            cur.execute("SELECT * FROM harness.runtime_claim_projection_batch_v2(10, %s, '')", (str(uuid.uuid4()),))
    assert "p_worker_id must not be empty" in str(exc.value)


def test_ack_processed(pg_conns):
    token = uuid.uuid4()
    event_id = insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT", {"story_id": "S-1"})
    
    # Claim it
    with pg_conns["runtime"].cursor() as cur:
        cur.execute("SELECT * FROM harness.runtime_claim_projection_batch_v2(10, %s, 'worker-1')", (str(token),))
        
    # ACK it
    with pg_conns["runtime"].cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
        cur.execute("SELECT harness.runtime_ack_projection_event_v2(%s, %s)", (event_id, str(token)))
        success = cur.fetchone()[0]
        assert success is True
        
    # Check processed_at is set
    with pg_conns["migration"].cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT processed_at FROM harness.projection_outbox WHERE event_id = %s", (event_id,))
        assert cur.fetchone()["processed_at"] is not None


def test_ack_nonexistent(pg_conns):
    with pg_conns["runtime"].cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
        cur.execute("SELECT harness.runtime_ack_projection_event_v2(9999, %s)", (str(uuid.uuid4()),))
        assert cur.fetchone()[0] is False


def test_nack_increments_failure_and_sets_backoff(pg_conns):
    token = uuid.uuid4()
    event_id = insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT", {"story_id": "S-1"})
    
    with pg_conns["runtime"].cursor() as cur:
        cur.execute("SELECT * FROM harness.runtime_claim_projection_batch_v2(10, %s, 'worker-1')", (str(token),))
        
    with pg_conns["runtime"].cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
        cur.execute("SELECT harness.runtime_nack_projection_event_v2(%s, %s, 'some_error', 15)", (event_id, str(token)))
        assert cur.fetchone()[0] is True
        
    with pg_conns["migration"].cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT failure_count, next_attempt_at, claim_token FROM harness.projection_outbox WHERE event_id = %s", (event_id,))
        row = cur.fetchone()
        assert row["failure_count"] == 1
        assert row["next_attempt_at"] is not None
        assert row["claim_token"] is None


def test_nack_nonexistent(pg_conns):
    with pg_conns["runtime"].cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
        cur.execute("SELECT harness.runtime_nack_projection_event_v2(9999, %s, 'err')", (str(uuid.uuid4()),))
        assert cur.fetchone()[0] is False


def test_dead_letter_sets_dead_lettered_at(pg_conns):
    token = uuid.uuid4()
    event_id = insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT", {"story_id": "S-1"})
    
    with pg_conns["runtime"].cursor() as cur:
        cur.execute("SELECT * FROM harness.runtime_claim_projection_batch_v2(10, %s, 'worker-1')", (str(token),))
        
    with pg_conns["runtime"].cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
        cur.execute("SELECT harness.runtime_dead_letter_projection_event_v2(%s, %s, 'fatal_err')", (event_id, str(token)))
        assert cur.fetchone()[0] is True
        
    with pg_conns["migration"].cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT dead_lettered_at, processed_at, last_error FROM harness.projection_outbox WHERE event_id = %s", (event_id,))
        row = cur.fetchone()
        assert row["dead_lettered_at"] is not None
        assert row["processed_at"] is None
        assert row["last_error"] == "fatal_err"


def test_dead_letter_nonexistent(pg_conns):
    with pg_conns["runtime"].cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
        cur.execute("SELECT harness.runtime_dead_letter_projection_event_v2(9999, %s, 'err')", (str(uuid.uuid4()),))
        assert cur.fetchone()[0] is False


def test_extend_lease_success(pg_conns):
    token = uuid.uuid4()
    insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT", {"story_id": "S-1"})
    
    with pg_conns["runtime"].cursor() as cur:
        cur.execute("SELECT * FROM harness.runtime_claim_projection_batch_v2(10, %s, 'worker-1')", (str(token),))
        
    with pg_conns["runtime"].cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
        cur.execute("SELECT harness.runtime_extend_projection_lease_v2(%s, 'worker-1', 60)", (str(token),))
        assert cur.fetchone()[0] == 1


def test_extend_lease_expired(pg_conns):
    token = uuid.uuid4()
    # Expired lease
    insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT", {"story_id": "S-1"},
                      claim_expires_at="2020-01-01 00:00:00")
    
    with pg_conns["runtime"].cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
        cur.execute("SELECT harness.runtime_extend_projection_lease_v2(%s, 'worker-1', 60)", (str(token),))
        assert cur.fetchone()[0] == 0


def test_view_projection_status(pg_conns):
    insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT", {"story_id": "S-1"})
    insert_outbox_row(pg_conns["migration"], "traces", "T-1", "CREATED", "SNAPSHOT", {"trace_id": "T-1"}, dead_lettered_at="2026-01-01 00:00:00")
    
    with pg_conns["runtime"].cursor() as cur:
        cur.execute("SELECT * FROM harness.v_projection_status")
        row = cur.fetchone()
        assert row["pending_count"] == 1
        assert row["dead_letter_count"] == 1
        assert row["high_water_event_id"] is not None


# ===========================================================================
# SQLite & Synchronizer Logic Tests (14 to 20)
# ===========================================================================

def test_sqlite_ensure_schema(sqlite_db, test_db_urls):
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    conn = sync._get_sqlite_conn()
    
    # Check tables
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    assert "projection_checkpoint" in tables
    assert "projection_applied_events" in tables
    conn.close()


def test_sqlite_update_checkpoint(sqlite_db, test_db_urls):
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    conn = sync._get_sqlite_conn()
    
    sync._update_checkpoint(conn, 100)
    conn.commit()
    
    row = conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name='harness_sqlite'").fetchone()
    assert row[0] == 100
    
    # Watermark gap safe - should not decrease
    sync._update_checkpoint(conn, 50)
    conn.commit()
    row = conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name='harness_sqlite'").fetchone()
    assert row[0] == 100
    conn.close()


def test_sqlite_apply_story_packets(sqlite_db, test_db_urls):
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    conn = sync._get_sqlite_conn()
    
    # Ensure story table exists (normally created during harness bootstrap/migrations, we create dummy for test)
    conn.execute("CREATE TABLE IF NOT EXISTS story (id TEXT PRIMARY KEY, title TEXT, created_at TEXT, risk_lane TEXT, contract_doc TEXT, status TEXT, notes TEXT);")
    conn.commit()
    
    event = {
        "event_id": 1,
        "aggregate_type": "story_packets",
        "aggregate_id": "S-1",
        "event_kind": "SNAPSHOT",
        "payload": {
            "story_id": "S-1",
            "title": "Build Test Suite",
            "status": "completed",
            "objective": "Build it"
        }
    }
    sync._apply_event(conn, event)
    conn.commit()
    
    row = conn.execute("SELECT title, status FROM story WHERE id='S-1'").fetchone()
    assert row["title"] == "Build Test Suite"
    assert row["status"] == "implemented"  # Mapped status
    conn.close()


def test_sqlite_apply_traces(sqlite_db, test_db_urls):
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    conn = sync._get_sqlite_conn()
    conn.execute("CREATE TABLE IF NOT EXISTS trace (trace_id TEXT PRIMARY KEY, created_at TEXT, summary TEXT, story_id TEXT, agent TEXT, outcome TEXT, notes TEXT);")
    conn.commit()
    
    event = {
        "event_id": 2,
        "aggregate_type": "traces",
        "aggregate_id": "T-1",
        "event_kind": "SNAPSHOT",
        "payload": {
            "trace_id": "T-1",
            "story_id": "S-1",
            "summary": "Completed successfully",
            "outcome": "completed"
        }
    }
    sync._apply_event(conn, event)
    conn.commit()
    
    row = conn.execute("SELECT summary, outcome FROM trace WHERE trace_id='T-1'").fetchone()
    assert row["summary"] == "Completed successfully"
    conn.close()


def test_sqlite_apply_decisions(sqlite_db, test_db_urls):
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    conn = sync._get_sqlite_conn()
    conn.execute("CREATE TABLE IF NOT EXISTS decision (id TEXT PRIMARY KEY, title TEXT, created_at TEXT, status TEXT, doc_path TEXT, predicted_impact TEXT, notes TEXT);")
    conn.commit()
    
    event = {
        "event_id": 3,
        "aggregate_type": "architecture_decisions",
        "aggregate_id": "D-1",
        "event_kind": "SNAPSHOT",
        "payload": {
            "decision_id": "D-1",
            "title": "Use SQLite Cache",
            "status": "approved",
            "decision": "Store in harness.db"
        }
    }
    sync._apply_event(conn, event)
    conn.commit()
    
    row = conn.execute("SELECT title, notes FROM decision WHERE id='D-1'").fetchone()
    assert row["title"] == "Use SQLite Cache"
    assert row["notes"] == "Store in harness.db"
    conn.close()


def test_sqlite_self_heal_success(sqlite_db, pg_conns, test_db_urls):
    # Insert story packet in Postgres SOT table
    with pg_conns["migration"].cursor() as cur:
        cur.execute("""
            INSERT INTO harness.story_packets (story_id, title, status, project, risk_lane, objective)
            VALUES ('S-2', 'Heal Me', 'in_progress', 'nautilus-v2', 'normal', 'Objective text');
        """)
        
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    conn = sync._get_sqlite_conn()
    conn.execute("CREATE TABLE IF NOT EXISTS story (id TEXT PRIMARY KEY, title TEXT, created_at TEXT, risk_lane TEXT, contract_doc TEXT, status TEXT, notes TEXT);")
    conn.commit()
    
    # Event is PARTIAL_UPDATE but row doesn't exist
    event = {
        "event_id": 5,
        "aggregate_type": "story_packets",
        "aggregate_id": "S-2",
        "event_kind": "PARTIAL_UPDATE",
        "payload": {"title": "Heal Me"}
    }
    
    # Trigger self heal
    healed = sync._self_heal(conn, event)
    assert healed is True
    
    row = conn.execute("SELECT title, status FROM story WHERE id='S-2'").fetchone()
    assert row["title"] == "Heal Me"
    assert row["status"] == "in_progress"
    conn.close()


def test_sqlite_self_heal_missing(sqlite_db, test_db_urls):
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    conn = sync._get_sqlite_conn()
    
    event = {
        "event_id": 5,
        "aggregate_type": "story_packets",
        "aggregate_id": "NONEXISTENT",
        "event_kind": "PARTIAL_UPDATE",
        "payload": {"title": "No SOT"}
    }
    
    healed = sync._self_heal(conn, event)
    assert healed is False
    conn.close()


# ===========================================================================
# Corrections & Bug Fixes Verification Tests (21 to 28)
# ===========================================================================

def test_backoff_head_blocks_later_events(pg_conns, test_db_urls):
    # Head event (ID 1) is in backoff
    insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT", {"story_id": "S-1"},
                      next_attempt_at="2030-01-01 00:00:00")
    # Later event (ID 2) is eligible
    insert_outbox_row(pg_conns["migration"], "story_packets", "S-2", "CREATED", "SNAPSHOT", {"story_id": "S-2"})
    
    # Claim batch
    with pg_conns["runtime"].cursor() as cur:
        cur.execute("SELECT * FROM harness.runtime_claim_projection_batch_v2(10, %s, 'worker-1')", (str(uuid.uuid4()),))
        rows = cur.fetchall()
        # Head of line blocking: head is backed off, so we claim ZERO events
        assert len(rows) == 0


def test_dead_letter_head_blocks_later_events(pg_conns, test_db_urls):
    # Head event (ID 1) is dead lettered
    insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT", {"story_id": "S-1"},
                      dead_lettered_at="2026-01-01 00:00:00")
    # Later event (ID 2) is eligible
    insert_outbox_row(pg_conns["migration"], "story_packets", "S-2", "CREATED", "SNAPSHOT", {"story_id": "S-2"})
    
    # Claim batch
    with pg_conns["runtime"].cursor() as cur:
        cur.execute("SELECT * FROM harness.runtime_claim_projection_batch_v2(10, %s, 'worker-1')", (str(uuid.uuid4()),))
        rows = cur.fetchall()
        # Head of line blocking: head is dead lettered, so we claim ZERO events
        assert len(rows) == 0


def test_sequence_gap_does_not_break_watermark(sqlite_db, pg_conns, test_db_urls):
    # We have event IDs with a gap: 10, 11, 13 (no 12)
    # The sync is still able to advance watermark to 13 because head-of-line blocking
    # guarantees no unresolved events exist below 13 when 13 is processed
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    conn = sync._get_sqlite_conn()
    
    sync._update_checkpoint(conn, 10)
    sync._update_checkpoint(conn, 11)
    sync._update_checkpoint(conn, 13)
    conn.commit()
    
    row = conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name='harness_sqlite'").fetchone()
    assert row[0] == 13
    conn.close()


def test_ack_failure_replay_with_checkpoint_already_advanced(sqlite_db, pg_conns, test_db_urls):
    # Scenario: SQLite commit succeeds, but PG ACK fails. Event is replayed.
    # Synchronizer detects that event_id is already in projection_applied_events,
    # bypasses apply/update checkpoint, and just re-ACKs Postgres.
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    conn = sync._get_sqlite_conn()
    conn.execute("CREATE TABLE IF NOT EXISTS story (id TEXT PRIMARY KEY, title TEXT, created_at TEXT, risk_lane TEXT, contract_doc TEXT, status TEXT, notes TEXT);")
    conn.commit()

    event_id = insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT", {"story_id": "S-1"})
    
    # 1. First sync attempt (we mock PG ACK failure by manually raising exception after SQLite commit)
    # Let's manually populate SQLite as if it succeeded
    with conn:
        conn.execute("INSERT INTO story (id, title) VALUES ('S-1', 'Replay Test')")
        sync._record_applied(conn, event_id, {"story_id": "S-1"}, "story_packets", "S-1")
        sync._update_checkpoint(conn, event_id)
        
    # Checkpoint is now advanced in SQLite:
    row = conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name='harness_sqlite'").fetchone()
    assert row[0] == event_id
    conn.close()
    
    # 2. Second sync run (replay)
    # The synchronizer claims the event again because it wasn't ACKed in Postgres
    processed = sync.sync_once()
    assert processed == 1  # Successfully resolved replay
    
    # Verify it is now processed_at in Postgres
    with pg_conns["migration"].cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT processed_at FROM harness.projection_outbox WHERE event_id = %s", (event_id,))
        assert cur.fetchone()["processed_at"] is not None


def test_self_heal_exception_dead_letters_after_limit(sqlite_db, pg_conns, test_db_urls, monkeypatch):
    # Story table does not exist in SQLite (causes exception in self-heal / apply)
    # failure_count starts at 2 (so this is the 3rd attempt, exceeding limit)
    # It should dead-letter the event and break.
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    
    def mock_apply_story(*args, **kwargs):
        raise sqlite3.OperationalError("no such table: story")
    monkeypatch.setattr(sync, "_apply_story", mock_apply_story)
    
    # Clear any pending outbox events from previous test cases
    with pg_conns["migration"].cursor() as cur:
        cur.execute("UPDATE harness.projection_outbox SET processed_at = NOW() WHERE processed_at IS NULL")
    pg_conns["migration"].commit()
    
    # Insert row with failure_count = 2 and valid snapshot payload
    event_id = insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT",
                                 {"story_id": "S-1", "title": "Test Title", "notes": "Test Notes"},
                                 failure_count=2)
                      
    processed = sync.sync_once()
    assert processed == 0  # Did not apply due to failure
    
    # Check that event was dead lettered
    with pg_conns["migration"].cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT dead_lettered_at, failure_count FROM harness.projection_outbox WHERE event_id = %s", (event_id,))
        row = cur.fetchone()
        assert row["dead_lettered_at"] is not None
        assert row["failure_count"] == 3  # Incremented to 3


def test_ack_false_raises_lease_ownership_lost(sqlite_db, pg_conns, test_db_urls):
    # Mock _pg_ack to return False (lease expired)
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    sync._pg_ack = MagicMock(return_value=False)
    
    # Ensure story table exists so it doesn't fail prematurely
    conn = sync._get_sqlite_conn()
    conn.execute("CREATE TABLE IF NOT EXISTS story (id TEXT PRIMARY KEY, title TEXT, created_at TEXT, risk_lane TEXT, contract_doc TEXT, status TEXT, notes TEXT);")
    conn.commit()
    conn.close()
    
    insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "CREATED", "SNAPSHOT",
                      {"story_id": "S-1", "title": "Test Title", "notes": "Test Notes"})
    
    # Executing sync should raise LeaseOwnershipLostError
    with pytest.raises(LeaseOwnershipLostError):
        sync.sync_once()


def test_lease_is_extended_before_self_heal(sqlite_db, pg_conns, test_db_urls):
    # Verify that extend lease is called prior to executing self-heal
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    
    # Ensure story table exists in SQLite
    conn = sync._get_sqlite_conn()
    conn.execute("CREATE TABLE IF NOT EXISTS story (id TEXT PRIMARY KEY, title TEXT, created_at TEXT, risk_lane TEXT, contract_doc TEXT, status TEXT, notes TEXT);")
    conn.commit()
    conn.close()
    
    # Spy on _extend_lease
    sync._extend_lease = MagicMock(wraps=sync._extend_lease)
    
    # Setup partial event that fails to trigger self heal
    insert_outbox_row(pg_conns["migration"], "story_packets", "S-1", "UPDATED", "PARTIAL_UPDATE", {"story_id": "S-1"})
    
    sync.sync_once()
    
    # _extend_lease should be called (first before apply, then before self-heal)
    assert sync._extend_lease.call_count >= 2


def test_local_watermark_ahead_is_not_fresh(sqlite_db, pg_conns, test_db_urls):
    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])
    conn = sync._get_sqlite_conn()
    
    # Force SQLite watermark ahead of PG high-water mark
    pg_conn = sync._get_pg_conn()
    try:
        pg_status = sync._query_pg_status(pg_conn)
        pg_high = pg_status["high_water_event_id"]
    finally:
        pg_conn.close()
    sync._update_checkpoint(conn, pg_high + 9999)
    conn.commit()
    conn.close()
    
    # Check freshness
    with pytest.raises((PhaseBoundaryError, Exception)) as exc:
        sync.require_fresh_projection()
    assert "PROJECTION_CHECKPOINT_AHEAD" in str(exc.value) or "PROJECTION_AHEAD_OR_WRONG_DATABASE" in str(exc.value)


def test_datetime_payload_projection_regression(sqlite_db, pg_conns, test_db_urls):
    """Verify datetime values in payload are handled, processed_at is updated, and sync is idempotent without raw SQL UPDATE."""
    import datetime

    # 1. Insert snapshot event into outbox with datetime object in payload
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    event_id = insert_outbox_row(
        pg_conns["migration"],
        "story_packets",
        "story-datetime-test-01",
        "CREATED",
        "SNAPSHOT",
        {
            "story_id": "story-datetime-test-01",
            "title": "Datetime Bounded Test",
            "created_at": now_dt.isoformat(),
            "risk_lane": "normal",
            "status": "in_progress",
            "objective": "Regression test for datetime serialization"
        }
    )

    sync = SQLiteProjectionSynchronizer(sqlite_db, test_db_urls["runtime"])

    # 2. Run sync_once - should process automatically
    processed_count = sync.sync_once()
    assert processed_count == 1

    # 3. Verify SQLite story table contains formatted string for created_at
    sqlite_conn = sync._get_sqlite_conn()
    row = sqlite_conn.execute("SELECT id, title, created_at, status FROM story WHERE id = 'story-datetime-test-01'").fetchone()
    sqlite_conn.close()
    assert row is not None
    assert row["id"] == "story-datetime-test-01"
    assert isinstance(row["created_at"], str)

    # 4. Verify processed_at is set in PostgreSQL
    with pg_conns["runtime"].cursor() as cur:
        cur.execute("SELECT processed_at FROM harness.projection_outbox WHERE event_id = %s;", (event_id,))
        pg_row = cur.fetchone()
        assert pg_row["processed_at"] is not None

    # 5. Verify idempotent retry of sync_once (no pending events remaining)
    retry_count = sync.sync_once()
    assert retry_count == 0

    # 6. Verify projection freshness check passes
    freshness = sync.check_projection_freshness()
    assert freshness["fresh"] is True

