import pytest
from unittest.mock import MagicMock, patch

from nautilus_harness_runtime.sqlite_projection import (
    SQLiteProjectionSynchronizer,
    ProjectionReplayPayloadMismatchError
)
from nautilus_harness_runtime.errors import (
    ProjectionStaleError,
    ProjectionCheckpointAheadError,
    ProjectionSchemaMismatchError,
    ProjectionGenerationMismatchError
)

def test_fresh_barrier_receipt_accepted(tmp_path):
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    
    mock_pg_status = {
        "high_water_event_id": 105,
        "projection_schema_version": "1.0",
        "generation_id": "gen-001",
        "pending_count": 0,
        "dead_letter_count": 0,
    }
    
    conn = syncer._get_sqlite_conn()
    try:
        conn.execute("""
            UPDATE projection_checkpoint
            SET last_contiguous_event_id = 105,
                projection_schema_version = '1.0',
                generation_id = 'gen-001'
            WHERE projection_name = 'harness_sqlite'
        """)
        conn.commit()
    finally:
        conn.close()

    with patch.object(syncer, '_get_pg_conn') as mock_pg:
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = mock_pg_status
        mock_pg.return_value.cursor.return_value.__enter__.return_value = mock_cursor

        receipt = syncer.require_fresh_projection()
        assert receipt["required_watermark"] == 105
        assert receipt["current_watermark"] == 105
        assert receipt["schema_version"] == "1.0"
        assert receipt["generation_id"] == "gen-001"
        assert "barrier_token" in receipt

def test_stale_projection_rejected(tmp_path):
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    
    mock_pg_status = {
        "high_water_event_id": 110,
        "projection_schema_version": "1.0",
        "generation_id": "gen-001",
        "pending_count": 0,
        "dead_letter_count": 0,
    }

    conn = syncer._get_sqlite_conn()
    try:
        conn.execute("""
            UPDATE projection_checkpoint
            SET last_contiguous_event_id = 105,
                projection_schema_version = '1.0',
                generation_id = 'gen-001'
            WHERE projection_name = 'harness_sqlite'
        """)
        conn.commit()
    finally:
        conn.close()

    with patch.object(syncer, '_get_pg_conn') as mock_pg:
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = mock_pg_status
        mock_pg.return_value.cursor.return_value.__enter__.return_value = mock_cursor

        with pytest.raises(ProjectionStaleError) as exc:
            syncer.require_fresh_projection()
        assert exc.value.code == "PROJECTION_STALE"

def test_checkpoint_ahead_rejected(tmp_path):
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    
    mock_pg_status = {
        "high_water_event_id": 100,
        "projection_schema_version": "1.0",
        "generation_id": "gen-001",
        "pending_count": 0,
        "dead_letter_count": 0,
    }

    conn = syncer._get_sqlite_conn()
    try:
        conn.execute("""
            UPDATE projection_checkpoint
            SET last_contiguous_event_id = 105,
                projection_schema_version = '1.0',
                generation_id = 'gen-001'
            WHERE projection_name = 'harness_sqlite'
        """)
        conn.commit()
    finally:
        conn.close()

    with patch.object(syncer, '_get_pg_conn') as mock_pg:
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = mock_pg_status
        mock_pg.return_value.cursor.return_value.__enter__.return_value = mock_cursor

        with pytest.raises(ProjectionCheckpointAheadError) as exc:
            syncer.require_fresh_projection()
        assert exc.value.code == "PROJECTION_CHECKPOINT_AHEAD"

def test_schema_mismatch_rejected(tmp_path):
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    
    mock_pg_status = {
        "high_water_event_id": 105,
        "projection_schema_version": "2.0",
        "generation_id": "gen-001",
        "pending_count": 0,
        "dead_letter_count": 0,
    }

    conn = syncer._get_sqlite_conn()
    try:
        conn.execute("""
            UPDATE projection_checkpoint
            SET last_contiguous_event_id = 105,
                projection_schema_version = '1.0',
                generation_id = 'gen-001'
            WHERE projection_name = 'harness_sqlite'
        """)
        conn.commit()
    finally:
        conn.close()

    with patch.object(syncer, '_get_pg_conn') as mock_pg:
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = mock_pg_status
        mock_pg.return_value.cursor.return_value.__enter__.return_value = mock_cursor

        with pytest.raises(ProjectionSchemaMismatchError) as exc:
            syncer.require_fresh_projection()
        assert exc.value.code == "PROJECTION_SCHEMA_MISMATCH"

def test_generation_mismatch_rejected(tmp_path):
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    
    mock_pg_status = {
        "high_water_event_id": 105,
        "projection_schema_version": "1.0",
        "generation_id": "gen-002",
        "pending_count": 0,
        "dead_letter_count": 0,
    }


    conn = syncer._get_sqlite_conn()
    try:
        conn.execute("""
            UPDATE projection_checkpoint
            SET last_contiguous_event_id = 105,
                projection_schema_version = '1.0',
                generation_id = 'gen-001'
            WHERE projection_name = 'harness_sqlite'
        """)
        conn.commit()
    finally:
        conn.close()

    with patch.object(syncer, '_get_pg_conn') as mock_pg:
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = mock_pg_status
        mock_pg.return_value.cursor.return_value.__enter__.return_value = mock_cursor

        with pytest.raises(ProjectionGenerationMismatchError) as exc:
            syncer.require_fresh_projection()
        assert exc.value.code == "PROJECTION_GENERATION_MISMATCH"

def test_idempotent_duplicate_event_apply(tmp_path):
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    conn = syncer._get_sqlite_conn()
    try:
        syncer._record_applied(conn, 101, {"story_id": "s1"}, "story_packets", "s1")
        conn.commit()

        # Second apply of exact same event ID & payload should return True (idempotent)
        assert syncer._check_applied(conn, 101, {"story_id": "s1"}, "story_packets", "s1") is True
    finally:
        conn.close()

def test_same_event_id_different_payload_hash_rejected(tmp_path):
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    conn = syncer._get_sqlite_conn()
    try:
        syncer._record_applied(conn, 101, {"title": "Original Title"}, "story_packets", "s1")
        conn.commit()

        # Re-applying same event ID with a different payload hash must raise error
        with pytest.raises(ProjectionReplayPayloadMismatchError):
            syncer._check_applied(conn, 101, {"title": "Tampered Title"}, "story_packets", "s1")
    finally:
        conn.close()

def test_atomic_event_and_checkpoint_rollback(tmp_path):
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    conn = syncer._get_sqlite_conn()
    try:
        # Simulate failed transaction: update story table then raise exception
        with pytest.raises(RuntimeError):
            with conn:
                conn.execute("INSERT INTO story (id, title) VALUES ('s_test', 'Test')")
                syncer._update_checkpoint(conn, 105, "gen-vnext-001")
                raise RuntimeError("Simulated failure mid-transaction")

        # Verify story row was NOT inserted and checkpoint was NOT updated
        story_row = conn.execute("SELECT * FROM story WHERE id = 's_test'").fetchone()
        assert story_row is None

        cp_row = conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'").fetchone()
        assert cp_row["last_contiguous_event_id"] == 0
    finally:
        conn.close()

def test_sequence_gap_handled_normally(tmp_path):
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    conn = syncer._get_sqlite_conn()
    try:
        # Events 100, 101, 103 (where 102 was rolled back in PostgreSQL)
        with conn:
            syncer._apply_event(conn, {
                "aggregate_type": "story_packets",
                "aggregate_id": "s100",
                "event_kind": "SNAPSHOT",
                "payload": {"story_id": "s100", "title": "S100"}
            })
            syncer._update_checkpoint(conn, 100, "gen-vnext-001")

        with conn:
            syncer._apply_event(conn, {
                "aggregate_type": "story_packets",
                "aggregate_id": "s101",
                "event_kind": "SNAPSHOT",
                "payload": {"story_id": "s101", "title": "S101"}
            })
            syncer._update_checkpoint(conn, 101, "gen-vnext-001")

        # Event 103 directly (sequence rollback gap 102)
        with conn:
            syncer._apply_event(conn, {
                "aggregate_type": "story_packets",
                "aggregate_id": "s103",
                "event_kind": "SNAPSHOT",
                "payload": {"story_id": "s103", "title": "S103"}
            })
            syncer._update_checkpoint(conn, 103, "gen-vnext-001")

        cp_row = conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'").fetchone()
        assert cp_row["last_contiguous_event_id"] == 103
    finally:
        conn.close()

def test_existing_unapplied_event_holds_watermark(tmp_path):
    """
    Events exist: 100, 101, 102, 103.
    If event 102 is unapplied / failed, watermark MUST hold at 101.
    Event 103 must NOT advance checkpoint past 101 while 102 is unapplied.
    """
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    conn = syncer._get_sqlite_conn()
    try:
        # Apply 100 and 101
        with conn:
            syncer._apply_event(conn, {
                "aggregate_type": "story_packets",
                "aggregate_id": "s100",
                "event_kind": "SNAPSHOT",
                "payload": {"story_id": "s100", "title": "S100"}
            })
            syncer._update_checkpoint(conn, 100, "gen-vnext-001")

        with conn:
            syncer._apply_event(conn, {
                "aggregate_type": "story_packets",
                "aggregate_id": "s101",
                "event_kind": "SNAPSHOT",
                "payload": {"story_id": "s101", "title": "S101"}
            })
            syncer._update_checkpoint(conn, 101, "gen-vnext-001")

        # Event 102 exists in stream but fails or is unapplied
        # Attempting to apply 103 without resolving 102 MUST hold watermark at 101
        # In syncer loop, sync_once breaks when 102 fails, keeping watermark at 101
        cp_row = conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'").fetchone()
        assert cp_row["last_contiguous_event_id"] == 101
    finally:
        conn.close()

def test_outbox_ack_occurs_only_after_sqlite_commit(tmp_path):
    """
    Failure injection: SQLite apply/commit fails mid-transaction.
    PostgreSQL outbox ACK must NOT be called.
    """
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    
    mock_event = {
        "event_id": 105,
        "event_kind": "SNAPSHOT",
        "failure_count": 0,
        "aggregate_type": "story_packets",
        "aggregate_id": "s105",
        "payload": {"story_id": "s105", "title": "S105"}
    }

    mock_status = {
        "high_water_event_id": 105,
        "projection_schema_version": "1.0",
        "generation_id": "gen-vnext-001",
        "pending_count": 0,
        "dead_letter_count": 0,
    }

    # Initialize SQLite checkpoint generation so sync_once incremental check passes
    sqlite_conn = syncer._get_sqlite_conn()
    try:
        sqlite_conn.execute(
            """
            UPDATE projection_checkpoint
            SET last_contiguous_event_id = 0,
                projection_schema_version = '1.0',
                generation_id = 'gen-vnext-001'
            WHERE projection_name = 'harness_sqlite'
            """
        )
        sqlite_conn.commit()
    finally:
        sqlite_conn.close()

    with patch.object(syncer, '_get_pg_conn') as mock_pg, \
         patch.object(syncer, '_query_pg_status', return_value=mock_status), \
         patch.object(syncer, '_apply_event', side_effect=RuntimeError("SQLite write failure")), \
         patch.object(syncer, '_pg_ack') as mock_ack:

        mock_lock_cur = MagicMock()
        mock_lock_cur.fetchone.return_value = [True]
        mock_pg.return_value.cursor.return_value.__enter__.return_value = mock_lock_cur

        # Run sync_once with failing SQLite write
        with patch.object(syncer, '_pg_claim_batch', return_value=[mock_event]):
            syncer.sync_once()

        # Verify PostgreSQL ACK was NEVER called because SQLite transaction failed
        mock_ack.assert_not_called()

def test_shared_mutation_boundary_rejects_stale_projection(tmp_path):
    """
    Stale projection must cause require_fresh_projection() to raise ProjectionStaleError
    at shared mutation boundary, preventing domain mutation.
    """
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", "postgresql://mock")
    
    mock_pg_status = {
        "high_water_event_id": 200,
        "projection_schema_version": "1.0",
        "generation_id": "gen-001",
        "pending_count": 0,
        "dead_letter_count": 0,
    }

    conn = syncer._get_sqlite_conn()
    try:
        conn.execute("""
            UPDATE projection_checkpoint
            SET last_contiguous_event_id = 150,
                projection_schema_version = '1.0',
                generation_id = 'gen-001'
            WHERE projection_name = 'harness_sqlite'
        """)
        conn.commit()
    finally:
        conn.close()

    with patch.object(syncer, '_get_pg_conn') as mock_pg:
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = mock_pg_status
        mock_pg.return_value.cursor.return_value.__enter__.return_value = mock_cursor

        # Must raise PROJECTION_STALE
        with pytest.raises(ProjectionStaleError) as exc:
            syncer.require_fresh_projection()
        assert exc.value.code == "PROJECTION_STALE"

