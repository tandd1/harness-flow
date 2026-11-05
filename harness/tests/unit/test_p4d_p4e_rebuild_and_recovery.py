import os
import sqlite3
import pytest
from unittest.mock import MagicMock, patch

from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer
from nautilus_harness_runtime.errors import (
    ProjectionFileLockedError,
    ProjectionRebuildFailedError,
    ProjectionRebuildValidationFailedError,
    ProjectionSchemaMismatchError,
    ProjectionGenerationMismatchError
)

def test_atomic_rebuild_success(tmp_path):
    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, "postgresql://mock")
    
    # Initialize existing sqlite_path
    conn = syncer._get_sqlite_conn()
    conn.close()

    mock_status = {
        "high_water_event_id": 250,
        "projection_schema_version": "1.0",
        "generation_id": "gen-999",
        "pending_count": 0,
        "dead_letter_count": 0,
    }
    mock_stories = [{"story_id": "s_rebuild_1", "title": "Rebuild Story", "created_at": "2026-01-01", "risk_lane": "normal"}]

    with patch.object(syncer, '_get_pg_conn') as mock_lock_pg, \
         patch.object(syncer, '_get_pg_migration_conn') as mock_mig_pg:

        mock_lock_cur = MagicMock()
        mock_lock_cur.fetchone.return_value = [True]
        mock_lock_pg.return_value.cursor.return_value.__enter__.return_value = mock_lock_cur

        mock_mig_cur = MagicMock()
        mock_mig_cur.fetchone.return_value = mock_status
        mock_mig_cur.fetchall.side_effect = [mock_stories, [], [], [], []]
        mock_mig_pg.return_value.cursor.return_value.__enter__.return_value = mock_mig_cur

        receipt = syncer.rebuild_projection_with_atomic_swap()
        assert receipt["rebuild_status"] == "SUCCESS"
        assert receipt["high_water"] == 250

        # Verify active database has the rebuilt data
        verify_conn = sqlite3.connect(str(sqlite_path))
        try:
            cp = verify_conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'").fetchone()
            assert cp[0] == 250
        finally:
            verify_conn.close()

def test_rebuild_file_locked_error(tmp_path):
    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, "postgresql://mock")

    with patch.object(syncer, '_get_pg_conn') as mock_lock_pg:
        mock_lock_cur = MagicMock()
        mock_lock_cur.fetchone.return_value = [False]  # Lock not acquired
        mock_lock_pg.return_value.cursor.return_value.__enter__.return_value = mock_lock_cur

        with pytest.raises(ProjectionFileLockedError) as exc:
            syncer.rebuild_projection_with_atomic_swap()
        assert exc.value.code == "PROJECTION_FILE_LOCKED"

def test_crash_before_swap_preserves_active_db(tmp_path):
    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, "postgresql://mock")
    
    # Active DB with watermark 100
    conn = syncer._get_sqlite_conn()
    conn.execute("UPDATE projection_checkpoint SET last_contiguous_event_id = 100 WHERE projection_name = 'harness_sqlite'")
    conn.commit()
    conn.close()

    mock_status = {
        "high_water_event_id": 250,
        "projection_schema_version": "1.0",
        "generation_id": "gen-999",
        "pending_count": 0,
        "dead_letter_count": 0,
    }

    with patch.object(syncer, '_get_pg_conn') as mock_lock_pg, \
         patch.object(syncer, '_get_pg_migration_conn') as mock_mig_pg, \
         patch("os.replace", side_effect=RuntimeError("Simulated OS crash before swap")):

        mock_lock_cur = MagicMock()
        mock_lock_cur.fetchone.return_value = [True]
        mock_lock_pg.return_value.cursor.return_value.__enter__.return_value = mock_lock_cur

        mock_mig_cur = MagicMock()
        mock_mig_cur.fetchone.return_value = mock_status
        mock_mig_cur.fetchall.return_value = []
        mock_mig_pg.return_value.cursor.return_value.__enter__.return_value = mock_mig_cur

        with pytest.raises(ProjectionRebuildFailedError):
            syncer.rebuild_projection_with_atomic_swap()

        # Active DB must be untouched with watermark 100
        assert sqlite_path.exists()
        verify_conn = sqlite3.connect(str(sqlite_path))
        try:
            cp = verify_conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'").fetchone()
            assert cp[0] == 100
        finally:
            verify_conn.close()

def test_crash_after_backup_rename_restores_backup(tmp_path):
    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, "postgresql://mock")
    
    conn = syncer._get_sqlite_conn()
    conn.execute("UPDATE projection_checkpoint SET last_contiguous_event_id = 100 WHERE projection_name = 'harness_sqlite'")
    conn.commit()
    conn.close()

    mock_status = {
        "high_water_event_id": 250,
        "projection_schema_version": "1.0",
        "generation_id": "gen-999",
        "pending_count": 0,
        "dead_letter_count": 0,
    }

    # Simulate rename active->backup succeeds, but swap rebuild->active fails
    orig_rename = os.rename
    def faulty_rename(src, dst):
        orig_rename(src, dst)

    with patch.object(syncer, '_get_pg_conn') as mock_lock_pg, \
         patch.object(syncer, '_get_pg_migration_conn') as mock_mig_pg, \
         patch("os.rename", side_effect=faulty_rename), \
         patch("os.replace", side_effect=RuntimeError("Swap failure after backup rename")):

        mock_lock_cur = MagicMock()
        mock_lock_cur.fetchone.return_value = [True]
        mock_lock_pg.return_value.cursor.return_value.__enter__.return_value = mock_lock_cur

        mock_mig_cur = MagicMock()
        mock_mig_cur.fetchone.return_value = mock_status
        mock_mig_cur.fetchall.return_value = []
        mock_mig_pg.return_value.cursor.return_value.__enter__.return_value = mock_mig_cur

        with pytest.raises(ProjectionRebuildFailedError):
            syncer.rebuild_projection_with_atomic_swap()

        # Backup must be restored to active DB
        assert sqlite_path.exists()
        verify_conn = sqlite3.connect(str(sqlite_path))
        try:
            cp = verify_conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'").fetchone()
            assert cp[0] == 100
        finally:
            verify_conn.close()

def test_post_swap_validation_failure_restores_backup(tmp_path):
    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, "postgresql://mock")
    
    conn = syncer._get_sqlite_conn()
    conn.execute("UPDATE projection_checkpoint SET last_contiguous_event_id = 100 WHERE projection_name = 'harness_sqlite'")
    conn.commit()
    conn.close()

    mock_status = {
        "high_water_event_id": 250,
        "projection_schema_version": "1.0",
        "generation_id": "gen-999",
        "pending_count": 0,
        "dead_letter_count": 0,
    }

    with patch.object(syncer, '_get_pg_conn') as mock_lock_pg, \
         patch.object(syncer, '_get_pg_migration_conn') as mock_mig_pg:

        mock_lock_cur = MagicMock()
        mock_lock_cur.fetchone.return_value = [True]
        mock_lock_pg.return_value.cursor.return_value.__enter__.return_value = mock_lock_cur

        mock_mig_cur = MagicMock()
        mock_mig_cur.fetchone.return_value = mock_status
        mock_mig_cur.fetchall.return_value = []
        mock_mig_pg.return_value.cursor.return_value.__enter__.return_value = mock_mig_cur

        # Corrupt the temp rebuild file right before swap so post-swap integrity check fails
        orig_replace = os.replace
        def corrupt_before_swap(src, dst):
            with open(src, "wb") as f:
                f.write(b"CORRUPTED REBUILD FILE")
            orig_replace(src, dst)

        with patch("os.replace", side_effect=corrupt_before_swap):
            with pytest.raises(ProjectionRebuildValidationFailedError):
                syncer.rebuild_projection_with_atomic_swap()

        # Backup must be restored to active DB with original watermark 100
        assert sqlite_path.exists()
        verify_conn = sqlite3.connect(str(sqlite_path))
        try:
            cp = verify_conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'").fetchone()
            assert cp[0] == 100
        finally:
            verify_conn.close()

def test_corrupted_active_db_rebuilds_cleanly(tmp_path):
    sqlite_path = tmp_path / "harness.db"
    sqlite_path.write_bytes(b"CORRUPTED NOT A SQLITE DATABASE FILE HEADER")
    syncer = SQLiteProjectionSynchronizer(sqlite_path, "postgresql://mock")

    mock_status = {
        "high_water_event_id": 300,
        "projection_schema_version": "1.0",
        "generation_id": "gen-300",
        "pending_count": 0,
        "dead_letter_count": 0,
    }

    with patch.object(syncer, '_get_pg_conn') as mock_lock_pg, \
         patch.object(syncer, '_get_pg_migration_conn') as mock_mig_pg:

        mock_lock_cur = MagicMock()
        mock_lock_cur.fetchone.return_value = [True]
        mock_lock_pg.return_value.cursor.return_value.__enter__.return_value = mock_lock_cur

        mock_mig_cur = MagicMock()
        mock_mig_cur.fetchone.return_value = mock_status
        mock_mig_cur.fetchall.return_value = []
        mock_mig_pg.return_value.cursor.return_value.__enter__.return_value = mock_mig_cur

        receipt = syncer.rebuild_projection_with_atomic_swap()
        assert receipt["rebuild_status"] == "SUCCESS"
        assert receipt["high_water"] == 300

        # Verify active database is now clean valid SQLite
        verify_conn = sqlite3.connect(str(sqlite_path))
        try:
            row = verify_conn.execute("PRAGMA integrity_check;").fetchone()
            assert row[0] == "ok"
        finally:
            verify_conn.close()

def test_rebuild_lease_lost_aborts_without_swap(tmp_path):
    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, "postgresql://mock")
    
    conn = syncer._get_sqlite_conn()
    conn.execute("UPDATE projection_checkpoint SET last_contiguous_event_id = 50 WHERE projection_name = 'harness_sqlite'")
    conn.commit()
    conn.close()

    with patch.object(syncer, '_get_pg_conn') as mock_lock_pg:
        mock_lock_cur = MagicMock()
        mock_lock_cur.fetchone.return_value = [False] # Advisory lock denied
        mock_lock_pg.return_value.cursor.return_value.__enter__.return_value = mock_lock_cur

        with pytest.raises(ProjectionFileLockedError):
            syncer.rebuild_projection_with_atomic_swap()

        # Active DB remains untouched with watermark 50
        verify_conn = sqlite3.connect(str(sqlite_path))
        try:
            cp = verify_conn.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'").fetchone()
            assert cp[0] == 50
        finally:
            verify_conn.close()

def test_schema_mismatch_marks_rebuild_required(tmp_path):
    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, "postgresql://mock")
    
    conn = syncer._get_sqlite_conn()
    conn.execute("UPDATE projection_checkpoint SET projection_schema_version = '1.0' WHERE projection_name = 'harness_sqlite'")
    conn.commit()
    conn.close()

    mock_pg_status = {
        "high_water_event_id": 100,
        "projection_schema_version": "2.0",
        "generation_id": "gen-100",
        "pending_count": 0,
        "dead_letter_count": 0
    }

    with patch.object(syncer, '_get_pg_conn') as mock_pg:
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = mock_pg_status
        mock_pg.return_value.cursor.return_value.__enter__.return_value = mock_cursor

        status = syncer.check_projection_freshness()
        assert "PROJECTION_SCHEMA_MISMATCH" in status["issues"]
        assert status["fresh"] is False

        with pytest.raises(ProjectionSchemaMismatchError) as exc:
            syncer.require_fresh_projection()
        assert exc.value.code == "PROJECTION_SCHEMA_MISMATCH"

def test_generation_mismatch_blocks_ready(tmp_path):
    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, "postgresql://mock")
    
    conn = syncer._get_sqlite_conn()
    conn.execute("UPDATE projection_checkpoint SET generation_id = 'gen-old' WHERE projection_name = 'harness_sqlite'")
    conn.commit()
    conn.close()

    mock_pg_status = {
        "high_water_event_id": 0,
        "projection_schema_version": "1.0",
        "generation_id": "gen-new",
        "pending_count": 0,
        "dead_letter_count": 0,
    }

    with patch.object(syncer, '_get_pg_conn') as mock_pg:
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = mock_pg_status
        mock_pg.return_value.cursor.return_value.__enter__.return_value = mock_cursor

        with pytest.raises(ProjectionGenerationMismatchError) as exc:
            syncer.require_fresh_projection()
        assert exc.value.code == "PROJECTION_GENERATION_MISMATCH"

def test_backup_removed_only_after_reopen_validation(tmp_path):
    sqlite_path = tmp_path / "harness.db"
    syncer = SQLiteProjectionSynchronizer(sqlite_path, "postgresql://mock")
    
    conn = syncer._get_sqlite_conn()
    conn.close()

    mock_status = {
        "high_water_event_id": 100,
        "projection_schema_version": "1.0",
        "generation_id": "gen-1",
        "pending_count": 0,
        "dead_letter_count": 0,
    }


    with patch.object(syncer, '_get_pg_conn') as mock_lock_pg, \
         patch.object(syncer, '_get_pg_migration_conn') as mock_mig_pg:

        mock_lock_cur = MagicMock()
        mock_lock_cur.fetchone.return_value = [True]
        mock_lock_pg.return_value.cursor.return_value.__enter__.return_value = mock_lock_cur

        mock_mig_cur = MagicMock()
        mock_mig_cur.fetchone.return_value = mock_status
        mock_mig_cur.fetchall.return_value = []
        mock_mig_pg.return_value.cursor.return_value.__enter__.return_value = mock_mig_cur

        receipt = syncer.rebuild_projection_with_atomic_swap()
        assert receipt["rebuild_status"] == "SUCCESS"

        # Verify harness.db.backup no longer exists after successful reopen validation
        backup_path = tmp_path / "harness.db.backup"
        assert not backup_path.exists()
