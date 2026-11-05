import pytest
import sqlite3
from unittest.mock import MagicMock, patch

from nautilus_harness_runtime.application.lifecycle_command_service import LifecycleCommandService
from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer, UnknownAggregateTypeError
from nautilus_harness_runtime.application.doctor_service import DoctorService
from nautilus_harness_runtime.errors import PolicyViolationError


# ---------------------------------------------------------------------------
# 1. LifecycleCommandService Transition Tests
# ---------------------------------------------------------------------------

@patch("nautilus_harness_runtime.repositories.harness_repository.HarnessRepository.get_story_lifecycle_state")
@patch("nautilus_harness_runtime.repositories.harness_repository.HarnessRepository._get_pg_conn")
def test_lifecycle_command_service_transitions(mock_get_conn, mock_get_state, tmp_path):
    # Setup mock connection and cursor
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_get_conn.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur
    
    service = LifecycleCommandService(tmp_path)
    
    # Happy path transition: VERIFYING -> READY_FOR_OWNER_REVIEW
    mock_get_state.return_value = "VERIFYING"
    mock_cur.fetchone.return_value = (98765,) # Mock returned event_id
    
    event_id = service.transition_task("test-task-id", "READY_FOR_OWNER_REVIEW")
    assert event_id == 98765
    assert mock_cur.execute.call_count >= 2 # Updates story_lifecycle and story_packets
    
    # Idempotent transition: READY_FOR_OWNER_REVIEW -> READY_FOR_OWNER_REVIEW
    mock_get_state.return_value = "READY_FOR_OWNER_REVIEW"
    mock_cur.reset_mock()
    event_id = service.transition_task("test-task-id", "READY_FOR_OWNER_REVIEW")
    assert event_id == 98765
    assert mock_cur.execute.call_count == 1 # Only calls _get_latest_event_id, no UPDATE/INSERT
    
    # Invalid transition: open -> COMPLETED directly without owner review
    mock_get_state.return_value = "open"
    with pytest.raises(PolicyViolationError) as exc_info:
        service.transition_task("test-task-id", "COMPLETED")
    assert "INVALID_LIFECYCLE_TRANSITION" in str(exc_info.value)


# ---------------------------------------------------------------------------
# 2. SQLiteProjection Unknown Aggregate and Allowlist Tests
# ---------------------------------------------------------------------------

def test_sqlite_projection_aggregate_safety(tmp_path):
    sqlite_path = tmp_path / "harness.db"
    
    # Create empty SQLite database for testing
    sqlite_conn = sqlite3.connect(str(sqlite_path))
    sqlite_conn.execute("CREATE TABLE IF NOT EXISTS applied_events (event_id INTEGER PRIMARY KEY, hash TEXT);")
    sqlite_conn.close()
    
    sync = SQLiteProjectionSynchronizer(sqlite_path, "postgresql://user:pass@localhost:5432/db")
    
    # Test unhandled but allowed aggregate (e.g. story_lifecycle) -> skips cleanly
    allowed_event = {
        "event_id": 101,
        "aggregate_type": "story_lifecycle",
        "aggregate_id": "test-task-1",
        "event_kind": "SNAPSHOT",
        "payload": {"story_id": "test-task-1", "state": "open"}
    }
    
    sqlite_conn = sqlite3.connect(str(sqlite_path))
    # Should skip allowed type without raising any error
    sync._apply_event(sqlite_conn, allowed_event)
    sqlite_conn.close()
    
    # Test completely unknown aggregate -> raises UnknownAggregateTypeError
    unknown_event = {
        "event_id": 102,
        "aggregate_type": "completely_unknown_type",
        "aggregate_id": "test-task-1",
        "event_kind": "SNAPSHOT",
        "payload": {"story_id": "test-task-1"}
    }
    
    sqlite_conn = sqlite3.connect(str(sqlite_path))
    with pytest.raises(UnknownAggregateTypeError) as exc_info:
        sync._apply_event(sqlite_conn, unknown_event)
    assert "UNKNOWN_AGGREGATE_TYPE" in str(exc_info.value)
    sqlite_conn.close()


# ---------------------------------------------------------------------------
# 3. Doctor Program Resolution Tests (Generic task mappings)
# ---------------------------------------------------------------------------

def test_doctor_program_resolution_fallback(tmp_path):
    # Setup test workspace config directories
    harness_config_dir = tmp_path / "harness" / "config"
    harness_config_dir.mkdir(parents=True, exist_ok=True)
    
    # Write a test runtime_registry.yaml containing mappings for different programs
    registry_data = {
        "legacy_task_program_mapping": {
            "test-nva-task": {
                "program_id": "NVA-2",
                "phase_id": "NVA-2C",
                "manifest": "docs/implementation/NVA-2/MANIFEST.yaml"
            },
            "test-cba-task": {
                "program_id": "CBA",
                "phase_id": "CBA-1",
                "manifest": "docs/implementation/CBA/MANIFEST.yaml"
            },
            "test-generic-task": {
                "program_id": "NHR-MAINT",
                "phase_id": "NHR-CLI-1",
                "manifest": "docs/implementation/NHR/MANIFEST.yaml"
            }
        }
    }
    
    import yaml
    with open(harness_config_dir / "runtime_registry.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump(registry_data, f)
        
    doctor = DoctorService(tmp_path)
    
    # Resolve CBA task via registry
    context = doctor._resolve_program_context("test-cba-task")
    assert context["program_id"] == "CBA"
    assert context["phase_id"] == "CBA-1"
    assert context["manifest"] == "docs/implementation/CBA/MANIFEST.yaml"
    
    # Resolve maintenance task via registry
    context = doctor._resolve_program_context("test-generic-task")
    assert context["program_id"] == "NHR-MAINT"
    assert context["phase_id"] == "NHR-CLI-1"
    
    # Unknown task -> raises ValueError
    with pytest.raises(ValueError) as exc_info:
        doctor._resolve_program_context("invalid-task-not-in-registry")
    assert "PROGRAM_CONTEXT_NOT_FOUND" in str(exc_info.value)
