import pytest
from unittest.mock import MagicMock, patch
from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.application.lifecycle_command_service import LifecycleCommandService

def test_sequential_lifecycle_transitions(tmp_path):
    # Mock HarnessRepository
    with patch("nautilus_harness_runtime.application.lifecycle_command_service.HarnessRepository") as MockRepo:
        mock_repo = MockRepo.return_value
        
        # Test transition sequence: open -> PREPARED -> EXECUTING -> VERIFYING -> READY_FOR_OWNER_REVIEW -> CLOSED_WITH_EVIDENCE -> COMPLETED
        service = LifecycleCommandService(tmp_path)
        
        # 1. Transition open -> PREPARED
        mock_repo.get_story_lifecycle_state.return_value = "open"
        mock_repo._get_pg_conn.return_value = MagicMock()
        with patch.object(service, "_get_latest_event_id", return_value=101):
            event_id = service.transition_task("story-123", "PREPARED")
            assert event_id == 101

            # 2. Transition PREPARED -> EXECUTING
            mock_repo.get_story_lifecycle_state.return_value = "PREPARED"
            event_id = service.transition_task("story-123", "EXECUTING")
            assert event_id == 101

            # 3. Transition EXECUTING -> VERIFYING
            mock_repo.get_story_lifecycle_state.return_value = "EXECUTING"
            event_id = service.transition_task("story-123", "VERIFYING")
            assert event_id == 101

            # 4. Transition VERIFYING -> READY_FOR_OWNER_REVIEW
            mock_repo.get_story_lifecycle_state.return_value = "VERIFYING"
            event_id = service.transition_task("story-123", "READY_FOR_OWNER_REVIEW")
            assert event_id == 101

            # 5. Transition READY_FOR_OWNER_REVIEW -> CLOSED_WITH_EVIDENCE
            mock_repo.get_story_lifecycle_state.return_value = "READY_FOR_OWNER_REVIEW"
            event_id = service.transition_task("story-123", "CLOSED_WITH_EVIDENCE")
            assert event_id == 101

            # 6. Transition CLOSED_WITH_EVIDENCE -> COMPLETED
            mock_repo.get_story_lifecycle_state.return_value = "CLOSED_WITH_EVIDENCE"
            event_id = service.transition_task("story-123", "COMPLETED")
            assert event_id == 101

def test_invalid_lifecycle_transition_blocks(tmp_path):
    with patch("nautilus_harness_runtime.application.lifecycle_command_service.HarnessRepository") as MockRepo:
        mock_repo = MockRepo.return_value
        service = LifecycleCommandService(tmp_path)
        
        # Try invalid transition: PREPARED -> CLOSED_WITH_EVIDENCE (skipping EXECUTING, VERIFYING, etc.)
        mock_repo.get_story_lifecycle_state.return_value = "PREPARED"
        mock_repo._get_pg_conn.return_value = MagicMock()
        
        with pytest.raises(PolicyViolationError) as exc_info:
            service.transition_task("story-123", "CLOSED_WITH_EVIDENCE")
        assert "INVALID_LIFECYCLE_TRANSITION" in str(exc_info.value)

def test_reopen_task_writes_receipt(tmp_path):
    with patch("nautilus_harness_runtime.application.lifecycle_command_service.HarnessRepository") as MockRepo:
        mock_repo = MockRepo.return_value
        service = LifecycleCommandService(tmp_path)
        
        mock_repo.get_story_lifecycle_state.return_value = "READY_FOR_OWNER_REVIEW"
        mock_repo._get_pg_conn.return_value = MagicMock()
        
        with patch.object(service, "_get_latest_event_id", return_value=404):
            event_id = service.reopen_task(
                task_id="story-123",
                reason_code="REBUILD_REQUESTED",
                actor="Owner",
                evidence="Need new candidate build."
            )
            assert event_id == 404
            
            # Check receipt is written
            receipt_file = tmp_path / "reports" / "story-123" / "reopen_receipt.json"
            assert receipt_file.exists()
            
            import json
            with open(receipt_file, "r") as f:
                data = json.load(f)
            assert data["reason_code"] == "REBUILD_REQUESTED"
            assert data["actor"] == "Owner"
            assert data["source_state"] == "READY_FOR_OWNER_REVIEW"
            assert data["target_state"] == "open"
