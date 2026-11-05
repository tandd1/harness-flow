"""
test_execution_receipt_outcomes.py

Verifies that execution_service._write_receipt emits the correct outcome
classification:
  STATE_ADVANCED         — task lifecycle state changed between prev and current
  STAGE_ADVANCED         — stage checkpoint advanced but task state unchanged
  IDEMPOTENT_NO_CHANGE   — both task state and stages unchanged
  EXECUTION_FAILED       — is_success=False
"""
import json
from pathlib import Path
from unittest.mock import MagicMock

from nautilus_harness_runtime.execution_service import ExecutionService


# ---------------------------------------------------------------------------
# Minimal fixture helpers
# ---------------------------------------------------------------------------

def _make_graph_with_stages(stages: list[str]):
    """Build a minimal StageGraph-like mock with get_topological_order()."""
    g = MagicMock()
    g.get_topological_order.return_value = stages
    return g


def _make_service(tmp_path: Path) -> ExecutionService:
    """Construct ExecutionService with enough mocks to call _write_receipt."""
    task_id = "test-receipt-task"
    run_id = "run_test001"

    service = ExecutionService.__new__(ExecutionService)
    service.task_id = task_id
    service.run_id = run_id
    service.root_dir = tmp_path
    service.run_dir = tmp_path / "reports" / run_id
    service.reports_dir = service.run_dir
    service.run_dir.mkdir(parents=True, exist_ok=True)
    service.checkpoint_store = MagicMock()
    return service


def _make_checkpoint_with_stages(stages: list[str], statuses: dict[str, str]) -> MagicMock:
    """Return a checkpoint mock whose .stages[name].status returns the given mapping."""
    cp = MagicMock()
    stage_mocks = {}
    for s in stages:
        sm = MagicMock()
        sm.status = statuses.get(s, "none")
        stage_mocks[s] = sm
    cp.stages = stage_mocks
    return cp


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestReceiptOutcomes:
    """Each test validates one outcome value in the written receipt JSON."""

    def _read_receipt(self, service: ExecutionService) -> dict:
        path = service.run_dir / "execution_receipt.json"
        with open(path) as f:
            return json.load(f)

    # ------------------------------------------------------------------
    # STATE_ADVANCED: task state changed
    # ------------------------------------------------------------------
    def test_state_advanced_when_task_state_changes(self, tmp_path):
        service = _make_service(tmp_path)
        stages = ["preflight", "analyze"]
        graph = _make_graph_with_stages(stages)

        # stages_before: preflight was PASS, analyze was not
        stages_before = {"preflight": "PASS", "analyze": "none"}

        # After: both PASS (all done)
        cp_after = _make_checkpoint_with_stages(stages, {"preflight": "PASS", "analyze": "PASS"})
        service.checkpoint_store.load_checkpoint.return_value = cp_after

        service._write_receipt(
            graph, stages_before, "cycle", is_success=True,
            previous_task_state="open",
            current_task_state="READY_FOR_OWNER_REVIEW",
            stages_executed=["analyze"],
            lifecycle_event_ids=[42],
        )
        receipt = self._read_receipt(service)
        assert receipt["outcome"] == "STATE_ADVANCED", f"Expected STATE_ADVANCED, got {receipt['outcome']}"
        assert receipt["previous_task_state"] == "open"
        assert receipt["current_task_state"] == "READY_FOR_OWNER_REVIEW"
        assert receipt["lifecycle_event_ids"] == ["42"]

    # ------------------------------------------------------------------
    # STAGE_ADVANCED: stage moved forward, task state unchanged
    # ------------------------------------------------------------------
    def test_stage_advanced_when_only_stage_changes(self, tmp_path):
        service = _make_service(tmp_path)
        stages = ["preflight", "analyze", "specify"]
        graph = _make_graph_with_stages(stages)

        stages_before = {"preflight": "PASS", "analyze": "none", "specify": "none"}
        cp_after = _make_checkpoint_with_stages(
            stages,
            {"preflight": "PASS", "analyze": "PASS", "specify": "none"},
        )
        service.checkpoint_store.load_checkpoint.return_value = cp_after

        service._write_receipt(
            graph, stages_before, "cycle", is_success=True,
            previous_task_state="open",
            current_task_state="open",  # state unchanged
            stages_executed=["analyze"],
            lifecycle_event_ids=[],
        )
        receipt = self._read_receipt(service)
        assert receipt["outcome"] == "STAGE_ADVANCED", f"Expected STAGE_ADVANCED, got {receipt['outcome']}"
        assert receipt["previous_task_state"] == "open"
        assert receipt["current_task_state"] == "open"
        assert receipt["lifecycle_event_ids"] == []

    # ------------------------------------------------------------------
    # IDEMPOTENT_NO_CHANGE: already at target state, nothing happened
    # ------------------------------------------------------------------
    def test_idempotent_no_change_when_already_at_target(self, tmp_path):
        service = _make_service(tmp_path)
        stages = ["preflight", "analyze"]
        graph = _make_graph_with_stages(stages)

        # All stages already PASS before and after
        stages_before = {"preflight": "PASS", "analyze": "PASS"}
        cp_after = _make_checkpoint_with_stages(stages, {"preflight": "PASS", "analyze": "PASS"})
        service.checkpoint_store.load_checkpoint.return_value = cp_after

        service._write_receipt(
            graph, stages_before, "cycle", is_success=True,
            previous_task_state="READY_FOR_OWNER_REVIEW",
            current_task_state="READY_FOR_OWNER_REVIEW",  # same state
            stages_executed=[],
            lifecycle_event_ids=[],
        )
        receipt = self._read_receipt(service)
        assert receipt["outcome"] == "IDEMPOTENT_NO_CHANGE", f"Expected IDEMPOTENT_NO_CHANGE, got {receipt['outcome']}"
        assert receipt["lifecycle_event_ids"] == []

    # ------------------------------------------------------------------
    # EXECUTION_FAILED: is_success=False overrides everything
    # ------------------------------------------------------------------
    def test_execution_failed_on_failure(self, tmp_path):
        service = _make_service(tmp_path)
        stages = ["preflight"]
        graph = _make_graph_with_stages(stages)
        stages_before = {"preflight": "none"}
        cp_after = _make_checkpoint_with_stages(stages, {"preflight": "FAIL"})
        service.checkpoint_store.load_checkpoint.return_value = cp_after

        service._write_receipt(
            graph, stages_before, "cycle", is_success=False,
            previous_task_state="open",
            current_task_state="open",
            stages_executed=[],
            lifecycle_event_ids=[],
        )
        receipt = self._read_receipt(service)
        assert receipt["outcome"] == "EXECUTION_FAILED"

    # ------------------------------------------------------------------
    # Negative: lifecycle_event_ids must be empty on IDEMPOTENT_NO_CHANGE
    # ------------------------------------------------------------------
    def test_idempotent_no_change_has_no_lifecycle_events(self, tmp_path):
        service = _make_service(tmp_path)
        stages = ["preflight"]
        graph = _make_graph_with_stages(stages)
        stages_before = {"preflight": "PASS"}
        cp_after = _make_checkpoint_with_stages(stages, {"preflight": "PASS"})
        service.checkpoint_store.load_checkpoint.return_value = cp_after

        service._write_receipt(
            graph, stages_before, "cycle", is_success=True,
            previous_task_state="READY_FOR_OWNER_REVIEW",
            current_task_state="READY_FOR_OWNER_REVIEW",
            stages_executed=[],
            lifecycle_event_ids=[],  # must stay empty
        )
        receipt = self._read_receipt(service)
        assert receipt["outcome"] == "IDEMPOTENT_NO_CHANGE"
        assert receipt["lifecycle_event_ids"] == [], \
            "An idempotent run must not record new lifecycle events"
