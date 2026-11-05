"""
harness/tests/unit/test_postgres_lifecycle_repository.py

Unit tests for PostgresLifecycleRepository (WP2).
Verifies atomic CAS state machine transitions, transactional outbox, idempotency logging,
insert-only execution binding, and selected_run_id authority enforcement.
"""

import pytest
from nautilus_harness_runtime.errors import (
    ConcurrentModificationError,
    DuplicateOperationError,
    IdempotencyPayloadConflictError,
    SelectedRunAuthorityError,
)
from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import (
    FakePostgresLifecycleRepository,
)


def test_task_creation_and_happy_path_cas_transitions():
    repo = FakePostgresLifecycleRepository()
    task = repo.create_task("TASK-100", initial_state="DRAFT")
    assert task.current_state == "DRAFT"

    # DRAFT -> ANALYZED
    task = repo.transition_task_state(
        task_id="TASK-100",
        expected_current_state="DRAFT",
        new_state="ANALYZED",
        idempotency_key="idemp-101",
        payload={"intent": "analysis"}
    )
    assert task.current_state == "ANALYZED"
    assert len(repo.lifecycle_events) == 1
    assert len(repo.transactional_outbox) == 1

    # ANALYZED -> SPECIFIED
    task = repo.transition_task_state(
        task_id="TASK-100",
        expected_current_state="ANALYZED",
        new_state="SPECIFIED",
        idempotency_key="idemp-102",
        payload={"spec": "frozen"}
    )
    assert task.current_state == "SPECIFIED"


def test_cas_concurrency_failure_raises_error():
    repo = FakePostgresLifecycleRepository()
    repo.create_task("TASK-200", initial_state="DRAFT")

    # Mismatched expected state (expected ANALYZED, but current is DRAFT)
    with pytest.raises(ConcurrentModificationError) as exc_info:
        repo.transition_task_state(
            task_id="TASK-200",
            expected_current_state="ANALYZED",
            new_state="SPECIFIED",
            idempotency_key="idemp-201",
            payload={}
        )
    assert "CAS_FAILED" in str(exc_info.value)


def test_idempotency_reexecution_and_conflict_detection():
    repo = FakePostgresLifecycleRepository()
    repo.create_task("TASK-300", initial_state="DRAFT")

    # First call
    t1 = repo.transition_task_state(
        task_id="TASK-300",
        expected_current_state="DRAFT",
        new_state="ANALYZED",
        idempotency_key="idemp-301",
        payload={"param": "v1"}
    )
    assert t1.current_state == "ANALYZED"
    assert len(repo.lifecycle_events) == 1

    # Exact duplicate call with same idempotency_key + same payload -> returns cached result
    t2 = repo.transition_task_state(
        task_id="TASK-300",
        expected_current_state="DRAFT",  # even if current state is now ANALYZED
        new_state="ANALYZED",
        idempotency_key="idemp-301",
        payload={"param": "v1"}
    )
    assert t2.current_state == "ANALYZED"
    assert len(repo.lifecycle_events) == 1  # No duplicate event created

    # Conflicting call with same idempotency_key + different payload -> raises error
    with pytest.raises(IdempotencyPayloadConflictError):
        repo.transition_task_state(
            task_id="TASK-300",
            expected_current_state="DRAFT",
            new_state="ANALYZED",
            idempotency_key="idemp-301",
            payload={"param": "DIFFERENT"}
        )


def test_execution_binding_insert_only_constraint():
    repo = FakePostgresLifecycleRepository()
    repo.create_task("TASK-400", "OWNER_APPROVED")
    repo.create_run("RUN-400-01", "TASK-400", "PREPARED")

    binding = {"run_id": "RUN-400-01", "task_id": "TASK-400", "binding_sha256": "abc123"}
    repo.insert_execution_binding("RUN-400-01", "TASK-400", binding)
    assert "RUN-400-01" in repo.execution_bindings

    # Re-inserting binding for same run MUST raise DuplicateOperationError
    with pytest.raises(DuplicateOperationError):
        repo.insert_execution_binding("RUN-400-01", "TASK-400", binding)


def test_selected_run_id_authority_gate_enforcement():
    repo = FakePostgresLifecycleRepository()
    repo.create_task("TASK-500", initial_state="ACTIVE")
    repo.create_run("RUN-500-A", "TASK-500", "EXECUTING")
    repo.create_run("RUN-500-B", "TASK-500", "READY")

    # Case 1: Transition task to READY_FOR_OWNER_REVIEW without setting selected_run_id -> REJECTED
    with pytest.raises(SelectedRunAuthorityError) as exc_info:
        repo.transition_task_state(
            task_id="TASK-500",
            expected_current_state="ACTIVE",
            new_state="READY_FOR_OWNER_REVIEW",
            idempotency_key="idemp-501",
            payload={},
            executing_run_id="RUN-500-A"
        )
    assert "has no designated selected_run_id" in str(exc_info.value)

    # Set selected_run_id to RUN-500-A (which is still EXECUTING, not READY)
    repo.set_selected_run("TASK-500", "RUN-500-A")

    # Case 2: Transition task when selected_run_id is NOT in READY state -> REJECTED
    with pytest.raises(SelectedRunAuthorityError) as exc_info:
        repo.transition_task_state(
            task_id="TASK-500",
            expected_current_state="ACTIVE",
            new_state="READY_FOR_OWNER_REVIEW",
            idempotency_key="idemp-502",
            payload={},
            executing_run_id="RUN-500-A"
        )
    assert "is not in READY state" in str(exc_info.value)

    # Transition RUN-500-A through lifecycle to READY
    repo.transition_run_state("RUN-500-A", "EXECUTING", "VERIFIED", "idemp-r1", {})
    repo.transition_run_state("RUN-500-A", "VERIFIED", "FINALIZING", "idemp-r2", {})
    repo.transition_run_state("RUN-500-A", "FINALIZING", "READY", "idemp-r3", {})

    # Case 3: Transition task when selected_run_id IS in READY state -> SUCCEEDS
    task = repo.transition_task_state(
        task_id="TASK-500",
        expected_current_state="ACTIVE",
        new_state="READY_FOR_OWNER_REVIEW",
        idempotency_key="idemp-503",
        payload={},
        executing_run_id="RUN-500-A"
    )
    assert task.current_state == "READY_FOR_OWNER_REVIEW"
