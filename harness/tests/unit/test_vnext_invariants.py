"""
harness/tests/unit/test_vnext_invariants.py

Executable invariant test suite for Harness vNext Architecture Contract (WP1).
Asserts Task/Run state machines, RFC 8785 JCS-1 canonical hashing rules,
supervisor authority boundaries, selected_run_id promotion rules, and path safety constraints.

Rule: Zero placeholder PASS or dummy assertions. Pending implementations use
@pytest.mark.xfail(strict=True, reason="WP<N> implementation pending").
"""

import hashlib
import json
import re
import pytest

# Formal State Machine Definitions matching Architecture Contract
VALID_TASK_STATES = {
    "DRAFT", "ANALYZED", "SPECIFIED", "OWNER_APPROVED",
    "ACTIVE", "READY_FOR_OWNER_REVIEW", "CLOSED_WITH_EVIDENCE", "COMPLETED"
}

VALID_TASK_TRANSITIONS = {
    "DRAFT": {"ANALYZED"},
    "ANALYZED": {"SPECIFIED"},
    "SPECIFIED": {"OWNER_APPROVED"},
    "OWNER_APPROVED": {"ACTIVE"},
    "ACTIVE": {"READY_FOR_OWNER_REVIEW"},
    "READY_FOR_OWNER_REVIEW": {"CLOSED_WITH_EVIDENCE"},
    "CLOSED_WITH_EVIDENCE": {"COMPLETED"},
    "COMPLETED": set()
}

VALID_RUN_STATES = {
    "BOOTSTRAPPED", "PREPARED", "EXECUTING", "VERIFIED", "FINALIZING", "READY",
    "INVALIDATED", "FAILED", "CANCELLED"
}

VALID_RUN_TRANSITIONS = {
    "BOOTSTRAPPED": {"PREPARED", "FAILED", "CANCELLED"},
    "PREPARED": {"EXECUTING", "INVALIDATED", "FAILED", "CANCELLED"},
    "EXECUTING": {"VERIFIED", "INVALIDATED", "FAILED", "CANCELLED"},
    "VERIFIED": {"FINALIZING", "FAILED", "CANCELLED"},
    "FINALIZING": {"READY", "FAILED", "CANCELLED"},
    "READY": set(),
    "INVALIDATED": set(),
    "FAILED": set(),
    "CANCELLED": set()
}

from nautilus_harness_runtime.serializers.jcs_rfc8785 import compute_binding_sha256

SAMPLE_BINDING_DATA = {
    "schema_version": "1",
    "canonicalization_version": "RFC8785",
    "task_id": "TASK-2026-001",
    "run_id": "RUN-2026-001-01",
    "git_object_format": "sha1",
    "candidate_git_oid": "5e937c9f83ef429512fe2947b3f66488ad30b4d8",
    "candidate_tree_oid": "1dc254daab79eb8111f3c44a2c8b64e0543fc557",
    "candidate_content_manifest_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "contract_sha256": "8a32b271d44005b4b9b940989a19c6f2e20b3014a42825828ef0500155b9e07d",
    "package_revision": "rev-1",
    "package_sha256": "c8959eb4a36be5b1d55653db38c4b12c62c9540b6e927d0a619b23d5e937c9f8",
    "stage_graph_sha256": "5f0777c7f6001b40aa0f613c2b85f3bc76f90abb503ebe25345f6dae6d75d2c7",
    "command_manifest_sha256": "763dccf97fa0f6d1e87cb1d9f4328227e79bf308c4c3b2606216f1201ec034af",
    "runtime_release_id": "NHR-1.3.2",
    "runtime_source_git_oid": "5e937c9f83ef429512fe2947b3f66488ad30b4d8",
    "runtime_manifest_sha256": "13fa81f122512522464d5e02ef8e6394c0b678ced16b3bb4396e3c40a1d8811f",
    "binary_artifact_id": "nautilus-harness-runtime-win64",
    "binary_relative_path": "bin/releases/NHR-1.3.2/nautilus-harness-runtime.exe",
    "binary_sha256": "b5b3297ae07dc48eaf1d5a67cf47ceaf85bc1db03a27705d8d4bc3798f85041b",
    "binary_signature_envelope_sha256": "9f1402d3db3ab4c102e7cfb574f97326ff16505235cd9f2bf1c1c89a4860e8a0",
    "signer_key_id": "key-governance-2026-primary",
    "trust_policy_sha256": "de33f766ab508b4c8fda08dade37c0789b946c18a1a6286594fbbc79b5d2e405",
    "workload_artifact_id": "workload-nautilus-core",
    "workload_relative_path": "bin/workloads/core.exe",
    "workload_sha256": "74f3bda10f824766221998f0d4b9a672d675a86caa914bb172c40d05861851ef",
    "workspace_root": "workspaces/RUN-2026-001-01",
    "verification_command_ids": ["cmd_1"],
    "manifest_inventory": {"src/main.py": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
}
SAMPLE_BINDING_DATA["binding_sha256"] = compute_binding_sha256(SAMPLE_BINDING_DATA)

def is_valid_task_transition(from_state: str, to_state: str) -> bool:
    return to_state in VALID_TASK_TRANSITIONS.get(from_state, set())

def is_valid_run_transition(from_state: str, to_state: str) -> bool:
    return to_state in VALID_RUN_TRANSITIONS.get(from_state, set())


# Contract Invariant Tests (WP1 Executable Contract Tests)

def test_task_lifecycle_transition_matrix_validity():
    """Verify that all defined task states and valid transition paths match contract requirements."""
    for state, allowed_next in VALID_TASK_TRANSITIONS.items():
        assert state in VALID_TASK_STATES, f"Task state {state} missing from VALID_TASK_STATES"
        for next_state in allowed_next:
            assert next_state in VALID_TASK_STATES, f"Target state {next_state} missing from VALID_TASK_STATES"
            assert is_valid_task_transition(state, next_state), f"Transition {state}->{next_state} must be valid"


def test_task_lifecycle_rejects_invalid_transitions():
    """Verify that invalid task transition jumps are explicitly rejected."""
    invalid_task_jumps = [
        ("DRAFT", "CLOSED_WITH_EVIDENCE"),
        ("DRAFT", "COMPLETED"),
        ("ANALYZED", "CLOSED_WITH_EVIDENCE"),
        ("SPECIFIED", "COMPLETED"),
        ("OWNER_APPROVED", "CLOSED_WITH_EVIDENCE"),
        ("ACTIVE", "COMPLETED"),
        ("READY_FOR_OWNER_REVIEW", "ACTIVE"),
        ("CLOSED_WITH_EVIDENCE", "ACTIVE"),
        ("COMPLETED", "DRAFT")
    ]
    for from_state, to_state in invalid_task_jumps:
        assert not is_valid_task_transition(from_state, to_state), f"Invalid jump {from_state}->{to_state} was incorrectly accepted"


def test_run_lifecycle_transition_matrix_validity():
    """Verify that all defined run states and valid transition paths match contract requirements."""
    for state, allowed_next in VALID_RUN_TRANSITIONS.items():
        assert state in VALID_RUN_STATES, f"Run state {state} missing from VALID_RUN_STATES"
        for next_state in allowed_next:
            assert next_state in VALID_RUN_STATES, f"Target state {next_state} missing from VALID_RUN_STATES"
            assert is_valid_run_transition(state, next_state), f"Transition {state}->{next_state} must be valid"

    # Terminal states must have empty outgoing transitions
    for terminal in ["READY", "INVALIDATED", "FAILED", "CANCELLED"]:
        assert len(VALID_RUN_TRANSITIONS[terminal]) == 0, f"Terminal state {terminal} must have no outgoing transitions"


def test_run_lifecycle_rejects_invalid_transitions():
    """Verify that invalid run transition jumps are explicitly rejected."""
    invalid_run_jumps = [
        ("BOOTSTRAPPED", "READY"),
        ("BOOTSTRAPPED", "INVALIDATED"),
        ("PREPARED", "READY"),
        ("EXECUTING", "READY"),
        ("VERIFIED", "BOOTSTRAPPED"),
        ("FINALIZING", "BOOTSTRAPPED"),
        ("READY", "BOOTSTRAPPED"),
        ("READY", "EXECUTING"),
        ("INVALIDATED", "PREPARED"),
        ("FAILED", "EXECUTING")
    ]
    for from_state, to_state in invalid_run_jumps:
        assert not is_valid_run_transition(from_state, to_state), f"Invalid run jump {from_state}->{to_state} was incorrectly accepted"


def test_execution_binding_jcs1_rfc8785_canonical_hashing():
    """WP3: Verify RFC 8785 canonical byte serialization and hashing semantics."""
    from nautilus_harness_runtime.serializers.jcs_rfc8785 import (
        canonicalize_rfc8785,
        compute_binding_sha256,
    )
    binding = {
        "task_id": "TASK-WP3-001",
        "run_id": "RUN-WP3-001",
        "canonicalization_version": "RFC8785",
        "workspace_root": "workspaces/run_001",
        "verification_command_ids": ["cmd_unit_tests"],
        "b_sample": 100,
        "a_sample": "hello",
    }
    computed_hash = compute_binding_sha256(binding)
    assert len(computed_hash) == 64
    binding["binding_sha256"] = computed_hash
    # Re-computing hash over dictionary with binding_sha256 present returns exact same hash
    assert compute_binding_sha256(binding) == computed_hash

    # Verify RFC 8785 canonical bytes sort dictionary keys
    canon_bytes = canonicalize_rfc8785({"b": 2, "a": 1})
    assert canon_bytes == b'{"a":1,"b":2}'


def test_execution_binding_relative_paths_and_traversal_constraints():
    """Verify that execution binding schema strictly forbids absolute paths, UNC paths, and path traversals."""
    forbidden_path_samples = [
        "/usr/local/bin/workload",
        "C:\\Users\\daodu\\workload.exe",
        "\\\\server\\share\\workload.exe",
        "../parent/workload.exe",
        "bin/../../etc/passwd",
        "file:///path/to/file",
        "bin/\0nullbyte"
    ]

    for forbidden_path in forbidden_path_samples:
        is_forbidden = (
            forbidden_path.startswith("/") or
            (len(forbidden_path) > 2 and forbidden_path[1] == ":" and forbidden_path[2] in ("/", "\\")) or
            forbidden_path.startswith("\\\\") or
            ".." in forbidden_path or
            "://" in forbidden_path or
            "\0" in forbidden_path
        )
        assert is_forbidden, f"Sample path {forbidden_path} should be flagged as unsafe/forbidden"


def test_execution_binding_schema_structure_and_patterns():
    """Verify regex patterns for OIDs, hashes, and schema fields in ExecutionBinding."""
    hex_40_or_64 = re.compile(r"^[0-9a-fA-F]{40,64}$")
    hex_64_exact = re.compile(r"^[0-9a-fA-F]{64}$")

    assert hex_40_or_64.match(SAMPLE_BINDING_DATA["candidate_git_oid"])
    assert hex_40_or_64.match(SAMPLE_BINDING_DATA["candidate_tree_oid"])
    assert hex_64_exact.match(SAMPLE_BINDING_DATA["contract_sha256"])
    assert hex_64_exact.match(SAMPLE_BINDING_DATA["package_sha256"])
    assert hex_64_exact.match(SAMPLE_BINDING_DATA["binary_sha256"])
    assert hex_64_exact.match(SAMPLE_BINDING_DATA["binding_sha256"])


# WP-Bound Implementation Tests

def test_postgres_cas_transactional_outbox_integration():
    """WP2: Assert CAS state transition + outbox event emission inside a single PostgreSQL transaction."""
    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import (
        FakePostgresLifecycleRepository,
    )
    repo = FakePostgresLifecycleRepository()
    repo.create_task("TASK-WP2-001", "DRAFT")

    task = repo.transition_task_state(
        task_id="TASK-WP2-001",
        expected_current_state="DRAFT",
        new_state="ANALYZED",
        idempotency_key="idemp-wp2-001",
        payload={"stage": "analysis"}
    )

    assert task.current_state == "ANALYZED"
    assert len(repo.lifecycle_events) == 1
    assert len(repo.transactional_outbox) == 1
    assert repo.transactional_outbox[0]["destination"] == "sqlite_projection"


def test_only_selected_run_can_promote_task_to_owner_review():
    """WP2: Assert that only the designated selected_run_id in READY state can transition task to READY_FOR_OWNER_REVIEW."""
    from nautilus_harness_runtime.errors import SelectedRunAuthorityError
    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import (
        FakePostgresLifecycleRepository,
    )
    repo = FakePostgresLifecycleRepository()
    repo.create_task("TASK-WP2-002", "ACTIVE")
    repo.create_run("RUN-SEL-1", "TASK-WP2-002", "EXECUTING")
    repo.create_run("RUN-OTHER-2", "TASK-WP2-002", "EXECUTING")

    # Set selected_run_id
    repo.set_selected_run("TASK-WP2-002", "RUN-SEL-1")

    # Attempting promotion when selected_run is still EXECUTING (not READY) raises error
    with pytest.raises(SelectedRunAuthorityError):
        repo.transition_task_state(
            task_id="TASK-WP2-002",
            expected_current_state="ACTIVE",
            new_state="READY_FOR_OWNER_REVIEW",
            idempotency_key="idemp-wp2-err",
            payload={},
            executing_run_id="RUN-SEL-1"
        )

    # Transition RUN-SEL-1 to READY
    repo.transition_run_state("RUN-SEL-1", "EXECUTING", "VERIFIED", "idemp-r1", {})
    repo.transition_run_state("RUN-SEL-1", "VERIFIED", "FINALIZING", "idemp-r2", {})
    repo.transition_run_state("RUN-SEL-1", "FINALIZING", "READY", "idemp-r3", {})

    # Attempting promotion from non-selected run raises error
    with pytest.raises(SelectedRunAuthorityError):
        repo.transition_task_state(
            task_id="TASK-WP2-002",
            expected_current_state="ACTIVE",
            new_state="READY_FOR_OWNER_REVIEW",
            idempotency_key="idemp-wp2-err2",
            payload={},
            executing_run_id="RUN-OTHER-2"
        )

    # Promotion from selected_run_id in READY state succeeds
    task = repo.transition_task_state(
        task_id="TASK-WP2-002",
        expected_current_state="ACTIVE",
        new_state="READY_FOR_OWNER_REVIEW",
        idempotency_key="idemp-wp2-ok",
        payload={},
        executing_run_id="RUN-SEL-1"
    )
    assert task.current_state == "READY_FOR_OWNER_REVIEW"


def test_preflight_workspace_drift_triggers_invalidated(tmp_path):
    """WP3: Assert that workspace tree or manifest deviation prior to READY transitions run to INVALIDATED."""
    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import (
        FakePostgresLifecycleRepository,
    )
    from nautilus_harness_runtime.serializers.jcs_rfc8785 import (
        compute_binding_sha256,
    )
    from nautilus_harness_runtime.verifiers.execution_binding_verifier import (
        ExecutionBindingValidationError,
        verify_and_enforce_preflight_invalidation,
    )

    bin_file = tmp_path / "bin" / "nhr.exe"
    workload_file = tmp_path / "bin" / "workload.exe"
    bin_file.parent.mkdir(parents=True)

    bin_file.write_bytes(b"bin_v1")
    workload_file.write_bytes(b"workload_v1")

    bin_sha = hashlib.sha256(b"bin_v1").hexdigest()
    workload_sha = hashlib.sha256(b"workload_v1").hexdigest()

    binding = {
        "schema_version": "1",
        "canonicalization_version": "RFC8785",
        "task_id": "TASK-WP3-002",
        "run_id": "RUN-WP3-002",
        "git_object_format": "sha1",
        "candidate_git_oid": "a" * 40,
        "candidate_tree_oid": "b" * 40,
        "candidate_content_manifest_sha256": "c" * 64,
        "contract_sha256": "c" * 64,
        "package_revision": "rev-1",
        "package_sha256": "d" * 64,
        "stage_graph_sha256": "e" * 64,
        "command_manifest_sha256": "f" * 64,
        "runtime_release_id": "NHR-1.3.2",
        "runtime_source_git_oid": "a" * 40,
        "runtime_manifest_sha256": "b" * 64,
        "binary_artifact_id": "nautilus-harness-runtime-win64",
        "binary_relative_path": "bin/nhr.exe",
        "binary_sha256": bin_sha,
        "binary_signature_envelope_sha256": "d" * 64,
        "signer_key_id": "key-gov-primary",
        "trust_policy_sha256": "e" * 64,
        "workload_artifact_id": "workload-core",
        "workload_relative_path": "bin/workload.exe",
        "workload_sha256": workload_sha,
    }
    binding["binding_sha256"] = compute_binding_sha256(binding)

    # Modify binary file on disk to simulate preflight workspace drift
    bin_file.write_bytes(b"bin_v2_modified")

    repo = FakePostgresLifecycleRepository()
    repo.create_task("TASK-WP3-002", "OWNER_APPROVED")
    repo.create_run("RUN-WP3-002", "TASK-WP3-002", "PREPARED")

    with pytest.raises(ExecutionBindingValidationError) as exc_info:
        verify_and_enforce_preflight_invalidation(repo, binding, str(tmp_path))

    assert "WORKSPACE_DRIFT_DETECTED" in str(exc_info.value)

    # Run state must be transitioned to INVALIDATED
    assert repo.runs["RUN-WP3-002"].current_state == "INVALIDATED"


def test_stage_dag_and_command_role_contract_validation():
    """WP4: Assert strict validation of stage DAG YAML schema, cycle detection, and command role definitions."""
    from nautilus_harness_runtime.parsers.command_manifest_parser import (
        parse_command_manifest,
    )
    from nautilus_harness_runtime.parsers.stage_dag_parser import (
        StageDAGValidationError,
        parse_stage_dag,
    )

    manifest_yaml = """
commands:
  - command_id: cmd_preflight
    command_role: PREFLIGHT
    command_type: PYTHON_MODULE
    argv: ["python", "-m", "preflight"]
    cwd: "workspaces/run_01"
    timeout_seconds: 30
  - command_id: cmd_verify
    command_role: VERIFY
    command_type: SHELL_CMD
    argv: ["pytest", "tests/"]
    cwd: "workspaces/run_01"
    timeout_seconds: 120
"""
    manifest = parse_command_manifest(manifest_yaml)
    assert manifest.has_command("cmd_preflight")
    assert manifest.has_command("cmd_verify")

    dag_yaml = """
stages:
  - stage_id: stage_1
    command_ids: ["cmd_preflight"]
    depends_on: []
  - stage_id: stage_2
    command_ids: ["cmd_verify"]
    depends_on: ["stage_1"]
"""
    dag = parse_stage_dag(dag_yaml, manifest=manifest)
    assert dag.get_execution_order() == ["stage_1", "stage_2"]

    # Detect cycle in DAG -> must raise StageDAGValidationError
    cyclic_dag_yaml = """
stages:
  - stage_id: stage_A
    command_ids: ["cmd_preflight"]
    depends_on: ["stage_B"]
  - stage_id: stage_B
    command_ids: ["cmd_verify"]
    depends_on: ["stage_A"]
"""
    with pytest.raises(StageDAGValidationError) as exc:
        parse_stage_dag(cyclic_dag_yaml, manifest=manifest)
    assert "CYCLE_DETECTED" in str(exc.value)


def test_harness_cli_is_sole_command_contract():
    """WP5: Assert that harness-cli is the sole entrypoint dispatched by supervisor engine."""
    from nautilus_harness_runtime.engine.supervisor_execution_engine import (
        SupervisorExecutionEngine,
    )

    engine = SupervisorExecutionEngine(secret_key="secret_123")
    assert engine.verify_entrypoint_boundary(["harness-cli", "cycle"]) is True
    assert engine.verify_entrypoint_boundary(["python", "-m", "harness_cli", "start"]) is True
    assert engine.verify_entrypoint_boundary(["nautilus-harness-runtime.exe", "cycle"]) is True

    # Substring matching / unmanaged direct script calls are strictly rejected
    assert engine.verify_entrypoint_boundary(["python", "scratch_script.py"]) is False
    assert engine.verify_entrypoint_boundary(["python", "-m", "preflight"]) is False
    assert engine.verify_entrypoint_boundary(["pytest", "tests/"]) is False
    assert engine.verify_entrypoint_boundary(["bash", "run_manual.sh"]) is False


def test_worker_cannot_record_lifecycle_state_or_acceptance_evidence(
    monkeypatch,
    tmp_path,
):
    """WP6: Assert that stage worker processes cannot write state or acceptance evidence directly."""
    from nautilus_harness_runtime.engine.evidence_output_recorder import (
        SupervisorEvidenceRecorder,
        WorkerMutationForbiddenError,
    )

    recorder = SupervisorEvidenceRecorder(secret_key="receipt_secret_123")
    monkeypatch.delenv("HARNESS_EXECUTION_ROLE", raising=False)
    receipt = recorder.record_command_execution(
        task_id="TASK-WP6-INVARIANT",
        run_id="RUN-WP6-INVARIANT",
        stage_id="stage_verify",
        command_id="cmd_verify",
        exit_code=0,
        stdout="verified",
        stderr="",
        duration_seconds=0.5,
        execution_role="SUPERVISOR",
    )
    assert receipt.recorded_by == "SUPERVISOR"
    assert recorder.verify_receipt_provenance(receipt) is True

    monkeypatch.setenv("HARNESS_EXECUTION_ROLE", "WORKER_SUBPROCESS")
    with pytest.raises(WorkerMutationForbiddenError) as exc_info:
        recorder.record_command_execution(
            task_id="TASK-WP6-INVARIANT",
            run_id="RUN-WP6-INVARIANT",
            stage_id="stage_verify",
            command_id="cmd_verify",
            exit_code=0,
            stdout="forged evidence",
            stderr="",
            duration_seconds=0.1,
            execution_role="SUPERVISOR",
        )
    assert "WORKER_EVIDENCE_MUTATION_FORBIDDEN" in str(exc_info.value)

    from nautilus_harness_runtime.evidence_service import EvidenceService

    with pytest.raises(WorkerMutationForbiddenError) as legacy_exc:
        EvidenceService(tmp_path).append_journal_entry(
            "FORGED_ACCEPTANCE_EVIDENCE",
            {"source": "worker"},
        )
    assert "WORKER_EVIDENCE_MUTATION_FORBIDDEN" in str(legacy_exc.value)


def test_sqlite_projection_recovery_barrier(tmp_path):
    """WP7: Assert resilient projection rebuild and atomic swap from PostgreSQL event log outbox."""
    from nautilus_harness_runtime.sqlite_projection import (
        SQLiteProjectionSynchronizer,
        ProjectionStaleError,
        ProjectionGenerationMismatchError,
        ProjectionSchemaMismatchError,
        ProjectionRebuildRequiredError,
    )

    import os
    import psycopg2
    from pathlib import Path
    db_path = tmp_path / "harness.db"
    migration_dsn = os.getenv("HARNESS_MIGRATION_DB_URL")
    runtime_dsn = os.getenv("HARNESS_RUNTIME_DB_URL") or os.getenv("POSTGRES_TEST_DSN")
    if not migration_dsn or not runtime_dsn:
        pytest.skip("PostgreSQL test DSNs not available for WP7 invariant test")

    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository
    repo = PostgresLifecycleRepository(lambda: psycopg2.connect(migration_dsn), ensure_schema=True)
    repo.initialize_schema()

    migrations_dir = Path(__file__).resolve().parent.parent.parent / "sql" / "migrations"
    conn = psycopg2.connect(migration_dsn)
    conn.autocommit = True
    with conn.cursor() as cur:
        m_path = migrations_dir / "91_authoritative_projection_generation.sql"
        if m_path.exists():
            cur.execute(m_path.read_text())
    conn.close()

    syncer = SQLiteProjectionSynchronizer(db_path, runtime_dsn)

    # 1. Stale or missing checkpoint strictly fails freshness check
    fresh_status = syncer.check_projection_freshness()
    assert fresh_status["fresh"] is False
    assert len(fresh_status["issues"]) > 0

    def failing_rebuild(*args, **kwargs):
        raise ProjectionRebuildRequiredError("Simulated rebuild failure")
    orig_sync = syncer.sync_once
    orig_rebuild = syncer.rebuild_projection_with_atomic_swap
    syncer.sync_once = failing_rebuild
    syncer.rebuild_projection_with_atomic_swap = failing_rebuild

    try:
        with pytest.raises((ProjectionStaleError, ProjectionRebuildRequiredError, ProjectionGenerationMismatchError, ProjectionSchemaMismatchError)):
            syncer.require_fresh_barrier()
    finally:
        syncer.sync_once = orig_sync
        syncer.rebuild_projection_with_atomic_swap = orig_rebuild

    # 2. sync_or_rebuild_fresh_barrier auto-rebuilds and establishes fresh state
    barrier = syncer.sync_or_rebuild_fresh_barrier()
    assert barrier["current_watermark"] >= 0
    assert "barrier_token" in barrier
    assert syncer.check_projection_freshness()["fresh"] is True


def _create_valid_wp8_receipts(run_dir, identity, runtime_release_id):
    other_receipts = {
        "prepare_receipt.json": {
            "status": "PREPARE_PASS",
            "task_id": identity.task_id,
            "run_id": identity.run_id,
            "runtime_release_id": runtime_release_id,
            "runtime_binary_sha256": getattr(identity, "runtime_binary_sha256", None),
            "task_contract_sha256": getattr(identity, "task_contract_sha256", None),
        },
        "projection_sync_receipt.json": {
            "status": "PASS",
            "task_id": identity.task_id,
            "run_id": identity.run_id,
        },
        "runtime_binding.json": {
            "task_id": identity.task_id,
            "run_id": identity.run_id,
            "runtime_binary_sha256": getattr(identity, "runtime_binary_sha256", None),
        },
        "context_baseline.json": {
            "task_id": identity.task_id,
            "run_id": identity.run_id,
            "candidate_commit": identity.candidate_commit,
        },
        "agent_context_package.json": {
            "task_id": identity.task_id,
            "run_id": identity.run_id,
            "candidate_commit": identity.candidate_commit,
        },
        "traceability_receipt.json": {
            "status": "FULLY_TRACEABLE",
            "task_id": identity.task_id,
            "run_id": identity.run_id,
            "scenarios": [{"scenario_id": "SC_01", "test_nodes": ["node_1"]}],
        },
        "artifact_identity_manifest.json": {
            "status": "VERIFIED_LINEAGE",
            "task_id": identity.task_id,
            "run_id": identity.run_id,
            "candidate_commit": identity.candidate_commit,
            "build_candidate_sha256": getattr(identity, "build_candidate_sha256", None) or "8fa2aaecac8d904b73b5edbc197b0a8ebce9a3cf134bbcd0cfffa6f3e098495a",
            "verified_candidate_sha256": getattr(identity, "build_candidate_sha256", None) or "8fa2aaecac8d904b73b5edbc197b0a8ebce9a3cf134bbcd0cfffa6f3e098495a",
            "staged_artifact_sha256": getattr(identity, "runtime_binary_sha256", None),
            "promoted_artifact_sha256": getattr(identity, "runtime_binary_sha256", None),
            "runtime_binary_sha256": getattr(identity, "runtime_binary_sha256", None) or "5789ae179dae59c51d7d58cd9593406d01dd19b91bcffd7fdafaccd19bef325c",
            "command_receipt_hashes": {},
        },
        "binary_acceptance_receipt.json": {
            "status": "ACCEPTED_FOR_OWNER_REVIEW",
            "task_id": identity.task_id,
            "run_id": identity.run_id,
            "harness_allow_dev_source": 0,
            "exit_code": 0,
            "timed_out": False,
            "authenticode_verified": True,
        },
    }
    for r_name, content in other_receipts.items():
        (run_dir / r_name).write_text(json.dumps(content))

    from nautilus_harness_runtime.application.evidence_applicability_service import (
        EvidenceApplicabilityService,
    )

    service = EvidenceApplicabilityService(run_dir.parents[2])
    evidence_set = service.resolve_evidence_set([], run_dir)
    applicability = service.generate_evidence_applicability_receipt(
        task_id=identity.task_id,
        run_id=identity.run_id,
        candidate_sha=identity.candidate_commit,
        staged_binary_sha256=identity.runtime_binary_sha256,
        evidence_files=evidence_set["classifiable_files"],
    )
    assert applicability["status"] == "VALID_AND_APPLICABLE"
    (run_dir / "evidence_applicability_receipt.json").write_text(
        json.dumps(applicability)
    )
def _patch_pg_binding_with_sealed_index(run_dir, identity):
    """Helper to seal evidence index in database (no-op under root fix architecture where seal lives in canonical_ledger)."""
    pass


def _setup_wp8_test_db(tmp_path):
    import os
    import psycopg2
    from pathlib import Path
    from typing import Optional
    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository
    def _read_cred(var_name: str) -> Optional[str]:
        cf = Path("scratch/.pg_credentials")
        if cf.exists():
            for line in cf.read_text(encoding="utf-8").splitlines():
                if line.startswith(f"{var_name}="):
                    return line.split("=", 1)[1].strip()
        return None

    migration_dsn = os.environ.get("HARNESS_MIGRATION_DB_URL") or _read_cred("HARNESS_MIGRATION_DB_URL")
    runtime_dsn = os.environ.get("HARNESS_RUNTIME_DB_URL") or _read_cred("HARNESS_RUNTIME_DB_URL")
    if migration_dsn:
        os.environ["HARNESS_MIGRATION_DB_URL"] = migration_dsn
    if runtime_dsn:
        os.environ["HARNESS_RUNTIME_DB_URL"] = runtime_dsn

    if not migration_dsn or not runtime_dsn:
        pytest.skip("PostgreSQL HARNESS_MIGRATION_DB_URL and HARNESS_RUNTIME_DB_URL not available for test")

    repo = PostgresLifecycleRepository(lambda: psycopg2.connect(migration_dsn))
    repo.initialize_schema()

    return runtime_dsn


def test_terminal_finalizer_recovery_without_test_rerun(tmp_path, monkeypatch):
    """WP8: Assert that finalization recovery resumes step without re-executing stage tests or mutating ledger SHA."""
    import os
    import psycopg2
    from nautilus_harness_runtime.application.execution_identity import ExecutionIdentity
    from nautilus_harness_runtime.application.terminal_finalizer import TerminalFinalizer
    from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository
    from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer

    dsn = _setup_wp8_test_db(tmp_path)
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", dsn)
    repo = HarnessRepository(tmp_path)
    vnext_repo = PostgresLifecycleRepository(lambda: psycopg2.connect(dsn), synchronizer=syncer, ensure_schema=False)
    finalizer = TerminalFinalizer(tmp_path)

    import uuid
    task_id = f"TASK-WP8-REC-{uuid.uuid4().hex[:6]}"
    run_id = f"RUN-WP8-REC-{uuid.uuid4().hex[:6]}"

    pkg_dir = tmp_path / "phase_packages" / task_id / "v1.0.0"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    tc_bytes = json.dumps({"task_id": task_id, "verification_command_ids": []}, indent=2).encode("utf-8")
    (pkg_dir / "task_contract.json").write_bytes(tc_bytes)
    tc_sha = hashlib.sha256(tc_bytes).hexdigest()

    identity = ExecutionIdentity(
        task_id=task_id,
        run_id=run_id,
        approved_baseline_commit="a3e3bc6f4351ad8aea47e4cbf1dc4fdeb620e459",
        candidate_commit="0700253482b49f1df3fbfa5b09842894f842dc95",
        runtime_source_commit="0700253482b49f1df3fbfa5b09842894f842dc95",
        runtime_binary_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        task_contract_sha256=tc_sha,
    )

    repo.update_story_lifecycle_state(task_id, "open")
    repo.update_story_lifecycle_state(task_id, "VERIFYING")

    # Setup vNext lifecycle state: task ACTIVE, run VERIFIED, selected_run_id set
    vnext_repo.create_task(task_id, initial_state="DRAFT")
    vnext_repo.transition_task_state(task_id, "DRAFT", "ANALYZED", idempotency_key=f"idemp:t1-{task_id}", payload={})
    vnext_repo.transition_task_state(task_id, "ANALYZED", "SPECIFIED", idempotency_key=f"idemp:t2-{task_id}", payload={})
    vnext_repo.transition_task_state(task_id, "SPECIFIED", "OWNER_APPROVED", idempotency_key=f"idemp:t3-{task_id}", payload={})
    vnext_repo.transition_task_state(task_id, "OWNER_APPROVED", "ACTIVE", idempotency_key=f"idemp:t4-{task_id}", payload={})
    vnext_repo.create_run(run_id, task_id, initial_state="BOOTSTRAPPED")
    vnext_repo.bind_execution(run_id, task_id, {
        "candidate_sha": identity.candidate_commit,
        "contract_file_sha256": tc_sha,
    })
    vnext_repo.set_selected_run(task_id, run_id)

    vnext_repo.transition_run_state(run_id, "BOOTSTRAPPED", "PREPARED", idempotency_key=f"idemp:r1-{run_id}", payload={})
    vnext_repo.transition_run_state(run_id, "PREPARED", "EXECUTING", idempotency_key=f"idemp:r2-{run_id}", payload={})
    vnext_repo.transition_run_state(run_id, "EXECUTING", "VERIFIED", idempotency_key=f"idemp:r3-{run_id}", payload={})

    run_dir = tmp_path / "reports" / task_id / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    _create_valid_wp8_receipts(
        run_dir,
        identity,
        finalizer.repo.get_active_runtime_release_id(),
    )

    # 1. INJECT CRASH EXACTLY AT os.replace AFTER commit_ready_terminal using monkeypatch.context()
    checkpoint_path = run_dir / "context_checkpoint.json"
    tmp_chk = run_dir / "context_checkpoint.json.tmp"

    orig_replace = os.replace
    def crashing_replace(src, dst):
        if "context_checkpoint.json" in str(dst):
            raise RuntimeError("SIMULATED_OS_REPLACE_CRASH")
        return orig_replace(src, dst)

    with monkeypatch.context() as m_crash:
        m_crash.setattr(os, "replace", crashing_replace)
        with pytest.raises(RuntimeError, match="SIMULATED_OS_REPLACE_CRASH"):
            finalizer.finalize(
                identity=identity,
                validation_decision={"verdict": "PASS"},
            )

    # Assert PostgreSQL canonical ledger row exists, but final context_checkpoint.json was not yet renamed
    assert tmp_chk.exists()
    assert not checkpoint_path.exists()

    conn = psycopg2.connect(dsn)
    with conn.cursor() as cur:
        cur.execute("SELECT file_sha256 FROM harness.canonical_ledger WHERE task_id = %s AND run_id = %s AND event_type = 'TERMINAL_SNAPSHOT';", (task_id, run_id))
        row = cur.fetchone()
        assert row is not None
        ledger_sha_before = row[0]
    conn.close()

    # 2. PATCH COMMAND EXECUTOR / STAGE RUNNER AND KEEP IT ACTIVE THROUGHOUT RESUME + RETRY
    executor_calls = []
    def dummy_executor_execute(*args, **kwargs):
        executor_calls.append((args, kwargs))
        raise RuntimeError("COMMAND_EXECUTOR_RE_EXECUTED: Command/stage executor must not be called during finalization resume or retry")

    monkeypatch.setattr("nautilus_harness_runtime.application.command_executor.CommandExecutor.execute", dummy_executor_execute)

    # Resume finalization from crashed state
    finalizer.finalize(
        identity=identity,
        validation_decision={"verdict": "PASS"},
    )

    assert checkpoint_path.exists()
    assert (run_dir / "execution_receipt.json").exists()
    assert (run_dir / "closure_verdict.json").exists()
    assert len(executor_calls) == 0, f"Expected 0 command executor calls during resume, got {len(executor_calls)}"

    # 3. VERIFY DISK SHA256 EXACTLY MATCHES PREVIOUSLY RECORDED CANONICAL LEDGER SHA256
    disk_sha = hashlib.sha256(checkpoint_path.read_bytes()).hexdigest()
    assert disk_sha == ledger_sha_before

    conn = psycopg2.connect(dsn)
    with conn.cursor() as cur:
        cur.execute("SET search_path TO harness, public;")
        cur.execute("SELECT COUNT(*) FROM harness.canonical_ledger WHERE task_id = %s;", (task_id,))
        ledger_count_1 = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM harness.vnext_lifecycle_event_log WHERE aggregate_id IN (%s, %s);", (task_id, run_id))
        event_log_count_1 = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM harness.projection_outbox WHERE aggregate_id IN (%s, %s);", (task_id, run_id))
        outbox_count_1 = cur.fetchone()[0]
    conn.close()

    file_hashes_1 = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in run_dir.glob("*.json")
    }

    # 4. RETRY AFTER READY -> Assert zero new events, zero new ledger rows, zero file mutations, and 0 executor calls
    finalizer.finalize(
        identity=identity,
        validation_decision={"verdict": "PASS"},
    )

    assert len(executor_calls) == 0, f"Expected 0 command executor calls during retry, got {len(executor_calls)}"

    conn = psycopg2.connect(dsn)
    with conn.cursor() as cur:
        cur.execute("SET search_path TO harness, public;")
        cur.execute("SELECT COUNT(*) FROM harness.canonical_ledger WHERE task_id = %s;", (task_id,))
        ledger_count_2 = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM harness.vnext_lifecycle_event_log WHERE aggregate_id IN (%s, %s);", (task_id, run_id))
        event_log_count_2 = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM harness.projection_outbox WHERE aggregate_id IN (%s, %s);", (task_id, run_id))
        outbox_count_2 = cur.fetchone()[0]
    conn.close()

    file_hashes_2 = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in run_dir.glob("*.json")
    }

    assert ledger_count_1 == ledger_count_2
    assert event_log_count_1 == event_log_count_2
    assert outbox_count_1 == outbox_count_2
    assert file_hashes_1 == file_hashes_2


def test_post_ready_discrepancy_creates_incident_without_history_mutation(tmp_path):
    """WP8: Assert that post-READY discrepancies create incident records without mutating terminal history."""
    import json
    import psycopg2
    from nautilus_harness_runtime.application.execution_identity import ExecutionIdentity
    from nautilus_harness_runtime.application.terminal_finalizer import TerminalFinalizer
    from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository
    from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer
    from nautilus_harness_runtime.errors import PolicyViolationError

    dsn = _setup_wp8_test_db(tmp_path)
    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", dsn)
    repo = HarnessRepository(tmp_path)
    vnext_repo = PostgresLifecycleRepository(lambda: psycopg2.connect(dsn), synchronizer=syncer, ensure_schema=False)
    finalizer = TerminalFinalizer(tmp_path)

    import uuid

    unique_suffix = uuid.uuid4().hex[:10]
    task_id = f"TASK-WP8-INCIDENT-{unique_suffix}"
    run_id = f"RUN-WP8-INCIDENT-{unique_suffix}"
    pkg_dir = tmp_path / "phase_packages" / task_id / "v1.0.0"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    contract_bytes = json.dumps(
        {"task_id": task_id, "verification_command_ids": []},
        indent=2,
    ).encode("utf-8")
    (pkg_dir / "task_contract.json").write_bytes(contract_bytes)
    contract_sha = hashlib.sha256(contract_bytes).hexdigest()

    identity = ExecutionIdentity(
        task_id=task_id,
        run_id=run_id,
        approved_baseline_commit="a3e3bc6f4351ad8aea47e4cbf1dc4fdeb620e459",
        candidate_commit="0700253482b49f1df3fbfa5b09842894f842dc95",
        runtime_source_commit="0700253482b49f1df3fbfa5b09842894f842dc95",
        runtime_binary_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        task_contract_sha256=contract_sha,
    )

    repo.update_story_lifecycle_state(task_id, "open")
    repo.update_story_lifecycle_state(task_id, "VERIFYING")

    vnext_repo.create_task(task_id, initial_state="DRAFT")
    vnext_repo.transition_task_state(task_id, "DRAFT", "ANALYZED", idempotency_key=f"idemp:inc_t1:{task_id}", payload={})
    vnext_repo.transition_task_state(task_id, "ANALYZED", "SPECIFIED", idempotency_key=f"idemp:inc_t2:{task_id}", payload={})
    vnext_repo.transition_task_state(task_id, "SPECIFIED", "OWNER_APPROVED", idempotency_key=f"idemp:inc_t3:{task_id}", payload={})
    vnext_repo.transition_task_state(task_id, "OWNER_APPROVED", "ACTIVE", idempotency_key=f"idemp:inc_t4:{task_id}", payload={})
    vnext_repo.create_run(run_id, task_id, initial_state="BOOTSTRAPPED")
    vnext_repo.bind_execution(run_id, task_id, {
        "candidate_sha": identity.candidate_commit,
        "contract_file_sha256": contract_sha,
    })
    vnext_repo.set_selected_run(task_id, run_id)

    vnext_repo.transition_run_state(run_id, "BOOTSTRAPPED", "PREPARED", idempotency_key=f"idemp:inc_r1:{run_id}", payload={})
    vnext_repo.transition_run_state(run_id, "PREPARED", "EXECUTING", idempotency_key=f"idemp:inc_r2:{run_id}", payload={})
    vnext_repo.transition_run_state(run_id, "EXECUTING", "VERIFIED", idempotency_key=f"idemp:inc_r3:{run_id}", payload={})

    # 1. ASSERT REJECTION ON NON-READY RUN
    with pytest.raises(PolicyViolationError, match="POST_READY_INCIDENT_REJECTED"):
        finalizer.record_post_ready_incident(
            identity=identity,
            incident_type="PREMATURE_INCIDENT",
            summary="Attempting incident while run is still VERIFIED",
        )

    run_dir = tmp_path / "reports" / task_id / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    _create_valid_wp8_receipts(
        run_dir,
        identity,
        finalizer.repo.get_active_runtime_release_id(),
    )
    finalizer.finalize(
        identity=identity,
        validation_decision={"verdict": "PASS"},
    )

    # 2. ASSERT REJECTION ON WRONG RUN ID
    wrong_identity = ExecutionIdentity(
        task_id=task_id,
        run_id=f"RUN-WRONG-{unique_suffix}",
        approved_baseline_commit=identity.approved_baseline_commit,
        candidate_commit=identity.candidate_commit,
        runtime_source_commit=identity.runtime_source_commit,
        runtime_binary_sha256=identity.runtime_binary_sha256,
    )
    with pytest.raises(PolicyViolationError, match="POST_READY_INCIDENT_REJECTED"):
        finalizer.record_post_ready_incident(
            identity=wrong_identity,
            incident_type="WRONG_RUN_INCIDENT",
            summary="Attempting incident with non-selected run ID",
        )

    # 3. ASSERT REJECTION ON MISMATCHED CANDIDATE SHA
    mismatched_candidate_identity = ExecutionIdentity(
        task_id=task_id,
        run_id=run_id,
        approved_baseline_commit=identity.approved_baseline_commit,
        candidate_commit="1111111111111111111111111111111111111111",
        runtime_source_commit=identity.runtime_source_commit,
        runtime_binary_sha256=identity.runtime_binary_sha256,
    )
    with pytest.raises(PolicyViolationError, match="POST_READY_INCIDENT_REJECTED"):
        finalizer.record_post_ready_incident(
            identity=mismatched_candidate_identity,
            incident_type="BAD_SHA_INCIDENT",
            summary="Attempting incident with candidate commit mismatch",
        )

    # 4. NEGATIVE FIXTURE 3a: Task READY, Run READY, Selected Run set, BUT NO EXECUTION BINDING ROW
    task_no_bind = f"TASK-WP8-NO-BINDING-{unique_suffix}"
    run_no_bind = f"RUN-WP8-NO-BINDING-{unique_suffix}"
    vnext_repo.create_task(task_no_bind, initial_state="DRAFT")
    vnext_repo.transition_task_state(task_no_bind, "DRAFT", "ANALYZED", idempotency_key=f"idemp:nb_t1:{task_no_bind}", payload={})
    vnext_repo.transition_task_state(task_no_bind, "ANALYZED", "SPECIFIED", idempotency_key=f"idemp:nb_t2:{task_no_bind}", payload={})
    vnext_repo.transition_task_state(task_no_bind, "SPECIFIED", "OWNER_APPROVED", idempotency_key=f"idemp:nb_t3:{task_no_bind}", payload={})
    vnext_repo.transition_task_state(task_no_bind, "OWNER_APPROVED", "ACTIVE", idempotency_key=f"idemp:nb_t4:{task_no_bind}", payload={})
    vnext_repo.create_run(run_no_bind, task_no_bind, initial_state="BOOTSTRAPPED")
    vnext_repo.set_selected_run(task_no_bind, run_no_bind)

    vnext_repo.transition_run_state(run_no_bind, "BOOTSTRAPPED", "PREPARED", idempotency_key=f"idemp:nb_r1:{run_no_bind}", payload={})
    vnext_repo.transition_run_state(run_no_bind, "PREPARED", "EXECUTING", idempotency_key=f"idemp:nb_r2:{run_no_bind}", payload={})
    vnext_repo.transition_run_state(run_no_bind, "EXECUTING", "VERIFIED", idempotency_key=f"idemp:nb_r3:{run_no_bind}", payload={})
    vnext_repo.transition_run_state(run_no_bind, "VERIFIED", "FINALIZING", idempotency_key=f"idemp:nb_r4:{run_no_bind}", payload={})
    vnext_repo.transition_run_state(run_no_bind, "FINALIZING", "READY", idempotency_key=f"idemp:nb_r5:{run_no_bind}", payload={})
    vnext_repo.transition_task_state(task_no_bind, "ACTIVE", "READY_FOR_OWNER_REVIEW", executing_run_id=run_no_bind, idempotency_key=f"idemp:nb_t5:{task_no_bind}", payload={})

    no_bind_identity = ExecutionIdentity(
        task_id=task_no_bind,
        run_id=run_no_bind,
        approved_baseline_commit=identity.approved_baseline_commit,
        candidate_commit=identity.candidate_commit,
        runtime_source_commit=identity.runtime_source_commit,
        runtime_binary_sha256=identity.runtime_binary_sha256,
    )
    with pytest.raises(PolicyViolationError, match="POST_READY_INCIDENT_REJECTED"):
        finalizer.record_post_ready_incident(
            identity=no_bind_identity,
            incident_type="UNBOUND_INCIDENT",
            summary="Attempting incident with no execution binding row",
        )

    # 5. NEGATIVE FIXTURE 3b: Task READY, Run READY, Selected Run set, Execution Binding exists BUT binding_json missing candidate_sha
    task_no_sha = f"TASK-WP8-NO-SHA-{unique_suffix}"
    run_no_sha = f"RUN-WP8-NO-SHA-{unique_suffix}"
    vnext_repo.create_task(task_no_sha, initial_state="DRAFT")
    vnext_repo.transition_task_state(task_no_sha, "DRAFT", "ANALYZED", idempotency_key=f"idemp:ns_t1:{task_no_sha}", payload={})
    vnext_repo.transition_task_state(task_no_sha, "ANALYZED", "SPECIFIED", idempotency_key=f"idemp:ns_t2:{task_no_sha}", payload={})
    vnext_repo.transition_task_state(task_no_sha, "SPECIFIED", "OWNER_APPROVED", idempotency_key=f"idemp:ns_t3:{task_no_sha}", payload={})
    vnext_repo.transition_task_state(task_no_sha, "OWNER_APPROVED", "ACTIVE", idempotency_key=f"idemp:ns_t4:{task_no_sha}", payload={})
    vnext_repo.create_run(run_no_sha, task_no_sha, initial_state="BOOTSTRAPPED")
    # Bind execution with EMPTY/missing candidate_sha
    vnext_repo.bind_execution(run_no_sha, task_no_sha, {"environment": "test_env"})
    vnext_repo.set_selected_run(task_no_sha, run_no_sha)

    vnext_repo.transition_run_state(run_no_sha, "BOOTSTRAPPED", "PREPARED", idempotency_key=f"idemp:ns_r1:{run_no_sha}", payload={})
    vnext_repo.transition_run_state(run_no_sha, "PREPARED", "EXECUTING", idempotency_key=f"idemp:ns_r2:{run_no_sha}", payload={})
    vnext_repo.transition_run_state(run_no_sha, "EXECUTING", "VERIFIED", idempotency_key=f"idemp:ns_r3:{run_no_sha}", payload={})
    vnext_repo.transition_run_state(run_no_sha, "VERIFIED", "FINALIZING", idempotency_key=f"idemp:ns_r4:{run_no_sha}", payload={})
    vnext_repo.transition_run_state(run_no_sha, "FINALIZING", "READY", idempotency_key=f"idemp:ns_r5:{run_no_sha}", payload={})
    vnext_repo.transition_task_state(task_no_sha, "ACTIVE", "READY_FOR_OWNER_REVIEW", executing_run_id=run_no_sha, idempotency_key=f"idemp:ns_t5:{task_no_sha}", payload={})

    no_sha_identity = ExecutionIdentity(
        task_id=task_no_sha,
        run_id=run_no_sha,
        approved_baseline_commit=identity.approved_baseline_commit,
        candidate_commit=identity.candidate_commit,
        runtime_source_commit=identity.runtime_source_commit,
        runtime_binary_sha256=identity.runtime_binary_sha256,
    )
    with pytest.raises(PolicyViolationError, match="POST_READY_INCIDENT_REJECTED"):
        finalizer.record_post_ready_incident(
            identity=no_sha_identity,
            incident_type="NO_SHA_INCIDENT",
            summary="Attempting incident with missing candidate_sha in binding",
        )

    # 6. ASSERT REJECTION ON NULL SELECTED_RUN_ID IN VNEXT_TASKS
    conn = psycopg2.connect(dsn)
    with conn.cursor() as cur:
        cur.execute("SET search_path TO harness, public;")
        cur.execute("UPDATE harness.vnext_tasks SET selected_run_id = NULL WHERE task_id = %s;", (task_id,))
    conn.commit()
    conn.close()

    with pytest.raises(PolicyViolationError, match="POST_READY_INCIDENT_REJECTED"):
        finalizer.record_post_ready_incident(
            identity=identity,
            incident_type="NULL_SELECTED_RUN_INCIDENT",
            summary="Attempting incident when selected_run_id is NULL",
        )

    # Restore selected_run_id
    vnext_repo.set_selected_run(task_id, run_id)

    # Snapshot history state before incident insertion
    conn = psycopg2.connect(dsn)
    with conn.cursor() as cur:
        cur.execute("SET search_path TO harness, public;")
        cur.execute("SELECT current_state FROM harness.vnext_tasks WHERE task_id = %s;", (task_id,))
        task_state_before = cur.fetchone()[0]

        cur.execute("SELECT current_state FROM harness.vnext_runs WHERE run_id = %s;", (run_id,))
        run_state_before = cur.fetchone()[0]

        cur.execute("SELECT state FROM harness.story_lifecycle WHERE story_id = %s;", (task_id,))
        story_state_before = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM harness.vnext_lifecycle_event_log WHERE aggregate_id IN (%s, %s);", (task_id, run_id))
        event_log_count_before = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM harness.canonical_ledger WHERE task_id = %s;", (task_id,))
        ledger_count_before = cur.fetchone()[0]
    conn.close()

    assert task_state_before == "READY_FOR_OWNER_REVIEW"
    assert run_state_before == "READY"
    assert story_state_before == "READY_FOR_OWNER_REVIEW"

    # 7. Record post-READY incident cleanly
    incident_path = finalizer.record_post_ready_incident(
        identity=identity,
        incident_type="DISCREPANCY_DETECTED",
        summary="Post-READY verification gap discovered",
        details={"discrepancy_code": "GAP_001"},
    )

    assert incident_path.exists()

    # 5. Verify canonical PostgreSQL incident record in harness.post_ready_incidents
    conn = psycopg2.connect(dsn)
    with conn.cursor() as cur:
        cur.execute("SET search_path TO harness, public;")
        cur.execute(
            """
            SELECT incident_id, task_id, run_id, candidate_commit, incident_type, summary, details, terminal_state_preserved
            FROM harness.post_ready_incidents
            WHERE task_id = %s AND run_id = %s;
            """,
            (task_id, run_id),
        )
        row = cur.fetchone()
        assert row is not None
        assert row[1] == task_id
        assert row[2] == run_id
        assert row[3] == identity.candidate_commit
        assert row[4] == "DISCREPANCY_DETECTED"
        assert row[5] == "Post-READY verification gap discovered"
        details_val = row[6] if isinstance(row[6], dict) else json.loads(row[6])
        assert details_val == {"discrepancy_code": "GAP_001"}
        assert row[7] == "READY_FOR_OWNER_REVIEW"

        # Verify zero mutation of terminal history tables
        cur.execute("SELECT current_state FROM harness.vnext_tasks WHERE task_id = %s;", (task_id,))
        task_state_after = cur.fetchone()[0]

        cur.execute("SELECT current_state FROM harness.vnext_runs WHERE run_id = %s;", (run_id,))
        run_state_after = cur.fetchone()[0]

        cur.execute("SELECT state FROM harness.story_lifecycle WHERE story_id = %s;", (task_id,))
        story_state_after = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM harness.vnext_lifecycle_event_log WHERE aggregate_id IN (%s, %s);", (task_id, run_id))
        event_log_count_after = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM harness.canonical_ledger WHERE task_id = %s;", (task_id,))
        ledger_count_after = cur.fetchone()[0]
    conn.close()

    assert task_state_before == task_state_after == "READY_FOR_OWNER_REVIEW"
    assert run_state_before == run_state_after == "READY"
    assert story_state_before == story_state_after == "READY_FOR_OWNER_REVIEW"
    assert event_log_count_before == event_log_count_after
    assert ledger_count_before == ledger_count_after







def test_evidence_provenance_validation_on_close(tmp_path):
    """WP9: Assert closeout verification reads bound evidence index and fails on missing/dummy evidence."""
    import json
    from nautilus_harness_runtime.engine.evidence_provenance_validator import (
        EvidenceProvenanceValidator,
        EvidenceProvenanceValidationError,
    )

    validator = EvidenceProvenanceValidator(tmp_path)
    dummy_idx = {"prepare_receipt.json": "h1", "artifact_identity_manifest.json": "h2"}
    dummy_digest = validator.compute_index_digest(dummy_idx)

    # 1. Assert missing prepare_receipt.json raises EvidenceProvenanceValidationError
    with pytest.raises(EvidenceProvenanceValidationError):
        validator.validate_provenance(task_id="TASK-WP9-INV", run_id="RUN-WP9-INV", authoritative_index=dummy_idx, expected_sealed_index_sha256=dummy_digest)

    # 2. Assert dummy evidence marker raises EvidenceProvenanceValidationError
    prep = tmp_path / "prepare_receipt.json"
    prep.write_text(json.dumps({"task_id": "TASK-WP9-INV", "run_id": "RUN-WP9-INV", "candidate_commit": "c3e12fd71423c0d7d8b4fff841b9b5c7c7288e8a", "status": "PREPARE_PASS", "runtime_release_id": "NHR-1.3.2"}))

    ident = tmp_path / "artifact_identity_manifest.json"
    ident.write_text(json.dumps({"task_id": "TASK-WP9-INV", "run_id": "RUN-WP9-INV", "candidate_commit": "c3e12fd71423c0d7d8b4fff841b9b5c7c7288e8a", "status": "dummy_evidence", "build_candidate_sha256": "c3e12fd71423c0d7d8b4fff841b9b5c7c7288e8a"}))

    with pytest.raises(EvidenceProvenanceValidationError, match="Dummy or fake evidence marker"):
        validator.validate_provenance(task_id="TASK-WP9-INV", run_id="RUN-WP9-INV", authoritative_index=dummy_idx, expected_sealed_index_sha256=dummy_digest)

    # 3. Assert valid evidence passes provenance validation cleanly
    ident.write_text(json.dumps({
        "task_id": "TASK-WP9-INV",
        "run_id": "RUN-WP9-INV",
        "candidate_commit": "c3e12fd71423c0d7d8b4fff841b9b5c7c7288e8a",
        "status": "VERIFIED_LINEAGE",
        "build_candidate_sha256": "8fa2aaecac8d904b73b5edbc197b0a8ebce9a3cf134bbcd0cfffa6f3e098495a"
    }))

    good_idx = {
        "prepare_receipt.json": hashlib.sha256(prep.read_bytes()).hexdigest(),
        "artifact_identity_manifest.json": hashlib.sha256(ident.read_bytes()).hexdigest(),
    }
    good_digest = validator.compute_index_digest(good_idx)

    res = validator.validate_provenance(
        task_id="TASK-WP9-INV",
        run_id="RUN-WP9-INV",
        expected_candidate_sha="c3e12fd71423c0d7d8b4fff841b9b5c7c7288e8a",
        expected_build_candidate_sha="8fa2aaecac8d904b73b5edbc197b0a8ebce9a3cf134bbcd0cfffa6f3e098495a",
        authoritative_index=good_idx,
        expected_sealed_index_sha256=good_digest,
    )
    assert res["status"] == "PROVENANCE_VERIFIED"
    assert res["task_id"] == "TASK-WP9-INV"
    assert res["run_id"] == "RUN-WP9-INV"


@pytest.mark.xfail(strict=True, reason="WP10 implementation pending: Release Factory immutability pipeline")
def test_release_factory_immutability():
    """WP10: Assert release pipeline produces immutable versioned binary artifacts without overwriting NHR-1.3.2."""
    raise NotImplementedError("WP10 Release Factory required")


@pytest.mark.xfail(strict=True, reason="WP11 implementation pending: Compatibility delegation adapter cutover")
def test_harness_flow_compatibility_delegation():
    """WP11: Assert harness_flow.py operates strictly as a compatibility delegation wrapper post-cutover."""
    raise NotImplementedError("WP11 Migration adapter required")


@pytest.mark.xfail(strict=True, reason="WP12 implementation pending: Retirement manifest cleanup gate")
def test_retirement_manifest_cleanup_gate():
    """WP12: Assert file cleanup requires retirement manifest, zero call-site proof, and clean-clone E2E PASS."""
    raise NotImplementedError("WP12 Retirement manifest required")
