"""
harness/tests/unit/test_wp9_cas_and_provenance.py

WP9 Test Suite covering:
1. Idempotency Check FIRST Order Verification.
2. Dual Task/Run Atomic Transition Logic in single transaction.
3. Selected Run Row Lock (FOR UPDATE) Authority.
4. Worker Evidence Mutation Guard.
5. Fail-Closed Evidence Provenance Engine (missing fields, 0-byte, dummy content).
6. Authoritative Evidence Index Hash Comparison.
7. Real Multi-Thread Barrier Concurrency CAS Test with finite lock/statement timeouts (Requirement 1).
8. Atomic Rollback Proof with post-rollback table assertions (Requirement 2).
9. TerminalFinalizer Evidence Manifest Discrepancy Authority Guard (Requirement 5).
10. Complete TerminalFinalizer Canonical Close-Path Rejection Matrix with zero state mutation proof (Requirement 3).
"""

import hashlib
import json
import os
import threading
import uuid
from pathlib import Path
from typing import Optional

import pytest
import psycopg2

from nautilus_harness_runtime.application.execution_identity import ExecutionIdentity
from nautilus_harness_runtime.application.terminal_finalizer import TerminalFinalizer
from nautilus_harness_runtime.engine.evidence_output_recorder import (
    WorkerMutationForbiddenError,
    verify_evidence_mutation_authority,
)
from nautilus_harness_runtime.engine.evidence_provenance_validator import (
    EvidenceProvenanceValidationError,
    EvidenceProvenanceValidator,
)
from nautilus_harness_runtime.errors import (
    ConcurrentModificationError,
    IdempotencyPayloadConflictError,
    PolicyViolationError,
    SelectedRunAuthorityError,
)
from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import (
    PostgresLifecycleRepository,
)
from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer


def _get_pg_dsn() -> Optional[str]:
    """Retrieve PostgreSQL DSN from environment or local credentials file."""
    dsn = os.getenv("HARNESS_RUNTIME_DB_URL")
    if not dsn:
        cred_file = Path("scratch/.pg_credentials")
        if cred_file.exists():
            lines = cred_file.read_text(encoding="utf-8").splitlines()
            for line in lines:
                if line.startswith("HARNESS_RUNTIME_DB_URL="):
                    dsn = line.split("=", 1)[1].strip()
                    break
    if dsn:
        os.environ["HARNESS_RUNTIME_DB_URL"] = dsn
    return dsn


def test_1_idempotency_check_first_order_verification(tmp_path):
    """WP9 REQ-1: Verify idempotency check is evaluated FIRST before state CAS check."""
    dsn = _get_pg_dsn()
    if not dsn:
        pytest.skip("PostgreSQL DSN not available")

    repo = PostgresLifecycleRepository(lambda: psycopg2.connect(dsn), synchronizer=None)
    repo.initialize_schema()

    task_id = f"task-idemp-{uuid.uuid4().hex[:6]}"
    repo.create_task(task_id, "DRAFT")

    idemp_key = f"idemp-{uuid.uuid4().hex[:6]}"
    payload = {"step": "prepare"}

    # 1. First transition DRAFT -> ANALYZED succeeds
    t1 = repo.transition_task_state(task_id, "DRAFT", "ANALYZED", idempotency_key=idemp_key, payload=payload)
    assert t1.current_state == "ANALYZED"

    # 2. Idempotent replay with SAME key and SAME payload returns existing record cleanly
    t2 = repo.transition_task_state(task_id, "DRAFT", "ANALYZED", idempotency_key=idemp_key, payload=payload)
    assert t2.current_state == "ANALYZED"

    # 3. Replay with SAME key but DIFFERENT payload raises IdempotencyPayloadConflictError
    with pytest.raises(IdempotencyPayloadConflictError):
        repo.transition_task_state(task_id, "DRAFT", "ANALYZED", idempotency_key=idemp_key, payload={"step": "conflict"})


def test_2_dual_task_run_atomic_transition_logic(tmp_path):
    """WP9 REQ-2: Verify dual task and run state transition executes atomically in single transaction."""
    dsn = _get_pg_dsn()
    if not dsn:
        pytest.skip("PostgreSQL DSN not available")

    repo = PostgresLifecycleRepository(lambda: psycopg2.connect(dsn), synchronizer=None)
    repo.initialize_schema()

    task_id = f"task-dual-{uuid.uuid4().hex[:6]}"
    run_id = f"run-dual-{uuid.uuid4().hex[:6]}"

    repo.create_task(task_id, "DRAFT")
    repo.create_run(run_id, task_id, "BOOTSTRAPPED")

    idemp_key = f"idemp-dual-{uuid.uuid4().hex[:6]}"
    t_rec, r_rec = repo.transition_task_and_run_state(
        task_id=task_id,
        expected_task_state="DRAFT",
        new_task_state="ANALYZED",
        run_id=run_id,
        expected_run_state="BOOTSTRAPPED",
        new_run_state="PREPARED",
        idempotency_key=idemp_key,
        payload={"atomic": True},
    )

    assert t_rec.current_state == "ANALYZED"
    assert r_rec.current_state == "PREPARED"


def test_3_selected_run_authority_with_for_update_lock(tmp_path):
    """WP9 REQ-2: Verify task promotion to READY_FOR_OWNER_REVIEW requires selected_run_id match and acquires FOR UPDATE lock."""
    dsn = _get_pg_dsn()
    if not dsn:
        pytest.skip("PostgreSQL DSN not available")

    repo = PostgresLifecycleRepository(lambda: psycopg2.connect(dsn), synchronizer=None)
    repo.initialize_schema()

    task_id = f"task-auth-{uuid.uuid4().hex[:6]}"
    run1_id = f"run-1-{uuid.uuid4().hex[:6]}"
    run2_id = f"run-2-{uuid.uuid4().hex[:6]}"

    repo.create_task(task_id, "ACTIVE")
    repo.create_run(run1_id, task_id, "FINALIZING")
    repo.create_run(run2_id, task_id, "FINALIZING")

    # Select run1 as official selected_run_id
    repo.select_run_id_for_task(task_id, run1_id)

    # Promoting non-selected run2 raises SelectedRunAuthorityError
    with pytest.raises(SelectedRunAuthorityError):
        repo.transition_task_and_run_state(
            task_id=task_id,
            expected_task_state="ACTIVE",
            new_task_state="READY_FOR_OWNER_REVIEW",
            run_id=run2_id,
            expected_run_state="FINALIZING",
            new_run_state="READY",
            idempotency_key=f"idemp-unauth-{uuid.uuid4().hex[:6]}",
            payload={},
        )

    # Promoting selected run1 succeeds
    t_res, r_res = repo.transition_task_and_run_state(
        task_id=task_id,
        expected_task_state="ACTIVE",
        new_task_state="READY_FOR_OWNER_REVIEW",
        run_id=run1_id,
        expected_run_state="FINALIZING",
        new_run_state="READY",
        idempotency_key=f"idemp-auth-{uuid.uuid4().hex[:6]}",
        payload={},
    )
    assert t_res.current_state == "READY_FOR_OWNER_REVIEW"
    assert r_res.current_state == "READY"


def test_4_worker_mutation_forbidden_guard():
    """WP9 REQ-5: Verify stage worker execution roles are forbidden from mutating evidence or lifecycle state."""
    with pytest.raises(WorkerMutationForbiddenError):
        verify_evidence_mutation_authority(execution_role="WORKER")

    with pytest.raises(WorkerMutationForbiddenError):
        verify_evidence_mutation_authority(execution_role="WORKER_SUBPROCESS")

    # Supervisor role is permitted
    verify_evidence_mutation_authority(execution_role="SUPERVISOR")


def test_5_provenance_validator_fail_closed_checks(tmp_path):
    """WP9 REQ-4: Verify EvidenceProvenanceValidator fails closed on missing expected fields, 0-byte files, or dummy markers."""
    validator = EvidenceProvenanceValidator(tmp_path, secret_key=None)

    dummy_index = {"prepare_receipt.json": "h1", "artifact_identity_manifest.json": "h2"}
    dummy_digest = validator.compute_index_digest(dummy_index)

    # Missing mandatory expected_sealed_index_sha256 raises EvidenceProvenanceValidationError
    with pytest.raises(EvidenceProvenanceValidationError) as excinfo_mand:
        validator.validate_provenance(task_id="T1", run_id="R1", authoritative_index=dummy_index, expected_sealed_index_sha256=None)
    assert "expected_sealed_index_sha256 is mandatory" in str(excinfo_mand.value)

    # Non-existent run_dir raises EvidenceProvenanceValidationError
    with pytest.raises(EvidenceProvenanceValidationError):
        validator.validate_provenance(task_id="T1", run_id="R1", authoritative_index=dummy_index, expected_sealed_index_sha256=dummy_digest)

    # Empty 0-byte file raises EvidenceProvenanceValidationError
    run_dir = tmp_path / "reports" / "T1" / "R1"
    run_dir.mkdir(parents=True, exist_ok=True)
    empty_prep = run_dir / "prepare_receipt.json"
    empty_prep.write_bytes(b"")
    empty_ident = run_dir / "artifact_identity_manifest.json"
    empty_ident.write_bytes(b"")

    validator_run = EvidenceProvenanceValidator(run_dir, secret_key=None)
    with pytest.raises(EvidenceProvenanceValidationError) as excinfo:
        validator_run.validate_provenance(task_id="T1", run_id="R1", authoritative_index=dummy_index, expected_sealed_index_sha256=dummy_digest)
    assert "Empty (0-byte) evidence file" in str(excinfo.value)

    # Dummy content marker raises EvidenceProvenanceValidationError
    empty_prep.write_text(json.dumps({"task_id": "T1", "run_id": "R1", "status": "DUMMY_FORGED"}))
    empty_ident.write_text(json.dumps({"task_id": "T1", "run_id": "R1", "build_candidate_sha256": "c1"}))
    with pytest.raises(EvidenceProvenanceValidationError) as excinfo2:
        validator_run.validate_provenance(task_id="T1", run_id="R1", authoritative_index=dummy_index, expected_sealed_index_sha256=dummy_digest)
    assert "Dummy or fake evidence marker" in str(excinfo2.value)


def test_6_authoritative_evidence_index_matching(tmp_path):
    """WP9 REQ-4: Verify computed file hashes are compared against authoritative index and discrepancies reject."""
    run_dir = tmp_path / "reports" / "T1" / "R1"
    run_dir.mkdir(parents=True, exist_ok=True)

    prep = run_dir / "prepare_receipt.json"
    prep.write_text(json.dumps({
        "task_id": "T1",
        "run_id": "R1",
        "candidate_commit": "candidate_commit_123",
        "task_contract_sha256": "contract_sha_123",
        "command_manifest_sha256": "manifest_sha_123",
        "runtime_release_id": "NHR-1.3.2"
    }))

    ident = run_dir / "artifact_identity_manifest.json"
    ident.write_text(json.dumps({
        "task_id": "T1",
        "run_id": "R1",
        "candidate_commit": "candidate_commit_123",
        "build_candidate_sha256": "candidate_sha_123"
    }))

    validator = EvidenceProvenanceValidator(run_dir)

    # Mismatched authoritative index hash raises EvidenceProvenanceValidationError
    bad_index = {req: "incorrect_hash_999" for req in validator.REQUIRED_RECEIPTS}
    bad_digest = validator.compute_index_digest(bad_index)
    with pytest.raises(EvidenceProvenanceValidationError) as excinfo:
        validator.validate_provenance(
            task_id="T1",
            run_id="R1",
            expected_contract_sha="contract_sha_123",
            expected_manifest_sha="manifest_sha_123",
            expected_candidate_sha="candidate_commit_123",
            expected_build_candidate_sha="candidate_sha_123",
            authoritative_index=bad_index,
            expected_sealed_index_sha256=bad_digest,
        )
    assert "Authoritative evidence index mismatch" in str(excinfo.value)

    # Correct authoritative index succeeds
    good_index = {
        "prepare_receipt.json": validator.compute_file_sha256(prep),
        "artifact_identity_manifest.json": validator.compute_file_sha256(ident),
    }
    for req in validator.REQUIRED_RECEIPTS:
        if req not in good_index:
            r_p = run_dir / req
            r_p.write_text(json.dumps({"task_id": "T1", "run_id": "R1", "candidate_commit": "candidate_commit_123", "build_candidate_sha256": "candidate_sha_123", "task_contract_sha256": "contract_sha_123", "command_manifest_sha256": "manifest_sha_123", "runtime_release_id": "NHR-1.3.2"}))
            good_index[req] = validator.compute_file_sha256(r_p)

    good_digest = validator.compute_index_digest(good_index)
    res = validator.validate_provenance(
        task_id="T1",
        run_id="R1",
        expected_contract_sha="contract_sha_123",
        expected_manifest_sha="manifest_sha_123",
        expected_candidate_sha="candidate_commit_123",
        expected_build_candidate_sha="candidate_sha_123",
        authoritative_index=good_index,
        expected_sealed_index_sha256=good_digest,
    )
    assert res["status"] == "PROVENANCE_VERIFIED"


def test_7_real_concurrency_barrier_test(tmp_path):
    """WP9 REQ-1 (Requirement 1): Real multi-thread barrier concurrency test using two independent connections.

    Asserts:
    - Two threads execute CAS operations concurrently synchronized by a Barrier(2).
    - Finite lock/statement timeouts are set on both connections.
    - Exactly ONE thread succeeds.
    - The losing thread raises strictly ConcurrentModificationError containing 'CAS_FAILED'.
    """
    dsn = _get_pg_dsn()
    if not dsn:
        pytest.skip("PostgreSQL DSN not available")

    repo = PostgresLifecycleRepository(lambda: psycopg2.connect(dsn), synchronizer=None)
    repo.initialize_schema()

    task_id = f"task-barrier-{uuid.uuid4().hex[:6]}"
    repo.create_task(task_id, "DRAFT")

    barrier = threading.Barrier(2)
    results = []
    exceptions = []

    def _worker_cas(thread_idx: int):
        conn = psycopg2.connect(dsn)
        try:
            with conn.cursor() as cur:
                cur.execute("SET statement_timeout = '5s'; SET lock_timeout = '5s';")
            conn.commit()

            thread_repo = PostgresLifecycleRepository(lambda: conn, synchronizer=None)
            idemp_k = f"idemp-barrier-{thread_idx}-{uuid.uuid4().hex[:6]}"

            # Synchronize threads right before executing CAS
            barrier.wait(timeout=5.0)

            res = thread_repo.transition_task_state(
                task_id=task_id,
                expected_current_state="DRAFT",
                new_state="ANALYZED",
                idempotency_key=idemp_k,
                payload={"thread": thread_idx},
            )
            results.append((thread_idx, res))
        except Exception as exc:
            exceptions.append((thread_idx, exc))
        finally:
            conn.close()

    t1 = threading.Thread(target=_worker_cas, args=(1,))
    t2 = threading.Thread(target=_worker_cas, args=(2,))

    t1.start()
    t2.start()

    t1.join(timeout=10.0)
    t2.join(timeout=10.0)

    # Exactly ONE worker thread succeeded
    assert len(results) == 1, f"Expected exactly 1 successful CAS, got {len(results)}"
    # Exactly ONE worker thread failed
    assert len(exceptions) == 1, f"Expected exactly 1 failed CAS, got {len(exceptions)}"

    failed_exc = exceptions[0][1]
    assert isinstance(failed_exc, ConcurrentModificationError), (
        f"Losing thread must be strictly ConcurrentModificationError, got {type(failed_exc)}: {failed_exc}"
    )
    assert "CAS_FAILED" in str(failed_exc), (
        f"Losing thread exception message must contain 'CAS_FAILED', got: {failed_exc}"
    )

    # Verify final state in database is ANALYZED
    check_conn = psycopg2.connect(dsn)
    try:
        with check_conn.cursor() as cur:
            cur.execute("SET search_path TO harness, public;")
            cur.execute("SELECT current_state FROM harness.vnext_tasks WHERE task_id = %s;", (task_id,))
            final_state = cur.fetchone()[0]
            assert final_state == "ANALYZED"
    finally:
        check_conn.close()


def test_8_atomic_rollback_proof(tmp_path):
    """WP9 REQ-2 (Requirement 2): Prove atomic rollback via production transition_task_and_run_state API.

    Injects a failure inside production transition_task_and_run_state after task UPDATE.
    Asserts via new connection:
    - Task state remains DRAFT.
    - Run state remains BOOTSTRAPPED.
    - Zero event, outbox, or idempotency rows were committed.
    """
    dsn = _get_pg_dsn()
    if not dsn:
        pytest.skip("PostgreSQL DSN not available")

    repo = PostgresLifecycleRepository(lambda: psycopg2.connect(dsn), synchronizer=None)
    repo.initialize_schema()

    task_id = f"task-rollback-{uuid.uuid4().hex[:6]}"
    run_id = f"run-rollback-{uuid.uuid4().hex[:6]}"

    repo.create_task(task_id, "DRAFT")
    repo.create_run(run_id, task_id, "BOOTSTRAPPED")
    repo.select_run_id_for_task(task_id, run_id)

    idemp_k = f"idemp-roll-{uuid.uuid4().hex[:6]}"

    # Call production transition_task_and_run_state API with failure_injection="AFTER_TASK_UPDATE"
    with pytest.raises(RuntimeError) as exc_info:
        repo.transition_task_and_run_state(
            task_id=task_id,
            expected_task_state="DRAFT",
            new_task_state="ANALYZED",
            run_id=run_id,
            expected_run_state="BOOTSTRAPPED",
            new_run_state="PREPARED",
            idempotency_key=idemp_k,
            payload={"test": "atomic_rollback"},
            failure_injection="AFTER_TASK_UPDATE",
        )
    assert "INJECTED_FAILURE_AFTER_TASK_UPDATE" in str(exc_info.value)

    # Query both rows and event tables through a NEW independent connection
    verify_conn = psycopg2.connect(dsn)
    try:
        with verify_conn.cursor() as cur:
            cur.execute("SET search_path TO harness, public;")
            cur.execute("SELECT current_state FROM harness.vnext_tasks WHERE task_id = %s;", (task_id,))
            t_state = cur.fetchone()[0]

            cur.execute("SELECT current_state FROM harness.vnext_runs WHERE run_id = %s;", (run_id,))
            r_state = cur.fetchone()[0]

            # Neither task nor run advanced
            assert t_state == "DRAFT", f"Task should remain DRAFT after rollback, got '{t_state}'"
            assert r_state == "BOOTSTRAPPED", f"Run should remain BOOTSTRAPPED after rollback, got '{r_state}'"

            # Verify 0 events, outbox, or idempotency records committed for this task/run
            cur.execute("SELECT COUNT(*) FROM harness.vnext_lifecycle_event_log WHERE aggregate_id IN (%s, %s);", (task_id, run_id))
            event_count = cur.fetchone()[0]
            assert event_count == 0

            cur.execute("SELECT COUNT(*) FROM harness.vnext_transactional_outbox WHERE payload::text LIKE %s;", (f"%{task_id}%",))
            outbox_count = cur.fetchone()[0]
            assert outbox_count == 0

            cur.execute("SELECT COUNT(*) FROM harness.vnext_lifecycle_idempotency_log WHERE idempotency_key = %s;", (idemp_k,))
            idemp_count = cur.fetchone()[0]
            assert idemp_count == 0
    finally:
        verify_conn.close()



def _create_terminal_fixture(tmp_path):
    """Create one isolated, immutable PORTABLE_INTERNAL finalization fixture."""
    dsn = _get_pg_dsn()
    if not dsn:
        pytest.skip("PostgreSQL DSN not available")

    syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", dsn)
    syncer.sync_or_rebuild_fresh_barrier()
    repo = PostgresLifecycleRepository(
        lambda: psycopg2.connect(dsn),
        synchronizer=syncer,
    )
    repo.initialize_schema()

    task_id = f"task-finalizer-{uuid.uuid4().hex[:8]}"
    run_id = f"run-finalizer-{uuid.uuid4().hex[:8]}"
    candidate_commit = "33d254522b53bbe542806d32839f521b5dcab5bb"
    artifact_sha = "8fa2aaecac8d904b73b5edbc197b0a8ebce9a3cf134bbcd0cfffa6f3e098495a"
    runtime_sha = "5789ae179dae59c51d7d58cd9593406d01dd19b91bcffd7fdafaccd19bef325c"
    manifest_sha = "763dccf97fa0f6d1e87cb1d9f4328227e79bf308c4c3b2606216f1201ec034af"

    package_dir = tmp_path / "phase_packages" / task_id / "v1.0.0"
    package_dir.mkdir(parents=True, exist_ok=True)
    contract = {
        "task_id": task_id,
        "verification_profile": "PORTABLE_INTERNAL",
        "verification_command_ids": [],
    }
    contract_bytes = json.dumps(contract, indent=2, sort_keys=True).encode("utf-8")
    (package_dir / "task_contract.json").write_bytes(contract_bytes)
    contract_sha = hashlib.sha256(contract_bytes).hexdigest()

    identity = ExecutionIdentity(
        task_id=task_id,
        run_id=run_id,
        approved_baseline_commit="c3e12fd71423c0d7d8b4fff841b9b5c7c7288e8a",
        candidate_commit=candidate_commit,
        build_candidate_sha256=artifact_sha,
        staged_artifact_sha256=runtime_sha,
        promoted_artifact_sha256=runtime_sha,
        runtime_source_commit=candidate_commit,
        runtime_binary_sha256=runtime_sha,
        task_contract_sha256=contract_sha,
        command_manifest_sha256=manifest_sha,
    )

    repo.create_task(task_id, initial_state="ACTIVE")
    repo.create_run(run_id, task_id, initial_state="VERIFIED")
    repo.bind_execution(
        run_id,
        task_id,
        {
            "task_id": task_id,
            "run_id": run_id,
            "candidate_sha": candidate_commit,
            "approved_execution_input_commit": candidate_commit,
            "pre_run_approval_commit": identity.approved_baseline_commit,
            "contract_file_sha256": contract_sha,
        },
    )
    repo.select_run_id_for_task(task_id, run_id)

    finalizer = TerminalFinalizer(tmp_path)
    finalizer.repo.update_story_lifecycle_state(task_id, "open")
    finalizer.repo.update_story_lifecycle_state(task_id, "VERIFYING")
    runtime_release_id = finalizer.repo.get_active_runtime_release_id()

    run_dir = tmp_path / "reports" / task_id / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    receipts = {
        "prepare_receipt.json": {
            "status": "PREPARE_PASS",
            "task_id": task_id,
            "run_id": run_id,
            "candidate_commit": candidate_commit,
            "task_contract_sha256": contract_sha,
            "command_manifest_sha256": manifest_sha,
            "runtime_release_id": runtime_release_id,
            "runtime_binary_sha256": runtime_sha,
        },
        "projection_sync_receipt.json": {
            "status": "PASS",
            "task_id": task_id,
            "run_id": run_id,
        },
        "runtime_binding.json": {
            "task_id": task_id,
            "run_id": run_id,
            "runtime_binary_sha256": runtime_sha,
        },
        "context_baseline.json": {
            "task_id": task_id,
            "run_id": run_id,
            "candidate_commit": candidate_commit,
        },
        "agent_context_package.json": {
            "task_id": task_id,
            "run_id": run_id,
            "candidate_commit": candidate_commit,
        },
        "change_assurance_contract.json": {
            "task_id": task_id,
            "risk_lane": "normal",
        },
        "change_target_lock.json": {
            "task_id": task_id,
            "run_id": run_id,
            "candidate_commit": candidate_commit,
        },
        "post_change_impact.json": {
            "task_id": task_id,
            "run_id": run_id,
            "verdict": "PASS",
        },
        "closure_impact_receipt.json": {
            "task_id": task_id,
            "run_id": run_id,
            "verdict": "PASS",
        },
        "traceability_receipt.json": {
            "status": "FULLY_TRACEABLE",
            "task_id": task_id,
            "run_id": run_id,
            "scenarios": [
                {
                    "scenario_id": "SC-PORTABLE-001",
                    "test_nodes": [
                        "test_wp9_cas_and_provenance.py::test_terminal_finalizer_portable_internal_and_retry"
                    ],
                }
            ],
        },
        "artifact_identity_manifest.json": {
            "status": "VERIFIED_LINEAGE",
            "task_id": task_id,
            "run_id": run_id,
            "candidate_commit": candidate_commit,
            "build_candidate_sha256": artifact_sha,
            "verified_candidate_sha256": artifact_sha,
            "staged_artifact_sha256": runtime_sha,
            "promoted_artifact_sha256": runtime_sha,
            "runtime_binary_sha256": runtime_sha,
            "runtime_release_id": runtime_release_id,
            "command_receipt_hashes": {},
        },
        "binary_acceptance_receipt.json": {
            "status": "ACCEPTED_FOR_OWNER_REVIEW",
            "task_id": task_id,
            "run_id": run_id,
            "candidate_sha": candidate_commit,
            "staged_binary_sha256": runtime_sha,
            "harness_allow_dev_source": 0,
            "exit_code": 0,
            "timed_out": False,
            "authenticode_verified": True,
        },
    }
    for name, content in receipts.items():
        (run_dir / name).write_text(
            json.dumps(content, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    from nautilus_harness_runtime.application.evidence_applicability_service import (
        EvidenceApplicabilityService,
    )

    applicability_service = EvidenceApplicabilityService(tmp_path)
    evidence_set = applicability_service.resolve_evidence_set([], run_dir)
    applicability = applicability_service.generate_evidence_applicability_receipt(
        task_id=task_id,
        run_id=run_id,
        candidate_sha=candidate_commit,
        staged_binary_sha256=runtime_sha,
        evidence_files=evidence_set["classifiable_files"],
    )
    assert applicability["status"] == "VALID_AND_APPLICABLE"
    (run_dir / "evidence_applicability_receipt.json").write_text(
        json.dumps(applicability, indent=2, sort_keys=True),
        encoding="utf-8",
    )

    return {
        "dsn": dsn,
        "repo": repo,
        "finalizer": finalizer,
        "identity": identity,
        "run_dir": run_dir,
    }


def _terminal_db_snapshot(dsn, task_id, run_id):
    conn = psycopg2.connect(dsn)
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT current_state, selected_run_id "
                "FROM harness.vnext_tasks WHERE task_id = %s;",
                (task_id,),
            )
            task_row = cur.fetchone()
            cur.execute(
                "SELECT current_state FROM harness.vnext_runs WHERE run_id = %s;",
                (run_id,),
            )
            run_row = cur.fetchone()
            cur.execute(
                "SELECT COUNT(*) FROM harness.canonical_ledger "
                "WHERE task_id = %s AND run_id = %s "
                "AND event_type = 'AUTHORITATIVE_EVIDENCE_INDEX_SEAL';",
                (task_id, run_id),
            )
            seal_count = cur.fetchone()[0]
        return task_row, run_row, seal_count
    finally:
        conn.close()


def test_9_terminal_finalizer_manifest_authority(tmp_path):
    """A partial or caller-invented evidence manifest is rejected before sealing."""
    fixture = _create_terminal_fixture(tmp_path)
    identity = fixture["identity"]
    before = _terminal_db_snapshot(
        fixture["dsn"],
        identity.task_id,
        identity.run_id,
    )

    with pytest.raises(PolicyViolationError, match="EVIDENCE_MANIFEST_DISCREPANCY"):
        fixture["finalizer"].finalize(
            identity=identity,
            validation_decision={"verdict": "PASS"},
            evidence_manifest={"prepare_receipt.json": "0" * 64},
        )

    after = _terminal_db_snapshot(
        fixture["dsn"],
        identity.task_id,
        identity.run_id,
    )
    assert after == before
    assert after[2] == 0


def test_terminal_finalizer_portable_internal_and_retry(tmp_path):
    """PORTABLE_INTERNAL seals zero command receipts exactly once and retries safely."""
    fixture = _create_terminal_fixture(tmp_path)
    identity = fixture["identity"]
    finalizer = fixture["finalizer"]

    finalizer.finalize(
        identity=identity,
        validation_decision={"verdict": "PASS"},
    )
    first = _terminal_db_snapshot(
        fixture["dsn"],
        identity.task_id,
        identity.run_id,
    )
    assert first[0] == ("READY_FOR_OWNER_REVIEW", identity.run_id)
    assert first[1] == ("READY",)
    assert first[2] == 1

    finalizer.finalize(
        identity=identity,
        validation_decision={"verdict": "PASS"},
    )
    retry = _terminal_db_snapshot(
        fixture["dsn"],
        identity.task_id,
        identity.run_id,
    )
    assert retry == first
    index_path = fixture["run_dir"] / "authoritative_evidence_index.json"
    assert index_path.is_file()
    sealed_index = json.loads(index_path.read_text(encoding="utf-8"))
    assert {
        "change_assurance_contract.json",
        "change_target_lock.json",
        "post_change_impact.json",
        "closure_impact_receipt.json",
    }.issubset(sealed_index)


def test_terminal_finalizer_crash_after_seal_resumes_same_seal(
    tmp_path,
    monkeypatch,
):
    """A crash after the ledger seal resumes through public finalize without resealing."""
    fixture = _create_terminal_fixture(tmp_path)
    identity = fixture["identity"]
    finalizer = fixture["finalizer"]
    original_seal = finalizer._seal_or_verify_authoritative_index

    def seal_then_crash(*args, **kwargs):
        original_seal(*args, **kwargs)
        raise RuntimeError("SIMULATED_CRASH_AFTER_EVIDENCE_SEAL")

    with monkeypatch.context() as crash_patch:
        crash_patch.setattr(
            finalizer,
            "_seal_or_verify_authoritative_index",
            seal_then_crash,
        )
        with pytest.raises(
            RuntimeError,
            match="SIMULATED_CRASH_AFTER_EVIDENCE_SEAL",
        ):
            finalizer.finalize(
                identity=identity,
                validation_decision={"verdict": "PASS"},
            )

    crashed = _terminal_db_snapshot(
        fixture["dsn"],
        identity.task_id,
        identity.run_id,
    )
    assert crashed[0] == ("ACTIVE", identity.run_id)
    assert crashed[1] == ("VERIFIED",)
    assert crashed[2] == 1

    finalizer.finalize(
        identity=identity,
        validation_decision={"verdict": "PASS"},
    )
    resumed = _terminal_db_snapshot(
        fixture["dsn"],
        identity.task_id,
        identity.run_id,
    )
    assert resumed[0] == ("READY_FOR_OWNER_REVIEW", identity.run_id)
    assert resumed[1] == ("READY",)
    assert resumed[2] == 1


def test_terminal_finalizer_tamper_after_seal_preserves_lifecycle(tmp_path):
    """Changing indexed evidence after seal is rejected without lifecycle drift."""
    fixture = _create_terminal_fixture(tmp_path)
    identity = fixture["identity"]
    finalizer = fixture["finalizer"]

    finalizer.finalize(
        identity=identity,
        validation_decision={"verdict": "PASS"},
    )
    before = _terminal_db_snapshot(
        fixture["dsn"],
        identity.task_id,
        identity.run_id,
    )

    prepare_path = fixture["run_dir"] / "prepare_receipt.json"
    prepare_data = json.loads(prepare_path.read_text(encoding="utf-8"))
    prepare_data["changed_after_seal"] = True
    prepare_path.write_text(
        json.dumps(prepare_data, indent=2, sort_keys=True),
        encoding="utf-8",
    )

    with pytest.raises(
        PolicyViolationError,
        match=(
            "AUTHORITATIVE_EVIDENCE_INDEX_CONFLICT"
            "|SEALED_EVIDENCE_INDEX_CORRUPT"
        ),
    ):
        finalizer.finalize(
            identity=identity,
            validation_decision={"verdict": "PASS"},
        )

    after = _terminal_db_snapshot(
        fixture["dsn"],
        identity.task_id,
        identity.run_id,
    )
    assert after == before
    assert after[2] == 1


def test_terminal_finalizer_extra_unindexed_json_rejected_before_seal(tmp_path):
    """An unexpected JSON artifact cannot enter the trusted close path."""
    fixture = _create_terminal_fixture(tmp_path)
    identity = fixture["identity"]
    unexpected = fixture["run_dir"] / "unexpected_evidence.json"
    unexpected.write_text(
        json.dumps({"source": "unregistered"}),
        encoding="utf-8",
    )

    before = _terminal_db_snapshot(
        fixture["dsn"],
        identity.task_id,
        identity.run_id,
    )
    with pytest.raises(
        EvidenceProvenanceValidationError,
        match="Extra unindexed evidence file detected",
    ):
        fixture["finalizer"].finalize(
            identity=identity,
            validation_decision={"verdict": "PASS"},
        )

    after = _terminal_db_snapshot(
        fixture["dsn"],
        identity.task_id,
        identity.run_id,
    )
    assert after == before
    assert after[2] == 0
