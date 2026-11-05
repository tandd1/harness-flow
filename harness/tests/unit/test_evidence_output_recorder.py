"""WP6 tests for the supervisor-side evidence and output recorder boundary."""

import hashlib
import subprocess
from dataclasses import replace
from unittest.mock import MagicMock, patch

import pytest

from nautilus_harness_runtime.engine.evidence_output_recorder import (
    COMMAND_EXECUTION_RECORDED,
    SupervisorEvidenceRecorder,
    WorkerMutationForbiddenError,
)
from nautilus_harness_runtime.engine.supervisor_execution_engine import (
    SignedExecutionToken,
    SupervisorExecutionEngine,
)
from nautilus_harness_runtime.parsers.command_manifest_parser import (
    CommandDefinition,
    CommandRole,
    CommandType,
)
from nautilus_harness_runtime.serializers.jcs_rfc8785 import canonicalize_rfc8785


class InMemoryEvidenceRepository:
    def __init__(self):
        self.receipts = []
        self.outbox_events = []

    def record_command_execution_receipt(self, *, receipt, outbox_event):
        self.receipts.append(receipt)
        self.outbox_events.append(outbox_event)


def _record_sample(recorder, *, execution_role="SUPERVISOR"):
    return recorder.record_command_execution(
        task_id="TASK-WP6-1",
        run_id="RUN-WP6-1",
        stage_id="stage_verify",
        command_id="cmd_verify",
        exit_code=0,
        stdout="verified\n✓",
        stderr="",
        duration_seconds=1.25,
        execution_role=execution_role,
    )


def test_canonical_output_hashes_and_receipt_signature(monkeypatch):
    monkeypatch.delenv("HARNESS_EXECUTION_ROLE", raising=False)
    recorder = SupervisorEvidenceRecorder(secret_key="receipt_secret_123")

    receipt = _record_sample(recorder)

    expected_stdout_hash = hashlib.sha256(
        canonicalize_rfc8785("verified\n✓")
    ).hexdigest()
    expected_stderr_hash = hashlib.sha256(canonicalize_rfc8785("")).hexdigest()
    assert receipt.stdout_hash == expected_stdout_hash
    assert receipt.stderr_hash == expected_stderr_hash
    assert receipt.recorded_by == "SUPERVISOR"
    assert len(receipt.receipt_signature) == 64
    assert recorder.verify_receipt_provenance(receipt) is True

    tampered = replace(receipt, stdout_hash="0" * 64)
    assert recorder.verify_receipt_provenance(tampered) is False
    wrong_origin = replace(receipt, recorded_by="WORKER_SUBPROCESS")
    assert recorder.verify_receipt_provenance(wrong_origin) is False


@pytest.mark.parametrize("worker_role", ["WORKER", "WORKER_SUBPROCESS"])
def test_explicit_worker_role_cannot_record_evidence(worker_role, monkeypatch):
    monkeypatch.delenv("HARNESS_EXECUTION_ROLE", raising=False)
    recorder = SupervisorEvidenceRecorder(secret_key="receipt_secret_123")

    with pytest.raises(WorkerMutationForbiddenError) as exc_info:
        _record_sample(recorder, execution_role=worker_role)

    assert "WORKER_EVIDENCE_MUTATION_FORBIDDEN" in str(exc_info.value)


def test_worker_process_environment_cannot_spoof_supervisor_authority(
    monkeypatch,
    tmp_path,
):
    from nautilus_harness_runtime.evidence_service import EvidenceService

    monkeypatch.setenv("HARNESS_EXECUTION_ROLE", "WORKER_SUBPROCESS")
    repository = InMemoryEvidenceRepository()
    recorder = SupervisorEvidenceRecorder(
        secret_key="receipt_secret_123",
        repository=repository,
    )

    with pytest.raises(WorkerMutationForbiddenError) as exc_info:
        _record_sample(recorder, execution_role="SUPERVISOR")

    assert "WORKER_EVIDENCE_MUTATION_FORBIDDEN" in str(exc_info.value)
    assert repository.receipts == []
    assert repository.outbox_events == []

    legacy_service = EvidenceService(tmp_path)
    with pytest.raises(WorkerMutationForbiddenError) as journal_exc:
        legacy_service.append_journal_entry("FORGED", {"source": "worker"})
    with pytest.raises(WorkerMutationForbiddenError) as manifest_exc:
        legacy_service.generate_evidence_manifest([])
    assert "WORKER_EVIDENCE_MUTATION_FORBIDDEN" in str(journal_exc.value)
    assert "WORKER_EVIDENCE_MUTATION_FORBIDDEN" in str(manifest_exc.value)
    assert not legacy_service.journal_path.exists()
    assert not legacy_service.manifest_path.exists()


def test_supervisor_persists_signed_receipt_and_outbox_event(monkeypatch):
    monkeypatch.delenv("HARNESS_EXECUTION_ROLE", raising=False)
    repository = InMemoryEvidenceRepository()
    recorder = SupervisorEvidenceRecorder(
        secret_key="receipt_secret_123",
        repository=repository,
    )

    receipt = _record_sample(recorder)

    assert repository.receipts == [receipt]
    assert len(repository.outbox_events) == 1
    event = repository.outbox_events[0]
    assert event["event_type"] == COMMAND_EXECUTION_RECORDED
    assert event["destination"] == "evidence_projection"
    assert event["payload"]["receipt_signature"] == receipt.receipt_signature
    assert recorder.verify_receipt_provenance(receipt) is True


@patch("subprocess.run")
def test_supervisor_engine_attaches_output_receipt(
    mock_subprocess_run,
    tmp_path,
    monkeypatch,
):
    monkeypatch.delenv("HARNESS_EXECUTION_ROLE", raising=False)
    proc = MagicMock(returncode=7, stdout="command stdout", stderr="command stderr")
    mock_subprocess_run.return_value = proc
    recorder = SupervisorEvidenceRecorder(secret_key="receipt_secret_123")
    engine = SupervisorExecutionEngine(
        secret_key="execution_secret_123",
        recorder=recorder,
    )
    command = CommandDefinition(
        command_id="cmd_verify",
        command_role=CommandRole.VERIFY,
        command_type=CommandType.BINARY,
        argv=["harness-cli", "verify"],
        cwd=".",
        timeout_seconds=10,
    )
    token = SignedExecutionToken.create(
        "TASK-WP6-1",
        "RUN-WP6-1",
        "stage_verify",
        "cmd_verify",
        "execution_secret_123",
    )

    result = engine.execute_subprocess(
        command_def=command,
        token=token,
        task_id="TASK-WP6-1",
        run_id="RUN-WP6-1",
        stage_id="stage_verify",
        workspace_root=str(tmp_path),
    )

    assert result.exit_code == 7
    assert result.is_success is False
    assert result.receipt is not None
    assert result.receipt.exit_code == 7
    assert result.receipt.task_id == "TASK-WP6-1"
    assert result.receipt.stdout_hash == hashlib.sha256(
        canonicalize_rfc8785("command stdout")
    ).hexdigest()
    assert recorder.verify_receipt_provenance(result.receipt) is True


@patch("subprocess.run")
def test_timed_out_worker_output_is_still_recorded(
    mock_subprocess_run,
    tmp_path,
    monkeypatch,
):
    monkeypatch.delenv("HARNESS_EXECUTION_ROLE", raising=False)
    mock_subprocess_run.side_effect = subprocess.TimeoutExpired(
        cmd=["harness-cli", "verify"],
        timeout=1,
        output=b"partial output",
        stderr=b"partial error",
    )
    recorder = SupervisorEvidenceRecorder(secret_key="receipt_secret_123")
    engine = SupervisorExecutionEngine(
        secret_key="execution_secret_123",
        recorder=recorder,
    )
    command = CommandDefinition(
        command_id="cmd_verify",
        command_role=CommandRole.VERIFY,
        command_type=CommandType.BINARY,
        argv=["harness-cli", "verify"],
        cwd=".",
        timeout_seconds=1,
    )
    token = SignedExecutionToken.create(
        "TASK-WP6-1",
        "RUN-WP6-1",
        "stage_verify",
        "cmd_verify",
        "execution_secret_123",
    )

    result = engine.execute_subprocess(
        command_def=command,
        token=token,
        task_id="TASK-WP6-1",
        run_id="RUN-WP6-1",
        stage_id="stage_verify",
        workspace_root=str(tmp_path),
    )

    assert result.exit_code == 124
    assert result.stdout == "partial output"
    assert result.stderr.startswith("partial error\nTIMED_OUT:")
    assert result.receipt is not None
    assert result.receipt.exit_code == 124
    assert recorder.verify_receipt_provenance(result.receipt) is True
