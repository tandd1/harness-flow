"""Supervisor-owned command output evidence recording boundary (WP6).

Stage workers may produce process output, but only the control-plane supervisor may
hash, sign, and persist evidence derived from that output.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
from dataclasses import asdict, dataclass, replace
from typing import Any, Dict, Optional

from nautilus_harness_runtime.engine.supervisor_execution_engine import (
    SupervisorExecutionError,
)
from nautilus_harness_runtime.serializers.jcs_rfc8785 import canonicalize_rfc8785


WORKER_EXECUTION_ROLES = frozenset({"WORKER", "WORKER_SUBPROCESS"})
COMMAND_EXECUTION_RECORDED = "COMMAND_EXECUTION_RECORDED"


class WorkerMutationForbiddenError(SupervisorExecutionError):
    """Raised when a stage worker attempts to mutate evidence or lifecycle state."""


@dataclass(frozen=True)
class CommandExecutionReceipt:
    task_id: str
    run_id: str
    stage_id: str
    command_id: str
    exit_code: int
    stdout_hash: str
    stderr_hash: str
    duration_seconds: float
    recorded_by: str = "SUPERVISOR"
    receipt_signature: str = ""


def _normalized_role(role: Optional[str]) -> Optional[str]:
    if role is None:
        return None
    if not isinstance(role, str):
        raise SupervisorExecutionError(
            "INVALID_EXECUTION_ROLE: execution role must be a string or None"
        )
    return role.strip().upper()


def _receipt_signing_payload(receipt: CommandExecutionReceipt) -> Dict[str, Any]:
    payload = asdict(receipt)
    payload.pop("receipt_signature", None)
    return payload


def verify_evidence_mutation_authority(
    execution_role: Optional[str] = None,
) -> None:
    """Shared fail-closed guard for every evidence mutation API."""
    caller_role = _normalized_role(execution_role)
    process_role = _normalized_role(os.environ.get("HARNESS_EXECUTION_ROLE"))
    forbidden_role = next(
        (
            role
            for role in (process_role, caller_role)
            if role in WORKER_EXECUTION_ROLES
        ),
        None,
    )
    if forbidden_role is not None:
        raise WorkerMutationForbiddenError(
            "WORKER_EVIDENCE_MUTATION_FORBIDDEN: "
            f"execution role '{forbidden_role}' cannot record state or evidence"
        )


class SupervisorEvidenceRecorder:
    """Canonicalize, sign, and optionally persist supervisor-owned evidence receipts.

    When a repository is supplied it must expose
    ``record_command_execution_receipt(receipt=..., outbox_event=...)`` and must
    atomically persist the receipt and its outbox event.
    """

    def __init__(self, secret_key: str, repository: Optional[Any] = None):
        if not isinstance(secret_key, str) or not secret_key.strip():
            raise SupervisorExecutionError(
                "SECRET_KEY_REQUIRED: SupervisorEvidenceRecorder requires an explicit secret key from key provider"
            )
        self._secret_key = secret_key
        self._repository = repository

    def verify_caller_authority(self, execution_role: Optional[str] = None) -> None:
        """Reject worker callers, including attempts to spoof an explicit supervisor role."""
        verify_evidence_mutation_authority(execution_role)

    def record_command_execution(
        self,
        task_id: str,
        run_id: str,
        stage_id: str,
        command_id: str,
        exit_code: int,
        stdout: str,
        stderr: str,
        duration_seconds: float,
        execution_role: Optional[str] = None,
    ) -> CommandExecutionReceipt:
        self.verify_caller_authority(execution_role)
        self._validate_execution_data(
            task_id=task_id,
            run_id=run_id,
            stage_id=stage_id,
            command_id=command_id,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=duration_seconds,
        )

        unsigned_receipt = CommandExecutionReceipt(
            task_id=task_id,
            run_id=run_id,
            stage_id=stage_id,
            command_id=command_id,
            exit_code=exit_code,
            stdout_hash=self._canonical_output_hash(stdout),
            stderr_hash=self._canonical_output_hash(stderr),
            duration_seconds=float(duration_seconds),
        )
        receipt = replace(
            unsigned_receipt,
            receipt_signature=self._sign_receipt(unsigned_receipt),
        )

        if self._repository is not None:
            self._persist_receipt(receipt)
        return receipt

    def verify_receipt_provenance(self, receipt: CommandExecutionReceipt) -> bool:
        if not isinstance(receipt, CommandExecutionReceipt):
            return False
        if (
            receipt.recorded_by != "SUPERVISOR"
            or not isinstance(receipt.receipt_signature, str)
            or not receipt.receipt_signature
        ):
            return False
        try:
            expected_signature = self._sign_receipt(receipt)
        except (TypeError, ValueError):
            return False
        return hmac.compare_digest(receipt.receipt_signature, expected_signature)

    @staticmethod
    def _canonical_output_hash(output: str) -> str:
        canonical_output = canonicalize_rfc8785(output)
        return hashlib.sha256(canonical_output).hexdigest()

    def _sign_receipt(self, receipt: CommandExecutionReceipt) -> str:
        canonical_receipt = canonicalize_rfc8785(_receipt_signing_payload(receipt))
        return hmac.new(
            self._secret_key.encode("utf-8"),
            canonical_receipt,
            hashlib.sha256,
        ).hexdigest()

    def _persist_receipt(self, receipt: CommandExecutionReceipt) -> None:
        persist = getattr(
            self._repository,
            "record_command_execution_receipt",
            None,
        )
        if not callable(persist):
            raise SupervisorExecutionError(
                "EVIDENCE_REPOSITORY_CONTRACT_UNSUPPORTED: repository must expose record_command_execution_receipt"
            )

        outbox_event = {
            "event_type": COMMAND_EXECUTION_RECORDED,
            "aggregate_type": "COMMAND_EXECUTION",
            "aggregate_id": (
                f"{receipt.task_id}:{receipt.run_id}:"
                f"{receipt.stage_id}:{receipt.command_id}"
            ),
            "destination": "evidence_projection",
            "payload": asdict(receipt),
        }
        persist(receipt=receipt, outbox_event=outbox_event)

    @staticmethod
    def _validate_execution_data(
        *,
        task_id: str,
        run_id: str,
        stage_id: str,
        command_id: str,
        exit_code: int,
        stdout: str,
        stderr: str,
        duration_seconds: float,
    ) -> None:
        identifiers = {
            "task_id": task_id,
            "run_id": run_id,
            "stage_id": stage_id,
            "command_id": command_id,
        }
        for name, value in identifiers.items():
            if not isinstance(value, str) or not value.strip():
                raise SupervisorExecutionError(
                    f"INVALID_RECEIPT_FIELD: {name} must be a non-empty string"
                )
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            raise SupervisorExecutionError(
                "INVALID_RECEIPT_FIELD: exit_code must be an integer"
            )
        if not isinstance(stdout, str) or not isinstance(stderr, str):
            raise SupervisorExecutionError(
                "INVALID_RECEIPT_FIELD: stdout and stderr must be strings"
            )
        if (
            isinstance(duration_seconds, bool)
            or not isinstance(duration_seconds, (int, float))
            or not math.isfinite(float(duration_seconds))
            or duration_seconds < 0
        ):
            raise SupervisorExecutionError(
                "INVALID_RECEIPT_FIELD: duration_seconds must be a finite non-negative number"
            )
