"""
tools/harness/aerr_runtime.py

Autonomous Execution & Recovery Runtime (AERR) - GASD-P v2.3
Deterministic Reliability Plane for Multi-Agent & Subagent Workflows.

Core Invariants:
1. Conversation is disposable; durable state is authoritative.
2. AERR observes, classifies, checkpoints, terminates, retries, recovers, and escalates.
   It NEVER decides architecture approval, business correctness, acceptance, or DONE.
3. DONE is strictly derived by Tier C Acceptance Reconciliation (tools/harness/reconcile_acceptance.py).
4. Subagent claims are UNVERIFIED until verified by independent machine receipts.
5. Retries are strictly bounded by failure signature (Max 2 for the same failure class).
"""

from __future__ import annotations

import enum
import hashlib
import json
import os
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# ── Constants & Limits ────────────────────────────────────────────────────────

MAX_CHECKPOINT_SIZE_BYTES = 2048  # Hard 2KB limit for durable checkpoint
MAX_RETRIES_PER_SIGNATURE = 2     # Max repair attempts for exact same failure hash
MAX_TOTAL_TASK_RETRIES = 5        # Global ceiling per subagent task
DEFAULT_CONTEXT_TOKEN_THRESHOLD = 0.80  # Trigger checkpoint at 80% context window
DEFAULT_MAX_TOOL_CALLS = 30       # Trigger checkpoint at 30 tool calls
MAX_REPETITIVE_TOOL_CALLS = 3     # Trigger loop watchdog on 3 identical consecutive calls


# ── Exceptions ────────────────────────────────────────────────────────────────

class AERRError(Exception):
    """Base error for AERR operations."""
    pass


class InvalidAERRStateTransitionError(AERRError):
    """Raised when an illegal lifecycle state transition is attempted."""
    pass


class CheckpointIntegrityError(AERRError):
    """Raised when durable checkpoint schema or verification fails."""
    pass


class CircuitBreakerTriggeredError(AERRError):
    """Raised when retry budget is exhausted for a failure signature."""
    pass


class LoopDetectedError(AERRError):
    """Raised when watchdog detects repetitive calls or ping-pong loops."""
    pass


class SideEffectViolationError(AERRError):
    """Raised when a prohibited DB, Redis, or filesystem mutation is attempted."""
    pass


# ── G5-A: 10 Lifecycle States & State Machine (AC-23) ─────────────────────────

class AERRState(str, enum.Enum):
    """
    10 Deterministic Lifecycle States for AERR Workers.
    Notice: 'DONE' is intentionally NOT a state. DONE is derived exclusively by Tier C.
    """
    INITIALIZED = "INITIALIZED"
    RUNNING = "RUNNING"
    CHECKPOINTING = "CHECKPOINTING"
    CHECKPOINTED = "CHECKPOINTED"
    INTERRUPTED = "INTERRUPTED"
    RESUMING = "RESUMING"
    RECOVERED = "RECOVERED"
    FAILED = "FAILED"
    READY_FOR_VERIFICATION = "READY_FOR_VERIFICATION"
    ESCALATED = "ESCALATED"


# Valid Transition Graph
VALID_AERR_TRANSITIONS: Dict[AERRState, Set[AERRState]] = {
    AERRState.INITIALIZED: {AERRState.RUNNING, AERRState.RESUMING, AERRState.ESCALATED},
    AERRState.RUNNING: {
        AERRState.CHECKPOINTING,
        AERRState.FAILED,
        AERRState.INTERRUPTED,
        AERRState.READY_FOR_VERIFICATION,
        AERRState.ESCALATED,
    },
    AERRState.CHECKPOINTING: {AERRState.CHECKPOINTED, AERRState.ESCALATED},
    AERRState.CHECKPOINTED: {
        AERRState.INTERRUPTED,
        AERRState.RUNNING,
        AERRState.READY_FOR_VERIFICATION,
        AERRState.ESCALATED,
    },
    AERRState.INTERRUPTED: {AERRState.RESUMING, AERRState.ESCALATED},
    AERRState.RESUMING: {AERRState.RECOVERED, AERRState.ESCALATED},
    AERRState.RECOVERED: {
        AERRState.RUNNING,
        AERRState.CHECKPOINTING,
        AERRState.READY_FOR_VERIFICATION,
        AERRState.ESCALATED,
    },
    AERRState.FAILED: {AERRState.RESUMING, AERRState.ESCALATED},
    AERRState.READY_FOR_VERIFICATION: set(),  # Terminal in AERR, hands off to Tier C
    AERRState.ESCALATED: set(),               # Terminal in AERR, hands off to Human
}


# ── G5-B: Durable Checkpoint Schema (12 Fields, <= 2KB) (AC-18) ──────────────

@dataclass
class DurableCheckpoint:
    schema_version: str            # Field 1: "aerr-checkpoint-v1"
    task_id: str                   # Field 2
    run_id: str                    # Field 3
    stage_id: str                  # Field 4
    subagent_id: str               # Field 5
    candidate_commit_sha: str      # Field 6
    candidate_tree_hash: str       # Field 7
    contract_hash: str             # Field 8
    completed_units: List[str]     # Field 9
    in_flight_unit: Optional[str]  # Field 10
    retry_counts: Dict[str, int]   # Field 11: failure_signature -> count
    created_at: str                # Field 12: ISO 8601 UTC timestamp

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def serialize(self) -> str:
        content = json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)
        byte_len = len(content.encode("utf-8"))
        if byte_len > MAX_CHECKPOINT_SIZE_BYTES:
            raise CheckpointIntegrityError(
                f"CHECKPOINT_SIZE_EXCEEDED: Size {byte_len} bytes exceeds limit of {MAX_CHECKPOINT_SIZE_BYTES} bytes"
            )
        return content

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DurableCheckpoint":
        required_fields = {
            "schema_version", "task_id", "run_id", "stage_id", "subagent_id",
            "candidate_commit_sha", "candidate_tree_hash", "contract_hash",
            "completed_units", "in_flight_unit", "retry_counts", "created_at"
        }
        missing = required_fields - set(data.keys())
        if missing:
            raise CheckpointIntegrityError(f"CHECKPOINT_SCHEMA_INVALID: Missing required fields {sorted(missing)}")
        return cls(**data)

    @classmethod
    def from_json(cls, json_str: str) -> "DurableCheckpoint":
        byte_len = len(json_str.encode("utf-8"))
        if byte_len > MAX_CHECKPOINT_SIZE_BYTES:
            raise CheckpointIntegrityError(
                f"CHECKPOINT_SIZE_EXCEEDED: Size {byte_len} bytes exceeds limit of {MAX_CHECKPOINT_SIZE_BYTES} bytes"
            )
        try:
            data = json.loads(json_str)
        except json.JSONDecodeError as err:
            raise CheckpointIntegrityError(f"CHECKPOINT_MALFORMED_JSON: {err}")
        return cls.from_dict(data)

    def verify_integrity(self, expected_tree_hash: str, expected_contract_hash: str) -> bool:
        if self.candidate_tree_hash != expected_tree_hash:
            raise CheckpointIntegrityError(
                f"TREE_HASH_MISMATCH: Checkpoint tree {self.candidate_tree_hash} != expected {expected_tree_hash}"
            )
        if self.contract_hash != expected_contract_hash:
            raise CheckpointIntegrityError(
                f"CONTRACT_HASH_MISMATCH: Checkpoint contract {self.contract_hash} != expected {expected_contract_hash}"
            )
        return True


# ── G5-C: Failure Classification & Multi-Field Signature (AC-21) ─────────────

@dataclass(frozen=True)
class FailureSignature:
    """
    FailureSignature is an Identity & Classification Consumer, NOT an independent authority.
    It directly consumes canonical failure details emitted by execution/runtime layers
    (e.g., CommandExecutionReceipt, pytest nodeid, or compiler exit records) to derive
    a deterministic 12-char SHA256 identity for retry tracking and circuit breaking.
    """
    failure_class: str
    root_symbol: str
    error_code: str
    target_file: str

    def compute_hash(self) -> str:
        payload = f"{self.failure_class}:{self.root_symbol}:{self.error_code}:{self.target_file}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()[:12]

    def readable_id(self) -> str:
        return f"{self.failure_class}@{self.root_symbol}#{self.error_code}"

    @classmethod
    def from_execution_receipt(cls, receipt: Dict[str, Any]) -> "FailureSignature":
        """Consumes a canonical execution receipt emitted by runtime layer."""
        return cls(
            failure_class=str(receipt.get("failure_class") or receipt.get("error_type") or "EXECUTION_FAILURE"),
            root_symbol=str(receipt.get("root_symbol") or receipt.get("command_id") or "unknown_symbol"),
            error_code=str(receipt.get("error_code") or receipt.get("exit_code") or "ERR_NONZERO"),
            target_file=str(receipt.get("target_file") or receipt.get("file_path") or "unknown_file"),
        )


# ── G5-F: Side-Effect Boundary Enforcement (AC-24) ───────────────────────────
# Layer 1: Command / Query Content Denylist (Machine-Enforced in AERR)
# Layer 2: Credential Isolation & Environment Allowlist (Enforced in Supervisor)
# Layer 3: Capability & Network Isolation (Container / Sandbox Boundary)
# Layer 4: Transaction Isolation & Rollback (Database Engine Boundary)

PROHIBITED_SQL_PATTERNS = [
    re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE),
    re.compile(r"\bDROP\s+DATABASE\b", re.IGNORECASE),
    re.compile(r"\bTRUNCATE\b", re.IGNORECASE),
    re.compile(r"\bALTER\s+TABLE\s+.*\bDROP\s+COLUMN\b", re.IGNORECASE),
]

PROHIBITED_REDIS_PATTERNS = [
    re.compile(r"\bFLUSHALL\b", re.IGNORECASE),
    re.compile(r"\bFLUSHDB\b", re.IGNORECASE),
    re.compile(r"\bCONFIG\s+SET\b", re.IGNORECASE),
]


def check_side_effect_sql(sql_query: str) -> None:
    """Layer 1: Verifies that SQL query does not contain destructive operations."""
    for pat in PROHIBITED_SQL_PATTERNS:
        if pat.search(sql_query):
            raise SideEffectViolationError(
                f"SIDE_EFFECT_VIOLATION: Destructive SQL operation detected matching pattern '{pat.pattern}'"
            )


def check_side_effect_redis(command: str) -> None:
    """Layer 1: Verifies that Redis command does not flush or mutate global config."""
    for pat in PROHIBITED_REDIS_PATTERNS:
        if pat.search(command):
            raise SideEffectViolationError(
                f"SIDE_EFFECT_VIOLATION: Prohibited Redis command detected matching pattern '{pat.pattern}'"
            )


@dataclass(frozen=True)
class SideEffectBoundaryAudit:
    """
    Evaluates full 4-layer side-effect boundary posture.
    Notice: If Layer 3 or Layer 4 is unverified, status remains PARTIAL.
    """
    layer1_command_denylist: str = "VERIFIED"
    layer2_credential_isolation: str = "VERIFIED_SUPERVISOR_ALLOWLIST"
    layer3_network_capability: str = "UNVERIFIED_PENDING_CONTAINER_SANDBOX"
    layer4_transaction_isolation: str = "UNVERIFIED_PENDING_ENGINE_ROLLBACK"

    @property
    def is_fully_sealed(self) -> bool:
        return (
            self.layer1_command_denylist == "VERIFIED"
            and self.layer2_credential_isolation.startswith("VERIFIED")
            and self.layer3_network_capability == "VERIFIED"
            and self.layer4_transaction_isolation == "VERIFIED"
        )

    def summary(self) -> str:
        return (
            f"Layer 1: {self.layer1_command_denylist} | "
            f"Layer 2: {self.layer2_credential_isolation} | "
            f"Layer 3: {self.layer3_network_capability} | "
            f"Layer 4: {self.layer4_transaction_isolation} -> "
            f"Overall: {'SEALED' if self.is_fully_sealed else 'PARTIAL (Layer 1-2 only)'}"
        )


# ── AERR Runtime Controller & State Machine ──────────────────────────────────

class AERRController:
    """
    Deterministic AERR Controller.
    Manages worker lifecycle, context thresholds, durable checkpointing,
    configurable bounded retries, loop detection, and hallucination firewall.
    """

    def __init__(
        self,
        task_id: str,
        run_id: str,
        stage_id: str,
        subagent_id: str,
        candidate_commit_sha: str,
        candidate_tree_hash: str,
        contract_hash: str,
        checkpoint_dir: Optional[Path] = None,
        context_token_limit: int = 100000,
        max_retries_per_signature: int = MAX_RETRIES_PER_SIGNATURE,
        max_total_task_retries: int = MAX_TOTAL_TASK_RETRIES,
    ):
        self.task_id = task_id
        self.run_id = run_id
        self.stage_id = stage_id
        self.subagent_id = subagent_id
        self.candidate_commit_sha = candidate_commit_sha
        self.candidate_tree_hash = candidate_tree_hash
        self.contract_hash = contract_hash
        self.checkpoint_dir = checkpoint_dir or Path("reports/checkpoints")
        self.context_token_limit = context_token_limit
        self.max_retries_per_signature = max_retries_per_signature
        self.max_total_task_retries = max_total_task_retries

        self.current_state: AERRState = AERRState.INITIALIZED
        self.state_history: List[Tuple[AERRState, str]] = [(AERRState.INITIALIZED, "Controller initialized")]

        # Working tracking
        self.completed_units: List[str] = []
        self.in_flight_unit: Optional[str] = None
        self.retry_counts: Dict[str, int] = {}
        self.total_retries: int = 0

        # Loop & Context Watchdogs
        self.tool_call_history: List[str] = []
        self.file_diff_history: List[str] = []
        self.accumulated_tokens: int = 0

    # ── State Transition Engine ──────────────────────────────────────────

    def transition_to(self, new_state: AERRState, reason: str = "") -> None:
        """
        Enforces deterministic state transitions according to VALID_AERR_TRANSITIONS.
        Raises InvalidAERRStateTransitionError if transition is forbidden.
        """
        valid_targets = VALID_AERR_TRANSITIONS.get(self.current_state, set())
        if new_state not in valid_targets:
            raise InvalidAERRStateTransitionError(
                f"INVALID_STATE_TRANSITION: Cannot transition from {self.current_state.value} to {new_state.value}. "
                f"Valid transitions are: {[s.value for s in valid_targets]}"
            )

        self.current_state = new_state
        self.state_history.append((new_state, reason))

    # ── G5-D: Context Exhaustion Detection (AC-17) ────────────────────────

    def check_context_exhaustion(self, current_tokens: int, current_tool_calls: int) -> bool:
        """
        Detects context window exhaustion before truncation or compaction.
        Returns True if checkpointing is required.
        """
        self.accumulated_tokens = current_tokens
        token_exhausted = current_tokens >= (self.context_token_limit * DEFAULT_CONTEXT_TOKEN_THRESHOLD)
        tool_exhausted = current_tool_calls >= DEFAULT_MAX_TOOL_CALLS

        if token_exhausted or tool_exhausted:
            if self.current_state == AERRState.RUNNING:
                self.transition_to(
                    AERRState.CHECKPOINTING,
                    f"CHECKPOINT_REQUIRED: tokens={current_tokens}/{self.context_token_limit} "
                    f"calls={current_tool_calls}/{DEFAULT_MAX_TOOL_CALLS}"
                )
            return True
        return False

    # ── G5-B: Durable Checkpointing (AC-18) ───────────────────────────────

    def create_checkpoint(self) -> DurableCheckpoint:
        """Creates and serializes durable checkpoint."""
        if self.current_state not in (AERRState.CHECKPOINTING, AERRState.RUNNING):
            raise InvalidAERRStateTransitionError(
                f"Cannot create checkpoint in state {self.current_state.value}"
            )

        if self.current_state != AERRState.CHECKPOINTING:
            self.transition_to(AERRState.CHECKPOINTING, "Manual checkpoint triggered")

        cp = DurableCheckpoint(
            schema_version="aerr-checkpoint-v1",
            task_id=self.task_id,
            run_id=self.run_id,
            stage_id=self.stage_id,
            subagent_id=self.subagent_id,
            candidate_commit_sha=self.candidate_commit_sha,
            candidate_tree_hash=self.candidate_tree_hash,
            contract_hash=self.contract_hash,
            completed_units=list(self.completed_units),
            in_flight_unit=self.in_flight_unit,
            retry_counts=dict(self.retry_counts),
            created_at=datetime.now(timezone.utc).isoformat(),
        )

        # Validate serialization and size
        _ = cp.serialize()

        # Save to disk if checkpoint_dir provided
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
        cp_file = self.checkpoint_dir / f"checkpoint_{self.subagent_id}.json"
        cp_file.write_text(cp.serialize(), encoding="utf-8")

        self.transition_to(AERRState.CHECKPOINTED, f"Checkpoint written to {cp_file}")
        return cp

    # ── G5-D: Fresh-Agent Recovery Invariant (AC-19) ───────────────────────

    @classmethod
    def recover_fresh_agent(
        cls,
        checkpoint_path: Path,
        expected_tree_hash: str,
        expected_contract_hash: str,
    ) -> "AERRController":
        """
        Recovers a FRESH agent controller solely from durable checkpoint on disk.
        Conversation is disposable; state is durable.
        """
        if not checkpoint_path.exists():
            raise CheckpointIntegrityError(f"CHECKPOINT_NOT_FOUND: {checkpoint_path}")

        raw_json = checkpoint_path.read_text(encoding="utf-8")
        cp = DurableCheckpoint.from_json(raw_json)
        cp.verify_integrity(expected_tree_hash, expected_contract_hash)

        # Instantiate brand-new fresh controller
        controller = cls(
            task_id=cp.task_id,
            run_id=cp.run_id,
            stage_id=cp.stage_id,
            subagent_id=cp.subagent_id,
            candidate_commit_sha=cp.candidate_commit_sha,
            candidate_tree_hash=cp.candidate_tree_hash,
            contract_hash=cp.contract_hash,
            checkpoint_dir=checkpoint_path.parent,
        )

        controller.completed_units = list(cp.completed_units)
        controller.in_flight_unit = cp.in_flight_unit
        controller.retry_counts = dict(cp.retry_counts)

        # Transition fresh controller: INITIALIZED -> RESUMING -> RECOVERED
        controller.transition_to(AERRState.RESUMING, "Fresh agent resumed from durable checkpoint")
        controller.transition_to(AERRState.RECOVERED, "State successfully verified without chat memory")

        return controller

    # ── G5-C: Failure Classification & Bounded Retry (AC-21) ──────────────

    def record_failure_and_decide_retry(self, sig: FailureSignature) -> str:
        """
        Enforces bounded retry budget:
        - Max 2 retries for the same failure signature hash
        - Max 5 total retries per task
        Transitions to ESCALATED if budget exceeded; else permits retry.
        """
        sig_hash = sig.compute_hash()
        current_count = self.retry_counts.get(sig_hash, 0)

        if current_count >= self.max_retries_per_signature:
            self.transition_to(
                AERRState.ESCALATED,
                f"CIRCUIT_BREAKER_TRIGGERED: Failure signature {sig.readable_id()} [{sig_hash}] "
                f"hit max retries ({self.max_retries_per_signature})"
            )
            raise CircuitBreakerTriggeredError(
                f"CIRCUIT_BREAKER_TRIGGERED: Repeated failure {sig.readable_id()} [{sig_hash}] "
                f"attempted {current_count + 1} times without resolution"
            )

        if self.total_retries >= self.max_total_task_retries:
            self.transition_to(
                AERRState.ESCALATED,
                f"CIRCUIT_BREAKER_TRIGGERED: Task total retries exceeded limit ({self.max_total_task_retries})"
            )
            raise CircuitBreakerTriggeredError(
                f"CIRCUIT_BREAKER_TRIGGERED: Global retry budget exhausted ({self.total_retries} attempts)"
            )

        # Record retry attempt
        self.retry_counts[sig_hash] = current_count + 1
        self.total_retries += 1
        self.transition_to(
            AERRState.FAILED,
            f"Failure {sig.readable_id()} recorded (attempt {current_count + 1}/{self.max_retries_per_signature})"
        )
        self.transition_to(AERRState.RESUMING, "Resuming worker for bounded repair")
        return f"RETRY_PERMITTED: attempt {current_count + 1}/{self.max_retries_per_signature}"

    # ── G5-E: Loop & No-Progress Watchdog (AC-22) ─────────────────────────

    def record_tool_call_and_check_loop(self, tool_name: str, tool_args_hash: str) -> None:
        """
        Watches for repetitive calls or infinite loops.
        If last N calls are identical, terminates and escalates.
        """
        signature = f"{tool_name}:{tool_args_hash}"
        self.tool_call_history.append(signature)

        if len(self.tool_call_history) >= MAX_REPETITIVE_TOOL_CALLS:
            last_n = self.tool_call_history[-MAX_REPETITIVE_TOOL_CALLS:]
            if len(set(last_n)) == 1:
                self.transition_to(
                    AERRState.ESCALATED,
                    f"LOOP_DETECTED: Tool call '{tool_name}' executed {MAX_REPETITIVE_TOOL_CALLS} times with identical inputs"
                )
                raise LoopDetectedError(
                    f"LOOP_DETECTED: Repetitive tool loop on '{tool_name}' without state progression"
                )

    def record_diff_and_check_ping_pong(self, diff_hash: str) -> None:
        """Detects ping-pong / oscillatory diffs (A -> B -> A -> B)."""
        self.file_diff_history.append(diff_hash)
        if len(self.file_diff_history) >= 4:
            d = self.file_diff_history[-4:]
            if d[0] == d[2] and d[1] == d[3] and d[0] != d[1]:
                self.transition_to(
                    AERRState.ESCALATED,
                    "LOOP_DETECTED: Oscillatory ping-pong code mutation detected (A -> B -> A -> B)"
                )
                raise LoopDetectedError("LOOP_DETECTED: Oscillatory diff loop detected")

    # ── G5-G: Hallucination Firewall (AC-20) ──────────────────────────────

    def process_subagent_claim(self, raw_claim: Dict[str, Any]) -> Tuple[str, str]:
        """
        Hallucination Firewall: Subagent Claim != Authoritative Evidence.
        Regardless of what subagent claims, status is marked SUBAGENT_CLAIM_UNVERIFIED.
        Transitions state to READY_FOR_VERIFICATION.
        """
        claimed_status = raw_claim.get("status", "UNKNOWN")
        claim_msg = raw_claim.get("message", "")

        # AERR forbids claiming DONE directly
        if self.current_state in (AERRState.RUNNING, AERRState.RECOVERED, AERRState.CHECKPOINTED):
            self.transition_to(
                AERRState.READY_FOR_VERIFICATION,
                f"Subagent claimed '{claimed_status}', queued for independent machine verification"
            )

        return (
            "SUBAGENT_CLAIM_UNVERIFIED",
            f"Claim '{claimed_status}' received: '{claim_msg}'. Independent machine verification required."
        )
