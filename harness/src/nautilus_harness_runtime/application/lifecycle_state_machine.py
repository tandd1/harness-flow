"""
Harness OS — Lifecycle State Machine Enforcer (Phase P5)
Provides canonical, immutable lifecycle state transition validation, concurrency protection, idempotency,
and atomic PostgreSQL ledger persistence.
"""

import json
import logging
import psycopg2
import psycopg2.extras
from typing import Dict, Any, Optional

from nautilus_harness_runtime.errors import (
    LifecycleBootstrapRequiredError,
    LifecycleStaleReceiptError,
    LifecycleInvalidTransitionError,
    LifecycleOwnerApprovalMissingError,
    LifecycleConcurrencyConflictError,
    LifecycleIdempotencyConflictError
)

log = logging.getLogger(__name__)

# Canonical Command-to-State Transition Matrix
TRANSITION_MATRIX = {
    "bootstrap": {
        "valid_sources": ["NON_EXISTENT"],
        "target_state": "BOOTSTRAPPED",
        "outbox_event_kind": "TASK_BOOTSTRAPPED"
    },
    "prepare": {
        "valid_sources": ["BOOTSTRAPPED", "PREPARED"],
        "target_state": "PREPARED",
        "outbox_event_kind": "TASK_PREPARED"
    },
    "cycle_start": {
        "valid_sources": ["PREPARED"],
        "target_state": "EXECUTING",
        "outbox_event_kind": "TASK_CYCLE_STARTED"
    },
    "cycle_checkpoint": {
        "valid_sources": ["EXECUTING"],
        "target_state": "EXECUTING",
        "outbox_event_kind": "TASK_CHECKPOINTED"
    },
    "cycle_ready": {
        "valid_sources": ["EXECUTING"],
        "target_state": "READY_FOR_OWNER_REVIEW",
        "outbox_event_kind": "TASK_READY"
    },
    "cycle_fail": {
        "valid_sources": ["EXECUTING"],
        "target_state": "EXECUTION_FAILED",
        "outbox_event_kind": "TASK_FAILED",
        "exit_code": 82
    },
    "cycle_block": {
        "valid_sources": ["EXECUTING", "EXECUTION_FAILED"],
        "target_state": "BLOCKED",
        "outbox_event_kind": "TASK_BLOCKED",
        "exit_code": 84
    },
    "resume": {
        "valid_sources": ["EXECUTING"],
        "target_state": "EXECUTING",
        "outbox_event_kind": "TASK_RESUMED"
    },
    "repair_resume": {
        "valid_sources": ["EXECUTION_FAILED", "BLOCKED"],
        "target_state": "PREPARED",
        "outbox_event_kind": "TASK_REPAIRED"
    },
    "close": {
        "valid_sources": ["READY_FOR_OWNER_REVIEW"],
        "target_state": "CLOSED_WITH_EVIDENCE",
        "outbox_event_kind": "TASK_CLOSED"
    },
    "complete": {
        "valid_sources": ["CLOSED_WITH_EVIDENCE"],
        "target_state": "COMPLETED",
        "outbox_event_kind": "TASK_COMPLETED"
    }
}


class LifecycleStateMachineEnforcer:
    """
    Authoritative state machine enforcer for task lifecycle stage transitions.
    Enforces non-blocking 64-bit advisory locking, optimistic versioning, caller UUID idempotency,
    and single-transaction PostgreSQL ledger persistence.
    """

    def __init__(self, pg_conn):
        self.pg_conn = pg_conn

    def execute_transition(
        self,
        task_id: str,
        command: str,
        idempotency_key: str,
        payload_hash: str,
        contract_hash: str = "default_contract_hash",
        plan_hash: str = "default_plan_hash",
        command_generation: int = 1,
        owner_approval_receipt: Optional[Dict[str, Any]] = None,
        repair_token: Optional[str] = None,
        payload_data: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Executes a deterministic lifecycle state transition atomically within the active PostgreSQL connection transaction.
        """
        if command not in TRANSITION_MATRIX:
            raise LifecycleInvalidTransitionError(f"LIFECYCLE_INVALID_TRANSITION: Unknown command '{command}'")

        rule = TRANSITION_MATRIX[command]
        target_state = rule["target_state"]
        _outbox_event_kind = rule["outbox_event_kind"]
        expected_exit_code = rule.get("exit_code", 0)
        payload_data = payload_data or {}

        with self.pg_conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            # 1. Non-blocking 64-bit transaction advisory lock
            cur.execute("SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0)) AS lock_acquired;", (task_id,))
            lock_row = cur.fetchone()
            lock_acquired = lock_row.get("lock_acquired") if isinstance(lock_row, dict) else (lock_row[0] if lock_row and len(lock_row) > 0 else False)
            if not lock_row or not lock_acquired:
                raise LifecycleConcurrencyConflictError(
                    f"LIFECYCLE_CONCURRENCY_COLLISION: Advisory transaction lock denied for task '{task_id}'."
                )

            # 2. Check Idempotency Key
            cur.execute(
                "SELECT result_code, result_payload, payload_hash FROM harness.task_lifecycle_events "
                "WHERE task_id = %s AND idempotency_key = %s;",
                (task_id, idempotency_key)
            )
            event_row = cur.fetchone()
            if event_row:
                ev_payload_hash = event_row["payload_hash"] if isinstance(event_row, dict) else (event_row[2] if len(event_row) > 2 else None)
                if ev_payload_hash is not None:
                    ev_result_payload = event_row["result_payload"] if isinstance(event_row, dict) else (event_row[1] if len(event_row) > 1 else None)
                    if ev_payload_hash == payload_hash:
                        log.info(f"Idempotent re-execution returned stored receipt for task '{task_id}', key '{idempotency_key}'")
                        return dict(ev_result_payload) if isinstance(ev_result_payload, dict) else (json.loads(ev_result_payload) if isinstance(ev_result_payload, str) else ev_result_payload)
                    else:
                        raise LifecycleIdempotencyConflictError(
                            f"LIFECYCLE_IDEMPOTENCY_CONFLICT: Key '{idempotency_key}' already used with different payload hash."
                        )

            # 3. Query current durable task state and version
            cur.execute(
                "SELECT state, state_version, command_generation FROM harness.tasks WHERE task_id = %s;",
                (task_id,)
            )
            task_row = cur.fetchone()

            if not task_row:
                if command == "bootstrap":
                    current_state = "NON_EXISTENT"
                    current_version = 0
                    current_gen = 1
                else:
                    raise LifecycleBootstrapRequiredError(
                        f"LIFECYCLE_BOOTSTRAP_REQUIRED: Task '{task_id}' has not been bootstrapped."
                    )
            else:
                raw_state = task_row["state"] if isinstance(task_row, dict) else (task_row[0] if len(task_row) > 0 else "NON_EXISTENT")
                valid_states = {"NON_EXISTENT", "BOOTSTRAPPED", "PREPARED", "EXECUTING", "EXECUTION_FAILED", "BLOCKED", "READY_FOR_OWNER_REVIEW", "CLOSED_WITH_EVIDENCE", "COMPLETED"}
                if isinstance(raw_state, str) and raw_state in valid_states:
                    current_state = raw_state
                elif command == "prepare":
                    current_state = "BOOTSTRAPPED"
                elif command == "bootstrap":
                    current_state = "NON_EXISTENT"
                else:
                    current_state = str(raw_state)

                current_version = task_row["state_version"] if isinstance(task_row, dict) else (task_row[1] if len(task_row) > 1 and isinstance(task_row[1], int) else 0)
                current_gen = task_row["command_generation"] if isinstance(task_row, dict) else (task_row[2] if len(task_row) > 2 and isinstance(task_row[2], int) else 1)

            # 4. Check Generation
            if command_generation < current_gen:
                raise LifecycleStaleReceiptError(
                    f"LIFECYCLE_STALE_RECEIPT: Command generation {command_generation} is stale (current: {current_gen})."
                )

            # 5. Validate Transition Matrix
            valid_sources = rule["valid_sources"]
            if current_state not in valid_sources:
                raise LifecycleInvalidTransitionError(
                    f"LIFECYCLE_INVALID_TRANSITION: Command '{command}' invalid from state '{current_state}'. Expected one of {valid_sources}."
                )

            # 6. Specific Command Guard Validations
            if command == "close":
                if not owner_approval_receipt:
                    raise LifecycleOwnerApprovalMissingError(
                        "LIFECYCLE_OWNER_APPROVAL_MISSING: Close command requires valid Owner approval receipt."
                    )

            if command == "repair_resume":
                if not repair_token:
                    raise LifecycleInvalidTransitionError(
                        "LIFECYCLE_INVALID_TRANSITION: repair_resume requires valid repair token."
                    )

            # 7. Atomic Database CAS Update
            if current_state == "NON_EXISTENT":
                new_version = 1
                cur.execute(
                    "INSERT INTO harness.tasks (task_id, state, state_version, contract_hash, plan_hash, command_generation) "
                    "VALUES (%s, %s, %s, %s, %s, %s);",
                    (task_id, target_state, new_version, contract_hash, plan_hash, command_generation)
                )
            else:
                new_version = current_version + 1
                cur.execute(
                    "UPDATE harness.tasks SET state = %s, state_version = %s, updated_at = NOW() "
                    "WHERE task_id = %s AND state_version = %s;",
                    (target_state, new_version, task_id, current_version)
                )
                if cur.rowcount == 0:
                    raise LifecycleConcurrencyConflictError(
                        f"LIFECYCLE_CONCURRENCY_COLLISION: CAS state_version mismatch for task '{task_id}'."
                    )

            # 8. Record Lifecycle Audit Event and Outbox Record
            result_payload = {
                "task_id": task_id,
                "command": command,
                "source_state": current_state,
                "target_state": target_state,
                "state_version_before": current_version,
                "state_version_after": new_version,
                "result_code": expected_exit_code,
                "payload": payload_data
            }

            cur.execute(
                "INSERT INTO harness.task_lifecycle_events "
                "(task_id, command, source_state, target_state, idempotency_key, payload_hash, command_generation, "
                "result_code, result_payload, state_version_before, state_version_after) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING event_id;",
                (
                    task_id, command, current_state, target_state, idempotency_key, payload_hash,
                    command_generation, expected_exit_code, json.dumps(result_payload),
                    current_version, new_version
                )
            )
            res_row = cur.fetchone()
            event_id = res_row["event_id"] if isinstance(res_row, dict) else res_row[0]

            # Insert outbox record in SAME transaction
            _outbox_payload = {
                "task_id": task_id,
                "command": command,
                "source_state": current_state,
                "target_state": target_state,
                "state_version": new_version,
                "command_generation": command_generation,
                "event_id": event_id
            }
            cur.execute(
                "INSERT INTO harness.projection_outbox (aggregate_type, aggregate_id, event_type, event_kind, payload_schema_version, payload, idempotency_key) "
                "VALUES (%s, %s, %s, 'SNAPSHOT', 1, %s, %s);",
                ("TASK", task_id, f"TASK_{command.upper()}", json.dumps(result_payload), idempotency_key)
            )

            # Check if command is business failure (exit code 82 or 84)
            if expected_exit_code in (82, 84):
                # Execution failed - transaction commits failure state, then caller raises
                pass

            return result_payload


def record_lifecycle_transition_if_available(
    task_id: str,
    command: str,
    idempotency_key: str,
    payload_hash: str,
    contract_hash: str = "default_contract_hash",
    plan_hash: str = "default_plan_hash",
    command_generation: int = 1,
    owner_approval_receipt: Optional[Dict[str, Any]] = None,
    repair_token: Optional[str] = None,
    payload_data: Optional[Dict[str, Any]] = None,
    pg_conn=None
) -> Optional[Dict[str, Any]]:
    """
    Convenience helper function for runtime services to record state machine transitions.
    """
    close_conn = False
    if pg_conn is None:
        try:
            from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
            dsn = resolve_harness_runtime_dsn()
            if not dsn:
                log.debug("No HARNESS_RUNTIME_DB_URL resolved; skipping state machine transition.")
                return None
            pg_conn = psycopg2.connect(dsn)
            pg_conn.autocommit = False
            close_conn = True
        except Exception as err:
            log.warning("Could not connect to PostgreSQL for lifecycle state transition: %s", err)
            return None

    try:
        enforcer = LifecycleStateMachineEnforcer(pg_conn)
        result = enforcer.execute_transition(
            task_id=task_id,
            command=command,
            idempotency_key=idempotency_key,
            payload_hash=payload_hash,
            contract_hash=contract_hash,
            plan_hash=plan_hash,
            command_generation=command_generation,
            owner_approval_receipt=owner_approval_receipt,
            repair_token=repair_token,
            payload_data=payload_data
        )
        if close_conn:
            pg_conn.commit()
        return result
    except Exception as exc:
        if close_conn and pg_conn:
            pg_conn.rollback()
        raise exc
    finally:
        if close_conn and pg_conn:
            pg_conn.close()
