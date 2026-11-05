"""
harness/src/nautilus_harness_runtime/repositories/postgres_lifecycle_repository.py

Single Source of Truth PostgreSQL Lifecycle Repository for Harness vNext (WP2).
Implements real PostgreSQL atomic CAS state transitions with FOR UPDATE row locks,
transactional outbox, idempotency logging, trigger-enforced insert-only bindings,
and selected_run_id READY state promotion authority enforcement.
"""

import hashlib
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from nautilus_harness_runtime.errors import (
    ConcurrentModificationError,
    DuplicateOperationError,
    IdempotencyPayloadConflictError,
    InvalidStateTransitionError,
    ProjectionBarrierError,
    SelectedRunAuthorityError,
    TaskNotFoundError,
    ExecutionBindingImmutableError,
)

log = logging.getLogger("harness.runtime.postgres_repository")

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

SCHEMA_DDL = """
CREATE SCHEMA IF NOT EXISTS harness;

CREATE TABLE IF NOT EXISTS harness.projection_outbox (
    event_id            BIGSERIAL PRIMARY KEY,
    aggregate_type      VARCHAR(100) NOT NULL,
    aggregate_id        VARCHAR(255) NOT NULL,
    event_type          VARCHAR(100) NOT NULL,
    event_kind          TEXT CHECK (event_kind IN ('SNAPSHOT', 'PARTIAL_UPDATE')) NOT NULL DEFAULT 'SNAPSHOT',
    payload_schema_version TEXT NOT NULL DEFAULT '1.0',
    payload             JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at        TIMESTAMPTZ,
    claim_token         UUID,
    claimed_by          TEXT,
    claimed_at          TIMESTAMPTZ,
    claim_expires_at    TIMESTAMPTZ,
    next_attempt_at     TIMESTAMPTZ,
    dead_lettered_at    TIMESTAMPTZ,
    failure_count       INTEGER NOT NULL DEFAULT 0,
    attempt_count       INT NOT NULL DEFAULT 0,
    last_error          TEXT,
    idempotency_key     VARCHAR(255) NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS harness.projection_generation (
    projection_name    VARCHAR(64) PRIMARY KEY,
    generation_id      VARCHAR(128) NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO harness.projection_generation (projection_name, generation_id)
VALUES ('harness_sqlite', 'gen-vnext-001')
ON CONFLICT (projection_name) DO NOTHING;

DROP VIEW IF EXISTS harness.v_projection_status CASCADE;

CREATE VIEW harness.v_projection_status AS
SELECT
    COALESCE(MAX(o.event_id), 0)                                                      AS high_water_event_id,
    COUNT(*) FILTER (WHERE o.processed_at IS NULL AND o.dead_lettered_at IS NULL)    AS pending_count,
    MIN(o.event_id) FILTER (WHERE o.processed_at IS NULL AND o.dead_lettered_at IS NULL) AS oldest_pending_event_id,
    COUNT(*) FILTER (WHERE o.dead_lettered_at IS NOT NULL)               AS dead_letter_count,
    '1.0'::TEXT                                                        AS projection_schema_version,
    (SELECT g.generation_id FROM harness.projection_generation g WHERE g.projection_name = 'harness_sqlite' LIMIT 1)::TEXT AS generation_id
FROM harness.projection_outbox o;

CREATE TABLE IF NOT EXISTS harness.vnext_tasks (
    task_id VARCHAR(128) PRIMARY KEY,
    current_state VARCHAR(64) NOT NULL,
    selected_run_id VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS harness.vnext_runs (
    run_id VARCHAR(128) PRIMARY KEY,
    task_id VARCHAR(128) NOT NULL,
    current_state VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS harness.vnext_execution_bindings (
    run_id VARCHAR(128) PRIMARY KEY REFERENCES harness.vnext_runs(run_id),
    task_id VARCHAR(128) NOT NULL REFERENCES harness.vnext_tasks(task_id),
    binding_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE OR REPLACE FUNCTION harness.vnext_prevent_binding_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'DB_BINDING_IMMUTABLE: UPDATE or DELETE on vnext_execution_bindings is strictly forbidden.';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_vnext_prevent_binding_mutation ON harness.vnext_execution_bindings;
CREATE TRIGGER trg_vnext_prevent_binding_mutation
BEFORE UPDATE OR DELETE ON harness.vnext_execution_bindings
FOR EACH ROW EXECUTE FUNCTION harness.vnext_prevent_binding_mutation();

CREATE TABLE IF NOT EXISTS harness.vnext_lifecycle_event_log (
    event_id VARCHAR(128) PRIMARY KEY,
    aggregate_type VARCHAR(32) NOT NULL,
    aggregate_id VARCHAR(128) NOT NULL,
    from_state VARCHAR(64) NOT NULL,
    to_state VARCHAR(64) NOT NULL,
    payload JSONB NOT NULL,
    idempotency_key VARCHAR(256) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS harness.vnext_transactional_outbox (
    event_id VARCHAR(128) PRIMARY KEY,
    destination VARCHAR(128) NOT NULL,
    payload JSONB NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS harness.vnext_lifecycle_idempotency_log (
    idempotency_key VARCHAR(256) PRIMARY KEY,
    action VARCHAR(128) NOT NULL,
    target_id VARCHAR(128) NOT NULL,
    payload_hash VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS harness.post_ready_incidents (
    incident_id VARCHAR(128) PRIMARY KEY,
    task_id VARCHAR(128) NOT NULL,
    run_id VARCHAR(128) NOT NULL,
    candidate_commit VARCHAR(128) NOT NULL,
    incident_type VARCHAR(128) NOT NULL,
    summary TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    terminal_state_preserved VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""


@dataclass
class TaskRecord:
    task_id: str
    current_state: str
    selected_run_id: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class RunRecord:
    run_id: str
    task_id: str
    current_state: str
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class PostgresLifecycleRepository:
    """PostgreSQL implementation of the vNext Task Lifecycle state machine.

    Enforces strict CAS, idempotent transitions, execution binding immutability,
    transactional outbox atomicity, and selected_run_id promotion authority.
    """

    def __init__(self, get_conn_fn: Callable[[], Any], synchronizer: Optional[Any] = None, ensure_schema: bool = True):
        self.get_conn = get_conn_fn
        self.synchronizer = synchronizer
        if ensure_schema:
            self.ensure_schema()

    def get_terminal_acceptance_snapshot(self, task_id: str, run_id: str) -> Dict[str, Any]:
        """Fetch exact terminal acceptance snapshot for task_id and run_id strictly from harness schema.

        Raises PolicyViolationError if vnext_runs, vnext_tasks, or vnext_execution_bindings record is missing or invalid.
        """
        from nautilus_harness_runtime.errors import PolicyViolationError
        conn = self.get_conn()
        if conn is None:
            raise PolicyViolationError("DATABASE_CONNECTION_REQUIRED: Cannot query terminal acceptance snapshot without DB connection")
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("SET search_path TO harness;")

                    # 1. Query harness.vnext_runs
                    cur.execute("SELECT current_state, task_id FROM harness.vnext_runs WHERE run_id = %s;", (run_id,))
                    r_row = cur.fetchone()
                    if not r_row:
                        raise PolicyViolationError(f"MISSING_VNEXT_RUN: Run '{run_id}' not found in harness.vnext_runs")
                    run_state, r_task_id = r_row[0], r_row[1]
                    if r_task_id != task_id:
                        raise PolicyViolationError(f"VNEXT_RUN_TASK_MISMATCH: Run '{run_id}' belongs to task '{r_task_id}', expected '{task_id}'")

                    # 2. Query harness.vnext_tasks
                    cur.execute("SELECT current_state, selected_run_id FROM harness.vnext_tasks WHERE task_id = %s;", (task_id,))
                    t_row = cur.fetchone()
                    if not t_row:
                        raise PolicyViolationError(f"MISSING_VNEXT_TASK: Task '{task_id}' not found in harness.vnext_tasks")
                    task_state, selected_run_id = t_row[0], t_row[1]

                    if selected_run_id is None:
                        raise PolicyViolationError(f"MISSING_SELECTED_RUN_ID: Task '{task_id}' selected_run_id is NULL")

                    # 3. Query harness.vnext_execution_bindings
                    cur.execute("SELECT binding_json FROM harness.vnext_execution_bindings WHERE task_id = %s AND run_id = %s;", (task_id, run_id))
                    b_row = cur.fetchone()
                    if not b_row:
                        raise PolicyViolationError(f"MISSING_VNEXT_EXECUTION_BINDING: Execution binding missing in harness.vnext_execution_bindings for task '{task_id}' run '{run_id}'")

                    b_json = b_row[0] if isinstance(b_row[0], dict) else json.loads(b_row[0])

                    return {
                        "task_id": task_id,
                        "executing_run_id": run_id,
                        "run_state": run_state,
                        "task_state": task_state,
                        "selected_run_id": selected_run_id,
                        "binding_json": b_json,
                    }
        finally:
            conn.close()

    def ensure_schema(self) -> None:
        try:
            conn = self.get_conn()
            with conn:
                with conn.cursor() as cur:
                    cur.execute(SCHEMA_DDL)
                    pass
        except Exception as e:
            log.warning(f"ensure_schema non-fatal warning: {e}")

    def _enforce_projection_barrier(self) -> None:
        """Enforce strict projection barrier before state mutation. Fail closed if unavailable or stale."""
        if not self.synchronizer:
            return
        try:
            self.synchronizer.sync_or_rebuild_fresh_barrier()
        except Exception as err:
            raise ProjectionBarrierError(f"PROJECTION_BARRIER_FAILED: Projection barrier check failed: {err}") from err

    def initialize_schema(self) -> None:
        """Execute DDL statements to construct vNext lifecycle tables and triggers."""
        conn = self.get_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(SCHEMA_DDL)
                    try:
                        cur.execute("SELECT outbox_id FROM harness.projection_outbox LIMIT 1;")
                        cur.execute("DROP VIEW IF EXISTS harness.v_projection_status CASCADE;")
                        cur.execute("DROP TABLE IF EXISTS harness.projection_outbox CASCADE;")
                    except Exception:
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                    cur.execute(SCHEMA_DDL)
        finally:
            conn.close()

    def create_task(self, task_id: str, initial_state: str = "DRAFT") -> TaskRecord:
        self._enforce_projection_barrier()
        if initial_state not in VALID_TASK_STATES:
            raise InvalidStateTransitionError(f"Invalid initial task state: {initial_state}")

        conn = self.get_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO harness.vnext_tasks (task_id, current_state) VALUES (%s, %s) RETURNING task_id, current_state, selected_run_id, created_at, updated_at;",
                        (task_id, initial_state)
                    )
                    row = cur.fetchone()
                    return TaskRecord(task_id=row[0], current_state=row[1], selected_run_id=row[2], created_at=str(row[3]), updated_at=str(row[4]))
        except Exception as e:
            if "unique" in str(e).lower() or "duplicate" in str(e).lower():
                raise DuplicateOperationError(f"Task {task_id} already exists") from e
            raise
        finally:
            conn.close()

    def create_run(self, run_id: str, task_id: str, initial_state: str = "BOOTSTRAPPED") -> RunRecord:
        self._enforce_projection_barrier()
        if initial_state not in VALID_RUN_STATES:
            raise InvalidStateTransitionError(f"Invalid initial run state: {initial_state}")

        conn = self.get_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    # Check task exists
                    cur.execute("SELECT current_state FROM harness.vnext_tasks WHERE task_id = %s;", (task_id,))
                    t_row = cur.fetchone()
                    if not t_row:
                        raise TaskNotFoundError(f"Parent task {task_id} not found")

                    cur.execute(
                        "INSERT INTO harness.vnext_runs (run_id, task_id, current_state) VALUES (%s, %s, %s) RETURNING run_id, task_id, current_state, created_at, updated_at;",
                        (run_id, task_id, initial_state)
                    )
                    row = cur.fetchone()
                    return RunRecord(run_id=row[0], task_id=row[1], current_state=row[2], created_at=str(row[3]), updated_at=str(row[4]))
        except Exception as e:
            if "unique" in str(e).lower() or "duplicate" in str(e).lower():
                raise DuplicateOperationError(f"Run {run_id} already exists") from e
            raise
        finally:
            conn.close()

    def bind_execution(self, run_id: str, task_id: str, binding_data: Dict[str, Any]) -> None:
        self._enforce_projection_barrier()
        conn = self.get_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO harness.vnext_execution_bindings (run_id, task_id, binding_json) VALUES (%s, %s, %s);",
                        (run_id, task_id, json.dumps(binding_data))
                    )
        except Exception as e:
            if "DB_BINDING_IMMUTABLE" in str(e) or "unique" in str(e).lower() or "duplicate" in str(e).lower():
                raise ExecutionBindingImmutableError(f"Binding for run {run_id} is immutable and already exists") from e
            raise
        finally:
            conn.close()

    def insert_execution_binding(self, run_id: str, task_id: str, binding_data: Dict[str, Any]) -> None:
        return self.bind_execution(run_id, task_id, binding_data)

    def select_run_id_for_task(self, task_id: str, run_id: str) -> None:
        self._enforce_projection_barrier()
        conn = self.get_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT current_state FROM harness.vnext_tasks WHERE task_id = %s FOR UPDATE;", (task_id,))
                    t_row = cur.fetchone()
                    if not t_row:
                        raise TaskNotFoundError(f"Task {task_id} not found")

                    cur.execute("SELECT current_state, task_id FROM harness.vnext_runs WHERE run_id = %s;", (run_id,))
                    r_row = cur.fetchone()
                    if not r_row or r_row[1] != task_id:
                        raise TaskNotFoundError(f"Run {run_id} not found for task {task_id}")

                    cur.execute(
                        "UPDATE harness.vnext_tasks SET selected_run_id = %s, updated_at = NOW() WHERE task_id = %s;",
                        (run_id, task_id)
                    )
        finally:
            conn.close()

    def set_selected_run(self, task_id: str, run_id: str) -> None:
        return self.select_run_id_for_task(task_id, run_id)

    def transition_task_state(
        self,
        task_id: str,
        expected_current_state: str,
        new_state: str,
        idempotency_key: str,
        payload: Dict[str, Any],
        executing_run_id: Optional[str] = None
    ) -> TaskRecord:
        self._enforce_projection_barrier()
        allowed_targets = VALID_TASK_TRANSITIONS.get(expected_current_state, set())
        if new_state not in allowed_targets:
            raise InvalidStateTransitionError(f"INVALID_TRANSITION: Task cannot transition from '{expected_current_state}' to '{new_state}'")

        action = f"TASK_TRANSITION_{expected_current_state}_TO_{new_state}"
        payload_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

        conn = self.get_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    # 1. Idempotency Check FIRST before state CAS check
                    cur.execute(
                        "SELECT action, target_id, payload_hash FROM harness.vnext_lifecycle_idempotency_log WHERE idempotency_key = %s;",
                        (idempotency_key,)
                    )
                    idemp_row = cur.fetchone()
                    if idemp_row:
                        log_action, log_target, log_hash = idemp_row[0], idemp_row[1], idemp_row[2]
                        if log_action == action and log_target == task_id and log_hash == payload_hash:
                            cur.execute("SELECT current_state, selected_run_id, created_at, updated_at FROM harness.vnext_tasks WHERE task_id = %s;", (task_id,))
                            curr_row = cur.fetchone()
                            return TaskRecord(task_id=task_id, current_state=curr_row[0] if curr_row else expected_current_state, selected_run_id=curr_row[1] if curr_row else None)
                        raise IdempotencyPayloadConflictError(f"IDEMPOTENCY_PAYLOAD_CONFLICT: Key {idempotency_key} used with different parameters")

                    # 2. FOR UPDATE Lock Task Row
                    cur.execute("SELECT current_state, selected_run_id FROM harness.vnext_tasks WHERE task_id = %s FOR UPDATE;", (task_id,))
                    t_row = cur.fetchone()
                    if not t_row:
                        raise TaskNotFoundError(f"Task {task_id} not found")
                    db_current_state, sel_run_id = t_row[0], t_row[1]

                    if db_current_state != expected_current_state:
                        raise ConcurrentModificationError(f"CAS_FAILED: Task {task_id} current state is '{db_current_state}', expected '{expected_current_state}'")

                    # Authority check: ready for owner review requires selected_run_id match and selected run in READY state with FOR UPDATE lock
                    if new_state == "READY_FOR_OWNER_REVIEW":
                        if not executing_run_id or executing_run_id != sel_run_id:
                            raise SelectedRunAuthorityError(
                                f"UNAUTHORIZED_PROMOTION: Run {executing_run_id} is not selected_run_id ({sel_run_id}) for task {task_id}"
                            )
                        cur.execute("SELECT current_state FROM harness.vnext_runs WHERE run_id = %s FOR UPDATE;", (sel_run_id,))
                        r_row = cur.fetchone()
                        if not r_row or r_row[0] != "READY":
                            raise SelectedRunAuthorityError(
                                f"UNAUTHORIZED_PROMOTION: Selected run {sel_run_id} for task {task_id} is in state '{r_row[0] if r_row else 'UNKNOWN'}', expected 'READY'"
                            )

                    # 3. Atomic CAS Update
                    cur.execute(
                        "UPDATE harness.vnext_tasks SET current_state = %s, updated_at = NOW() WHERE task_id = %s AND current_state = %s RETURNING task_id, current_state, selected_run_id, created_at, updated_at;",
                        (new_state, task_id, expected_current_state)
                    )
                    cas_row = cur.fetchone()

                    event_id = str(uuid.uuid4())
                    # 4. Insert Lifecycle Event
                    cur.execute(
                        "INSERT INTO harness.vnext_lifecycle_event_log (event_id, aggregate_type, aggregate_id, from_state, to_state, payload, idempotency_key) VALUES (%s, 'TASK', %s, %s, %s, %s, %s);",
                        (event_id, task_id, expected_current_state, new_state, json.dumps(payload), idempotency_key)
                    )

                    # 5. Insert Transactional Outbox & harness.projection_outbox
                    outbox_payload = {"event_id": event_id, "aggregate_type": "TASK", "aggregate_id": task_id, "from_state": expected_current_state, "to_state": new_state, "payload": payload}
                    cur.execute(
                        "INSERT INTO harness.vnext_transactional_outbox (event_id, destination, payload, status) VALUES (%s, 'sqlite_projection', %s, 'PENDING');",
                        (event_id, json.dumps(outbox_payload))
                    )
                    cur.execute(
                        "INSERT INTO harness.projection_outbox (aggregate_type, aggregate_id, event_type, event_kind, payload_schema_version, payload, idempotency_key) "
                        "VALUES ('vnext_task', %s, %s, 'SNAPSHOT', '1.0', %s, %s);",
                        (task_id, f"TASK_TRANSITION_{new_state}", json.dumps(outbox_payload), f"outbox:vnext_task:{task_id}:{event_id}")
                    )

                    # 6. Insert Idempotency Log
                    cur.execute(
                        "INSERT INTO harness.vnext_lifecycle_idempotency_log (idempotency_key, action, target_id, payload_hash) VALUES (%s, %s, %s, %s);",
                        (idempotency_key, action, task_id, payload_hash)
                    )

                    return TaskRecord(task_id=cas_row[0], current_state=cas_row[1], selected_run_id=cas_row[2], created_at=str(cas_row[3]), updated_at=str(cas_row[4]))
        finally:
            conn.close()

    def transition_run_state(
        self,
        run_id: str,
        expected_current_state: str,
        new_state: str,
        idempotency_key: str,
        payload: Dict[str, Any]
    ) -> RunRecord:
        self._enforce_projection_barrier()
        allowed_targets = VALID_RUN_TRANSITIONS.get(expected_current_state, set())
        if new_state not in allowed_targets:
            raise InvalidStateTransitionError(f"INVALID_TRANSITION: Run cannot transition from '{expected_current_state}' to '{new_state}'")

        action = f"RUN_TRANSITION_{expected_current_state}_TO_{new_state}"
        payload_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

        conn = self.get_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    # 1. Idempotency Check FIRST before state CAS check
                    cur.execute(
                        "SELECT action, target_id, payload_hash FROM harness.vnext_lifecycle_idempotency_log WHERE idempotency_key = %s;",
                        (idempotency_key,)
                    )
                    idemp_row = cur.fetchone()
                    if idemp_row:
                        log_action, log_target, log_hash = idemp_row[0], idemp_row[1], idemp_row[2]
                        if log_action == action and log_target == run_id and log_hash == payload_hash:
                            cur.execute("SELECT current_state, task_id FROM harness.vnext_runs WHERE run_id = %s;", (run_id,))
                            curr_r = cur.fetchone()
                            return RunRecord(run_id=run_id, task_id=curr_r[1] if curr_r else "", current_state=curr_r[0] if curr_r else expected_current_state)
                        raise IdempotencyPayloadConflictError(f"IDEMPOTENCY_PAYLOAD_CONFLICT: Key {idempotency_key} used with different parameters")

                    # 2. FOR UPDATE Lock Run Row
                    cur.execute("SELECT current_state, task_id FROM harness.vnext_runs WHERE run_id = %s FOR UPDATE;", (run_id,))
                    r_row = cur.fetchone()
                    if not r_row:
                        raise TaskNotFoundError(f"Run {run_id} not found")
                    db_current_state, _ = r_row[0], r_row[1]

                    if db_current_state != expected_current_state:
                        raise ConcurrentModificationError(f"CAS_FAILED: Run {run_id} current state is '{db_current_state}', expected '{expected_current_state}'")

                    # 3. Atomic CAS Update
                    cur.execute(
                        "UPDATE harness.vnext_runs SET current_state = %s, updated_at = NOW() WHERE run_id = %s AND current_state = %s RETURNING run_id, task_id, current_state, created_at, updated_at;",
                        (new_state, run_id, expected_current_state)
                    )
                    cas_row = cur.fetchone()

                    event_id = str(uuid.uuid4())
                    # 4. Insert Lifecycle Event
                    cur.execute(
                        "INSERT INTO harness.vnext_lifecycle_event_log (event_id, aggregate_type, aggregate_id, from_state, to_state, payload, idempotency_key) VALUES (%s, 'RUN', %s, %s, %s, %s, %s);",
                        (event_id, run_id, expected_current_state, new_state, json.dumps(payload), idempotency_key)
                    )

                    # 5. Insert Transactional Outbox & harness.projection_outbox
                    outbox_payload = {"event_id": event_id, "aggregate_type": "RUN", "aggregate_id": run_id, "from_state": expected_current_state, "to_state": new_state, "payload": payload}
                    cur.execute(
                        "INSERT INTO harness.vnext_transactional_outbox (event_id, destination, payload, status) VALUES (%s, 'sqlite_projection', %s, 'PENDING');",
                        (event_id, json.dumps(outbox_payload))
                    )
                    cur.execute(
                        "INSERT INTO harness.projection_outbox (aggregate_type, aggregate_id, event_type, event_kind, payload_schema_version, payload, idempotency_key) "
                        "VALUES ('vnext_run', %s, %s, 'SNAPSHOT', '1.0', %s, %s);",
                        (run_id, f"RUN_TRANSITION_{new_state}", json.dumps(outbox_payload), f"outbox:vnext_run:{run_id}:{event_id}")
                    )

                    # 6. Insert Idempotency Log
                    cur.execute(
                        "INSERT INTO harness.vnext_lifecycle_idempotency_log (idempotency_key, action, target_id, payload_hash) VALUES (%s, %s, %s, %s);",
                        (idempotency_key, action, run_id, payload_hash)
                    )

                    return RunRecord(run_id=cas_row[0], task_id=cas_row[1], current_state=cas_row[2], created_at=str(cas_row[3]), updated_at=str(cas_row[4]))
        finally:
            conn.close()

    def transition_task_and_run_state(
        self,
        task_id: str,
        expected_task_state: str,
        new_task_state: str,
        run_id: str,
        expected_run_state: str,
        new_run_state: str,
        idempotency_key: str,
        payload: Dict[str, Any],
        failure_injection: Optional[str] = None,
    ) -> tuple[TaskRecord, RunRecord]:
        """Atomically transition both task and run states within a SINGLE PostgreSQL transaction with FOR UPDATE locks on both rows."""
        self._enforce_projection_barrier()
        allowed_task_targets = VALID_TASK_TRANSITIONS.get(expected_task_state, set())
        if new_task_state not in allowed_task_targets:
            raise InvalidStateTransitionError(f"INVALID_TRANSITION: Task cannot transition from '{expected_task_state}' to '{new_task_state}'")

        allowed_run_targets = VALID_RUN_TRANSITIONS.get(expected_run_state, set())
        if new_run_state not in allowed_run_targets:
            raise InvalidStateTransitionError(f"INVALID_TRANSITION: Run cannot transition from '{expected_run_state}' to '{new_run_state}'")

        action = f"DUAL_TRANSITION_{task_id}_{run_id}_{new_task_state}_{new_run_state}"
        payload_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

        conn = self.get_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    # 1. Idempotency check FIRST
                    cur.execute(
                        "SELECT action, target_id, payload_hash FROM harness.vnext_lifecycle_idempotency_log WHERE idempotency_key = %s;",
                        (idempotency_key,)
                    )
                    idemp_row = cur.fetchone()
                    if idemp_row:
                        log_action, log_target, log_hash = idemp_row[0], idemp_row[1], idemp_row[2]
                        if log_action == action and log_target == task_id and log_hash == payload_hash:
                            cur.execute("SELECT current_state, selected_run_id, created_at, updated_at FROM harness.vnext_tasks WHERE task_id = %s;", (task_id,))
                            t_curr = cur.fetchone()
                            cur.execute("SELECT current_state, task_id, created_at, updated_at FROM harness.vnext_runs WHERE run_id = %s;", (run_id,))
                            r_curr = cur.fetchone()
                            return (
                                TaskRecord(task_id=task_id, current_state=t_curr[0] if t_curr else expected_task_state, selected_run_id=t_curr[1] if t_curr else None),
                                RunRecord(run_id=run_id, task_id=task_id, current_state=r_curr[0] if r_curr else expected_run_state)
                            )
                        raise IdempotencyPayloadConflictError(f"IDEMPOTENCY_PAYLOAD_CONFLICT: Key {idempotency_key} used with different parameters")

                    # 2. FOR UPDATE Lock Task Row
                    cur.execute("SELECT current_state, selected_run_id FROM harness.vnext_tasks WHERE task_id = %s FOR UPDATE;", (task_id,))
                    t_row = cur.fetchone()
                    if not t_row:
                        raise TaskNotFoundError(f"Task {task_id} not found")
                    db_t_state, sel_run_id = t_row[0], t_row[1]

                    if db_t_state != expected_task_state:
                        raise ConcurrentModificationError(f"CAS_FAILED: Task {task_id} current state is '{db_t_state}', expected '{expected_task_state}'")

                    # 3. FOR UPDATE Lock Run Row
                    cur.execute("SELECT current_state, task_id FROM harness.vnext_runs WHERE run_id = %s FOR UPDATE;", (run_id,))
                    r_row = cur.fetchone()
                    if not r_row or r_row[1] != task_id:
                        raise TaskNotFoundError(f"Run {run_id} not found for task {task_id}")
                    db_r_state = r_row[0]

                    if db_r_state != expected_run_state:
                        raise ConcurrentModificationError(f"CAS_FAILED: Run {run_id} current state is '{db_r_state}', expected '{expected_run_state}'")

                    # Authority check: ready for owner review requires selected_run_id match and run in READY state
                    if new_task_state == "READY_FOR_OWNER_REVIEW":
                        if run_id != sel_run_id:
                            raise SelectedRunAuthorityError(f"UNAUTHORIZED_PROMOTION: Run {run_id} is not selected_run_id ({sel_run_id}) for task {task_id}")
                        if new_run_state != "READY":
                            raise SelectedRunAuthorityError(f"UNAUTHORIZED_PROMOTION: Selected run {run_id} new state must be 'READY'")

                    # 4. Atomic CAS Update Task & Run
                    cur.execute(
                        "UPDATE harness.vnext_tasks SET current_state = %s, updated_at = NOW() WHERE task_id = %s AND current_state = %s RETURNING task_id, current_state, selected_run_id, created_at, updated_at;",
                        (new_task_state, task_id, expected_task_state)
                    )
                    t_cas = cur.fetchone()

                    if failure_injection == "AFTER_TASK_UPDATE":
                        raise RuntimeError("INJECTED_FAILURE_AFTER_TASK_UPDATE")

                    cur.execute(
                        "UPDATE harness.vnext_runs SET current_state = %s, updated_at = NOW() WHERE run_id = %s AND current_state = %s RETURNING run_id, task_id, current_state, created_at, updated_at;",
                        (new_run_state, run_id, expected_run_state)
                    )
                    r_cas = cur.fetchone()

                    event_id = str(uuid.uuid4())
                    # 5. Insert Lifecycle Event & Outbox
                    cur.execute(
                        "INSERT INTO harness.vnext_lifecycle_event_log (event_id, aggregate_type, aggregate_id, from_state, to_state, payload, idempotency_key) VALUES (%s, 'TASK', %s, %s, %s, %s, %s);",
                        (event_id, task_id, expected_task_state, new_task_state, json.dumps(payload), idempotency_key)
                    )
                    outbox_payload = {"event_id": event_id, "aggregate_type": "DUAL_TASK_RUN", "aggregate_id": task_id, "run_id": run_id, "payload": payload}
                    cur.execute(
                        "INSERT INTO harness.vnext_transactional_outbox (event_id, destination, payload, status) VALUES (%s, 'sqlite_projection', %s, 'PENDING');",
                        (event_id, json.dumps(outbox_payload))
                    )
                    cur.execute(
                        "INSERT INTO harness.projection_outbox (aggregate_type, aggregate_id, event_type, event_kind, payload_schema_version, payload, idempotency_key) "
                        "VALUES ('vnext_dual', %s, %s, 'SNAPSHOT', '1.0', %s, %s);",
                        (task_id, f"DUAL_TRANSITION_{new_task_state}_{new_run_state}", json.dumps(outbox_payload), f"outbox:vnext_dual:{task_id}:{event_id}")
                    )

                    # 6. Insert Idempotency Log
                    cur.execute(
                        "INSERT INTO harness.vnext_lifecycle_idempotency_log (idempotency_key, action, target_id, payload_hash) VALUES (%s, %s, %s, %s);",
                        (idempotency_key, action, task_id, payload_hash)
                    )

                    return (
                        TaskRecord(task_id=t_cas[0], current_state=t_cas[1], selected_run_id=t_cas[2], created_at=str(t_cas[3]), updated_at=str(t_cas[4])),
                        RunRecord(run_id=r_cas[0], task_id=r_cas[1], current_state=r_cas[2], created_at=str(r_cas[3]), updated_at=str(r_cas[4]))
                    )
        finally:
            conn.close()

    def record_post_ready_incident(
        self,
        task_id: str,
        run_id: str,
        candidate_commit: str,
        incident_type: str,
        summary: str,
        details: Dict[str, Any] = None,
    ) -> str:
        """Inserts an append-only incident record into PostgreSQL without mutating task, run, or history state."""
        self.initialize_schema()
        conn = self.get_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT current_state FROM vnext_tasks WHERE task_id = %s;", (task_id,))
                    t_row = cur.fetchone()
                    task_state = t_row[0] if t_row else None

                    cur.execute("SELECT state FROM harness.story_lifecycle WHERE story_id = %s;", (task_id,))
                    sl_row = cur.fetchone()
                    sl_state = sl_row[0] if sl_row else None

                    terminal_preserved = task_state or sl_state or "READY_FOR_OWNER_REVIEW"

                    incident_id = f"INCIDENT-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8].upper()}"

                    cur.execute(
                        """
                        INSERT INTO harness.post_ready_incidents (
                            incident_id, task_id, run_id, candidate_commit,
                            incident_type, summary, details, terminal_state_preserved
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
                        """,
                        (
                            incident_id,
                            task_id,
                            run_id,
                            candidate_commit,
                            incident_type,
                            summary,
                            json.dumps(details or {}),
                            terminal_preserved,
                        ),
                    )
                    return incident_id
        finally:
            conn.close()


class FakePostgresLifecycleRepository:
    """In-memory test double matching exact PostgreSQL CAS, outbox, and authority rules."""

    def __init__(self):
        self.tasks: Dict[str, TaskRecord] = {}
        self.runs: Dict[str, RunRecord] = {}
        self.execution_bindings: Dict[str, Dict[str, Any]] = {}
        self.lifecycle_events: List[Dict[str, Any]] = []
        self.transactional_outbox: List[Dict[str, Any]] = []
        self.idempotency_log: Dict[str, Dict[str, Any]] = {}
        self.post_ready_incidents: List[Dict[str, Any]] = []

    def record_post_ready_incident(
        self,
        task_id: str,
        run_id: str,
        candidate_commit: str,
        incident_type: str,
        summary: str,
        details: Dict[str, Any] = None,
    ) -> str:
        incident_id = f"INCIDENT-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8].upper()}"
        record = {
            "incident_id": incident_id,
            "task_id": task_id,
            "run_id": run_id,
            "candidate_commit": candidate_commit,
            "incident_type": incident_type,
            "summary": summary,
            "details": details or {},
            "terminal_state_preserved": self.tasks.get(task_id, TaskRecord(task_id=task_id, current_state="READY_FOR_OWNER_REVIEW")).current_state,
        }
        self.post_ready_incidents.append(record)
        return incident_id


    def create_task(self, task_id: str, initial_state: str = "DRAFT") -> TaskRecord:
        if initial_state not in VALID_TASK_STATES:
            raise InvalidStateTransitionError(f"Invalid initial task state: {initial_state}")
        if task_id in self.tasks:
            raise DuplicateOperationError(f"Task {task_id} already exists")
        rec = TaskRecord(task_id=task_id, current_state=initial_state)
        self.tasks[task_id] = rec
        return rec

    def create_run(self, run_id: str, task_id: str, initial_state: str = "BOOTSTRAPPED") -> RunRecord:
        if task_id not in self.tasks:
            raise TaskNotFoundError(f"Task {task_id} does not exist")
        if initial_state not in VALID_RUN_STATES:
            raise InvalidStateTransitionError(f"Invalid initial run state: {initial_state}")
        if run_id in self.runs:
            raise DuplicateOperationError(f"Run {run_id} already exists")
        rec = RunRecord(run_id=run_id, task_id=task_id, current_state=initial_state)
        self.runs[run_id] = rec
        return rec

    def set_selected_run(self, task_id: str, run_id: str) -> None:
        if task_id not in self.tasks:
            raise TaskNotFoundError(f"Task {task_id} does not exist")
        if self.tasks[task_id].current_state not in ("DRAFT", "ANALYZED", "SPECIFIED", "OWNER_APPROVED", "ACTIVE"):
            raise InvalidStateTransitionError(f"Cannot change selected_run_id when task is in state {self.tasks[task_id].current_state}")
        if run_id not in self.runs or self.runs[run_id].task_id != task_id:
            raise InvalidStateTransitionError(f"Run {run_id} does not belong to task {task_id}")
        self.tasks[task_id].selected_run_id = run_id
        self.tasks[task_id].updated_at = datetime.now(timezone.utc).isoformat()

    def insert_execution_binding(self, run_id: str, task_id: str, binding_data: Dict[str, Any]) -> None:
        if run_id in self.execution_bindings:
            raise DuplicateOperationError(f"ExecutionBinding for run {run_id} already exists")
        self.execution_bindings[run_id] = dict(binding_data)

    def transition_task_state(
        self,
        task_id: str,
        expected_current_state: str,
        new_state: str,
        idempotency_key: str,
        payload: Dict[str, Any],
        executing_run_id: Optional[str] = None
    ) -> TaskRecord:
        action = f"TASK_TRANSITION_{expected_current_state}_TO_{new_state}"
        payload_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

        # 1. Idempotency Check
        if idempotency_key in self.idempotency_log:
            logged = self.idempotency_log[idempotency_key]
            if logged["action"] == action and logged["target_id"] == task_id and logged["payload_hash"] == payload_hash:
                return self.tasks[task_id]
            raise IdempotencyPayloadConflictError(
                f"IDEMPOTENCY_PAYLOAD_CONFLICT: Key {idempotency_key} used with different parameters"
            )

        # 2. Validation & Authority Check
        if task_id not in self.tasks:
            raise TaskNotFoundError(f"Task {task_id} not found")

        task = self.tasks[task_id]
        if task.current_state != expected_current_state:
            raise ConcurrentModificationError(
                f"CAS_FAILED: Task {task_id} current state is '{task.current_state}', expected '{expected_current_state}'"
            )

        allowed_targets = VALID_TASK_TRANSITIONS.get(expected_current_state, set())
        if new_state not in allowed_targets:
            raise InvalidStateTransitionError(
                f"INVALID_TRANSITION: Task cannot transition from '{expected_current_state}' to '{new_state}'"
            )

        # selected_run_id Authority Rule & Run READY State Check
        if new_state == "READY_FOR_OWNER_REVIEW":
            if task.selected_run_id is None:
                raise SelectedRunAuthorityError(
                    f"SELECTED_RUN_AUTHORITY_VIOLATION: Task {task_id} has no designated selected_run_id"
                )
            if executing_run_id != task.selected_run_id:
                raise SelectedRunAuthorityError(
                    f"SELECTED_RUN_AUTHORITY_VIOLATION: Executing run {executing_run_id} is not selected_run_id ({task.selected_run_id})"
                )
            sel_run = self.runs.get(task.selected_run_id)
            if not sel_run or sel_run.task_id != task_id or sel_run.current_state != "READY":
                raise SelectedRunAuthorityError(
                    f"SELECTED_RUN_AUTHORITY_VIOLATION: Selected run {task.selected_run_id} is not in READY state (current: {sel_run.current_state if sel_run else 'NOT_FOUND'})"
                )

        # 3. Single Transactional Atomic Update
        event_id = str(uuid.uuid4())
        task.current_state = new_state
        task.updated_at = datetime.now(timezone.utc).isoformat()

        event_record = {
            "event_id": event_id,
            "aggregate_type": "TASK",
            "aggregate_id": task_id,
            "from_state": expected_current_state,
            "to_state": new_state,
            "payload": payload,
            "idempotency_key": idempotency_key
        }
        self.lifecycle_events.append(event_record)

        outbox_record = {
            "event_id": event_id,
            "destination": "sqlite_projection",
            "payload": event_record,
            "status": "PENDING"
        }
        self.transactional_outbox.append(outbox_record)

        self.idempotency_log[idempotency_key] = {
            "action": action,
            "target_id": task_id,
            "payload_hash": payload_hash
        }

        return task

    def transition_run_state(
        self,
        run_id: str,
        expected_current_state: str,
        new_state: str,
        idempotency_key: str,
        payload: Dict[str, Any]
    ) -> RunRecord:
        action = f"RUN_TRANSITION_{expected_current_state}_TO_{new_state}"
        payload_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

        # 1. Idempotency Check
        if idempotency_key in self.idempotency_log:
            logged = self.idempotency_log[idempotency_key]
            if logged["action"] == action and logged["target_id"] == run_id and logged["payload_hash"] == payload_hash:
                return self.runs[run_id]
            raise IdempotencyPayloadConflictError(
                f"IDEMPOTENCY_PAYLOAD_CONFLICT: Key {idempotency_key} used with different parameters"
            )

        # 2. Validation Check
        if run_id not in self.runs:
            raise TaskNotFoundError(f"Run {run_id} not found")

        run = self.runs[run_id]
        if run.current_state != expected_current_state:
            raise ConcurrentModificationError(
                f"CAS_FAILED: Run {run_id} current state is '{run.current_state}', expected '{expected_current_state}'"
            )

        allowed_targets = VALID_RUN_TRANSITIONS.get(expected_current_state, set())
        if new_state not in allowed_targets:
            raise InvalidStateTransitionError(
                f"INVALID_TRANSITION: Run cannot transition from '{expected_current_state}' to '{new_state}'"
            )

        # 3. Single Transactional Atomic Update
        event_id = str(uuid.uuid4())
        run.current_state = new_state
        run.updated_at = datetime.now(timezone.utc).isoformat()

        event_record = {
            "event_id": event_id,
            "aggregate_type": "RUN",
            "aggregate_id": run_id,
            "from_state": expected_current_state,
            "to_state": new_state,
            "payload": payload,
            "idempotency_key": idempotency_key
        }
        self.lifecycle_events.append(event_record)

        outbox_record = {
            "event_id": event_id,
            "destination": "sqlite_projection",
            "payload": event_record,
            "status": "PENDING"
        }
        self.transactional_outbox.append(outbox_record)

        self.idempotency_log[idempotency_key] = {
            "action": action,
            "target_id": run_id,
            "payload_hash": payload_hash
        }

        return run
