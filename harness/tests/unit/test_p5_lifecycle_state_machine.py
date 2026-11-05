import os
import uuid
import pytest
import psycopg2
import subprocess
import sys

from nautilus_harness_runtime.application.lifecycle_state_machine import LifecycleStateMachineEnforcer
from nautilus_harness_runtime.errors import (
    LifecycleBootstrapRequiredError,
    LifecycleStaleReceiptError,
    LifecycleInvalidTransitionError,
    LifecycleOwnerApprovalMissingError,
    LifecycleIdempotencyConflictError
)

TEST_PG_URL = os.environ.get("POSTGRES_TEST_DSN") or os.environ.get("HARNESS_RUNTIME_DB_URL") or "postgresql://nautilus_user@127.0.0.1:5432/nautilus_trading"


@pytest.fixture
def pg_conn():
    conn = psycopg2.connect(TEST_PG_URL)
    conn.autocommit = True
    with conn.cursor() as cur:
        cur.execute("""
            CREATE SCHEMA IF NOT EXISTS harness;
            DROP TABLE IF EXISTS harness.task_lifecycle_events CASCADE;
            DROP TABLE IF EXISTS harness.tasks CASCADE;
            DROP TABLE IF EXISTS harness.outbox CASCADE;
            DROP TABLE IF EXISTS harness.projection_outbox CASCADE;

            CREATE TABLE harness.tasks (
                task_id VARCHAR(191) PRIMARY KEY,
                state VARCHAR(64) NOT NULL,
                state_version INT NOT NULL DEFAULT 1,
                contract_hash VARCHAR(128) NOT NULL DEFAULT '',
                plan_hash VARCHAR(128) NOT NULL DEFAULT '',
                command_generation INT NOT NULL DEFAULT 1,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE harness.task_lifecycle_events (
                event_id BIGSERIAL PRIMARY KEY,
                task_id VARCHAR(191) NOT NULL,
                command VARCHAR(64) NOT NULL DEFAULT '',
                source_state VARCHAR(64) NOT NULL DEFAULT '',
                target_state VARCHAR(64) NOT NULL DEFAULT '',
                idempotency_key VARCHAR(191) NOT NULL DEFAULT '',
                payload_hash VARCHAR(128) NOT NULL DEFAULT '',
                command_generation INT NOT NULL DEFAULT 1,
                result_code INT NOT NULL DEFAULT 0,
                result_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
                state_version_before INT NOT NULL DEFAULT 0,
                state_version_after INT NOT NULL DEFAULT 1,
                completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE harness.outbox (
                outbox_id BIGSERIAL PRIMARY KEY,
                task_id VARCHAR(191) NOT NULL,
                event_type VARCHAR(128) NOT NULL,
                payload JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE harness.projection_outbox (
                outbox_id BIGSERIAL PRIMARY KEY,
                aggregate_type VARCHAR(64) NOT NULL,
                aggregate_id VARCHAR(191) NOT NULL,
                event_type VARCHAR(128) NOT NULL,
                event_kind VARCHAR(64) NOT NULL DEFAULT 'SNAPSHOT',
                payload_schema_version INT NOT NULL DEFAULT 1,
                aggregate_version INT NOT NULL DEFAULT 1,
                payload JSONB NOT NULL DEFAULT '{}'::jsonb,
                idempotency_key VARCHAR(191) NOT NULL DEFAULT '',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            GRANT ALL ON SCHEMA harness TO harness_runtime_user;
            GRANT ALL ON ALL TABLES IN SCHEMA harness TO harness_runtime_user;
            GRANT ALL ON ALL SEQUENCES IN SCHEMA harness TO harness_runtime_user;
        """)
    conn.autocommit = False
    yield conn
    conn.rollback()
    conn.close()


def test_deterministic_transition_matrix_happy_path(pg_conn):
    task_id = f"test-p5-happy-{uuid.uuid4().hex[:6]}"
    enforcer = LifecycleStateMachineEnforcer(pg_conn)

    # 1. Bootstrap
    res1 = enforcer.execute_transition(task_id, "bootstrap", uuid.uuid4().hex, "hash_boot")
    assert res1["target_state"] == "BOOTSTRAPPED"
    assert res1["state_version_after"] == 1

    # 2. Prepare
    res2 = enforcer.execute_transition(task_id, "prepare", uuid.uuid4().hex, "hash_prep")
    assert res2["target_state"] == "PREPARED"
    assert res2["state_version_after"] == 2

    # 3. Cycle Start
    res3 = enforcer.execute_transition(task_id, "cycle_start", uuid.uuid4().hex, "hash_cstart")
    assert res3["target_state"] == "EXECUTING"
    assert res3["state_version_after"] == 3

    # 4. Cycle Checkpoint
    res4 = enforcer.execute_transition(task_id, "cycle_checkpoint", uuid.uuid4().hex, "hash_ccheck")
    assert res4["target_state"] == "EXECUTING"
    assert res4["state_version_after"] == 4

    # 5. Cycle Ready
    res5 = enforcer.execute_transition(task_id, "cycle_ready", uuid.uuid4().hex, "hash_cready")
    assert res5["target_state"] == "READY_FOR_OWNER_REVIEW"
    assert res5["state_version_after"] == 5

    # 6. Close
    owner_approval = {"task_id": task_id, "approval_receipt_hash": "hash_app"}
    res6 = enforcer.execute_transition(task_id, "close", uuid.uuid4().hex, "hash_close", owner_approval_receipt=owner_approval)
    assert res6["target_state"] == "CLOSED_WITH_EVIDENCE"
    assert res6["state_version_after"] == 6

    # 7. Complete
    res7 = enforcer.execute_transition(task_id, "complete", uuid.uuid4().hex, "hash_comp")
    assert res7["target_state"] == "COMPLETED"
    assert res7["state_version_after"] == 7

    pg_conn.commit()


def test_forbidden_transition_jumps_rejected(pg_conn):
    task_id = f"test-p5-forbidden-{uuid.uuid4().hex[:6]}"
    enforcer = LifecycleStateMachineEnforcer(pg_conn)

    enforcer.execute_transition(task_id, "bootstrap", uuid.uuid4().hex, "h1")
    
    # BOOTSTRAPPED -> cycle_start (forbidden: needs PREPARED)
    with pytest.raises(LifecycleInvalidTransitionError) as exc:
        enforcer.execute_transition(task_id, "cycle_start", uuid.uuid4().hex, "h2")
    assert exc.value.code == "LIFECYCLE_INVALID_TRANSITION"

    # BOOTSTRAPPED -> close (forbidden)
    with pytest.raises(LifecycleInvalidTransitionError):
        enforcer.execute_transition(task_id, "close", uuid.uuid4().hex, "h3", owner_approval_receipt={"app": "1"})


def test_caller_uuid_idempotent_reexecution(pg_conn):
    task_id = f"test-p5-idemp-{uuid.uuid4().hex[:6]}"
    enforcer = LifecycleStateMachineEnforcer(pg_conn)

    idemp_uuid = uuid.uuid4().hex
    payload_h = "hash_payload_1"

    res1 = enforcer.execute_transition(task_id, "bootstrap", idemp_uuid, payload_h)
    assert res1["target_state"] == "BOOTSTRAPPED"
    assert res1["state_version_after"] == 1

    # Re-execute with identical UUID and same payload_hash
    res2 = enforcer.execute_transition(task_id, "bootstrap", idemp_uuid, payload_h)
    assert res2 == res1
    assert res2["state_version_after"] == 1


def test_idempotency_payload_conflict_exit_89(pg_conn):
    task_id = f"test-p5-conflict-{uuid.uuid4().hex[:6]}"
    enforcer = LifecycleStateMachineEnforcer(pg_conn)

    idemp_uuid = uuid.uuid4().hex
    enforcer.execute_transition(task_id, "bootstrap", idemp_uuid, "hash_payload_original")

    # Re-execute same UUID with different payload_hash -> Exit 89 IDEMPOTENCY_CONFLICT
    with pytest.raises(LifecycleIdempotencyConflictError) as exc:
        enforcer.execute_transition(task_id, "bootstrap", idemp_uuid, "hash_payload_DIFFERENT")
    assert exc.value.code == "LIFECYCLE_IDEMPOTENCY_CONFLICT"


def test_stale_generation_receipt_exit_81(pg_conn):
    task_id = f"test-p5-stale-gen-{uuid.uuid4().hex[:6]}"
    enforcer = LifecycleStateMachineEnforcer(pg_conn)

    enforcer.execute_transition(task_id, "bootstrap", uuid.uuid4().hex, "h1", command_generation=2)

    # Command with generation 1 (less than current 2) -> Exit 81 STALE_RECEIPT
    with pytest.raises(LifecycleStaleReceiptError) as exc:
        enforcer.execute_transition(task_id, "prepare", uuid.uuid4().hex, "h2", command_generation=1)
    assert exc.value.code == "LIFECYCLE_STALE_RECEIPT"


def test_unprepared_task_exit_80(pg_conn):
    task_id = f"test-p5-unbooted-{uuid.uuid4().hex[:6]}"
    enforcer = LifecycleStateMachineEnforcer(pg_conn)

    # Prepare on unbootstrapped task -> Exit 80 BOOTSTRAP_REQUIRED
    with pytest.raises(LifecycleBootstrapRequiredError) as exc:
        enforcer.execute_transition(task_id, "prepare", uuid.uuid4().hex, "h1")
    assert exc.value.code == "LIFECYCLE_BOOTSTRAP_REQUIRED"


def test_missing_owner_approval_close_exit_86(pg_conn):
    task_id = f"test-p5-no-app-{uuid.uuid4().hex[:6]}"
    enforcer = LifecycleStateMachineEnforcer(pg_conn)

    enforcer.execute_transition(task_id, "bootstrap", uuid.uuid4().hex, "h1")
    enforcer.execute_transition(task_id, "prepare", uuid.uuid4().hex, "h2")
    enforcer.execute_transition(task_id, "cycle_start", uuid.uuid4().hex, "h3")
    enforcer.execute_transition(task_id, "cycle_ready", uuid.uuid4().hex, "h4")

    # Close without owner_approval_receipt -> Exit 86 OWNER_APPROVAL_MISSING
    with pytest.raises(LifecycleOwnerApprovalMissingError) as exc:
        enforcer.execute_transition(task_id, "close", uuid.uuid4().hex, "h5", owner_approval_receipt=None)
    assert exc.value.code == "LIFECYCLE_OWNER_APPROVAL_MISSING"


def test_postgres_transaction_rollback_preserves_checkpoint(pg_conn):
    task_id = f"test-p5-rollback-{uuid.uuid4().hex[:6]}"
    enforcer = LifecycleStateMachineEnforcer(pg_conn)

    enforcer.execute_transition(task_id, "bootstrap", uuid.uuid4().hex, "h1")
    pg_conn.commit()

    # Simulate an error after transition execution that triggers PG rollback
    try:
        enforcer.execute_transition(task_id, "prepare", uuid.uuid4().hex, "h2")
        raise RuntimeError("Simulated UoW exception")
    except RuntimeError:
        pg_conn.rollback()

    # Task state remains untouched at BOOTSTRAPPED with version 1
    with pg_conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT state, state_version FROM harness.tasks WHERE task_id = %s;", (task_id,))
        row = cur.fetchone()
        assert row["state"] == "BOOTSTRAPPED"
        assert row["state_version"] == 1


def test_business_failure_persisted_first(pg_conn):
    task_id = f"test-p5-fail-persist-{uuid.uuid4().hex[:6]}"
    enforcer = LifecycleStateMachineEnforcer(pg_conn)

    enforcer.execute_transition(task_id, "bootstrap", uuid.uuid4().hex, "h1")
    enforcer.execute_transition(task_id, "prepare", uuid.uuid4().hex, "h2")
    enforcer.execute_transition(task_id, "cycle_start", uuid.uuid4().hex, "h3")

    # cycle_fail persists EXECUTION_FAILED state and returns exit_code 82
    res_fail = enforcer.execute_transition(task_id, "cycle_fail", uuid.uuid4().hex, "h_fail")
    assert res_fail["target_state"] == "EXECUTION_FAILED"
    assert res_fail["result_code"] == 82
    pg_conn.commit()

    # Verify task state in database is persisted as EXECUTION_FAILED
    with pg_conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT state FROM harness.tasks WHERE task_id = %s;", (task_id,))
        assert cur.fetchone()["state"] == "EXECUTION_FAILED"

    # repair_resume returns task to PREPARED
    res_repair = enforcer.execute_transition(task_id, "repair_resume", uuid.uuid4().hex, "h_repair", repair_token="token_123")
    assert res_repair["target_state"] == "PREPARED"
    pg_conn.commit()


def test_multiprocess_concurrency_lock_collision_exit_88():
    """
    Spawns 2 independent Python OS processes targeting the SAME task.
    Process 1 acquires transaction advisory lock and holds it for 1.5s.
    Process 2 attempts transition and immediately receives exit code 88 (CONCURRENCY_COLLISION).
    """
    task_id = f"test-p5-proc-lock-{uuid.uuid4().hex[:6]}"

    # Bootstrap task first
    conn = psycopg2.connect(TEST_PG_URL)
    conn.autocommit = True
    enforcer = LifecycleStateMachineEnforcer(conn)
    enforcer.execute_transition(task_id, "bootstrap", uuid.uuid4().hex, "h_init")
    conn.close()

    proc1_code = f"""
import psycopg2, time
from nautilus_harness_runtime.application.lifecycle_state_machine import LifecycleStateMachineEnforcer
conn = psycopg2.connect('{TEST_PG_URL}')
conn.autocommit = False
enforcer = LifecycleStateMachineEnforcer(conn)
try:
    enforcer.execute_transition('{task_id}', 'prepare', 'u1', 'p1')
    time.sleep(1.5)
    conn.commit()
finally:
    conn.close()
"""

    proc2_code = f"""
import psycopg2, time, sys
from nautilus_harness_runtime.application.lifecycle_state_machine import LifecycleStateMachineEnforcer
from nautilus_harness_runtime.errors import LifecycleConcurrencyConflictError
time.sleep(0.3)
conn = psycopg2.connect('{TEST_PG_URL}')
conn.autocommit = False
enforcer = LifecycleStateMachineEnforcer(conn)
try:
    enforcer.execute_transition('{task_id}', 'prepare', 'u2', 'p2')
except LifecycleConcurrencyConflictError:
    sys.exit(88)
finally:
    conn.close()
"""

    import os
    env_dict = dict(os.environ)
    env_dict["PYTHONPATH"] = "harness/src"

    p1 = subprocess.Popen([sys.executable, "-c", proc1_code], env=env_dict)
    p2 = subprocess.Popen([sys.executable, "-c", proc2_code], env=env_dict)

    out1, _ = p1.communicate()
    out2, _ = p2.communicate()

    # Process 2 must have exited with code 88 CONCURRENCY_COLLISION
    assert p2.returncode == 88
