import os
import uuid
import pytest
import psycopg2
import psycopg2.extras

from nautilus_harness_runtime.application.lifecycle_state_machine import (
    LifecycleStateMachineEnforcer,
    record_lifecycle_transition_if_available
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


def test_source_integration_full_command_chain(pg_conn, monkeypatch):
    """
    Comprehensive integration test verifying that all 11 lifecycle state machine commands
    atomically record task state, audit lifecycle events, and outbox events in PostgreSQL.
    """
    monkeypatch.setenv("HARNESS_RUNTIME_DB_URL", TEST_PG_URL)
    monkeypatch.setenv("MIGRATION_DB_URL", TEST_PG_URL)

    task_id = f"test-p5-fullchain-{uuid.uuid4().hex[:6]}"
    enforcer = LifecycleStateMachineEnforcer(pg_conn)

    # 1. bootstrap
    r1 = enforcer.execute_transition(task_id, "bootstrap", uuid.uuid4().hex, "h_boot")
    assert r1["target_state"] == "BOOTSTRAPPED"
    assert r1["state_version_after"] == 1

    # 2. prepare
    r2 = enforcer.execute_transition(task_id, "prepare", uuid.uuid4().hex, "h_prep")
    assert r2["target_state"] == "PREPARED"
    assert r2["state_version_after"] == 2

    # 3. cycle_start
    r3 = enforcer.execute_transition(task_id, "cycle_start", uuid.uuid4().hex, "h_cstart")
    assert r3["target_state"] == "EXECUTING"
    assert r3["state_version_after"] == 3

    # 4. cycle_checkpoint
    r4 = enforcer.execute_transition(task_id, "cycle_checkpoint", uuid.uuid4().hex, "h_ccheck")
    assert r4["target_state"] == "EXECUTING"
    assert r4["state_version_after"] == 4

    # 5. resume
    r5 = enforcer.execute_transition(task_id, "resume", uuid.uuid4().hex, "h_resume")
    assert r5["target_state"] == "EXECUTING"
    assert r5["state_version_after"] == 5

    # 6. cycle_ready
    r6 = enforcer.execute_transition(task_id, "cycle_ready", uuid.uuid4().hex, "h_cready")
    assert r6["target_state"] == "READY_FOR_OWNER_REVIEW"
    assert r6["state_version_after"] == 6

    # 7. close
    owner_app = {"task_id": task_id, "approval_receipt_hash": "h_app"}
    r7 = enforcer.execute_transition(task_id, "close", uuid.uuid4().hex, "h_close", owner_approval_receipt=owner_app)
    assert r7["target_state"] == "CLOSED_WITH_EVIDENCE"
    assert r7["state_version_after"] == 7

    # 8. complete
    r8 = enforcer.execute_transition(task_id, "complete", uuid.uuid4().hex, "h_comp")
    assert r8["target_state"] == "COMPLETED"
    assert r8["state_version_after"] == 8

    pg_conn.commit()

    # Database Verification: Check tasks table state
    with pg_conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT state, state_version FROM harness.tasks WHERE task_id = %s;", (task_id,))
        t_row = cur.fetchone()
        assert t_row["state"] == "COMPLETED"
        assert t_row["state_version"] == 8

        # Check audit event count
        cur.execute("SELECT COUNT(*) as cnt FROM harness.task_lifecycle_events WHERE task_id = %s;", (task_id,))
        assert cur.fetchone()["cnt"] == 8

        # Check outbox events count
        cur.execute("SELECT COUNT(*) as cnt FROM harness.projection_outbox WHERE aggregate_id = %s;", (task_id,))
        assert cur.fetchone()["cnt"] == 8


def test_source_integration_failure_and_repair_path(pg_conn, monkeypatch):
    """
    Integration test verifying cycle_fail, cycle_block, and repair_resume paths.
    """
    monkeypatch.setenv("HARNESS_RUNTIME_DB_URL", TEST_PG_URL)
    task_id = f"test-p5-failchain-{uuid.uuid4().hex[:6]}"
    enforcer = LifecycleStateMachineEnforcer(pg_conn)

    enforcer.execute_transition(task_id, "bootstrap", uuid.uuid4().hex, "h1")
    enforcer.execute_transition(task_id, "prepare", uuid.uuid4().hex, "h2")
    enforcer.execute_transition(task_id, "cycle_start", uuid.uuid4().hex, "h3")

    # 1. cycle_fail (state -> EXECUTION_FAILED, result_code -> 82)
    rf = enforcer.execute_transition(task_id, "cycle_fail", uuid.uuid4().hex, "h_fail")
    assert rf["target_state"] == "EXECUTION_FAILED"
    assert rf["result_code"] == 82

    # 2. cycle_block (state -> BLOCKED, result_code -> 84)
    rb = enforcer.execute_transition(task_id, "cycle_block", uuid.uuid4().hex, "h_block")
    assert rb["target_state"] == "BLOCKED"
    assert rb["result_code"] == 84

    # 3. repair_resume (state -> PREPARED, requires repair_token)
    rr = enforcer.execute_transition(task_id, "repair_resume", uuid.uuid4().hex, "h_repair", repair_token="token_fix_123")
    assert rr["target_state"] == "PREPARED"

    pg_conn.commit()


def test_helper_record_lifecycle_transition_if_available(monkeypatch):
    """
    Verifies that record_lifecycle_transition_if_available helper functions cleanly.
    """
    monkeypatch.setenv("HARNESS_RUNTIME_DB_URL", TEST_PG_URL)
    task_id = f"test-p5-helper-{uuid.uuid4().hex[:6]}"

    r1 = record_lifecycle_transition_if_available(task_id, "bootstrap", uuid.uuid4().hex, "h_boot")
    assert r1["target_state"] == "BOOTSTRAPPED"

    r2 = record_lifecycle_transition_if_available(task_id, "prepare", uuid.uuid4().hex, "h_prep")
    assert r2["target_state"] == "PREPARED"
