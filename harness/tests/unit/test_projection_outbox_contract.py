"""
Focused unit tests for Step 3 Projection Outbox Schema Contract Remediation:
1. Writer matches exact schema of harness.projection_outbox (uses payload_schema_version='1.0', no aggregate_version column error).
2. Value of payload_schema_version matches canonical '1.0' contract.
3. No references to aggregate_version in lifecycle_state_machine.py.
4. Setup/cleanup use HARNESS_MIGRATION_DB_URL, production LSM uses HARNESS_RUNTIME_DB_URL.
5. Cleanup follows strict reverse FK dependency order.
"""

import os
import uuid
import pytest
import psycopg2
from pathlib import Path
from nautilus_harness_runtime.application.lifecycle_state_machine import LifecycleStateMachineEnforcer


def get_migration_dsn() -> str:
    dsn = os.environ.get("HARNESS_MIGRATION_DB_URL") or os.environ.get("MIGRATION_DB_URL")
    if not dsn:
        pytest.skip("HARNESS_MIGRATION_DB_URL environment variable not set; skipping projection test.")
    return dsn


def get_runtime_dsn() -> str:
    dsn = os.environ.get("HARNESS_RUNTIME_DB_URL") or os.environ.get("POSTGRES_TEST_DSN")
    if not dsn:
        pytest.skip("HARNESS_RUNTIME_DB_URL environment variable not set; skipping projection test.")
    return dsn


def test_projection_outbox_writer_schema_contract_matching(tmp_path):
    """Verify LifecycleStateMachineEnforcer writes payload_schema_version='1.0' without column errors."""
    mig_dsn = get_migration_dsn()
    run_dsn = get_runtime_dsn()

    test_task_id = f"test-pout-{uuid.uuid4().hex[:8]}"

    # Setup fixture with Migration DSN
    mig_conn = psycopg2.connect(mig_dsn)
    try:
        with mig_conn:
            with mig_conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO harness.vnext_tasks (task_id, current_state) VALUES (%s, 'BOOTSTRAPPED') ON CONFLICT DO NOTHING;",
                    (test_task_id,)
                )
                cur.execute(
                    "INSERT INTO harness.tasks (task_id, state, state_version) VALUES (%s, 'BOOTSTRAPPED', 1) ON CONFLICT DO NOTHING;",
                    (test_task_id,)
                )
    finally:
        mig_conn.close()

    run_conn = psycopg2.connect(run_dsn)
    try:
        enforcer = LifecycleStateMachineEnforcer(run_conn)
        res = enforcer.execute_transition(
            task_id=test_task_id,
            command="prepare",
            idempotency_key=f"prep-{test_task_id}",
            payload_hash="hash123",
            contract_hash="contract123",
            plan_hash="plan123"
        )
        assert res is not None
        run_conn.commit()

        # Verify record using Migration DSN
        mig_conn = psycopg2.connect(mig_dsn)
        try:
            with mig_conn.cursor() as cur:
                cur.execute("""
                    SELECT aggregate_type, aggregate_id, event_type, payload_schema_version, payload
                    FROM harness.projection_outbox
                    WHERE aggregate_id = %s;
                """, (test_task_id,))
                row = cur.fetchone()
                assert row is not None
                assert row[0] == "TASK"
                assert row[1] == test_task_id
                assert row[2] == "TASK_PREPARE"
                assert row[3] == "1.0"
        finally:
            mig_conn.close()
    finally:
        run_conn.close()
        # Clean up using Migration DSN in proper reverse FK order
        clean_conn = psycopg2.connect(mig_dsn)
        try:
            with clean_conn:
                with clean_conn.cursor() as cur:
                    cur.execute("DELETE FROM harness.vnext_execution_bindings WHERE task_id = %s;", (test_task_id,))
                    cur.execute("DELETE FROM harness.vnext_runs WHERE task_id = %s;", (test_task_id,))
                    cur.execute("DELETE FROM harness.projection_outbox WHERE aggregate_id = %s;", (test_task_id,))
                    cur.execute("DELETE FROM harness.vnext_transactional_outbox WHERE payload::text LIKE %s;", (f"%{test_task_id}%",))
                    cur.execute("DELETE FROM harness.vnext_tasks WHERE task_id = %s;", (test_task_id,))
                    cur.execute("DELETE FROM harness.story_lifecycle WHERE story_id = %s;", (test_task_id,))
                    cur.execute("DELETE FROM harness.canonical_ledger WHERE task_id = %s;", (test_task_id,))
                    cur.execute("DELETE FROM harness.tasks WHERE task_id = %s;", (test_task_id,))
        finally:
            clean_conn.close()


def test_no_aggregate_version_references_in_state_machine_source():
    """Verify aggregate_version is not referenced in lifecycle_state_machine.py outbox queries."""
    lsm_path = Path(__file__).resolve().parent.parent.parent / "src" / "nautilus_harness_runtime" / "application" / "lifecycle_state_machine.py"
    content = lsm_path.read_text(encoding="utf-8")
    assert "aggregate_version" not in content
