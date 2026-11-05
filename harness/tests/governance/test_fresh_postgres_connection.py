"""
harness/tests/governance/test_fresh_postgres_connection.py

Regression test ensuring TerminalFinalizer and PostgresLifecycleRepository
work cleanly with a fresh PostgreSQL connection having no pre-configured search_path.
Runs in strict transactional isolation with guaranteed rollback at teardown,
ensuring ZERO persistent mutations in live database tables.
"""

import os
import json
import uuid
import pytest
from pathlib import Path
from nautilus_harness_runtime.application.terminal_finalizer import TerminalFinalizer
from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository


class RollbackConnectionProxy:
    """Connection proxy intercepting commit() and close() to ensure test teardown rollback."""
    def __init__(self, real_conn):
        self._real_conn = real_conn

    def commit(self):
        pass  # Intercept commit calls during test

    def rollback(self):
        self._real_conn.rollback()

    def close(self):
        pass  # Intercept close calls so connection stays open until teardown

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is not None:
            self._real_conn.rollback()

    def __getattr__(self, item):
        return getattr(self._real_conn, item)


@pytest.fixture
def clean_postgres_db_url():
    import dotenv
    from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
    root = Path(__file__).resolve().parents[3]
    if (root / ".env").is_file():
        dotenv.load_dotenv(str(root / ".env"), override=True)
    url = resolve_harness_runtime_dsn(enforce_sandbox=True)
    if not url:
        pytest.skip("HARNESS_RUNTIME_DB_URL not set; skipping live Postgres regression test.")
    return url


def test_fresh_postgres_connection_no_search_path(clean_postgres_db_url):
    """
    Verifies that TerminalFinalizer handles fresh psycopg2 connections where search_path is not pre-set.
    Guarantees 100% transaction rollback at teardown.
    """
    import psycopg2
    root = Path(__file__).resolve().parents[3]

    task_id = f"test-task-fresh-{uuid.uuid4().hex[:8]}"
    run_id = f"test-run-fresh-{uuid.uuid4().hex[:8]}"

    # Establish fresh connection with no pre-configured search_path
    raw_conn = psycopg2.connect(clean_postgres_db_url)
    proxy = RollbackConnectionProxy(raw_conn)
    try:
        with proxy.cursor() as cur:
            # Explicitly reset search_path to default/empty
            cur.execute("SET search_path TO '$user', public;")
            cur.execute("""
                CREATE SCHEMA IF NOT EXISTS harness;
                CREATE TABLE IF NOT EXISTS harness.vnext_tasks (
                    task_id TEXT PRIMARY KEY,
                    current_state TEXT,
                    selected_run_id TEXT
                );
                CREATE TABLE IF NOT EXISTS harness.vnext_runs (
                    run_id TEXT PRIMARY KEY,
                    task_id TEXT,
                    current_state TEXT
                );
                CREATE TABLE IF NOT EXISTS harness.vnext_execution_bindings (
                    run_id TEXT PRIMARY KEY,
                    task_id TEXT,
                    binding_json JSONB
                );
            """)
            cur.execute(
                "INSERT INTO harness.vnext_tasks (task_id, current_state, selected_run_id) VALUES (%s, %s, %s);",
                (task_id, "READY_FOR_OWNER_REVIEW", run_id)
            )
            cur.execute(
                "INSERT INTO harness.vnext_runs (run_id, task_id, current_state) VALUES (%s, %s, %s);",
                (run_id, task_id, "READY")
            )
            cur.execute(
                "INSERT INTO harness.vnext_execution_bindings (run_id, task_id, binding_json) VALUES (%s, %s, %s);",
                (run_id, task_id, json.dumps({"candidate_sha": "0700253482b49f1df3fbfa5b09842894f842dc95", "bound_evidence_index_sha256": "0" * 64}))
            )
        
        tf = TerminalFinalizer(root)
        tf.repo.require_pg_conn = lambda: proxy
        
        # Query vnext info on fresh connection - should NOT raise UndefinedTable exception
        run_state, t_state, selected_run_id, binding_sha, bound_index_sha = tf._read_pg_vnext_info(task_id, run_id)
        assert run_state == "READY"
        assert selected_run_id == run_id
    finally:
        raw_conn.rollback()
        psycopg2.extensions.connection.close(raw_conn)
