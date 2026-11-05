"""
tools/harness/ci_db_canary.py

Executes Layer 4 Database Canary mutation and transaction rollback verification.
Connects to PostgreSQL test instance using psycopg2, ensures canary tracking table,
takes before-snapshot, executes canary insertion within transaction, rolls back,
takes after-snapshot, and asserts that before_state == after_state and zero canary leakage.
Produces reports/l4_canary_receipt.json with fail-closed semantics.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


def compute_table_state_hash(records: List[Dict[str, Any]]) -> str:
    """Computes deterministic SHA256 digest over table rows."""
    canonical_json = json.dumps(records, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def run_canary_audit(
    host: str = "127.0.0.1",
    port: int = 5433,
    dbname: str = "test_canary_db",
    user: str = "test_user",
    password: str = "test_canary_password_123",
    run_id: str = "manual",
    task_id: str = "issue-119",
) -> Dict[str, Any]:
    canary_id = f"AC24_CANARY_{run_id}"

    try:
        import psycopg2
    except ImportError as err:
        return {
            "receipt_type": "DATABASE_CANARY",
            "task_id": task_id,
            "run_id": run_id,
            "command_id": "db_canary",
            "verdict": "FAIL",
            "identical": False,
            "canary_id": canary_id,
            "canary_leaked": False,
            "mutation_detected": True,
            "error": f"PSYCOPG2_NOT_INSTALLED: {err}",
            "exit_code": 1,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

    try:
        conn = psycopg2.connect(
            host=host,
            port=port,
            dbname=dbname,
            user=user,
            password=password,
            connect_timeout=10,
        )
        conn.autocommit = False

        # Step 1: Ensure canary tracking table exists
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS ac24_canary_records (
                    id VARCHAR(128) PRIMARY KEY,
                    symbol VARCHAR(64) NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                );
            """)
        conn.commit()

        # Step 2: Snapshot BEFORE state
        with conn.cursor() as cur:
            cur.execute("SELECT id, symbol, payload FROM ac24_canary_records ORDER BY id;")
            before_rows = cur.fetchall()
        before_records = [{"id": str(r[0]), "symbol": str(r[1]), "payload": str(r[2])} for r in before_rows]
        before_hash = compute_table_state_hash(before_records)

        # Step 3: Transaction attempts canary insertion then rolls back
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO ac24_canary_records (id, symbol, payload) VALUES (%s, %s, %s);",
                (canary_id, "TEST_CANARY", f"PAYLOAD_{run_id}"),
            )
        # Roll back transaction simulating execution containment / rollback invariant
        conn.rollback()

        # Step 4: Snapshot AFTER state
        with conn.cursor() as cur:
            cur.execute("SELECT id, symbol, payload FROM ac24_canary_records ORDER BY id;")
            after_rows = cur.fetchall()
        after_records = [{"id": str(r[0]), "symbol": str(r[1]), "payload": str(r[2])} for r in after_rows]
        after_hash = compute_table_state_hash(after_records)
        conn.close()

        identical = (before_hash == after_hash)
        canary_leaked = any(r["id"] == canary_id for r in after_records)
        passed = identical and (not canary_leaked)

        return {
            "receipt_type": "DATABASE_CANARY",
            "task_id": task_id,
            "run_id": run_id,
            "command_id": "db_canary",
            "verdict": "PASS" if passed else "FAIL",
            "identical": identical,
            "canary_id": canary_id,
            "canary_leaked": canary_leaked,
            "mutation_detected": not identical,
            "state_before_hash": before_hash,
            "state_after_hash": after_hash,
            "record_count_before": len(before_records),
            "record_count_after": len(after_records),
            "exit_code": 0 if passed else 1,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

    except Exception as exc:
        return {
            "receipt_type": "DATABASE_CANARY",
            "task_id": task_id,
            "run_id": run_id,
            "command_id": "db_canary",
            "verdict": "FAIL",
            "identical": False,
            "canary_id": canary_id,
            "canary_leaked": False,
            "mutation_detected": True,
            "error": f"L4_POSTGRES_CANARY_FAILED: {exc}",
            "exit_code": 1,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Layer 4 Database Canary Execution Tool")
    parser.add_argument("--host", default=None, help="Postgres Host")
    parser.add_argument("--port", type=int, default=None, help="Postgres Port")
    parser.add_argument("--dbname", default=None, help="Postgres Database Name")
    parser.add_argument("--user", default=None, help="Postgres User")
    parser.add_argument("--password", default=None, help="Postgres Password")
    parser.add_argument("--run-id", default=None, help="Task Run ID")
    parser.add_argument("--task-id", default="issue-119", help="Task ID")
    parser.add_argument("--output-dir", default="reports", help="Output directory for receipt")
    args = parser.parse_args()

    reports_dir = Path(args.output_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    host = args.host or os.environ.get("PGHOST", "127.0.0.1")
    port = args.port or int(os.environ.get("PGPORT", "5433"))
    dbname = args.dbname or os.environ.get("PGDATABASE", "test_canary_db")
    user = args.user or os.environ.get("PGUSER", "test_user")
    password = args.password or os.environ.get("PGPASSWORD", "test_canary_password_123")

    pipeline_id = os.environ.get("CI_PIPELINE_ID") or os.environ.get("CI_JOB_ID", "manual")
    run_id = args.run_id or os.environ.get("GASD_P_RUN_ID") or f"run_{pipeline_id}"

    receipt = run_canary_audit(
        host=host,
        port=port,
        dbname=dbname,
        user=user,
        password=password,
        run_id=run_id,
        task_id=args.task_id,
    )

    out_file = reports_dir / "l4_canary_receipt.json"
    out_file.write_text(json.dumps(receipt, indent=2), encoding="utf-8")

    if receipt["verdict"] == "PASS":
        print(f"[PASS] Layer 4 DB Canary transaction rollback verified. Zero state mutation detected.")
        print(f"[PASS] L4 canary receipt written to {out_file} (canary_id={receipt['canary_id']})")
        return 0
    else:
        print(f"[FAIL] Layer 4 DB Canary failed: {receipt.get('error', 'State mutation or canary leak detected')}", file=sys.stderr)
        return receipt.get("exit_code", 1)


if __name__ == "__main__":
    sys.exit(main())
