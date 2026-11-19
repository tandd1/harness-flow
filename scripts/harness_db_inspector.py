#!/usr/bin/env python3
"""
harness_db_inspector.py — Canonical DB Schema & Trace Registry Inspector
Enforces Service Port SSOT (:5442) and verifies PostgreSQL health for Harness OS.
"""

import argparse
import logging
import os
import sys

try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
except ImportError:
    psycopg2 = None
    RealDictCursor = None

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger("harness_db_inspector")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5442
DEFAULT_DB = "nautilus_trading_v2_clean"
DEFAULT_USER = os.getenv("POSTGRES_USER", "nautilus_user")
DEFAULT_PASSWORD = os.getenv("POSTGRES_PASSWORD", "c0361d009a2fdffba625312e825f304d")


def get_connection(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    dbname: str = DEFAULT_DB,
    user: str = DEFAULT_USER,
    password: str = DEFAULT_PASSWORD,
):
    if psycopg2 is None:
        logger.error("psycopg2 is not installed. Please run: pip install psycopg2-binary")
        sys.exit(1)
    return psycopg2.connect(
        host=host,
        port=port,
        dbname=dbname,
        user=user,
        password=password,
    )


def verify_schema() -> bool:
    """Verifies that harness schema, worktree_cards and trace_registry exist and are healthy."""
    logger.info("Connecting to PostgreSQL at %s:%d/%s...", DEFAULT_HOST, DEFAULT_PORT, DEFAULT_DB)
    try:
        connection = get_connection()
        cursor = connection.cursor(cursor_factory=RealDictCursor)
        
        # Check worktree_cards count
        cursor.execute("SELECT count(*) as total_cards FROM harness.worktree_cards;")
        cards_result = cursor.fetchone()
        total_cards = cards_result["total_cards"] if cards_result else 0
        logger.info("Found %d cards in harness.worktree_cards", total_cards)
        
        # Check trace_registry view
        cursor.execute("SELECT count(*) as total_traces FROM harness.trace_registry;")
        traces_result = cursor.fetchone()
        total_traces = traces_result["total_traces"] if traces_result else 0
        logger.info("Found %d records in view harness.trace_registry", total_traces)
        
        # Check column names in trace_registry
        cursor.execute(
            """
            SELECT column_name 
            FROM information_schema.columns 
            WHERE table_schema = 'harness' AND table_name = 'worktree_cards'
            ORDER BY ordinal_position;
            """
        )
        columns = [row["column_name"] for row in cursor.fetchall()]
        logger.info("harness.worktree_cards columns: %s", ", ".join(columns))
        
        cursor.close()
        connection.close()
        logger.info("Schema verification PASSED.")
        return True
    except Exception as exc:
        logger.error("Schema verification FAILED: %s", exc)
        return False


def main():
    parser = argparse.ArgumentParser(description="Harness OS PostgreSQL DB Inspector")
    parser.add_argument("--verify-schema", action="store_true", help="Verify schema and view integrity")
    args = parser.parse_args()

    if args.verify_schema or len(sys.argv) == 1:
        success = verify_schema()
        sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
