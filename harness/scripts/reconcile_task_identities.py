#!/usr/bin/env python3
import sys
import argparse
import psycopg2
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "harness/src"))

from nautilus_harness_runtime.application.identity_reconciliation_service import IdentityReconciliationService  # noqa: E402

def main():
    parser = argparse.ArgumentParser(description="NHR-P7 Identity Reconciliation CLI")
    parser.add_argument("--db-url", required=True, help="PostgreSQL Connection URL (Must be disposable test target)")
    parser.add_argument("--dry-run", action="store_true", help="Perform dry-run inventory without committing")
    parser.add_argument("--rebuild-sqlite", type=str, help="Path to temporary SQLite file to rebuild projection")
    args = parser.parse_args()

    print(f"Connecting to database: {args.db_url}")
    conn = psycopg2.connect(args.db_url)
    
    try:
        svc = IdentityReconciliationService(ROOT)
        inventory = svc.dry_run_inventory(conn)
        print("Pre-Reconciliation Inventory:")
        for k, v in inventory.items():
            print(f"  {k}: {v}")

        if not args.dry_run:
            result = svc.reconcile_task_identities(conn, dry_run=False)
            print("\nReconciliation Result:")
            for k, v in result.items():
                print(f"  {k}: {v}")

            if args.rebuild_sqlite:
                sq_res = svc.rebuild_sqlite_projection(conn, Path(args.rebuild_sqlite))
                print("\nSQLite Projection Rebuild:")
                for k, v in sq_res.items():
                    print(f"  {k}: {v}")
    finally:
        conn.close()

if __name__ == "__main__":
    main()
