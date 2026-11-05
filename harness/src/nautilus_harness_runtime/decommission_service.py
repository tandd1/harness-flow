import os
import json
import psycopg2
from pathlib import Path
from datetime import datetime, timezone

class DecommissionService:
    def __init__(self, root: Path):
        self.root = root
        
    def get_db_connection(self, dbname: str) -> psycopg2.extensions.connection:
        host = os.getenv("POSTGRES_HOST", os.getenv("PGHOST", "localhost"))
        port = os.getenv("POSTGRES_PORT", os.getenv("PGPORT", "5432"))
        
        # Try migration owner first (which has DDL/grant privileges)
        user = os.getenv("MIGRATION_USER", "")
        password = os.getenv("MIGRATION_PASSWORD", "")
        
        # Fallback to postgres/env values if migration user is not found
        if not user or not password:
            env_path = self.root / ".env"
            if env_path.exists():
                with open(env_path, "r") as f:
                    for line in f:
                        if "=" in line:
                            k, v = line.strip().split("=", 1)
                            if k.strip() == "MIGRATION_USER":
                                user = v.strip().strip('"').strip("'")
                            elif k.strip() == "MIGRATION_PASSWORD":
                                password = v.strip().strip('"').strip("'")
                                
        if not user or not password:
            user = os.getenv("POSTGRES_USER", "postgres")
            password = os.getenv("POSTGRES_PASSWORD", "")
            
        return psycopg2.connect(
            host=host,
            port=port,
            database=dbname,
            user=user,
            password=password
        )
        
    def run_decommission(self, dbname: str, target_user: str) -> bool:
        report_dir = self.root / "reports" / "CBA-RB1F"
        report_dir.mkdir(parents=True, exist_ok=True)
        
        print(f"=== Standalone Decommission: {dbname} ===")
        
        try:
            conn = self.get_db_connection(dbname)
            conn.autocommit = True
            cur = conn.cursor()
            
            # 1. Row count reconciliation & Schema Fingerprint
            print("Gathering schema fingerprint and row counts...")
            cur.execute("""
                SELECT table_name 
                FROM information_schema.tables 
                WHERE table_schema = 'public' AND table_type = 'BASE TABLE';
            """)
            tables = [r[0] for r in cur.fetchall()]
            
            fingerprint = {}
            for table in tables:
                cur.execute(f"SELECT COUNT(*) FROM public.{table};")
                count = cur.fetchone()[0]
                fingerprint[table] = count
                
            print(f"Discovered {len(tables)} tables in public schema.")
            
            # 2. Check active connections for target_user
            print("Checking active connections...")
            cur.execute("""
                SELECT count(*) 
                FROM pg_stat_activity 
                WHERE datname = %s AND usename = %s AND pid != pg_backend_pid();
            """, (dbname, target_user))
            active_connections = cur.fetchone()[0]
            print(f"Active connections for {target_user}: {active_connections}")
            
            # 3. Revoke Write/Modify permissions and Grant Read Only
            print(f"Revoking write/modify permissions on schema public from {target_user}...")
            cur.execute(f"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM {target_user};")
            cur.execute(f"REVOKE CREATE ON SCHEMA public FROM {target_user};")
            cur.execute(f"GRANT SELECT ON ALL TABLES IN SCHEMA public TO {target_user};")
            
            print("Permissions successfully updated in PostgreSQL database.")
            
            # 4. Negative Write Test under target_user identity
            write_test_failed = False
            try:
                host = os.getenv("POSTGRES_HOST", os.getenv("PGHOST", "localhost"))
                port = os.getenv("POSTGRES_PORT", os.getenv("PGPORT", "5432"))
                test_pw = os.getenv("POSTGRES_PASSWORD", "")
                if not test_pw and (self.root / ".env").exists():
                    with open(self.root / ".env", "r") as f:
                        for line in f:
                            if "=" in line:
                                k, v = line.strip().split("=", 1)
                                if k.strip() == "POSTGRES_PASSWORD":
                                    test_pw = v.strip().strip('"').strip("'")
                                    break
                
                test_conn = psycopg2.connect(
                    host=host,
                    port=port,
                    database=dbname,
                    user=target_user,
                    password=test_pw
                )
                test_conn.autocommit = True
                test_cur = test_conn.cursor()
                
                if tables:
                    target_table = tables[0]
                    print(f"Attempting write operation on {target_table} to verify block...")
                    test_cur.execute(f"DELETE FROM public.{target_table} WHERE 1=0;")
                
                test_conn.close()
            except psycopg2.DatabaseError as e:
                if "permission denied" in str(e).lower():
                    print("✓ Verified: Write operation was blocked with Permission Denied.")
                    write_test_failed = True
                else:
                    print(f"Warning: Unexpected write failure error: {e}")
            
            # 5. Output Report
            report = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "database_name": dbname,
                "target_user": target_user,
                "schema_fingerprint": fingerprint,
                "total_tables": len(tables),
                "active_connections": active_connections,
                "write_blocked_verified": write_test_failed,
                "status": "SOURCE_READ_ONLY_ARCHIVE"
            }
            
            with open(report_dir / "decommission_report.json", "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
                
            print("✓ Decommission report saved successfully to reports/CBA-RB1F/decommission_report.json")
            conn.close()
            return True
            
        except Exception as e:
            print(f"Error during decommission execution: {e}")
            return False
