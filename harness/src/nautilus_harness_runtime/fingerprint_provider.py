"""
platform/nautilus_harness_runtime/fingerprint_provider.py
"""
import os
import psycopg2
import hashlib

class FingerprintProvider:
    def __init__(self):
        pass

    def get_connection(self, db_name: str):
        host = os.getenv("POSTGRES_HOST", "127.0.0.1")
        if "ticks" in db_name:
            port = 5433
            user = "nautilus_user"
            password = os.getenv("TIMESCALE_PASSWORD")
        else:
            port = 5432
            user = "nautilus_migration_user"
            password = os.getenv("MIGRATION_PASSWORD")
            
        conn = psycopg2.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database=db_name,
            connect_timeout=5
        )
        conn.autocommit = True
        return conn

    def get_database_fingerprint(self, db_name: str) -> dict:
        conn = None
        try:
            conn = self.get_connection(db_name)
            cur = conn.cursor()
            
            # OID
            cur.execute("SELECT oid FROM pg_database WHERE datname = current_database();")
            db_oid = int(cur.fetchone()[0])
            
            # Count
            cur.execute("""
                SELECT COUNT(*)::bigint FROM (
                    SELECT table_name FROM information_schema.tables WHERE table_schema NOT LIKE 'pg_%%' AND table_schema != 'information_schema'
                    UNION ALL
                    SELECT column_name FROM information_schema.columns WHERE table_schema NOT LIKE 'pg_%%' AND table_schema != 'information_schema'
                ) as obj_count;
            """)
            object_count = int(cur.fetchone()[0])
            
            # Hash schema
            cur.execute("""
                SELECT table_schema, table_name, column_name 
                FROM information_schema.columns 
                WHERE table_schema NOT LIKE 'pg_%%' AND table_schema != 'information_schema'
                ORDER BY table_schema, table_name, column_name;
            """)
            rows = cur.fetchall()
            schema_data = "".join(f"{r[0]}.{r[1]}.{r[2]}" for r in rows)
            schema_digest = hashlib.sha256(schema_data.encode("utf-8")).hexdigest()

            # LSN
            cur.execute("SELECT pg_current_wal_lsn();")
            current_lsn = cur.fetchone()[0]

            cur.close()
            conn.close()

            return {
                "database_oid": db_oid,
                "schema_object_count": object_count,
                "schema_digest": schema_digest,
                "critical_object_digest": schema_digest,  # Generic fallback same as schema
                "extension_digest": "N/A",
                "current_lsn": str(current_lsn)
            }
        except Exception as e:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
            return {"error": str(e)}
