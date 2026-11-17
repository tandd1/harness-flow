"""
platform/nautilus_harness_runtime/adapters/database_adapter.py
"""
import os
import psycopg2

class DatabaseAdapter:
    def __init__(self, default_connect_timeout: int = 5):
        self.default_connect_timeout = default_connect_timeout

    def execute_query(self, db_name: str, query: str, params: tuple = None) -> list:
        # Test DB Safety Check
        mutation_keywords = ["create", "drop", "alter", "delete", "update", "insert", "truncate", "grant", "revoke"]
        query_lower = query.lower()
        is_mutation = any(kw in query_lower for kw in mutation_keywords)
        
        if not is_mutation:
            # Anti-Freeze & Large Data Guard: block unconstrained full-table scans
            if "select" in query_lower and "*" in query_lower:
                is_metadata_query = any(m in query_lower for m in ["information_schema", "pg_catalog", "pg_tables", "pg_indexes", "sqlite_master", "pragma"])
                has_limit_or_filter = any(w in query_lower for w in ["limit", "where", "group by", "having"])
                if not is_metadata_query and not has_limit_or_filter:
                    from nautilus_harness_runtime.errors import PolicyViolationError
                    raise PolicyViolationError(
                        f"UNCONSTRAINED_TABLE_SCAN_PROHIBITED: Full table scans ('SELECT *') without LIMIT or WHERE are prohibited to prevent database hangs and token exhaustion. Use information_schema for metadata/columns inspection or specify 'LIMIT 5'. Query: '{query[:100]}...'",
                        "UNCONSTRAINED_TABLE_SCAN_PROHIBITED"
                    )

        if is_mutation:
            env_test = os.getenv("HARNESS_TEST_DATABASE") == "true"
            
            # Explicit test host allowlist
            allowed_hosts = ["127.0.0.1", "localhost", "::1"]
            host = os.getenv("POSTGRES_HOST", "127.0.0.1").lower()
            host_allowed = host in allowed_hosts
            
            # Explicit test DB allowlist or standard suffix
            test_db_allowlist = ["os_services_v2_test", "nautilus_trading_v2_test", "nautilus_test", "nautilus_trading_test", "harness_test"]
            db_allowed = db_name.lower() in test_db_allowlist or db_name.lower().endswith("_test")
            
            # Canonical production inventory (blacklist)
            production_inventory = [
                "nautilus_production", "nautilus_prod", "ticks_production", "ticks_prod",
                "nautilus_trading", "os_services", "nautilus_ticks",
                "nautilus_trading_v2_clean", "os_services_v2_clean",
            ]
            in_production_inventory = db_name.lower() in production_inventory
            
            # Approved test roles check
            approved_test_roles = ["postgres", "nautilus_migration_user", "nautilus_user", "harness_test_role"]
            env_user = os.getenv("POSTGRES_USER", "postgres").lower()
            role_approved = env_user in approved_test_roles
            
            if not (env_test and db_allowed and host_allowed and not in_production_inventory and role_approved):
                from nautilus_harness_runtime.errors import PolicyViolationError
                raise PolicyViolationError(
                    f"TEST_DATABASE_SAFETY_VIOLATION: Database write operations are prohibited on non-test database '{db_name}'. "
                    f"Safety check failed: env_test={env_test}, db_allowed={db_allowed}, host_allowed={host_allowed}, "
                    f"in_production_inventory={in_production_inventory}, role_approved={role_approved}.",
                    "TEST_DATABASE_SAFETY_VIOLATION"
                )

        host = os.getenv("POSTGRES_HOST", "127.0.0.1")
        port = 5433 if "ticks" in db_name else 5432
        user = "nautilus_user" if "ticks" in db_name else os.getenv("MIGRATION_USER", "nautilus_migration_user")
        password = os.getenv("TIMESCALE_PASSWORD") if "ticks" in db_name else os.getenv("MIGRATION_PASSWORD")
        
        conn = psycopg2.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database=db_name,
            connect_timeout=5
        )
        conn.autocommit = True
        cur = conn.cursor()
        if not is_mutation:
            cur.execute("SET statement_timeout = 3000;")
        if params:
            cur.execute(query, params)
        else:
            cur.execute(query)
            
        rows = cur.fetchall() if cur.description else []
        cur.close()
        conn.close()
        return rows
