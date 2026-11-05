import os
import pytest
import psycopg2
from psycopg2.errors import InsufficientPrivilege

def get_runtime_dsn() -> str:
    if "HARNESS_RUNTIME_USER_DB_URL" in os.environ:
        return os.environ["HARNESS_RUNTIME_USER_DB_URL"]
    
    host = os.getenv("POSTGRES_HOST", "127.0.0.1")
    port = os.getenv("POSTGRES_PORT", "5432")
    user = "harness_runtime_user"
    pwd = os.getenv("HARNESS_RUNTIME_PASSWORD", "Nb172ZrSBGScx8qVy9zPFluHXpjI-NRlQNKVHSj0Tfk")
    db = os.getenv("POSTGRES_DB", "os_services_v2_clean")
    return f"postgresql://{user}:{pwd}@{host}:{port}/{db}"

def test_runtime_user_cannot_read_base_tables():
    """Verify that harness_runtime_user cannot execute direct SELECT on base tables in harness schema."""
    dsn = get_runtime_dsn()
    
    try:
        conn = psycopg2.connect(dsn)
    except Exception as err:
        pytest.fail(f"BLOCKED_ENVIRONMENT: RUNTIME_CREDENTIAL_INVALID - Failed to connect as harness_runtime_user: {err}")

    try:
        # Probe base tables that must be protected under least-privilege boundary
        for table in ["harness.traces", "harness.architecture_decisions"]:
            try:
                with conn.cursor() as cur:
                    cur.execute(f"SELECT * FROM {table} LIMIT 1")
                    # If query succeeded, least-privilege boundary is violated
                    pytest.fail(f"SECURITY VIOLATION: harness_runtime_user was able to SELECT directly from base table {table}!")
            except InsufficientPrivilege:
                conn.rollback()
                continue
            except psycopg2.Error as e:
                if e.pgcode == "42501":  # insufficient_privilege
                    conn.rollback()
                    continue
                pytest.fail(f"Unexpected database error testing {table}: {e}")
    finally:
        conn.close()
