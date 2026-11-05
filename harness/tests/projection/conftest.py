import os
import pytest

@pytest.fixture(scope="session")
def test_db_urls():
    runtime_dsn = os.getenv("HARNESS_RUNTIME_DB_URL")
    migration_dsn = os.getenv("HARNESS_MIGRATION_DB_URL") or os.getenv("MIGRATION_DB_URL") or os.getenv("HARNESS_DB_URL") or os.getenv("POSTGRES_TEST_DSN")

    if not runtime_dsn or not migration_dsn:
        pytest.skip("Database DSN environment variables (HARNESS_RUNTIME_DB_URL / HARNESS_MIGRATION_DB_URL) not set; skipping projection integration tests.")

    return {
        "runtime": runtime_dsn,
        "migration": migration_dsn
    }

@pytest.fixture(autouse=True)
def setup_test_env(test_db_urls, monkeypatch):
    monkeypatch.setenv("HARNESS_RUNTIME_DB_URL", test_db_urls["runtime"])
    monkeypatch.setenv("MIGRATION_DB_URL", test_db_urls["migration"])
    monkeypatch.delenv("HARNESS_DB_URL", raising=False)
