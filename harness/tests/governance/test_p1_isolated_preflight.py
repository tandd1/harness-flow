"""
harness/tests/governance/test_p1_isolated_preflight.py

Phase P1-A Isolated Preflight & Database Target Guard Proof Suite.
Validates:
  1. Fail-closed rejection of unapproved or protected database targets before socket open.
  2. Fail-closed rejection of unapproved hosts/endpoints even when DB name is valid.
  3. Rejection of unapproved ports (e.g. Timescale 5433 when Postgres 5432 is required).
  4. Proof that ZERO network calls / driver calls occur when target DB or host is invalid.
  5. Strict driver-level interception of psycopg2.connect calls (positional, keyword, and DSN).
  6. Canonical connection factory (create_guarded_connection) enforcement.
  7. Strict enforcement of approved sandbox targets ('os_services_v2_sandbox_test_10101010' on 127.0.0.1:5432).
  8. 100% offline verification: no real database sockets or credentials required.
"""

from unittest.mock import MagicMock, patch
import pytest
import psycopg2

from nautilus_harness_runtime.guardrails.database_target_guard import (
    APPROVED_P1A_TARGET_DATABASES,
    APPROVED_SANDBOX_HOSTS,
    APPROVED_SANDBOX_PORTS,
    FORBIDDEN_DATABASES,
    UnapprovedDatabaseTargetError,
    extract_database_name_from_dsn,
    extract_endpoint_from_dsn,
    validate_database_target,
    create_guarded_connection,
    guarded_connect,
    install_psycopg2_driver_guard,
    uninstall_psycopg2_driver_guard,
)


class TestDatabaseTargetGuardPreflight:
    """Verifies that the fail-closed database guard strictly validates DSN strings."""

    def test_forbidden_clean_database_rejected(self):
        """Proof: Connecting to os_services_v2_clean is strictly rejected before opening network socket."""
        forbidden_dsn = "postgresql://nautilus_user:dummy_secret@127.0.0.1:5432/os_services_v2_clean"  # guard-pattern
        with pytest.raises(UnapprovedDatabaseTargetError) as exc_info:
            validate_database_target(forbidden_dsn)

        assert exc_info.value.code == "FORBIDDEN_DATABASE_TARGET"
        assert "os_services_v2_clean" in str(exc_info.value)
        assert exc_info.value.db_name == "os_services_v2_clean"

    def test_forbidden_production_and_root_databases_rejected(self):
        """Proof: Production, postgres, and template1 are rejected fail-closed."""
        for forbidden_db in ["postgres", "os_services_v2_production", "template1"]:
            dsn = f"postgresql://nautilus_user:dummy@{forbidden_db}.local:5432/{forbidden_db}"  # guard-pattern
            with pytest.raises(UnapprovedDatabaseTargetError) as exc:
                validate_database_target(dsn)

            assert exc.value.code == "FORBIDDEN_DATABASE_TARGET"
            assert exc.value.db_name == forbidden_db

    def test_unapproved_arbitrary_database_rejected(self):
        """Proof: An unknown database outside the approved sandbox list is rejected."""
        arbitrary_dsn = "postgresql://user:pass@127.0.0.1:5432/arbitrary_unapproved_db"  # guard-pattern
        with pytest.raises(UnapprovedDatabaseTargetError) as exc:
            validate_database_target(arbitrary_dsn, enforce_sandbox_only=True)

        assert exc.value.code == "UNAPPROVED_SANDBOX_TARGET"
        assert exc.value.db_name == "arbitrary_unapproved_db"

    def test_empty_or_unparseable_dsn_rejected(self):
        """Proof: Empty or invalid DSNs fail closed."""
        with pytest.raises(UnapprovedDatabaseTargetError) as exc1:
            validate_database_target("")
        assert exc1.value.code == "EMPTY_DSN"

        with pytest.raises(UnapprovedDatabaseTargetError) as exc2:
            validate_database_target("not-a-dsn-no-slash")
        assert exc2.value.code == "UNPARSEABLE_DB_TARGET"

    def test_unapproved_remote_host_rejected_even_with_sandbox_dbname(self):
        """Proof: Valid sandbox dbname on an unapproved remote host is rejected fail-closed."""
        remote_dsn = "postgresql://user:pass@10.0.0.5:5432/os_services_v2_sandbox_test_10101010"  # guard-pattern
        with pytest.raises(UnapprovedDatabaseTargetError) as exc:
            validate_database_target(remote_dsn, enforce_sandbox_only=True)

        assert exc.value.code == "UNAPPROVED_HOST_TARGET"
        assert exc.value.host == "10.0.0.5"

    def test_unapproved_port_rejected(self):
        """Proof: Valid sandbox dbname on unapproved port is rejected fail-closed."""
        wrong_port_dsn = "postgresql://user:pass@127.0.0.1:5433/os_services_v2_sandbox_test_10101010"  # guard-pattern
        with pytest.raises(UnapprovedDatabaseTargetError) as exc:
            validate_database_target(wrong_port_dsn, enforce_sandbox_only=True)

        assert exc.value.code == "UNAPPROVED_PORT_TARGET"

    def test_approved_sandbox_database_permitted(self):
        """Proof: Only the approved sandbox database target on approved local host passes validation."""
        sandbox_dsn = "postgresql://nautilus_user:dummy@127.0.0.1:5432/os_services_v2_sandbox_test_10101010"  # guard-pattern
        validated = validate_database_target(sandbox_dsn, enforce_sandbox_only=True)
        assert validated == sandbox_dsn
        assert extract_database_name_from_dsn(validated) == "os_services_v2_sandbox_test_10101010"
        host, port = extract_endpoint_from_dsn(validated)
        assert host == "127.0.0.1"
        assert port == 5432


class TestDriverLevelInterceptionAndConnectionFactory:
    """Verifies that driver interception and connection factory stop invalid connections before socket creation."""

    @pytest.fixture(autouse=True)
    def setup_driver_guard(self):
        install_psycopg2_driver_guard(enforce_sandbox_only=True)
        yield
        uninstall_psycopg2_driver_guard()

    def test_driver_guard_blocks_forbidden_clean_db(self):
        """Proof: Calling psycopg2.connect() with os_services_v2_clean is blocked before driver execution."""
        forbidden_dsn = "postgresql://nautilus_user:dummy_secret@127.0.0.1:5432/os_services_v2_clean"  # guard-pattern
        with patch("nautilus_harness_runtime.guardrails.database_target_guard._real_psycopg2_connect") as mock_real_connect:
            with pytest.raises(UnapprovedDatabaseTargetError) as exc_info:
                psycopg2.connect(forbidden_dsn)

            assert mock_real_connect.call_count == 0
            assert exc_info.value.code == "FORBIDDEN_DATABASE_TARGET"
            assert "os_services_v2_clean" in str(exc_info.value)

    def test_driver_guard_blocks_unapproved_host(self):
        """Proof: Calling psycopg2.connect() with unapproved remote host is blocked before driver execution."""
        remote_dsn = "postgresql://user:pass@remote-prod-host.internal:5432/os_services_v2_sandbox_test_10101010"  # guard-pattern
        with patch("nautilus_harness_runtime.guardrails.database_target_guard._real_psycopg2_connect") as mock_real_connect:
            with pytest.raises(UnapprovedDatabaseTargetError) as exc_info:
                psycopg2.connect(remote_dsn)

            assert mock_real_connect.call_count == 0
            assert exc_info.value.code == "UNAPPROVED_HOST_TARGET"

    def test_driver_guard_blocks_unapproved_db(self):
        """Proof: Calling psycopg2.connect() with an arbitrary DB is blocked before driver execution."""
        arbitrary_dsn = "postgresql://user:pass@127.0.0.1:5432/arbitrary_foreign_db"  # guard-pattern
        with patch("nautilus_harness_runtime.guardrails.database_target_guard._real_psycopg2_connect") as mock_real_connect:
            with pytest.raises(UnapprovedDatabaseTargetError) as exc_info:
                psycopg2.connect(arbitrary_dsn)

            assert mock_real_connect.call_count == 0
            assert exc_info.value.code == "UNAPPROVED_SANDBOX_TARGET"

    def test_driver_guard_blocks_keyword_dbname(self):
        """Proof: Calling psycopg2.connect(dbname=...) with forbidden db is blocked."""
        with patch("nautilus_harness_runtime.guardrails.database_target_guard._real_psycopg2_connect") as mock_real_connect:
            with pytest.raises(UnapprovedDatabaseTargetError) as exc_info:
                psycopg2.connect(dbname="os_services_v2_clean", host="127.0.0.1")

            assert mock_real_connect.call_count == 0
            assert exc_info.value.code == "FORBIDDEN_DATABASE_TARGET"

    def test_driver_guard_allows_approved_sandbox_db_and_endpoint(self):
        """Proof: Calling psycopg2.connect() with approved sandbox and local host succeeds and invokes driver."""
        sandbox_dsn = "postgresql://nautilus_user:dummy@127.0.0.1:5432/os_services_v2_sandbox_test_10101010"  # guard-pattern
        with patch("nautilus_harness_runtime.guardrails.database_target_guard._real_psycopg2_connect") as mock_real_connect:
            mock_real_connect.return_value = MagicMock()
            conn = psycopg2.connect(sandbox_dsn)
            assert mock_real_connect.call_count == 1
            assert conn is not None

    def test_canonical_connection_factory_rejects_unapproved_host(self):
        """Proof: create_guarded_connection rejects unapproved host before real connection."""
        remote_dsn = "postgresql://user:pass@192.168.1.100:5432/os_services_v2_sandbox_test_10101010"  # guard-pattern
        with patch("nautilus_harness_runtime.guardrails.database_target_guard._real_psycopg2_connect") as mock_real_connect:
            with pytest.raises(UnapprovedDatabaseTargetError) as exc:
                create_guarded_connection(remote_dsn)
            assert mock_real_connect.call_count == 0
            assert exc.value.code == "UNAPPROVED_HOST_TARGET"

    def test_canonical_connection_factory_permits_approved_sandbox(self):
        """Proof: create_guarded_connection permits approved sandbox and delegates to real connect."""
        sandbox_dsn = "postgresql://user:pass@127.0.0.1:5432/os_services_v2_sandbox_test_10101010"  # guard-pattern
        with patch("nautilus_harness_runtime.guardrails.database_target_guard._real_psycopg2_connect") as mock_real_connect:
            mock_real_connect.return_value = MagicMock()
            conn = create_guarded_connection(sandbox_dsn)
            assert mock_real_connect.call_count == 1
            assert conn is not None
