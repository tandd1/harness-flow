"""
harness/src/nautilus_harness_runtime/guardrails/database_target_guard.py

Fail-Closed Database Target & Endpoint Guard for Nautilus Harness.
Validates the fully resolved database DSN (Target DB, Host/Endpoint, and Port)
before ANY network connection is attempted.

Security Invariants:
  1. Target DB Verification: Strictly blocks protected databases ('os_services_v2_clean',
     'postgres', 'template1', 'os_services_v2_production') and restricts connections to
     approved sandbox targets ('os_services_v2_sandbox_test_10101010').
  2. Endpoint / Host Verification: Strictly verifies the target endpoint is an approved
     local sandbox host ('127.0.0.1', 'localhost', '::1') and port (5432). Connections
     attempting to reach unapproved or remote hosts are blocked before socket creation.
  3. Shared Connection Factory: Provides create_guarded_connection as the canonical
     gateway for PostgreSQL connections.
  4. Driver Interception (Defense-in-Depth): Provides install_psycopg2_driver_guard to
     monkey-patch psycopg2.connect and prevent any direct driver bypass.
  5. Zero Secrets: Connection errors and logs mask all credentials.
"""

import logging
import urllib.parse
from typing import Optional, Set, Tuple
import psycopg2

logger = logging.getLogger(__name__)

APPROVED_P1A_TARGET_DATABASES: Set[str] = frozenset([
    "os_services_v2_sandbox_test_10101010",
    "os_services_v2_test",
    "nautilus_trading_v2_test",
])

APPROVED_SANDBOX_HOSTS: Set[str] = frozenset([
    "127.0.0.1",
    "localhost",
    "::1",
])

APPROVED_SANDBOX_PORTS: Set[int] = frozenset([
    5432,
])

ROOT_FORBIDDEN_DATABASES: Set[str] = frozenset([
    "postgres",
    "template0",
    "template1",
])

PROTECTED_LIVE_DATABASES: Set[str] = frozenset([
    "os_services_v2_clean",
    "os_services_v2_production",
])

FORBIDDEN_DATABASES: Set[str] = ROOT_FORBIDDEN_DATABASES | PROTECTED_LIVE_DATABASES

# Preserve canonical psycopg2.connect handle for driver interception
_real_psycopg2_connect = psycopg2.connect
_guard_installed = False


class UnapprovedDatabaseTargetError(PermissionError):
    """Raised when a database connection attempts to target an unapproved or forbidden database or host."""
    def __init__(self, message: str, db_name: str = "", host: str = "", code: str = "UNAPPROVED_DATABASE_TARGET"):
        super().__init__(message)
        self.db_name = db_name
        self.host = host
        self.code = code


def extract_database_name_from_dsn(dsn: str) -> str:
    """Extract database name from connection DSN string without revealing credentials."""
    if not dsn:
        return ""
    try:
        if "://" in dsn:
            parsed = urllib.parse.urlparse(dsn)
            path = parsed.path.lstrip("/")
            if "?" in path:
                path = path.split("?")[0]
            return path
        # Handle key-value format: dbname=xxx host=xxx or database=xxx
        tokens = dsn.split()
        for tok in tokens:
            if tok.startswith("dbname="):
                return tok.split("=", 1)[1].strip("'\"")
            if tok.startswith("database="):
                return tok.split("=", 1)[1].strip("'\"")
    except (ValueError, IndexError, AttributeError) as exc:
        logger.warning("Failed to extract database name from DSN: %s", exc)
    return ""


def extract_endpoint_from_dsn(dsn: str) -> Tuple[str, int]:
    """Extract (host, port) from connection DSN string without revealing credentials."""
    if not dsn:
        return ("", 0)
    try:
        if "://" in dsn:
            parsed = urllib.parse.urlparse(dsn)
            host = parsed.hostname or "127.0.0.1"
            port = parsed.port or 5432
            return (host, port)
        # Handle key-value format
        host = "127.0.0.1"
        port = 5432
        tokens = dsn.split()
        for tok in tokens:
            if tok.startswith("host="):
                host = tok.split("=", 1)[1].strip("'\"")
            elif tok.startswith("port="):
                p_str = tok.split("=", 1)[1].strip("'\"")
                if p_str.isdigit():
                    port = int(p_str)
        return (host, port)
    except (ValueError, IndexError, AttributeError) as exc:
        logger.warning("Failed to extract endpoint from DSN: %s", exc)
    return ("", 0)


def parse_dsn_from_connect_args(*args, **kwargs) -> str:
    """Extract connection target string from positional args or kwargs passed to connect()."""
    if args and args[0]:
        return str(args[0])
    if "dsn" in kwargs and kwargs["dsn"]:
        return str(kwargs["dsn"])
    tokens = []
    dbname = kwargs.get("dbname") or kwargs.get("database")
    if dbname:
        tokens.append(f"dbname={dbname}")
    host = kwargs.get("host")
    if host:
        tokens.append(f"host={host}")
    port = kwargs.get("port")
    if port:
        tokens.append(f"port={port}")
    user = kwargs.get("user")
    if user:
        tokens.append(f"user={user}")
    return " ".join(tokens)


def validate_database_target(
    dsn: str,
    allowed_databases: Optional[Set[str]] = None,
    allowed_hosts: Optional[Set[str]] = None,
    enforce_sandbox_only: bool = True,
) -> str:
    """
    Validate both target database name AND host/endpoint before any network socket is opened.
    Raises UnapprovedDatabaseTargetError immediately on violation.
    """
    if not dsn or not dsn.strip():
        raise UnapprovedDatabaseTargetError(
            "FAIL_CLOSED: Database DSN is empty or unconfigured.",
            db_name="",
            host="",
            code="EMPTY_DSN",
        )

    db_name = extract_database_name_from_dsn(dsn)
    if not db_name:
        raise UnapprovedDatabaseTargetError(
            "FAIL_CLOSED: Unable to parse target database name from DSN. Connection rejected.",
            db_name="",
            host="",
            code="UNPARSEABLE_DB_TARGET",
        )

    host, port = extract_endpoint_from_dsn(dsn)
    if not host:
        raise UnapprovedDatabaseTargetError(
            "FAIL_CLOSED: Unable to parse target host/endpoint from DSN. Connection rejected.",
            db_name=db_name,
            host="",
            code="UNPARSEABLE_HOST_TARGET",
        )

    # 1. Strictly forbidden root databases (always blocked)
    if db_name in ROOT_FORBIDDEN_DATABASES:
        raise UnapprovedDatabaseTargetError(
            f"GOVERNANCE_SECURITY_VIOLATION: Connection to root system database '{db_name}' is STRICTLY FORBIDDEN. "
            f"Execution halted before network socket open.",
            db_name=db_name,
            host=host,
            code="FORBIDDEN_DATABASE_TARGET",
        )

    # 2. Check allowlist if sandbox enforcement is active
    if enforce_sandbox_only:
        if db_name in PROTECTED_LIVE_DATABASES:
            raise UnapprovedDatabaseTargetError(
                f"GOVERNANCE_SECURITY_VIOLATION: Connection to protected database '{db_name}' is STRICTLY FORBIDDEN. "
                f"Execution halted before network socket open.",
                db_name=db_name,
                host=host,
                code="FORBIDDEN_DATABASE_TARGET",
            )
        effective_allowed_dbs = allowed_databases or APPROVED_P1A_TARGET_DATABASES
        if db_name not in effective_allowed_dbs:
            raise UnapprovedDatabaseTargetError(
                f"FAIL_CLOSED: Target database '{db_name}' is not in approved sandbox allowlist {sorted(list(effective_allowed_dbs))}. "
                f"Connection blocked before opening network socket.",
                db_name=db_name,
                host=host,
                code="UNAPPROVED_SANDBOX_TARGET",
            )

        effective_allowed_hosts = allowed_hosts or APPROVED_SANDBOX_HOSTS
        if host not in effective_allowed_hosts:
            raise UnapprovedDatabaseTargetError(
                f"FAIL_CLOSED: Target host '{host}' is not in approved sandbox host allowlist {sorted(list(effective_allowed_hosts))}. "
                f"Connection blocked before opening network socket.",
                db_name=db_name,
                host=host,
                code="UNAPPROVED_HOST_TARGET",
            )

        if port not in APPROVED_SANDBOX_PORTS:
            raise UnapprovedDatabaseTargetError(
                f"FAIL_CLOSED: Target port '{port}' is not in approved sandbox port allowlist {sorted(list(APPROVED_SANDBOX_PORTS))}. "
                f"Connection blocked before opening network socket.",
                db_name=db_name,
                host=host,
                code="UNAPPROVED_PORT_TARGET",
            )

    return dsn


def create_guarded_connection(
    dsn: Optional[str] = None,
    allowed_databases: Optional[Set[str]] = None,
    allowed_hosts: Optional[Set[str]] = None,
    enforce_sandbox_only: bool = True,
    **kwargs,
):
    """
    Canonical shared connection factory for Nautilus Harness PostgreSQL connections.
    Validates target database and endpoint fail-closed before delegating to real connect.
    """
    resolved_dsn = dsn or parse_dsn_from_connect_args(**kwargs)
    validate_database_target(
        resolved_dsn,
        allowed_databases=allowed_databases,
        allowed_hosts=allowed_hosts,
        enforce_sandbox_only=enforce_sandbox_only,
    )
    if dsn:
        return _real_psycopg2_connect(dsn, **kwargs)
    return _real_psycopg2_connect(**kwargs)


def guarded_connect(*args, **kwargs):
    """Driver-level guarded connect. Validates target database before delegating to real connect."""
    dsn = parse_dsn_from_connect_args(*args, **kwargs)
    validate_database_target(dsn, enforce_sandbox_only=True)
    return _real_psycopg2_connect(*args, **kwargs)


def install_psycopg2_driver_guard(
    allowed_databases: Optional[Set[str]] = None,
    allowed_hosts: Optional[Set[str]] = None,
    enforce_sandbox_only: bool = True,
):
    """Monkey-patches psycopg2.connect to intercept 100% of driver connection attempts."""
    global _guard_installed

    def _interceptor(*args, **kwargs):
        dsn = parse_dsn_from_connect_args(*args, **kwargs)
        validate_database_target(
            dsn,
            allowed_databases=allowed_databases,
            allowed_hosts=allowed_hosts,
            enforce_sandbox_only=enforce_sandbox_only,
        )
        return _real_psycopg2_connect(*args, **kwargs)

    psycopg2.connect = _interceptor
    _guard_installed = True


def uninstall_psycopg2_driver_guard():
    """Restores the original psycopg2.connect function."""
    global _guard_installed
    psycopg2.connect = _real_psycopg2_connect
    _guard_installed = False
