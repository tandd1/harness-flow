"""
harness/src/nautilus_harness_runtime/security_guard.py

Pre-execution command guard rejecting shell commands containing secrets, passwords, or raw connection strings.
Expanded case-insensitive regex patterns block postgres/postgresql URIs, PGPASSWORD, HARNESS_DB_URL, MIGRATION_DB_URL, DATABASE_URL, password=, passwd=, pwd=, token=, secret=.
"""

import re

FORBIDDEN_COMMAND_PATTERNS = [
    re.compile(r'(?i)postgres(?:ql)?://[^:\s]+:[^@\s]+@'),
    re.compile(r'(?i)(?:PGPASSWORD|HARNESS_DB_URL|MIGRATION_DB_URL|DATABASE_URL)\s*='),
    re.compile(r'(?i)(?:password|passwd|pwd|token|secret)\s*='),
    re.compile(r'\$env:(?:MIGRATION_DB_URL|HARNESS_DB_URL|POSTGRES_PASSWORD)\s*='),
    re.compile(r'(?i)--sql|--query|--connection-string')
]

class SecurityGuardViolationError(Exception):
    pass

def assert_command_safe(command_line: str) -> None:
    if not command_line:
        return
    for pattern in FORBIDDEN_COMMAND_PATTERNS:
        if pattern.search(command_line):
            raise SecurityGuardViolationError(
                f"SECURITY_GUARD_BLOCKED: Command contains forbidden raw secret, URI, or SQL parameter: '{command_line[:40]}...'"
            )
