"""
harness/src/nautilus_harness_runtime/engine/supervisor_execution_engine.py

Signed Supervisor Subprocess Execution Engine for Harness vNext (WP5-WP6).
Enforces harness-cli as the sole command contract entrypoint, supervises worker
subprocess execution, and delegates output evidence recording to the supervisor plane.
"""

from __future__ import annotations

import hmac
import hashlib
import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set

if TYPE_CHECKING:
    from nautilus_harness_runtime.engine.evidence_output_recorder import (
        CommandExecutionReceipt,
        SupervisorEvidenceRecorder,
    )

from nautilus_harness_runtime.parsers.command_manifest_parser import (
    CommandDefinition,
)


class SupervisorExecutionError(RuntimeError):
    """Raised when subprocess execution fails or security boundaries are violated."""
    pass


# Strict environment allowlist permitted for stage worker subprocesses
WORKER_ENV_ALLOWLIST: Set[str] = {
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOME",
    "LANG",
    "LC_ALL",
    "PYTHONPATH",
    "PYTHONIOENCODING",
    "PYTHONUNBUFFERED",
    "PYTHONHASHSEED",
    "COMSPEC",
    "TERM",
    "TZ",
}


@dataclass(frozen=True)
class SignedExecutionToken:
    task_id: str
    run_id: str
    stage_id: str
    command_id: str
    signer_key_id: str
    token_signature: str

    @classmethod
    def create(cls, task_id: str, run_id: str, stage_id: str, command_id: str, secret_key: str, key_id: str = "key-gov-primary") -> "SignedExecutionToken":
        if not secret_key or not secret_key.strip():
            raise ValueError("SECRET_KEY_REQUIRED: Secret key for token signing cannot be empty")
        payload = f"{task_id}:{run_id}:{stage_id}:{command_id}:{key_id}".encode("utf-8")
        sig = hmac.new(secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        return cls(
            task_id=task_id,
            run_id=run_id,
            stage_id=stage_id,
            command_id=command_id,
            signer_key_id=key_id,
            token_signature=sig,
        )

    def verify(self, secret_key: str) -> bool:
        if not secret_key or not secret_key.strip():
            return False
        expected = self.create(
            task_id=self.task_id,
            run_id=self.run_id,
            stage_id=self.stage_id,
            command_id=self.command_id,
            secret_key=secret_key,
            key_id=self.signer_key_id,
        )
        return hmac.compare_digest(self.token_signature, expected.token_signature)


@dataclass(frozen=True)
class SupervisorExecutionResult:
    stage_id: str
    command_id: str
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    is_success: bool
    receipt: Optional[CommandExecutionReceipt] = None


def sanitize_worker_environment(source_env: Dict[str, str], env_override: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Construct worker subprocess environment strictly from WORKER_ENV_ALLOWLIST.

    Any unlisted variable (including all DB credentials, tokens, or parent secrets) is excluded.
    """
    clean_env: Dict[str, str] = {}

    # 1. Filter parent environment strictly by allowlist
    for k, v in source_env.items():
        if k.upper() in WORKER_ENV_ALLOWLIST:
            clean_env[k] = v

    # 2. Filter env_override strictly by allowlist
    if env_override:
        for k, v in env_override.items():
            if k.upper() in WORKER_ENV_ALLOWLIST:
                clean_env[k] = v

    return clean_env


class SupervisorExecutionEngine:
    def __init__(
        self,
        secret_key: str,
        recorder: Optional[SupervisorEvidenceRecorder] = None,
    ):
        if not secret_key or not secret_key.strip():
            raise SupervisorExecutionError("SECRET_KEY_REQUIRED: SupervisorExecutionEngine requires an explicit secret key from key provider")
        self.secret_key = secret_key
        self.recorder = recorder

    def verify_entrypoint_boundary(self, argv: List[str]) -> bool:
        """Enforce exact harness-cli entrypoint contract. Substring matching is forbidden."""
        if not argv or not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            return False

        prog = os.path.basename(argv[0]).lower()

        # 1. Direct CLI binary invocation
        if prog in ("harness-cli", "harness-cli.exe", "nautilus-harness-runtime.exe"):
            return True

        # 2. Python module invocation: ["python", "-m", "harness_cli"] or ["python", "-m", "nautilus_harness_runtime.cli"]
        if prog in ("python", "python.exe", "python3", "python3.exe") and len(argv) >= 3:
            if argv[1] == "-m" and argv[2] in ("harness_cli", "nautilus_harness_runtime.cli"):
                return True

        return False

    def execute_subprocess(
        self,
        command_def: CommandDefinition,
        token: SignedExecutionToken,
        task_id: str,
        run_id: str,
        stage_id: str,
        workspace_root: str,
        env_override: Optional[Dict[str, str]] = None,
    ) -> SupervisorExecutionResult:
        """Supervise stage command execution in isolated subprocess with strict boundary checks."""

        # 1. Enforce canonical entrypoint boundary directly in execution path
        if not self.verify_entrypoint_boundary(command_def.argv):
            raise SupervisorExecutionError(f"ENTRYPOINT_VIOLATION: Command '{command_def.command_id}' argv {command_def.argv} is not a valid harness-cli entrypoint")

        # 2. Cryptographic signature check
        if not token.verify(self.secret_key):
            raise SupervisorExecutionError(f"INVALID_TOKEN_SIGNATURE: Signature check failed for command '{command_def.command_id}'")

        # 3. Complete 4-field scope binding check
        if (token.task_id != task_id or token.run_id != run_id or token.stage_id != stage_id or token.command_id != command_def.command_id):
            raise SupervisorExecutionError(
                f"TOKEN_SCOPE_MISMATCH: Token scope ({token.task_id}, {token.run_id}, {token.stage_id}, {token.command_id}) "
                f"does not match current execution context ({task_id}, {run_id}, {stage_id}, {command_def.command_id})"
            )

        # 4. Strict workspace path containment check
        base_ws = Path(workspace_root).resolve()
        target_cwd = (base_ws / command_def.cwd).resolve()
        try:
            target_cwd.relative_to(base_ws)
        except ValueError:
            raise SupervisorExecutionError(f"WORKSPACE_ESCAPE_VIOLATION: Resolved cwd '{target_cwd}' escapes workspace_root '{base_ws}'")

        if not target_cwd.exists():
            target_cwd.mkdir(parents=True, exist_ok=True)

        # 5. Worker Environment Allowlist Enforcement: Build environment strictly from allowlist
        worker_env = sanitize_worker_environment(dict(os.environ), env_override)

        # Inject supervisor-signed metadata
        worker_env["HARNESS_EXECUTION_ROLE"] = "WORKER_SUBPROCESS"
        worker_env["HARNESS_SIGNED_TOKEN"] = token.token_signature
        worker_env["HARNESS_TASK_ID"] = task_id
        worker_env["HARNESS_RUN_ID"] = run_id
        worker_env["HARNESS_STAGE_ID"] = stage_id
        worker_env["HARNESS_COMMAND_ID"] = command_def.command_id

        start_time = time.monotonic()
        try:
            proc = subprocess.run(
                command_def.argv,
                cwd=str(target_cwd),
                env=worker_env,
                capture_output=True,
                text=True,
                timeout=command_def.timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            duration = time.monotonic() - start_time
            stdout = self._normalize_process_output(exc.stdout)
            captured_stderr = self._normalize_process_output(exc.stderr)
            timeout_error = (
                f"TIMED_OUT: Process timed out after "
                f"{command_def.timeout_seconds} seconds"
            )
            stderr = (
                f"{captured_stderr}\n{timeout_error}"
                if captured_stderr
                else timeout_error
            )
            rounded_duration = round(duration, 4)
            receipt = self._record_execution_receipt(
                task_id=task_id,
                run_id=run_id,
                stage_id=stage_id,
                command_id=command_def.command_id,
                exit_code=124,
                stdout=stdout,
                stderr=stderr,
                duration_seconds=rounded_duration,
            )
            return SupervisorExecutionResult(
                stage_id=stage_id,
                command_id=command_def.command_id,
                exit_code=124,
                stdout=stdout,
                stderr=stderr,
                duration_seconds=rounded_duration,
                is_success=False,
                receipt=receipt,
            )
        except Exception as e:
            raise SupervisorExecutionError(f"SUBPROCESS_EXECUTION_FAILED: {e}") from e

        duration = time.monotonic() - start_time
        stdout = self._normalize_process_output(proc.stdout)
        stderr = self._normalize_process_output(proc.stderr)
        rounded_duration = round(duration, 4)
        receipt = self._record_execution_receipt(
            task_id=task_id,
            run_id=run_id,
            stage_id=stage_id,
            command_id=command_def.command_id,
            exit_code=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=rounded_duration,
        )
        return SupervisorExecutionResult(
            stage_id=stage_id,
            command_id=command_def.command_id,
            exit_code=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=rounded_duration,
            is_success=(proc.returncode == 0),
            receipt=receipt,
        )

    def _record_execution_receipt(
        self,
        *,
        task_id: str,
        run_id: str,
        stage_id: str,
        command_id: str,
        exit_code: int,
        stdout: str,
        stderr: str,
        duration_seconds: float,
    ) -> Optional[CommandExecutionReceipt]:
        if self.recorder is None:
            return None
        return self.recorder.record_command_execution(
            task_id=task_id,
            run_id=run_id,
            stage_id=stage_id,
            command_id=command_id,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=duration_seconds,
            execution_role="SUPERVISOR",
        )

    @staticmethod
    def _normalize_process_output(output: Any) -> str:
        if output is None:
            return ""
        if isinstance(output, bytes):
            return output.decode("utf-8", errors="replace")
        if isinstance(output, str):
            return output
        return str(output)


def assert_worker_cannot_mutate_lifecycle_db(env: Dict[str, str]) -> None:
    """Verify that worker subprocess environment has no DB credentials."""
    forbidden = ["HARNESS_RUNTIME_DB_URL", "POSTGRES_TEST_DSN", "POSTGRES_PASSWORD", "PGPASSWORD", "PGPASSFILE", "PGSERVICEFILE", "DATABASE_URL", "DB_URL"]
    if env.get("HARNESS_EXECUTION_ROLE") == "WORKER_SUBPROCESS":
        found = [k for k in forbidden if k in env]
        if found:
            raise SupervisorExecutionError(f"SECURITY_VIOLATION: Subprocess worker environment contains forbidden DB credentials: {found}")
