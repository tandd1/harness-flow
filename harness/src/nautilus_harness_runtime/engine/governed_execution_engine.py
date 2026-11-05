"""
nautilus_harness_runtime.engine.governed_execution_engine

The Single Governed Execution Choke Point for Nautilus Harness OS (P0.3-E).
All authorized subprocess mutations and lifecycle commands must pass through this engine.
Ungoverned execution without a valid ExecutionContext/ContextManifest is strictly blocked.
"""

import os
import time
import hashlib
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Dict, Optional, Any

from nautilus_harness_runtime.errors import (
    PolicyViolationError,
)
from nautilus_harness_runtime.guardrails.pre_mutation_guard import PreMutationGuard
from nautilus_harness_runtime.secret_scanner import SecretScanner

FORBIDDEN_SHELL_PATTERNS = ["||", "&&", "|", ">", "<", ";", "|| true"]


@dataclass(frozen=True)
class GovernedExecutionReceipt:
    work_id: str
    task_id: str
    run_id: str
    worktree_id: str
    lease_id: str
    generation: int
    argv: List[str]
    cwd: str
    exit_code: int
    duration_seconds: float
    stdout_sha256: str
    stderr_sha256: str
    timestamp: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class GovernedExecutionResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    receipt: Optional[GovernedExecutionReceipt] = None


class GovernedExecutionEngine:
    """
    SINGLE GOVERNED EXECUTION CHOKE POINT.
    Ensures that no subprocess execution can occur without prior verification
    against the authoritative PreMutationGuard.
    """

    def __init__(
        self,
        root_dir: Optional[Path] = None,
        pre_mutation_guard: Optional[PreMutationGuard] = None,
        secret_scanner: Optional[SecretScanner] = None,
    ):
        self.root_dir = Path(root_dir).resolve() if root_dir else Path.cwd().resolve()
        self.guard = pre_mutation_guard or PreMutationGuard()
        self.secret_scanner = secret_scanner or SecretScanner()

    @staticmethod
    def validate_no_shell_operators(argv: List[str]) -> None:
        """Reject argv containing shell operators like || true, pipes, or redirection."""
        for arg in argv:
            if not isinstance(arg, str):
                continue
            for pattern in FORBIDDEN_SHELL_PATTERNS:
                if pattern in arg:
                    raise PolicyViolationError(
                        f"FORBIDDEN_SHELL_OPERATOR: Argument '{arg}' contains forbidden shell operator '{pattern}'.",
                        code="FORBIDDEN_SHELL_OPERATOR",
                    )

    def run(
        self,
        context: Any,
        argv: List[str],
        cwd: Optional[Path] = None,
        timeout_secs: int = 300,
        env: Optional[Dict[str, str]] = None,
        operation: str = "EXECUTE",
        target_path: Optional[Path] = None,
        conn_or_lease_state: Any = None,
    ) -> GovernedExecutionResult:
        """
        Execute a command under full governance.
        FAIL-CLOSED: If context is invalid or guard throws, subprocess is NEVER launched.
        """
        # 1. Enforce strict argv list type
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise PolicyViolationError("Command must be specified as an argv list array of strings.")

        self.validate_no_shell_operators(argv)

        # 2. Invariant 2: Ungoverned execution is blocked
        if context is None:
            raise PolicyViolationError(
                "UNGOVERNED_EXECUTION_BLOCKED: Subprocess invocation without an authoritative ExecutionContext / ContextManifest is strictly forbidden.",
                code="UNGOVERNED_EXECUTION_BLOCKED",
            )

        # Determine target working directory
        target_cwd = Path(cwd) if cwd else Path(getattr(context, "worktree_path", self.root_dir))
        if not target_cwd.is_absolute():
            base_dir = Path(getattr(context, "worktree_path", self.root_dir))
            target_cwd = (base_dir / target_cwd).resolve()
        else:
            target_cwd = target_cwd.resolve()

        # 3. PRE-MUTATION GUARD VERIFICATION (THE CHOKE POINT BARRIER)
        # If guard fails, an exception is raised immediately.
        # SUBPROCESS MUST NOT START.
        if target_path:
            self.guard.check_mutation(
                manifest=context,
                target_path=target_path,
                current_cwd=target_cwd,
                conn_or_lease_state=conn_or_lease_state,
            )
        else:
            self.guard.check_command_execution(
                manifest=context,
                current_cwd=target_cwd,
                conn_or_lease_state=conn_or_lease_state,
            )

        # 4. Safe environment preparation & secret redaction
        safe_env = os.environ.copy()
        if env:
            safe_env.update(env)

        for k, v in safe_env.items():
            if any(term in k.upper() for term in ["TOKEN", "PASSWORD", "SECRET", "KEY", "DSN", "URL"]):
                self.secret_scanner.register_secret(v)

        # 5. SUBPROCESS INVOCATION (ONLY REACHED IF GUARD GIVES "PASS")
        start_time = time.time()
        try:
            res = subprocess.run(
                argv,
                cwd=target_cwd,
                capture_output=True,
                text=True,
                timeout=timeout_secs,
                env=safe_env,
                shell=False,  # Strictly False: no shell strings
            )
            duration = time.time() - start_time
            stdout_clean = self.secret_scanner.redact(res.stdout or "")
            stderr_clean = self.secret_scanner.redact(res.stderr or "")
            exit_code = res.returncode
        except subprocess.TimeoutExpired as e:
            duration = time.time() - start_time
            stdout_raw = e.stdout.decode("utf-8", errors="ignore") if isinstance(e.stdout, bytes) else (e.stdout or "")
            stderr_raw = e.stderr.decode("utf-8", errors="ignore") if isinstance(e.stderr, bytes) else (e.stderr or "")
            stdout_clean = self.secret_scanner.redact(stdout_raw)
            stderr_clean = self.secret_scanner.redact(stderr_raw) + f"\n[TIMED_OUT]: Exceeded {timeout_secs}s timeout."
            exit_code = -1

        # 6. Generate authoritative execution receipt
        stdout_hash = hashlib.sha256(stdout_clean.encode("utf-8")).hexdigest()
        stderr_hash = hashlib.sha256(stderr_clean.encode("utf-8")).hexdigest()

        work_id = getattr(context, "work_id", "UNKNOWN_WORK")
        task_id = getattr(context, "task_id", "UNKNOWN_TASK")
        run_id = getattr(context, "run_id", getattr(context, "execution_id", "UNKNOWN_RUN"))
        worktree_id = getattr(context, "worktree_id", getattr(getattr(context, "worktree", {}), "worktree_id", "UNKNOWN_WT"))
        lease_id = getattr(context, "lease_id", "UNKNOWN_LEASE")
        generation = getattr(context, "generation", 1)

        receipt = GovernedExecutionReceipt(
            work_id=work_id,
            task_id=task_id,
            run_id=run_id,
            worktree_id=worktree_id,
            lease_id=lease_id,
            generation=generation,
            argv=argv,
            cwd=str(target_cwd),
            exit_code=exit_code,
            duration_seconds=duration,
            stdout_sha256=stdout_hash,
            stderr_sha256=stderr_hash,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )

        return GovernedExecutionResult(
            exit_code=exit_code,
            stdout=stdout_clean,
            stderr=stderr_clean,
            duration_seconds=duration,
            receipt=receipt,
        )
