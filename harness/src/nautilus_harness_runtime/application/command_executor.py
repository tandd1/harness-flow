"""
platform/nautilus_harness_runtime/application/command_executor.py
"""
import os
import json
import hashlib
from pathlib import Path
from typing import Optional, Tuple, Dict, Any

from nautilus_harness_runtime.infrastructure.python_runtime_resolver import PythonRuntimeResolver, ResolvedPython
from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.engine.governed_execution_engine import GovernedExecutionEngine

FORBIDDEN_SHELL_PATTERNS = ["||", "&&", "|", ">", "<", ";", "|| true"]

class CommandExecutor:
    def __init__(
        self,
        root_dir: Path,
        resolver: PythonRuntimeResolver,
        secret_scanner=None,
        engine: Optional[GovernedExecutionEngine] = None,
        context: Optional[Any] = None,
    ):
        self.root_dir = root_dir
        self.resolver = resolver
        self.secret_scanner = secret_scanner
        self.engine = engine or GovernedExecutionEngine(
            root_dir=self.root_dir,
            secret_scanner=self.secret_scanner,
        )
        self.context = context

    def _resolve_context(self) -> Optional[Any]:
        if self.context is not None:
            return self.context
        candidates = [self.root_dir / "context_manifest.yaml"]
        active_lease_file = self.root_dir / "reports" / "active_lease.json"
        if active_lease_file.is_file():
            try:
                import json
                lease_data = json.loads(active_lease_file.read_text(encoding="utf-8"))
                task_id = lease_data.get("task_id")
                run_id = lease_data.get("run_id")
                if task_id and run_id:
                    candidates.append(self.root_dir / "reports" / task_id / run_id / "context_manifest.yaml")
            except Exception:
                pass

        for manifest_candidate in candidates:
            if manifest_candidate.exists():
                try:
                    from nautilus_harness_runtime.context.context_resolver import ContextResolver
                    from nautilus_harness_runtime.context.execution_context import ExecutionContext
                    manifest = ContextResolver().resolve(manifest_candidate)
                    self.context = ExecutionContext.from_manifest(manifest)
                    return self.context
                except Exception:
                    pass
        return None

    def validate_no_shell_operators(self, argv: list) -> None:
        """AC-WF-015: Reject argv containing shell operators like || true, pipes, or redirection."""
        for arg in argv:
            if not isinstance(arg, str):
                continue
            for pattern in FORBIDDEN_SHELL_PATTERNS:
                if pattern in arg:
                    raise PolicyViolationError(
                        f"FORBIDDEN_SHELL_OPERATOR: Argument '{arg}' contains forbidden shell operator '{pattern}'."
                    )

    def execute(
        self,
        cmd_cfg: dict,
        checkpoint_python_prefix: Optional[Tuple[str, ...]] = None,
        context: Optional[Any] = None,
    ) -> Tuple[int, str, str, ResolvedPython]:
        cmd_type = cmd_cfg.get("type") or cmd_cfg.get("runner")
        args = cmd_cfg.get("args", [])
        cwd = cmd_cfg.get("cwd", ".")
        timeout = cmd_cfg.get("timeout_seconds", 300)

        resolved_py = self.resolver.resolve()

        if checkpoint_python_prefix and tuple(checkpoint_python_prefix) != tuple(resolved_py.argv_prefix):
            from nautilus_harness_runtime.infrastructure.python_runtime_resolver import PythonResolverException
            raise PythonResolverException("PYTHON_RUNTIME_DRIFT: Resolved interpreter drifted from checkpoint.")

        if cmd_type in ("python_script", "PROJECT_PYTHON_SCRIPT"):
            script_path = cmd_cfg.get("script")
            if not script_path:
                raise ValueError("Missing 'script' path for python_script type.")
            argv = list(resolved_py.argv_prefix) + [script_path] + args
        elif cmd_type in ("python_module", "PROJECT_PYTHON_MODULE"):
            module_name = cmd_cfg.get("module")
            if not module_name:
                raise ValueError("Missing 'module' name for python_module type.")
            argv = list(resolved_py.argv_prefix) + ["-m", module_name] + args
        elif cmd_type in ("system", "SYSTEM", "PROJECT_PYTHON"):
            sys_cmd = cmd_cfg.get("command") or resolved_py.argv_prefix[0]
            argv = [sys_cmd] + args
        else:
            raise ValueError(f"COMMAND_TYPE_UNSUPPORTED: {cmd_type}")

        if not isinstance(argv, list):
            raise PolicyViolationError("Command must be specified as an argv list array.")

        self.validate_no_shell_operators(argv)

        safe_env = os.environ.copy()
        harness_src = str(self.root_dir / "harness" / "src")
        if (self.root_dir / "harness" / "src").exists():
            existing_pp = safe_env.get("PYTHONPATH", "")
            safe_env["PYTHONPATH"] = f"{harness_src}{os.pathsep}{existing_pp}" if existing_pp else harness_src

        if self.secret_scanner:
            for k, v in safe_env.items():
                if any(term in k.upper() for term in ["TOKEN", "PASSWORD", "SECRET", "KEY", "DSN", "URL"]):
                    self.secret_scanner.register_secret(v)

        target_cwd = Path(cwd) if cwd else self.root_dir
        if not target_cwd.is_absolute():
            target_cwd = self.root_dir / target_cwd

        # SINGLE CHOKE POINT DELEGATION:
        # All subprocess executions pass through GovernedExecutionEngine.
        ctx = context or self._resolve_context()
        exec_res = self.engine.run(
            context=ctx,
            argv=argv,
            cwd=target_cwd,
            timeout_secs=timeout,
            env=safe_env,
        )
        return exec_res.exit_code, exec_res.stdout, exec_res.stderr, resolved_py

    def create_command_receipt(
        self,
        command_id: str,
        argv: list,
        cwd: str,
        candidate_sha: str,
        task_id: str,
        run_id: str,
        exit_code: int,
        stdout: str,
        stderr: str,
        started_at: str,
        finished_at: str,
        duration_seconds: float = 0.0,
        timed_out: bool = False,
        artifact_manifest_sha256: Optional[str] = None,
        staged_binary_sha256: Optional[str] = None,
        failure_taxonomy_code: Optional[str] = None
    ) -> Dict[str, Any]:

        argv_bytes = json.dumps(argv).encode("utf-8")
        cwd_bytes = str(cwd).encode("utf-8")
        stdout_bytes = stdout.encode("utf-8")
        stderr_bytes = stderr.encode("utf-8")

        env_fp = {}
        for k, v in os.environ.items():
            if any(term in k.upper() for term in ["TOKEN", "PASSWORD", "SECRET", "KEY", "DSN", "URL", "DB"]):
                env_fp[k] = "[REDACTED]"
            else:
                env_fp[k] = v
        env_fp_bytes = json.dumps(env_fp, sort_keys=True).encode("utf-8")
        env_fp_sha = hashlib.sha256(env_fp_bytes).hexdigest()

        status = "PASS" if exit_code == 0 and not timed_out else "FAIL"

        return {
            "schema_version": 1,
            "command_id": command_id,
            "candidate_sha": candidate_sha,
            "task_id": task_id,
            "run_id": run_id,
            "executable": argv[0] if argv else "",
            "argv": argv,
            "argv_sha256": hashlib.sha256(argv_bytes).hexdigest(),
            "cwd": str(cwd),
            "cwd_sha256": hashlib.sha256(cwd_bytes).hexdigest(),
            "environment_fingerprint_sha256": env_fp_sha,
            "artifact_manifest_sha256": artifact_manifest_sha256 or "",
            "staged_binary_sha256": staged_binary_sha256 or "",
            "started_at": started_at,
            "finished_at": finished_at,
            "start_time": started_at,
            "end_time": finished_at,
            "duration_seconds": duration_seconds,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "stdout_sha256": hashlib.sha256(stdout_bytes).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr_bytes).hexdigest(),
            "failure_taxonomy_code": failure_taxonomy_code,
            "status": status,
            "result": status
        }
