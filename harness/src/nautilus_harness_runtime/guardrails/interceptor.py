"""
nautilus_harness_runtime.guardrails.interceptor

In-flight guardrail interceptor enforcing pre-execution boundaries and task contract mutation policies.
"""

from dataclasses import dataclass
from pathlib import Path
import json
import fnmatch
from typing import Optional, Any


@dataclass(frozen=True)
class GuardrailVerdict:
    allowed: bool
    reason_code: str
    message: str
    target_path: str
    task_id: str


class InFlightGuardrailInterceptor:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir.resolve()

    def _normalize_target_path(self, target_path: Path) -> str:
        """Normalize target path to a posix string relative to root_dir."""
        p = Path(target_path)
        if p.is_absolute():
            try:
                rel = p.resolve().relative_to(self.root_dir).as_posix()
            except ValueError:
                return p.as_posix()
        else:
            rel = p.as_posix()
            if rel.startswith("./"):
                rel = rel[2:]
        return rel

    @staticmethod
    def _matches_pattern(rel_path: str, pattern: str) -> bool:
        """Check if rel_path matches glob pattern."""
        if fnmatch.fnmatch(rel_path, pattern):
            return True
        if pattern.endswith("/**"):
            prefix = pattern[:-3]
            if rel_path == prefix or rel_path.startswith(prefix + "/"):
                return True
        elif pattern.endswith("/*"):
            prefix = pattern[:-2]
            if rel_path == prefix or rel_path.startswith(prefix + "/"):
                return True
        return False

    def load_task_contract(self, task_id: str) -> Optional[dict]:
        """Load task contract for task_id from package directory or reports directory."""
        candidate_dirs = [
            self.root_dir / "phase_packages" / task_id / "v1.0.0",
            self.root_dir / "phase_packages" / task_id,
            self.root_dir / "reports" / task_id,
        ]

        contract_path = None
        for cd in candidate_dirs:
            if not cd.exists():
                continue
            try:
                from nautilus_harness_runtime.application.prepare_service import resolve_task_contract_path
                contract_path = resolve_task_contract_path(cd)
                if contract_path and contract_path.is_file():
                    break
            except Exception:
                pass

            for candidate_name in ("task_contract.json", "task_contract.yaml", "task_contract.yml"):
                p = cd / candidate_name
                if p.is_file():
                    contract_path = p
                    break
            if contract_path:
                break

        if not contract_path or not contract_path.is_file():
            return None

        try:
            if contract_path.suffix == ".json":
                with open(contract_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            else:
                import yaml
                with open(contract_path, "r", encoding="utf-8") as f:
                    return yaml.safe_load(f)
        except Exception:
            return None

    def intercept_file_operation(self, task_id: str, target_path: Path, operation: str = "WRITE") -> GuardrailVerdict:
        """Evaluate whether a file mutation operation is permitted under task contract guardrails."""
        rel_path = self._normalize_target_path(target_path)

        # Check if absolute path is outside repository root
        if Path(target_path).is_absolute():
            try:
                Path(target_path).resolve().relative_to(self.root_dir)
            except ValueError:
                return GuardrailVerdict(
                    allowed=False,
                    reason_code="OUT_OF_SCOPE_MUTATION",
                    message=f"Target path '{rel_path}' is outside repository root.",
                    target_path=rel_path,
                    task_id=task_id,
                )

        contract = self.load_task_contract(task_id)
        if contract is None:
            return GuardrailVerdict(
                allowed=False,
                reason_code="OUT_OF_SCOPE_MUTATION",
                message=f"Task contract not found for task '{task_id}'.",
                target_path=rel_path,
                task_id=task_id,
            )

        forbidden_actions = contract.get("forbidden_actions", [])
        forbidden_paths = contract.get("forbidden_paths", [])
        allowed_paths = contract.get("allowed_paths", [])

        # 1. Check forbidden actions
        if operation in forbidden_actions:
            return GuardrailVerdict(
                allowed=False,
                reason_code="OUT_OF_SCOPE_MUTATION",
                message=f"Operation '{operation}' is explicitly forbidden in task contract.",
                target_path=rel_path,
                task_id=task_id,
            )

        # 2. Check forbidden paths (highest precedence)
        for f_pat in forbidden_paths:
            if self._matches_pattern(rel_path, f_pat):
                return GuardrailVerdict(
                    allowed=False,
                    reason_code="OUT_OF_SCOPE_MUTATION",
                    message=f"Target path '{rel_path}' matches forbidden path pattern '{f_pat}'.",
                    target_path=rel_path,
                    task_id=task_id,
                )

        # 3. Check safe directories whitelist
        safe_prefixes = ("reports/", "docs/governance/closeouts/")
        if rel_path.startswith(safe_prefixes) or rel_path in ("reports", "docs/governance/closeouts"):
            return GuardrailVerdict(
                allowed=True,
                reason_code="PERMITTED",
                message=f"Target path '{rel_path}' is in safe whitelisted directory.",
                target_path=rel_path,
                task_id=task_id,
            )

        # 4. Check allowed paths
        for a_pat in allowed_paths:
            if self._matches_pattern(rel_path, a_pat):
                return GuardrailVerdict(
                    allowed=True,
                    reason_code="PERMITTED",
                    message=f"Target path '{rel_path}' matches allowed path pattern '{a_pat}'.",
                    target_path=rel_path,
                    task_id=task_id,
                )

        # Default reject if not in allowed paths
        return GuardrailVerdict(
            allowed=False,
            reason_code="OUT_OF_SCOPE_MUTATION",
            message=f"Target path '{rel_path}' is not within allowed paths.",
            target_path=rel_path,
            task_id=task_id,
        )

    def intercept_with_manifest(
        self,
        manifest: Any,
        target_path: Path,
        operation: str = "WRITE",
        current_cwd: Optional[Path] = None,
        conn_or_lease_state: Any = None,
        pre_mutation_guard: Optional[Any] = None,
    ) -> GuardrailVerdict:
        """
        Evaluate mutation using full 5-step PreMutationGuard protocol bound to context manifest.
        """
        from nautilus_harness_runtime.guardrails.pre_mutation_guard import PreMutationGuard
        from nautilus_harness_runtime.errors import HarnessRuntimeError

        guard = pre_mutation_guard or PreMutationGuard()
        rel_path = self._normalize_target_path(target_path)
        try:
            guard.check_mutation(
                manifest=manifest,
                target_path=target_path,
                current_cwd=current_cwd,
                conn_or_lease_state=conn_or_lease_state,
            )
            return GuardrailVerdict(
                allowed=True,
                reason_code="PERMITTED",
                message=f"Target path '{rel_path}' permitted under PreMutationGuard.",
                target_path=rel_path,
                task_id=manifest.task_id,
            )
        except HarnessRuntimeError as e:
            return GuardrailVerdict(
                allowed=False,
                reason_code=e.code,
                message=e.message,
                target_path=rel_path,
                task_id=manifest.task_id,
            )
