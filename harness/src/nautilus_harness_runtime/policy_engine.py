"""
platform/nautilus_harness_runtime/policy_engine.py
"""
import fnmatch
from pathlib import Path
from .errors import PolicyViolationError

class PolicyEngine:
    def __init__(self, allowed_paths: list[str], forbidden_paths: list[str], forbidden_actions: list[str], task_id: str = ""):
        self.allowed_paths = allowed_paths
        self.forbidden_paths = forbidden_paths
        self.forbidden_actions = forbidden_actions
        self.task_id = task_id

    @staticmethod
    def _matches_pattern(rel_path: str, pattern: str) -> bool:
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

    def validate_file_access(self, target_path: Path):
        rel_path = target_path.as_posix()
        if rel_path.startswith("./"):
            rel_path = rel_path[2:]
        
        # Check forbidden paths first (take precedence)
        for pattern in self.forbidden_paths:
            if self._matches_pattern(rel_path, pattern):
                raise PolicyViolationError(f"Access forbidden: File {rel_path} matches pattern {pattern}")

        # Check allowed paths
        allowed = False
        for pattern in self.allowed_paths:
            if self._matches_pattern(rel_path, pattern):
                allowed = True
                break
                
        if not allowed:
            # Check default system allowed folders to prevent blocking framework assets
            if not rel_path.startswith(("reports/", "docs/governance/closeouts/", "tests/fixtures/")):
                raise PolicyViolationError(f"Access policy violation: File {rel_path} is not within allowed paths")

    def validate_action(self, action_name: str):
        if action_name in self.forbidden_actions:
            raise PolicyViolationError(f"Action blocked by policy: {action_name}")

    def evaluate_mutation_intent(self, target_path: Path, action: str = "WRITE"):
        """Evaluate mutation intent returning GuardrailVerdict without raising an exception."""
        from nautilus_harness_runtime.guardrails import GuardrailVerdict
        rel_path = target_path.as_posix()
        if rel_path.startswith("./"):
            rel_path = rel_path[2:]

        # 1. Check forbidden actions
        if action in self.forbidden_actions:
            return GuardrailVerdict(
                allowed=False,
                reason_code="OUT_OF_SCOPE_MUTATION",
                message=f"Action '{action}' is in forbidden actions",
                target_path=rel_path,
                task_id=self.task_id,
            )

        # 2. Check forbidden paths first (take precedence)
        for pattern in self.forbidden_paths:
            if self._matches_pattern(rel_path, pattern):
                return GuardrailVerdict(
                    allowed=False,
                    reason_code="OUT_OF_SCOPE_MUTATION",
                    message=f"Access forbidden: File {rel_path} matches forbidden pattern {pattern}",
                    target_path=rel_path,
                    task_id=self.task_id,
                )

        # 3. Check safe directory whitelist
        if rel_path.startswith(("reports/", "docs/governance/closeouts/")) or rel_path in ("reports", "docs/governance/closeouts"):
            return GuardrailVerdict(
                allowed=True,
                reason_code="PERMITTED",
                message=f"File {rel_path} is within whitelisted paths",
                target_path=rel_path,
                task_id=self.task_id,
            )

        # 4. Check allowed paths
        for pattern in self.allowed_paths:
            if self._matches_pattern(rel_path, pattern):
                return GuardrailVerdict(
                    allowed=True,
                    reason_code="PERMITTED",
                    message=f"File {rel_path} matches allowed pattern {pattern}",
                    target_path=rel_path,
                    task_id=self.task_id,
                )

        return GuardrailVerdict(
            allowed=False,
            reason_code="OUT_OF_SCOPE_MUTATION",
            message=f"Access policy violation: File {rel_path} is not within allowed paths",
            target_path=rel_path,
            task_id=self.task_id,
        )

