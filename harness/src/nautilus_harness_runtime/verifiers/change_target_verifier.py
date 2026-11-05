from pathlib import Path
from typing import List
from nautilus_harness_runtime.git_service import matches_path_pattern
from nautilus_harness_runtime.models.change_assurance import GateFinding


class ChangeTargetVerifier:
    """Verifier enforcing allowed_paths and forbidden_paths scope locking (WP9A.1 / GAP-05)."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def verify(self, changed_files: List[str], allowed_paths: List[str], forbidden_paths: List[str]) -> GateFinding:
        scope_violations = []
        forbidden_violations = []

        for rel_file in changed_files:
            norm_file = rel_file.replace("\\", "/")

            # Check forbidden paths using boundary-aware matcher
            for f_pat in forbidden_paths:
                if matches_path_pattern(norm_file, f_pat):
                    forbidden_violations.append(rel_file)
                    break

            # Check allowed paths using boundary-aware matcher
            if allowed_paths:
                is_allowed = any(matches_path_pattern(norm_file, a_pat) for a_pat in allowed_paths)
                if not is_allowed:
                    scope_violations.append(rel_file)

        if forbidden_violations or scope_violations:
            return GateFinding(
                gate_id="CHANGE_TARGET_SCOPE",
                verdict="BLOCK",
                reason=f"Found {len(forbidden_violations)} forbidden path violation(s) and {len(scope_violations)} unallowed path violation(s)",
                details={
                    "forbidden_violations": forbidden_violations,
                    "scope_violations": scope_violations,
                },
            )

        return GateFinding(
            gate_id="CHANGE_TARGET_SCOPE",
            verdict="PASS",
            reason="All changed files satisfy change target path constraints",
        )
