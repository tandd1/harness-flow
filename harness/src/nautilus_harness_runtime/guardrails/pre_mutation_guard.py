"""
nautilus_harness_runtime.guardrails.pre_mutation_guard

Enforces the 5-step Pre-Mutation Guard verification protocol defined in CONTEXT_MANIFEST_CONTRACT_V1.md:
  Step 1: Check CWD == manifest.worktree.path
  Step 2: Check Git Branch == manifest.worktree.branch
  Step 3: Check Git Ancestry: HEAD must be a descendant of base_sha
  Step 4: Check Target Path ∈ manifest.scope.allowed_paths AND ∉ manifest.scope.forbidden_paths
  Step 5: Check Active Lease is unexpired and generation matches
"""

import fnmatch
from pathlib import Path
from typing import Optional, Any

from nautilus_harness_runtime.context.context_resolver import ContextManifest
from nautilus_harness_runtime.worktree.worktree_adapter import WorktreeAdapter
from nautilus_harness_runtime.lease.lease_manager import LeaseManager
from nautilus_harness_runtime.errors import (
    WorktreeBoundaryViolationError,
    BranchBoundaryViolationError,
    HeadStateViolationError,
    OutOfScopeMutationError,
)


class PreMutationGuard:
    """
    Guard checking execution context and preventing unauthorized mutations.
    """

    def __init__(
        self,
        worktree_adapter: Optional[WorktreeAdapter] = None,
        lease_manager: Optional[LeaseManager] = None,
    ):
        self.worktree_adapter = worktree_adapter or WorktreeAdapter()
        self.lease_manager = lease_manager or LeaseManager()

    @staticmethod
    def _matches_pattern(rel_path: str, pattern: str) -> bool:
        """Check if rel_path matches a glob pattern, supporting standard /** wildcard."""
        rel_norm = rel_path.replace("\\", "/")
        pat_norm = pattern.replace("\\", "/")
        if fnmatch.fnmatch(rel_norm, pat_norm):
            return True
        if pat_norm.endswith("/**"):
            prefix = pat_norm[:-3]
            if rel_norm == prefix or rel_norm.startswith(prefix + "/"):
                return True
        elif pat_norm.endswith("/*"):
            prefix = pat_norm[:-2]
            if rel_norm == prefix or rel_norm.startswith(prefix + "/"):
                return True
        return False

    def _normalize_relative_path(self, target_path: Path, worktree_path: Path) -> str:
        """Normalize target path relative to worktree root."""
        tp = Path(target_path)
        wt = Path(worktree_path).resolve()
        if tp.is_absolute():
            try:
                rel = tp.resolve().relative_to(wt).as_posix()
            except ValueError:
                # Path is outside worktree
                return tp.as_posix()
        else:
            rel = tp.as_posix()
            if rel.startswith("./"):
                rel = rel[2:]
        return rel

    def check_mutation(
        self,
        manifest: ContextManifest,
        target_path: Path,
        current_cwd: Optional[Path] = None,
        current_branch: Optional[str] = None,
        current_head: Optional[str] = None,
        conn_or_lease_state: Any = None,
    ) -> bool:
        """
        Verify all 5 Pre-Mutation Guard steps for a target file modification.
        Raises specific fail-closed error if any step fails.
        """
        wt_path = Path(manifest.worktree_path).resolve()
        cwd = Path(current_cwd).resolve() if current_cwd else Path.cwd().resolve()

        # Step 1: CWD check
        if cwd != wt_path:
            raise WorktreeBoundaryViolationError(
                f"WORKTREE_BOUNDARY_VIOLATION: Execution directory '{cwd}' does not match dedicated worktree path '{wt_path}'.",
                code="WORKTREE_BOUNDARY_VIOLATION",
            )

        # Step 2: Branch check
        if current_branch is None:
            try:
                wt_info = self.worktree_adapter.inspect_worktree(wt_path)
                current_branch = wt_info["branch"]
                current_head = wt_info["head"]
            except Exception:
                current_branch = ""
                current_head = ""

        if current_branch != manifest.worktree_branch:
            raise BranchBoundaryViolationError(
                f"BRANCH_BOUNDARY_VIOLATION: Current git branch '{current_branch}' does not match assigned work branch '{manifest.worktree_branch}'.",
                code="BRANCH_BOUNDARY_VIOLATION",
            )

        # Step 3: Git Ancestry check
        # HEAD must be a descendant of base_sha
        base_sha = manifest.base_sha
        is_ancestor = self.worktree_adapter.verify_ancestry(wt_path, base_sha)
        if not is_ancestor:
            raise HeadStateViolationError(
                f"HEAD_STATE_VIOLATION: Current HEAD '{current_head}' is not a descendant of recorded base commit '{base_sha}'.",
                code="HEAD_STATE_VIOLATION",
            )

        # Step 4: Scope check
        rel_path = self._normalize_relative_path(target_path, wt_path)

        # Check if outside worktree root
        if Path(target_path).is_absolute():
            try:
                Path(target_path).resolve().relative_to(wt_path)
            except ValueError:
                raise OutOfScopeMutationError(
                    f"OUT_OF_SCOPE_MUTATION: Target path '{rel_path}' is outside dedicated worktree root.",
                    code="OUT_OF_SCOPE_MUTATION",
                )

        # Forbidden paths check (Highest precedence)
        for f_pat in manifest.forbidden_paths:
            if self._matches_pattern(rel_path, f_pat):
                raise OutOfScopeMutationError(
                    f"OUT_OF_SCOPE_MUTATION: Target path '{rel_path}' matches forbidden pattern '{f_pat}'.",
                    code="OUT_OF_SCOPE_MUTATION",
                )

        # Whitelist safe directories check
        safe_prefixes = ("reports/", "docs/governance/closeouts/")
        is_safe = rel_path.startswith(safe_prefixes) or rel_path in ("reports", "docs/governance/closeouts")

        if not is_safe:
            # Allowed paths check
            allowed = False
            for a_pat in manifest.allowed_paths:
                if self._matches_pattern(rel_path, a_pat):
                    allowed = True
                    break
            if not allowed:
                raise OutOfScopeMutationError(
                    f"OUT_OF_SCOPE_MUTATION: Target path '{rel_path}' is not within allowed_paths.",
                    code="OUT_OF_SCOPE_MUTATION",
                )

        # Step 5: Active Lease check
        lease_id = manifest.lease_id
        expected_gen = manifest.generation
        self.lease_manager.validate(conn_or_lease_state, lease_id, expected_gen)

        return True

    def check_command_execution(
        self,
        manifest: ContextManifest,
        current_cwd: Optional[Path] = None,
        current_branch: Optional[str] = None,
        conn_or_lease_state: Any = None,
    ) -> bool:
        """
        Verify Steps 1, 2, 3, and 5 before running a command in the worktree.
        """
        wt_path = Path(manifest.worktree_path).resolve()
        cwd = Path(current_cwd).resolve() if current_cwd else Path.cwd().resolve()

        if cwd != wt_path:
            raise WorktreeBoundaryViolationError(
                f"WORKTREE_BOUNDARY_VIOLATION: Command cwd '{cwd}' does not match dedicated worktree '{wt_path}'.",
                code="WORKTREE_BOUNDARY_VIOLATION",
            )

        if current_branch is None:
            try:
                wt_info = self.worktree_adapter.inspect_worktree(wt_path)
                current_branch = wt_info["branch"]
            except Exception:
                current_branch = ""

        if current_branch != manifest.worktree_branch:
            raise BranchBoundaryViolationError(
                f"BRANCH_BOUNDARY_VIOLATION: Command branch '{current_branch}' does not match assigned work branch '{manifest.worktree_branch}'.",
                code="BRANCH_BOUNDARY_VIOLATION",
            )

        is_ancestor = self.worktree_adapter.verify_ancestry(wt_path, manifest.base_sha)
        if not is_ancestor:
            raise HeadStateViolationError(
                f"HEAD_STATE_VIOLATION: Command execution blocked because HEAD is not a descendant of base_sha '{manifest.base_sha}'.",
                code="HEAD_STATE_VIOLATION",
            )

        self.lease_manager.validate(conn_or_lease_state, manifest.lease_id, manifest.generation)
        return True
