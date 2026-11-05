"""
nautilus_harness_runtime.context.execution_context

Authoritative Execution Context data model for P0.3-E.
Carries full provenance: work identity, dedicated worktree, active lease, generation,
base commit, and manifest cryptographic integrity.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Tuple, Optional

from nautilus_harness_runtime.context.context_resolver import ContextManifest


@dataclass(frozen=True)
class ExecutionContext:
    work_id: str
    project_id: str
    phase_id: str
    task_id: str
    run_id: str
    worktree_id: str
    worktree_path: Path
    branch_name: str
    base_sha: str
    agent_id: str
    lease_id: str
    generation: int
    manifest_sha256: str
    scope_allowed_paths: Tuple[str, ...]
    scope_forbidden_paths: Tuple[str, ...]

    @property
    def allowed_paths(self) -> list:
        return list(self.scope_allowed_paths)

    @property
    def forbidden_paths(self) -> list:
        return list(self.scope_forbidden_paths)

    @property
    def worktree_branch(self) -> str:
        return self.branch_name

    @classmethod
    def from_manifest(cls, manifest: ContextManifest, run_id: Optional[str] = None) -> "ExecutionContext":
        """Construct an ExecutionContext directly from a validated ContextManifest."""
        r_id = run_id or manifest.execution_id
        wt_path = Path(manifest.worktree_path).resolve()
        return cls(
            work_id=manifest.work_id,
            project_id=manifest.project_id,
            phase_id=manifest.phase_id,
            task_id=manifest.task_id,
            run_id=r_id,
            worktree_id=manifest.worktree["worktree_id"],
            worktree_path=wt_path,
            branch_name=manifest.worktree_branch,
            base_sha=manifest.base_sha,
            agent_id=manifest.lease.get("agent_id", "default_agent"),
            lease_id=manifest.lease_id,
            generation=manifest.generation,
            manifest_sha256=manifest.integrity.get("manifest_sha256", ""),
            scope_allowed_paths=tuple(manifest.allowed_paths),
            scope_forbidden_paths=tuple(manifest.forbidden_paths),
        )
