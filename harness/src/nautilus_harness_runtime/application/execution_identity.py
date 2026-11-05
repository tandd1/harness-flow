"""
platform/nautilus_harness_runtime/application/execution_identity.py

Single Execution Identity Lock - Enforces invariant binding between task_id,
run_id, baseline commit, candidate commit, runtime source commit, and runtime binary hash.
"""

from dataclasses import dataclass
from pathlib import Path
import json
import re
import subprocess
from typing import Optional

from nautilus_harness_runtime.application.runtime_artifact import RuntimeArtifactResolver
from nautilus_harness_runtime.context.execution_context import ExecutionContext


@dataclass(frozen=True)
class ExecutionIdentity:
    task_id: str
    run_id: str
    approved_baseline_commit: str
    candidate_commit: str
    runtime_source_commit: str
    runtime_binary_sha256: str
    task_contract_sha256: Optional[str] = None
    command_manifest_sha256: Optional[str] = None
    build_candidate_sha256: Optional[str] = None
    staged_artifact_sha256: Optional[str] = None
    promoted_artifact_sha256: Optional[str] = None
    work_id: Optional[str] = None
    worktree_id: Optional[str] = None
    worktree_path: Optional[str] = None
    branch_name: Optional[str] = None
    lease_id: Optional[str] = None
    generation: Optional[int] = None
    manifest_sha256: Optional[str] = None

    @classmethod
    def from_context(
        cls,
        context: ExecutionContext,
        approved_baseline_commit: Optional[str] = None,
        candidate_commit: Optional[str] = None,
        runtime_source_commit: Optional[str] = None,
        runtime_binary_sha256: Optional[str] = None,
        task_contract_sha256: Optional[str] = None,
        command_manifest_sha256: Optional[str] = None,
    ) -> "ExecutionIdentity":
        """Create an ExecutionIdentity snapshot directly bound to an ExecutionContext."""
        artifact = None
        if not runtime_source_commit or not runtime_binary_sha256:
            try:
                artifact = RuntimeArtifactResolver.resolve()
            except Exception:
                artifact = None

        r_source = runtime_source_commit or (artifact.source_commit if artifact else "UNKNOWN_SOURCE")
        r_bin = runtime_binary_sha256 or (artifact.binary_sha256 if artifact else "UNKNOWN_BIN")
        baseline = approved_baseline_commit or context.base_sha
        candidate = candidate_commit or context.base_sha

        return cls(
            task_id=context.task_id,
            run_id=context.run_id,
            approved_baseline_commit=baseline,
            candidate_commit=candidate,
            runtime_source_commit=r_source,
            runtime_binary_sha256=r_bin,
            task_contract_sha256=task_contract_sha256,
            command_manifest_sha256=command_manifest_sha256,
            work_id=context.work_id,
            worktree_id=context.worktree_id,
            worktree_path=str(context.worktree_path),
            branch_name=context.branch_name,
            lease_id=context.lease_id,
            generation=context.generation,
            manifest_sha256=context.manifest_sha256,
        )

    @classmethod
    def lock(
        cls,
        root: Path,
        task_id: str,
        run_id: str,
        contract_path: Path,
        context: Optional[ExecutionContext] = None,
    ) -> "ExecutionIdentity":
        expected_contract = (
            root / "phase_packages" / task_id / "v1.0.0" / "task_contract.json"
        )

        if contract_path.resolve() != expected_contract.resolve():
            raise ValueError(f"TASK_CONTRACT_PATH_MISMATCH: {contract_path} vs {expected_contract}")

        contract = json.loads(contract_path.read_text(encoding="utf-8"))

        if contract.get("task_id") != task_id:
            raise ValueError(f"TASK_ID_BINDING_MISMATCH: contract has '{contract.get('task_id')}', expected '{task_id}'")

        if not re.fullmatch(r"run_\d{8}T\d{6}Z_[0-9a-f]{4}", run_id):
            raise ValueError(f"RUN_ID_INVALID: '{run_id}' does not match pattern run_YYYYMMDDTHHMMSSZ_xxxx")

        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        )
        from nautilus_harness_runtime.git_service import is_runtime_transient
        lines = [
            line.strip()
            for line in status.stdout.splitlines()
            if line.strip() and not is_runtime_transient(line[3:].strip())
        ]
        if lines:
            raise ValueError(f"DIRTY_SOURCE_TREE:{';'.join(lines)}")

        candidate = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

        # approved_execution_input_commit may be null (RESOLVE_AT_PREPARE):
        # in that case bind to the actual HEAD at execution time.
        baseline = contract["input_commits"].get("approved_execution_input_commit")
        if not baseline or baseline == "RESOLVE_AT_PREPARE":
            baseline = candidate
        elif not re.fullmatch(r"[0-9a-f]{40}", baseline):
            raise ValueError(f"BASELINE_COMMIT_INVALID: '{baseline}'")

        artifact = RuntimeArtifactResolver.resolve()

        # If context not explicitly passed, attempt resolution from manifest file if present
        ctx = context
        if ctx is None:
            manifest_candidate = root / "context_manifest.yaml"
            if manifest_candidate.exists():
                try:
                    from nautilus_harness_runtime.context.context_resolver import ContextResolver
                    resolver = ContextResolver()
                    manifest = resolver.resolve(manifest_candidate)
                    ctx = ExecutionContext.from_manifest(manifest, run_id=run_id)
                except Exception:
                    ctx = None

        return cls(
            task_id=task_id,
            run_id=run_id,
            approved_baseline_commit=baseline,
            candidate_commit=candidate,
            runtime_source_commit=artifact.source_commit,
            runtime_binary_sha256=artifact.binary_sha256,
            work_id=ctx.work_id if ctx else None,
            worktree_id=ctx.worktree_id if ctx else None,
            worktree_path=str(ctx.worktree_path) if ctx else None,
            branch_name=ctx.branch_name if ctx else None,
            lease_id=ctx.lease_id if ctx else None,
            generation=ctx.generation if ctx else None,
            manifest_sha256=ctx.manifest_sha256 if ctx else None,
        )
