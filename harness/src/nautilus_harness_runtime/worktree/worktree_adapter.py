"""
nautilus_harness_runtime.worktree.worktree_adapter

Thin control plane bridge to Git worktree commands and CloudHarness MCP substrate.
Enforces Invariant I2 (Dedicated Worktree Required) and Invariant I7 (No Implicit Context).
"""

import subprocess
import hashlib
from pathlib import Path
from typing import Dict, Any, List, Optional

from nautilus_harness_runtime.errors import (
    PolicyViolationError,
    HarnessRuntimeError,
    WorktreeBoundaryViolationError,
)


class WorktreeAdapter:
    """
    Adapter for creating, inspecting, verifying, and tearing down dedicated git worktrees.
    Integrates with Git CLI and records lineage metadata into harness.work_worktrees.
    """

    def __init__(self, repo_root: Optional[Path] = None):
        self.repo_root = Path(repo_root).resolve() if repo_root else Path.cwd().resolve()

    def _run_git(self, args: List[str], cwd: Optional[Path] = None, timeout: int = 30) -> subprocess.CompletedProcess:
        """Run git command safely with timeout and UTF-8 encoding."""
        target_cwd = cwd or self.repo_root
        return subprocess.run(
            ["git"] + args,
            cwd=str(target_cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def list_worktrees(self) -> List[Dict[str, Any]]:
        """
        List all git worktrees using git worktree list --porcelain.
        Returns parsed list of worktree descriptors.
        """
        res = self._run_git(["worktree", "list", "--porcelain"])
        if res.returncode != 0:
            raise HarnessRuntimeError(f"Failed to list worktrees: {res.stderr.strip()}", code="GIT_WORKTREE_ERROR")

        worktrees = []
        current: Dict[str, Any] = {}
        for line in res.stdout.splitlines():
            line = line.strip()
            if not line:
                if current:
                    worktrees.append(current)
                    current = {}
                continue
            if line.startswith("worktree "):
                current["path"] = str(Path(line[9:].strip()).resolve())
            elif line.startswith("HEAD "):
                current["head"] = line[5:].strip()
            elif line.startswith("branch "):
                current["branch"] = line[7:].replace("refs/heads/", "").strip()
            elif line == "bare":
                current["bare"] = True
            elif line == "detached":
                current["detached"] = True

        if current:
            worktrees.append(current)
        return worktrees

    def inspect_worktree(self, worktree_path: Path) -> Dict[str, Any]:
        """
        Inspects an existing worktree path for branch, head, and cleanliness.
        """
        wt_path = Path(worktree_path).resolve()
        if not wt_path.exists():
            raise WorktreeBoundaryViolationError(
                f"Worktree path does not exist on disk: {wt_path}",
                code="WORKTREE_NOT_FOUND",
            )

        # Check current branch
        res_br = self._run_git(["branch", "--show-current"], cwd=wt_path)
        current_branch = res_br.stdout.strip() if res_br.returncode == 0 else ""

        # Check HEAD
        res_head = self._run_git(["rev-parse", "HEAD"], cwd=wt_path)
        if res_head.returncode != 0:
            raise HarnessRuntimeError(f"Failed to inspect HEAD at {wt_path}: {res_head.stderr.strip()}")
        current_head = res_head.stdout.strip()

        # Check cleanliness
        res_status = self._run_git(["status", "--porcelain"], cwd=wt_path)
        is_clean = (res_status.returncode == 0 and len(res_status.stdout.strip()) == 0)

        return {
            "path": str(wt_path),
            "branch": current_branch,
            "head": current_head,
            "is_clean": is_clean,
        }

    def verify_ancestry(self, worktree_path: Path, base_sha: str) -> bool:
        """
        Verify that HEAD in worktree is a descendant of base_sha per Rule 1:
        git merge-base --is-ancestor <base_sha> HEAD
        """
        res = self._run_git(["merge-base", "--is-ancestor", base_sha, "HEAD"], cwd=worktree_path)
        return res.returncode == 0

    def allocate_worktree(
        self,
        work_id: str,
        branch_name: str,
        target_dir: Optional[Path] = None,
        base_sha: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Allocates a dedicated worktree for a work_id and branch.
        Never allows allocating the repository root as a dedicated worktree (Invariant I2).
        """
        if not target_dir:
            # Deterministic default worktree directory
            short_id = hashlib.sha256(work_id.encode("utf-8")).hexdigest()[:12]
            target_dir = self.repo_root.parent / f"nautilus-wt-{short_id}"

        target_path = Path(target_dir).resolve()

        if target_path == self.repo_root:
            raise PolicyViolationError(
                f"WORKTREE_ALLOCATION_CONFLICT: Target worktree cannot be repository root '{self.repo_root}' (Violates Invariant I2).",
                code="WORKTREE_CANNOT_BE_REPO_ROOT",
            )

        # Check if already registered in worktrees
        existing = [wt for wt in self.list_worktrees() if Path(wt["path"]) == target_path]
        if existing:
            wt_info = self.inspect_worktree(target_path)
            if wt_info["branch"] == branch_name:
                return {
                    "worktree_id": f"wt_{hashlib.sha256(str(target_path).encode('utf-8')).hexdigest()[:16]}",
                    "path": str(target_path),
                    "branch": branch_name,
                    "base_sha": base_sha or wt_info["head"],
                    "allocated": False,  # Reused existing
                }
            else:
                raise PolicyViolationError(
                    f"WORKTREE_ALLOCATION_CONFLICT: Worktree exists at '{target_path}' with branch '{wt_info['branch']}', expected '{branch_name}'.",
                    code="WORKTREE_BRANCH_CONFLICT",
                )

        # Base commit
        if not base_sha:
            res_root_head = self._run_git(["rev-parse", "HEAD"])
            if res_root_head.returncode != 0:
                raise HarnessRuntimeError("Cannot resolve base HEAD from repository root.")
            base_sha = res_root_head.stdout.strip()

        # Check if branch already exists
        check_br = self._run_git(["rev-parse", "--verify", f"refs/heads/{branch_name}"])
        if check_br.returncode == 0:
            # Branch already exists: add worktree pointing to it
            add_cmd = ["worktree", "add", str(target_path), branch_name]
        else:
            # New branch starting from base_sha
            add_cmd = ["worktree", "add", "-b", branch_name, str(target_path), base_sha]

        res_add = self._run_git(add_cmd)
        if res_add.returncode != 0:
            raise HarnessRuntimeError(
                f"git worktree add failed: {res_add.stderr.strip()}",
                code="WORKTREE_CREATION_FAILED",
            )

        # Re-inspect newly allocated worktree
        wt_info = self.inspect_worktree(target_path)

        worktree_id = f"wt_{hashlib.sha256(str(target_path).encode('utf-8')).hexdigest()[:16]}"
        return {
            "worktree_id": worktree_id,
            "path": str(target_path),
            "branch": wt_info["branch"],
            "base_sha": base_sha,
            "allocated": True,
        }

    def teardown_worktree(self, worktree_path: Path, force: bool = False) -> bool:
        """
        Removes a git worktree safely.
        """
        wt_path = Path(worktree_path).resolve()
        cmd = ["worktree", "remove", str(wt_path)]
        if force:
            cmd.append("--force")

        res = self._run_git(cmd)
        if res.returncode != 0:
            raise HarnessRuntimeError(
                f"Failed to remove worktree at '{wt_path}': {res.stderr.strip()}",
                code="WORKTREE_REMOVAL_FAILED",
            )
        return True
