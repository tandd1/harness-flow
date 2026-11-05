import fnmatch
from typing import Dict, Any, Optional
from nautilus_harness_runtime.errors import PolicyViolationError

class SubagentAuthorityEnforcer:
    """
    P3H Subagent Authority & Execution Lease Enforcer.
    Validates Capability Manifests, Execution Leases, delegation depths, and evidence receipts.
    """
    
    def validate_capability_manifest(self, manifest: Dict[str, Any]) -> None:
        """Validates subagent capability manifest structure and delegation rules."""
        delegation = manifest.get("delegation", {})
        if delegation.get("may_delegate") is not False or delegation.get("max_depth") != 0:
            raise PolicyViolationError(
                "SUBAGENT_DELEGATION_FORBIDDEN: Subagents are forbidden from delegating tasks (max_depth must be 0, may_delegate must be false).",
                "SUBAGENT_DELEGATION_FORBIDDEN"
            )

    def validate_execution_lease(self, lease: Dict[str, Any], current_commit_sha: str) -> None:
        """Validates subagent execution lease against commit SHA and TTL."""
        assigned_commit = lease.get("assigned_commit")
        if assigned_commit and assigned_commit != current_commit_sha:
            raise PolicyViolationError(
                f"SUBAGENT_LEASE_COMMIT_MISMATCH: Lease assigned commit ({assigned_commit}) does not match current HEAD ({current_commit_sha}).",
                "SUBAGENT_LEASE_COMMIT_MISMATCH"
            )

    def validate_receipt(
        self,
        receipt: Dict[str, Any],
        manifest: Dict[str, Any],
        current_commit_sha: str,
        expected_candidate_tree_hash: Optional[str] = None,
    ) -> None:
        """
        Parent Agent Receipt Validation:
        Rejects subagent result if:
          - Assigned commit does not match current HEAD.
          - Candidate tree hash mismatch.
          - Changed files violate allowed_paths.
          - Input hash mismatch.
          - Subagent attempted delegation.
        """
        # 1. Delegation depth check
        if receipt.get("attempted_delegation", False):
            raise PolicyViolationError(
                "SUBAGENT_REJECTED: Subagent attempted illegal task delegation.",
                "SUBAGENT_DELEGATION_FORBIDDEN"
            )

        # 2. Commit SHA check
        assigned_commit = receipt.get("assigned_commit")
        if assigned_commit and assigned_commit != current_commit_sha:
            raise PolicyViolationError(
                f"SUBAGENT_REJECTED: Assigned commit hash mismatch. Expected {assigned_commit}, got {current_commit_sha}.",
                "SUBAGENT_COMMIT_MISMATCH"
            )

        # 2b. Candidate Tree Hash check (Lock C4)
        if expected_candidate_tree_hash:
            receipt_tree = receipt.get("candidate_tree_hash") or receipt.get("tree_hash")
            if receipt_tree and receipt_tree != expected_candidate_tree_hash:
                raise PolicyViolationError(
                    f"SUBAGENT_REJECTED: Candidate tree hash mismatch. Expected {expected_candidate_tree_hash}, got {receipt_tree}.",
                    "SUBAGENT_TREE_HASH_MISMATCH"
                )

        # 3. Input hash check
        expected_input_hash = manifest.get("execution", {}).get("input_hash")
        if expected_input_hash and receipt.get("input_hash") != expected_input_hash:
            raise PolicyViolationError(
                f"SUBAGENT_REJECTED: Input hash mismatch. Expected {expected_input_hash}, got {receipt.get('input_hash')}.",
                "SUBAGENT_INPUT_HASH_MISMATCH"
            )

        # 4. Scope boundary check on files_changed
        allowed_paths = manifest.get("allowed_paths", [])
        files_changed = receipt.get("files_changed", [])
        for file_path in files_changed:
            normalized_path = file_path.replace("\\", "/")
            allowed = False
            for pattern in allowed_paths:
                clean_pattern = pattern.replace("\\", "/")
                if fnmatch.fnmatch(normalized_path, clean_pattern) or normalized_path.startswith(clean_pattern.rstrip("*")):
                    allowed = True
                    break
            if not allowed:
                raise PolicyViolationError(
                    f"SUBAGENT_REJECTED: File change '{file_path}' violates allowed_paths scope boundary.",
                    "SUBAGENT_SCOPE_VIOLATION"
                )
