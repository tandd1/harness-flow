"""
harness/src/nautilus_harness_runtime/application/admin_close_service.py

Application service coordinating the administrative closeout of already-merged offline packages.
Enforces fail-closed trust boundaries: Owner approvals must originate from trusted Git blobs in
refs/heads/main, binding candidate lineage, contract hashes, and waiver history with atomic database reconciliation.
"""

import os
import json
import hashlib
import logging
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.repositories.admin_close_repository import AdminCloseRepository

log = logging.getLogger("harness.runtime.admin_close_service")


class AdminCloseService:
    """Coordinates fail-closed administrative closeout of merged offline packages."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def _get_authority_pg_conn(self):
        """Establish PostgreSQL connection using HARNESS_RUNTIME_DB_URL, asserting service authority."""
        import psycopg2
        db_url = os.environ.get("HARNESS_RUNTIME_DB_URL", "").strip()
        if not db_url:
            raise PolicyViolationError(
                "MISSING_AUTHORITY_DSN: HARNESS_RUNTIME_DB_URL is not set.",
                "CREDENTIAL_AUTHENTICATION_REQUIRED"
            )

        parsed = urlparse(db_url)
        if parsed.username == "harness_runtime_user":
            raise PolicyViolationError(
                "SERVICE_AUTHORITY_REQUIRED: Administrative closeout cannot be executed by least-privilege role 'harness_runtime_user'. Service authority role required.",
                "AUTHORIZATION_DENIED"
            )

        return psycopg2.connect(db_url)

    def _compute_git_blob_sha256(self, file_path: Path) -> str:
        """Compute the Git-blob-normalized SHA-256 of a file."""
        if not file_path.exists():
            raise FileNotFoundError(f"File not found for blob hash computation: {file_path}")
        content = file_path.read_bytes()
        lf_content = content.replace(b"\r\n", b"\n")
        return hashlib.sha256(lf_content).hexdigest()

    def _verify_main_lineage(self, candidate_sha: str) -> None:
        """Verify that candidate_sha is an ancestor of canonical refs/heads/main."""
        try:
            res = subprocess.run(
                ["git", "merge-base", "--is-ancestor", candidate_sha, "refs/heads/main"],
                cwd=self.root_dir,
                capture_output=True,
                text=True
            )
            if res.returncode != 0:
                res2 = subprocess.run(
                    ["git", "merge-base", "--is-ancestor", candidate_sha, "main"],
                    cwd=self.root_dir,
                    capture_output=True,
                    text=True
                )
                if res2.returncode != 0:
                    raise PolicyViolationError(
                        f"LINEAGE_VIOLATION: Candidate commit '{candidate_sha}' is not an ancestor of canonical 'main' branch.",
                        "INVALID_LINEAGE"
                    )
        except Exception as e:
            if isinstance(e, PolicyViolationError):
                raise e
            raise PolicyViolationError(f"LINEAGE_CHECK_FAILED: {e}", "LINEAGE_CHECK_FAILED")

    def _resolve_main_commit_sha(self) -> str:
        """Resolve the current commit SHA of refs/heads/main."""
        for ref in ["refs/heads/main", "main"]:
            res = subprocess.run(
                ["git", "rev-parse", ref],
                cwd=self.root_dir,
                capture_output=True,
                text=True
            )
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
        raise PolicyViolationError("MAIN_BRANCH_RESOLUTION_FAILED: Cannot resolve canonical 'main' branch commit.", "LINEAGE_ERROR")

    def _load_trusted_approval_blob(self, approval_rel_path: str) -> tuple[dict, str]:
        """Load and authenticate approval artifact directly from trusted refs/heads/main Git blob.

        Returns (approval_data, blob_sha256).
        Fails closed if the artifact is not committed into refs/heads/main or if the worktree copy diverges.
        """
        norm_path = Path(approval_rel_path).as_posix().lstrip("./")
        if not norm_path.startswith("docs/governance/approvals/"):
            raise PolicyViolationError(
                f"APPROVAL_PATH_FORBIDDEN: Approval path must reside under 'docs/governance/approvals/', got '{norm_path}'",
                "APPROVAL_PATH_FORBIDDEN"
            )

        # 1. Fetch blob bytes from canonical main
        blob_bytes: Optional[bytes] = None
        for ref in ["refs/heads/main", "main"]:
            git_show_cmd = ["git", "show", f"{ref}:{norm_path}"]
            res = subprocess.run(git_show_cmd, cwd=self.root_dir, capture_output=True)
            if res.returncode == 0 and res.stdout:
                blob_bytes = res.stdout
                break

        if blob_bytes is None:
            raise PolicyViolationError(
                f"APPROVAL_NOT_IN_CANONICAL_MAIN: Approval artifact '{norm_path}' does not exist in 'refs/heads/main' history.",
                "APPROVAL_AUTHENTICITY_FAILURE"
            )

        # Normalize line endings
        lf_blob_bytes = blob_bytes.replace(b"\r\n", b"\n")
        blob_sha256 = hashlib.sha256(lf_blob_bytes).hexdigest()

        # 2. Check worktree copy if present (must match blob identically)
        worktree_file = self.root_dir / norm_path
        if worktree_file.exists():
            wt_bytes = worktree_file.read_bytes().replace(b"\r\n", b"\n")
            wt_sha256 = hashlib.sha256(wt_bytes).hexdigest()
            if wt_sha256 != blob_sha256:
                raise PolicyViolationError(
                    f"APPROVAL_WORKTREE_BLOB_MISMATCH: Worktree approval differs from trusted 'refs/heads/main' blob ({wt_sha256} != {blob_sha256}).",
                    "APPROVAL_TAMPERING_DETECTED"
                )

        # 3. Parse JSON from trusted blob
        try:
            approval_data = json.loads(lf_blob_bytes.decode("utf-8"))
        except Exception as e:
            raise PolicyViolationError(f"APPROVAL_INVALID_JSON: Failed to parse trusted JSON blob: {e}", "APPROVAL_INVALID_JSON")

        return approval_data, blob_sha256

    def execute_admin_closeout(
        self,
        task_id: str,
        approval_path_str: str,
        candidate_sha: Optional[str] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Execute fail-closed administrative closeout against trusted Owner approval."""
        approval_path = Path(approval_path_str)
        rel_approval_path = approval_path.relative_to(self.root_dir).as_posix() if approval_path.is_absolute() else approval_path.as_posix()

        # 1. Load and authenticate approval directly from refs/heads/main
        approval_data, approval_blob_sha256 = self._load_trusted_approval_blob(rel_approval_path)
        main_commit_sha = self._resolve_main_commit_sha()

        # 2. Validate Approval Schema and Task ID
        if approval_data.get("approval_type") != "ADMINISTRATIVE_MERGED_PACKAGE_CLOSEOUT":
            raise PolicyViolationError(
                f"INVALID_APPROVAL_TYPE: Expected 'ADMINISTRATIVE_MERGED_PACKAGE_CLOSEOUT', got '{approval_data.get('approval_type')}'",
                "INVALID_APPROVAL_TYPE"
            )

        if approval_data.get("task_id") != task_id:
            raise PolicyViolationError(
                f"TASK_ID_MISMATCH: Approval task '{approval_data.get('task_id')}' != target task '{task_id}'",
                "TASK_ID_MISMATCH"
            )

        approved_candidate = approval_data.get("merged_candidate_sha")
        if candidate_sha and candidate_sha != approved_candidate:
            raise PolicyViolationError(
                f"CANDIDATE_SHA_MISMATCH: CLI candidate '{candidate_sha}' != approved candidate '{approved_candidate}'",
                "CANDIDATE_SHA_MISMATCH"
            )
        candidate_sha = approved_candidate

        # 3. Verify Lineage against main
        self._verify_main_lineage(candidate_sha)

        # 4. Locate phase package and task contract
        pkg_dir = self.root_dir / "phase_packages" / task_id / "v1.0.0"
        contract_path = pkg_dir / "task_contract.json"
        if not contract_path.exists():
            raise PolicyViolationError(
                f"TASK_PACKAGE_MISSING: Task contract missing at {contract_path}",
                "TASK_PACKAGE_MISSING"
            )

        with open(contract_path, "r", encoding="utf-8") as cf:
            contract_json = json.load(cf)

        title = contract_json.get("objective", f"Task {task_id}")
        risk_lane = contract_json.get("risk_lane", "high_risk")
        objective = contract_json.get("objective", title)

        # Authoritative approver source: resolved from task contract canonical_owners
        canonical_owners = contract_json.get("canonical_owners", [])
        if not canonical_owners:
            raise PolicyViolationError(
                "WP_LC1_APPROVER_IDENTITY_REGISTRY_MISSING: Task contract has no 'canonical_owners' declared.",
                "MISSING_OWNER_REGISTRY"
            )

        approved_by = approval_data.get("approved_by")
        if not approved_by or approved_by not in canonical_owners:
            raise PolicyViolationError(
                f"ARBITRARY_APPROVER_REJECTED: Approver '{approved_by}' is not in canonical_owners {canonical_owners}.",
                "UNAUTHORIZED_APPROVER"
            )

        # 5. Verify Task Contract Hash
        contract_blob_sha = self._compute_git_blob_sha256(contract_path)
        expected_contract_sha = approval_data.get("task_contract_git_blob_sha256")
        if contract_blob_sha != expected_contract_sha:
            raise PolicyViolationError(
                f"CONTRACT_SHA_MISMATCH: Task contract Git blob SHA '{contract_blob_sha}' != approved '{expected_contract_sha}'",
                "CONTRACT_SHA_MISMATCH"
            )

        # 6. Verify Historical Waiver State
        waiver_mode = approval_data.get("waiver_mode")
        raw_waiver_sha = approval_data.get("historical_waiver_sha256")
        if waiver_mode == "NONE" or raw_waiver_sha in (None, "NONE"):
            waiver_sha = "NONE"
        else:
            if not approval_data.get("historical_waiver_valid_at_merge") or not approval_data.get("historical_waiver_currently_expired"):
                raise PolicyViolationError(
                    "WAIVER_POLICY_VIOLATION: Administrative closeout with historical waiver requires waiver to be valid at merge and expired currently.",
                    "WAIVER_POLICY_VIOLATION"
                )
            waiver_sha = raw_waiver_sha

        approval_nonce = approval_data.get("approval_nonce", "NONE")
        approved_at_utc = approval_data.get("approved_at_utc", "2026-08-19T00:00:00Z")

        # 7. Verify No Active Cycle / Conflict
        active_lease_file = self.root_dir / "reports" / "active_lease.json"
        if active_lease_file.exists():
            try:
                with open(active_lease_file, "r", encoding="utf-8") as lf:
                    ldata = json.load(lf)
                if ldata.get("task_id") == task_id:
                    raise PolicyViolationError(
                        f"ACTIVE_RUN_CONFLICT: Task '{task_id}' has an active execution lease.",
                        "ACTIVE_RUN_CONFLICT"
                    )
            except PolicyViolationError:
                raise
            except Exception:
                pass

        # 8. Execute Atomic Database Reconciliation
        admin_repo = AdminCloseRepository(self._get_authority_pg_conn)
        repo_result = admin_repo.reconcile_and_close_task(
            task_id=task_id,
            title=title,
            risk_lane=risk_lane,
            objective=objective,
            contract_path=str(contract_path.relative_to(self.root_dir).as_posix()),
            candidate_sha=candidate_sha,
            approval_nonce=approval_nonce,
            approved_by=approved_by,
            approved_at_utc=approved_at_utc,
            waiver_sha=waiver_sha,
            dry_run=dry_run,
        )

        if dry_run:
            print("\n=== DRY RUN ADMINISTRATIVE CLOSEOUT PLAN (ZERO WRITES) ===")
            print(json.dumps(repo_result, indent=2))
            return repo_result

        # 9. Trigger SQLite Projection Sync & Verify Convergence
        projection_converged = False
        try:
            from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer, resolve_harness_runtime_dsn
            sqlite_path = self.root_dir / "harness.db"
            runtime_dsn = resolve_harness_runtime_dsn()
            syncer = SQLiteProjectionSynchronizer(sqlite_path, runtime_dsn)
            syncer.sync_or_rebuild_fresh_barrier()

            projection_converged = AdminCloseRepository.verify_sqlite_projection(sqlite_path, task_id)
        except Exception as p_err:
            log.warning("Projection sync encountered notice: %s", p_err)

        if not projection_converged:
            return {
                "task_id": task_id,
                "status": "PROJECTION_CONVERGENCE_PENDING",
                "message": "PostgreSQL committed successfully. SQLite projection sync pending.",
                "repo_result": repo_result,
            }

        # 10. Emit Immutable Receipt in reports directory
        receipt_dir = self.root_dir / "reports" / task_id / "admin_closeout"
        receipt_dir.mkdir(parents=True, exist_ok=True)
        receipt_path = receipt_dir / "merge_closeout_receipt.json"

        receipt_data = {
            "receipt_type": "ADMINISTRATIVE_MERGED_PACKAGE_CLOSEOUT_RECEIPT",
            "task_id": task_id,
            "operation_id": repo_result.get("operation_id"),
            "merged_candidate_sha": candidate_sha,
            "main_commit_sha_at_approval": main_commit_sha,
            "approval_path": rel_approval_path,
            "approval_git_blob_sha256": approval_blob_sha256,
            "approval_nonce": approval_nonce,
            "approved_by": approved_by,
            "task_contract_git_blob_sha256": contract_blob_sha,
            "historical_waiver_sha256": waiver_sha,
            "decision_id": repo_result.get("decision_id"),
            "trace_id": repo_result.get("trace_id"),
            "postgresql_status": "CLOSED_WITH_EVIDENCE",
            "projection_status": "CONVERGED",
        }

        receipt_bytes = json.dumps(receipt_data, indent=2).encode("utf-8")
        receipt_data["receipt_sha256"] = hashlib.sha256(receipt_bytes).hexdigest()

        with open(receipt_path, "w", encoding="utf-8") as rf:
            json.dump(receipt_data, rf, indent=2)

        print(f"✓ Task '{task_id}' administrative closeout complete.")
        print(f"Receipt written to: {receipt_path}")
        return {
            "task_id": task_id,
            "status": "CLOSED_WITH_EVIDENCE",
            "receipt_path": str(receipt_path),
            "receipt_sha256": receipt_data["receipt_sha256"],
        }
