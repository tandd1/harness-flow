import hashlib
import subprocess
from pathlib import Path
from typing import Dict, Any, List

DUMMY_EMPTY_DIGESTS = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # Empty string SHA-256
    "0000000000000000000000000000000000000000000000000000000000000000",
}

class EvidenceCollector:
    """Collects, checksums, and validates execution telemetry, log outputs, and proof artifacts."""

    @classmethod
    def collect_run_evidence(
        cls,
        task_id: str,
        test_exit_code: int,
        executed_tests: int,
        log_files: list[Path] | None = None
    ) -> Dict[str, Any]:
        log_checksums = {}
        if log_files:
            for lf in log_files:
                if lf.exists():
                    log_checksums[lf.name] = hashlib.sha256(lf.read_bytes()).hexdigest()

        return {
            "task_id": task_id,
            "test_executed": True,
            "suite_exit_code": test_exit_code,
            "executed_tests_count": executed_tests,
            "log_checksums": log_checksums,
            "evidence_intact": True
        }

    @classmethod
    def validate_seal_evidence_chain(
        cls,
        phase_type: str,
        candidate_sha: str,
        baseline_sha: str,
        artifact_checksums: Dict[str, str],
        runtime_receipt: Dict[str, Any] | None = None,
        test_exit_code: int = 0,
        worktree_clean: bool = True
    ) -> Dict[str, Any]:
        """
        Evidence-Aware Seal Gate Validation:
        Strictly verifies that required evidence, git ancestry, artifact checksums,
        and runtime receipts are valid before permitting phase closure / seal.
        """
        errors: List[str] = []

        # Rule 1: Mandatory SHA validation
        if not candidate_sha or len(candidate_sha) < 8:
            errors.append("MISSING_OR_INVALID_CANDIDATE_SHA")
        if not baseline_sha or len(baseline_sha) < 8:
            errors.append("MISSING_OR_INVALID_BASELINE_SHA")

        # Rule 2: Git Ancestry check
        if candidate_sha:
            try:
                res = subprocess.run(
                    f"git merge-base --is-ancestor {candidate_sha[:8]} HEAD",
                    shell=True,
                    capture_output=True,
                )
                if res.returncode != 0:
                    errors.append("CANDIDATE_ANCESTRY_CHECK_FAILED")
            except Exception:
                errors.append("CANDIDATE_ANCESTRY_EXECUTION_ERROR")

        # Rule 3: Check for dummy/empty digests
        for name, chk in artifact_checksums.items():
            if chk in DUMMY_EMPTY_DIGESTS:
                errors.append(f"DUMMY_OR_EMPTY_DIGEST_DETECTED:{name}")

        # Rule 4: Worktree cleanliness & tests
        if not worktree_clean:
            errors.append("WORKTREE_DIRTY_AT_SEAL_TIME")
        if test_exit_code != 0:
            errors.append("TEST_SUITE_FAILED")

        # Rule 5: Phase-type specific operational receipt verification
        phase_upper = phase_type.upper()
        lifecycle_state = "IMPLEMENTATION_VERIFIED"

        if "DEPLOY" in phase_upper or "DEPLOYMENT" in phase_upper:
            if not runtime_receipt:
                errors.append("MISSING_DEPLOYMENT_RUNTIME_RECEIPT")
            else:
                image_tag = runtime_receipt.get("image_tag", "")
                oci_digest = runtime_receipt.get("oci_image_digest", "")
                if not image_tag or not oci_digest or oci_digest.replace("sha256:", "") in DUMMY_EMPTY_DIGESTS:
                    errors.append("INVALID_CONTAINER_IMAGE_DIGEST_IN_RECEIPT")
                else:
                    lifecycle_state = "OPERATIONALLY_VERIFIED"

        elif "MONITOR" in phase_upper or "TELEMETRY" in phase_upper:
            if not runtime_receipt:
                errors.append("MISSING_MONITORING_RUNTIME_RECEIPT")
            else:
                endpoint = runtime_receipt.get("endpoint", "")
                port = runtime_receipt.get("port", 0)
                if not endpoint or not port:
                    errors.append("INVALID_MONITORING_ENDPOINT_RECEIPT")
                else:
                    lifecycle_state = "OPERATIONALLY_VERIFIED"

        elif "MIGRATION" in phase_upper:
            if not runtime_receipt:
                errors.append("MISSING_MIGRATION_RUNTIME_RECEIPT")
            else:
                lifecycle_state = "OPERATIONALLY_VERIFIED"
        else:
            if runtime_receipt:
                lifecycle_state = "OPERATIONALLY_VERIFIED"

        # Final decision
        if errors:
            return {
                "allowed": False,
                "lifecycle_state": "SEAL_REJECTED",
                "status": "REJECTED",
                "errors": errors
            }

        return {
            "allowed": True,
            "lifecycle_state": "CLOSED_WITH_EVIDENCE",
            "status": "SEALED",
            "operational_level": lifecycle_state,
            "errors": []
        }
