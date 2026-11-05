"""
platform/nautilus_harness_runtime/application/owner_package_validator.py

Independent Precommit Owner Package Validator - Assesses candidate evidence
artifacts before terminal finalization.
"""

from pathlib import Path
import hashlib
import json
import subprocess
from typing import Dict, Any, List, Tuple

from nautilus_harness_runtime.application.execution_identity import ExecutionIdentity


class OwnerPackageValidator:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def verify_precommit(
        self,
        identity: ExecutionIdentity,
        contract_path: Path,
        evidence_manifest: Dict[str, str],
    ) -> Dict[str, Any]:
        """Precommit validation gate: checks contract, evidence artifacts, test results,
        worktree cleanliness, and premature ready state. Does NOT mutate files or DB.
        """
        errors: List[str] = []
        run_dir = self.root_dir / "reports" / identity.task_id / identity.run_id

        # 1. Verify contract matches task/baseline
        if contract_path.exists():
            contract = json.loads(contract_path.read_text(encoding="utf-8"))
            if contract.get("task_id") != identity.task_id:
                errors.append(f"CONTRACT_TASK_ID_MISMATCH: expected {identity.task_id}, got {contract.get('task_id')}")
            baseline = contract.get("input_commits", {}).get("approved_execution_input_commit")
            if baseline != identity.approved_baseline_commit:
                errors.append(f"CONTRACT_BASELINE_MISMATCH: expected {identity.approved_baseline_commit}, got {baseline}")
        else:
            errors.append(f"CONTRACT_MISSING: {contract_path}")

        # 2. Checkpoint state check: PREMATURE_READY_STATE if already READY_FOR_OWNER_REVIEW
        checkpoint_path = run_dir / "context_checkpoint.json"
        if checkpoint_path.exists():
            checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
            if checkpoint.get("run_status") == "READY_FOR_OWNER_REVIEW":
                errors.append("PREMATURE_READY_STATE: Checkpoint is already READY_FOR_OWNER_REVIEW before precommit verification.")
        else:
            errors.append("CHECKPOINT_MISSING")

        # 3. Check artifacts exist and verify hash binding
        required_artifacts = [
            ("test_results.json", "test_results_hash"),
            ("git_diff.json", "git_diff_hash"),
            ("architecture_update.json", "architecture_update_hash"),
            ("process_smoke.json", "process_smoke_hash"),
            ("closure_verdict.json", "closure_verdict_hash"),
        ]

        for fname, hash_key in required_artifacts:
            fpath = run_dir / fname
            if not fpath.exists():
                errors.append(f"REQUIRED_ARTIFACT_MISSING: {fname}")
                continue
            
            # Check content fields
            try:
                data = json.loads(fpath.read_text(encoding="utf-8"))
                if data.get("task_id") and data.get("task_id") != identity.task_id:
                    errors.append(f"ARTIFACT_TASK_ID_MISMATCH:{fname}")
                if data.get("run_id") and data.get("run_id") != identity.run_id:
                    errors.append(f"ARTIFACT_RUN_ID_MISMATCH:{fname}")
            except Exception as ex:
                errors.append(f"ARTIFACT_INVALID_JSON:{fname}:{ex}")

            # Check hash binding against evidence manifest
            actual_hash = hashlib.sha256(fpath.read_bytes()).hexdigest()
            expected_hash = evidence_manifest.get(hash_key)
            if expected_hash and actual_hash != expected_hash:
                errors.append(f"ARTIFACT_HASH_MISMATCH:{fname}")

        # 4. Test results detailed verification
        test_results_path = run_dir / "test_results.json"
        if test_results_path.exists():
            t_data = json.loads(test_results_path.read_text(encoding="utf-8"))
            node_ids = t_data.get("node_ids", [])
            is_na = (t_data.get("applicability") == "NOT_APPLICABLE")

            if is_na:
                # Re-verify contract before accepting NOT_APPLICABLE
                c_data = {}
                c_path = run_dir / "task_contract.json"
                if not c_path.exists():
                    c_path = self.root_dir / "phase_packages" / identity.task_id / "v1.0.0" / "task_contract.json"
                if c_path.exists():
                    try:
                        c_data = json.loads(c_path.read_text(encoding="utf-8"))
                    except Exception:
                        pass

                t_kind = c_data.get("task_kind", "")
                v_profile = c_data.get("verification_profile", "")
                v_cmd_ids = c_data.get("verification_command_ids", [])

                m_path = self.root_dir / "phase_packages" / identity.task_id / "v1.0.0" / "command_manifest.yaml"
                m_cmds = None
                if m_path.exists():
                    try:
                        import yaml
                        m_cmds = yaml.safe_load(m_path.read_text(encoding="utf-8")).get("commands", {})
                    except Exception:
                        pass

                valid_na = (
                    t_kind == "DOCUMENTATION_ONLY"
                    and v_profile == "LIFECYCLE_INTERNAL"
                    and len(v_cmd_ids) == 0
                    and (m_cmds is None or len(m_cmds) == 0)
                )
                if not valid_na:
                    errors.append("INVALID_NOT_APPLICABLE_TEST_RESULTS: Task contract does not satisfy all 4 conditions for NOT_APPLICABLE test results.")
            elif not node_ids:
                errors.append("EMPTY_TEST_NODES: test_results.json contains empty node_ids.")

            if t_data.get("exit_code") != 0:
                errors.append(f"TEST_FAILED: test_results.json exit_code={t_data.get('exit_code')}")

        try:
            from nautilus_harness_runtime.git_service import is_runtime_transient
            status_res = subprocess.run(["git", "status", "--porcelain"], cwd=self.root_dir, capture_output=True, text=True)
            if status_res.returncode == 0:
                dirty_lines = [
                    line.strip()
                    for line in status_res.stdout.splitlines()
                    if line.strip() and not is_runtime_transient(line[3:].strip())
                ]
                if dirty_lines:
                    errors.append(f"DIRTY_WORKTREE: {';'.join(dirty_lines)}")
        except Exception:
            pass

        is_valid = (len(errors) == 0)

        decision = {
            "verdict": "PASS" if is_valid else "FAIL",
            "task_id": identity.task_id,
            "run_id": identity.run_id,
            "approved_baseline_commit": identity.approved_baseline_commit,
            "candidate_commit": identity.candidate_commit,
            "runtime_binary_sha256": identity.runtime_binary_sha256,
            "errors": errors,
            "verifier": "Independent_Read_Only_Precommit_Validator_v6.0.0"
        }

        return decision

    @staticmethod
    def verify_owner_package(
        task_id: str,
        run_id: str,
        checkpoint_data: Dict[str, Any],
        receipt_data: Dict[str, Any],
        ledger_state: str,
        sqlite_projection_state: str,
        sqlite_watermark: int = 0,
        pg_high_watermark: int = 0,
        candidate_commit: str = ""
    ) -> Tuple[bool, List[str], Dict[str, Any]]:
        errors = []

        if len(candidate_commit) != 40:
            errors.append(f"IDENTITY_TUPLE_MISMATCH: Candidate commit SHA1 must be 40 characters, got '{candidate_commit}'")

        chk_status = checkpoint_data.get("run_status")
        rec_status = receipt_data.get("current_task_state")

        if chk_status != "READY_FOR_OWNER_REVIEW":
            errors.append(f"Checkpoint run_status không phải 'READY_FOR_OWNER_REVIEW', nhận: '{chk_status}'")

        if rec_status != "READY_FOR_OWNER_REVIEW":
            errors.append(f"Execution Receipt current_task_state không phải 'READY_FOR_OWNER_REVIEW', nhận: '{rec_status}'")

        if ledger_state != "READY_FOR_OWNER_REVIEW":
            errors.append(f"Ledger outbox current_task_state không phải 'READY_FOR_OWNER_REVIEW', nhận: '{ledger_state}'")

        if sqlite_projection_state != "READY_FOR_OWNER_REVIEW":
            errors.append(f"SQLite Projection current_task_state không phải 'READY_FOR_OWNER_REVIEW', nhận: '{sqlite_projection_state}'")

        if sqlite_watermark != pg_high_watermark or sqlite_watermark <= 0:
            errors.append(f"PARITY_WATERMARK_MISMATCH: SQLite projection watermark ({sqlite_watermark}) != PG high-watermark ({pg_high_watermark})")

        is_valid = (len(errors) == 0)

        attestation_payload = {
            "task_id": task_id,
            "run_id": run_id,
            "candidate_commit": candidate_commit,
            "verifier": "Independent_Read_Only_Verifier_v5.0.2",
            "verdict": "PASS" if is_valid else "FAIL",
            "parity_check": {
                "checkpoint": chk_status,
                "receipt": rec_status,
                "ledger": ledger_state,
                "sqlite_projection": sqlite_projection_state,
                "sqlite_watermark": sqlite_watermark,
                "pg_high_watermark": pg_high_watermark
            },
            "errors": errors
        }

        return (is_valid, errors, attestation_payload)
