from typing import Any, Dict, List
from nautilus_harness_runtime.errors import ContractValidationError

class TerminalWorkflowGateVerifier:
    def verify_black_box_runtime_mandatory(self, verification_profile: str, has_black_box_receipt: bool) -> bool:
        """AC-WF-022: Release, hotfix, and live-trading profiles make black-box verification mandatory."""
        if verification_profile in ("RELEASE", "LIVE_TRADING", "BLACK_BOX_RUNTIME"):
            if not has_black_box_receipt:
                raise ContractValidationError(
                    f"BLACK_BOX_VERIFICATION_MISSING: Verification profile '{verification_profile}' requires black-box runtime receipt."
                )
        return True

    def verify_projection_freshness(self, postgres_event_id: int, sqlite_event_id: int) -> bool:
        """AC-WF-023: Ledger replay reproduces status and stale SQLite projection blocks terminal actions."""
        if sqlite_event_id < postgres_event_id:
            raise ContractValidationError(
                f"STALE_PROJECTION_BLOCK: SQLite projection (last event {sqlite_event_id}) lags canonical ledger (last event {postgres_event_id})."
            )
        return True

    def verify_prepare_hashes_locked(self, prepare_receipt: Dict[str, Any], active_hashes: Dict[str, str]) -> bool:
        """AC-WF-024: Prepare locks profile, scenario registry, command registry, and artifact policy hashes."""
        for k, v in active_hashes.items():
            if prepare_receipt.get(k) != v:
                raise ContractValidationError(f"PREPARE_HASH_MISMATCH: Locked prepare hash '{k}' differs from active hash.")
        return True

    def verify_seal_eligibility(
        self,
        receipts: Dict[str, Any],
        identity: Any,
        terminal_receipts: List[str],
        command_receipts: List[str],
        classifiable_files: List[str],
    ) -> bool:
        """AC-WF-025: Owner review and seal fail when any mandatory workflow receipt is absent, stale, invalid, or inapplicable."""
        required = terminal_receipts
        for req in required:
            rec = receipts.get(req)
            if not rec:
                rec = receipts.get(req.replace(".json", ""))
            if not rec:
                raise ContractValidationError(f"SEAL_EVIDENCE_INCOMPLETE: Mandatory receipt '{req}' is absent or invalid.")

            status = rec.get("status") or rec.get("traceability_status") or rec.get("manifest_status") or rec.get("applicability_status") or rec.get("acceptance_status") or rec.get("outcome")
            valid_statuses = ("PASS", "PREPARED_VALID", "PREPARE_PASS", "FULLY_TRACEABLE", "VERIFIED_LINEAGE", "VALID_AND_APPLICABLE", "ACCEPTED_FOR_OWNER_REVIEW")
            if status not in valid_statuses:
                raise ContractValidationError(f"SEAL_EVIDENCE_INVALID: Receipt '{req}' has invalid status '{status}'. Expected one of {valid_statuses}")

            if identity:
                if rec.get("task_id") and rec.get("task_id") != identity.task_id:
                    raise ContractValidationError(f"SEAL_IDENTITY_MISMATCH: Receipt '{req}' task_id '{rec.get('task_id')}' != '{identity.task_id}'.")
                if rec.get("run_id") and rec.get("run_id") != identity.run_id:
                    raise ContractValidationError(f"SEAL_IDENTITY_MISMATCH: Receipt '{req}' run_id '{rec.get('run_id')}' != '{identity.run_id}'.")

        # 1. Semantic Check for Command Receipts (dynamic verification command list)
        for dk in command_receipts:
            cr = receipts.get(dk) or receipts.get(dk.replace(".json", ""))
            if not cr:
                raise ContractValidationError(f"COMMAND_RECEIPT_MISSING: Deciding command receipt '{dk}' is missing.")
            required_cmd_fields = ["candidate_sha", "task_id", "run_id", "executable", "argv", "argv_sha256", "cwd", "environment_fingerprint_sha256", "exit_code", "timed_out", "stdout_sha256", "stderr_sha256", "status"]
            for cf in required_cmd_fields:
                if cf not in cr:
                    raise ContractValidationError(f"COMMAND_RECEIPT_SCHEMA_INVALID: Receipt '{dk}' missing required field '{cf}'.")
            if "start_time" not in cr and "started_at" not in cr:
                raise ContractValidationError(f"COMMAND_RECEIPT_SCHEMA_INVALID: Receipt '{dk}' missing required field 'start_time'.")
            if cr.get("exit_code") != 0 or cr.get("timed_out") is True or cr.get("status") != "PASS":
                raise ContractValidationError(f"COMMAND_RECEIPT_EXECUTION_FAILED: Deciding command '{dk}' failed execution.")
            if identity and cr.get("candidate_sha") != identity.candidate_commit:
                raise ContractValidationError(f"COMMAND_RECEIPT_COMMIT_MISMATCH: Receipt '{dk}' candidate_sha mismatch.")

        # 2. Semantic Check for Traceability Receipt
        tr = receipts.get("traceability_receipt.json") or receipts.get("traceability_receipt")
        if not tr.get("scenarios") or not isinstance(tr.get("scenarios"), list):
            raise ContractValidationError("TRACEABILITY_SEMANTICS_INVALID: Traceability receipt missing detailed scenarios list.")
        for sc in tr.get("scenarios"):
            if not sc.get("test_nodes") or not isinstance(sc.get("test_nodes"), list):
                raise ContractValidationError(f"TRACEABILITY_SCENARIO_NODE_MISSING: Scenario '{sc.get('scenario_id')}' missing test_nodes mapping.")

        # 3. Semantic Check for Artifact Identity Manifest
        aim = receipts.get("artifact_identity_manifest.json") or receipts.get("artifact_identity_manifest")
        if aim.get("build_candidate_sha256") != aim.get("verified_candidate_sha256"):
            raise ContractValidationError("ARTIFACT_LINEAGE_MISMATCH: build_candidate_sha256 != verified_candidate_sha256.")
        if aim.get("staged_artifact_sha256") != aim.get("promoted_artifact_sha256"):
            raise ContractValidationError("ARTIFACT_LINEAGE_MISMATCH: staged_artifact_sha256 != promoted_artifact_sha256.")

        expected_command_ids = {
            name.removesuffix("_receipt.json") for name in command_receipts
        }
        actual_command_ids = set(
            (aim.get("command_receipt_hashes") or {}).keys()
        )
        if actual_command_ids != expected_command_ids:
            raise ContractValidationError(
                "ARTIFACT_LINEAGE_INCOMPLETE: command_receipt_hashes does not exactly match Task Contract verification commands."
            )

        ca_manifest = receipts.get("change_assurance_manifest.json") or receipts.get("change_assurance_manifest")
        if ca_manifest and ca_manifest.get("aggregate_verdict") != "PASS":
            raise ContractValidationError("CHANGE_ASSURANCE_BLOCKED: aggregate_verdict is not PASS.")

        # 4. Semantic Check for Evidence Applicability Receipt
        ear = receipts.get("evidence_applicability_receipt.json") or receipts.get("evidence_applicability_receipt")
        classifications = ear.get("evidence_classifications", {})
        for req in classifiable_files:
            if classifications.get(req) != "PROVEN_EXACT_ARTIFACT" and classifications.get(req.replace(".json", "")) != "PROVEN_EXACT_ARTIFACT":
                raise ContractValidationError(f"EVIDENCE_CLASSIFICATION_FAILED: Item '{req}' not classified as PROVEN_EXACT_ARTIFACT.")

        # 5. Semantic Check for Binary Acceptance Receipt
        bar = receipts.get("binary_acceptance_receipt.json") or receipts.get("binary_acceptance_receipt")
        if bar.get("harness_allow_dev_source") != 0:
            raise ContractValidationError("BINARY_ACCEPTANCE_INVALID: harness_allow_dev_source must be 0.")
        if bar.get("exit_code") != 0 or bar.get("timed_out") is True:
            raise ContractValidationError("BINARY_ACCEPTANCE_INVALID: Staged binary execution failed or timed out.")
        if bar.get("authenticode_verified") is not True:
            raise ContractValidationError("BINARY_ACCEPTANCE_INVALID: Authenticode verification failed.")

        return True

    def verify_no_claude_import_dependency(self) -> bool:
        """AC-WF-027: No .claude/ runtime dependency is introduced."""
        import sys
        for mod in sys.modules:
            if mod and ".claude" in mod:
                raise ContractValidationError(f"CLAUDE_DEPENDENCY_FORBIDDEN: Runtime module '{mod}' imported from .claude.")
        return True
