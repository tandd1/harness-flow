from typing import Dict, Any
from nautilus_harness_runtime.errors import ContractValidationError
from nautilus_harness_runtime.models.workflow import LifecycleProfile

class CharacterizationService:
    def validate_characterization_receipt(self, receipt_data: Dict[str, Any], candidate_sha: str) -> bool:
        if receipt_data.get("schema_version") != 1:
            raise ContractValidationError("SCHEMA_INVALID: Characterization receipt schema_version must be 1.")
        if receipt_data.get("candidate_sha") != candidate_sha:
            raise ContractValidationError("CANDIDATE_MISMATCH: Characterization receipt candidate_sha does not match active candidate.")
        if receipt_data.get("result") != "PASS":
            raise ContractValidationError("CHARACTERIZATION_FAILED: Characterization receipt result is not PASS.")
        return True

    def validate_red_green_proof(self, red_receipt: Dict[str, Any], green_receipt: Dict[str, Any], fixed_candidate_sha: str) -> bool:
        red_test = red_receipt.get("failing_test_nodeid")
        green_test = green_receipt.get("passing_test_nodeid")

        if not red_test or red_test != green_test:
            raise ContractValidationError("RED_GREEN_TEST_MISMATCH: RED and GREEN receipts must reference the exact same failing test nodeid.")

        if red_receipt.get("exit_code") == 0:
            raise ContractValidationError("INVALID_RED_RECEIPT: RED receipt must record a non-zero exit code attributable to reproduced defect.")

        if green_receipt.get("exit_code") != 0 or green_receipt.get("result") != "PASS":
            raise ContractValidationError("INVALID_GREEN_RECEIPT: GREEN receipt must record exit_code 0 and result PASS.")

        if green_receipt.get("candidate_sha") != fixed_candidate_sha:
            raise ContractValidationError("CANDIDATE_MISMATCH: GREEN receipt candidate_sha does not match fixed candidate.")

        return True

    def is_characterization_required(self, profile: LifecycleProfile) -> bool:
        return profile in (
            LifecycleProfile.BROWNFIELD_B2_BEHAVIOR_CHANGE,
            LifecycleProfile.REFACTOR_CONFORMANCE,
            LifecycleProfile.BROWNFIELD_B5_ARCHITECTURE_CHANGE
        )

    def is_red_green_required(self, profile: LifecycleProfile) -> bool:
        return profile in (
            LifecycleProfile.BROWNFIELD_B3_DEFECT,
            LifecycleProfile.BROWNFIELD_B4_HOTFIX
        )
