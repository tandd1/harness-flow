from typing import Dict, Any
from nautilus_harness_runtime.pass_gate.task_contract_schema import TaskContractSchemaValidator, TaskContractValidationError
from nautilus_harness_runtime.pass_gate.contract_freeze_service import ContractFreezeService
from nautilus_harness_runtime.pass_gate.project_profile import ProjectProfile

class PrepareValidator:
    """
    Prepare-time validator ensuring Task Acceptance Contracts are schema-valid,
    measurable, and hash-locked before execution begins.
    Fails closed if prepare validation fails (zero partial receipts/checkpoints created).
    """

    def __init__(self, project_profile: ProjectProfile | None = None):
        self.project_profile = project_profile

    def validate_prepare_request(
        self,
        contract_data: Dict[str, Any],
        existing_frozen_hash: str | None = None
    ) -> Dict[str, Any]:
        """
        Validates contract_data during prepare.
        If existing_frozen_hash is provided, verifies idempotency or fails closed if contract changed.
        Returns validation receipt containing JCS contract hash.
        """
        # 1. Schema & Mapping Validation
        TaskContractSchemaValidator.validate(contract_data, self.project_profile)

        # 2. Compute Canonical JCS Hash
        jcs_hash = ContractFreezeService.compute_jcs_hash(contract_data)

        # 3. Idempotency & Tamper Check
        if existing_frozen_hash:
            if existing_frozen_hash != jcs_hash:
                raise TaskContractValidationError(
                    f"Contract changed post-freeze! Existing hash '{existing_frozen_hash[:8]}' != current hash '{jcs_hash[:8]}'"
                )

        return {
            "status": "PREPARE_VALIDATED",
            "task_id": contract_data["task_id"],
            "phase_id": contract_data["phase_id"],
            "contract_hash": jcs_hash,
            "ac_count": len(contract_data["acceptance_criteria"]),
            "mandatory_ac_count": len([ac for ac in contract_data["acceptance_criteria"] if ac.get("mandatory", True)])
        }
