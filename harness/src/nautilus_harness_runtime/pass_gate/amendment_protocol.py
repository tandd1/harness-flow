from typing import Dict, Any

class AmendmentProtocolValidationError(Exception):
    pass

class AmendmentProtocol:
    """Manages versioned contract amendments post-freeze."""

    @classmethod
    def create_amendment(
        cls,
        original_contract: Dict[str, Any],
        amendment_reason: str,
        owner_approval_ref: str,
        updated_criteria: list[Dict[str, Any]]
    ) -> Dict[str, Any]:
        if not amendment_reason.strip():
            raise AmendmentProtocolValidationError("Amendment reason cannot be empty.")
        if not owner_approval_ref.strip():
            raise AmendmentProtocolValidationError("Owner approval reference required for contract amendment.")

        amended = dict(original_contract)
        amended["acceptance_criteria"] = updated_criteria
        amended["amendment"] = {
            "version": original_contract.get("amendment_version", 0) + 1,
            "reason": amendment_reason,
            "owner_approval_ref": owner_approval_ref
        }
        return amended
