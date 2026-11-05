"""
Failure Classifier module for Golden Path Universal Task Runner.
Enforces exact 8 Primary Failure Codes precedence order and max fix cycles.
"""

from typing import List, Optional, Tuple


PRIMARY_FAILURE_CODES_PRECEDENCE = [
    "GOVERNANCE_VIOLATION",
    "HARNESS_DEFECT",
    "SPEC_SCOPE_GAP",
    "OWNER_APPROVAL_REQUIRED",
    "DOCUMENTATION_DRIFT",
    "TEST_FAILURE",
    "IMPLEMENTATION_FAILURE",
    "TRANSIENT_ENV_FAILURE"
]


class FailureClassifier:
    """Bộ phân loại lỗi tự động 8 mã chính theo thứ tự ưu tiên cố định."""

    @staticmethod
    def classify_failure(
        error_signals: List[str],
        current_cycle: int = 1,
        max_fix_cycles: int = 3
    ) -> Tuple[str, Optional[str], bool]:
        """Phân loại lỗi từ danh sách error_signals.
        Trả về (primary_failure_code, sub_reason_code, requires_owner_escalation).
        """
        detected_codes = set()
        sub_reason = None

        for signal in error_signals:
            sig_upper = signal.upper()
            if "GOVERNANCE" in sig_upper or "FORBIDDEN" in sig_upper or "PERMISSION" in sig_upper:
                detected_codes.add("GOVERNANCE_VIOLATION")
            elif "HARNESS_DEFECT" in sig_upper or "INTERNAL HARNESS" in sig_upper:
                detected_codes.add("HARNESS_DEFECT")
            elif "TEST_INVENTORY_MISMATCH" in sig_upper or "OUT OF SCOPE" in sig_upper or "DIFF" in sig_upper:
                detected_codes.add("SPEC_SCOPE_GAP")
                if "TEST_INVENTORY_MISMATCH" in sig_upper:
                    sub_reason = "TEST_INVENTORY_MISMATCH"
            elif "OWNER_APPROVAL" in sig_upper:
                detected_codes.add("OWNER_APPROVAL_REQUIRED")
            elif "DOCS" in sig_upper or "README" in sig_upper or "MANIFEST" in sig_upper:
                detected_codes.add("DOCUMENTATION_DRIFT")
            elif "TEST" in sig_upper or "PYTEST" in sig_upper or "ASSERTION" in sig_upper:
                detected_codes.add("TEST_FAILURE")
            elif "SYNTAX" in sig_upper or "TYPEERROR" in sig_upper or "NAMEERROR" in sig_upper:
                detected_codes.add("IMPLEMENTATION_FAILURE")
            elif "TIMEOUT" in sig_upper or "CONNECTION" in sig_upper or "NETWORK" in sig_upper:
                detected_codes.add("TRANSIENT_ENV_FAILURE")

        if not detected_codes:
            primary_code = "IMPLEMENTATION_FAILURE"
        else:
            primary_code = "TRANSIENT_ENV_FAILURE"
            for code in PRIMARY_FAILURE_CODES_PRECEDENCE:
                if code in detected_codes:
                    primary_code = code
                    break

        requires_escalation = False
        if primary_code in ["GOVERNANCE_VIOLATION", "HARNESS_DEFECT", "SPEC_SCOPE_GAP", "OWNER_APPROVAL_REQUIRED"]:
            requires_escalation = True
        elif primary_code in ["IMPLEMENTATION_FAILURE", "TEST_FAILURE", "DOCUMENTATION_DRIFT"]:
            if current_cycle > max_fix_cycles:
                requires_escalation = True

        return (primary_code, sub_reason, requires_escalation)
