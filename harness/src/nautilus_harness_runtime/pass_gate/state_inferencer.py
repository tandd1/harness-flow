from nautilus_harness_runtime.pass_gate.result_model import OverallResult, EvaluationReport

class StateInferencer:
    """Enforces strict derived state transition rules for READY_FOR_OWNER_REVIEW."""

    @classmethod
    def infer_lifecycle_state(cls, evaluation_report: EvaluationReport) -> str:
        """
        Derives lifecycle state from evaluation report.
        READY_FOR_OWNER_REVIEW is derived strictly when overall_result == PASS.
        """
        if evaluation_report.overall_result == OverallResult.PASS:
            return "READY_FOR_OWNER_REVIEW"
        if evaluation_report.overall_result == OverallResult.CONTAMINATED:
            return "RUN_CONTAMINATED_BLOCKED"
        if evaluation_report.overall_result == OverallResult.FAIL:
            return "VERIFICATION_FAILED"
        return "EVIDENCE_UNVERIFIABLE"
