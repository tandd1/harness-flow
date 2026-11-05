import hashlib
from typing import Dict, Any, List

class ScannerEvidenceAdapter:
    def normalize_scanner_output(
        self,
        scanner_name: str,
        exit_code: int,
        raw_output: str,
        findings: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """AC-WF-021: Scanner failure/unavailability cannot appear as zero findings."""
        raw_sha = hashlib.sha256(raw_output.encode("utf-8")).hexdigest()

        if exit_code != 0:
            exec_status = "FAILED"
            gate_result = "SCANNER_FAILED"
        else:
            exec_status = "SUCCEEDED"
            gate_result = "PASS" if len(findings) == 0 else "FINDINGS_BLOCKING"

        return {
            "schema_version": 1,
            "scanner": scanner_name,
            "scanner_version": "1.0.0",
            "execution_status": exec_status,
            "parser_status": "SUCCEEDED",
            "raw_output_sha256": raw_sha,
            "findings": findings,
            "blocking_finding_count": len(findings) if gate_result == "FINDINGS_BLOCKING" else 0,
            "compensating_control_approval": None,
            "gate_result": gate_result
        }
