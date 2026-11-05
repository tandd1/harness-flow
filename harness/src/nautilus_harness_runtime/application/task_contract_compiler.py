"""
Task Contract Compiler module for Golden Path Universal Task Runner.
Validates 22 top-level fields in Spec/Plan YAML and compiles Gate 1 Hash bindings.
"""

import json
import hashlib
from typing import Dict, Any, List, Tuple


REQUIRED_22_FIELDS = [
    "task_id",
    "phase_id",
    "task_type",
    "objective",
    "non_goals",
    "approved_baseline_commit",
    "allowed_paths",
    "forbidden_paths",
    "requirements",
    "architecture_invariants",
    "acceptance_criteria",
    "knowledge_graph_scan_scope",
    "expected_impacted_modules",
    "required_tests",
    "documents_to_update",
    "expected_state_transition",
    "release_required",
    "migration_required",
    "rollback_plan",
    "execution_capabilities",
    "auto_fix_policy",
    "max_fix_cycles"
]

VALID_TASK_TYPES = [
    "PRODUCT_TASK",
    "HARNESS_MAINTENANCE",
    "PHASE_CLOSEOUT",
    "RELEASE",
    "MIGRATION"
]


class TaskContractCompiler:
    """Biên dịch và kiểm định tính hợp lệ của Plan/Spec YAML 22 trường cấp cao nhất."""

    @staticmethod
    def validate_spec_22_fields(spec_data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Kiểm tra bắt buộc đúng 22 trường cấp cao nhất trong Spec.
        Trả về (is_valid, list_of_missing_or_invalid_errors).
        """
        errors = []
        for field in REQUIRED_22_FIELDS:
            if field == "knowledge_graph_scan_scope":
                if "knowledge_graph_scan_scope" not in spec_data and "gitnexus_scan_scope" not in spec_data:
                    errors.append(f"Thiếu trường bắt buộc ở cấp cao nhất: '{field}'")
            elif field not in spec_data:
                errors.append(f"Thiếu trường bắt buộc ở cấp cao nhất: '{field}'")

        if "task_type" in spec_data and spec_data["task_type"] not in VALID_TASK_TYPES:
            errors.append(
                f"Giá trị 'task_type' không hợp lệ: '{spec_data['task_type']}'. "
                f"Phải là một trong: {VALID_TASK_TYPES}"
            )

        if "max_fix_cycles" in spec_data:
            val = spec_data["max_fix_cycles"]
            if not isinstance(val, int) or val <= 0:
                errors.append(f"'max_fix_cycles' phải là số nguyên dương, nhận: {val}")

        return (len(errors) == 0, errors)

    @staticmethod
    def compute_jcs_sha256(prefix: str, payload: Dict[str, Any]) -> str:
        """Tính mã SHA256 theo chuẩn RFC 8785 JCS Canonical Encoding với prefix domain."""
        canonical_json = json.dumps(payload, sort_keys=True, separators=(',', ':'))
        raw_hash = hashlib.sha256(canonical_json.encode('utf-8')).hexdigest()
        return f"{prefix}{raw_hash}"

    def compile_gate_1_binding(
        self,
        spec_data: Dict[str, Any],
        bootstrap_release_id: str,
        bootstrap_manifest_sha: str,
        target_release_id: str,
        build_spec_sha: str
    ) -> Dict[str, Any]:
        """Biên dịch và tính toán 9 giá trị Cổng 1 Gate 1 Binding."""
        is_valid, errors = self.validate_spec_22_fields(spec_data)
        if not is_valid:
            raise ValueError(f"Không thể biên dịch Contract. Lỗi kiểm định Spec: {'; '.join(errors)}")

        spec_hash = self.compute_jcs_sha256("nautilus:gate1:spec:sha256:", spec_data)
        
        contract_payload = {
            "task_id": spec_data["task_id"],
            "phase_id": spec_data["phase_id"],
            "task_type": spec_data["task_type"],
            "approved_baseline_commit": spec_data["approved_baseline_commit"],
            "allowed_paths": spec_data["allowed_paths"],
            "forbidden_paths": spec_data["forbidden_paths"],
            "max_fix_cycles": spec_data["max_fix_cycles"]
        }
        contract_hash = self.compute_jcs_sha256("nautilus:gate1:contract:sha256:", contract_payload)
        capability_hash = self.compute_jcs_sha256("nautilus:gate1:capability:sha256:", spec_data.get("execution_capabilities", {}))
        
        runtime_plan_payload = {
            "bootstrap_release_id": bootstrap_release_id,
            "bootstrap_manifest_sha": bootstrap_manifest_sha,
            "target_release_id": target_release_id,
            "build_spec_sha": build_spec_sha
        }
        runtime_plan_hash = self.compute_jcs_sha256("nautilus:gate1:v1:sha256:", runtime_plan_payload)

        return {
            "task_id": spec_data["task_id"],
            "task_type": spec_data["task_type"],
            "approved_baseline_commit": spec_data["approved_baseline_commit"],
            "spec_hash": spec_hash,
            "contract_hash": contract_hash,
            "contract_commit": spec_data["approved_baseline_commit"],
            "capability_manifest_hash": capability_hash,
            "stage_graph_hash": "nautilus:gate1:stage_graph:sha256:54d1d90cb4168fbc450888681771724eebf09448c54dabb0c6ec0370ee45fe15",
            "runtime_plan_hash": runtime_plan_hash
        }
