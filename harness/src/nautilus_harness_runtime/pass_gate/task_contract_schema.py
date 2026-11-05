from typing import Dict, Any
from nautilus_harness_runtime.pass_gate.project_profile import ProjectProfile

class TaskContractValidationError(Exception):
    """Raised when a Task Acceptance Contract fails schema or prepare-time validation."""
    pass

class TaskContractSchemaValidator:
    """Strict schema validator for Task Acceptance Contracts during prepare."""

    ALLOWED_TOP_LEVEL_KEYS = {"schema_version", "task_id", "phase_id", "baseline_sha", "allowed_paths", "acceptance_criteria", "suites"}
    REQUIRED_TOP_LEVEL_KEYS = {"schema_version", "task_id", "phase_id", "baseline_sha", "allowed_paths", "acceptance_criteria"}
    VALID_TEST_LEVELS = {"unit", "component", "integration", "canonical"}

    @classmethod
    def validate(cls, config: Dict[str, Any], project_profile: ProjectProfile | None = None) -> bool:
        if not isinstance(config, dict):
            raise TaskContractValidationError("Task Acceptance Contract must be a YAML/JSON dictionary.")

        # Check unknown top-level keys
        unknown = set(config.keys()) - cls.ALLOWED_TOP_LEVEL_KEYS
        if unknown:
            raise TaskContractValidationError(f"Unknown top-level key(s) in Task Contract: {sorted(list(unknown))}")

        missing = cls.REQUIRED_TOP_LEVEL_KEYS - set(config.keys())
        if missing:
            raise TaskContractValidationError(f"Missing required top-level key(s) in Task Contract: {sorted(list(missing))}")

        if config.get("schema_version") != 1:
            raise TaskContractValidationError(f"Unsupported schema_version: {config.get('schema_version')}. Expected 1.")

        task_id = config.get("task_id")
        if not isinstance(task_id, str) or not task_id.strip():
            raise TaskContractValidationError("task_id must be a non-empty string.")

        phase_id = config.get("phase_id")
        if not isinstance(phase_id, str) or not phase_id.strip():
            raise TaskContractValidationError("phase_id must be a non-empty string.")

        baseline = config.get("baseline_sha")
        if not isinstance(baseline, str) or not baseline.strip():
            raise TaskContractValidationError("baseline_sha must be a non-empty string.")

        # Validate allowed_paths
        allowed_paths = config.get("allowed_paths")
        if not isinstance(allowed_paths, list) or len(allowed_paths) == 0:
            raise TaskContractValidationError("allowed_paths must be a non-empty list of string path patterns.")

        for p in allowed_paths:
            if not isinstance(p, str) or not p.strip():
                raise TaskContractValidationError("allowed_paths contains an invalid or empty path pattern.")

        # Check conflict with project profile protected paths if provided
        if project_profile:
            for prot in project_profile.protected_paths:
                if prot in allowed_paths:
                    raise TaskContractValidationError(f"allowed_paths contains protected path pattern '{prot}'")

        # Validate acceptance_criteria list
        acs = config.get("acceptance_criteria")
        if not isinstance(acs, list) or len(acs) == 0:
            raise TaskContractValidationError("acceptance_criteria must be a non-empty list.")

        seen_ac_ids = set()
        for idx, ac in enumerate(acs):
            if not isinstance(ac, dict):
                raise TaskContractValidationError(f"Acceptance criterion at index {idx} must be a dictionary.")

            ac_id = ac.get("id")
            if not isinstance(ac_id, str) or not ac_id.strip():
                raise TaskContractValidationError(f"Acceptance criterion at index {idx} missing non-empty 'id'.")

            if ac_id in seen_ac_ids:
                raise TaskContractValidationError(f"Duplicate acceptance_criterion_id '{ac_id}' detected.")
            seen_ac_ids.add(ac_id)

            mandatory = ac.get("mandatory", True)
            if not isinstance(mandatory, bool):
                raise TaskContractValidationError(f"Acceptance criterion '{ac_id}.mandatory' must be a boolean.")

            req = ac.get("requirement")
            if not isinstance(req, str) or not req.strip():
                raise TaskContractValidationError(f"Acceptance criterion '{ac_id}' missing non-empty 'requirement'.")

            # Validate verification block for mandatory ACs
            verification = ac.get("verification")
            if mandatory:
                if not isinstance(verification, dict) or not verification:
                    raise TaskContractValidationError(f"Mandatory acceptance criterion '{ac_id}' missing verification mapping.")

                level = verification.get("level")
                if level not in cls.VALID_TEST_LEVELS:
                    raise TaskContractValidationError(f"Acceptance criterion '{ac_id}.verification.level' must be one of {sorted(list(cls.VALID_TEST_LEVELS))}, got '{level}'")

                backend = verification.get("backend")
                if not isinstance(backend, str) or not backend.strip():
                    raise TaskContractValidationError(f"Acceptance criterion '{ac_id}.verification.backend' must be a non-empty string.")

                # Validate mock allowed policy against project profile
                if project_profile and backend in project_profile.backends:
                    bconfig = project_profile.backends[backend]
                    if not bconfig.get("mock_allowed", True) and verification.get("mock_used", False):
                        raise TaskContractValidationError(f"Backend '{backend}' disallows mock overrides per Project Profile.")

                test_ids = verification.get("test_ids")
                if not isinstance(test_ids, list) or len(test_ids) == 0:
                    raise TaskContractValidationError(f"Mandatory acceptance criterion '{ac_id}.verification.test_ids' must be a non-empty list.")

                pass_cond = verification.get("pass_condition")
                if not isinstance(pass_cond, dict) or not pass_cond:
                    raise TaskContractValidationError(f"Mandatory acceptance criterion '{ac_id}.verification.pass_condition' must be a non-empty dictionary.")

        return True
