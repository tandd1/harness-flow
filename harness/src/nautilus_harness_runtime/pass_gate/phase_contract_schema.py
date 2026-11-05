from typing import Dict, Any

class PhaseContractValidationError(Exception):
    """Raised when a Phase Contract fails schema or invariant validation."""
    pass

class PhaseContractSchemaValidator:
    """Strict schema validator for Phase Entry/Exit Contracts."""

    ALLOWED_TOP_LEVEL_KEYS = {"schema_version", "phase_id", "entry", "tasks", "exit"}
    REQUIRED_TOP_LEVEL_KEYS = {"schema_version", "phase_id", "entry", "tasks", "exit"}
    ALLOWED_ENTRY_KEYS = {"required_predecessors", "required_artifacts", "prohibition_gates"}
    ALLOWED_EXIT_KEYS = {"required_tasks", "required_evidence", "mandatory_rules", "prohibition_gates", "pass_condition"}

    @classmethod
    def validate(cls, config: Dict[str, Any]) -> bool:
        if not isinstance(config, dict):
            raise PhaseContractValidationError("Phase Contract must be a YAML dictionary.")

        # Check top-level keys
        unknown = set(config.keys()) - cls.ALLOWED_TOP_LEVEL_KEYS
        if unknown:
            raise PhaseContractValidationError(f"Unknown top-level key(s) in Phase Contract: {sorted(list(unknown))}")

        missing = cls.REQUIRED_TOP_LEVEL_KEYS - set(config.keys())
        if missing:
            raise PhaseContractValidationError(f"Missing required top-level key(s) in Phase Contract: {sorted(list(missing))}")

        if config.get("schema_version") != 1:
            raise PhaseContractValidationError(f"Unsupported schema_version: {config.get('schema_version')}. Expected 1.")

        phase_id = config.get("phase_id")
        if not isinstance(phase_id, str) or not phase_id.strip():
            raise PhaseContractValidationError("phase_id must be a non-empty string.")

        # Validate entry block
        entry = config.get("entry")
        if not isinstance(entry, dict):
            raise PhaseContractValidationError("'entry' section must be a dictionary.")

        unknown_entry = set(entry.keys()) - cls.ALLOWED_ENTRY_KEYS
        if unknown_entry:
            raise PhaseContractValidationError(f"Unknown key(s) in entry section: {sorted(list(unknown_entry))}")

        for ekey in ["required_predecessors", "required_artifacts", "prohibition_gates"]:
            val = entry.get(ekey, [])
            if not isinstance(val, list):
                raise PhaseContractValidationError(f"entry.{ekey} must be a list.")

        # Validate tasks block
        tasks = config.get("tasks")
        if not isinstance(tasks, list) or len(tasks) == 0:
            raise PhaseContractValidationError("'tasks' list must be a non-empty list of task contracts.")

        seen_task_ids = set()
        for idx, t in enumerate(tasks):
            if not isinstance(t, dict):
                raise PhaseContractValidationError(f"Task entry at index {idx} must be a dictionary.")
            tid = t.get("task_id")
            if not isinstance(tid, str) or not tid.strip():
                raise PhaseContractValidationError(f"Task entry at index {idx} has an empty or missing 'task_id'.")
            if tid in seen_task_ids:
                raise PhaseContractValidationError(f"Duplicate task_id '{tid}' detected in Phase Contract tasks.")
            seen_task_ids.add(tid)
            if "mandatory" in t and not isinstance(t["mandatory"], bool):
                raise PhaseContractValidationError(f"Task '{tid}.mandatory' must be a boolean.")

        # Validate exit block
        exit_sec = config.get("exit")
        if not isinstance(exit_sec, dict):
            raise PhaseContractValidationError("'exit' section must be a dictionary.")

        unknown_exit = set(exit_sec.keys()) - cls.ALLOWED_EXIT_KEYS
        if unknown_exit:
            raise PhaseContractValidationError(f"Unknown key(s) in exit section: {sorted(list(unknown_exit))}")

        for xkey in ["required_tasks", "required_evidence", "mandatory_rules", "prohibition_gates"]:
            val = exit_sec.get(xkey, [])
            if not isinstance(val, list):
                raise PhaseContractValidationError(f"exit.{xkey} must be a list.")

        # Check references in required_tasks
        req_tasks = exit_sec.get("required_tasks", [])
        for rt in req_tasks:
            if not isinstance(rt, str) or not rt.strip():
                raise PhaseContractValidationError("exit.required_tasks contains an invalid or empty task_id string.")
            if rt not in seen_task_ids:
                raise PhaseContractValidationError(f"exit.required_tasks references non-existent task_id '{rt}'.")

        return True
