import yaml
from pathlib import Path
from typing import Dict, Any, List
from nautilus_harness_runtime.pass_gate.phase_contract_schema import PhaseContractSchemaValidator, PhaseContractValidationError
from nautilus_harness_runtime.pass_gate.result_model import OverallResult

class PhaseEntryResult:
    """Represents the machine-evaluated entry result of a Phase Contract."""

    def __init__(self, phase_id: str, status: OverallResult, message: str, details: Dict[str, Any]):
        self.phase_id = phase_id
        self.status = status
        self.message = message
        self.details = details

    @property
    def phase_enterable(self) -> bool:
        """Phase entry is strictly derived: phase_enterable is True strictly when status == OverallResult.PASS."""
        return self.status == OverallResult.PASS

class PhaseEvaluationResult:
    """Represents the machine-evaluated exit result of a Phase Contract."""

    def __init__(self, phase_id: str, status: OverallResult, message: str, details: Dict[str, Any]):
        self.phase_id = phase_id
        self.status = status
        self.message = message
        self.details = details

    @property
    def phase_completed(self) -> bool:
        """Phase exit is strictly derived: phase_completed is True strictly when status == OverallResult.PASS."""
        return self.status == OverallResult.PASS

class PhaseContract:
    """Loads, validates, and evaluates Phase Entry and Exit Contracts."""

    def __init__(self, raw_config: Dict[str, Any]):
        self.raw_config = raw_config
        self.schema_version = raw_config.get("schema_version", 1)
        self.phase_id = raw_config.get("phase_id", "unknown")
        self.entry = raw_config.get("entry", {})
        self.tasks = raw_config.get("tasks", [])
        self.exit = raw_config.get("exit", {})

    @classmethod
    def load_from_file(cls, path: Path) -> "PhaseContract":
        if not path.exists():
            raise FileNotFoundError(f"Phase Contract not found at {path}")
        try:
            content = path.read_text(encoding="utf-8")
            data = yaml.safe_load(content)
        except Exception as exc:
            raise PhaseContractValidationError(f"Failed to parse Phase Contract YAML at {path}: {exc}") from exc

        if not isinstance(data, dict):
            raise PhaseContractValidationError(f"Phase Contract at {path} must parse into a dictionary.")

        PhaseContractSchemaValidator.validate(data)
        return cls(data)

    def evaluate_phase_entry(
        self,
        predecessor_states: Dict[str, str],
        artifact_presence: Dict[str, bool],
        prohibition_triggers: List[str]
    ) -> PhaseEntryResult:
        """
        Evaluates Phase Entry conditions:
        - Required predecessor phases must be 'CLOSED' or 'COMPLETED'.
        - Required entry artifacts must exist.
        - Entry prohibition gates must not be triggered.
        """
        # 1. Check Entry Prohibition Gates
        entry_prohibitions = self.entry.get("prohibition_gates", [])
        triggered = [p for p in entry_prohibitions if p in prohibition_triggers]
        if triggered:
            return PhaseEntryResult(
                phase_id=self.phase_id,
                status=OverallResult.FAIL,
                message=f"Phase entry BLOCKED by entry prohibition gate(s): {triggered}",
                details={"triggered_prohibitions": triggered}
            )

        # 2. Check Required Predecessors
        req_preds = self.entry.get("required_predecessors", [])
        missing_preds = []
        for pred in req_preds:
            st = predecessor_states.get(pred, "MISSING").upper()
            if st not in ("CLOSED", "COMPLETED"):
                missing_preds.append((pred, st))

        if missing_preds:
            return PhaseEntryResult(
                phase_id=self.phase_id,
                status=OverallResult.FAIL,
                message=f"Phase entry BLOCKED: Predecessor phase(s) unfulfilled: {missing_preds}",
                details={"missing_predecessors": missing_preds}
            )

        # 3. Check Required Entry Artifacts
        req_artifacts = self.entry.get("required_artifacts", [])
        missing_art = [art for art in req_artifacts if not artifact_presence.get(art, False)]
        if missing_art:
            return PhaseEntryResult(
                phase_id=self.phase_id,
                status=OverallResult.UNVERIFIABLE,
                message=f"Phase entry BLOCKED: Missing required artifact(s): {missing_art}",
                details={"missing_artifacts": missing_art}
            )

        return PhaseEntryResult(
            phase_id=self.phase_id,
            status=OverallResult.PASS,
            message="Phase Entry conditions 100% satisfied.",
            details={"predecessors_satisfied": len(req_preds)}
        )

    def evaluate_phase_exit(
        self,
        task_results: Dict[str, OverallResult],
        prohibition_triggers: List[str]
    ) -> PhaseEvaluationResult:
        """
        Evaluates Phase Exit conditions:
        - Prohibition gates block phase exit even if unit/integration tests pass.
        - FAIL, UNVERIFIABLE, or CONTAMINATED block phase exit immediately.
        - Mandatory tasks must reach OverallResult.PASS.
        """
        # 1. Check Exit Prohibition Gates
        active_prohibitions = self.exit.get("prohibition_gates", [])
        triggered = [p for p in active_prohibitions if p in prohibition_triggers]
        if triggered:
            return PhaseEvaluationResult(
                phase_id=self.phase_id,
                status=OverallResult.FAIL,
                message=f"Phase exit BLOCKED by active prohibition gate(s): {triggered}",
                details={"triggered_prohibitions": triggered}
            )

        # 2. Check Mandatory Tasks
        mandatory_tasks = [t["task_id"] for t in self.tasks if t.get("mandatory", True)]
        unpassed_tasks = {}

        for tid in mandatory_tasks:
            status = task_results.get(tid, OverallResult.UNVERIFIABLE)
            if status != OverallResult.PASS:
                unpassed_tasks[tid] = status

        if unpassed_tasks:
            has_contaminated = any(s == OverallResult.CONTAMINATED for s in unpassed_tasks.values())
            has_fail = any(s == OverallResult.FAIL for s in unpassed_tasks.values())

            if has_contaminated:
                final_status = OverallResult.CONTAMINATED
            elif has_fail:
                final_status = OverallResult.FAIL
            else:
                final_status = OverallResult.UNVERIFIABLE

            return PhaseEvaluationResult(
                phase_id=self.phase_id,
                status=final_status,
                message=f"Phase exit BLOCKED: {len(unpassed_tasks)} mandatory task(s) not PASSED.",
                details={"unpassed_mandatory_tasks": unpassed_tasks}
            )

        return PhaseEvaluationResult(
            phase_id=self.phase_id,
            status=OverallResult.PASS,
            message="Phase Exit conditions 100% satisfied.",
            details={"mandatory_tasks_passed": len(mandatory_tasks)}
        )
