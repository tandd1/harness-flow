"""
platform/nautilus_harness_runtime/models/checkpoint.py
"""
import json
import jsonschema
from dataclasses import dataclass, field
from typing import Any, Dict, Optional
from pathlib import Path

class StageNotFoundException(Exception):
    pass

@dataclass
class StageState:
    status: str
    attempt: int
    last_error_hash: Optional[str] = None
    input_hash: Optional[str] = None
    package_hash: Optional[str] = None
    runtime_hash: Optional[str] = None
    git_head: Optional[str] = None
    validator_hashes: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "StageState":
        return cls(
            status=data["status"],
            attempt=data["attempt"],
            last_error_hash=data.get("last_error_hash"),
            input_hash=data.get("input_hash"),
            package_hash=data.get("package_hash"),
            runtime_hash=data.get("runtime_hash"),
            git_head=data.get("git_head"),
            validator_hashes=data.get("validator_hashes", {})
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "attempt": self.attempt,
            "last_error_hash": self.last_error_hash,
            "input_hash": self.input_hash,
            "package_hash": self.package_hash,
            "runtime_hash": self.runtime_hash,
            "git_head": self.git_head,
            "validator_hashes": self.validator_hashes
        }

@dataclass
class Checkpoint:
    checkpoint_schema_version: str
    task_id: str
    run_id: str
    run_status: str
    stages: Dict[str, StageState]
    stage_graph_version: str = "1.0"
    approved_execution_input_commit: Optional[str] = None
    pre_run_approval_commit: Optional[str] = None
    worktree_head_at_execution: Optional[str] = None
    worktree_digest: Optional[str] = None
    contract_file_sha256: Optional[str] = None
    contract_hash: Optional[str] = None
    requirement_version: int = 1
    context_snapshot_id: Optional[str] = None
    validator_hashes: Dict[str, str] = field(default_factory=dict)
    execution_lease: Optional[str] = None
    last_completed_step: Optional[str] = None
    sealed_at_utc: Optional[str] = None
    repair_of_run_id: Optional[str] = None
    repair_iteration: int = 0
    revision: int = 1
    architecture_detection: Dict[str, Any] = field(default_factory=dict)

    def stage(self, stage_name: str) -> StageState:
        if stage_name not in self.stages:
            raise StageNotFoundException(f"CHECKPOINT_STAGE_GRAPH_MISMATCH: stage={stage_name}")
        return self.stages[stage_name]

    @classmethod
    def load_and_validate(cls, checkpoint_path: Path, schema_path: Path) -> "Checkpoint":
        if not checkpoint_path.exists():
            raise FileNotFoundError(f"Checkpoint file not found: {checkpoint_path}")
        
        with open(checkpoint_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            
        with open(schema_path, "r", encoding="utf-8") as sf:
            schema = json.load(sf)
            
        try:
            jsonschema.validate(instance=data, schema=schema)
        except jsonschema.ValidationError as e:
            raise ValueError(f"CHECKPOINT_SCHEMA_INVALID: {e.message}")
            
        stages = {
            name: StageState.from_dict(val)
            for name, val in data["stages"].items()
        }
        
        return cls(
            checkpoint_schema_version=data["checkpoint_schema_version"],
            task_id=data["task_id"],
            run_id=data["run_id"],
            run_status=data["run_status"],
            stages=stages,
            stage_graph_version=data.get("stage_graph_version", "1.0"),
            approved_execution_input_commit=data.get("approved_execution_input_commit"),
            pre_run_approval_commit=data.get("pre_run_approval_commit"),
            worktree_head_at_execution=data.get("worktree_head_at_execution"),
            worktree_digest=data.get("worktree_digest"),
            contract_file_sha256=data.get("contract_file_sha256"),
            contract_hash=data.get("contract_hash"),
            requirement_version=data.get("requirement_version", 1),
            context_snapshot_id=data.get("context_snapshot_id"),
            validator_hashes=data.get("validator_hashes", {}),
            execution_lease=data.get("execution_lease"),
            last_completed_step=data.get("last_completed_step"),
            sealed_at_utc=data.get("sealed_at_utc"),
            repair_of_run_id=data.get("repair_of_run_id"),
            repair_iteration=data.get("repair_iteration", 0),
            revision=data.get("revision", 1),
            architecture_detection=data.get("architecture_detection", {})
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "checkpoint_schema_version": self.checkpoint_schema_version,
            "stage_graph_version": self.stage_graph_version,
            "task_id": self.task_id,
            "run_id": self.run_id,
            "run_status": self.run_status,
            "approved_execution_input_commit": self.approved_execution_input_commit,
            "pre_run_approval_commit": self.pre_run_approval_commit,
            "worktree_head_at_execution": self.worktree_head_at_execution,
            "worktree_digest": self.worktree_digest,
            "contract_file_sha256": self.contract_file_sha256,
            "contract_hash": self.contract_hash,
            "requirement_version": self.requirement_version,
            "context_snapshot_id": self.context_snapshot_id,
            "validator_hashes": self.validator_hashes,
            "execution_lease": self.execution_lease,
            "last_completed_step": self.last_completed_step,
            "sealed_at_utc": self.sealed_at_utc,
            "repair_of_run_id": self.repair_of_run_id,
            "repair_iteration": self.repair_iteration,
            "revision": self.revision,
            "stages": {name: stage.to_dict() for name, stage in self.stages.items()},
            "architecture_detection": self.architecture_detection
        }
