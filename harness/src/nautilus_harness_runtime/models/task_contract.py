"""
platform/nautilus_harness_runtime/models/task_contract.py
"""
import json
import jsonschema
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from pathlib import Path
from nautilus_harness_runtime.errors import ContractValidationError

@dataclass(frozen=True)
class CanonicalContextEntry:
    id: str
    path: str
    schema: str
    required_for_tags: List[str]
    update_when: List[str]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CanonicalContextEntry":
        return cls(
            id=data["id"],
            path=data["path"],
            schema=data["schema"],
            required_for_tags=data["required_for_tags"],
            update_when=data["update_when"]
        )

@dataclass(frozen=True)
class GoalContract:
    goal_id: str
    completion_mode: str
    required_metrics: Dict[str, Any] = field(default_factory=dict)
    forbidden_artifact_values: List[Dict[str, Any]] = field(default_factory=list)
    phase_validator: Dict[str, Any] = field(default_factory=dict)
    repair: Optional[Dict[str, Any]] = None

@dataclass(frozen=True)
class RepairPolicy:
    auto_repair_allowed: bool
    max_repair_iterations: int
    allowed_paths: List[str]
    forbidden_paths: List[str]

@dataclass(frozen=True)
class TaskContract:
    task_id: str
    task_kind: str
    objective: str
    execution_mode: str
    allowed_paths: List[str]
    forbidden_paths: List[str]
    allowed_databases: List[str]
    input_commits: Dict[str, str]
    verification_command_ids: List[str]
    repair_policy: RepairPolicy
    goal_contract: GoalContract
    successor_dependencies: List[Dict[str, Any]]
    closure_mode: str
    tags: List[str] = field(default_factory=list)
    runtime_release_id: Optional[str] = None
    canonical_context: List[CanonicalContextEntry] = field(default_factory=list)
    database_change: Dict[str, Any] = field(default_factory=dict)
    cross_module_impact: Dict[str, Any] = field(default_factory=dict)
    context_snapshot_id: Optional[str] = None
    requirement_version: int = 1
    program_id: Optional[str] = None
    phase_id: Optional[str] = None
    documentation: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def load_and_validate(cls, contract_path: Path, schema_path: Path = None) -> "TaskContract":
        if not contract_path.exists():
            raise FileNotFoundError(f"Contract file not found: {contract_path}")
        
        schema = None
        if schema_path and schema_path.exists():
            with open(schema_path, "r", encoding="utf-8") as sf:
                schema = json.load(sf)
        else:
            from nautilus_harness_runtime.resource_resolver import load_json_schema
            try:
                schema = load_json_schema("task_contract.schema.json", root_dir=contract_path.parent.parent.parent)
            except Exception as e:
                raise FileNotFoundError(f"Failed to load task contract schema from disk or resources: {e}")
            
        if contract_path.suffix == ".json":
            with open(contract_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        else:
            import yaml
            with open(contract_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
                
        # Validate schema
        try:
            jsonschema.validate(instance=data, schema=schema)
        except jsonschema.ValidationError as e:
            # Construct a clear path and message
            path_str = "$. " + ".".join(map(str, e.absolute_path))
            raise ContractValidationError(
                f"TASK_CONTRACT_SCHEMA_INVALID: path={path_str} expected={e.validator} actual={e.message}"
            )
        # SLSA Metadata Boundary Invariant:
        # Task contract must not claim ownership over docs/governance/**
        for p in data.get("allowed_paths", []):
            if p.startswith("docs/governance") or p.startswith("docs/governance/"):
                raise ContractValidationError(
                    f"TASK_CONTRACT_METADATA_BOUNDARY_VIOLATION: allowed_paths cannot contain governance path '{p}'. "
                    f"Governance artifacts are exclusively managed by Harness Runtime."
                )
            
        # Parse fields into typed models
        rp_data = data["repair_policy"]
        repair_policy = RepairPolicy(
            auto_repair_allowed=rp_data["auto_repair_allowed"],
            max_repair_iterations=rp_data["max_repair_iterations"],
            allowed_paths=rp_data["allowed_paths"],
            forbidden_paths=rp_data["forbidden_paths"]
        )

        gc_data = data["goal_contract"]
        goal_contract = GoalContract(
            goal_id=gc_data["goal_id"],
            completion_mode=gc_data["completion_mode"],
            required_metrics=gc_data.get("required_metrics", {}),
            forbidden_artifact_values=gc_data.get("forbidden_artifact_values", []),
            phase_validator=gc_data.get("phase_validator", {}),
            repair=gc_data.get("repair")
        )

        canon_context = [
            CanonicalContextEntry.from_dict(entry)
            for entry in data.get("canonical_context", [])
        ]

        return cls(
            task_id=data["task_id"],
            task_kind=data["task_kind"],
            objective=data["objective"],
            execution_mode=data["execution_mode"],
            allowed_paths=data["allowed_paths"],
            forbidden_paths=data["forbidden_paths"],
            allowed_databases=data["allowed_databases"],
            input_commits=data["input_commits"],
            verification_command_ids=data["verification_command_ids"],
            repair_policy=repair_policy,
            goal_contract=goal_contract,
            successor_dependencies=data["successor_dependencies"],
            closure_mode=data["closure_mode"],
            tags=data.get("tags", []),
            runtime_release_id=data.get("runtime_release_id"),
            canonical_context=canon_context,
            database_change=data.get("database_change", {}),
            cross_module_impact=data.get("cross_module_impact", {}),
            context_snapshot_id=data.get("context_snapshot_id"),
            requirement_version=data.get("requirement_version", 1),
            program_id=data.get("program_id"),
            phase_id=data.get("phase_id"),
            documentation=data.get("documentation", {})
        )

    def to_dict(self) -> Dict[str, Any]:
        from dataclasses import asdict
        return asdict(self)
