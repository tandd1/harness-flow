"""
platform/nautilus_harness_runtime/models.py
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

@dataclass
class RuntimeRequirement:
    release_id: str
    executable_sha256: str
    signer_thumbprint: str

@dataclass
class RepairPolicy:
    auto_repair_allowed: bool
    max_command_retries: int
    max_stage_repair_attempts: int
    max_same_root_cause_attempts: int
    allowed_paths: List[str]
    forbidden_paths: List[str]

@dataclass
class MetricSource:
    id: str
    artifact: str
    root: str

@dataclass
class GoalContract:
    completion_mode: str
    metric_sources: List[MetricSource] = field(default_factory=list)

@dataclass
class VerificationCommand:
    argv: List[str]
    cwd: Optional[str] = None
    timeout_secs: int = 300
    expected_tests: int = 0
    allowed_skips: int = 0

@dataclass
class TaskContract:
    schema_version: int
    task_id: str
    task_type: str
    objective: str
    risk_lane: str
    execution_mode: str
    allowed_paths: List[str]
    forbidden_paths: List[str]
    allowed_side_effects: List[str]
    forbidden_actions: List[str]
    approved_execution_input_commit: str
    runtime_requirement: RuntimeRequirement
    repair_policy: RepairPolicy
    goal_contract: GoalContract
    verification_commands: List[VerificationCommand] = field(default_factory=list)
    stage_graph: Dict[str, Any] = field(default_factory=dict)
    
@dataclass
class StageCheckpoint:
    stage_id: str
    status: str  # PENDING, RUNNING, PASS, FAIL, REPAIRING, STALE, BLOCKED
    attempt: int
    input_hash: Optional[str] = None
    output_hash: Optional[str] = None
    runtime_hash: Optional[str] = None
    package_hash: Optional[str] = None
    validator_hashes: Dict[str, str] = field(default_factory=dict)
    git_head: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    evidence: List[str] = field(default_factory=list)
    side_effects: List[str] = field(default_factory=list)
    failure_code: Optional[str] = None
    root_cause_id: Optional[str] = None
