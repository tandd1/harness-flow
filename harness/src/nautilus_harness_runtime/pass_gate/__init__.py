"""
Nautilus Harness Runtime (NHR) Universal PASS Gate Package.
Complete implementation of all 10 Stages (P1.1 to P1.10).
"""

from nautilus_harness_runtime.pass_gate.result_model import OverallResult, EvaluationReport, RuleResult
from nautilus_harness_runtime.pass_gate.project_profile import ProjectProfile
from nautilus_harness_runtime.pass_gate.project_profile_schema import ProjectProfileSchemaValidator, ProjectProfileValidationError
from nautilus_harness_runtime.pass_gate.phase_contract import PhaseContract, PhaseEntryResult, PhaseEvaluationResult
from nautilus_harness_runtime.pass_gate.phase_contract_schema import PhaseContractSchemaValidator, PhaseContractValidationError
from nautilus_harness_runtime.pass_gate.task_contract_schema import TaskContractSchemaValidator, TaskContractValidationError
from nautilus_harness_runtime.pass_gate.contract_freeze_service import ContractFreezeService
from nautilus_harness_runtime.pass_gate.prepare_validator import PrepareValidator
from nautilus_harness_runtime.pass_gate.evidence_collector import EvidenceCollector
from nautilus_harness_runtime.pass_gate.contamination_detector import ContaminationDetector
from nautilus_harness_runtime.pass_gate.adapter_interface import (
    BaseBackendAdapter, DisposablePostgresAdapter, DisposableSqliteAdapter,
    PytestRunnerAdapter, BackendAdapterRegistry
)
from nautilus_harness_runtime.pass_gate.state_inferencer import StateInferencer
from nautilus_harness_runtime.pass_gate.amendment_protocol import AmendmentProtocol, AmendmentProtocolValidationError
from nautilus_harness_runtime.pass_gate.universal_policy import UniversalPolicyEngine

__all__ = [
    "OverallResult",
    "EvaluationReport",
    "RuleResult",
    "ProjectProfile",
    "ProjectProfileSchemaValidator",
    "ProjectProfileValidationError",
    "PhaseContract",
    "PhaseEntryResult",
    "PhaseEvaluationResult",
    "PhaseContractSchemaValidator",
    "PhaseContractValidationError",
    "TaskContractSchemaValidator",
    "TaskContractValidationError",
    "ContractFreezeService",
    "PrepareValidator",
    "EvidenceCollector",
    "ContaminationDetector",
    "BaseBackendAdapter",
    "DisposablePostgresAdapter",
    "DisposableSqliteAdapter",
    "PytestRunnerAdapter",
    "BackendAdapterRegistry",
    "StateInferencer",
    "AmendmentProtocol",
    "AmendmentProtocolValidationError",
    "UniversalPolicyEngine",
]
