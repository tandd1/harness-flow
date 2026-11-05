from enum import IntEnum

"""
platform/nautilus_harness_runtime/errors.py
"""

class HarnessRuntimeError(Exception):
    """Base exception for Nautilus Harness Runtime."""
    def __init__(self, message: str, code: str = "GENERIC_ERROR"):
        super().__init__(message)
        self.message = message
        self.code = code

class ExecutionBindingImmutableError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "EXECUTION_BINDING_IMMUTABLE"):
        super().__init__(message, code)

class ContractValidationError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "CONTRACT_VALIDATION_FAILED"):
        super().__init__(message, code)

class PackageValidationError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "PACKAGE_VALIDATION_FAILED"):
        super().__init__(message, code)

class PolicyViolationError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "POLICY_VIOLATION"):
        super().__init__(message, code)

class StageExecutionError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "STAGE_EXECUTION_FAILED"):
        super().__init__(message, code)

class ChallengeFailureError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "CHALLENGE_FAILED"):
        super().__init__(message, code)

class SealVerificationError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "SEAL_VERIFICATION_FAILED"):
        super().__init__(message, code)

class SecretLeakDetectedError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "SECRET_LEAK_DETECTED"):
        super().__init__(message, code)

class PhaseBoundaryError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "PHASE_BOUNDARY_VIOLATION"):
        super().__init__(message, code)

class DatabaseSafetyViolationError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "TEST_DATABASE_SAFETY_VIOLATION"):
        super().__init__(message, code)

# P3 Repository & Database Machine-Readable Errors
class TaskNotFoundError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "TASK_NOT_FOUND"):
        super().__init__(message, code)

class TaskAliasNotFoundError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "TASK_ALIAS_NOT_FOUND"):
        super().__init__(message, code)

class TaskAliasAmbiguousError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "TASK_ALIAS_AMBIGUOUS"):
        super().__init__(message, code)

class TaskAliasCycleError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "TASK_ALIAS_CYCLE"):
        super().__init__(message, code)

class TaskIdConflictError(PolicyViolationError):
    def __init__(self, message: str, code: str = "TASK_ID_CONFLICT"):
        super().__init__(message, code)

class PlanHashConflictError(PolicyViolationError):
    def __init__(self, message: str, code: str = "PLAN_HASH_CONFLICT"):
        super().__init__(message, code)

class IdentityCollisionError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "IDENTITY_COLLISION"):
        super().__init__(message, code)

class ManyToOneConflictError(IdentityCollisionError):
    def __init__(self, message: str, code: str = "MANY_TO_ONE_CONFLICT"):
        super().__init__(message, code)

class StaleAliasError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "STALE_ALIAS"):
        super().__init__(message, code)

class OrphanEvidenceError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "ORPHAN_EVIDENCE"):
        super().__init__(message, code)

class QuarantinedTaskCanonicalVetoError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "QUARANTINED_TASK_CANONICAL_VETO"):
        super().__init__(message, code)

class ImmutableEvidenceHashMismatchError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "IMMUTABLE_EVIDENCE_HASH_MISMATCH"):
        super().__init__(message, code)

class DuplicateOperationError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "DUPLICATE_OPERATION"):
        super().__init__(message, code)

class InvalidStateTransitionError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "INVALID_STATE_TRANSITION"):
        super().__init__(message, code)

class TransactionRolledBackError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "TRANSACTION_ROLLED_BACK"):
        super().__init__(message, code)

class SelectedRunAuthorityError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "SELECTED_RUN_AUTHORITY_VIOLATION"):
        super().__init__(message, code)

class IdempotencyPayloadConflictError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "IDEMPOTENCY_PAYLOAD_CONFLICT"):
        super().__init__(message, code)

class ConcurrentModificationError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "CONCURRENT_MODIFICATION"):
        super().__init__(message, code)

class DatabaseUnavailableError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "DATABASE_UNAVAILABLE"):
        super().__init__(message, code)

class DatabasePrivilegeDeniedError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "DATABASE_PRIVILEGE_DENIED"):
        super().__init__(message, code)

class RepositoryContractViolationError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "REPOSITORY_CONTRACT_VIOLATION"):
        super().__init__(message, code)

# P4 Projection Machine-Readable Errors
class ProjectionStaleError(PolicyViolationError):
    def __init__(self, message: str, code: str = "PROJECTION_STALE"):
        super().__init__(message, code)

class ProjectionSchemaMismatchError(PolicyViolationError):
    def __init__(self, message: str, code: str = "PROJECTION_SCHEMA_MISMATCH"):
        super().__init__(message, code)

class ProjectionCorruptedError(PolicyViolationError):
    def __init__(self, message: str, code: str = "PROJECTION_CORRUPTED"):
        super().__init__(message, code)

class ProjectionCheckpointAheadError(PolicyViolationError):
    def __init__(self, message: str, code: str = "PROJECTION_CHECKPOINT_AHEAD"):
        super().__init__(message, code)

class ProjectionLeaseLostError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "PROJECTION_LEASE_LOST"):
        super().__init__(message, code)

class ProjectionReconcileFailedError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "PROJECTION_RECONCILE_FAILED"):
        super().__init__(message, code)

class ProjectionEventApplyFailedError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "PROJECTION_EVENT_APPLY_FAILED"):
        super().__init__(message, code)

class ProjectionFileLockedError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "PROJECTION_FILE_LOCKED"):
        super().__init__(message, code)

class ProjectionRebuildFailedError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "PROJECTION_REBUILD_FAILED"):
        super().__init__(message, code)

class ProjectionRebuildValidationFailedError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "PROJECTION_REBUILD_VALIDATION_FAILED"):
        super().__init__(message, code)

class ProjectionGenerationMismatchError(PolicyViolationError):
    def __init__(self, message: str, code: str = "PROJECTION_GENERATION_MISMATCH"):
        super().__init__(message, code)

class ProjectionRebuildRequiredError(PolicyViolationError):
    def __init__(self, message: str, code: str = "PROJECTION_REBUILD_REQUIRED"):
        super().__init__(message, code)

class ProjectionBarrierError(PolicyViolationError):
    def __init__(self, message: str, code: str = "PROJECTION_BARRIER_FAILED"):
        super().__init__(message, code)

class ProjectionQueryFailedError(PolicyViolationError):
    def __init__(self, message: str, code: str = "PROJECTION_QUERY_FAILED"):
        super().__init__(message, code)

class ProjectionSourceDriftError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "PROJECTION_SOURCE_DRIFT"):
        super().__init__(message, code)


# P5 Lifecycle State Machine Machine-Readable Errors
class LifecycleBootstrapRequiredError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "LIFECYCLE_BOOTSTRAP_REQUIRED"):
        super().__init__(message, code)

class LifecycleStaleReceiptError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "LIFECYCLE_STALE_RECEIPT"):
        super().__init__(message, code)

class LifecycleExecutionFailedError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "LIFECYCLE_EXECUTION_FAILED"):
        super().__init__(message, code)

class LifecycleProjectionStaleError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "LIFECYCLE_PROJECTION_STALE"):
        super().__init__(message, code)

class LifecycleTaskBlockedError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "LIFECYCLE_TASK_BLOCKED"):
        super().__init__(message, code)

class LifecycleInvalidTransitionError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "LIFECYCLE_INVALID_TRANSITION"):
        super().__init__(message, code)

class LifecycleOwnerApprovalMissingError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "LIFECYCLE_OWNER_APPROVAL_MISSING"):
        super().__init__(message, code)

class LifecycleClosureIncompleteError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "LIFECYCLE_CLOSURE_INCOMPLETE"):
        super().__init__(message, code)

class LifecycleConcurrencyConflictError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "LIFECYCLE_CONCURRENCY_COLLISION"):
        super().__init__(message, code)

class LifecycleIdempotencyConflictError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "LIFECYCLE_IDEMPOTENCY_CONFLICT"):
        super().__init__(message, code)


# P0 Architecture Governance & Context Manifest Guard Errors
class WorktreeBoundaryViolationError(PolicyViolationError):
    def __init__(self, message: str, code: str = "WORKTREE_BOUNDARY_VIOLATION"):
        super().__init__(message, code)

class BranchBoundaryViolationError(PolicyViolationError):
    def __init__(self, message: str, code: str = "BRANCH_BOUNDARY_VIOLATION"):
        super().__init__(message, code)

class HeadStateViolationError(PolicyViolationError):
    def __init__(self, message: str, code: str = "HEAD_STATE_VIOLATION"):
        super().__init__(message, code)

class OutOfScopeMutationError(PolicyViolationError):
    def __init__(self, message: str, code: str = "OUT_OF_SCOPE_MUTATION"):
        super().__init__(message, code)

class LeaseExpiredOrStaleError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "LEASE_EXPIRED_OR_STALE"):
        super().__init__(message, code)

class ArtifactNotFoundError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "ARTIFACT_NOT_FOUND"):
        super().__init__(message, code)

class ArtifactContextMismatchError(HarnessRuntimeError):
    def __init__(self, message: str, code: str = "ARTIFACT_CONTEXT_MISMATCH"):
        super().__init__(message, code)

class ManifestIntegrityCompromisedError(PolicyViolationError):
    def __init__(self, message: str, code: str = "MANIFEST_INTEGRITY_COMPROMISED"):
        super().__init__(message, code)


class HarnessExitCode(IntEnum):
    SUCCESS = 0
    TASK_NOT_FOUND = 70
    PROJECTION_STALE = 71
    CONTRACT_NOT_FOUND = 72
    DOCUMENT_MANIFEST_NOT_FOUND = 73
    RUNTIME_RESOLUTION_FAILED = 74
    EXECUTION_RECEIPT_MISSING = 75
    NO_RUN_CREATED = 76
    HARNESS_NO_OP = 77
    BINARY_EXECUTION_FAILED = 78
    PROGRAM_CONTEXT_NOT_FOUND = 79
    PREPARE_REQUIRED = 80
    PREPARE_STALE = 81
    PREPARE_INVALID = 82
    TASK_BLOCKED = 84
    INVALID_TRANSITION = 85
    OWNER_APPROVAL_REQUIRED = 86
    CLOSURE_INCOMPLETE = 87
    CONCURRENCY_COLLISION = 88
    IDEMPOTENCY_CONFLICT = 89


