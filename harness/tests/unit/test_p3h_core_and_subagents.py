import pytest
from nautilus_harness_runtime.agents.authority import SubagentAuthorityEnforcer
from nautilus_harness_runtime.errors import PolicyViolationError

def test_subagent_delegation_forbidden():
    enforcer = SubagentAuthorityEnforcer()
    invalid_manifest = {
        "agent_id": "test-subagent",
        "parent_run_id": "run-001",
        "task_id": "nhr-1-1-18-test",
        "delegation": {
            "may_delegate": True,
            "max_depth": 1
        }
    }
    with pytest.raises(PolicyViolationError) as exc:
        enforcer.validate_capability_manifest(invalid_manifest)
    assert exc.value.code == "SUBAGENT_DELEGATION_FORBIDDEN"

def test_subagent_commit_mismatch_rejected():
    enforcer = SubagentAuthorityEnforcer()
    manifest = {
        "allowed_paths": ["harness/core/repositories/*"],
        "execution": {"input_hash": "hash-123"}
    }
    receipt = {
        "assigned_commit": "1111111111111111111111111111111111111111",
        "input_hash": "hash-123",
        "files_changed": ["harness/core/repositories/harness_repository.py"]
    }
    current_commit = "2222222222222222222222222222222222222222"
    with pytest.raises(PolicyViolationError) as exc:
        enforcer.validate_receipt(receipt, manifest, current_commit)
    assert exc.value.code == "SUBAGENT_COMMIT_MISMATCH"

def test_subagent_scope_violation_rejected():
    enforcer = SubagentAuthorityEnforcer()
    manifest = {
        "allowed_paths": ["harness/core/repositories/*"],
        "execution": {"input_hash": "hash-123"}
    }
    receipt = {
        "assigned_commit": "1111111111111111111111111111111111111111",
        "input_hash": "hash-123",
        "files_changed": ["harness/config/runtime_registry.yaml"]
    }
    current_commit = "1111111111111111111111111111111111111111"
    with pytest.raises(PolicyViolationError) as exc:
        enforcer.validate_receipt(receipt, manifest, current_commit)
    assert exc.value.code == "SUBAGENT_SCOPE_VIOLATION"

def test_subagent_valid_receipt_accepted():
    enforcer = SubagentAuthorityEnforcer()
    manifest = {
        "allowed_paths": ["harness/core/repositories/*"],
        "execution": {"input_hash": "hash-123"}
    }
    receipt = {
        "assigned_commit": "1111111111111111111111111111111111111111",
        "input_hash": "hash-123",
        "files_changed": ["harness/core/repositories/harness_repository.py"]
    }
    current_commit = "1111111111111111111111111111111111111111"
    # Should pass without error
    enforcer.validate_receipt(receipt, manifest, current_commit)
