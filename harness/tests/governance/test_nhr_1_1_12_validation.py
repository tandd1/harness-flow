import json
import pytest
import shutil
import tempfile
import yaml
from pathlib import Path
from unittest.mock import patch

from nautilus_harness_runtime.application.context_preparation_service import ContextPreparationService
from nautilus_harness_runtime.owner_close_service import OwnerCloseService
from nautilus_harness_runtime.application.invalidation_service import InvalidationService
from nautilus_harness_runtime.errors import PolicyViolationError, ContractValidationError
from nautilus_harness_runtime.models.checkpoint import Checkpoint, StageState
from nautilus_harness_runtime.checkpoint_store import CheckpointStore

@pytest.fixture
def temp_workspace():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        
        # Scaffold basic directories
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)
        phase_packages_dir = tmp_path / "phase_packages" / "TASK-123" / "v1.0.0"
        phase_packages_dir.mkdir(parents=True)
        
        harness_dir = tmp_path / "harness"
        harness_dir.mkdir()
        schemas_dir = harness_dir / "schemas"
        schemas_dir.mkdir()
        config_dir = harness_dir / "config"
        config_dir.mkdir()
        
        # Copy schemas from real project
        real_root = Path(__file__).resolve().parents[3]
        shutil.copy2(real_root / "harness" / "schemas" / "task_contract.schema.json", schemas_dir / "task_contract.schema.json")
        shutil.copy2(real_root / "harness" / "schemas" / "stage_graph.schema.json", schemas_dir / "stage_graph.schema.json")
        shutil.copy2(real_root / "harness" / "schemas" / "command_manifest.schema.json", schemas_dir / "command_manifest.schema.json")
        shutil.copy2(real_root / "harness" / "schemas" / "documentation_contract.schema.json", schemas_dir / "documentation_contract.schema.json")
        shutil.copy2(real_root / "harness" / "schemas" / "evidence_contract.schema.json", schemas_dir / "evidence_contract.schema.json")
        
        # Write program_registry.yaml
        with open(config_dir / "program_registry.yaml", "w", encoding="utf-8") as f:
            yaml.safe_dump({"allowed_programs": ["NVA-2", "NHR-1"]}, f)
            
        yield tmp_path

def test_nhr_validation_flow(temp_workspace):
    # Setup mock contract
    contract = {
        "task_id": "TASK-123",
        "objective": "Test",
        "program_id": "NVA-2",
        "phase_id": "NVA-2E",
        "task_kind": "PRODUCT_RUNTIME_CHANGE",
        "execution_mode": "AUTHORING",
        "risk_lane": "normal",
        "allowed_paths": ["src/strategy/**"],
        "forbidden_paths": [],
        "allowed_databases": [],
        "input_commits": {
            "approved_execution_input_commit": "abc",
            "pre_run_approval_commit": "abc"
        },
        "verification_command_ids": ["cmd_1"],
        "repair_policy": {
            "auto_repair_allowed": False,
            "max_repair_iterations": 0,
            "allowed_paths": [],
            "forbidden_paths": []
        },
        "goal_contract": {
            "goal_id": "G-1",
            "completion_mode": "STRICT_ALL_GATES",
            "required_metrics": {},
            "forbidden_artifact_values": [],
            "phase_validator": {"argv": []},
            "repair": {"max_iterations": 0, "allowed_paths": []}
        },
        "successor_dependencies": [],
        "closure_mode": "STRICT_ENFORCED"
    }
    
    package_dir = temp_workspace / "phase_packages" / "TASK-123" / "v1.0.0"
    with open(package_dir / "task_contract.json", "w") as f:
        json.dump(contract, f)
        
    # Write command_manifest.yaml
    with open(package_dir / "command_manifest.yaml", "w") as f:
        yaml.safe_dump({
            "commands": {
                "cmd_1": {"type": "python_script", "script": "verify.py", "cwd": ".", "timeout_seconds": 10}
            }
        }, f)
        
    # Write stage_graph.yaml
    with open(package_dir / "stage_graph.yaml", "w") as f:
        yaml.safe_dump({
            "preflight": {"depends_on": [], "commands": []},
            "prepare": {"depends_on": ["preflight"], "commands": ["cmd_1"]}
        }, f)

    service = ContextPreparationService(temp_workspace)

    # Test T11: Invalid program_id
    contract["program_id"] = "INVALID"
    with open(package_dir / "task_contract.json", "w") as f:
        json.dump(contract, f)
    with pytest.raises(ContractValidationError, match="PROGRAM_ID_NOT_IN_REGISTRY"):
        service._validate_package_schemas("TASK-123", package_dir)
        
    # Test T12: Command ID not in manifest
    contract["program_id"] = "NVA-2"
    contract["verification_command_ids"] = ["missing_cmd"]
    with open(package_dir / "task_contract.json", "w") as f:
        json.dump(contract, f)
    with pytest.raises(ContractValidationError, match="COMMAND_NOT_IN_MANIFEST"):
        service._validate_package_schemas("TASK-123", package_dir)
        
    # Fix back to valid
    contract["verification_command_ids"] = ["cmd_1"]
    with open(package_dir / "task_contract.json", "w") as f:
        json.dump(contract, f)
    # Validate should pass now
    service._validate_package_schemas("TASK-123", package_dir)

def test_workspace_lock_behavior(temp_workspace):
    # Test T04: Workspace freeze lock behavior
    from nautilus_harness_runtime.workspace_lock import assert_workspace_not_frozen
    
    # Create a lock for task_A
    lock_file = temp_workspace / "harness" / "generated" / "workspace_freeze.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_file, "w") as f:
        json.dump({"task_id": "TASK-A"}, f)
        
    # Checking for TASK-A should pass
    assert_workspace_not_frozen(temp_workspace, "TASK-A")
    
    # Checking for TASK-B should raise PolicyViolationError
    with pytest.raises(PolicyViolationError, match="WORKSPACE_FROZEN"):
        assert_workspace_not_frozen(temp_workspace, "TASK-B")

def test_background_writer_and_close_idempotency(temp_workspace):
    closer = OwnerCloseService(temp_workspace)
    
    # Setup reports dir & run for CLOSE prepare
    run_dir = temp_workspace / "reports" / "TASK-123" / "run_1"
    run_dir.mkdir(parents=True, exist_ok=True)
    stages = {"prepare": StageState(status="PASS", attempt=1)}
    checkpoint = Checkpoint(
        checkpoint_schema_version="1.0",
        stage_graph_version="1.0",
        task_id="TASK-123",
        run_id="run_1",
        run_status="RUN_CREATED",
        stages=stages
    )
    store = CheckpointStore(run_dir)
    store.save_checkpoint(checkpoint)
    
    # Mock _assert_no_background_writers to simulate background writer
    with patch.object(closer, '_assert_no_background_writers') as mock_assert:
        mock_assert.side_effect = PolicyViolationError("BACKGROUND_WRITER_DETECTED", "BACKGROUND_WRITER_DETECTED")
        
        # Test T03: Background writer running during close prepare
        with pytest.raises(PolicyViolationError, match="BACKGROUND_WRITER_DETECTED"):
            closer.close_phase("TASK-123", "prepare")
            
        # Ensure lock file is cleaned up after failure
        lock_file = temp_workspace / "harness" / "generated" / "workspace_freeze.lock"
        assert not lock_file.exists()

def test_run_invalidation_immutable(temp_workspace):
    # Setup reports dir for invalidation
    run_dir = temp_workspace / "reports" / "TASK-123" / "run_1"
    run_dir.mkdir(parents=True, exist_ok=True)
    
    # Write checkpoint
    stages = {"prepare": StageState(status="PASS", attempt=1)}
    checkpoint = Checkpoint(
        checkpoint_schema_version="1.0",
        stage_graph_version="1.0",
        task_id="TASK-123",
        run_id="run_1",
        run_status="READY_FOR_FINAL_COMMIT",
        stages=stages
    )
    store = CheckpointStore(run_dir)
    store.save_checkpoint(checkpoint)
    
    # Write dummy evidence files
    verdict_file = run_dir / "closure_verdict.json"
    verdict_file.write_text("{}", encoding="utf-8")
    seal_file = run_dir / "run_seal.json"
    seal_file.write_text("{}", encoding="utf-8")
    
    # Test T07: run-invalidate on sealed/active run
    invalidation_service = InvalidationService(temp_workspace)
    
    with patch.object(invalidation_service, '_get_git_head', return_value="fake_commit"):
        invalidation_service.invalidate_run("TASK-123", "run_1", "Testing invalidation")
        
    # Check evidence files are NOT deleted
    assert verdict_file.exists()
    assert seal_file.exists()
    
    # Check checkpoint status updated to INVALIDATED
    checkpoint = store.load_checkpoint()
    assert checkpoint.run_status == "INVALIDATED"
    
    # Check journal has audit entry
    journal_file = run_dir / "execution_journal.jsonl"
    assert journal_file.exists()
    with open(journal_file, "r") as f:
        journal_lines = [json.loads(line) for line in f if line.strip()]
    assert any(entry.get("step_id") == "INVALIDATED" and entry.get("reason") == "Testing invalidation" for entry in journal_lines)
