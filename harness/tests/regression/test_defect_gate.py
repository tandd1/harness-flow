import os
import pytest
import yaml
from pathlib import Path
from unittest.mock import patch
from nautilus_harness_runtime.application.defect_gate_service import DefectGateService
from nautilus_harness_runtime.application.defect_gate_cli_service import DefectGateCliService
from nautilus_harness_runtime.application.doctor_service import DoctorService
from nautilus_harness_runtime.adapters.database_adapter import DatabaseAdapter
from nautilus_harness_runtime.errors import PolicyViolationError

ROOT = Path(__file__).resolve().parents[3]

def test_defect_gate_classification_and_blockade():
    defect_gate = DefectGateService(ROOT)
    
    # 1. Non-core defect classification
    classification = defect_gate.record_and_classify_failure(
        task_id="story-auto-20260716-nhr-smoke-test-dg",
        stage="cycle",
        command_id="some_query",
        exit_code=1,
        exception_type="DatabaseError",
        error_code="TEST_DATABASE_SAFETY_VIOLATION"
    )
    assert classification == "ENVIRONMENT_CONFIGURATION"
    
    # 2. Core defect candidate detection (which should raise blockade error)
    with pytest.raises(PolicyViolationError) as excinfo:
        defect_gate.record_and_classify_failure(
            task_id="story-auto-20260716-nhr-smoke-test-dg",
            stage="cycle",
            command_id="parse_graph",
            exit_code=1,
            exception_type="TypeError",
            error_code="COMMAND_ARGV_INVALID",
            stack_origin_path="harness/src/nautilus_harness_runtime/cli.py"
        )
        
    assert "BLOCKED_BY_CORE_DEFECT_CANDIDATE" in str(excinfo.value)
    
    # Check that candidate record was scaffolded as UNCLASSIFIED
    candidates_dir = ROOT / "harness" / "defects" / "candidates"
    candidate_files = list(candidates_dir.glob("CORE-DEFECT-*.yaml"))
    assert len(candidate_files) > 0
    
    with open(candidate_files[0], "r", encoding="utf-8") as f:
        c_data = yaml.safe_load(f)
    assert c_data.get("classification") == "UNCLASSIFIED"
    assert c_data.get("suspected_classification") == "CORE_DEFECT_CANDIDATE"
    assert c_data.get("core_modification_allowed") is False
    assert c_data.get("generic_reproduction_status") == "NOT_RUN"
    
    # Clean up scaffolded candidate
    for f in candidate_files:
        f.unlink()
        
    # Clean up reports failure file
    reports_dir = ROOT / "reports" / "story-auto-20260716-nhr-smoke-test-dg"
    if reports_dir.exists():
        import shutil
        shutil.rmtree(reports_dir)


def test_database_safety_guard_matrix():
    adapter = DatabaseAdapter()
    
    # Scenario A: env test is false (Safety Violations)
    with patch.dict(os.environ, {"HARNESS_TEST_DATABASE": "false", "POSTGRES_HOST": "127.0.0.1", "POSTGRES_USER": "postgres"}):
        with pytest.raises(PolicyViolationError):
            adapter.execute_query("os_services_v2_test", "INSERT INTO some_table VALUES (1);")
            
    # Scenario B: db not in allowlist and doesn't end with _test (Safety Violations)
    with patch.dict(os.environ, {"HARNESS_TEST_DATABASE": "true", "POSTGRES_HOST": "127.0.0.1", "POSTGRES_USER": "postgres"}):
        with pytest.raises(PolicyViolationError):
            adapter.execute_query("production_database_arbitrary", "UPDATE some_table SET val = 2;")
            
    # Scenario C: host not in allowlist (Safety Violations)
    with patch.dict(os.environ, {"HARNESS_TEST_DATABASE": "true", "POSTGRES_HOST": "192.168.1.50", "POSTGRES_USER": "postgres"}):
        with pytest.raises(PolicyViolationError):
            adapter.execute_query("os_services_v2_test", "DELETE FROM some_table;")
            
    # Scenario D: db in production blacklist (Safety Violations)
    with patch.dict(os.environ, {"HARNESS_TEST_DATABASE": "true", "POSTGRES_HOST": "127.0.0.1", "POSTGRES_USER": "postgres"}):
        for prod_db in [
            "nautilus_production",
            "nautilus_prod",
            "nautilus_trading",
            "os_services",
            "nautilus_trading_v2_clean",
            "os_services_v2_clean",
        ]:
            with pytest.raises(PolicyViolationError):
                adapter.execute_query(prod_db, "DROP TABLE some_table;")

    # Scenario E: unapproved role (Safety Violations)
    with patch.dict(os.environ, {"HARNESS_TEST_DATABASE": "true", "POSTGRES_HOST": "127.0.0.1", "POSTGRES_USER": "malicious_hacker_role"}):
        with pytest.raises(PolicyViolationError):
            adapter.execute_query("os_services_v2_test", "INSERT INTO some_table VALUES (1);")


def test_core_defect_lifecycle():
    # Setup temporary directories under ROOT/harness/defects
    defects_dir = ROOT / "harness" / "defects"
    candidates_dir = defects_dir / "candidates"
    confirmed_dir = defects_dir / "confirmed"
    resolved_dir = defects_dir / "resolved"
    
    candidates_dir.mkdir(parents=True, exist_ok=True)
    confirmed_dir.mkdir(parents=True, exist_ok=True)
    resolved_dir.mkdir(parents=True, exist_ok=True)
    
    defect_id = "CORE-DEFECT-TEST-LIFECYCLE-12345"
    
    # 1. Create a dummy candidate
    candidate_path = candidates_dir / f"{defect_id}.yaml"
    c_data = {
        "defect_id": defect_id,
        "origin_phase": "phase_smoke",
        "origin_task": "task_smoke",
        "classification": "UNCLASSIFIED",
        "suspected_classification": "CORE_DEFECT_CANDIDATE",
        "status": "AWAITING_GENERIC_REPRODUCTION",
        "failure": {
            "stage": "cycle",
            "command": "parse",
            "exception_type": "TypeError",
            "error_code": "CMD_ERR"
        },
        "suspected_component": {
            "path": "harness/src/nautilus_harness_runtime/cli.py"
        },
        "phase_specific_identifiers_detected": False,
        "generic_reproduction_required": True,
        "core_modification_allowed": False
    }
    with open(candidate_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(c_data, f)
        
    cli_service = DefectGateCliService(ROOT)
    
    # 2. Register candidate
    cli_service.register_defect(candidate_path)
    
    registry = cli_service._load_registry()
    registered = next((d for d in registry["defects"] if d["defect_id"] == defect_id), None)
    assert registered is not None
    assert registered["status"] == "AWAITING_GENERIC_REPRODUCTION"
    
    # 3. Verify reproduction (Mocking subprocess run to return non-zero)
    repro_path = defects_dir / f"repro_{defect_id}.yaml"
    repro_data = {
        "defect_id": defect_id,
        "test_command": "python -c 'import sys; sys.exit(1)'" # simulated failure
    }
    with open(repro_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(repro_data, f)
        
    cli_service.verify_reproduction(defect_id, repro_path)
    
    # Check that registry promoted defect
    registry = cli_service._load_registry()
    promoted = next((d for d in registry["defects"] if d["defect_id"] == defect_id), None)
    assert promoted["status"] == "APPROVED_FOR_CORE_FIX"
    assert promoted["classification"] == "CORE_DEFECT"
    
    # Check that confirmed file was created and contains correct classification
    confirmed_file = confirmed_dir / f"{defect_id}.yaml"
    assert confirmed_file.exists()
    with open(confirmed_file, "r", encoding="utf-8") as f:
        conf_data = yaml.safe_load(f)
    assert conf_data["status"] == "APPROVED_FOR_CORE_FIX"
    assert conf_data["classification"] == "CORE_DEFECT"
    assert conf_data["core_modification_allowed"] is True
    
    # 4. Resolve defect
    res_path = defects_dir / f"resolution_{defect_id}.yaml"
    res_data = {
        "defect_id": defect_id,
        "resolved_in_commit": "abcdef123456",
        "resolved_in_version": "NHR-1.1.5"
    }
    with open(res_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(res_data, f)
        
    cli_service.resolve_defect(defect_id, res_path)
    
    # Check that defect is resolved
    registry = cli_service._load_registry()
    resolved = next((d for d in registry["defects"] if d["defect_id"] == defect_id), None)
    assert resolved["status"] == "RESOLVED"
    assert resolved["resolved_in_commit"] == "abcdef123456"
    
    resolved_file = resolved_dir / f"{defect_id}.yaml"
    assert resolved_file.exists()
    
    # Cleanup files
    repro_path.unlink()
    res_path.unlink()
    resolved_file.unlink()
    
    # Clean registry and restore exact bytes
    reg_file = defects_dir / "registry.yaml"
    registry["defects"] = [d for d in registry["defects"] if d["defect_id"] != defect_id]
    cli_service._save_registry(registry)
    import subprocess
    subprocess.run(["git", "checkout", "--", str(reg_file)], cwd=str(ROOT), capture_output=True)


def test_registry_mirror_integrity(monkeypatch):
    monkeypatch.setattr("nautilus_harness_runtime.application.doctor_service.DoctorService.verify_db_readiness", lambda self: True)
    doctor = DoctorService(ROOT)
    
    # Write matching mirror
    canonical_reg = ROOT / "harness" / "config" / "runtime_registry.yaml"
    mirror_reg = ROOT / "docs" / "governance" / "runtime_registry.yaml"
    
    assert canonical_reg.exists()
    assert mirror_reg.exists()
    
    # Verify matches passes
    assert doctor._validate_framework() is True
    
    # Modify mirror to cause mismatch, preserving exact raw bytes on restore
    orig_bytes = mirror_reg.read_bytes()
    orig_content = orig_bytes.decode("utf-8")
    try:
        with open(mirror_reg, "w", encoding="utf-8", newline="\n") as f:
            f.write(orig_content + "\nactive_runtime: NHR-1.1.999\n")
            
        # Drifts should fail framework doctor check
        assert doctor._validate_framework() is False
    finally:
        # Revert exact bytes
        mirror_reg.write_bytes(orig_bytes)
