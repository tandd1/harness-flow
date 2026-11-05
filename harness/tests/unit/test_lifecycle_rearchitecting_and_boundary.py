"""
Unit tests for Harness OS Lifecycle Re-Architecting and Boundary Hardening:
1. TaskContract SLSA governance boundary enforcement (blocks docs/governance/** in allowed_paths).
2. BootstrapService fail-closed PostgreSQL requirement (blocks phantom task creation when DB offline).
3. OwnerCloseService pattern matching allows docs/governance/phase_source_of_truth/** and docs/registry/**.
"""

import pytest
import json
from pathlib import Path
from unittest.mock import MagicMock
from nautilus_harness_runtime.models.task_contract import TaskContract
from nautilus_harness_runtime.errors import ContractValidationError, PolicyViolationError
from nautilus_harness_runtime.application.bootstrap_service import BootstrapService
from nautilus_harness_runtime.owner_close_service import OwnerCloseService


def test_task_contract_rejects_governance_paths(tmp_path: Path):
    """TaskContract must reject direct governance paths in allowed_paths per SLSA metadata boundary."""
    contract_data = {
        "task_id": "test-task-gov-bound",
        "program_id": "NHR-1",
        "phase_id": "P1",
        "task_kind": "DOCUMENTATION_ONLY",
        "objective": "Test objective",
        "execution_mode": "DISPOSABLE_MUTATION",
        "allowed_paths": [
            "src/**",
            "docs/Stories/**",
            "docs/governance/approvals/**"
        ],
        "forbidden_paths": [],
        "allowed_databases": [],
        "input_commits": {
            "approved_execution_input_commit": "head123",
            "pre_run_approval_commit": "head123"
        },
        "verification_command_ids": [],
        "repair_policy": {
            "auto_repair_allowed": False,
            "max_repair_iterations": 0,
            "allowed_paths": [],
            "forbidden_paths": []
        },
        "goal_contract": {
            "goal_id": "G-TEST",
            "completion_mode": "STRICT_ALL_GATES",
            "required_metrics": {},
            "forbidden_artifact_values": [],
            "phase_validator": {}
        },
        "successor_dependencies": [],
        "closure_mode": "STRICT_ENFORCED"
    }

    contract_file = tmp_path / "task_contract.json"
    contract_file.write_text(json.dumps(contract_data, indent=2), encoding="utf-8")

    real_root = Path(__file__).resolve().parents[3]
    schema_path = real_root / "harness" / "schemas" / "task_contract.schema.json"

    with pytest.raises(ContractValidationError) as exc_info:
        TaskContract.load_and_validate(contract_file, schema_path)

    assert "TASK_CONTRACT_METADATA_BOUNDARY_VIOLATION" in str(exc_info.value)
    assert "docs/governance/approvals/**" in str(exc_info.value)


def test_bootstrap_service_fails_closed_without_postgres(tmp_path: Path, monkeypatch):
    """BootstrapService must fail closed with DATABASE_CONNECTION_REQUIRED when PostgreSQL is unavailable."""
    (tmp_path / "AGENTS.md").write_text("# AGENTS\n", encoding="utf-8")
    (tmp_path / "reports").mkdir(exist_ok=True)
    harness_config = tmp_path / "harness" / "config"
    harness_schemas = tmp_path / "harness" / "schemas"
    harness_templates = tmp_path / "harness" / "templates"
    real_root = Path(__file__).resolve().parents[3]

    import shutil
    if (real_root / "harness" / "config").exists():
        shutil.copytree(real_root / "harness" / "config", harness_config)
    if (real_root / "harness" / "schemas").exists():
        shutil.copytree(real_root / "harness" / "schemas", harness_schemas)
    if (real_root / "harness" / "templates").exists():
        shutil.copytree(real_root / "harness" / "templates", harness_templates)

    import subprocess
    subprocess.run(["git", "init"], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "config", "user.name", "TestUser"], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, capture_output=True)

    bs = BootstrapService(tmp_path)
    monkeypatch.setattr(bs.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(bs.git_service, "run_git", lambda cmd: (0, "head123", ""))
    monkeypatch.setattr(bs.repo, "_get_pg_conn", lambda: None)
    monkeypatch.setattr(bs.identity_service.repo, "_get_pg_conn", lambda: None)

    with pytest.raises(PolicyViolationError) as exc_info:
        bs.bootstrap_phase(task_id="test-fail-closed", risk="normal")

    assert "DATABASE_CONNECTION_REQUIRED" in str(exc_info.value)


def test_owner_close_service_allows_sot_and_registry(tmp_path: Path):
    """OwnerCloseService must recognize docs/governance/phase_source_of_truth/** and docs/registry/** as allowed."""
    service = OwnerCloseService(tmp_path)

    sot_file = "docs/governance/phase_source_of_truth/test-task.yaml"
    registry_file = "docs/registry/phase_registry.md"

    patterns = [
        "reports/**",
        "docs/governance/evidence/**",
        "docs/governance/closeouts/**",
        "docs/governance/deviations/**",
        "docs/governance/approvals/**",
        "docs/governance/phase_source_of_truth/**",
        "docs/registry/**",
        "harness/generated/workspace_freeze.lock",
        "phase_packages/**",
    ]

    assert service._match_glob_patterns(sot_file, patterns) is True
    assert service._match_glob_patterns(registry_file, patterns) is True
