"""
harness/tests/governance/test_bootstrap_e2e_flow.py

End-to-end integration and crash-recovery tests for P2 Canonical Task Identity & Bootstrap Engine.
Verifies plan -> canonical task ID -> STAGING -> DB_REGISTERED -> PACKAGE_PUBLISHED -> COMPLETE lifecycle.
Also verifies compensation, rollback, task_identity_aliases, and recovery behavior.
"""
import pytest
import shutil
import yaml
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from nautilus_harness_runtime.application.bootstrap_service import BootstrapService
from nautilus_harness_runtime.application.task_identity_service import TaskIdentityService
from nautilus_harness_runtime.errors import PolicyViolationError
from tools.harness.agent_assistant import generate_story

ROOT = Path(__file__).resolve().parents[3]

def _setup_test_workspace(tmp_path: Path):
    (tmp_path / "harness" / "config").mkdir(parents=True, exist_ok=True)
    (tmp_path / "harness" / "schemas").mkdir(parents=True, exist_ok=True)
    (tmp_path / "docs" / "Implementation_Plans").mkdir(parents=True, exist_ok=True)

    for cfg in ["task_kind_templates.yaml", "verification_profiles.yaml", "documentation_profiles.yaml", "architecture_domains.yaml", "runtime_registry.yaml"]:
        src = ROOT / "harness" / "config" / cfg
        if src.exists():
            shutil.copy2(src, tmp_path / "harness" / "config" / cfg)

    for schema in ["task_contract.schema.json", "command_manifest.schema.json", "stage_graph.schema.json", "documentation_contract.schema.json", "evidence_contract.schema.json"]:
        src = ROOT / "harness" / "schemas" / schema
        if src.exists():
            shutil.copy2(src, tmp_path / "harness" / "schemas" / schema)

    import subprocess
    subprocess.run(["git", "init"], cwd=str(tmp_path), capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@test.com"], cwd=str(tmp_path), capture_output=True)
    subprocess.run(["git", "config", "user.name", "test"], cwd=str(tmp_path), capture_output=True)
    (tmp_path / "init.txt").write_text("init")
    subprocess.run(["git", "add", "init.txt"], cwd=str(tmp_path), capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(tmp_path), capture_output=True)


def test_bootstrap_from_plan_canonical_state_machine_e2e():
    """Verify E2E bootstrap flow transitions through canonical states and registers task_identity_aliases."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        _setup_test_workspace(tmp_path)

        plan_rel = "docs/Implementation_Plans/NHR-1.1.18_BOOTSTRAP_PLAN.md"
        plan_file = tmp_path / plan_rel
        plan_content = """---
task_id: "nhr-1-1-18-canonical-identity-bootstrap"
program_id: "NHR"
phase_id: "NHR-1.1.18"
title: "Canonical Identity and Bootstrap Engine Refactoring"
task_kind: "HARNESS_RUNTIME_CHANGE"
risk_lane: "high_risk"
---
# Approved Implementation Plan
Plan content for testing canonical identity bootstrap.
"""
        plan_file.write_text(plan_content, encoding="utf-8")

        import subprocess
        subprocess.run(["git", "add", "."], cwd=str(tmp_path), capture_output=True)
        subprocess.run(["git", "commit", "-m", "add test config and plan"], cwd=str(tmp_path), capture_output=True)

        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur

        executed_sql = []
        def track_sql(sql, params=None):
            executed_sql.append((sql, params))

        mock_cur.execute.side_effect = track_sql

        bootstrapper = BootstrapService(tmp_path)
        with patch.object(bootstrapper.repo, "_get_pg_conn", return_value=mock_conn):
            bootstrapper.bootstrap_phase(from_plan=plan_rel)

        task_id = "nhr-1-1-18-canonical-identity-bootstrap"
        pkg_dir = tmp_path / "phase_packages" / task_id / "v1.0.0"
        assert pkg_dir.exists(), "Package directory was not created."

        mapping_file = pkg_dir / "identity_mapping.yaml"
        assert mapping_file.exists(), "identity_mapping.yaml was not created."

        with open(mapping_file, "r", encoding="utf-8") as f:
            mapping = yaml.safe_load(f)
        assert mapping["task_id"] == task_id
        assert mapping["phase_id"] == "NHR-1.1.18"

        # Verify SQL sequence contains STAGING, DB_REGISTERED, task_identity_aliases, PACKAGE_PUBLISHED, COMPLETE
        sql_str = " ".join(sql for sql, _ in executed_sql)
        assert "STAGING" in sql_str
        assert "DB_REGISTERED" in sql_str
        assert "task_identity_aliases" in sql_str
        assert "PACKAGE_PUBLISHED" in sql_str
        assert "COMPLETE" in sql_str

        # Idempotent re-bootstrap check with SAME plan
        subprocess.run(["git", "add", "."], cwd=str(tmp_path), capture_output=True)
        subprocess.run(["git", "commit", "-m", "commit bootstrapped package"], cwd=str(tmp_path), capture_output=True)

        with patch.object(bootstrapper.repo, "_get_pg_conn", return_value=mock_conn):
            bootstrapper.bootstrap_phase(from_plan=plan_rel)

        # TASK_ID_COLLISION check on modified plan content
        plan_file.write_text(plan_content + "\n# Modified Plan Content\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(tmp_path), capture_output=True)
        subprocess.run(["git", "commit", "-m", "modify plan content"], cwd=str(tmp_path), capture_output=True)

        with patch.object(bootstrapper.repo, "_get_pg_conn", return_value=mock_conn):
            with pytest.raises(PolicyViolationError) as exc_info:
                bootstrapper.bootstrap_phase(from_plan=plan_rel)
            assert "TASK_ID_COLLISION" in str(exc_info.value)


def test_transaction_a_failure_compensation():
    """Verify Transaction A failure prevents package creation and raises BOOTSTRAP_TRANSACTION_A_FAILED."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        _setup_test_workspace(tmp_path)

        plan_rel = "docs/Implementation_Plans/FAIL_A_PLAN.md"
        plan_file = tmp_path / plan_rel
        plan_content = """---
task_id: "fail-a-task"
program_id: "NHR"
phase_id: "NHR-1.1.18"
title: "Transaction A Failure Test"
task_kind: "HARNESS_RUNTIME_CHANGE"
risk_lane: "normal"
---
# Plan
"""
        plan_file.write_text(plan_content, encoding="utf-8")

        import subprocess
        subprocess.run(["git", "add", "."], cwd=str(tmp_path), capture_output=True)
        subprocess.run(["git", "commit", "-m", "add plan"], cwd=str(tmp_path), capture_output=True)

        bootstrapper = BootstrapService(tmp_path)
        with patch.object(bootstrapper, "_create_bootstrap_operation_tx_a", side_effect=PolicyViolationError("BOOTSTRAP_TRANSACTION_A_FAILED: DB error", "BOOTSTRAP_TRANSACTION_A_FAILED")):
            with pytest.raises(PolicyViolationError) as exc_info:
                bootstrapper.bootstrap_phase(from_plan=plan_rel)
            assert "BOOTSTRAP_TRANSACTION_A_FAILED" in str(exc_info.value)

        assert not (tmp_path / "phase_packages" / "fail-a-task").exists()


def test_filesystem_publish_failure_rollback():
    """Verify filesystem publish failure triggers _rollback_bootstrap_operation and marks COMPENSATED."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        _setup_test_workspace(tmp_path)

        plan_rel = "docs/Implementation_Plans/FAIL_FS_PLAN.md"
        plan_file = tmp_path / plan_rel
        plan_content = """---
task_id: "fail-fs-task"
program_id: "NHR"
phase_id: "NHR-1.1.18"
title: "Filesystem Publish Failure Test"
task_kind: "HARNESS_RUNTIME_CHANGE"
risk_lane: "normal"
---
# Plan
"""
        plan_file.write_text(plan_content, encoding="utf-8")

        import subprocess
        subprocess.run(["git", "add", "."], cwd=str(tmp_path), capture_output=True)
        subprocess.run(["git", "commit", "-m", "add plan"], cwd=str(tmp_path), capture_output=True)

        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur

        executed_sql = []
        mock_cur.execute.side_effect = lambda sql, params=None: executed_sql.append((sql, params))

        bootstrapper = BootstrapService(tmp_path)
        with patch.object(bootstrapper.repo, "_get_pg_conn", return_value=mock_conn):
            with patch.object(bootstrapper.package_generator, "generate_package", side_effect=RuntimeError("FS Publish Error")):
                with pytest.raises(RuntimeError) as exc_info:
                    bootstrapper.bootstrap_phase(from_plan=plan_rel)
                assert "FS Publish Error" in str(exc_info.value)

        # Verify rollback wiped package directory & updated state to COMPENSATED
        assert not (tmp_path / "phase_packages" / "fail-fs-task").exists()
        sql_str = " ".join(sql for sql, _ in executed_sql)
        assert "COMPENSATED" in sql_str


def test_agent_assistant_generate_story_forbidden():
    """Verify direct call to agent_assistant.generate_story raises LEGACY_ID_GENERATOR_FORBIDDEN."""
    with pytest.raises(PolicyViolationError) as exc_info:
        generate_story("Test Title", "123")
    assert "LEGACY_ID_GENERATOR_FORBIDDEN" in str(exc_info.value)


def test_stuck_operations_recovery_scan():
    """Verify recover_stuck_operations recovers valid packages and rolls back incomplete packages."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        _setup_test_workspace(tmp_path)

        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur

        # Mock stuck STAGING operations returned by DB
        stuck_ops = [
            ("op_valid", "task-valid", "docs/plan.md", "hash1"),
            ("op_broken", "task-broken", "docs/plan.md", "hash2"),
        ]
        mock_cur.fetchall.return_value = stuck_ops

        # Create valid package structure for task-valid
        valid_pkg = tmp_path / "phase_packages" / "task-valid" / "v1.0.0"
        valid_pkg.mkdir(parents=True)
        (valid_pkg / "task_contract.json").write_text("{}")
        (valid_pkg / "identity_mapping.yaml").write_text("{}")

        # Create incomplete package for task-broken
        broken_pkg = tmp_path / "phase_packages" / "task-broken" / "v1.0.0"
        broken_pkg.mkdir(parents=True)

        bootstrapper = BootstrapService(tmp_path)
        with patch.object(bootstrapper.repo, "_get_pg_conn", return_value=mock_conn):
            recovered = bootstrapper.recover_stuck_operations()

        assert recovered == 1
        assert valid_pkg.exists()
        assert not broken_pkg.exists()


def test_legacy_id_generator_forbidden():
    """Verify calling validate_legacy_task_id with non-canonical task ID raises LEGACY_ID_GENERATOR_FORBIDDEN."""
    service = TaskIdentityService(ROOT)
    with pytest.raises(PolicyViolationError) as exc_info:
        service.validate_legacy_task_id("story-auto-20260719-nva-2e-—-native-cache,-portfol", "normal", "Title")
    assert "LEGACY_ID_GENERATOR_FORBIDDEN" in str(exc_info.value)
