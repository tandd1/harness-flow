"""
harness/tests/governance/test_p03e_governed_execution_choke_point.py

Fail-closed integration test suite verifying the Single Governed Execution Choke Point:
GovernedExecutionEngine.run()

Verifies:
1. No ungoverned subprocess calls (context=None fails closed).
2. Worktree boundary violation fails closed before subprocess.
3. Branch boundary violation fails closed before subprocess.
4. Ancestry divergence fails closed before subprocess.
5. Forbidden/unallowed path mutation fails closed before subprocess.
6. Stale lease fails closed before subprocess.
7. Shell operator injection fails closed before subprocess.
8. Valid execution emits an authoritative GovernedExecutionReceipt.
9. ExecutionService, CommandExecutor, CommandAdapter, and ExecutionBroker
   all delegate strictly to GovernedExecutionEngine with 0 bypass.
"""

import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from nautilus_harness_runtime.engine.governed_execution_engine import (
    GovernedExecutionEngine,
    GovernedExecutionReceipt,
    GovernedExecutionResult,
)
from nautilus_harness_runtime.context.execution_context import ExecutionContext
from nautilus_harness_runtime.context.context_resolver import ContextResolver
from nautilus_harness_runtime.guardrails.pre_mutation_guard import PreMutationGuard
from nautilus_harness_runtime.execution_service import ExecutionService
from nautilus_harness_runtime.application.command_executor import CommandExecutor
from nautilus_harness_runtime.adapters.command_adapter import CommandAdapter
from nautilus_harness_runtime.application.execution_broker import ExecutionBroker
from nautilus_harness_runtime.infrastructure.python_runtime_resolver import (
    PythonRuntimeResolver,
    ResolvedPython,
)
from nautilus_harness_runtime.errors import (
    PolicyViolationError,
    WorktreeBoundaryViolationError,
    BranchBoundaryViolationError,
    HeadStateViolationError,
    OutOfScopeMutationError,
    LeaseExpiredOrStaleError,
)


@pytest.fixture
def repo_root():
    return Path(__file__).resolve().parents[3]


@pytest.fixture
def canonical_manifest_data(repo_root):
    manifest_path = repo_root / "docs" / "governance" / "schemas" / "context_manifest.example.yaml"
    with open(manifest_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return data


@pytest.fixture
def valid_context(canonical_manifest_data, tmp_path):
    # Bind worktree path to tmp_path to allow matching CWD
    data = dict(canonical_manifest_data)
    data["worktree"] = dict(data["worktree"])
    data["worktree"]["path"] = str(tmp_path)
    data["worktree"]["branch"] = "harness/test-chokepoint"
    data["worktree"]["base_sha"] = "a" * 40
    data["scope"] = dict(data["scope"])
    data["scope"]["allowed_paths"] = ["src/**", "tests/**", "harness/**"]
    data["scope"]["forbidden_paths"] = ["docs/governance/**", "archive/**"]

    sealed = ContextResolver.seal_manifest(data)
    schema_path = Path(__file__).resolve().parents[3] / "docs" / "governance" / "schemas" / "context_manifest.schema.json"
    resolver = ContextResolver(schema_path=schema_path)
    manifest_file = tmp_path / "context_manifest.yaml"
    with open(manifest_file, "w", encoding="utf-8") as f:
        yaml.safe_dump(sealed, f)
    manifest = resolver.resolve(manifest_file)
    return ExecutionContext.from_manifest(manifest, run_id="run_20261008T120000Z_a1b2")


@pytest.fixture
def mock_guard_pass():
    guard = MagicMock(spec=PreMutationGuard)
    guard.check_command_execution.return_value = True
    guard.check_mutation.return_value = True
    return guard


class TestSingleChokePointFailClosed:
    """Verifies that GovernedExecutionEngine strictly blocks subprocess when any check fails."""

    def test_ungoverned_execution_blocked_no_context(self, tmp_path):
        engine = GovernedExecutionEngine(root_dir=tmp_path)
        with patch("subprocess.run") as mock_sub:
            with pytest.raises(PolicyViolationError) as exc_info:
                engine.run(context=None, argv=["python", "-c", "print(1)"], cwd=tmp_path)
            assert "UNGOVERNED_EXECUTION_BLOCKED" in str(exc_info.value)
            mock_sub.assert_not_called()

    def test_shell_operator_rejected_before_subprocess(self, valid_context, tmp_path):
        engine = GovernedExecutionEngine(root_dir=tmp_path)
        with patch("subprocess.run") as mock_sub:
            with pytest.raises(PolicyViolationError) as exc_info:
                engine.run(context=valid_context, argv=["python", "script.py", "||", "echo", "fail"], cwd=tmp_path)
            assert "FORBIDDEN_SHELL_OPERATOR" in str(exc_info.value)
            mock_sub.assert_not_called()

    def test_worktree_boundary_violation_blocks_subprocess(self, valid_context, tmp_path):
        foreign_dir = tmp_path / "foreign_directory"
        foreign_dir.mkdir()
        engine = GovernedExecutionEngine(root_dir=tmp_path)

        with patch("subprocess.run") as mock_sub:
            with pytest.raises(WorktreeBoundaryViolationError):
                engine.run(context=valid_context, argv=["python", "--version"], cwd=foreign_dir)
            mock_sub.assert_not_called()

    def test_branch_boundary_violation_blocks_subprocess(self, valid_context, tmp_path):
        engine = GovernedExecutionEngine(root_dir=tmp_path)
        mock_wt_info = {"path": str(tmp_path), "branch": "harness/diverged-branch", "head": valid_context.base_sha, "bare": False}
        with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.inspect_worktree", return_value=mock_wt_info):
            with patch("subprocess.run") as mock_sub:
                with pytest.raises(BranchBoundaryViolationError):
                    engine.run(context=valid_context, argv=["python", "--version"], cwd=tmp_path)
                mock_sub.assert_not_called()

    def test_ancestry_divergence_blocks_subprocess(self, valid_context, tmp_path):
        engine = GovernedExecutionEngine(root_dir=tmp_path)
        mock_wt_info = {"path": str(tmp_path), "branch": valid_context.branch_name, "head": valid_context.base_sha, "bare": False}
        with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.inspect_worktree", return_value=mock_wt_info):
            with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.verify_ancestry", return_value=False):
                with patch("subprocess.run") as mock_sub:
                    with pytest.raises(HeadStateViolationError):
                        engine.run(context=valid_context, argv=["python", "--version"], cwd=tmp_path)
                    mock_sub.assert_not_called()

    def test_forbidden_path_mutation_blocks_subprocess(self, valid_context, tmp_path):
        engine = GovernedExecutionEngine(root_dir=tmp_path)
        mock_wt_info = {"path": str(tmp_path), "branch": valid_context.branch_name, "head": valid_context.base_sha, "bare": False}
        with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.inspect_worktree", return_value=mock_wt_info):
            with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.verify_ancestry", return_value=True):
                with patch("subprocess.run") as mock_sub:
                    with pytest.raises(OutOfScopeMutationError):
                        engine.run(
                            context=valid_context,
                            argv=["python", "script.py"],
                            cwd=tmp_path,
                            target_path=Path("docs/governance/seal.json"),
                        )
                    mock_sub.assert_not_called()

    def test_unallowed_path_mutation_blocks_subprocess(self, valid_context, tmp_path):
        engine = GovernedExecutionEngine(root_dir=tmp_path)
        mock_wt_info = {"path": str(tmp_path), "branch": valid_context.branch_name, "head": valid_context.base_sha, "bare": False}
        with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.inspect_worktree", return_value=mock_wt_info):
            with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.verify_ancestry", return_value=True):
                with patch("subprocess.run") as mock_sub:
                    with pytest.raises(OutOfScopeMutationError):
                        engine.run(
                            context=valid_context,
                            argv=["python", "script.py"],
                            cwd=tmp_path,
                            target_path=Path("random_dir/malicious.py"),
                        )
                    mock_sub.assert_not_called()

    def test_stale_lease_blocks_subprocess(self, valid_context, tmp_path):
        engine = GovernedExecutionEngine(root_dir=tmp_path)
        mock_lease_state = {
            "lease_id": valid_context.lease_id,
            "agent_id": valid_context.agent_id,
            "generation": valid_context.generation + 1,  # Generation drifted!
            "expires_at": "2026-10-08T12:30:00Z",
        }
        mock_wt_info = {"path": str(tmp_path), "branch": valid_context.branch_name, "head": valid_context.base_sha, "bare": False}
        with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.inspect_worktree", return_value=mock_wt_info):
            with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.verify_ancestry", return_value=True):
                with patch("subprocess.run") as mock_sub:
                    with pytest.raises(LeaseExpiredOrStaleError):
                        engine.run(
                            context=valid_context,
                            argv=["python", "--version"],
                            cwd=tmp_path,
                            conn_or_lease_state=mock_lease_state,
                        )
                    mock_sub.assert_not_called()

    def test_valid_governed_execution_passes_and_issues_receipt(self, valid_context, tmp_path):
        engine = GovernedExecutionEngine(root_dir=tmp_path, pre_mutation_guard=None)
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "Execution succeeded"
        mock_proc.stderr = ""
        mock_wt_info = {"path": str(tmp_path), "branch": valid_context.branch_name, "head": valid_context.base_sha, "bare": False}

        with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.inspect_worktree", return_value=mock_wt_info):
            with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.verify_ancestry", return_value=True):
                with patch("nautilus_harness_runtime.lease.lease_manager.LeaseManager.validate", return_value=True):
                    with patch("subprocess.run", return_value=mock_proc) as mock_sub:
                        res = engine.run(
                            context=valid_context,
                            argv=["python", "-c", "print('hello')"],
                            cwd=tmp_path,
                        )
                        assert mock_sub.call_count == 1
                        assert res.exit_code == 0
                        assert res.stdout == "Execution succeeded"
                        assert res.receipt is not None
                        assert res.receipt.work_id == valid_context.work_id
                        assert res.receipt.task_id == valid_context.task_id
                        assert res.receipt.run_id == valid_context.run_id
                        assert res.receipt.lease_id == valid_context.lease_id
                        assert res.receipt.generation == valid_context.generation
                        assert res.receipt.exit_code == 0
                        assert len(res.receipt.stdout_sha256) == 64


class TestCallersDelegationToChokePoint:
    """Verifies that ExecutionService, CommandExecutor, CommandAdapter, and ExecutionBroker all delegate to GovernedExecutionEngine."""

    def test_execution_service_blocks_ungoverned_execution(self, tmp_path):
        service = ExecutionService(root_dir=tmp_path, task_id="task_test", run_id="run_20261008T120000Z_test")
        with patch("subprocess.run") as mock_sub:
            with pytest.raises(PolicyViolationError) as exc_info:
                service.execute_command(argv=["python", "--version"], cwd=str(tmp_path))
            assert "UNGOVERNED_EXECUTION_BLOCKED" in str(exc_info.value)
            mock_sub.assert_not_called()

    def test_execution_service_delegates_to_choke_point_when_governed(self, valid_context, tmp_path):
        service = ExecutionService(root_dir=tmp_path, task_id="task_test", run_id="run_20261008T120000Z_test", context=valid_context)
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "service_ok"
        mock_proc.stderr = ""
        mock_wt_info = {"path": str(tmp_path), "branch": valid_context.branch_name, "head": valid_context.base_sha, "bare": False}

        with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.inspect_worktree", return_value=mock_wt_info):
            with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.verify_ancestry", return_value=True):
                with patch("nautilus_harness_runtime.lease.lease_manager.LeaseManager.validate", return_value=True):
                    with patch("subprocess.run", return_value=mock_proc) as mock_sub:
                        code, out, err = service.execute_command(argv=["python", "-c", "print('service_ok')"], cwd=str(tmp_path))
                        assert mock_sub.call_count == 1
                        assert code == 0
                        assert out == "service_ok"

    def test_command_executor_blocks_ungoverned_execution(self, tmp_path):
        resolver = MagicMock(spec=PythonRuntimeResolver)
        resolver.resolve.return_value = ResolvedPython(
            executable=str(Path("python")),
            argv_prefix=("python",),
            source="system",
            version="3.13.5",
        )
        executor = CommandExecutor(root_dir=tmp_path, resolver=resolver)

        cmd_cfg = {
            "type": "python_script",
            "script": "tests/test_run.py",
            "args": [],
            "cwd": ".",
            "timeout_seconds": 60,
        }

        with patch("subprocess.run") as mock_sub:
            with pytest.raises(PolicyViolationError) as exc_info:
                executor.execute(cmd_cfg)
            assert "UNGOVERNED_EXECUTION_BLOCKED" in str(exc_info.value)
            mock_sub.assert_not_called()

    def test_command_executor_delegates_to_choke_point_when_governed(self, valid_context, tmp_path):
        resolver = MagicMock(spec=PythonRuntimeResolver)
        resolver.resolve.return_value = ResolvedPython(
            executable=str(Path("python")),
            argv_prefix=("python",),
            source="system",
            version="3.13.5",
        )
        executor = CommandExecutor(root_dir=tmp_path, resolver=resolver, context=valid_context)

        cmd_cfg = {
            "type": "python_script",
            "script": "tests/test_run.py",
            "args": [],
            "cwd": ".",
            "timeout_seconds": 60,
        }
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "executor_pass"
        mock_proc.stderr = ""

        mock_wt_info = {"path": str(tmp_path), "branch": valid_context.branch_name, "head": valid_context.base_sha, "bare": False}
        with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.inspect_worktree", return_value=mock_wt_info):
            with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.verify_ancestry", return_value=True):
                with patch("nautilus_harness_runtime.lease.lease_manager.LeaseManager.validate", return_value=True):
                    with patch("subprocess.run", return_value=mock_proc) as mock_sub:
                        code, out, err, res_py = executor.execute(cmd_cfg)
                        assert mock_sub.call_count == 1
                        assert code == 0
                        assert out == "executor_pass"

    def test_command_adapter_blocks_ungoverned_execution(self, tmp_path):
        adapter = CommandAdapter(root_dir=tmp_path)
        with patch("subprocess.run") as mock_sub:
            with pytest.raises(PolicyViolationError) as exc_info:
                adapter.execute(argv=["python", "--version"], cwd=tmp_path)
            assert "UNGOVERNED_EXECUTION_BLOCKED" in str(exc_info.value)
            mock_sub.assert_not_called()

    def test_execution_broker_blocks_ungoverned_execution(self, tmp_path):
        broker = ExecutionBroker(allowed_paths=["src/**"], forbidden_paths=["archive/**"])
        with patch("subprocess.run") as mock_sub:
            with pytest.raises(PolicyViolationError) as exc_info:
                broker.run(context=None, argv=["python", "--version"], cwd=tmp_path)
            assert "UNGOVERNED_EXECUTION_BLOCKED" in str(exc_info.value)
            mock_sub.assert_not_called()
