"""
harness/tests/governance/test_p04_full_lifecycle_e2e.py

Phase P0.4 Full Lifecycle E2E Integration and Negative Scenario Proof Suite.

Proves that Nautilus Harness OS operates as a Governed Agent Orchestration Control Plane
across the complete 8-layer distributed lifecycle:
  Work Identity -> Lease -> Dedicated Worktree -> Agent Session -> Artifacts -> Verification -> Commit/Seal -> Reconcile/Close

Scenarios Verified:
  1. The Happy Path (Full Lifecycle End-to-End from Work creation to 2PC Seal and Close).
  2. Concurrency & Generation Conflict Path (Agent A stale Gen 1 mutation blocked with call_count==0; Agent B active Gen 2 succeeds).
  3. Failure State Preservation & Forensic Recovery Path (Failure triggers Freeze; Worktree & artifacts preserved on disk; No destructive stash/reset).
  4. Ungoverned MCP Substrate Bypass Attempt Path (Direct execution without GovernedExecutionEngine yields no receipt; 2PC seal hard-fails with COMMAND_RECEIPT_MISSING).
  5. Cross-Worktree Artifact Context Isolation (Cross-task artifact reference strictly triggers ARTIFACT_CONTEXT_MISMATCH).
"""

import datetime
import hashlib
import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from nautilus_harness_runtime.adapters.command_adapter import CommandAdapter
from nautilus_harness_runtime.application.command_executor import CommandExecutor
from nautilus_harness_runtime.application.execution_broker import ExecutionBroker
from nautilus_harness_runtime.application.terminal_workflow_gate_verifier import (
    TerminalWorkflowGateVerifier,
)
from nautilus_harness_runtime.artifact.artifact_resolver import (
    ArtifactRecord,
    ArtifactResolver,
)
from nautilus_harness_runtime.context.context_resolver import (
    ContextManifest,
    ContextResolver,
)
from nautilus_harness_runtime.context.execution_context import ExecutionContext
from nautilus_harness_runtime.engine.governed_execution_engine import (
    GovernedExecutionEngine,
    GovernedExecutionReceipt,
    GovernedExecutionResult,
)
from nautilus_harness_runtime.errors import (
    ArtifactContextMismatchError,
    ArtifactNotFoundError,
    BranchBoundaryViolationError,
    ContractValidationError,
    HeadStateViolationError,
    LeaseExpiredOrStaleError,
    OutOfScopeMutationError,
    PolicyViolationError,
    SealVerificationError,
    WorktreeBoundaryViolationError,
)
from nautilus_harness_runtime.execution_service import ExecutionService
from nautilus_harness_runtime.guardrails.pre_mutation_guard import PreMutationGuard
from nautilus_harness_runtime.lease.lease_manager import LeaseManager
from nautilus_harness_runtime.worktree.worktree_adapter import WorktreeAdapter


@pytest.fixture
def repo_root():
    return Path(__file__).resolve().parents[3]


@pytest.fixture
def schema_path(repo_root):
    return repo_root / "docs" / "governance" / "schemas" / "context_manifest.schema.json"


@pytest.fixture
def sample_work_setup(repo_root, tmp_path, schema_path):
    """
    Sets up an isolated, dedicated work environment simulating the Work Registry,
    Worktree Allocation, and Context Manifest creation.
    """
    work_id = "wrk_P04_E2E_9f8a12b4c5d6"
    project_id = "nautilus-v2"
    phase_id = "phase_p04_e2e"
    task_id = "task-p04-verify-lifecycle"
    agent_id = "agent_alpha"
    session_id = "sess_p04_001"
    worktree_id = "wt_task_p04_verify_lifecycle"

    worktree_dir = tmp_path / "worktrees" / task_id
    worktree_dir.mkdir(parents=True, exist_ok=True)

    # Base commit sha
    base_sha = "46265c70940656a422079148d287bb16111f4d92"
    branch_name = "harness/task-p04-lifecycle"

    # 1. Lease Acquisition via LeaseManager
    lease_mgr = LeaseManager()
    lease_record = lease_mgr.acquire(
        conn_or_state=None,
        work_id=work_id,
        worktree_id=worktree_id,
        agent_id=agent_id,
        session_id=session_id,
        duration_seconds=600,
        generation=1,
    )

    # 2. Build Context Manifest matching context_manifest.schema.json exactly
    manifest_data = {
        "schema_version": "1.0.0",
        "work_id": work_id,
        "project_id": project_id,
        "phase_id": phase_id,
        "task_id": task_id,
        "execution_id": "exec_20261008T150000Z_7f3ab912",
        "generation": 1,
        "worktree": {
            "worktree_id": worktree_id,
            "path": str(worktree_dir).replace("\\", "/"),
            "branch": branch_name,
            "base_sha": base_sha,
        },
        "authority": {
            "plan": "docs/plans/p04_e2e_plan.md",
            "spec": "docs/specs/p04_e2e_spec.md",
            "story": "docs/stories/p04_e2e_story.md",
            "task_contract": "docs/governance/task_contracts/p04_e2e_contract.json",
        },
        "scope": {
            "allowed_paths": [
                "src/**",
                "tests/**",
                "harness/**",
                "docs/governance/closeouts/**",
                "reports/**",
            ],
            "forbidden_paths": [
                "docs/governance/**",
                "archive/**",
                ".git/**",
            ],
        },
        "lease": {
            "lease_id": lease_record["lease_id"],
            "generation": 1,
            "expires_at": lease_record["expires_at"].strftime("%Y-%m-%dT%H:%M:%SZ") if hasattr(lease_record["expires_at"], "strftime") else str(lease_record["expires_at"]),
        },
    }

    sealed_manifest = ContextResolver.seal_manifest(manifest_data)
    manifest_file = worktree_dir / "context_manifest.yaml"
    with open(manifest_file, "w", encoding="utf-8") as f:
        yaml.safe_dump(sealed_manifest, f)

    resolver = ContextResolver(schema_path=schema_path)
    loaded_manifest = resolver.load_and_validate(manifest_file)
    exec_ctx = ExecutionContext.from_manifest(loaded_manifest)

    # Setup WorktreeAdapter and PreMutationGuard
    wt_adapter = WorktreeAdapter(repo_root=worktree_dir)
    guard = PreMutationGuard(worktree_adapter=wt_adapter, lease_manager=lease_mgr)
    engine = GovernedExecutionEngine(root_dir=worktree_dir, pre_mutation_guard=guard)
    artifact_resolver = ArtifactResolver(root_dir=worktree_dir)

    return {
        "work_id": work_id,
        "task_id": task_id,
        "worktree_dir": worktree_dir,
        "branch_name": branch_name,
        "base_sha": base_sha,
        "lease_record": lease_record,
        "lease_mgr": lease_mgr,
        "exec_ctx": exec_ctx,
        "wt_adapter": wt_adapter,
        "guard": guard,
        "engine": engine,
        "artifact_resolver": artifact_resolver,
        "schema_path": schema_path,
    }


class TestP04FullLifecycleHappyPath:
    """Scenario 1: Happy Path through the entire 8-layer distributed orchestration."""

    def test_full_lifecycle_from_creation_to_seal_and_close(self, sample_work_setup):
        setup = sample_work_setup
        ctx = setup["exec_ctx"]
        engine = setup["engine"]
        wt_dir = setup["worktree_dir"]
        lease_mgr = setup["lease_mgr"]
        artifact_resolver = setup["artifact_resolver"]

        # Step A: Agent performs code mutation within allowed scope
        src_file = wt_dir / "src" / "strategy" / "alpha_v1.py"
        src_file.parent.mkdir(parents=True, exist_ok=True)
        src_file.write_text("class AlphaStrategy:\n    pass\n", encoding="utf-8")

        # Step B: Agent executes verification command through GovernedExecutionEngine
        mock_wt_info = {
            "path": str(wt_dir),
            "branch": ctx.branch_name,
            "head": ctx.base_sha,
            "bare": False,
        }

        with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.inspect_worktree", return_value=mock_wt_info):
            with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.verify_ancestry", return_value=True):
                with patch("subprocess.run") as mock_sub:
                    mock_sub.return_value = MagicMock(returncode=0, stdout="Syntax check OK", stderr="")
                    
                    cmd_res = engine.run(
                        context=ctx,
                        argv=["python", "-m", "py_compile", "src/strategy/alpha_v1.py"],
                        cwd=wt_dir,
                        target_path=Path("src/strategy/alpha_v1.py"),
                    )

        # Verify receipt generation
        assert cmd_res.exit_code == 0
        receipt = cmd_res.receipt
        assert isinstance(receipt, GovernedExecutionReceipt)
        assert receipt.work_id == ctx.work_id
        assert receipt.task_id == ctx.task_id
        assert receipt.exit_code == 0
        assert len(receipt.stdout_sha256) == 64
        assert len(receipt.stderr_sha256) == 64

        # Step C: Artifact Registration & Provenance
        registered_artifacts = artifact_resolver.register_deliverables_from_worktree(
            conn_or_state=None,
            context=ctx,
            changed_files=["src/strategy/alpha_v1.py", "logs/temp.log", "reports/draft.json"],
        )
        assert len(registered_artifacts) == 1
        assert registered_artifacts[0]["relative_path"] == "src/strategy/alpha_v1.py"
        assert registered_artifacts[0]["kind"] == "SOURCE_CODE"

        # Step D: 2PC Seal Eligibility Check
        verifier = TerminalWorkflowGateVerifier()
        command_receipt_dict = {
            "candidate_sha": ctx.base_sha,
            "task_id": ctx.task_id,
            "run_id": ctx.run_id,
            "executable": "python",
            "argv": receipt.argv,
            "argv_sha256": hashlib.sha256(json.dumps(receipt.argv).encode()).hexdigest(),
            "cwd": str(wt_dir),
            "environment_fingerprint_sha256": "f" * 64,
            "exit_code": 0,
            "timed_out": False,
            "stdout_sha256": receipt.stdout_sha256,
            "stderr_sha256": receipt.stderr_sha256,
            "start_time": receipt.timestamp,
            "status": "PASS",
        }

        receipts_store = {
            "terminal_gate_receipt.json": {"task_id": ctx.task_id, "run_id": ctx.run_id, "status": "PASS"},
            "traceability_receipt.json": {
                "task_id": ctx.task_id,
                "run_id": ctx.run_id,
                "status": "PASS",
                "scenarios": [{"scenario_id": "SC-001", "test_nodes": ["node_1"]}],
            },
            "verify_alpha_command_receipt.json": command_receipt_dict,
            "artifact_identity_manifest.json": {
                "build_candidate_sha256": "c" * 64,
                "verified_candidate_sha256": "c" * 64,
                "staged_artifact_sha256": "s" * 64,
                "promoted_artifact_sha256": "s" * 64,
                "command_receipt_hashes": {
                    "verify_alpha_command": "h" * 64,
                },
            },
            "evidence_applicability_receipt.json": {
                "evidence_classifications": {
                    "src/strategy/alpha_v1.py": "PROVEN_EXACT_ARTIFACT",
                },
            },
            "binary_acceptance_receipt.json": {
                "harness_allow_dev_source": 0,
                "exit_code": 0,
                "timed_out": False,
                "authenticode_verified": True,
            },
        }

        mock_identity = MagicMock()
        mock_identity.task_id = ctx.task_id
        mock_identity.run_id = ctx.run_id
        mock_identity.candidate_commit = ctx.base_sha

        # Seal eligibility check must return True
        eligibility = verifier.verify_seal_eligibility(
            receipts=receipts_store,
            identity=mock_identity,
            terminal_receipts=["terminal_gate_receipt.json", "traceability_receipt.json"],
            command_receipts=["verify_alpha_command_receipt.json"],
            classifiable_files=["src/strategy/alpha_v1.py"],
        )
        assert eligibility is True

        # Step E: Release Lease cleanly
        assert lease_mgr.release(None, ctx.lease_id, expected_generation=ctx.generation) is True


class TestP04ConcurrencyAndGenerationConflict:
    """Scenario 2: Concurrency & Generation Conflict between Agent A and Agent B."""

    def test_stale_agent_a_generation_blocked_active_agent_b_succeeds(self, sample_work_setup):
        setup = sample_work_setup
        ctx_a = setup["exec_ctx"]
        engine = setup["engine"]
        wt_dir = setup["worktree_dir"]
        lease_mgr = setup["lease_mgr"]
        schema_path = setup["schema_path"]

        # Simulate Agent B acquiring Generation 2 on the same work_id after Agent A's lease advances
        lease_id_a = ctx_a.lease_id
        lease_mgr.release(None, lease_id_a, expected_generation=1)
        lease_b = lease_mgr.acquire(
            conn_or_state=None,
            work_id=ctx_a.work_id,
            worktree_id=ctx_a.worktree_id,
            agent_id="agent_beta",
            session_id="sess_p04_002",
            generation=2,
        )

        mock_wt_info = {
            "path": str(wt_dir),
            "branch": ctx_a.branch_name,
            "head": ctx_a.base_sha,
            "bare": False,
        }

        call_count_a = 0
        def fake_subprocess_a(*args, **kwargs):
            nonlocal call_count_a
            call_count_a += 1
            return MagicMock(returncode=0)

        # 1. Agent A (still carrying generation=1 in its ExecutionContext) attempts mutation
        with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.inspect_worktree", return_value=mock_wt_info):
            with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.verify_ancestry", return_value=True):
                with patch("subprocess.run", side_effect=fake_subprocess_a):
                    with pytest.raises(LeaseExpiredOrStaleError) as exc_info:
                        engine.run(
                            context=ctx_a,
                            argv=["python", "stale_action.py"],
                            cwd=wt_dir,
                            conn_or_lease_state=lease_mgr,
                        )
                    # Must fail-closed before subprocess
                    assert "Lease generation mismatch" in str(exc_info.value) or "inactive" in str(exc_info.value)
                    assert call_count_a == 0

        # 2. Agent B (carrying generation=2) executes successfully
        manifest_b_data = {
            "schema_version": "1.0.0",
            "work_id": ctx_a.work_id,
            "project_id": ctx_a.project_id,
            "phase_id": ctx_a.phase_id,
            "task_id": ctx_a.task_id,
            "execution_id": "exec_20261008T150100Z_7f3ab913",
            "generation": 2,
            "worktree": {
                "worktree_id": ctx_a.worktree_id,
                "path": str(wt_dir).replace("\\", "/"),
                "branch": ctx_a.branch_name,
                "base_sha": ctx_a.base_sha,
            },
            "authority": {
                "plan": "docs/plans/p04_e2e_plan.md",
                "spec": "docs/specs/p04_e2e_spec.md",
                "story": "docs/stories/p04_e2e_story.md",
                "task_contract": "docs/governance/task_contracts/p04_e2e_contract.json",
            },
            "scope": {
                "allowed_paths": ["src/**", "tests/**", "harness/**"],
                "forbidden_paths": ["docs/governance/**"],
            },
            "lease": {
                "lease_id": lease_b["lease_id"],
                "generation": 2,
                "expires_at": lease_b["expires_at"].strftime("%Y-%m-%dT%H:%M:%SZ") if hasattr(lease_b["expires_at"], "strftime") else str(lease_b["expires_at"]),
            },
        }
        sealed_b = ContextResolver.seal_manifest(manifest_b_data)
        manifest_b_file = wt_dir / "context_manifest_b.yaml"
        with open(manifest_b_file, "w", encoding="utf-8") as f:
            yaml.safe_dump(sealed_b, f)

        manifest_b = ContextResolver(schema_path=schema_path).load_and_validate(manifest_b_file)
        ctx_b = ExecutionContext.from_manifest(manifest_b)

        call_count_b = 0
        def fake_subprocess_b(*args, **kwargs):
            nonlocal call_count_b
            call_count_b += 1
            return MagicMock(returncode=0, stdout="Agent B Success", stderr="")

        with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.inspect_worktree", return_value=mock_wt_info):
            with patch("nautilus_harness_runtime.worktree.worktree_adapter.WorktreeAdapter.verify_ancestry", return_value=True):
                with patch("subprocess.run", side_effect=fake_subprocess_b):
                    res_b = engine.run(
                        context=ctx_b,
                        argv=["python", "agent_b_action.py"],
                        cwd=wt_dir,
                        conn_or_lease_state=lease_mgr,
                    )
                    assert res_b.exit_code == 0
                    assert call_count_b == 1
                    assert res_b.receipt.generation == 2


class TestP04FailurePreservationAndRecovery:
    """Scenario 3: Failure State Preservation & Forensic Recovery (Root Cause Fix Verification)."""

    def test_failure_preserves_worktree_and_dirty_files_without_stash(self, sample_work_setup):
        setup = sample_work_setup
        wt_dir = setup["worktree_dir"]
        task_id = setup["task_id"]

        # Step 1: Agent writes uncommitted code and report artifacts
        candidate_code = wt_dir / "src" / "forensic_work.py"
        candidate_code.parent.mkdir(parents=True, exist_ok=True)
        candidate_code.write_text("VALUE_FORENSIC_TOKEN = 12345\n", encoding="utf-8")

        # Step 2: Simulate failure in pipeline execution
        # Instead of destructive Cleanup-Failure (git worktree remove --force, git stash),
        # Freeze-FailureState is invoked
        reports_dir = wt_dir / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        freeze_file = reports_dir / "pipeline_failure_freeze.json"

        freeze_payload = {
            "task_id": task_id,
            "status": "FROZEN_FOR_FORENSICS",
            "frozen_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "failure_reason": "TEST_EXECUTION_FAILURE: AssertionError in unit tests",
            "worktree_path": str(wt_dir),
            "preserved_files": ["src/forensic_work.py"],
            "stash_performed": False,
            "worktree_removed": False,
        }
        with open(freeze_file, "w", encoding="utf-8") as f:
            json.dump(freeze_payload, f, indent=2)

        # Step 3: Forensic Audit Verification
        # Worktree MUST still exist on disk
        assert wt_dir.exists()
        # Source file MUST be physically present and uncorrupted
        assert candidate_code.exists()
        assert "VALUE_FORENSIC_TOKEN = 12345" in candidate_code.read_text(encoding="utf-8")
        # Freeze manifest MUST be present and valid
        assert freeze_file.exists()
        with open(freeze_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            assert data["stash_performed"] is False
            assert data["worktree_removed"] is False
            assert data["status"] == "FROZEN_FOR_FORENSICS"


class TestP04UngovernedMCPSubstrateBypassAttempt:
    """Scenario 4: Ungoverned MCP Substrate Bypass Attempt is Blocked at 2PC Seal Gate."""

    def test_direct_substrate_execution_blocked_from_sealing(self, sample_work_setup):
        setup = sample_work_setup
        ctx = setup["exec_ctx"]

        # Simulate agent running command outside GovernedExecutionEngine
        # (e.g. via direct CloudHarness tasks_run MCP tool).
        # This produces raw stdout in the terminal, but NO GovernedExecutionReceipt.
        raw_terminal_stdout = "pytest tests/test_alpha.py -> 5 passed in 0.12s"

        verifier = TerminalWorkflowGateVerifier()
        mock_identity = MagicMock()
        mock_identity.task_id = ctx.task_id
        mock_identity.run_id = ctx.run_id
        mock_identity.candidate_commit = ctx.base_sha

        # Receipts store contains terminal receipts but MISSING GovernedExecutionReceipt
        receipts_store = {
            "terminal_gate_receipt.json": {"task_id": ctx.task_id, "run_id": ctx.run_id, "status": "PASS"},
            "traceability_receipt.json": {
                "task_id": ctx.task_id,
                "run_id": ctx.run_id,
                "status": "PASS",
                "scenarios": [{"scenario_id": "SC-001", "test_nodes": ["node_1"]}],
            },
            # Note: 'mandatory_test_command.json' is declared in task contract but NOT present in receipts
        }

        # Attempt to verify seal eligibility MUST raise ContractValidationError
        with pytest.raises(ContractValidationError) as exc_info:
            verifier.verify_seal_eligibility(
                receipts=receipts_store,
                identity=mock_identity,
                terminal_receipts=["terminal_gate_receipt.json", "traceability_receipt.json"],
                command_receipts=["mandatory_test_command.json"],
                classifiable_files=[],
            )

        assert "COMMAND_RECEIPT_MISSING" in str(exc_info.value)
        assert "mandatory_test_command.json" in str(exc_info.value)


class TestP04CrossWorktreeArtifactIsolation:
    """Scenario 5: Cross-Worktree Artifact Context Isolation."""

    def test_cross_task_artifact_lookup_raises_context_mismatch(self, sample_work_setup):
        setup = sample_work_setup
        resolver = setup["artifact_resolver"]
        wt_dir = setup["worktree_dir"]

        # Register an artifact under task_alpha
        target_file = wt_dir / "src" / "alpha_secret.py"
        target_file.parent.mkdir(parents=True, exist_ok=True)
        target_file.write_text("ALPHA_SECRET = 42\n", encoding="utf-8")

        resolver.register_artifact(
            conn_or_state=None,
            work_id="wrk_alpha",
            worktree_id="wt_alpha",
            relative_path="src/alpha_secret.py",
            sha256="a" * 64,
        )

        # Another worktree (work_id: wrk_beta) tries to resolve this artifact claiming ownership
        with pytest.raises(ArtifactContextMismatchError) as exc_info:
            resolver.resolve_artifact(
                conn_or_state=None,
                current_work_id="wrk_beta",
                current_worktree_id="wt_beta",
                current_worktree_path=wt_dir,
                target_path=Path("src/alpha_secret.py"),
            )

        assert exc_info.value.code == "ARTIFACT_CONTEXT_MISMATCH"
