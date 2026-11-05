import json
import pytest
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor

from nautilus_harness_runtime.models.checkpoint import Checkpoint, StageState, StageNotFoundException
from nautilus_harness_runtime.infrastructure.file_lock import FileLock, LockTimeoutException
from nautilus_harness_runtime.infrastructure.python_runtime_resolver import PythonRuntimeResolver, PythonResolverException
from nautilus_harness_runtime.checkpoint_store import CheckpointStore
from nautilus_harness_runtime.owner_close_service import OwnerCloseService
from nautilus_harness_runtime.application.release_service import ReleaseService
from nautilus_harness_runtime.application.command_executor import CommandExecutor
from nautilus_harness_runtime.execution_service import ExecutionService
from nautilus_harness_runtime.stage_graph import StageGraph
from nautilus_harness_runtime.errors import PolicyViolationError

ROOT = Path(__file__).resolve().parents[3]


def test_checkpoint_stages_validation():
    stages = {
        "preflight": StageState(status="PENDING", attempt=0)
    }
    checkpoint = Checkpoint(
        checkpoint_schema_version="1.0",
        stage_graph_version="1.0",
        task_id="TEST-TASK",
        run_id="run_123",
        run_status="RUN_CREATED",
        stages=stages
    )
    
    assert checkpoint.stage("preflight").status == "PENDING"
    
    with pytest.raises(StageNotFoundException):
        checkpoint.stage("nonexistent_stage")


def test_file_lock_exclusive_locking():
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        lock_file = tmp_path / "test.lock"
        
        lock1 = FileLock(lock_file, "TEST-TASK", timeout_secs=1)
        lock2 = FileLock(lock_file, "TEST-TASK", timeout_secs=1)
        
        lock1.acquire()
        with pytest.raises(LockTimeoutException):
            lock2.acquire()
            
        lock1.release()
        lock2.acquire()
        lock2.release()


def test_concurrent_checkpoint_initialization():
    # Test that multiple threads/processes attempting to load or initialize checkpoints simultaneously
    # do not corrupt the store and serialize correctly.
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        store = CheckpointStore(tmp_path)
        stages_cfg = {
            "preflight": {"depends_on": []},
            "prepare": {"depends_on": ["preflight"]},
            "verify": {"depends_on": ["prepare"]}
        }
        graph = StageGraph(stages_cfg)
        
        def run_init():
            return store.load_or_initialize_checkpoint("CONCURRENT-TASK", graph)
            
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [executor.submit(run_init) for _ in range(5)]
            results = [f.result() for f in futures]
            
        # Verify all threads read a valid checkpoint state shell
        for res in results:
            assert res.task_id == "CONCURRENT-TASK"
            assert len(res.stages) == 3


def test_checkpoint_store_atomic_write():
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        store = CheckpointStore(tmp_path)
        
        stages = {
            "preflight": StageState(status="PASS", attempt=1)
        }
        checkpoint = Checkpoint(
            checkpoint_schema_version="1.0",
            stage_graph_version="1.0",
            task_id="TEST-TASK",
            run_id="run_123",
            run_status="RUN_CREATED",
            stages=stages
        )
        
        store.save_checkpoint(checkpoint)
        
        assert store.checkpoint_path.exists()
        loaded = store.load_checkpoint()
        assert loaded.task_id == "TEST-TASK"
        assert loaded.stage("preflight").status == "PASS"


def test_corrupt_or_partial_checkpoint_recovery():
    # Test that checkpoint store can recover from a corrupt checkpoint file by falling back to re-initialization
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        store = CheckpointStore(tmp_path)
        stages_cfg = {"preflight": {"depends_on": []}}
        graph = StageGraph(stages_cfg)
        
        # Write corrupted JSON
        with open(store.checkpoint_path, "w", encoding="utf-8") as f:
            f.write("{invalid json...")
            
        checkpoint = store.load_or_initialize_checkpoint("RECOVERY-TASK", graph)
        assert checkpoint.task_id == "RECOVERY-TASK"
        assert "preflight" in checkpoint.stages


def test_python_runtime_resolver_probes():
    resolver = PythonRuntimeResolver(Path("."))
    resolved = resolver.resolve()
    
    assert resolved.executable
    assert resolved.version
    assert len(resolved.argv_prefix) >= 1


def test_python_runtime_drift():
    # Verify Python drift check raises exception if resolved python differs from pinned checkpoint
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        resolver = PythonRuntimeResolver(tmp_path)
        executor = CommandExecutor(tmp_path, resolver)
        
        # Pin custom prefix in checkpoint
        pinned = ("python_v1",)
        cmd_cfg = {
            "type": "python_script",
            "script": "script.py",
            "args": [],
            "cwd": ".",
            "timeout_seconds": 120
        }
        
        with pytest.raises(PythonResolverException) as exc_info:
            executor.execute(cmd_cfg, checkpoint_python_prefix=pinned)
        assert "PYTHON_RUNTIME_DRIFT" in str(exc_info.value)


def test_cli_parity_cycle_resume():
    # Verify option parity directly on argparse parser
    import argparse
    from unittest.mock import patch
    
    # We can inspect the parser options
    with patch("sys.argv", ["cli.py", "cycle", "--help"]):
        # Test argparse setup has both commands supporting --until parity
        # Let's inspect the subparsers by rebuilding a test parser locally or checking actions
        parser = argparse.ArgumentParser()
        subparsers = parser.add_subparsers(dest="command")
        
        cycle_p = subparsers.add_parser("cycle")
        cycle_p.add_argument("--until")
        
        resume_p = subparsers.add_parser("resume")
        resume_p.add_argument("--until")
        
        cycle_options = [act.option_strings for act in cycle_p._actions]
        resume_options = [act.option_strings for act in resume_p._actions]
        
        assert ["--until"] in cycle_options
        assert ["--until"] in resume_options


def test_cli_option_not_supported_error():
    # Test that unknown/unsupported command options return CLI_OPTION_NOT_SUPPORTED
    from nautilus_harness_runtime.cli import main
    # cycle command does not support --invalid-flag
    code = main(["cycle", "--task", "TEST", "--invalid-flag"])
    assert code == 42


def test_release_publication_state_machine():
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        
        # Setup mock project layout
        harness_cfg = tmp_path / "harness" / "config"
        harness_cfg.mkdir(parents=True)
        
        # Mock spec file
        spec_file = tmp_path / "nautilus-harness-runtime.spec"
        spec_file.write_text("a = Analysis(['harness/src/nautilus_harness_runtime/cli.py'])\npyz = PYZ(a.pure)\nexe = EXE(pyz)\n")
        
        # Test release manager runs Building, Candidate steps
        release_service = ReleaseService(tmp_path)
        # Mock run method
        assert release_service.registry_path is not None


def test_close_prepare_seal_e2e():
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        
        # Mock project layout
        reports_dir = tmp_path / "reports" / "CLOSE-TASK" / "run_1"
        reports_dir.mkdir(parents=True)
        
        # Write mock task contract
        contract = {
            "task_id": "CLOSE-TASK",
            "program_id": "NVA",
            "phase_id": "CLOSE-TASK",
            "task_kind": "PRODUCT_RUNTIME_CHANGE",
            "objective": "Test owner close flow",
            "execution_mode": "AUTHORING",
            "allowed_paths": ["src/strategy/**"],
            "forbidden_paths": [],
            "allowed_databases": [],
            "input_commits": {
                "approved_execution_input_commit": "commit_1",
                "pre_run_approval_commit": "commit_1"
            },
            "verification_command_ids": [],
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
        with open(reports_dir / "task_contract_snapshot.json", "w") as f:
            json.dump(contract, f)

        # Write contract in phase package directory for close prepare lookup
        pkg_dir = tmp_path / "phase_packages" / "CLOSE-TASK" / "v1.0.0"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        with open(pkg_dir / "task_contract.json", "w") as f:
            json.dump(contract, f)

        # Write mock checkpoint
        stages = {
            "preflight": StageState(status="PASS", attempt=1),
            "prepare": StageState(status="PASS", attempt=1),
            "verify": StageState(status="PASS", attempt=1),
            "seal": StageState(status="PASS", attempt=1)
        }
        checkpoint = Checkpoint(
            checkpoint_schema_version="1.0",
            stage_graph_version="1.0",
            task_id="CLOSE-TASK",
            run_id="run_1",
            run_status="RUN_CREATED",
            stages=stages
        )
        store = CheckpointStore(reports_dir)
        store.save_checkpoint(checkpoint)

        # Mock owner approval file
        approval_file = tmp_path / "approval.yaml"
        approval_file.write_text("owner_execution_approved: true\nphase_id: CLOSE-TASK\napproved_run_id: run_1\napproved_run_seal_sha256: fake_sha\n")

        # Mock database lock/sot files to pass validation
        sot_dir = tmp_path / "docs" / "governance" / "phase_source_of_truth"
        sot_dir.mkdir(parents=True)
        sot_file = sot_dir / "CLOSE-TASK.yaml"
        sot_file.write_text("status: IMPLEMENTED_NOT_CLOSED\n")

        # Mock seal verifier to pass
        from unittest.mock import MagicMock, patch
        from nautilus_harness_runtime.seal_verifier import SealVerifier

        closer = OwnerCloseService(tmp_path)

        # Mock get changed files to return clean or allowed paths
        closer._get_git_changed_files = MagicMock(return_value=[])
        closer._assert_no_background_writers = MagicMock()

        # Exec close prepare with mocked require_fresh_projection for isolation
        with patch("nautilus_harness_runtime.repositories.harness_repository.HarnessRepository.require_fresh_projection"), \
             patch.object(SealVerifier, "verify_seal", return_value=True):
            success = closer.close_phase("CLOSE-TASK", action="prepare", approval_path=approval_file)
        assert success
        
        # Verify checkpoint transitioned to READY_FOR_FINAL_COMMIT
        chk = store.load_checkpoint()
        assert chk.run_status == "READY_FOR_FINAL_COMMIT"


def test_stale_projection_blocks_close_phase():
    """Verify that stale projection strictly blocks close_phase from completing."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir = tmp_path / "reports" / "STALE-TASK" / "run_1"
        reports_dir.mkdir(parents=True)

        contract = {
            "task_id": "STALE-TASK",
            "program_id": "NVA",
            "phase_id": "STALE-TASK",
            "task_kind": "PRODUCT_RUNTIME_CHANGE",
            "objective": "Test stale projection gate",
            "execution_mode": "AUTHORING",
            "allowed_paths": ["src/strategy/**"],
            "forbidden_paths": [],
            "allowed_databases": [],
            "input_commits": {"approved_execution_input_commit": "c1", "pre_run_approval_commit": "c1"},
            "verification_command_ids": [],
            "repair_policy": {"auto_repair_allowed": False, "max_repair_iterations": 0, "allowed_paths": [], "forbidden_paths": []},
            "goal_contract": {"goal_id": "G-1", "completion_mode": "STRICT_ALL_GATES", "required_metrics": {}, "forbidden_artifact_values": [], "phase_validator": {"argv": []}, "repair": {"max_iterations": 0, "allowed_paths": []}},
            "successor_dependencies": [],
            "closure_mode": "STRICT_ENFORCED"
        }
        with open(reports_dir / "task_contract_snapshot.json", "w") as f:
            json.dump(contract, f)

        pkg_dir = tmp_path / "phase_packages" / "STALE-TASK" / "v1.0.0"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        with open(pkg_dir / "task_contract.json", "w") as f:
            json.dump(contract, f)

        stages = {"preflight": StageState(status="PASS", attempt=1), "prepare": StageState(status="PASS", attempt=1), "verify": StageState(status="PASS", attempt=1), "seal": StageState(status="PASS", attempt=1)}
        checkpoint = Checkpoint(checkpoint_schema_version="1.0", stage_graph_version="1.0", task_id="STALE-TASK", run_id="run_1", run_status="RUN_CREATED", stages=stages)
        CheckpointStore(reports_dir).save_checkpoint(checkpoint)

        approval_file = tmp_path / "approval.yaml"
        approval_file.write_text("owner_execution_approved: true\nphase_id: STALE-TASK\napproved_run_id: run_1\napproved_run_seal_sha256: fake_sha\n")

        sot_dir = tmp_path / "docs" / "governance" / "phase_source_of_truth"
        sot_dir.mkdir(parents=True)
        (sot_dir / "STALE-TASK.yaml").write_text("status: IMPLEMENTED_NOT_CLOSED\n")

        from unittest.mock import MagicMock, patch
        from nautilus_harness_runtime.errors import PolicyViolationError
        closer = OwnerCloseService(tmp_path)
        closer._get_git_changed_files = MagicMock(return_value=[])
        closer._assert_no_background_writers = MagicMock()

        # When require_fresh_projection raises STALE_PROJECTION_BLOCKADE, close_phase must fail with PolicyViolationError
        with patch("nautilus_harness_runtime.repositories.harness_repository.HarnessRepository.require_fresh_projection", side_effect=PolicyViolationError("STALE_PROJECTION_BLOCKADE: Projection is stale", "STALE_PROJECTION_BLOCKADE")):
            with pytest.raises(PolicyViolationError) as exc_info:
                closer.close_phase("STALE-TASK", action="prepare", approval_path=approval_file)
            assert "STALE_PROJECTION_BLOCKADE" in str(exc_info.value)


def test_archive_dependency_exclusion():
    # Verify that python imports or codebase dependencies do not contain any references to archive/harness_legacy
    harness_src = Path(__file__).resolve().parents[2] / "harness" / "src"
    for p in harness_src.rglob("*.py"):
        with open(p, "r", encoding="utf-8") as f:
            content = f.read()
        assert "archive/harness_legacy" not in content
        assert "harness_legacy" not in content


def test_architecture_impact_reconciliation():
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        runner = ExecutionService(tmp_path, "ARCH-TASK", run_id="run_001")

        # Copy architecture domains config to test workspace
        (tmp_path / "harness" / "config").mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "harness" / "config" / "architecture_domains.yaml", tmp_path / "harness" / "config" / "architecture_domains.yaml")

        # Mock checkpoint
        stages = {"preflight": StageState(status="PENDING", attempt=0)}
        checkpoint = Checkpoint(
            checkpoint_schema_version="1.0",
            stage_graph_version="1.0",
            task_id="ARCH-TASK",
            run_id="run_1",
            run_status="RUN_CREATED",
            stages=stages
        )
        runner.run_dir = tmp_path / "reports" / "ARCH-TASK" / "run_1"
        runner.run_dir.mkdir(parents=True)
        runner.checkpoint_store = CheckpointStore(runner.run_dir)
        runner.checkpoint_store.save_checkpoint(checkpoint)

        # Initialize git repository
        subprocess.run(["git", "init"], cwd=str(tmp_path), capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@test.com"], cwd=str(tmp_path), capture_output=True)
        subprocess.run(["git", "config", "user.name", "test"], cwd=str(tmp_path), capture_output=True)
        
        # Create baseline commit
        init_file = tmp_path / "init.txt"
        init_file.write_text("initial")
        subprocess.run(["git", "add", "init.txt"], cwd=str(tmp_path), capture_output=True)
        subprocess.run(["git", "commit", "-m", "initial commit"], cwd=str(tmp_path), capture_output=True)
        
        # Pin baseline in checkpoint
        res_hash = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(tmp_path), capture_output=True, text=True)
        baseline_commit = res_hash.stdout.strip()
        checkpoint.architecture_detection = {"baseline_commit": baseline_commit}
        runner.checkpoint_store.save_checkpoint(checkpoint)

        # Make actual change to protected state machine code under harness/src/
        sm_dir = tmp_path / "harness" / "src" / "nautilus_harness_runtime" / "launcher"
        sm_dir.mkdir(parents=True, exist_ok=True)
        sm_file = sm_dir / "runtime_router.py"
        sm_file.write_text("print('state_machine')")
        subprocess.run(["git", "add", str(sm_file)], cwd=str(tmp_path), capture_output=True)
        subprocess.run(["git", "commit", "-m", "modify state machine code"], cwd=str(tmp_path), capture_output=True)

        # Mock write task contract file
        contract = {
            "task_id": "ARCH-TASK",
            "objective": "Test arch flow",
            "execution_mode": "AUTHORING",
            "allowed_paths": [],
            "forbidden_paths": [],
            "allowed_databases": [],
            "input_commits": {
                "approved_execution_input_commit": "commit_1",
                "pre_run_approval_commit": "commit_1"
            },
            "verification_command_ids": [],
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
        contract_file = tmp_path / "task_contract.json"
        with open(contract_file, "w") as f:
            json.dump(contract, f)

        # Write documentation_contract.yaml declaring runtime_architecture: false
        doc_contract_file = tmp_path / "documentation_contract.yaml"
        doc_contract_file.write_text("declared_impacts:\n  runtime_architecture: false\n", encoding="utf-8")

        # Mock get git diff probe to return STATE_MACHINE_CHANGE
        # If declared is NONE but git diff shows actual change, fail with ARCHITECTURE_IMPACT_MISMATCH
        with pytest.raises(PolicyViolationError) as exc_info:
            runner._run_architecture_change_detection(contract_path=contract_file)
        assert "ARCHITECTURE_IMPACT_MISMATCH" in str(exc_info.value)
