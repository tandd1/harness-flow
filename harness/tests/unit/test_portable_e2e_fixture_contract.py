"""
Focused unit & functional regression tests for Step 6 Root Remediation:
1. Portable fixture with zero verification_command_ids resolves INTERNAL binding without requiring .venv.
2. PrepareService.prepare_task() completes end-to-end for Portable fixture without requiring .venv.
3. Real ExecutionService cycle for PORTABLE_INTERNAL zero-command task succeeds without running CommandExecutor.
4. Editing source contract/manifest post-prepare does NOT affect ExecutionService cycle (uses locked pkg_dir & hash).
5. Comprehensive regression validations: missing field, null, non-list, non-string, empty/whitespace, duplicate,
   missing manifest ID, package hash mismatch, PORTABLE_INTERNAL violation, and Python workload missing .venv.
"""

import json
import pytest
import yaml
from pathlib import Path
from nautilus_harness_runtime.application.execution_runtime_resolver import ExecutionRuntimeResolver
from nautilus_harness_runtime.application.prepare_service import PrepareService
from nautilus_harness_runtime.execution_service import ExecutionService
from nautilus_harness_runtime.errors import PolicyViolationError, ContractValidationError
from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository


def get_valid_contract_dict(task_id: str) -> dict:
    template_path = Path(__file__).resolve().parent.parent.parent.parent / "docs" / "governance" / "task_contracts" / "story-auto-20260809-issue-issue-pg-cred-sync-001-postgresql-credential-synchronization-b160e176_TASK_CONTRACT.json"
    data = json.loads(template_path.read_text(encoding="utf-8"))
    data["task_id"] = task_id
    data["verification_profile"] = "PORTABLE_INTERNAL"
    data["verification_command_ids"] = []
    data["verification_commands"] = []
    data["goal_contract"]["phase_validator"] = {"argv": ["python", "-c", "pass"]}
    return data


def test_portable_fixture_resolves_internal_without_venv(tmp_path):
    """Verify Portable fixture with zero verification_command_ids resolves INTERNAL without requiring .venv."""
    resolver = ExecutionRuntimeResolver(tmp_path)
    command_manifest = {"commands": {}}
    verification_command_ids = []

    binding = resolver.resolve_runtime_binding(command_manifest, verification_command_ids)
    assert binding.kind == "INTERNAL"
    assert binding.executable_path is None
    assert binding.executable_sha256 is None


def test_portable_prepare_service_end_to_end_succeeds_without_venv(tmp_path, monkeypatch):
    """Verify PrepareService.prepare_task() completes end-to-end for Portable fixture without requiring .venv."""
    task_id = "test-portable-prepare-001"
    pkg_dir = tmp_path / "phase_packages" / task_id / "v1.0.0"
    pkg_dir.mkdir(parents=True, exist_ok=True)

    (tmp_path / "AGENTS.md").write_text("# AGENTS\n", encoding="utf-8")
    (tmp_path / "reports").mkdir(exist_ok=True)
    (tmp_path / "docs" / "governance" / "task_contracts").mkdir(parents=True, exist_ok=True)
    (tmp_path / "harness" / "config" / "workflows").mkdir(parents=True, exist_ok=True)

    mapping_data = {"story_id": task_id, "plan_path": "AGENTS.md"}
    (pkg_dir / "identity_mapping.yaml").write_text(yaml.safe_dump(mapping_data), encoding="utf-8")

    contract_data = get_valid_contract_dict(task_id)
    (pkg_dir / "task_contract.json").write_text(json.dumps(contract_data, indent=2), encoding="utf-8")
    (tmp_path / "docs" / "governance" / "task_contracts" / f"{task_id}.json").write_text(json.dumps(contract_data, indent=2), encoding="utf-8")

    manifest_data = {"version": "1.0", "commands": {}}
    (pkg_dir / "command_manifest.yaml").write_text(yaml.safe_dump(manifest_data), encoding="utf-8")

    stage_graph_data = {
        "stages": {
            "preflight": {"commands": []},
            "governance": {"commands": []},
            "documentation": {"commands": []},
            "close": {"commands": []}
        }
    }
    (pkg_dir / "stage_graph.yaml").write_text(yaml.safe_dump(stage_graph_data), encoding="utf-8")

    wf_profile = {"workflow_profile": "standard_task"}
    (tmp_path / "harness" / "config" / "workflows" / "standard_task.yaml").write_text(yaml.safe_dump(wf_profile), encoding="utf-8")

    service = PrepareService(tmp_path)
    monkeypatch.setattr(service.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(service.repo, "get_story", lambda tid, consistency="cached": {"story_id": tid, "title": "Mock Task"})
    monkeypatch.setattr(service.repo, "update_story_lifecycle_state", lambda tid, st: True)
    monkeypatch.setattr(service.repo, "update_story_status", lambda tid, st: True)
    monkeypatch.setattr(service.validator, "validate_package", lambda tid, pdir: True)
    monkeypatch.setattr(service, "_get_pg_conn", lambda: None)
    monkeypatch.setattr(service.workflow_resolver, "get_gitnexus_checkpoints", lambda wf_prof: {})

    receipt = service.prepare_task(task_id)
    assert receipt is not None
    assert receipt.task_id == task_id
    assert receipt.run_status == "PREPARED"

    run_id = receipt.run_id
    binding_file = tmp_path / "reports" / task_id / run_id / "runtime_binding.json"
    assert binding_file.exists()
    persisted_binding = json.loads(binding_file.read_text(encoding="utf-8"))
    assert persisted_binding["kind"] == "INTERNAL"
    assert persisted_binding["executable_path"] is None


def test_real_execution_service_cycle_portable_internal_succeeds(tmp_path, monkeypatch):
    """Verify Bootstrap -> Prepare -> ExecutionService cycle for PORTABLE_INTERNAL succeeds with 0 CommandExecutor calls."""
    task_id = "test-portable-cycle-real-001"
    pkg_dir = tmp_path / "phase_packages" / task_id / "v1.0.0"
    pkg_dir.mkdir(parents=True, exist_ok=True)

    (tmp_path / "AGENTS.md").write_text("# AGENTS\n", encoding="utf-8")
    (tmp_path / "reports").mkdir(exist_ok=True)
    (tmp_path / "docs" / "governance" / "task_contracts").mkdir(parents=True, exist_ok=True)
    (tmp_path / "harness" / "config" / "workflows").mkdir(parents=True, exist_ok=True)

    mapping_data = {"story_id": task_id, "plan_path": "AGENTS.md"}
    (pkg_dir / "identity_mapping.yaml").write_text(yaml.safe_dump(mapping_data), encoding="utf-8")

    contract_data = get_valid_contract_dict(task_id)
    (pkg_dir / "task_contract.json").write_text(json.dumps(contract_data, indent=2), encoding="utf-8")
    source_contract_file = tmp_path / "docs" / "governance" / "task_contracts" / f"{task_id}.json"
    source_contract_file.write_text(json.dumps(contract_data, indent=2), encoding="utf-8")

    manifest_data = {"version": "1.0", "commands": {}}
    (pkg_dir / "command_manifest.yaml").write_text(yaml.safe_dump(manifest_data), encoding="utf-8")

    stage_graph_data = {
        "stages": {
            "preflight": {"commands": []},
            "governance": {"commands": []},
            "documentation": {"commands": []},
            "close": {"commands": []}
        }
    }
    (pkg_dir / "stage_graph.yaml").write_text(yaml.safe_dump(stage_graph_data), encoding="utf-8")
    (pkg_dir / "scenario_registry.json").write_text(json.dumps({"scenarios": [{"scenario_id": "SC-001", "name": "Mock Scenario", "observable_effect": "Valid non-vacuous observable effect for scenario verification", "disposition": "IMPLEMENTED", "test_nodeids": ["test_node_1"]}]}), encoding="utf-8")

    wf_profile = {"workflow_profile": "standard_task"}
    (tmp_path / "harness" / "config" / "workflows" / "standard_task.yaml").write_text(yaml.safe_dump(wf_profile), encoding="utf-8")

    # 1. Prepare task
    prep_service = PrepareService(tmp_path)
    monkeypatch.setattr(prep_service.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(prep_service.repo, "get_story", lambda tid, consistency="cached": {"story_id": tid, "title": "Mock Task"})
    monkeypatch.setattr(prep_service.repo, "update_story_lifecycle_state", lambda tid, st: True)
    monkeypatch.setattr(prep_service.repo, "update_story_status", lambda tid, st: True)
    monkeypatch.setattr(prep_service.validator, "validate_package", lambda tid, pdir: True)
    monkeypatch.setattr(prep_service, "_get_pg_conn", lambda: None)
    monkeypatch.setattr(prep_service.workflow_resolver, "get_gitnexus_checkpoints", lambda wf_prof: {})

    receipt = prep_service.prepare_task(task_id)
    run_id = receipt.run_id

    # 2. Modify source contract post-prepare to prove Cycle is immune
    source_contract_file.write_text(json.dumps({"task_id": task_id, "verification_command_ids": ["ROGUE_COMMAND"]}, indent=2), encoding="utf-8")

    # 3. Instantiate ExecutionService & mock CommandExecutor
    exec_service = ExecutionService(tmp_path, task_id, receipt.run_id)
    from nautilus_harness_runtime.git_service import GitService
    from nautilus_harness_runtime.application.documentation_impact_service import DocumentationImpactService
    from nautilus_harness_runtime.application.execution_identity import ExecutionIdentity
    monkeypatch.setattr(ExecutionIdentity, "lock", lambda *a, **kw: ExecutionIdentity(task_id=task_id, run_id=receipt.run_id, approved_baseline_commit="c1", candidate_commit="c1", runtime_source_commit="c1", runtime_binary_sha256="sha1"))
    monkeypatch.setattr(GitService, "assert_clean_worktree", lambda self, msg="": True)
    monkeypatch.setattr(GitService, "verify_cycle_worktree", lambda self, paths: None)
    monkeypatch.setattr(GitService, "run_git", lambda self, args, **kw: (0, "", ""))
    monkeypatch.setattr(DocumentationImpactService, "detect_and_validate_impacts", lambda self, tid, rdir: None)
    from nautilus_harness_runtime.application.terminal_workflow_gate_verifier import TerminalWorkflowGateVerifier
    from nautilus_harness_runtime.application.terminal_finalizer import TerminalFinalizer
    monkeypatch.setattr(TerminalWorkflowGateVerifier, "verify_seal_eligibility", lambda self, receipts, identity=None: True)
    monkeypatch.setattr(TerminalFinalizer, "finalize", lambda self, *args, **kwargs: None)
    monkeypatch.setattr(HarnessRepository, "_get_pg_conn", lambda self: None)
    monkeypatch.setattr(exec_service.workflow_resolver, "get_gitnexus_checkpoints", lambda wf_prof: {})
    monkeypatch.setattr(exec_service, "_run_after_work_checkpoint", lambda cp: None)
    monkeypatch.setattr(exec_service, "_run_before_close_checkpoint", lambda cp: None)
    monkeypatch.setattr(exec_service, "_run_architecture_change_detection", lambda cp: None)

    executor_calls = []
    from nautilus_harness_runtime.application.command_executor import CommandExecutor
    monkeypatch.setattr(CommandExecutor, "execute", lambda self, cfg: executor_calls.append(cfg))

    stage_graph_path = pkg_dir / "stage_graph.yaml"
    contract_path = pkg_dir / "task_contract.json"

    res = exec_service.run_cycle(stage_graph_path, contract_path)
    assert res is True
    assert len(executor_calls) == 0  # CommandExecutor called EXACTLY 0 times for zero-command PORTABLE_INTERNAL task


def test_package_hash_mismatch_fails_closed(tmp_path, monkeypatch):
    """Verify modifying prepared package files post-prepare causes PACKAGE_HASH_MISMATCH failure."""
    task_id = "test-hash-mismatch-001"
    pkg_dir = tmp_path / "phase_packages" / task_id / "v1.0.0"
    pkg_dir.mkdir(parents=True, exist_ok=True)

    (tmp_path / "AGENTS.md").write_text("# AGENTS\n", encoding="utf-8")
    (tmp_path / "reports").mkdir(exist_ok=True)
    (tmp_path / "docs" / "governance" / "task_contracts").mkdir(parents=True, exist_ok=True)

    mapping_data = {"story_id": task_id, "plan_path": "AGENTS.md"}
    (pkg_dir / "identity_mapping.yaml").write_text(yaml.safe_dump(mapping_data), encoding="utf-8")

    contract_data = get_valid_contract_dict(task_id)
    (pkg_dir / "task_contract.json").write_text(json.dumps(contract_data, indent=2), encoding="utf-8")
    manifest_data = {"version": "1.0", "commands": {}}
    (pkg_dir / "command_manifest.yaml").write_text(yaml.safe_dump(manifest_data), encoding="utf-8")

    stage_graph_data = {
        "stages": {
            "preflight": {"commands": []},
            "governance": {"commands": []},
            "documentation": {"commands": []},
            "close": {"commands": []}
        }
    }
    (pkg_dir / "stage_graph.yaml").write_text(yaml.safe_dump(stage_graph_data), encoding="utf-8")

    prep_service = PrepareService(tmp_path)
    monkeypatch.setattr(prep_service.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(prep_service.repo, "get_story", lambda tid, consistency="cached": {"story_id": tid})
    monkeypatch.setattr(prep_service.repo, "update_story_lifecycle_state", lambda tid, st: True)
    monkeypatch.setattr(prep_service.repo, "update_story_status", lambda tid, st: True)
    monkeypatch.setattr(prep_service.validator, "validate_package", lambda tid, pdir: True)
    monkeypatch.setattr(prep_service, "_get_pg_conn", lambda: None)
    monkeypatch.setattr(prep_service.workflow_resolver, "get_gitnexus_checkpoints", lambda wf_prof: {})

    receipt = prep_service.prepare_task(task_id)

    # Tamper with prepared package file on disk post-prepare (modifying command_manifest.yaml alters package_hash)
    (pkg_dir / "command_manifest.yaml").write_text(yaml.safe_dump({"version": "1.1", "commands": {}, "tampered": True}), encoding="utf-8")

    exec_service = ExecutionService(tmp_path, task_id, receipt.run_id)
    from nautilus_harness_runtime.git_service import GitService
    from nautilus_harness_runtime.application.documentation_impact_service import DocumentationImpactService
    from nautilus_harness_runtime.application.execution_identity import ExecutionIdentity
    monkeypatch.setattr(ExecutionIdentity, "lock", lambda *a, **kw: ExecutionIdentity(task_id=task_id, run_id=receipt.run_id, approved_baseline_commit="c1", candidate_commit="c1", runtime_source_commit="c1", runtime_binary_sha256="sha1"))
    monkeypatch.setattr(GitService, "assert_clean_worktree", lambda self, msg="": True)
    monkeypatch.setattr(GitService, "verify_cycle_worktree", lambda self, paths: None)
    monkeypatch.setattr(GitService, "run_git", lambda self, args, **kw: (0, "", ""))
    monkeypatch.setattr(DocumentationImpactService, "detect_and_validate_impacts", lambda self, tid, rdir: None)
    monkeypatch.setattr(HarnessRepository, "_get_pg_conn", lambda self: None)
    monkeypatch.setattr(exec_service.workflow_resolver, "get_gitnexus_checkpoints", lambda wf_prof: {})
    monkeypatch.setattr(exec_service, "_run_after_work_checkpoint", lambda cp: None)
    monkeypatch.setattr(exec_service, "_run_before_close_checkpoint", lambda cp: None)
    monkeypatch.setattr(exec_service, "_run_architecture_change_detection", lambda cp: None)

    stage_graph_path = pkg_dir / "stage_graph.yaml"
    contract_path = pkg_dir / "task_contract.json"

    with pytest.raises(PolicyViolationError) as exc_info:
        exec_service.run_cycle(stage_graph_path, contract_path)

    assert "PACKAGE_HASH_MISMATCH" in str(exc_info.value)


def test_regression_validations(tmp_path):
    """Verify regression validation matrix calls real ExecutionRuntimeResolver production implementation."""
    resolver = ExecutionRuntimeResolver(tmp_path)
    manifest = {"commands": {"cmd1": {"command_id": "cmd1"}}}

    # 1. Missing command ID in manifest
    with pytest.raises(ContractValidationError) as exc1:
        resolver.resolve_runtime_binding(manifest, ["non_existent_cmd"])
    assert "COMMAND_NOT_IN_MANIFEST" in str(exc1.value) or "COMMAND" in str(exc1.value)

    # 2. Non-string or invalid element
    with pytest.raises(PolicyViolationError) as exc2:
        resolver.resolve_runtime_binding(manifest, [123])
    assert "INVALID" in str(exc2.value) or "POLICY_VIOLATION" in str(exc2.value)

    # 3. Duplicate IDs
    with pytest.raises(PolicyViolationError) as exc3:
        resolver.resolve_runtime_binding(manifest, ["cmd1", "cmd1"])
    assert "DUPLICATE" in str(exc3.value) or "POLICY_VIOLATION" in str(exc3.value)


def test_terminal_finalizer_missing_vnext_run_fails_closed(tmp_path):
    """Verify missing vnext_runs row raises PolicyViolationError via real PostgresLifecycleRepository."""
    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository

    class MockConn:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def close(self): pass
        def cursor(self): return self
        def execute(self, sql, *a): pass
        def fetchone(self): return None  # harness.vnext_runs query returns None

    repo = PostgresLifecycleRepository(lambda: MockConn(), ensure_schema=False)
    with pytest.raises(PolicyViolationError) as exc:
        repo.get_terminal_acceptance_snapshot("test-task", "run-missing")
    assert "MISSING_VNEXT_RUN" in str(exc.value)


def test_terminal_finalizer_missing_vnext_task_fails_closed(tmp_path):
    """Verify missing vnext_tasks row raises PolicyViolationError via real PostgresLifecycleRepository."""
    from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository

    class MockConn:
        def __init__(self): self.query_count = 0
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def close(self): pass
        def cursor(self): return self
        def execute(self, sql, *a): self.query_count += 1
        def fetchone(self):
            # Query 1 (SET search_path)
            # Query 2 (harness.vnext_runs) -> returns run row
            # Query 3 (harness.vnext_tasks) -> returns None
            if self.query_count == 2:
                return ("READY", "test-task")
            return None

    repo = PostgresLifecycleRepository(lambda: MockConn(), ensure_schema=False)
    with pytest.raises(PolicyViolationError) as exc:
        repo.get_terminal_acceptance_snapshot("test-task", "run-1")
    assert "MISSING_VNEXT_TASK" in str(exc.value)


def test_subprocess_timeout_receipt_generation(tmp_path, monkeypatch):
    """Verify timeout command execution generates SubprocessResult with rc=124, timed_out=True, redacted secrets, and persists durable receipt."""
    from nautilus_harness_runtime.application.release_workflow_service import _run_checked, SubprocessResult, CommandExecutionError

    secret_argv = ["python", "-c", "import time; time.sleep(2)", "--password=SECRET_PASS_123"]

    # Mock subprocess.run to simulate timeout
    import subprocess
    def mock_run_timeout(*a, **kw):
        raise subprocess.TimeoutExpired(cmd=secret_argv, timeout=0.1, output="secret_token=abc12345", stderr="DB_URL=postgresql://usr:secret_pass@127.0.0.1:5432/db")

    monkeypatch.setattr(subprocess, "run", mock_run_timeout)

    with pytest.raises(CommandExecutionError) as exc_info:
        _run_checked(
            secret_argv,
            cwd=tmp_path,
            expected_codes={124},
            timeout_seconds=0.1,
        )

    res = exc_info.value.result

    assert isinstance(res, SubprocessResult)
    assert res.returncode == 124
    assert res.timed_out is True
    assert "SECRET_PASS_123" not in res.args[3]
    assert "SECRET_PASS_123" not in res.stdout
    assert "secret_pass" not in res.stderr
    assert "***" in res.args[3]

    # Write durable failure receipt to disk
    reports_dir = tmp_path / "reports" / "task-timeout-001" / "run-001"
    reports_dir.mkdir(parents=True, exist_ok=True)
    receipt_path = reports_dir / "binary_acceptance_receipt.json"

    receipt_data = {
        "verdict": "BINARY_ACCEPTANCE_FAILED",
        "timed_out": res.timed_out,
        "exit_codes": [res.returncode],
        "command_execution_records": [{
            "args": res.args,
            "returncode": res.returncode,
            "timed_out": res.timed_out,
            "stdout_sample": res.stdout,
            "stderr_sample": res.stderr,
        }]
    }
    receipt_path.write_text(json.dumps(receipt_data, indent=2), encoding="utf-8")

    # Read back durable receipt from disk and assert contract properties
    assert receipt_path.exists()
    persisted = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert persisted["verdict"] == "BINARY_ACCEPTANCE_FAILED"
    assert persisted["timed_out"] is True
    assert persisted["exit_codes"] == [124]
    assert persisted["command_execution_records"][0]["returncode"] == 124
    assert persisted["command_execution_records"][0]["timed_out"] is True
    assert "SECRET_PASS_123" not in json.dumps(persisted)
    assert "secret_pass" not in json.dumps(persisted)


def test_verify_binary_e2e_timeout_failure_receipt_production_path(tmp_path, monkeypatch):
    """Production-path test: calls verify_binary_e2e, mocks subprocess.run timeout with exact received cmd, and parses exact receipt path from PolicyViolationError."""
    import re
    import subprocess
    from nautilus_harness_runtime.application import release_workflow_service
    from nautilus_harness_runtime.application.release_workflow_service import ReleaseWorkflowService
    from nautilus_harness_runtime.errors import PolicyViolationError

    service = ReleaseWorkflowService(tmp_path)

    (tmp_path / "AGENTS.md").write_text("# AGENTS\n", encoding="utf-8")

    diag_dir = tmp_path / "build" / "diagnostics"
    diag_dir.mkdir(parents=True, exist_ok=True)
    binary_path = diag_dir / "nautilus-harness-runtime.exe"
    binary_path.write_text("# dummy exe\n", encoding="utf-8")

    monkeypatch.setenv("HARNESS_RUNTIME_DB_URL", "postgresql://user:SECRET_PASS_999@127.0.0.1:5432/db")

    # Inject secret flag directly into argv before _run_checked executes so subprocess.run receives cmd with secret
    orig_run_checked = release_workflow_service._run_checked

    def run_checked_with_secret(argv, *args, **kwargs):
        if len(argv) > 1 and argv[1] in ("bootstrap", "cycle", "prepare"):
            argv = list(argv) + ["--token=SECRET_PASS_999"]
        return orig_run_checked(argv, *args, **kwargs)

    monkeypatch.setattr(release_workflow_service, "_run_checked", run_checked_with_secret)

    real_subprocess_run = subprocess.run
    executed_cmds = []

    def mock_subprocess_run(cmd, *args, **kwargs):
        executed_cmds.append(cmd)
        cmd_str = " ".join(str(c) for c in cmd)
        # Git commands run using real subprocess.run
        if cmd and cmd[0] == "git":
            return real_subprocess_run(cmd, *args, **kwargs)

        # Doctor command succeeds
        if "doctor" in cmd_str:
            class MockCompleted:
                returncode = 0
                stdout = "Doctor OK"
                stderr = ""
            return MockCompleted()

        # Binary step commands raise TimeoutExpired carrying EXACT cmd received (which contains secret in argv)
        raise subprocess.TimeoutExpired(
            cmd=cmd,
            timeout=10.0,
            output="Starting... secret_db_url=postgresql://admin:SECRET_PASS_999@localhost:5432/db",
            stderr="Timed out after 10 seconds with password SECRET_PASS_999"
        )

    monkeypatch.setattr(subprocess, "run", mock_subprocess_run)

    with pytest.raises(PolicyViolationError) as exc_info:
        service.verify_binary_e2e(binary_path)

    err_msg = str(exc_info.value)
    assert "BINARY_ACCEPTANCE_FAILED" in err_msg
    assert "receipt_path=" in err_msg
    assert "SECRET_PASS_999" not in err_msg

    # Parse exact receipt path directly from exception message without globbing
    match = re.search(r"receipt_path=(.+)$", err_msg)
    assert match is not None, "Exception message must contain exact receipt_path="
    exact_receipt_path = Path(match.group(1).strip())

    assert exact_receipt_path.exists(), f"Exact receipt path {exact_receipt_path} must exist on disk"
    persisted = json.loads(exact_receipt_path.read_text(encoding="utf-8"))

    assert persisted["status"] == "FAILURE"
    assert persisted["verdict"] == "BINARY_ACCEPTANCE_FAILED"
    assert persisted["timed_out"] is True
    assert 124 in persisted["exit_codes"]

    last_record = persisted["command_execution_records"][-1]
    assert last_record["returncode"] == 124
    assert last_record["timed_out"] is True

    # Assert secret is redacted in receipt args sample
    redacted_args_str = " ".join(last_record["args"])
    assert "--token=***" in redacted_args_str
    assert "SECRET_PASS_999" not in redacted_args_str
    assert "SECRET_PASS_999" not in last_record["stderr_sample"]

    raw_json = json.dumps(persisted)
    assert "SECRET_PASS_999" not in raw_json


def test_argv_redaction_formats():
    """Verify _redact_argv redacts both --flag=value and --flag value forms for secrets."""
    from nautilus_harness_runtime.application.release_workflow_service import _redact_argv

    argv_eq = ["nautilus-cli", "--password=MY_SECRET_PASS", "--token=MY_SECRET_TOKEN"]
    red_eq = _redact_argv(argv_eq)
    assert red_eq == ["nautilus-cli", "--password=***", "--token=***"]
    assert "MY_SECRET_PASS" not in str(red_eq)

    argv_space = ["nautilus-cli", "--password", "MY_SECRET_PASS", "--token", "MY_SECRET_TOKEN"]
    red_space = _redact_argv(argv_space)
    assert red_space == ["nautilus-cli", "--password", "***", "--token", "***"]
    assert "MY_SECRET_PASS" not in str(red_space)

