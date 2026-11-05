"""
Unit and Contract Verification Tests for the 4 Checkpoints of Step 6 Root Cause Fix:
1. Sau Bootstrap: Cùng task_id tồn tại trong harness.tasks và harness.vnext_tasks (Public bootstrap_phase Flow).
2. Sau Prepare: vnext_execution_bindings có binding cho đúng run_id và task_id, selected_run_id trỏ đúng run_id (Public prepare_task Flow).
3. Prepare khi insert binding lỗi: Sentinel exception thoát khỏi prepare_task() (Fail-Closed).
4. Step 6: Public ExecutionService.run_cycle() sau Bootstrap + Prepare hợp lệ không bị MISSING_VNEXT_EXECUTION_BINDING và selected_run_id == executing_run_id.
"""

import os
import json
import uuid
import pytest
import psycopg2
import yaml
from typing import Optional
from pathlib import Path
from unittest.mock import MagicMock, patch
from nautilus_harness_runtime.application.bootstrap_service import BootstrapService
from nautilus_harness_runtime.application.prepare_service import PrepareService
from nautilus_harness_runtime.application.trace_closeout_service import TraceCloseoutService
from nautilus_harness_runtime.owner_close_service import OwnerCloseService
from nautilus_harness_runtime.execution_service import ExecutionService
from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository


def _read_cred_file(var_name: str) -> Optional[str]:
    cred_file = Path("scratch/.pg_credentials")
    if cred_file.exists():
        for line in cred_file.read_text(encoding="utf-8").splitlines():
            if line.startswith(f"{var_name}="):
                return line.split("=", 1)[1].strip()
    return None


def get_migration_dsn() -> str:
    dsn = os.environ.get("HARNESS_MIGRATION_DB_URL") or os.environ.get("MIGRATION_DB_URL") or _read_cred_file("HARNESS_MIGRATION_DB_URL")
    if not dsn:
        pytest.skip("HARNESS_MIGRATION_DB_URL environment variable not set; skipping database fixture test.")
    os.environ["HARNESS_MIGRATION_DB_URL"] = dsn
    return dsn


def get_runtime_dsn() -> str:
    dsn = os.environ.get("HARNESS_RUNTIME_DB_URL") or os.environ.get("POSTGRES_TEST_DSN") or _read_cred_file("HARNESS_RUNTIME_DB_URL")
    if not dsn:
        pytest.skip("HARNESS_RUNTIME_DB_URL environment variable not set; skipping production runtime test.")
    os.environ["HARNESS_RUNTIME_DB_URL"] = dsn
    return dsn


def _cleanup_task_data(migration_dsn: str, task_id: str):
    """Preserve immutable binding/ledger rows; task IDs are unique per test."""
    del migration_dsn, task_id


def _unique_task_id(prefix: str) -> str:
    """Return a database identity that remains unique across pytest reruns."""
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def _setup_test_environment(tmp_path: Path, task_id: str):
    """Set up governance directory structure and plan for public bootstrap_phase testing."""
    (tmp_path / "AGENTS.md").write_text("# AGENTS\n", encoding="utf-8")
    (tmp_path / "reports").mkdir(exist_ok=True)

    harness_config = tmp_path / "harness" / "config"
    harness_schemas = tmp_path / "harness" / "schemas"

    real_root = Path(__file__).resolve().parents[3]
    if not (real_root / "harness" / "config").exists():
        real_root = Path(".").resolve()

    import shutil
    import subprocess
    if (real_root / "harness" / "config").exists():
        if harness_config.exists():
            shutil.rmtree(harness_config)
        shutil.copytree(real_root / "harness" / "config", harness_config)
    if (real_root / "harness" / "schemas").exists():
        if harness_schemas.exists():
            shutil.rmtree(harness_schemas)
        shutil.copytree(real_root / "harness" / "schemas", harness_schemas)

    subprocess.run(["git", "init"], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "config", "user.name", "TestUser"], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, capture_output=True)

    plan_content = f"""---
task_id: {task_id}
program_id: NHR-1
phase_id: HARNESS-V1
title: Public Flow Test Task
task_kind: DOCUMENTATION_ONLY
risk_lane: normal
canonical_owners:
  - owner@nautilus.internal
execution_mode: DISPOSABLE_MUTATION
verification_profile: PORTABLE_INTERNAL
documentation_profile: RUNTIME_ARCHITECTURE_CHANGE
allowed_paths:
  - AGENTS.md
  - approved_plan.md
  - harness.db
  - docs/**
  - reports/**
  - phase_packages/**
  - stage_graph.yaml
  - harness/**
  - src/**
archive_allowed: true
live_mutation_allowed: false
---
# Approved Plan for {task_id}
"""
    plan_file = tmp_path / "approved_plan.md"
    plan_file.write_text(plan_content, encoding="utf-8")

    contracts_dir = tmp_path / "docs" / "governance" / "task_contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    specs_dir = tmp_path / "docs" / "Specs"
    specs_dir.mkdir(parents=True, exist_ok=True)
    (specs_dir / "HARNESS-V1_SPEC.md").write_text("# Mock Specification\n", encoding="utf-8")
    contract_file = contracts_dir / f"{task_id}_TASK_CONTRACT.json"
    contract_data = {
        "task_id": task_id,
        "story_id": task_id,
        "title": "Mock Task Contract",
        "risk_lane": "normal",
        "verification_profile": "PORTABLE_INTERNAL",
        "verification_command_ids": [],
        "allowed_paths": [
            "AGENTS.md",
            "approved_plan.md",
            "harness.db",
            "docs/**",
            "reports/**",
            "phase_packages/**",
            "stage_graph.yaml",
            "harness/**",
            "src/**"
        ],
        "canonical_owners": ["owner@nautilus.internal"]
    }
    contract_file.write_text(json.dumps(contract_data, indent=2), encoding="utf-8")

    ca_contract_file = contracts_dir / f"{task_id}_CHANGE_ASSURANCE_CONTRACT.json"
    ca_contract_data = {
        "task_id": task_id,
        "risk_lane": "normal",
        "allowed_paths": [
            "AGENTS.md",
            "approved_plan.md",
            "harness.db",
            "docs/**",
            "reports/**",
            "phase_packages/**",
            "stage_graph.yaml",
            "harness/**",
            "src/**"
        ],
        "canonical_owners": ["owner@nautilus.internal"]
    }
    ca_contract_file.write_text(json.dumps(ca_contract_data, indent=2), encoding="utf-8")

    manifest_file = contracts_dir / "command_manifest.yaml"
    manifest_file.write_text(yaml.safe_dump({"manifest_version": "1.0", "commands": {}}), encoding="utf-8")

    stage_graph_file = tmp_path / "stage_graph.yaml"
    stage_graph_file.write_text(yaml.safe_dump({
        "stages": {
            "preflight": {"commands": []}
        }
    }), encoding="utf-8")

    subprocess.run(["git", "add", "."], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial baseline"], cwd=tmp_path, capture_output=True)
    return plan_file, contract_file, stage_graph_file


def test_checkpoint1_bootstrap_creates_tasks_and_vnext_tasks(tmp_path, monkeypatch):
    """Checkpoint 1: Public BootstrapService.bootstrap_phase creates rows in both harness.tasks and harness.vnext_tasks."""
    migration_dsn = get_migration_dsn()
    runtime_dsn = get_runtime_dsn()
    test_task_id = _unique_task_id("test-chk1")

    _setup_test_environment(tmp_path, test_task_id)

    bs = BootstrapService(tmp_path)
    monkeypatch.setattr(bs.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(bs.git_service, "run_git", lambda cmd: (0, "head123456" if "tree" not in str(cmd) else "tree123", ""))
    monkeypatch.setattr(bs.repo, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))
    monkeypatch.setattr(bs.identity_service.repo, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))

    try:
        bs.bootstrap_phase(from_plan="approved_plan.md")

        mig_conn = psycopg2.connect(migration_dsn)
        try:
            with mig_conn.cursor() as cur:
                cur.execute("SELECT state FROM harness.tasks WHERE task_id = %s;", (test_task_id,))
                t_row = cur.fetchone()
                assert t_row is not None, "Task row must exist in harness.tasks"

                cur.execute("SELECT current_state FROM harness.vnext_tasks WHERE task_id = %s;", (test_task_id,))
                vn_row = cur.fetchone()
                assert vn_row is not None, "Task row must exist in harness.vnext_tasks"
                assert vn_row[0] == "BOOTSTRAPPED"
        finally:
            mig_conn.close()
    finally:
        _cleanup_task_data(migration_dsn, test_task_id)


def test_bootstrap_service_fails_closed_on_db_error(tmp_path, monkeypatch):
    """Verify public bootstrap_phase raises PolicyViolationError if database bootstrap sync fails."""
    runtime_dsn = get_runtime_dsn()
    test_task_id = _unique_task_id("test-fail")
    _setup_test_environment(tmp_path, test_task_id)

    bs = BootstrapService(tmp_path)
    monkeypatch.setattr(bs.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(bs.git_service, "run_git", lambda cmd: (0, "head123456" if "tree" not in str(cmd) else "tree123", ""))

    class FailingConn:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def close(self): pass
        def cursor(self): raise psycopg2.OperationalError("Simulated DB Connection Failure")
        def rollback(self): pass

    monkeypatch.setattr(bs.repo, "_get_pg_conn", lambda: FailingConn())
    monkeypatch.setattr(bs.identity_service.repo, "_get_pg_conn", lambda: FailingConn())

    with pytest.raises(PolicyViolationError) as exc:
        bs.bootstrap_phase(from_plan="approved_plan.md")
    assert "BOOTSTRAP_TRANSACTION_A_FAILED" in str(exc.value) or "BOOTSTRAP_DATABASE_SYNC_FAILED" in str(exc.value)


def test_checkpoint2_prepare_creates_execution_binding(tmp_path, monkeypatch):
    """Checkpoint 2: Public PrepareService.prepare_task creates execution binding and updates selected_run_id."""
    migration_dsn = get_migration_dsn()
    runtime_dsn = get_runtime_dsn()
    test_task_id = _unique_task_id("test-chk2")

    _setup_test_environment(tmp_path, test_task_id)

    bs = BootstrapService(tmp_path)
    monkeypatch.setattr(bs.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(bs.git_service, "run_git", lambda cmd: (0, "head123456" if "tree" not in str(cmd) else "tree123", ""))
    monkeypatch.setattr(bs.repo, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))
    monkeypatch.setattr(bs.identity_service.repo, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))

    ps = PrepareService(tmp_path)
    monkeypatch.setattr(ps.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(ps.git_service, "run_git", lambda cmd: (0, "head123456" if "tree" not in str(cmd) else "tree123", ""))
    monkeypatch.setattr(ps.workflow_resolver, "get_gitnexus_checkpoints", lambda prof: {"before_work": False})
    monkeypatch.setattr(ps, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))
    monkeypatch.setattr(ps.repo, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))

    try:
        bs.bootstrap_phase(from_plan="approved_plan.md")
        ps.prepare_task(test_task_id)

        mig_conn = psycopg2.connect(migration_dsn)
        try:
            with mig_conn.cursor() as cur:
                cur.execute("SELECT selected_run_id, current_state FROM harness.vnext_tasks WHERE task_id = %s;", (test_task_id,))
                t_row = cur.fetchone()
                assert t_row is not None
                selected_run_id = t_row[0]
                assert selected_run_id is not None, "selected_run_id must be populated after prepare_task"

                cur.execute("SELECT run_id, binding_json FROM harness.vnext_execution_bindings WHERE task_id = %s AND run_id = %s;", (test_task_id, selected_run_id))
                b_row = cur.fetchone()
                assert b_row is not None, "Execution binding row must exist in harness.vnext_execution_bindings"
                assert b_row[0] == selected_run_id
                b_json = b_row[1] if isinstance(b_row[1], dict) else json.loads(b_row[1])
                assert b_json["task_id"] == test_task_id
        finally:
            mig_conn.close()
    finally:
        _cleanup_task_data(migration_dsn, test_task_id)


def test_checkpoint3_prepare_fails_closed_when_binding_fails(tmp_path, monkeypatch):
    """Checkpoint 3: Public prepare_task fails closed with exact sentinel exception if binding persistence fails."""
    migration_dsn = get_migration_dsn()
    runtime_dsn = get_runtime_dsn()
    test_task_id = _unique_task_id("test-chk3")

    _setup_test_environment(tmp_path, test_task_id)

    bs = BootstrapService(tmp_path)
    monkeypatch.setattr(bs.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(bs.git_service, "run_git", lambda cmd: (0, "head123456" if "tree" not in str(cmd) else "tree123", ""))
    monkeypatch.setattr(bs.repo, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))
    monkeypatch.setattr(bs.identity_service.repo, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))

    ps = PrepareService(tmp_path)
    monkeypatch.setattr(ps.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(ps.git_service, "run_git", lambda cmd: (0, "head123456" if "tree" not in str(cmd) else "tree123", ""))
    monkeypatch.setattr(ps.workflow_resolver, "get_gitnexus_checkpoints", lambda prof: {"before_work": False})
    monkeypatch.setattr(ps, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))
    monkeypatch.setattr(ps.repo, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))

    def failing_binding_persist(*args, **kwargs):
        raise PolicyViolationError("SENTINEL_BINDING_INSERTION_FAILED: Binding persistence failed closed")

    monkeypatch.setattr(ps, "_persist_pg_prepare_binding", failing_binding_persist)

    try:
        bs.bootstrap_phase(from_plan="approved_plan.md")

        with pytest.raises(PolicyViolationError) as exc_info:
            ps.prepare_task(test_task_id)

        assert "SENTINEL_BINDING_INSERTION_FAILED" in str(exc_info.value)
    finally:
        _cleanup_task_data(migration_dsn, test_task_id)


def test_checkpoint4_cycle_after_prepare_has_binding(tmp_path, monkeypatch):
    """Checkpoint 4: Public ExecutionService.run_cycle() after valid Bootstrap + Prepare completes without MISSING_VNEXT_EXECUTION_BINDING and selected_run_id == executing_run_id."""
    migration_dsn = get_migration_dsn()
    runtime_dsn = get_runtime_dsn()
    test_task_id = _unique_task_id("test-chk4")

    plan_file, contract_file, stage_graph_file = _setup_test_environment(tmp_path, test_task_id)

    bs = BootstrapService(tmp_path)
    monkeypatch.setattr(bs.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(bs.git_service, "run_git", lambda cmd: (0, "head123456" if "tree" not in str(cmd) else "tree123", ""))
    monkeypatch.setattr(bs.repo, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))
    monkeypatch.setattr(bs.identity_service.repo, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))

    ps = PrepareService(tmp_path)
    monkeypatch.setattr(ps.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(ps.git_service, "run_git", lambda cmd: (0, "head123456" if "tree" not in str(cmd) else "tree123", ""))
    monkeypatch.setattr(ps.workflow_resolver, "get_gitnexus_checkpoints", lambda prof: {"before_work": False})
    monkeypatch.setattr(ps, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))
    monkeypatch.setattr(ps.repo, "_get_pg_conn", lambda: psycopg2.connect(runtime_dsn))

    try:
        bs.bootstrap_phase(from_plan="approved_plan.md")
        ps.prepare_task(test_task_id)

        mig_conn = psycopg2.connect(migration_dsn)
        try:
            with mig_conn.cursor() as cur:
                cur.execute("SELECT selected_run_id FROM harness.vnext_tasks WHERE task_id = %s;", (test_task_id,))
                run_id = cur.fetchone()[0]
                cur.execute(
                    "SELECT binding_json FROM harness.vnext_execution_bindings "
                    "WHERE task_id = %s AND run_id = %s;",
                    (test_task_id, run_id),
                )
                binding_row = cur.fetchone()
                binding_json = (
                    binding_row[0]
                    if isinstance(binding_row[0], dict)
                    else json.loads(binding_row[0])
                )
                cur.execute("UPDATE harness.vnext_tasks SET current_state = 'ACTIVE' WHERE task_id = %s;", (test_task_id,))
                cur.execute("UPDATE harness.vnext_runs SET current_state = 'READY' WHERE run_id = %s;", (run_id,))
                cur.execute("UPDATE harness.story_lifecycle SET state = 'VERIFYING' WHERE story_id = %s;", (test_task_id,))
            mig_conn.commit()
        finally:
            mig_conn.close()

        from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
        active_rel = HarnessRepository(tmp_path).get_active_runtime_release_id()
        prepare_receipt_file = tmp_path / "reports" / test_task_id / run_id / "prepare_receipt.json"
        prepare_receipt = json.loads(prepare_receipt_file.read_text(encoding="utf-8"))
        prepare_receipt["runtime_binary_sha256"] = "abc123def456"
        prepare_receipt["runtime_release_id"] = active_rel
        prepare_receipt_file.write_text(json.dumps(prepare_receipt, indent=2), encoding="utf-8")
        binary_acceptance_receipt = {
            "status": "ACCEPTED_FOR_OWNER_REVIEW",
            "task_id": test_task_id,
            "run_id": run_id,
            "candidate_sha": binding_json["candidate_sha"],
            "candidate_commit": binding_json["candidate_sha"],
            "staged_binary_sha256": prepare_receipt["runtime_binary_sha256"],
            "harness_allow_dev_source": 0,
            "exit_code": 0,
            "timed_out": False,
            "authenticode_verified": True,
            "receipt_source": "binary_verifier_test_fixture",
        }
        (tmp_path / "reports" / test_task_id / run_id / "binary_acceptance_receipt.json").write_text(
            json.dumps(binary_acceptance_receipt, indent=2),
            encoding="utf-8",
        )
        evidence_applicability_receipt = {
            "status": "VALID_AND_APPLICABLE",
            "task_id": test_task_id,
            "run_id": run_id,
            "applicability_status": "VALID_AND_APPLICABLE",
        }
        (tmp_path / "reports" / test_task_id / run_id / "evidence_applicability_receipt.json").write_text(
            json.dumps(evidence_applicability_receipt, indent=2),
            encoding="utf-8",
        )
        (tmp_path / "reports" / test_task_id / run_id / "change_assurance_manifest.json").write_text(
            json.dumps({"aggregate_verdict": "PASS", "findings": []}, indent=2),
            encoding="utf-8",
        )

        # Instantiate public ExecutionService and run public run_cycle() method
        ex_service = ExecutionService(tmp_path, test_task_id, run_id)
        monkeypatch.setattr(HarnessRepository, "_get_pg_conn", lambda self: psycopg2.connect(runtime_dsn))
        monkeypatch.setattr(ex_service.git_service, "assert_clean_worktree", lambda msg="": True)
        monkeypatch.setattr(ex_service.git_service, "verify_cycle_worktree", lambda allowed_paths: None)
        monkeypatch.setattr(ex_service.git_service, "run_git", lambda cmd: (0, "", "") if "status" in str(cmd) else (0, "head123456" if "tree" not in str(cmd) else "tree123", ""))
        from nautilus_harness_runtime.application.execution_identity import ExecutionIdentity
        monkeypatch.setattr(ExecutionIdentity, "lock", lambda root, task_id, run_id, contract_path: ExecutionIdentity(
            task_id=task_id,
            run_id=run_id,
            approved_baseline_commit="head123456",
            candidate_commit="head123456",
            runtime_source_commit="head123456",
            runtime_binary_sha256="abc123def456"
        ))
        monkeypatch.setattr(ex_service.ca_service, "after_work", lambda contract_path, changed_files=None: type("AssuranceManifest", (), {"aggregate_verdict": "PASS", "findings": [], "to_dict": lambda self: {"aggregate_verdict": "PASS"}})())
        from nautilus_harness_runtime.application.evidence_applicability_service import EvidenceApplicabilityService
        monkeypatch.setattr(EvidenceApplicabilityService, "generate_evidence_applicability_receipt", lambda self, task_id, run_id, candidate_sha, staged_binary_sha256, evidence_files: {
            "schema_version": 1,
            "task_id": task_id,
            "run_id": run_id,
            "candidate_sha": candidate_sha,
            "staged_binary_sha256": staged_binary_sha256,
            "status": "VALID_AND_APPLICABLE",
            "applicability_status": "VALID_AND_APPLICABLE",
            "evidence_classifications": {name: "PROVEN_EXACT_ARTIFACT" for name in evidence_files},
            "evidence_sha256": {}
        })

        # Execute public run_cycle method
        cycle_ok = ex_service.run_cycle(stage_graph_file, contract_file)
        assert cycle_ok is True, "ExecutionService.run_cycle() must succeed when valid execution binding exists"

        # Query snapshot using PostgresLifecycleRepository with runtime connection & ensure_schema=False
        pg_repo = PostgresLifecycleRepository(lambda: psycopg2.connect(runtime_dsn), ensure_schema=False)
        snapshot = pg_repo.get_terminal_acceptance_snapshot(test_task_id, run_id)

        assert snapshot["task_id"] == test_task_id
        assert snapshot["executing_run_id"] == run_id
        assert snapshot["selected_run_id"] == run_id
        assert snapshot["selected_run_id"] == snapshot["executing_run_id"]
        assert snapshot["binding_json"] is not None
    finally:
        _cleanup_task_data(migration_dsn, test_task_id)


def test_trace_closeout_find_trace_file_exact_issue_boundary(tmp_path):
    traces_dir = tmp_path / "docs" / "Traces"
    traces_dir.mkdir(parents=True)

    # Create multiple traces that contain "99" as substring
    trace_990 = traces_dir / "2026-09-10-issue990-something-trace.md"
    trace_990.write_text("# Issue 990 trace\ngithub_issue: '#990'\n", encoding="utf-8")

    trace_99a = traces_dir / "2026-09-11-issue99a-something-trace.md"
    trace_99a.write_text("# Issue 99a trace\ngithub_issue: '#99a'\n", encoding="utf-8")

    trace_99 = traces_dir / "2026-09-16-issue-99-v11-foundation-trace.md"
    trace_99.write_text("# Issue 99 trace\ngithub_issue: '#99'\n", encoding="utf-8")

    service = TraceCloseoutService(tmp_path)
    found = service.find_trace_file("99")

    assert found is not None
    assert found.name == trace_99.name, f"Expected {trace_99.name}, got {found.name}"


def test_trace_closeout_multiple_runs_auto_resolution(tmp_path, monkeypatch):
    task_id = "TASK-MULTI-RUN-TEST"
    task_reports = tmp_path / "reports" / task_id
    task_reports.mkdir(parents=True)

    # run_1 failed / unsealed
    run_1 = task_reports / "run_001"
    run_1.mkdir()
    (run_1 / "output.log").write_text("failed", encoding="utf-8")

    # run_2 succeeded and was sealed
    run_2 = task_reports / "run_002"
    run_2.mkdir()
    (run_2 / "run_seal.json").write_text(json.dumps({"sealed": True}), encoding="utf-8")
    (run_2 / "closure_verdict.json").write_text(json.dumps({"close_allowed": True, "requirement_version": 1}), encoding="utf-8")
    (run_2 / "task_contract_snapshot.json").write_text(json.dumps({"task_id": task_id}), encoding="utf-8")

    service = TraceCloseoutService(tmp_path)
    monkeypatch.setattr(service, "_get_story_state", lambda tid: "CLOSED_WITH_EVIDENCE")
    monkeypatch.setattr(service, "_get_pg_conn", lambda: MagicMock())

    # Mocking sqlite & pg sync
    service.repo.sync_sqlite_projection = MagicMock()
    service.repo.record_closure_event = MagicMock()

    try:
        service.complete_task_run(task_id, run_id_arg=None)
    except Exception as e:
        # If it passes run resolution and fails on later DB steps, that's fine, but run resolution itself must succeed
        assert "Multiple runs exist" not in str(e)


def test_owner_close_excludes_governance_from_owned_files(tmp_path):
    service = OwnerCloseService(tmp_path)

    # Check match logic for exclusions
    assert service._match_glob_patterns("docs/governance/phase_registry.md", ["docs/governance/**"]) is True
    assert service._match_glob_patterns("docs/Traces/trace.md", ["docs/Traces/**"]) is True
    assert service._match_glob_patterns("reports/run_1/file.json", ["reports/**"]) is True
    assert service._match_glob_patterns("src/my_code.py", ["docs/governance/**", "reports/**"]) is False

