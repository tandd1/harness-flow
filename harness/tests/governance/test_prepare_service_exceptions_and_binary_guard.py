import ast
import json
from pathlib import Path
from unittest.mock import MagicMock
import pytest

from nautilus_harness_runtime.application.prepare_service import PrepareService
from nautilus_harness_runtime.errors import PolicyViolationError
from scripts.guards.runtime_sync_guard import (
    SEMIF_RUNTIME_SYNC_OPTIONS,
    audit_runtime_sync,
)
from scripts.guards.preflight_self_check import ShiftLeftPreflightAuditor


def test_prep_ast_no_swallowed_exceptions():
    """TEST-PREP-AST-01: Verify AST in prepare_service.py contains 0 empty or pass-only except handlers."""
    repo_root = Path(__file__).resolve().parents[3]
    prep_file = repo_root / "harness" / "src" / "nautilus_harness_runtime" / "application" / "prepare_service.py"
    assert prep_file.is_file(), f"File not found: {prep_file}"

    tree = ast.parse(prep_file.read_text(encoding="utf-8"))

    violations = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            # Check empty or pass only
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                violations.append(f"Line {node.lineno}: ExceptHandler contains only 'pass'")
            # Check ellipsis only
            if (
                len(node.body) == 1
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and node.body[0].value.value is Ellipsis
            ):
                violations.append(f"Line {node.lineno}: ExceptHandler contains only '...'")
            # Untyped except: without re-raising or structured logging
            if node.type is None:
                violations.append(f"Line {node.lineno}: Bare untyped except clause")

    assert not violations, f"AST exception violations detected:\n" + "\n".join(violations)


def test_semif_runtime_sync_options_contract():
    """Verify OpenJev SemIf closed-set options contract."""
    assert "OPT_A_IN_SYNC" in SEMIF_RUNTIME_SYNC_OPTIONS
    assert "OPT_B_SOURCE_DRIFT_NOTICE" in SEMIF_RUNTIME_SYNC_OPTIONS
    assert "OPT_C_BINARY_MISSING_ERROR" in SEMIF_RUNTIME_SYNC_OPTIONS

    assert SEMIF_RUNTIME_SYNC_OPTIONS["OPT_A_IN_SYNC"]["status"] == "PASS"
    assert SEMIF_RUNTIME_SYNC_OPTIONS["OPT_B_SOURCE_DRIFT_NOTICE"]["status"] == "NOTICE"
    assert SEMIF_RUNTIME_SYNC_OPTIONS["OPT_C_BINARY_MISSING_ERROR"]["status"] == "FAIL"


def test_semif_runtime_sync_clean(tmp_path):
    """TEST-SEMIF-SYNC-01: Clean repo state evaluates to OPT_A_IN_SYNC."""
    dummy_bin = tmp_path / "nautilus-harness-runtime.exe"
    dummy_bin.write_bytes(b"MZ_DUMMY_BINARY")

    receipt = audit_runtime_sync(
        repo_root=tmp_path,
        custom_git_files=[],
        custom_binary_path=dummy_bin,
    )
    assert receipt["selected_option"] == "OPT_A_IN_SYNC"
    assert receipt["status"] == "PASS"
    assert receipt["severity"] == "INFO"
    assert receipt["binary_exists"] is True
    assert receipt["drift_detected"] is False
    assert receipt["modified_source_files"] == []


def test_semif_runtime_sync_drift(tmp_path):
    """TEST-SEMIF-SYNC-02: Modified harness/src source evaluates to OPT_B_SOURCE_DRIFT_NOTICE."""
    dummy_bin = tmp_path / "nautilus-harness-runtime.exe"
    dummy_bin.write_bytes(b"MZ_DUMMY_BINARY")

    modified_files = [
        "harness/src/nautilus_harness_runtime/application/prepare_service.py",
        "scripts/guards/runtime_sync_guard.py",
    ]

    receipt = audit_runtime_sync(
        repo_root=tmp_path,
        custom_git_files=modified_files,
        custom_binary_path=dummy_bin,
    )
    assert receipt["selected_option"] == "OPT_B_SOURCE_DRIFT_NOTICE"
    assert receipt["status"] == "NOTICE"
    assert receipt["severity"] == "WARNING"
    assert receipt["binary_exists"] is True
    assert receipt["drift_detected"] is True
    assert "harness/src/nautilus_harness_runtime/application/prepare_service.py" in receipt["modified_source_files"]


def test_semif_runtime_sync_missing_binary(tmp_path):
    """TEST-SEMIF-SYNC-03: Missing binary evaluates to OPT_C_BINARY_MISSING_ERROR."""
    missing_bin = tmp_path / "bin" / "releases" / "NHR-1.3.37" / "nautilus-harness-runtime.exe"

    receipt = audit_runtime_sync(
        repo_root=tmp_path,
        custom_binary_path=missing_bin,
    )
    assert receipt["selected_option"] == "OPT_C_BINARY_MISSING_ERROR"
    assert receipt["status"] == "FAIL"
    assert receipt["severity"] == "ERROR"
    assert receipt["binary_exists"] is False
    assert receipt["remediation"] is not None


def test_gate9_preflight_integration():
    """TEST-GATE9-PREFLIGHT: Preflight Gate 9 integrates seamlessly into ShiftLeftPreflightAuditor."""
    auditor = ShiftLeftPreflightAuditor(task_id="test-task-172")
    res = auditor.check_runtime_binary_sync()
    assert res.index == 9
    assert res.name == "RUNTIME BINARY SYNC"
    assert res.passed is True


def _setup_mock_task_workspace(tmp_path: Path, task_id: str) -> Path:
    import yaml

    (tmp_path / "AGENTS.md").write_text("# AGENTS\n", encoding="utf-8")
    (tmp_path / "reports").mkdir(exist_ok=True)
    pkg_dir = tmp_path / "phase_packages" / task_id / "v1.0.0"
    pkg_dir.mkdir(parents=True, exist_ok=True)

    mapping_data = {"story_id": task_id, "plan_path": "AGENTS.md"}
    (pkg_dir / "identity_mapping.yaml").write_text(yaml.safe_dump(mapping_data), encoding="utf-8")

    contract = {
        "task_id": task_id,
        "input_commits": {"pre_run_approval_commit": "HEAD"},
        "verification_command_ids": [],
    }
    (pkg_dir / "task_contract.json").write_text(json.dumps(contract), encoding="utf-8")
    (pkg_dir / "command_manifest.yaml").write_text("commands: {}\n", encoding="utf-8")
    (pkg_dir / "stage_graph.yaml").write_text("stages:\n  STAGE_1:\n    commands: []\n", encoding="utf-8")
    (pkg_dir / "documentation_contract.yaml").write_text("docs: []\n", encoding="utf-8")
    (pkg_dir / "evidence_contract.yaml").write_text("evidence: []\n", encoding="utf-8")

    wf_dir = tmp_path / "harness" / "config" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (wf_dir / "standard_task.yaml").write_text("workflow_profile: standard_task\n", encoding="utf-8")

    return pkg_dir


def test_prep_auto_seal_manifest_success(tmp_path, monkeypatch):
    """TEST-PREP-SEAL-02: PrepareService automatically seals context_manifest.yaml upon promotion."""
    task_id = "test-task-seal-success"
    _setup_mock_task_workspace(tmp_path, task_id)

    prep = PrepareService(root_dir=tmp_path)
    monkeypatch.setattr(prep, "_get_pg_conn", lambda: None)
    monkeypatch.setattr(prep.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(prep.git_service, "get_git_head", lambda: "mock_head_sha_123")
    monkeypatch.setattr(prep.git_service, "run_git", lambda cmd: (0, "mock_head_sha_123", ""))
    monkeypatch.setattr(prep.validator, "validate_package", lambda tid, pdir: True)
    monkeypatch.setattr(prep.repo, "get_story", lambda tid, consistency="cached": {"story_id": tid, "title": "Test Story"})
    monkeypatch.setattr(prep.repo, "update_story_lifecycle_state", lambda tid, st: None)
    monkeypatch.setattr(prep.repo, "update_story_status", lambda tid, st: None)
    monkeypatch.setattr(prep.workflow_resolver, "get_knowledge_graph_checkpoints", lambda wf_prof: {"before_work": False})

    sealed_called = {}

    def mock_seal(**kwargs):
        sealed_called.update(kwargs)
        run_dir = tmp_path / "reports" / task_id / kwargs["run_id"]
        run_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = run_dir / "context_manifest.yaml"
        manifest_path.write_text("schema_version: 1.0.0\n", encoding="utf-8")
        return manifest_path

    monkeypatch.setattr("tools.harness.seal_context_manifest.generate_and_seal_manifest", mock_seal)

    chk = prep.prepare_task(task_id)
    assert chk is not None
    assert sealed_called["task_id"] == task_id
    assert "run_id" in sealed_called
    assert (tmp_path / "reports" / task_id / sealed_called["run_id"] / "context_manifest.yaml").is_file()


def test_prep_auto_seal_manifest_fail_closed(tmp_path, monkeypatch):
    """TEST-PREP-FAIL-03: PrepareService fails closed if context manifest sealing throws."""
    task_id = "test-task-seal-fail"
    _setup_mock_task_workspace(tmp_path, task_id)

    prep = PrepareService(root_dir=tmp_path)
    monkeypatch.setattr(prep, "_get_pg_conn", lambda: None)
    monkeypatch.setattr(prep.git_service, "assert_clean_worktree", lambda msg="": True)
    monkeypatch.setattr(prep.git_service, "get_git_head", lambda: "mock_head_sha_123")
    monkeypatch.setattr(prep.git_service, "run_git", lambda cmd: (0, "mock_head_sha_123", ""))
    monkeypatch.setattr(prep.validator, "validate_package", lambda tid, pdir: True)
    monkeypatch.setattr(prep.repo, "get_story", lambda tid, consistency="cached": {"story_id": tid, "title": "Test Story"})
    monkeypatch.setattr(prep.repo, "update_story_lifecycle_state", lambda tid, st: None)
    monkeypatch.setattr(prep.repo, "update_story_status", lambda tid, st: None)
    monkeypatch.setattr(prep.workflow_resolver, "get_knowledge_graph_checkpoints", lambda wf_prof: {"before_work": False})

    def failing_seal(**kwargs):
        raise OSError("Permission denied writing manifest")

    monkeypatch.setattr("tools.harness.seal_context_manifest.generate_and_seal_manifest", failing_seal)

    with pytest.raises(PolicyViolationError) as exc_info:
        prep.prepare_task(task_id)

    assert "CONTEXT_MANIFEST_SEAL_FAILED" in str(exc_info.value)
