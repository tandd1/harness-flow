import hashlib
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from nautilus_harness_runtime.application.change_assurance_service import (
    ChangeAssuranceService,
)
from nautilus_harness_runtime.application.documentation_impact_service import (
    DocumentationImpactService,
)
from nautilus_harness_runtime.artifact.artifact_resolver import ArtifactResolver
from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.execution_service import ExecutionService
from nautilus_harness_runtime.git_service import (
    GitService,
    matches_path_pattern,
    normalize_repo_path,
)
from nautilus_harness_runtime.models.change_assurance import GateFinding
from nautilus_harness_runtime.providers.knowledge_graph_provider import (
    KnowledgeGraphProvider,
)
from nautilus_harness_runtime.verifiers.architecture_domain_verifier import (
    ArchitectureDomainVerifier,
)
from nautilus_harness_runtime.verifiers.change_target_verifier import (
    ChangeTargetVerifier,
)
from nautilus_harness_runtime.verifiers.conditional_db_preflight_verifier import (
    ConditionalDBPreflightVerifier,
)
from nautilus_harness_runtime.verifiers.deliverable_content_verifier import (
    DeliverableContentVerifier,
)
from nautilus_harness_runtime.verifiers.diff_ssot_reconciliation_verifier import (
    DiffSSoTReconciliationVerifier,
)
from nautilus_harness_runtime.verifiers.traceability_verifier import (
    TraceabilityVerifier,
)


def _init_git_repo(tmp_path: Path) -> str:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    f1 = tmp_path / "src" / "app.py"
    f1.parent.mkdir(parents=True, exist_ok=True)
    f1.write_text("def run():\n    return 1\n", encoding="utf-8")
    f2 = tmp_path / "src" / "legacy.py"
    f2.write_text("def old():\n    return 0\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "initial"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    res = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    )
    return res.stdout.strip()


def test_gap01_collect_candidate_diff_unifies_committed_staged_unstaged_untracked_and_deleted(
    tmp_path: Path,
):
    base_sha = _init_git_repo(tmp_path)
    # 1. Committed change after base_sha + committed deletion
    (tmp_path / "src" / "app.py").write_text("def run():\n    return 2\n", encoding="utf-8")
    subprocess.run(
        ["git", "rm", "src/legacy.py"], cwd=tmp_path, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "commit", "-am", "commit 2"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    # 2. Staged new file
    staged = tmp_path / "src" / "staged.py"
    staged.write_text("x = 1\n", encoding="utf-8")
    subprocess.run(
        ["git", "add", "src/staged.py"], cwd=tmp_path, check=True, capture_output=True
    )
    # 3. Unstaged modification + untracked file
    untracked = tmp_path / "src" / "untracked.py"
    untracked.write_text("y = 2\n", encoding="utf-8")

    gs = GitService(tmp_path)
    snap = gs.collect_candidate_diff(base_sha)
    assert "src/app.py" in snap.changed_files
    assert "src/staged.py" in snap.changed_files
    assert "src/untracked.py" in snap.changed_files
    assert "src/legacy.py" not in snap.changed_files
    assert "src/legacy.py" in snap.deleted_files
    assert "src/legacy.py" in snap.all_touched_paths
    assert "src/staged.py" in snap.new_files
    assert "src/untracked.py" in snap.new_files


def test_gap01_collect_candidate_diff_fails_closed_on_invalid_base_commit(
    tmp_path: Path,
):
    _init_git_repo(tmp_path)
    gs = GitService(tmp_path)
    with pytest.raises(PolicyViolationError) as exc_info:
        gs.collect_candidate_diff("deadbeef" * 5)
    assert exc_info.value.code == "CANDIDATE_DIFF_RESOLUTION_FAILED"


def test_gap02_empty_candidate_diff_blocks_after_work(tmp_path: Path):
    base_sha = _init_git_repo(tmp_path)
    run_dir = tmp_path / "reports" / "task-1" / "run_1"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "prepare_receipt.json").write_text(
        json.dumps({"git_commit": base_sha}), encoding="utf-8"
    )
    (run_dir / "change_target_lock.json").write_text(
        json.dumps(
            {
                "task_id": "task-1",
                "run_id": "run_1",
                "risk_lane": "normal",
                "baseline_git_sha": base_sha,
                "allowed_paths": ["src/**"],
                "forbidden_paths": [],
            }
        ),
        encoding="utf-8",
    )
    ca = ChangeAssuranceService(tmp_path)
    manifest = ca.after_work(
        task_id="task-1",
        run_id="run_1",
        run_dir=run_dir,
        changed_files=[],
        new_files=[],
        deleted_files=[],
    )
    assert manifest.aggregate_verdict == "BLOCK"
    assert any(
        f.gate_id == "CANDIDATE_DIFF_NON_EMPTY" and f.verdict == "BLOCK"
        for f in manifest.findings
    )


def test_gap03_policy_inheritance_and_missing_required_gate_blocks(tmp_path: Path):
    ca = ChangeAssuranceService(tmp_path)
    policy = {
        "risk_lanes": {
            "tiny": {"required_gates": ["GATE_A"]},
            "normal": {"inherits": "tiny", "required_gates": ["GATE_B"]},
            "high_risk": {"inherits": "normal", "required_gates": ["GATE_C"]},
        }
    }
    gates = ca._resolve_required_gates(policy, "high_risk")
    assert gates == ["GATE_A", "GATE_B", "GATE_C"]


def test_gap03_waived_verdict_preserved_not_overwritten_to_pass(tmp_path: Path):
    base_sha = _init_git_repo(tmp_path)
    (tmp_path / "src" / "app.py").write_text("def run():\n    return 3\n", encoding="utf-8")
    run_dir = tmp_path / "reports" / "task-1" / "run_1"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "change_target_lock.json").write_text(
        json.dumps(
            {
                "task_id": "task-1",
                "run_id": "run_1",
                "risk_lane": "tiny",
                "baseline_git_sha": base_sha,
                "allowed_paths": ["src/**"],
                "forbidden_paths": [],
                "waived_gates": {"CHANGE_TARGET_SCOPE": "Owner approved waiver"},
            }
        ),
        encoding="utf-8",
    )
    ca = ChangeAssuranceService(tmp_path)
    manifest = ca.after_work(
        task_id="task-1",
        run_id="run_1",
        run_dir=run_dir,
        changed_files=["src/app.py"],
        new_files=[],
        deleted_files=[],
    )
    scope_finding = next(
        f for f in manifest.findings if f.gate_id == "CHANGE_TARGET_SCOPE"
    )
    assert scope_finding.verdict == "WAIVED"


def test_gap04_knowledge_graph_before_work_does_not_mask_unindexed_and_checks_file_hashes(
    tmp_path: Path,
):
    base_sha = _init_git_repo(tmp_path)
    f_path = tmp_path / "src" / "app.py"
    f_path.write_text("def run():\n    return 99\n", encoding="utf-8")
    gn_dir = tmp_path / "graphify-out"
    gn_dir.mkdir(parents=True, exist_ok=True)
    # Stale fileHash for src/app.py
    (gn_dir / "meta.json").write_text(
        json.dumps(
            {
                "lastCommit": base_sha,
                "fileHashes": {"src/app.py": "0" * 64},
            }
        ),
        encoding="utf-8",
    )
    provider = KnowledgeGraphProvider(tmp_path)
    freshness = provider.verify_index_freshness(
        expected_head_sha=base_sha, changed_files=["src/app.py"]
    )
    assert freshness["fresh"] is False
    assert freshness["status"] == "STALE_INDEX"
    assert "src/app.py" in freshness["stale_files"]

    # Now update hash to match disk
    actual_sha = hashlib.sha256(f_path.read_bytes()).hexdigest()
    (gn_dir / "meta.json").write_text(
        json.dumps(
            {
                "lastCommit": base_sha,
                "fileHashes": {"src/app.py": actual_sha},
            }
        ),
        encoding="utf-8",
    )
    freshness_ok = provider.verify_index_freshness(
        expected_head_sha=base_sha, changed_files=["src/app.py"]
    )
    assert freshness_ok["fresh"] is True


def test_gap05_matches_path_pattern_rejects_sibling_prefix_and_path_traversal(
    tmp_path: Path,
):
    assert matches_path_pattern("src/risk/engine.py", "src/risk") is True
    assert matches_path_pattern("src/risk_bypass/engine.py", "src/risk") is False
    assert matches_path_pattern("src/risk_bypass/engine.py", "src/risk/**") is False
    assert matches_path_pattern("src/risk/sub/a.py", "src/risk/**") is True
    assert matches_path_pattern("src/risk/a.py", "src/risk/*.py") is True
    assert matches_path_pattern("src/risk/sub/a.py", "src/risk/*.py") is False

    with pytest.raises(PolicyViolationError) as exc_info:
        normalize_repo_path("docs/../../etc/passwd")
    assert exc_info.value.code == "PATH_TRAVERSAL_REJECTED"

    ct_verifier = ChangeTargetVerifier(tmp_path)
    finding = ct_verifier.verify(
        changed_files=["src/risk_bypass/engine.py"],
        allowed_paths=["src/risk"],
        forbidden_paths=[],
    )
    assert finding.verdict == "BLOCK"

    ds_verifier = DiffSSoTReconciliationVerifier(tmp_path)
    ds_finding = ds_verifier.verify(
        changed_files=["src/risk_bypass/engine.py"],
        new_files=[],
        allowed_files=["src/risk"],
        forbidden_paths=[],
    )
    assert ds_finding.verdict == "BLOCK"


def test_gap06_closure_impact_signature_and_deliverable_content_verifier(
    tmp_path: Path,
):
    # Empty doc / hollow stub check
    doc_file = tmp_path / "docs" / "Specs" / "spec.md"
    doc_file.parent.mkdir(parents=True, exist_ok=True)
    doc_file.write_text("TODO stub", encoding="utf-8")

    py_stub = tmp_path / "src" / "hollow.py"
    py_stub.parent.mkdir(parents=True, exist_ok=True)
    py_stub.write_text("def foo():\n    pass\n", encoding="utf-8")

    dcv = DeliverableContentVerifier(tmp_path)
    finding = dcv.verify(
        changed_files=["src/hollow.py", "docs/Specs/spec.md"],
        required_deliverables=[
            {
                "path": "docs/Specs/spec.md",
                "min_bytes": 50,
                "required_headings": ["## Overview"],
            }
        ],
    )
    assert finding.verdict == "BLOCK"
    assert "HOLLOW_STUB_DELIVERABLE_PROHIBITED" in finding.reason or "REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE" in finding.reason

    # ArtifactResolver rejects zero sha256 and empty deliverable
    resolver = ArtifactResolver(tmp_path)
    with pytest.raises(ValueError, match="cannot be all-zeros"):
        resolver.register_artifact(
            artifact_id="art-1",
            task_id="t-1",
            run_id="r-1",
            artifact_type="DOC",
            producer_stage="EXECUTE",
            path="docs/Specs/spec.md",
            sha256="0" * 64,
        )

    empty_f = tmp_path / "docs" / "empty.md"
    empty_f.write_text("   \n  ", encoding="utf-8")
    with pytest.raises(PolicyViolationError) as exc_info:
        resolver.register_deliverables_from_worktree(
            task_id="t-1",
            run_id="r-1",
            contract={"required_docs": ["docs/empty.md"]},
        )
    assert exc_info.value.code == "EMPTY_DELIVERABLE_ARTIFACT"


def test_gap07_static_quality_excludes_deleted_files_and_scopes_to_allowed_paths(
    tmp_path: Path,
):
    base_sha = _init_git_repo(tmp_path)
    (tmp_path / "src" / "app.py").write_text("def run():\n    return 42\n", encoding="utf-8")
    subprocess.run(
        ["git", "rm", "src/legacy.py"], cwd=tmp_path, check=True, capture_output=True
    )
    run_dir = tmp_path / "reports" / "task-1" / "run_1"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "prepare_receipt.json").write_text(
        json.dumps({"git_commit": base_sha}), encoding="utf-8"
    )

    gs = GitService(tmp_path)
    snap = gs.collect_candidate_diff(base_sha)
    allowed_paths = ["src/**"]
    scoped_py = [
        f
        for f in snap.changed_files
        if f.endswith(".py")
        and f not in snap.deleted_files
        and any(matches_path_pattern(f, pat) for pat in allowed_paths)
    ]
    assert scoped_py == ["src/app.py"]
    assert "src/legacy.py" not in scoped_py


def test_gap08_no_hardcoded_nhr_task_ids_in_execution_service():
    exec_file = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "nautilus_harness_runtime"
        / "execution_service.py"
    )
    content = exec_file.read_text(encoding="utf-8")
    assert '"NHR" + "-1"' not in content
    assert '"NHR-1' not in content
    assert "'NHR-1" not in content


def test_gap09_documentation_impact_reads_sql_file_contents_not_filenames(
    tmp_path: Path,
):
    base_sha = _init_git_repo(tmp_path)
    sql_file = tmp_path / "sql" / "20261013_update.sql"
    sql_file.parent.mkdir(parents=True, exist_ok=True)
    sql_file.write_text(
        "-- comment CREATE TABLE ignored\nCREATE TABLE risk_limits (id INT);\nGRANT SELECT ON risk_limits TO app_user;\n",
        encoding="utf-8",
    )
    pkg_dir = tmp_path / "phase_packages" / "task-sql" / "v1.0.0"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "documentation_contract.yaml").write_text(
        "declared_impacts:\n  database_schema: true\n  database_permissions: true\n",
        encoding="utf-8",
    )
    run_dir = tmp_path / "reports" / "task-sql" / "run_1"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "prepare_receipt.json").write_text(
        json.dumps({"git_commit": base_sha}), encoding="utf-8"
    )

    svc = DocumentationImpactService(tmp_path)
    with pytest.raises(PolicyViolationError) as exc_info:
        svc.detect_and_validate_impacts(
            "task-sql", run_dir, changed_files=["sql/20261013_update.sql"]
        )
    assert "DATABASE_SOURCE_OF_TRUTH_UPDATE_REQUIRED" in str(exc_info.value)
    assert "DATABASE_ACCESS_CONTROL_UPDATE_REQUIRED" in str(exc_info.value)


def test_gap10_architecture_domain_escalation_and_migration_attestation(
    tmp_path: Path,
):
    # Copy canonical architecture_domains.yaml into tmp_path
    repo_root = Path(__file__).resolve().parents[3]
    cfg_dir = tmp_path / "harness" / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "architecture_domains.yaml").write_text(
        (repo_root / "harness" / "config" / "architecture_domains.yaml").read_text(
            encoding="utf-8"
        ),
        encoding="utf-8",
    )

    adv = ArchitectureDomainVerifier(tmp_path)
    # Cross-domain d=1 caller without approval -> BLOCK
    res_cross = adv.verify(
        changed_files=["src/risk/manager.py"],
        authorized_domains=["DOMAIN_STRATEGY_AND_PORTFOLIO"],
        d1_caller_files=["runtime/live_runner.py"],
        cross_domain_owner_approved=False,
    )
    assert res_cross.verdict == "BLOCK"
    assert "CROSS_DOMAIN_IMPACT_ESCALATION_REQUIRED" in res_cross.reason

    # Migration touched without migration_attestation.json -> BLOCK
    sql_f = tmp_path / "sql" / "migrations" / "001_init.sql"
    sql_f.parent.mkdir(parents=True, exist_ok=True)
    sql_f.write_text("CREATE TABLE t1 (id INT);\n", encoding="utf-8")
    run_dir = tmp_path / "reports" / "t1" / "run_1"
    run_dir.mkdir(parents=True, exist_ok=True)

    res_mig_missing = adv.verify(
        changed_files=["sql/migrations/001_init.sql"],
        db_impact="MIGRATION",
        run_dir=run_dir,
    )
    assert res_mig_missing.verdict == "BLOCK"
    assert "MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED" in res_mig_missing.reason

    # ConditionalDBPreflightVerifier also blocks without migration_attestation.json
    db_verifier = ConditionalDBPreflightVerifier(tmp_path)
    res_db_missing = db_verifier.verify(
        changed_files=["sql/migrations/001_init.sql"],
        db_impact="MIGRATION",
        preflight_Ran=True,
        preflight_Passed=True,
        run_dir=run_dir,
    )
    assert res_db_missing.verdict == "BLOCK"
    assert "MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED" in res_db_missing.reason


def test_gap11_traceability_verifier_rejects_none_changed_files(tmp_path: Path):
    tv = TraceabilityVerifier(tmp_path)
    finding = tv.verify(changed_files=None)
    assert finding.verdict == "BLOCK"
    assert "MISSING_CANDIDATE_DIFF_INPUT" in finding.reason
    assert not hasattr(tv, "_get_modified_files_from_git")


def test_gap12_legacy_nhr_scripts_tombstoned():
    repo_root = Path(__file__).resolve().parents[3]
    scripts_dir = repo_root / "harness" / "scripts"
    tombstoned = [
        "build_release_nhr_116.py",
        "build_release_nhr_117.py",
        "build_release_nhr_117_p2.py",
        "build_release_nhr_119.py",
        "build_release_nhr_1110.py",
        "build_release_nhr_1111.py",
        "build_release_nhr_1112.py",
        "build_release_nhr_1113.py",
        "build_release_nhr_1118.py",
        "certify_release_nhr_118.py",
        "certify_release_nhr_119.py",
        "certify_release_nhr_1110.py",
        "certify_release_nhr_1111.py",
        "certify_release_nhr_1112.py",
        "certify_release_nhr_1113.py",
        "activate_release_nhr_1112.py",
        "activate_release_nhr_1113.py",
        "generate_NHR_115_evidence.py",
    ]
    for name in tombstoned:
        p = scripts_dir / name
        if not p.exists():
            continue
        txt = p.read_text(encoding="utf-8")
        lines = [line for line in txt.splitlines() if line.strip()]
        assert len(lines) <= 15, f"{name} has {len(lines)} lines"
        assert "VERSION_SPECIFIC_RELEASE_BUILDER_FORBIDDEN" in txt, f"{name} missing guard"
        assert "sys.exit(26)" in txt, f"{name} missing sys.exit(26)"
