"""
harness/tests/governance/test_speckit_ponytail_pstack_integration.py
───────────────────────────────────────────────────────────────────
Unit & Integration Test Suite for Issue 171:
Spec Kit, Ponytail Invariant & pstack Shift-Left Integration Architecture.

Validates the 5 Core Invariants:
1. Zero External Directories (.specify/ Purge & Gating)
2. Single-Bridge Rule (Task paths auto-synced to task_contract.json)
3. Draft-First Reflection Loop (Status: DRAFT blocked, APPROVED_FOR_EXECUTION required)
4. Ponytail YAGNI Pruning (Intentional cuts & shortest working diff)
5. In-Worktree pstack Engine compliance
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest
import yaml

from nautilus_harness_runtime.application.speckit_service import (
    SingleBridgeCompiler,
    SpecKitInvariantVerifier,
)
from nautilus_harness_runtime.errors import PolicyViolationError
from scripts.guards.plan_quality_guard import PlanQualityGuard
from scripts.guards.aerospace_icd_guard import AerospaceSpecValidator


def test_forbidden_external_directory_blocked(tmp_path: Path):
    """Invariant 1: Assert error raised when .specify/ exists at repo root."""
    specify_dir = tmp_path / ".specify"
    specify_dir.mkdir(parents=True)

    verifier = SpecKitInvariantVerifier(root_dir=tmp_path)
    with pytest.raises(PolicyViolationError) as exc_info:
        verifier.validate_zero_external_directories()

    assert "FORBIDDEN_EXTERNAL_DIRECTORY" in str(exc_info.value)
    assert ".specify" in str(exc_info.value)


def test_forbidden_external_directory_allowed_when_absent(tmp_path: Path):
    """Invariant 1: Pass when .specify/ is absent."""
    verifier = SpecKitInvariantVerifier(root_dir=tmp_path)
    verifier.validate_zero_external_directories()


def test_spec_status_draft_blocked(tmp_path: Path):
    """Invariant 3: Assert error raised when specification status is DRAFT."""
    spec_file = tmp_path / "test-spec.md"
    spec_file.write_text(
        """# Specification
- **Status**: DRAFT (Pending Review)
- **Document ID**: 2026-11-03-TEST-SPEC
## 1. Objective
Test objective.
""",
        encoding="utf-8",
    )

    verifier = SpecKitInvariantVerifier(root_dir=tmp_path)
    with pytest.raises(PolicyViolationError) as exc_info:
        verifier.validate_spec_status(spec_file)

    assert "SPEC_STATUS_DRAFT_BLOCKED" in str(exc_info.value)


def test_spec_status_approved_allowed(tmp_path: Path):
    """Invariant 3: Pass when specification status is APPROVED_FOR_EXECUTION."""
    spec_file = tmp_path / "test-spec.md"
    spec_file.write_text(
        """# Specification
- **Status**: APPROVED_FOR_EXECUTION
- **Document ID**: 2026-11-03-TEST-SPEC
## 1. Objective
Test objective.
""",
        encoding="utf-8",
    )

    verifier = SpecKitInvariantVerifier(root_dir=tmp_path)
    status = verifier.validate_spec_status(spec_file)
    assert status == "APPROVED_FOR_EXECUTION"


def test_ponytail_yagni_pruning_audit(tmp_path: Path):
    """Invariant 4: Assert error raised when Spec lacks Intentional YAGNI Cuts section."""
    spec_without_yagni = tmp_path / "spec_no_yagni.md"
    spec_without_yagni.write_text("# Spec\n## 1. Overview\nNo cuts declared.", encoding="utf-8")

    verifier = SpecKitInvariantVerifier(root_dir=tmp_path)
    with pytest.raises(PolicyViolationError) as exc_info:
        verifier.validate_ponytail_yagni(spec_without_yagni)
    assert "PONYTAIL_YAGNI_SECTION_MISSING" in str(exc_info.value)

    spec_with_yagni = tmp_path / "spec_with_yagni.md"
    spec_with_yagni.write_text("# Spec\n## 3. Intentional YAGNI Cuts\n- Pruned unnecessary wrappers.", encoding="utf-8")
    assert verifier.validate_ponytail_yagni(spec_with_yagni) is True


def test_single_bridge_allowed_paths_sync(tmp_path: Path):
    """Invariant 2: Assert tasks in spec/story are automatically unified into allowed_paths."""
    task_id = "test-task-171-bridge"
    pkg_dir = tmp_path / "phase_packages" / task_id / "v1.0.0"
    pkg_dir.mkdir(parents=True)

    initial_contract = {
        "task_id": task_id,
        "allowed_paths": ["harness/**", "docs/Specs/**"],
        "forbidden_paths": [],
    }
    contract_file = pkg_dir / "task_contract.json"
    contract_file.write_text(json.dumps(initial_contract, indent=2), encoding="utf-8")

    spec_dir = tmp_path / "docs" / "Specs"
    spec_dir.mkdir(parents=True)
    spec_file = spec_dir / f"ISSUE-171__{task_id}__SPEC.md"
    spec_file.write_text(
        """# Specification
- **Status**: APPROVED_FOR_EXECUTION

## 7. Tasks Checklist
- [ ] **T001**: [P] Implement engine core | Path: `src/engines/test_engine.py`
- [ ] **T002**: [P] Add unit test suite | Path: tests/test_engine_unit.py
- [x] **T003**: Document architecture | Path: docs/architecture/canonical/test_arch.yaml
""",
        encoding="utf-8",
    )

    doc_contract = {
        "required_before_execution": {
            "specification": {"path": f"docs/Specs/ISSUE-171__{task_id}__SPEC.md"}
        }
    }
    (pkg_dir / "documentation_contract.yaml").write_text(yaml.safe_dump(doc_contract), encoding="utf-8")

    compiler = SingleBridgeCompiler(root_dir=tmp_path)
    newly_synced = compiler.sync_task_contract(task_id, pkg_dir)

    assert "src/engines/test_engine.py" in newly_synced
    assert "tests/test_engine_unit.py" in newly_synced
    assert "docs/architecture/canonical/test_arch.yaml" in newly_synced

    updated_contract = json.loads(contract_file.read_text(encoding="utf-8"))
    updated_paths = updated_contract["allowed_paths"]

    assert "harness/**" in updated_paths
    assert "src/engines/test_engine.py" in updated_paths
    assert "tests/test_engine_unit.py" in updated_paths
    assert "docs/architecture/canonical/test_arch.yaml" in updated_paths


def test_live_spec_and_plan_pass_all_quality_guards():
    """Verify live Issue 171 SPEC.md and PLAN.md pass Aerospace and Cognitive quality guards."""
    repo_root = Path(__file__).resolve().parent.parent.parent.parent
    spec_path = repo_root / "docs" / "Specs" / "ISSUE-171__issue-171-feat-speckit-ponytail-pst-c962377b__SPEC.md"
    plan_path = repo_root / "docs" / "Implementation_Plans" / "ISSUE-171__issue-171-feat-speckit-ponytail-pst-c962377b__PLAN.md"

    assert spec_path.is_file(), f"Missing spec: {spec_path}"
    assert plan_path.is_file(), f"Missing plan: {plan_path}"

    # 1. Aerospace Spec Guard
    passed, errors = AerospaceSpecValidator.validate_spec(spec_path)
    assert passed, f"Aerospace Spec validation failed: {errors}"

    # 2. Plan Quality Guard (Q_plan >= 80)
    report = PlanQualityGuard().evaluate_plan(plan_path.read_text(encoding="utf-8"), plan_path=str(plan_path))
    assert report.passed, f"Plan quality check failed: {report.q_plan}/100"
    assert report.q_plan == 100, f"Expected 100 points, got {report.q_plan}"
