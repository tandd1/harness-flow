#!/usr/bin/env python3
"""
tests/test_plan_quality_guard.py
Tests verifying that plan_quality_guard rejects keyword gaming and enforces verifiable AC linkage.
"""

from pathlib import Path
import pytest
from scripts.guards.plan_quality_guard import PlanQualityGuard


def test_rejects_plan_with_keywords_but_no_ac_matrix():
    guard = PlanQualityGuard()
    fake_plan = """
    # Plan with fake keywords
    hsm8 secret invariant root cause L1_AST L5_FAIL_CLOSED
    We will fix the issue later.
    """
    report = guard.evaluate_plan(fake_plan, "fake_plan.md")
    assert not report.passed
    assert report.total_acs == 0
    assert any("Không tìm thấy bảng Acceptance Criteria Matrix" in v for v in report.violations)


def test_rejects_plan_with_unverifiable_commands():
    guard = PlanQualityGuard()
    plan_with_manual_cmd = """
    ## Acceptance Criteria & Verification Matrix
    | AC ID | Yêu Cầu Nghiệp Vụ | File / Module Đích | Phương Pháp Kiểm Chứng | Lệnh Kiểm Chứng Thực Tế | Bằng Chứng Lưu Tại |
    | :--- | :--- | :--- | :--- | :--- | :--- |
    | AC-01 | Test something | scripts/guards/plan_quality_guard.py | manual | manual check | reports/WP-19/test.json |
    """
    report = guard.evaluate_plan(plan_with_manual_cmd, "manual_cmd.md")
    assert not report.passed
    assert any("từ cấm" in v for v in report.violations)


def test_rejects_evidence_outside_reports_dir():
    guard = PlanQualityGuard()
    plan_with_bad_evidence = """
    ## Acceptance Criteria & Verification Matrix
    | AC ID | Yêu Cầu Nghiệp Vụ | File / Module Đích | Phương Pháp Kiểm Chứng | Lệnh Kiểm Chứng Thực Tế | Bằng Chứng Lưu Tại |
    | :--- | :--- | :--- | :--- | :--- | :--- |
    | AC-01 | Test something | scripts/guards/plan_quality_guard.py | automated_test | pytest tests/ | docs/traces/evidence.txt |
    """
    report = guard.evaluate_plan(plan_with_bad_evidence, "bad_evidence.md")
    assert not report.passed
    assert any("reports/" in v for v in report.violations)


def test_approves_valid_plan():
    guard = PlanQualityGuard()
    plan_path = Path("docs/plans/PLAN_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md")
    if plan_path.exists():
        report = guard.evaluate_file(plan_path)
        assert report.passed
        assert report.total_acs >= 5
        assert len(report.violations) == 0
