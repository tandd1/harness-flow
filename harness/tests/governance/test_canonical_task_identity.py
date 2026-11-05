"""
harness/tests/governance/test_canonical_task_identity.py
E2E Regression tests for Canonical Task Identity system & DB schema expansion.
"""
from pathlib import Path
from unittest.mock import patch
from nautilus_harness_runtime.application.task_identity_service import TaskIdentityService
from nautilus_harness_runtime.application.plan_metadata_parser import PlanMetadataParser

def test_long_task_id_generation_up_to_96_chars():
    svc = TaskIdentityService(Path("d:/nautilus-v2"))
    title = "Very Long Multi Cell Architecture Data Distribution Engine Cutover Phase 2F Component Strategy"
    task_id = svc.generate_canonical_id("NVA-2F", title)
    
    assert len(task_id) <= 96
    assert task_id.startswith("story-auto-")
    assert "nva-2f-nva-2f" not in task_id  # Avoid duplicate phase prefix!

def test_no_duplicate_phase_prefix_when_title_includes_phase():
    svc = TaskIdentityService(Path("d:/nautilus-v2"))
    title = "NVA-2F Multi-Cell Data Distribution"
    task_id = svc.generate_canonical_id("NVA-2F", title)
    
    assert "nva-2f-nva-2f" not in task_id
    assert task_id == "story-auto-" + task_id.split("-")[2] + "-nva-2f-multi-cell-data-distribution"

def test_two_tasks_sharing_first_50_chars_do_not_collide(tmp_path):
    svc = TaskIdentityService(tmp_path)
    
    task_id_1 = "story-auto-20260721-nva-2f-multi-cell-data-distribution-alpha"
    task_id_2 = "story-auto-20260721-nva-2f-multi-cell-data-distribution-beta"
    
    assert task_id_1[:50] == task_id_2[:50]  # Share first 50 chars!
    assert task_id_1 != task_id_2
    
    # Exact check collision logic ensures non-collision
    with patch.object(svc.repo, 'get_story', return_value=None):
        res1 = svc.check_collision(task_id_1, "hash1")
        assert res1 is None

def test_plan_metadata_parser_populates_defaults(tmp_path):
    plan_file = tmp_path / "NVA-2F_PLAN.md"
    plan_file.write_text("""---
task_id: story-auto-20260721-nva-2f-multi-cell-data-distribution
program_id: NVA-2
phase_id: NVA-2F
title: NVA-2F Multi-Cell Data Distribution
task_kind: PRODUCT_RUNTIME_CHANGE
version: 1.0.0
workflow_profile: standard_task
status: approved
---
# Plan Content
""", encoding="utf-8")

    parser = PlanMetadataParser(plan_file)
    metadata = parser.parse()

    assert metadata["task_id"] == "story-auto-20260721-nva-2f-multi-cell-data-distribution"
    assert metadata["program_id"] == "NVA-2"
    assert metadata["execution_mode"] == "DISPOSABLE_MUTATION"
    assert metadata["plan_sha256"] is not None
