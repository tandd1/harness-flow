"""
tests/governance/test_bidirectional_spec_sync.py

Comprehensive Verification Suite for Bidirectional Spec & Plan Synchronization Engine (ISSUE #170).
Governed by SPEC_08_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE.md and DO-178C §6.4.4.2.
"""

import json
import shutil
import sys
import tempfile
from pathlib import Path

# Ensure repo root is in sys.path
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import pytest

from scripts.sync_spec_worktree import (
    WorktreeSpecSyncEngine,
    merge_markdown_documents,
    parse_markdown_sections,
    scan_for_secrets,
)


def test_markdown_section_parser():
    sample = """---
id: SPEC_TEST
status: DRAFT
---

# Title
Introductory paragraph.

## Section A
- [ ] Task 1
- [x] Task 2

### Subsection A.1
Details here.
"""
    preamble, sections = parse_markdown_sections(sample)
    assert "id: SPEC_TEST" in preamble
    assert len(sections) == 3
    assert sections[0][0] == "# Title"
    assert sections[1][0] == "## Section A"
    assert sections[2][0] == "### Subsection A.1"


def test_concurrent_section_level_merge():
    text_main = """---
id: SPEC_TEST
status: DRAFT
---

# Master Title
Intro from Main.

## Scope & Checklist
- [ ] Feature 1
- [ ] Feature 2 (Analyzed on Main)

Paragraph A from Main.

## Main Only Section
Analysis done exclusively on Main.
"""

    text_wt = """---
id: SPEC_TEST
status: DRAFT
---

# Master Title
Intro from Main.

## Scope & Checklist
- [x] Feature 1
- [ ] Feature 3 (Analyzed in Worktree)

Paragraph B from Worktree.

## Worktree Only Section
Analysis done exclusively in Worktree.
"""

    merged = merge_markdown_documents(text_main, text_wt)

    # 1. Check frontmatter preserved
    assert "id: SPEC_TEST" in merged

    # 2. Check checklist union with status precedence ([x] preserved for Feature 1)
    assert "- [x] Feature 1" in merged
    assert "- [ ] Feature 2 (Analyzed on Main)" in merged
    assert "- [ ] Feature 3 (Analyzed in Worktree)" in merged

    # 3. Check both paragraphs preserved (Zero Information Loss)
    assert "Paragraph A from Main." in merged
    assert "Paragraph B from Worktree." in merged

    # 4. Check sections from both sides preserved
    assert "## Main Only Section" in merged
    assert "Analysis done exclusively on Main." in merged
    assert "## Worktree Only Section" in merged
    assert "Analysis done exclusively in Worktree." in merged


def test_sync_engine_mock_directories():
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        main_repo = tmp_path / "main_repo"
        wt_dir = tmp_path / "worktree_task"

        main_repo.mkdir()
        wt_dir.mkdir()

        # Create docs structure
        (main_repo / "docs" / "specs").mkdir(parents=True)
        (wt_dir / "docs" / "specs").mkdir(parents=True)

        spec_main = main_repo / "docs" / "specs" / "SPEC_WT.md"
        spec_wt = wt_dir / "docs" / "specs" / "SPEC_WT.md"

        spec_main.write_text("# Spec Title\n\n## Section 1\n- [ ] Main Item\n", encoding="utf-8")
        spec_wt.write_text("# Spec Title\n\n## Section 1\n- [ ] Worktree Item\n", encoding="utf-8")

        engine = WorktreeSpecSyncEngine(current_dir=main_repo)
        engine.root_repo = main_repo
        engine.worktree_dir = wt_dir

        res = engine.sync(target_worktree=wt_dir, direction="both")
        assert res["status"] == "SUCCESS"
        assert res["synced_files_count"] == 1

        content_main = spec_main.read_text(encoding="utf-8")
        content_wt = spec_wt.read_text(encoding="utf-8")

        # Both sides must have identical merged content
        assert content_main == content_wt
        assert "- [ ] Main Item" in content_main
        assert "- [ ] Worktree Item" in content_main


def test_unidirectional_file_propagation():
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        main_repo = tmp_path / "main_repo"
        wt_dir = tmp_path / "worktree_task"

        main_repo.mkdir()
        wt_dir.mkdir()

        (main_repo / "docs" / "plans").mkdir(parents=True)
        (wt_dir / "docs" / "plans").mkdir(parents=True)

        # File exists ONLY on Main
        plan_main = main_repo / "docs" / "plans" / "PLAN_NEW.md"
        plan_main.write_text("# New Plan\nInitial ideas on main.\n", encoding="utf-8")

        engine = WorktreeSpecSyncEngine(current_dir=main_repo)
        engine.root_repo = main_repo
        engine.worktree_dir = wt_dir

        res = engine.sync(target_worktree=wt_dir, direction="both")
        assert res["status"] == "SUCCESS"

        plan_wt = wt_dir / "docs" / "plans" / "PLAN_NEW.md"
        assert plan_wt.exists()
        assert plan_wt.read_text(encoding="utf-8") == "# New Plan\nInitial ideas on main.\n"


def test_secret_leak_prevention():
    content_with_secret = "# Doc with secret\npassword = 'super_secret_token_1234567890'\n"
    leaks = scan_for_secrets(content_with_secret)
    assert len(leaks) > 0


def test_task_contract_json_union():
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        main_repo = tmp_path / "main_repo"
        wt_dir = tmp_path / "worktree_task"

        main_repo.mkdir()
        wt_dir.mkdir()

        tc_m = main_repo / "task_contract.json"
        tc_w = wt_dir / "task_contract.json"

        tc_m.write_text(json.dumps({"task_id": "T1", "allowed_paths": ["path/a.py"]}), encoding="utf-8")
        tc_w.write_text(json.dumps({"task_id": "T1", "allowed_paths": ["path/b.py"]}), encoding="utf-8")

        engine = WorktreeSpecSyncEngine(current_dir=main_repo)
        engine.root_repo = main_repo
        engine.worktree_dir = wt_dir

        res = engine.sync(target_worktree=wt_dir, direction="both")
        assert res["status"] == "SUCCESS"

        merged_tc = json.loads(tc_m.read_text(encoding="utf-8"))
        assert sorted(merged_tc["allowed_paths"]) == ["path/a.py", "path/b.py"]
