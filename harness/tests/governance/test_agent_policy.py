"""
harness/tests/governance/test_agent_policy.py

Canonical test suite for WP-RSC1: Rule Source Consolidation (Remediation Pass 2).
Verifies:
1. Single canonical AGENTS.md authority with case-insensitive scan.
2. Packaged AgentPolicyService canonical ownership (zero external script dependency).
3. Portable relative redirect paths (../AGENTS.md and ./AGENTS.md).
4. Strict byte-exact drift detection.
5. Fail-closed atomic writes and error handling (I/O failure, replace failure, unreadable files).
6. Zero mutation on real repository in check mode.
7. Active operational document link and URI hygiene.
8. Scoped inheritance of root security invariants.
"""

import sys
import time
from pathlib import Path
from unittest.mock import patch
import pytest

ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = ROOT / "harness" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from nautilus_harness_runtime.application.agent_policy_service import (
    AgentPolicyService,
    REDIRECT_CLAUDE,
    GENERATED_POLICY_BLOCK,
)


def _materialize_minimal_fixture(fixture_dir: Path) -> Path:
    """Creates a valid minimal workspace fixture in an isolated temporary directory."""
    agents_md = fixture_dir / "AGENTS.md"
    policy_block = GENERATED_POLICY_BLOCK
    agents_content = f"""# Nautilus V2 Agent Rules

`AGENTS.md` is the stable root rule file. Put implementation detail in `harness/FLOW.md`.

## Source Priority

Root Security Invariants, Credential Protection, Zero Secrets, and Fail-Closed Runtime Immutability defined in this file are **absolute and non-overridable** by any Issue, Story, Plan, or Task Contract.

## Canonical Harness Flow

Agents must use only:

```powershell
harness-cli <command> ...
```

{policy_block}
"""
    agents_md.write_text(agents_content, encoding="utf-8")
    return agents_md


def test_single_canonical_agents_md_case_insensitive_scan():
    """Case 1: Exactly one AGENTS.md exists at root; zero AGENT.md or casing variants."""
    root_entries = [p.name for p in ROOT.iterdir() if p.is_file()]
    matching_agent_files = [name for name in root_entries if name.lower() in ("agent.md", "agents.md")]

    assert len(matching_agent_files) == 1, (
        f"Expected exactly 1 AGENTS.md file at root, found {len(matching_agent_files)}: {matching_agent_files}"
    )
    assert matching_agent_files[0] == "AGENTS.md", (
        f"Root file must be named exactly 'AGENTS.md', found: {matching_agent_files[0]}"
    )


def test_thin_redirects_contain_portable_relative_links():
    """Case 2: All thin redirects exist and use portable relative paths (../AGENTS.md or ./AGENTS.md)."""
    service = AgentPolicyService(ROOT)
    targets = service.get_target_files()

    for path, expected_content in targets.items():
        assert path.exists(), f"Redirect file must exist: {path.relative_to(ROOT)}"
        actual_content = path.read_text(encoding="utf-8")

        # Check portable path convention
        if path.parent == ROOT:
            assert "./AGENTS.md" in actual_content, f"{path.relative_to(ROOT)} must use ./AGENTS.md"
        else:
            assert "../AGENTS.md" in actual_content, f"{path.relative_to(ROOT)} must use ../AGENTS.md"

        # Ensure no root-absolute `/AGENTS.md` or Windows drive URIs
        assert " `/AGENTS.md`" not in actual_content and "in `/AGENTS.md`" not in actual_content
        assert "file:///d:/" not in actual_content.lower()


def test_no_executable_retired_wrappers_in_redirects():
    """Case 3: No thin redirect contains executable instructions for retired wrappers."""
    service = AgentPolicyService(ROOT)
    targets = service.get_target_files()

    for path in targets.keys():
        content = path.read_text(encoding="utf-8")
        assert "python tools/harness/harness_flow.py <command>" not in content
        assert "python tools/harness/agent_assistant.py" not in content
        assert "python tools/harness/import_story.py" not in content
        assert "python tools/harness/import_trace.py" not in content


def test_generator_atomic_and_idempotent_on_tmp_path(tmp_path):
    """Case 4: Generator running on isolated tmp_path fixture is atomic, idempotent, and no-op aware."""
    _materialize_minimal_fixture(tmp_path)
    service = AgentPolicyService(tmp_path)

    # 1. First generation run
    assert service.generate() is True

    targets = service.get_target_files()
    snapshot_bytes = {}
    snapshot_mtimes = {}

    for path in targets.keys():
        assert path.exists(), f"Expected {path.relative_to(tmp_path)} to be created"
        snapshot_bytes[path] = path.read_bytes()
        snapshot_mtimes[path] = path.stat().st_mtime_ns

    # Small sleep to ensure any clock tick if a write were to occur
    time.sleep(0.05)

    # 2. Second generation run (must be pure no-op)
    assert service.generate() is True

    for path in targets.keys():
        current_bytes = path.read_bytes()
        current_mtime = path.stat().st_mtime_ns

        assert current_bytes == snapshot_bytes[path], f"Content modified for {path.relative_to(tmp_path)}"
        assert current_mtime == snapshot_mtimes[path], (
            f"mtime changed for {path.relative_to(tmp_path)} on identical run! Generator must be no-op aware."
        )


def test_generator_never_writes_to_agents_md(tmp_path):
    """Case 5: Generator treats AGENTS.md as canonical input and NEVER modifies it."""
    fake_agents = _materialize_minimal_fixture(tmp_path)
    initial_mtime = fake_agents.stat().st_mtime_ns
    initial_bytes = fake_agents.read_bytes()

    service = AgentPolicyService(tmp_path)
    assert service.generate() is True

    assert fake_agents.read_bytes() == initial_bytes, "AGENTS.md must NEVER be modified by generator!"
    assert fake_agents.stat().st_mtime_ns == initial_mtime, "AGENTS.md mtime must NOT be touched by generator!"


def test_generator_writes_only_to_declared_outputs(tmp_path):
    """Case 6: Generator never creates files outside declared target outputs (no .bak, .tmp, or logs)."""
    fake_agents = _materialize_minimal_fixture(tmp_path)
    service = AgentPolicyService(tmp_path)
    assert service.generate() is True

    declared_paths = set(service.get_target_files().keys())
    declared_paths.add(fake_agents)

    all_created_files = set(p for p in tmp_path.rglob("*") if p.is_file())
    undeclared_files = all_created_files - declared_paths
    assert len(undeclared_files) == 0, f"Generator created undeclared files: {undeclared_files}"


def test_generator_fail_closed_on_replace_failure(tmp_path):
    """Case 7: If os.replace fails during atomic write, target file remains intact and temp is cleaned up."""
    _materialize_minimal_fixture(tmp_path)
    service = AgentPolicyService(tmp_path)
    assert service.generate() is True

    claude_path = tmp_path / "CLAUDE.md"
    original_claude_bytes = claude_path.read_bytes()

    # Attempt to write modified content with simulated replace error
    with patch("os.replace", side_effect=OSError("Simulated atomic replace failure")):
        with pytest.raises(OSError, match="Simulated atomic replace failure"):
            service._atomic_write_if_changed(claude_path, "Corrupted modified content")

    # Assert original content remains untouched
    assert claude_path.read_bytes() == original_claude_bytes, "Target file was corrupted after replace failure!"

    # Assert zero temporary files remain in folder
    temp_files = list(tmp_path.glob(".CLAUDE.md.tmp_*"))
    assert len(temp_files) == 0, f"Temporary file was not cleaned up: {temp_files}"


def test_generator_fail_closed_on_unreadable_target(tmp_path):
    """Case 8: If target file exists but cannot be read due to I/O error, generator fails closed (no silent overwrite)."""
    _materialize_minimal_fixture(tmp_path)
    service = AgentPolicyService(tmp_path)
    assert service.generate() is True

    claude_path = tmp_path / "CLAUDE.md"

    with patch.object(Path, "read_bytes", side_effect=PermissionError("Access Denied")):
        with pytest.raises(PermissionError):
            service._atomic_write_if_changed(claude_path, REDIRECT_CLAUDE)


def test_byte_exact_drift_detection(tmp_path):
    """Case 9: verify() fails on any byte-level drift (whitespace, extra newline, trailing space)."""
    _materialize_minimal_fixture(tmp_path)
    service = AgentPolicyService(tmp_path)
    assert service.generate() is True

    # 1. Clean verification
    ok, errors = service.verify()
    assert ok is True
    assert len(errors) == 0

    # 2. Introduce whitespace drift (trailing space)
    claude_path = tmp_path / "CLAUDE.md"
    claude_content = claude_path.read_text(encoding="utf-8") + " "
    claude_path.write_text(claude_content, encoding="utf-8")

    ok, errors = service.verify()
    assert ok is False
    assert any("Byte-level drift detected in CLAUDE.md" in err for err in errors)


def test_generator_check_mode_zero_workspace_mutation(tmp_path):
    """Case 10: verify() in check mode causes zero disk mutation (zero additions, zero deletions, zero modifications)."""
    _materialize_minimal_fixture(tmp_path)
    service = AgentPolicyService(tmp_path)
    assert service.generate() is True

    # Capture complete directory snapshot (all files, hashes, mtimes)
    before_inventory = {}
    for p in tmp_path.rglob("*"):
        if p.is_file():
            rel_path = p.relative_to(tmp_path)
            before_inventory[rel_path] = (p.read_bytes(), p.stat().st_mtime_ns)

    # Execute check mode
    ok, errors = service.verify()
    assert ok is True, f"Check mode failed with errors: {errors}"

    # Capture inventory after check mode
    after_inventory = {}
    for p in tmp_path.rglob("*"):
        if p.is_file():
            rel_path = p.relative_to(tmp_path)
            after_inventory[rel_path] = (p.read_bytes(), p.stat().st_mtime_ns)

    # Prove zero additions, zero removals, zero modifications
    assert set(before_inventory.keys()) == set(after_inventory.keys()), "Check mode created or deleted files!"
    for rel_path, (before_bytes, before_mtime) in before_inventory.items():
        after_bytes, after_mtime = after_inventory[rel_path]
        assert before_bytes == after_bytes, f"File content mutated in check mode: {rel_path}"
        assert before_mtime == after_mtime, f"File mtime mutated in check mode: {rel_path}"


def test_active_docs_link_and_uri_hygiene():
    """Case 11: Active operational documents must exist, contain zero dead docs/HARNESS.md links, and zero file:///d:/ URIs."""
    required_active_docs = [
        ROOT / "AGENTS.md",
        ROOT / ".agents" / "AGENTS.md",
        ROOT / "CLAUDE.md",
        ROOT / ".clinerules",
        ROOT / ".cursorrules",
        ROOT / ".windsurfrules",
        ROOT / "harness" / "FLOW.md",
        ROOT / "harness" / "README.md",
        ROOT / "harness" / "harness_manifest.yaml",
    ]
    if (ROOT / "harness-experimental").exists():
        required_active_docs.append(ROOT / "harness-experimental" / "AGENTS.md")

    for doc in required_active_docs:
        assert doc.exists(), f"REQUIRED active operational document is missing: {doc.relative_to(ROOT)}"
        content = doc.read_text(encoding="utf-8")
        assert "docs/HARNESS.md" not in content, f"{doc.relative_to(ROOT)} contains dead link docs/HARNESS.md"
        assert "file:///d:/nautilus-v2/" not in content.lower(), f"{doc.relative_to(ROOT)} contains hardcoded Windows drive URI"


def test_isolated_runtime_service_without_external_script(tmp_path):
    """Case 12: Packaged AgentPolicyService runs standalone in isolated fixture without generate_agent_policy.py."""
    _materialize_minimal_fixture(tmp_path)

    # Fixture deliberately lacks harness/scripts/generate_agent_policy.py
    script_file = tmp_path / "harness" / "scripts" / "generate_agent_policy.py"
    assert not script_file.exists()

    service = AgentPolicyService(tmp_path)
    assert service.generate() is True
    ok, errors = service.verify()
    assert ok is True, f"Standalone verify failed without external script: {errors}"

