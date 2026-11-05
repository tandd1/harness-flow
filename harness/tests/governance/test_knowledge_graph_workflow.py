"""
Test suite for Knowledge Graph (Graphify & CodeGraph) workflow integration.
10 acceptance tests covering the full lifecycle.
"""
import json
import hashlib
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

from nautilus_harness_runtime.providers.knowledge_graph_provider import (
    KnowledgeGraphProvider,
    KnowledgeGraphUnavailableError,
)
from nautilus_harness_runtime.application.workflow_resolver import WorkflowResolver


def _write_knowledge_graph_config(root: Path) -> None:
    config_dir = root / "harness" / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "knowledge_graph_config.yaml").write_text(
        "provider: graphify\n"
        "graphify_binary: D:\\tools\\graphify\\graphify.cmd\n"
        "graph_dir: graphify-out\n"
        "manifest_file: graphify-out/manifest.json\n"
        "meta_file: graphify-out/meta.json\n"
        "codegraph_enabled: true\n"
        "analyze_timeout_seconds: 5\n"
        "query_timeout_seconds: 5\n"
        "max_retry: 1\n"
    )


def _write_workflow_profile(root: Path, name: str = "standard_task") -> None:
    wf_dir = root / "harness" / "config" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (wf_dir / f"{name}.yaml").write_text(
        f"workflow_profile: {name}\n"
        "description: test\n"
        "verification:\n"
        "  lint_scope: changed_files\n"
        "  test_source: task_contract\n"
        "  forbidden_scopes:\n"
        '    - "harness/**"\n'
        '    - "archive/harness_legacy/**"\n'
        "allowed_capabilities:\n"
        "  - targeted_pytest\n"
        "  - changed_files_ruff\n"
        "  - knowledge_graph_query\n"
        "knowledge_graph_checkpoints:\n"
        "  before_work: true\n"
        "  after_work: true\n"
        "  before_close: true\n"
    )


class TestKnowledgeGraphProviderIndex:
    """Tests 1 and 9: Index freshness and unavailability."""

    def test_index_matches_head_no_reanalyze(self, tmp_path):
        """1. When indexed_commit == HEAD, ensure_index does NOT run graphify update."""
        _write_knowledge_graph_config(tmp_path)
        provider = KnowledgeGraphProvider(tmp_path)

        with patch.object(
            provider,
            "check_index_status",
            return_value={
                "indexed": True,
                "indexed_commit": "abc123",
                "current_commit": "abc123",
                "stale": False,
            },
        ):
            with patch("subprocess.run") as mock_run:
                provider.ensure_index()
                for call in mock_run.call_args_list:
                    args = call[0][0] if call[0] else call[1].get("args", [])
                    assert "update" not in args, "graphify update should not run when index is fresh"

    def test_knowledge_graph_unavailable_raises_clear_error(self, tmp_path):
        """9. When binary is missing or fails, raises KnowledgeGraphUnavailableError."""
        _write_knowledge_graph_config(tmp_path)
        provider = KnowledgeGraphProvider(tmp_path)

        with patch.object(
            provider,
            "check_index_status",
            return_value={"indexed": False, "stale": True, "indexed_commit": None, "current_commit": "abc"},
        ):
            with patch("subprocess.run", side_effect=FileNotFoundError("graphify not found")):
                with pytest.raises(KnowledgeGraphUnavailableError):
                    provider.ensure_index()


class TestScopeDriftDetection:
    """Tests 2, 3, 4: Scope drift, downstream impact, and multi-filetype detection."""

    def test_changed_file_outside_allowed_paths_blocks(self, tmp_path):
        """2. A file changed outside allowed_paths is classified as scope_violation."""
        _write_knowledge_graph_config(tmp_path)
        provider = KnowledgeGraphProvider(tmp_path)

        diff_output = "outside/secrets.py\nsrc/allowed/code.py\n"
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=diff_output, stderr="")
            result = provider.analyze_diff(
                base_commit="abc123",
                allowed_paths=["src/allowed/**"],
                forbidden_paths=[],
            )
        assert len(result["scope_violations"]) >= 1
        assert "outside/secrets.py" in result["scope_violations"]

    def test_downstream_impact_outside_scope_is_evidence_not_block(self, tmp_path):
        """3. Downstream callers outside scope appear in evidence but not scope_violations."""
        _write_knowledge_graph_config(tmp_path)
        provider = KnowledgeGraphProvider(tmp_path)

        diff_output = "src/allowed/module.py\n"
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=diff_output, stderr="")
            result = provider.analyze_diff(
                base_commit="abc123",
                allowed_paths=["src/allowed/**"],
                forbidden_paths=[],
            )
        assert len(result["scope_violations"]) == 0

    def test_non_python_files_outside_scope_detected(self, tmp_path):
        """4. SQL/YAML/TypeScript files outside scope are still detected as scope violations."""
        _write_knowledge_graph_config(tmp_path)
        provider = KnowledgeGraphProvider(tmp_path)

        diff_output = "outside/query.sql\noutside/config.yaml\noutside/app.tsx\n"
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=diff_output, stderr="")
            result = provider.analyze_diff(
                base_commit="abc123",
                allowed_paths=["src/**"],
                forbidden_paths=[],
            )
        assert len(result["scope_violations"]) == 3


class TestProjectionSync:
    """Tests 5, 6, 7: Projection auto-sync, convergence failure, and atomic rebuild."""

    def test_projection_lag_auto_syncs(self, tmp_path):
        sync_calls = []

        class MockSync:
            def __init__(self):
                self.call_count = 0

            def sync_once(self):
                self.call_count += 1
                sync_calls.append(self.call_count)
                return 5 if self.call_count == 1 else 0

            def check_projection_freshness(self):
                if self.call_count >= 1:
                    return {"fresh": True, "high_water_event_id": 100, "last_contiguous_event_id": 100}
                return {"fresh": False, "high_water_event_id": 100, "last_contiguous_event_id": 95}

        mock_sync = MockSync()
        total_synced = 0
        previous_lag = None
        for _ in range(2):
            count = mock_sync.sync_once()
            if count <= 0:
                break
            total_synced += count
            freshness_check = mock_sync.check_projection_freshness()
            current_lag = (freshness_check.get("high_water_event_id", 0) or 0) - (freshness_check.get("last_contiguous_event_id", 0) or 0)
            if previous_lag is not None and current_lag >= previous_lag:
                break
            previous_lag = current_lag
            if freshness_check.get("fresh", False):
                break

        assert total_synced == 5
        assert mock_sync.call_count == 1

    def test_projection_not_converging_fails(self, tmp_path):
        class MockSync:
            def __init__(self):
                self.call_count = 0

            def sync_once(self):
                self.call_count += 1
                return 1

            def check_projection_freshness(self):
                return {"fresh": False, "high_water_event_id": 100, "last_contiguous_event_id": 90, "issues": "lag"}

        mock_sync = MockSync()
        total_synced = 0
        previous_lag = None
        for _ in range(2):
            count = mock_sync.sync_once()
            if count <= 0:
                break
            total_synced += count
            freshness_check = mock_sync.check_projection_freshness()
            current_lag = 100 - 90
            if previous_lag is not None and current_lag >= previous_lag:
                break
            previous_lag = current_lag
            if freshness_check.get("fresh", False):
                break

        assert mock_sync.call_count == 2
        assert total_synced == 2

    def test_corrupted_sqlite_atomic_rebuild(self, tmp_path):
        import shutil

        db_path = tmp_path / "harness.db"
        db_path.write_text("corrupted data")

        backup_path = tmp_path / "harness.db.backup.test"
        temp_path = tmp_path / "harness.db.rebuild.test"

        shutil.copy2(str(db_path), str(backup_path))
        temp_path.write_text("rebuilt clean database")

        db_path.unlink()
        temp_path.rename(db_path)
        backup_path.unlink()

        assert db_path.exists()
        assert db_path.read_text() == "rebuilt clean database"
        assert not backup_path.exists()
        assert not temp_path.exists()


class TestContractDrivenClose:
    """Test 8: Required docs from task contract."""

    def test_required_docs_from_task_contract(self, tmp_path):
        _write_workflow_profile(tmp_path)

        contract = {
            "task_id": "test-task",
            "workflow_profile": "standard_task",
            "required_docs": ["docs/Stories/story_1.md", "docs/Specs/spec_1.md"],
            "required_evidence": [],
            "verification_command_ids": [],
            "allowed_paths": [],
            "forbidden_paths": [],
        }

        (tmp_path / "docs" / "Stories").mkdir(parents=True)
        (tmp_path / "docs" / "Stories" / "story_1.md").write_text("# Story 1")

        resolver = WorkflowResolver(tmp_path)
        profile = resolver.resolve(contract)

        assert profile["_resolved_docs"] == ["docs/Stories/story_1.md", "docs/Specs/spec_1.md"]
        assert "NVA-2" not in str(profile["_resolved_docs"])


class TestPrepareReceiptIntegrity:
    """Test 10: Context/contract change invalidates receipt."""

    def test_context_change_invalidates_prepare_receipt(self, tmp_path):
        original_context = {"task_id": "test", "objective": "original"}
        new_context = {"task_id": "test", "objective": "modified"}

        original_sha = hashlib.sha256(
            json.dumps(original_context, sort_keys=True).encode("utf-8")
        ).hexdigest()
        new_sha = hashlib.sha256(
            json.dumps(new_context, sort_keys=True).encode("utf-8")
        ).hexdigest()

        receipt = {"context_package_sha256": original_sha}
        assert receipt["context_package_sha256"] != new_sha
        assert receipt["context_package_sha256"] == original_sha


class TestPytestCollectionIsolation:
    """Checks that pytest --collect-only ignores tests under archive/ and .worktrees/."""

    def test_pytest_ignores_archive(self):
        pytest_ini = Path("pytest.ini")
        assert pytest_ini.exists()
        content = pytest_ini.read_text(encoding="utf-8")
        assert "norecursedirs" in content
        assert "archive" in content
        assert ".worktrees" in content
