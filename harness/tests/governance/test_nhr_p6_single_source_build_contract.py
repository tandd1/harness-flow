"""
NHR-P6 Single-Source Build Contract Verification Suite

Proves source-level build contract invariants:
1. Two versions use the same source pipeline.
2. Versioned source directories are rejected.
3. Dirty worktree cannot become build input.
4. Commit/tree mismatch is rejected.
5. Version rebinding is rejected.
6. Old release artifacts cannot be overwritten.
7. Rebuild creates a new build ID.
8. Manifests contain no mutable absolute source paths.
"""
import os
import sys
import json
import shutil
import tempfile
import uuid
import pytest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT_DIR / "harness" / "src"))

from nautilus_harness_runtime.application.release_workflow_service import ReleaseWorkflowService  # noqa: E402

@pytest.fixture
def temp_contract_env():
    """Create isolated temporary environment for single-source build contract tests."""
    release_id = f"NHR-1.2.0-CONTRACT-{uuid.uuid4().hex[:8]}"

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        
        # Mirror harness config and candidate dirs
        (tmp_path / "harness" / "config").mkdir(parents=True, exist_ok=True)
        (tmp_path / "bin" / "releases" / "NHR-1.1.18").mkdir(parents=True, exist_ok=True)
        (tmp_path / "build" / "candidates").mkdir(parents=True, exist_ok=True)

        # Mock runtime_registry.yaml
        runtime_reg = {
            "active_release": "NHR-1.1.18",
            "active_commit": "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b",
        }
        with open(tmp_path / "harness" / "config" / "runtime_registry.yaml", "w", encoding="utf-8") as f:
            import yaml
            yaml.dump(runtime_reg, f)

        # Mock base release manifest
        base_manifest = {
            "release_id": "NHR-1.1.18",
            "source_commit": "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b",
            "status": "ACTIVE"
        }
        with open(tmp_path / "bin" / "releases" / "NHR-1.1.18" / "runtime_manifest.json", "w", encoding="utf-8") as f:
            json.dump(base_manifest, f, indent=2)

        recipe_data = {
            "release_id": release_id,
            "base_release_id": "NHR-1.1.18",
            "risk_lane": "normal",
            "verification": {"source_tests": []}
        }
        recipe_path = tmp_path / "recipe.yaml"
        with open(recipe_path, "w", encoding="utf-8") as f:
            import yaml
            yaml.dump(recipe_data, f)

        service = ReleaseWorkflowService(ROOT_DIR)
        test_inputs_dir = ROOT_DIR / ".harness-state" / "release_inputs" / release_id
        if test_inputs_dir.exists():
            shutil.rmtree(test_inputs_dir, ignore_errors=True)

        yield {
            "tmp_path": tmp_path,
            "recipe_path": recipe_path,
            "service": service,
            "release_id": release_id,
            "test_inputs_dir": test_inputs_dir,
        }

        if test_inputs_dir.exists():
            shutil.rmtree(test_inputs_dir, ignore_errors=True)

def _get_mock_subprocess_side_effect():
    def side_effect(cmd, *args, **kwargs):
        m = mock.MagicMock()
        m.returncode = 0
        m.stdout = ""
        if isinstance(cmd, list):
            if "worktree" in cmd and "add" in cmd:
                wt_path = Path(cmd[4])
                wt_path.mkdir(parents=True, exist_ok=True)
                cfg_dir = wt_path / "harness" / "config"
                cfg_dir.mkdir(parents=True, exist_ok=True)
                shutil.copytree(ROOT_DIR / "harness" / "config", cfg_dir, dirs_exist_ok=True)
            elif "pyinstaller" in cmd:
                if "--distpath" in cmd:
                    idx = cmd.index("--distpath")
                    distpath = Path(cmd[idx + 1])
                    distpath.mkdir(parents=True, exist_ok=True)
                    (distpath / "nautilus-harness-runtime.exe").write_bytes(b"MOCK_BINARY_BYTES")
        return m
    return side_effect

def test_two_versions_use_same_source_pipeline(temp_contract_env):
    """Prove two release versions execute using the identical source workflow service methods."""
    env = temp_contract_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
    service._get_git_tree_sha = lambda commit="HEAD": "51b7bed3136fe68f3923a8fb3cb587e6b8dc56d3"

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        ret1 = service.prepare_release_input(env["recipe_path"])
        assert ret1 == 0

        # Create recipe for second version
        v2_release_id = f"NHR-1.3.0-TEST-{uuid.uuid4().hex[:8]}"
        v2_recipe_path = env["tmp_path"] / "recipe_v2.yaml"
        v2_data = {
            "release_id": v2_release_id,
            "base_release_id": "NHR-1.1.18",
            "risk_lane": "normal",
            "verification": {"source_tests": []}
        }
        with open(v2_recipe_path, "w", encoding="utf-8") as f:
            import yaml
            yaml.dump(v2_data, f)

        ret2 = service.prepare_release_input(v2_recipe_path)
        assert ret2 == 0

def test_versioned_source_directories_rejected(temp_contract_env):
    """Prove input preparation rejects when versioned source directories exist."""
    env = temp_contract_env
    service = env["service"]

    with mock.patch.object(service, "_check_versioned_source_directories", return_value=True):
        ret = service.prepare_release_input(env["recipe_path"])
        assert ret == 1

def test_dirty_worktree_cannot_become_build_input(temp_contract_env):
    """Prove dirty working tree vetoes input sealing."""
    env = temp_contract_env
    service = env["service"]

    with mock.patch("subprocess.run") as mock_run:
        m = mock.MagicMock()
        m.returncode = 0
        m.stdout = " M modified_file.py\n"
        mock_run.return_value = m

        ret = service.prepare_release_input(env["recipe_path"])
        assert ret == 1

def test_commit_tree_mismatch_rejected(temp_contract_env):
    """Prove commit/tree mismatch is rejected during build execution."""
    env = temp_contract_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
    service._get_git_tree_sha = lambda commit="HEAD": "51b7bed3136fe68f3923a8fb3cb587e6b8dc56d3"

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])

    input_dirs = list(env["test_inputs_dir"].glob("input-*"))
    input_file = input_dirs[0] / "release_input.json"

    with open(input_file, "r+", encoding="utf-8") as f:
        data = json.load(f)
        data["git_tree_sha"] = "BAD_TREE_SHA_12345"
        f.seek(0)
        json.dump(data, f, indent=2)
        f.truncate()

    os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"
    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        ret = service.build_from_input(input_file)
        assert ret == 1

def test_version_rebinding_rejected(temp_contract_env):
    """Prove version label cannot be rebound to a different source commit."""
    env = temp_contract_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
    service._get_git_tree_sha = lambda commit="HEAD": "51b7bed3136fe68f3923a8fb3cb587e6b8dc56d3"

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])

    input_dirs = list(env["test_inputs_dir"].glob("input-*"))
    input_file = input_dirs[0] / "release_input.json"

    os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"
    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        ret1 = service.build_from_input(input_file)
        assert ret1 == 0

    # Attempt to prepare and build under SAME release_id with DIFFERENT commit SHA
    service._get_git_head = lambda: "ffffffffffffffffffffffffffffffffffffffff"
    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])

    input_dirs2 = list(env["test_inputs_dir"].glob("input-*"))
    input_file2 = [d for d in input_dirs2 if d != input_dirs[0]][0] / "release_input.json"

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        ret2 = service.build_from_input(input_file2)
        assert ret2 == 1

def test_old_release_artifacts_cannot_be_overwritten(temp_contract_env):
    """Verify active release NHR-1.1.18 directory remains untouched."""
    env = temp_contract_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
    service._get_git_tree_sha = lambda commit="HEAD": "51b7bed3136fe68f3923a8fb3cb587e6b8dc56d3"

    base_manifest = ROOT_DIR / "bin" / "releases" / "NHR-1.1.18" / "runtime_manifest.json"
    with open(base_manifest, "r", encoding="utf-8") as f:
        content_before = f.read()

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])

        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        input_file = input_dirs[0] / "release_input.json"

        os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"
        service.build_from_input(input_file)

    with open(base_manifest, "r", encoding="utf-8") as f:
        content_after = f.read()

    assert content_before == content_after

def test_rebuild_creates_new_build_id(temp_contract_env):
    """Prove sequential builds generate new build IDs (build-0001, build-0002)."""
    env = temp_contract_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
    service._get_git_tree_sha = lambda commit="HEAD": "51b7bed3136fe68f3923a8fb3cb587e6b8dc56d3"

    os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])
        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        input_file1 = input_dirs[0] / "release_input.json"
        ret1 = service.build_from_input(input_file1)
        assert ret1 == 0

        # Prepare second input for second build attempt
        service.prepare_release_input(env["recipe_path"])
        input_dirs_all = list(env["test_inputs_dir"].glob("input-*"))
        input_file2 = [d for d in input_dirs_all if d != input_dirs[0]][0] / "release_input.json"
        ret2 = service.build_from_input(input_file2)
        assert ret2 == 0

    candidate_reg = ROOT_DIR / "build" / "candidates" / env["release_id"] / "candidate_registry.yaml"
    with open(candidate_reg, "r", encoding="utf-8") as f:
        import yaml
        reg = yaml.safe_load(f)
        builds = reg.get("builds", {})
        assert "build-0001" in builds
        assert "build-0002" in builds

def test_manifests_contain_no_mutable_absolute_source_path(temp_contract_env):
    """Prove candidate runtime manifest contains no absolute local paths."""
    env = temp_contract_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
    service._get_git_tree_sha = lambda commit="HEAD": "51b7bed3136fe68f3923a8fb3cb587e6b8dc56d3"

    os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])
        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        input_file = input_dirs[0] / "release_input.json"
        service.build_from_input(input_file)

    manifest_path = ROOT_DIR / "build" / "candidates" / env["release_id"] / "build-0001" / "runtime_manifest.json"
    assert manifest_path.exists()

    with open(manifest_path, "r", encoding="utf-8") as f:
        data = json.load(f)
        manifest_str = json.dumps(data)
        assert "D:\\" not in manifest_str
        assert "D:/" not in manifest_str
        assert "C:\\" not in manifest_str
        assert "C:/" not in manifest_str
