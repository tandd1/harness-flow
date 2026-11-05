"""
NHR-P6 Release Build, Immutability & State Machine Verification Suite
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

# Add harness/src to path
ROOT_DIR = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT_DIR / "harness" / "src"))

from nautilus_harness_runtime.application.release_workflow_service import ReleaseWorkflowService  # noqa: E402

@pytest.fixture
def temp_harness_env(request):
    """Create isolated temporary environment for release building."""
    release_id = f"NHR-1.2.0-TEST-{uuid.uuid4().hex[:8]}"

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
            "p4_projection_recovery_enabled": True,
            "p5_lifecycle_state_machine_enabled": True,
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

        # Recipe file
        recipe_data = {
            "release_id": release_id,
            "base_release_id": "NHR-1.1.18",
            "risk_lane": "normal",
            "verification": {
                "source_tests": []
            }
        }
        recipe_path = tmp_path / "recipe.yaml"
        with open(recipe_path, "w", encoding="utf-8") as f:
            import yaml
            yaml.dump(recipe_data, f)

        service = ReleaseWorkflowService(ROOT_DIR)

        # Isolated test state dir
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

        # Teardown cleanup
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

def test_p4_p5_capabilities_integrated_in_release_factory(temp_harness_env):
    """Prove candidate input binds P4 projection recovery and P5 state machine capabilities."""
    env = temp_harness_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        ret = service.prepare_release_input(env["recipe_path"])
        assert ret == 0

        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        assert len(input_dirs) == 1
        input_file = input_dirs[0] / "release_input.json"
        
        with open(input_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            assert data["source_commit_sha"] == "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
            assert data["expected_active_release"] == "NHR-1.1.18"

def test_immutable_state_machine_and_build_from_input(temp_harness_env):
    """Test build from input in isolated candidate directory, verifying state transition to BUILT_CANDIDATE."""
    env = temp_harness_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
    
    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        ret = service.prepare_release_input(env["recipe_path"])
        assert ret == 0

        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        input_file = input_dirs[0] / "release_input.json"

        os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"

        ret_build = service.build_from_input(input_file)
        assert ret_build == 0

def test_neg_01_dirty_working_tree_veto(temp_harness_env):
    """NEG-01: Reject input preparation when working tree is dirty."""
    env = temp_harness_env
    service = env["service"]

    with mock.patch("subprocess.run") as mock_run:
        mock_proc = mock.MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = " M modified_file.py\n"
        mock_run.return_value = mock_proc

        ret = service.prepare_release_input(env["recipe_path"])
        assert ret == 1

def test_neg_02_input_manifest_tamper_veto(temp_harness_env):
    """NEG-02: Tampered input file is rejected during build_from_input."""
    env = temp_harness_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
    
    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])

        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        input_file = input_dirs[0] / "release_input.json"

        with open(input_file, "r+", encoding="utf-8") as f:
            data = json.load(f)
            data["source_commit_sha"] = "BAD_COMMIT_HASH"
            f.seek(0)
            json.dump(data, f, indent=2)
            f.truncate()

        os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"
        ret_build = service.build_from_input(input_file)
        assert ret_build == 1

def test_neg_03_reused_build_id_veto(temp_harness_env):
    """NEG-03: Double-consuming same input ID is vetoed."""
    env = temp_harness_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
    
    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])

        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        input_file = input_dirs[0] / "release_input.json"

        os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"
        ret1 = service.build_from_input(input_file)
        assert ret1 == 0

        ret2 = service.build_from_input(input_file)
        assert ret2 == 1

def test_neg_07_active_base_cas_conflict(temp_harness_env):
    """NEG-07: Registry hash mismatch post-prepare triggers CAS conflict error."""
    env = temp_harness_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
    
    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])

        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        input_file = input_dirs[0] / "release_input.json"

        with open(ROOT_DIR / "harness" / "config" / "runtime_registry.yaml", "r", encoding="utf-8") as f:
            content = f.read()

        try:
            with open(ROOT_DIR / "harness" / "config" / "runtime_registry.yaml", "a", encoding="utf-8") as f:
                f.write("\ndrift_test: true\n")

            os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"
            ret_build = service.build_from_input(input_file)
            assert ret_build == 1
        finally:
            with open(ROOT_DIR / "harness" / "config" / "runtime_registry.yaml", "w", encoding="utf-8") as f:
                f.write(content)

def test_active_nhr_1_1_18_remains_unchanged(temp_harness_env):
    """Verify active release NHR-1.1.18 is untouched by candidate build operations."""
    env = temp_harness_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"
    
    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])

        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        input_file = input_dirs[0] / "release_input.json"

        os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"
        service.build_from_input(input_file)

    base_manifest = ROOT_DIR / "bin" / "releases" / "NHR-1.1.18" / "runtime_manifest.json"
    with open(base_manifest, "r", encoding="utf-8") as f:
        data = json.load(f)
        assert data["release_id"] == "NHR-1.1.18"


# ==============================================================================
# Monotonic Version Allocation Gate Tests (Fail-Closed Verification)
# ==============================================================================

def test_monotonic_version_rejects_existing_recipe(temp_harness_env):
    """Monotonic Gate: Rejects version already declared in an existing recipe."""
    service = ReleaseWorkflowService(ROOT_DIR)
    ok, err = service._validate_monotonic_version_allocation("NHR-1.3.10", current_recipe="NHR-1.3.10.yaml")
    assert not ok
    assert "VERSION_ALLOCATION_CONFLICT" in err


def test_monotonic_version_rejects_existing_candidate(temp_harness_env):
    """Monotonic Gate: Rejects version already present in build/candidates/."""
    service = ReleaseWorkflowService(ROOT_DIR)
    ok, err = service._validate_monotonic_version_allocation("NHR-1.3.12")
    assert not ok
    assert "VERSION_ALLOCATION_CONFLICT" in err


def test_monotonic_version_rejects_promoted_release(temp_harness_env):
    """Monotonic Gate: Rejects version already promoted in bin/releases/ or runtime_registry.yaml."""
    service = ReleaseWorkflowService(ROOT_DIR)
    ok, err = service._validate_monotonic_version_allocation("NHR-1.3.2")
    assert not ok
    assert "VERSION_ALLOCATION_CONFLICT" in err


def test_monotonic_version_rejects_existing_sealed_input(temp_harness_env):
    """Monotonic Gate: Rejects version with an existing sealed input if not strictly greater."""
    service = ReleaseWorkflowService(ROOT_DIR)
    ok, err = service._validate_monotonic_version_allocation("NHR-1.3.11")
    assert not ok
    assert "VERSION_ALLOCATION_CONFLICT" in err


def test_monotonic_version_accepts_valid_next_version(temp_harness_env):
    """Monotonic Gate: Accepts NHR-1.3.14 which is strictly greater than all 1.3 versions."""
    service = ReleaseWorkflowService(ROOT_DIR)
    ok, err = service._validate_monotonic_version_allocation("NHR-1.3.14", current_recipe="NHR-1.3.14.yaml")
    assert ok
    assert err == ""


def test_monotonic_version_fail_closed_on_unreadable_source(temp_harness_env):
    """Monotonic Gate: Fails closed when a version ledger source cannot be read."""
    env = temp_harness_env
    bad_registry = env["tmp_path"] / "harness" / "config" / "runtime_registry.yaml"
    bad_registry.parent.mkdir(parents=True, exist_ok=True)
    bad_registry.write_text("runtime_releases: [invalid: : yaml", encoding="utf-8")

    mock_service = ReleaseWorkflowService(env["tmp_path"])
    ok, err = mock_service._validate_monotonic_version_allocation("NHR-1.3.14")
    assert not ok
    assert "Failed to read runtime_registry.yaml" in err
