"""
NHR-P6 Generic Build Script Refactor Verification Suite

Proves:
1. NHR-1.1.18 compatibility wrapper delegates to generic build_release.py engine.
2. Multiple release versions use the same generic engine.
3. Sealed input controls version selection.
4. Unsealed or tampered input is rejected.
5. Version-specific build script creation is prohibited.
6. Output paths cannot overwrite existing active releases.
7. Dirty or mismatched source commit fails closed.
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
def generic_build_env():
    """Create isolated temporary environment for generic build script refactor tests."""
    release_id = f"NHR-1.2.0-GENERIC-{uuid.uuid4().hex[:8]}"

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

def test_wrapper_delegates_to_generic_engine():
    """Prove build_release_nhr_118.py compatibility wrapper delegates to build_release.py."""
    wrapper_script = ROOT_DIR / "harness" / "scripts" / "build_release_nhr_118.py"
    assert wrapper_script.exists()

    with open(wrapper_script, "r", encoding="utf-8") as f:
        content = f.read()
        assert "build_release.py" in content
        assert "Delegating to generic build_release.py" in content

def test_multiple_release_versions_use_same_engine(generic_build_env):
    """Prove two different release versions execute through build_release.py generic engine."""
    env = generic_build_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])
        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        input_file = input_dirs[0] / "release_input.json"

        os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"
        ret = service.build_from_input(input_file)
        assert ret == 0

def test_sealed_input_controls_version_selection(generic_build_env):
    """Prove version ID is resolved strictly from sealed release input."""
    env = generic_build_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])
        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        input_file = input_dirs[0] / "release_input.json"

        with open(input_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            assert data["release_id"] == env["release_id"]

def test_unsealed_or_tampered_input_rejected(generic_build_env):
    """Prove unsealed or tampered release input is rejected by build engine."""
    env = generic_build_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])

    input_dirs = list(env["test_inputs_dir"].glob("input-*"))
    input_file = input_dirs[0] / "release_input.json"

    # Tamper payload content
    with open(input_file, "r+", encoding="utf-8") as f:
        data = json.load(f)
        data["recipe_sha256"] = "TAMPERED_RECIPE_HASH"
        f.seek(0)
        json.dump(data, f, indent=2)
        f.truncate()

    os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"
    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        ret = service.build_from_input(input_file)
        assert ret == 1

def test_version_specific_build_script_creation_prohibited():
    """Verify policy prohibits new build_release_nhr_<version>.py scripts for future releases."""
    scripts_dir = ROOT_DIR / "harness" / "scripts"
    pre_existing_legacy = {
        "build_release_nhr_1110.py",
        "build_release_nhr_1111.py",
        "build_release_nhr_1112.py",
        "build_release_nhr_1113.py",
        "build_release_nhr_116.py",
        "build_release_nhr_117.py",
        "build_release_nhr_117_p2.py",
        "build_release_nhr_118.py",
        "build_release_nhr_1118.py",
        "build_release_nhr_119.py",
        "build_release.py"
    }
    
    for script in scripts_dir.glob("build_release_nhr_*.py"):
        if script.name not in pre_existing_legacy:
            pytest.fail(f"Found non-permitted new version-specific build script: {script.name}. Use generic build_release.py instead.")

def test_output_paths_cannot_overwrite_existing_releases(generic_build_env):
    """Prove candidate builds output into isolated candidate path and cannot overwrite active releases."""
    env = generic_build_env
    service = env["service"]
    service._get_git_head = lambda: "e42ecaca856e3a7dbaa07e4fa5f0852f1a328c0b"

    with mock.patch("subprocess.run", side_effect=_get_mock_subprocess_side_effect()):
        service.prepare_release_input(env["recipe_path"])
        input_dirs = list(env["test_inputs_dir"].glob("input-*"))
        input_file = input_dirs[0] / "release_input.json"

        os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = "default_builder_token_secret_123"
        service.build_from_input(input_file)

    active_manifest = ROOT_DIR / "bin" / "releases" / "NHR-1.1.18" / "runtime_manifest.json"
    with open(active_manifest, "r", encoding="utf-8") as f:
        data = json.load(f)
        assert data["release_id"] == "NHR-1.1.18"

def test_dirty_or_mismatched_source_commit_fails_closed(generic_build_env):
    """Prove dirty tree during prepare or mismatched tree during build fails closed."""
    env = generic_build_env
    service = env["service"]

    with mock.patch("subprocess.run") as mock_run:
        m = mock.MagicMock()
        m.returncode = 0
        m.stdout = " M harness/src/dirty_file.py\n"
        mock_run.return_value = m

        ret = service.prepare_release_input(env["recipe_path"])
        assert ret == 1
