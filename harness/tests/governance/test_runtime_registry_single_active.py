import tempfile
import pytest
from pathlib import Path
import yaml

from nautilus_harness_runtime.application.runtime_registry_validator import (
    validate_runtime_registry,
    RuntimeRegistryValidationError,
)

def test_runtime_registry_single_active_pass():
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        rel_manifest = "bin/releases/NHR-1.1.17/runtime_manifest.json"
        manifest_path = root / rel_manifest
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text('{"binary_path": "bin/releases/NHR-1.1.17/nautilus-harness-runtime.exe"}', encoding="utf-8")

        import hashlib
        m_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()

        registry_path = root / "runtime_registry.yaml"
        reg_data = {
            "active_runtime": "NHR-1.1.17",
            "runtime_releases": [
                {
                    "release_id": "NHR-1.1.15",
                    "status": "SUPERSEDED",
                    "manifest_path": rel_manifest,
                    "manifest_sha256": m_hash,
                },
                {
                    "release_id": "NHR-1.1.17",
                    "status": "ACTIVE",
                    "manifest_path": rel_manifest,
                    "manifest_sha256": m_hash,
                },
            ],
        }
        registry_path.write_text(yaml.dump(reg_data), encoding="utf-8")

        result = validate_runtime_registry(registry_path, root)
        assert result["active_runtime"] == "NHR-1.1.17"

def test_runtime_registry_multiple_active_fails():
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        registry_path = root / "runtime_registry.yaml"
        reg_data = {
            "active_runtime": "NHR-1.1.17",
            "runtime_releases": [
                {"release_id": "NHR-1.1.15", "status": "ACTIVE"},
                {"release_id": "NHR-1.1.17", "status": "ACTIVE"},
            ],
        }
        registry_path.write_text(yaml.dump(reg_data), encoding="utf-8")

        with pytest.raises(RuntimeRegistryValidationError) as exc_info:
            validate_runtime_registry(registry_path, root)
        assert exc_info.value.code == "RUNTIME_REGISTRY_MULTIPLE_ACTIVE"

def test_runtime_registry_pointer_mismatch_fails():
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        registry_path = root / "runtime_registry.yaml"
        reg_data = {
            "active_runtime": "NHR-1.1.15",
            "runtime_releases": [
                {"release_id": "NHR-1.1.15", "status": "SUPERSEDED"},
                {"release_id": "NHR-1.1.17", "status": "ACTIVE"},
            ],
        }
        registry_path.write_text(yaml.dump(reg_data), encoding="utf-8")

        with pytest.raises(RuntimeRegistryValidationError) as exc_info:
            validate_runtime_registry(registry_path, root)
        assert exc_info.value.code == "RUNTIME_REGISTRY_POINTER_MISMATCH"
