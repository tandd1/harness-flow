import hashlib
from pathlib import Path
import yaml

class RuntimeRegistryValidationError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message

def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def validate_runtime_registry(registry_path: Path, root: Path) -> dict:
    if not registry_path.exists():
        raise RuntimeRegistryValidationError("RUNTIME_REGISTRY_MISSING", f"Registry file missing at {registry_path}")

    try:
        with open(registry_path, "r", encoding="utf-8") as f:
            registry = yaml.safe_load(f)
    except Exception as e:
        raise RuntimeRegistryValidationError("RUNTIME_REGISTRY_INVALID_YAML", f"Failed to parse registry: {e}")

    active_pointer = registry.get("active_runtime")
    if not active_pointer:
        raise RuntimeRegistryValidationError("RUNTIME_REGISTRY_POINTER_MISSING", "active_runtime pointer missing in registry")

    releases = registry.get("runtime_releases", [])
    active_status_entries = [r for r in releases if r.get("status") == "ACTIVE"]

    # Invariant 1: Exactly one status: ACTIVE
    if len(active_status_entries) != 1:
        active_ids = [r.get("release_id") for r in active_status_entries]
        raise RuntimeRegistryValidationError(
            "RUNTIME_REGISTRY_MULTIPLE_ACTIVE",
            f"Expected exactly 1 ACTIVE release in registry, found {len(active_status_entries)}: {active_ids}"
        )

    active_release_by_status = active_status_entries[0]

    # Invariant 2: active_runtime pointer matches the ACTIVE entry
    if active_pointer != active_release_by_status.get("release_id"):
        raise RuntimeRegistryValidationError(
            "RUNTIME_REGISTRY_POINTER_MISMATCH",
            f"active_runtime pointer '{active_pointer}' does not match entry with status ACTIVE '{active_release_by_status.get('release_id')}'"
        )

    # Invariant 3: Manifest file and hash exist
    manifest_rel = active_release_by_status.get("manifest_path")
    expected_manifest_sha = active_release_by_status.get("manifest_sha256")
    if not manifest_rel or not expected_manifest_sha:
        raise RuntimeRegistryValidationError(
            "RUNTIME_REGISTRY_MANIFEST_MISSING",
            f"Manifest path or sha256 missing for active release {active_pointer}"
        )

    manifest_path = root / manifest_rel
    if not manifest_path.exists():
        raise RuntimeRegistryValidationError(
            "RUNTIME_REGISTRY_MANIFEST_MISSING",
            f"Manifest file missing on disk at {manifest_rel}"
        )

    actual_manifest_sha = compute_sha256(manifest_path)
    if actual_manifest_sha != expected_manifest_sha:
        raise RuntimeRegistryValidationError(
            "RUNTIME_REGISTRY_MANIFEST_HASH_MISMATCH",
            f"Manifest SHA mismatch. Expected: {expected_manifest_sha}, Actual: {actual_manifest_sha}"
        )

    return registry
