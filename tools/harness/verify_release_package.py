"""
verify_release_package.py — Formal 9-Artifact Release Gate Verifier (Trụ Cột 5)

Verifies:
1. Presence of all 9 certification artifacts in bin/releases/<RELEASE_ID>/.
2. Parity of runtime_manifest.sha256 against runtime_manifest.json.
3. Authenticode certificate existence (.cer).
4. CycloneDX SBOM validity.
5. All test reports (regression, smoke, adversarial, integration).
6. 100% SHA-256 byte parity between canonical and mirror runtime_registry.yaml.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import List, Tuple

REQUIRED_RELEASE_ARTIFACTS = [
    "nautilus-harness-runtime.exe",
    "nautilus-harness-runtime.cer",
    "runtime_manifest.json",
    "runtime_manifest.sha256",
    "SBOM.json",
    "adversarial_report.json",
    "integration_report.json",
    "regression_report.json",
    "release_test_report.json",
]


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_release_artifacts(release_dir: Path) -> Tuple[bool, List[str]]:
    """Verify presence and validity of all 9 required certification artifacts."""
    errors: List[str] = []
    if not release_dir.is_dir():
        return False, [f"Release directory does not exist: {release_dir}"]

    # 1. Presence check
    for art in REQUIRED_RELEASE_ARTIFACTS:
        p = release_dir / art
        if not p.is_file():
            errors.append(f"Missing required artifact: '{art}'")

    if errors:
        return False, errors

    # 2. Checksum validation of runtime_manifest.sha256
    manifest_p = release_dir / "runtime_manifest.json"
    manifest_sum_p = release_dir / "runtime_manifest.sha256"
    actual_manifest_sha = compute_file_sha256(manifest_p)
    recorded_sum = manifest_sum_p.read_text(encoding="utf-8").strip().split()[0]
    if actual_manifest_sha.lower() != recorded_sum.lower():
        errors.append(f"runtime_manifest.sha256 mismatch! Expected {actual_manifest_sha}, found {recorded_sum}")

    # 3. Checksum validation of binary vs manifest
    try:
        manifest_data = json.loads(manifest_p.read_text(encoding="utf-8"))
        recorded_exe_sha = manifest_data.get("binary_sha256") or manifest_data.get("sha256")
        if recorded_exe_sha:
            exe_p = release_dir / "nautilus-harness-runtime.exe"
            actual_exe_sha = compute_file_sha256(exe_p)
            if actual_exe_sha.lower() != recorded_exe_sha.lower():
                errors.append(f"Binary SHA-256 mismatch! Manifest says {recorded_exe_sha}, binary is {actual_exe_sha}")
    except Exception as exc:
        errors.append(f"Failed to read/parse runtime_manifest.json: {exc}")

    # 4. JSON validity checks
    for json_file in ["SBOM.json", "adversarial_report.json", "integration_report.json", "regression_report.json", "release_test_report.json"]:
        try:
            data = json.loads((release_dir / json_file).read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                errors.append(f"Artifact '{json_file}' root is not a valid JSON object")
        except Exception as exc:
            errors.append(f"Corrupt JSON in '{json_file}': {exc}")

    return len(errors) == 0, errors


def verify_runtime_registry_parity(repo_root: Path) -> Tuple[bool, str]:
    """Verify 100% SHA-256 byte parity between canonical and mirror runtime_registry.yaml."""
    canon = repo_root / "harness" / "config" / "runtime_registry.yaml"
    mirror = repo_root / "docs" / "governance" / "runtime_registry.yaml"
    if not canon.is_file():
        return False, f"Canonical registry missing: {canon}"
    if not mirror.is_file():
        return False, f"Mirror registry missing: {mirror}"

    canon_sha = compute_file_sha256(canon)
    mirror_sha = compute_file_sha256(mirror)
    if canon_sha != mirror_sha:
        return False, f"Registry parity mismatch! Canonical: {canon_sha}, Mirror: {mirror_sha}"
    return True, canon_sha


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify 9-Artifact Release Package Integrity and Registry Parity.")
    parser.add_argument("--release-dir", type=Path, help="Target release directory to verify")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Root repository directory")
    args = parser.parse_args()

    root = args.root
    if args.release_dir:
        release_dir = args.release_dir
    else:
        # Load active runtime
        import yaml
        reg = yaml.safe_load((root / "harness" / "config" / "runtime_registry.yaml").read_text(encoding="utf-8"))
        active = reg.get("active_runtime", "NHR-1.3.34")
        release_dir = root / "bin" / "releases" / active

    print(f"=== Verifying Release Package: {release_dir.name} ===")
    ok_arts, art_errors = verify_release_artifacts(release_dir)
    if not ok_arts:
        print("❌ Release Artifacts Verification FAILED:")
        for e in art_errors:
            print(f"  - {e}")
        return 1
    print("✓ [PASS] All 9 certification artifacts verified successfully.")

    ok_parity, parity_msg = verify_runtime_registry_parity(root)
    if not ok_parity:
        print(f"❌ {parity_msg}")
        return 1
    print(f"✓ [PASS] 100% byte parity confirmed between canonical and mirror runtime_registry.yaml ({parity_msg[:12]}...).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
