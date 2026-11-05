import os
import json
import hashlib
from pathlib import Path

def compute_sha256(path: Path) -> str:
    if not path.exists():
        return "MISSING"
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    root = Path(__file__).resolve().parents[2]
    release_dir = root / "bin" / "releases" / "NHR-1.1.0"
    
    exe_path = release_dir / "nautilus-harness-runtime.exe"
    sbom_path = release_dir / "SBOM.json"
    regression_path = release_dir / "regression_report.json"
    integration_path = release_dir / "integration_report.json"
    adversarial_path = release_dir / "adversarial_report.json"
    release_test_path = release_dir / "release_test_report.json"
    
    # Calculate hashes
    manifest = {
        "release_id": "NHR-1.1.0",
        "source_git_commit": "a732046f7c17f1fc7f962e5d4f97662483138bcd",
        "build_timestamp": "2026-07-14T06:07:33Z",
        "signer_thumbprint": "3EDB4C200E4A380CAB6B03D0FB224365ADDD4875",
        "status": "CANDIDATE",
        "artifacts": {
            "nautilus-harness-runtime.exe": {
                "sha256": compute_sha256(exe_path),
                "size_bytes": exe_path.stat().st_size if exe_path.exists() else 0
            },
            "SBOM.json": {
                "sha256": compute_sha256(sbom_path)
            },
            "regression_report.json": {
                "sha256": compute_sha256(regression_path)
            },
            "integration_report.json": {
                "sha256": compute_sha256(integration_path)
            },
            "adversarial_report.json": {
                "sha256": compute_sha256(adversarial_path)
            },
            "release_test_report.json": {
                "sha256": compute_sha256(release_test_path)
            }
        }
    }
    
    # Write runtime_manifest.json
    manifest_path = release_dir / "runtime_manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
        
    # Write runtime_manifest.sha256
    manifest_sha256 = compute_sha256(manifest_path)
    with open(release_dir / "runtime_manifest.sha256", "w", encoding="utf-8") as f:
        f.write(manifest_sha256 + "\n")
        
    print(f"✓ Generated runtime_manifest.json and runtime_manifest.sha256 ({manifest_sha256})")

if __name__ == "__main__":
    main()
