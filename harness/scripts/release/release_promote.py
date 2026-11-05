#!/usr/bin/env python3
import sys
import json
import yaml
import shutil
import hashlib
import argparse
import subprocess
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]

def compute_sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def safe_copy_executable(src: Path, dst: Path) -> None:
    """Safely copy executable to destination on Windows handling file locking."""
    try:
        shutil.copy2(src, dst)
    except PermissionError:
        # Windows file locking: rename existing file to .old then copy
        old_file = dst.with_suffix(dst.suffix + ".old")
        if old_file.exists():
            try:
                old_file.unlink()
            except Exception:
                pass
        try:
            dst.rename(old_file)
            shutil.copy2(src, dst)
        except Exception as ex:
            raise PermissionError(f"WINDOWS_FILE_LOCK_PREVENTED_COPY: Could not replace {dst.name}: {ex}")

def main():
    parser = argparse.ArgumentParser(description="Generic Harness Release Promote Service")
    parser.add_argument("--recipe", required=True, help="Path to the release recipe YAML file")
    args = parser.parse_args()

    recipe_path = Path(args.recipe).resolve()
    if not recipe_path.exists():
        print(f"❌ Recipe file not found at: {recipe_path}")
        sys.exit(1)

    with open(recipe_path, "r", encoding="utf-8") as f:
        recipe = yaml.safe_load(f)

    release_id = recipe.get("release_id")
    base_release_id = recipe.get("base_release_id")
    risk_lane = recipe.get("risk_lane")
    artifact_cfg = recipe.get("artifact", {})
    output_name = artifact_cfg.get("output_name")

    candidate_root = ROOT / "build" / "candidates" / release_id
    registry_file = candidate_root / "candidate_registry.yaml"

    if not registry_file.exists():
        print(f"❌ Candidate registry not found at: {registry_file}.")
        sys.exit(1)

    with open(registry_file, "r", encoding="utf-8") as rf:
        registry = yaml.safe_load(rf)

    build_id = registry.get("current_candidate_build_id")
    builds = registry.get("builds", {})
    build_data = builds.get(build_id)

    if not build_data or build_data.get("state") != "CERTIFIED":
        print(f"❌ Build {build_id} is not certified. State: {build_data.get('state') if build_data else 'None'}")
        sys.exit(1)

    build_dir = candidate_root / build_id
    binary_path = build_dir / output_name
    manifest_path = build_dir / "runtime_manifest.json"
    cert_receipt_path = build_dir / "certification_receipt.json"

    binary_sha = compute_sha256(binary_path)
    manifest_sha = compute_sha256(manifest_path)
    cert_receipt_sha = compute_sha256(cert_receipt_path)

    # 1. Owner Approval check for elevated risk lane
    if risk_lane == "elevated":
        approval_path = ROOT / "docs" / "governance" / "approvals" / f"{release_id}_APPROVAL.json"
        if not approval_path.exists():
            print(f"❌ PROMOTION_APPROVAL_REQUIRED: Risk lane is elevated. Owner approval file '{approval_path.name}' is missing.")
            sys.exit(1)

        with open(approval_path, "r", encoding="utf-8") as af:
            approval_data = json.load(af)

        # Validate approval receipt fields
        if approval_data.get("release_id") != release_id or \
           approval_data.get("build_id") != build_id or \
           approval_data.get("source_commit") != build_data.get("source_commit") or \
           approval_data.get("signed_binary_sha256") != binary_sha or \
           approval_data.get("certification_receipt_sha256") != cert_receipt_sha or \
           approval_data.get("expected_active_release") != base_release_id:
            print("❌ PROMOTION_APPROVAL_REQUIRED: Approval receipt hash or details mismatch target certified candidate.")
            sys.exit(1)
        print("✓ Owner promotion approval verified.")

    # 2. Registry CAS update validation
    runtime_registry_path = ROOT / "harness" / "config" / "runtime_registry.yaml"
    docs_registry_path = ROOT / "docs" / "governance" / "runtime_registry.yaml"

    if runtime_registry_path.exists():
        with open(runtime_registry_path, "r", encoding="utf-8") as rf:
            runtime_registry = yaml.safe_load(rf) or {}
            reg_bytes = runtime_registry_path.read_bytes()
            current_reg_hash = hashlib.sha256(reg_bytes).hexdigest()
    else:
        runtime_registry = {"active_runtime": "", "runtime_releases": []}
        current_reg_hash = hashlib.sha256(b"").hexdigest()

    # If owner approval specifies expected registry hash, assert it
    if risk_lane == "elevated" and approval_data.get("expected_registry_hash") != current_reg_hash:
        print(f"❌ REGISTRY_CAS_CONFLICT: Registry hash changed since approval. Expected: {approval_data.get('expected_registry_hash')}, Actual: {current_reg_hash}")
        sys.exit(1)

    prev_active = runtime_registry.get("active_runtime", "")
    if prev_active != base_release_id:
        print(f"❌ REGISTRY_CAS_CONFLICT: Current active release is {prev_active}, expected base release {base_release_id}")
        sys.exit(1)

    # Backup registry for rollback
    registry_backup = yaml.dump(runtime_registry, default_flow_style=False)

    # 3. Promote certified candidate to releases folder
    release_dir = ROOT / "bin" / "releases" / release_id
    if release_dir.exists():
        shutil.rmtree(release_dir, ignore_errors=True)
    release_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(binary_path, release_dir / output_name)
    shutil.copy2(manifest_path, release_dir / "runtime_manifest.json")
    if (build_dir / "runtime_manifest.sha256").exists():
        shutil.copy2(build_dir / "runtime_manifest.sha256", release_dir / "runtime_manifest.sha256")
    if (build_dir / "SBOM.json").exists():
        shutil.copy2(build_dir / "SBOM.json", release_dir / "SBOM.json")
    shutil.copy2(cert_receipt_path, release_dir / "certification_receipt.json")
    
    cer_path = build_dir / "nautilus-harness-runtime.cer"
    if cer_path.exists():
        shutil.copy2(cer_path, release_dir / "nautilus-harness-runtime.cer")

    # 4. Copy certified binary, harness-cli.exe (if present), and runtime_manifest.json to scripts/bin with SHA-256 parity verification
    cli_dir = ROOT / "scripts" / "bin"
    cli_dir.mkdir(parents=True, exist_ok=True)
    cli_dest = cli_dir / output_name
    safe_copy_executable(binary_path, cli_dest)
    if compute_sha256(cli_dest) != binary_sha:
        print(f"❌ BINARY_PARITY_MISMATCH: Copied binary SHA-256 in {cli_dest} does not match certified binary.")
        sys.exit(1)

    manifest_dest = cli_dir / "runtime_manifest.json"
    safe_copy_executable(manifest_path, manifest_dest)
    if compute_sha256(manifest_dest) != manifest_sha:
        print(f"❌ MANIFEST_PARITY_MISMATCH: Copied runtime_manifest.json SHA-256 in {manifest_dest} does not match certified manifest.")
        sys.exit(1)

    cli_shim_candidate = build_dir / "harness-cli.exe"
    cli_shim_src = cli_shim_candidate if cli_shim_candidate.exists() else binary_path
    if cli_shim_src.exists():
        cli_shim_dest = cli_dir / "harness-cli.exe"
        safe_copy_executable(cli_shim_src, cli_shim_dest)
        if compute_sha256(cli_shim_dest) != compute_sha256(cli_shim_src):
            print(f"❌ CLI_SHIM_PARITY_MISMATCH: Copied harness-cli.exe SHA-256 in {cli_shim_dest} does not match candidate.")
            sys.exit(1)

    # 5. CAS update registry entries
    releases_list = runtime_registry.setdefault("runtime_releases", [])
    for r in releases_list:
        rid = r.get("release_id")
        if rid == "NHR-1.1.12":
            r["status"] = "ROLLBACK"
        elif rid == prev_active:
            r["status"] = "SUPERSEDED"

    exists = False
    for r in releases_list:
        if r.get("release_id") == release_id:
            r["status"] = "ACTIVE"
            r["manifest_sha256"] = manifest_sha
            exists = True
            break
    if not exists:
        releases_list.append({
            "manifest_path": f"bin/releases/{release_id}/runtime_manifest.json",
            "manifest_sha256": manifest_sha,
            "release_id": release_id,
            "status": "ACTIVE"
        })

    runtime_registry["active_runtime"] = release_id

    # Save registry and regenerate docs projection
    try:
        with open(runtime_registry_path, "w", encoding="utf-8") as wf:
            yaml.safe_dump(runtime_registry, wf, default_flow_style=False)
            
        shutil.copy2(runtime_registry_path, docs_registry_path)
        print("✓ Registry projection updated.")
    except Exception as e:
        print(f"❌ Registry CAS Update failure: {e}. Restoring backup.")
        with open(runtime_registry_path, "w", encoding="utf-8") as wf:
            wf.write(registry_backup)
        sys.exit(1)

    # 6. Post-Promotion Smoke Check
    print("Running post-promotion smoke check...")
    res_smoke = subprocess.run(
        [str(cli_dest), "doctor", "--framework"],
        capture_output=True,
        text=True
    )
    if res_smoke.returncode != 0:
        print("⚠️ POST_PROMOTION_SMOKE_FAILURE: Smoke test failed on active release. Rolling back...")
        
        # Trigger automatic rollback
        rollback_cmd = ["python", "harness/scripts/release/release_rollback.py", "--recipe", str(recipe_path)]
        res_rb = subprocess.run(rollback_cmd, capture_output=True, text=True)
        if res_rb.returncode != 0:
            print(f"❌ ROLLBACK_FAILED_CRITICAL: Automated rollback failed:\n{res_rb.stderr}\n{res_rb.stdout}")
        else:
            print("✓ Rolled back successfully to base active release.")
        sys.exit(1)

    # Update candidate state in candidate registry to ACTIVE
    build_data["state"] = "ACTIVE"
    with open(registry_file, "w", encoding="utf-8") as wf:
        yaml.safe_dump(registry, wf, default_flow_style=False)

    # Write promotion and activation receipts
    promotion_receipt = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "release_id": release_id,
        "build_id": build_id,
        "previous_active_release": prev_active,
        "binary_sha256": binary_sha,
        "manifest_sha256": manifest_sha,
        "promotion_status": "SUCCESS"
    }
    with open(release_dir / "promotion_receipt.json", "w", encoding="utf-8") as pf:
        json.dump(promotion_receipt, pf, indent=2)

    activation_receipt = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "release_id": release_id,
        "build_id": build_id,
        "activated_by": "Antigravity",
        "source_commit": build_data.get("source_commit"),
        "binary_sha256": binary_sha,
        "manifest_sha256": manifest_sha,
        "previous_active_release": prev_active
    }
    with open(release_dir / "activation_receipt.json", "w", encoding="utf-8") as af:
        json.dump(activation_receipt, af, indent=2)

    print(f"=== Release {release_id} successfully promoted to ACTIVE! ===")

if __name__ == "__main__":
    print("DIRECT_RELEASE_SCRIPT_INVOCATION_FORBIDDEN")
    sys.exit(1)
