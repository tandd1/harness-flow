#!/usr/bin/env python3
import sys
import json
import yaml
import shutil
import argparse
import subprocess
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]

def main():
    parser = argparse.ArgumentParser(description="Generic Harness Release Rollback Service")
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
    output_name = recipe.get("artifact", {}).get("output_name", "nautilus-harness-runtime.exe")

    print(f"=== Starting Rollback for Release {release_id} ===")

    # 1. Resolve previous active release from promotion_receipt.json
    prev_active = base_release_id
    promo_receipt_path = ROOT / "bin" / "releases" / release_id / "promotion_receipt.json"
    if promo_receipt_path.exists():
        try:
            with open(promo_receipt_path, "r", encoding="utf-8") as pf:
                promo_receipt = json.load(pf)
                prev_active = promo_receipt.get("previous_active_release", base_release_id)
        except Exception:
            pass

    print(f"Rolling back active pointer to: {prev_active}")

    # 2. Update runtime_registry.yaml
    runtime_registry_path = ROOT / "harness" / "config" / "runtime_registry.yaml"
    docs_registry_path = ROOT / "docs" / "governance" / "runtime_registry.yaml"

    if not runtime_registry_path.exists():
        print("❌ Registry path not found. Cannot rollback.")
        sys.exit(1)

    with open(runtime_registry_path, "r", encoding="utf-8") as rf:
        runtime_registry = yaml.safe_load(rf) or {}

    releases_list = runtime_registry.setdefault("runtime_releases", [])
    for r in releases_list:
        rid = r.get("release_id")
        if rid == prev_active:
            r["status"] = "ACTIVE"
        elif rid == release_id:
            r["status"] = "SUPERSEDED"

    runtime_registry["active_runtime"] = prev_active

    try:
        with open(runtime_registry_path, "w", encoding="utf-8") as wf:
            yaml.safe_dump(runtime_registry, wf, default_flow_style=False)
        shutil.copy2(runtime_registry_path, docs_registry_path)
    except Exception as e:
        print(f"❌ Rollback failed: registry update failed: {e}")
        sys.exit(1)

    # 3. Restore previous binary to scripts/bin
    prev_binary_src = ROOT / "bin" / "releases" / prev_active / output_name
    cli_dest = ROOT / "scripts" / "bin" / output_name
    if prev_binary_src.exists():
        shutil.copy2(prev_binary_src, cli_dest)
        print("✓ Restored previous binary to scripts/bin.")
    else:
        print(f"⚠️ Restored binary not found at: {prev_binary_src}")

    # 4. Post-Rollback smoke check
    res_smoke = subprocess.run([str(cli_dest), "doctor", "--framework"], capture_output=True, text=True)
    if res_smoke.returncode != 0:
        print("❌ ROLLBACK_FAILED_CRITICAL: Smoke test failed on rolled back release binary.")
        sys.exit(1)

    # 5. Write rollback receipt
    rollback_receipt = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "release_id": release_id,
        "rolled_back_to": prev_active,
        "status": "ROLLED_BACK"
    }
    receipt_dir = ROOT / "bin" / "releases" / release_id
    receipt_dir.mkdir(parents=True, exist_ok=True)
    with open(receipt_dir / "rollback_receipt.json", "w", encoding="utf-8") as rf:
        json.dump(rollback_receipt, rf, indent=2)

    print("=== Rollback completed successfully ===")

if __name__ == "__main__":
    print("DIRECT_RELEASE_SCRIPT_INVOCATION_FORBIDDEN")
    sys.exit(1)
