#!/usr/bin/env python3
"""
harness/scripts/smoke_test_binary.py

Automated smoke test validation suite for the NHR-1.1.3 release binary and canonical wrapper.
Supports validating both source mode and compiled binary mode.
"""

import os
import sys
import json
import shutil
import hashlib
import subprocess
from pathlib import Path
import psycopg2
import yaml
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")

BINARY_PATH = ROOT / "bin" / "releases" / "NHR-1.1.5" / "nautilus-harness-runtime.exe"
MANIFEST_PATH = ROOT / "bin" / "releases" / "NHR-1.1.5" / "runtime_manifest.json"
REGISTRY_PATH = ROOT / "harness" / "config" / "runtime_registry.yaml"
WRAPPER_PATH = ROOT / "tools" / "harness" / "harness_flow.py"
REPORT_DIR = ROOT / "docs" / "governance" / "evidence" / "NHR-1.1.5"

def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def get_pg_conn():
    migration_url = os.getenv("MIGRATION_DB_URL")
    if migration_url:
        return psycopg2.connect(migration_url, dbname="os_services_v2_clean")
    harness_url = os.getenv("HARNESS_DB_URL")
    if harness_url:
        return psycopg2.connect(harness_url)
    return psycopg2.connect(
        host=os.getenv("POSTGRES_HOST", "127.0.0.1"),
        port=5432,
        dbname="os_services_v2_clean",
        user=os.getenv("POSTGRES_USER", "postgres"),
        password=os.getenv("POSTGRES_PASSWORD", "")
    )

def cleanup_resources(task_id: str):
    print(f"  Cleaning up resources for {task_id}...")
    
    # 1. Clean DB
    try:
        conn = get_pg_conn()
        with conn.cursor() as cur:
            cur.execute("DELETE FROM harness.story_lifecycle WHERE story_id = %s", (task_id,))
            cur.execute("DELETE FROM harness.story_packets WHERE story_id = %s OR github_issue = %s", (task_id, task_id))
            cur.execute("DELETE FROM harness.traces WHERE story_id = %s", (task_id,))
            conn.commit()
        conn.close()
    except Exception:
        pass
        
    # Remove files
    sot_file = ROOT / "docs" / "governance" / "phase_source_of_truth" / f"{task_id}.yaml"
    if sot_file.exists():
        sot_file.unlink()
    approval_file = ROOT / "docs" / "governance" / "approvals" / f"{task_id}_owner_approval.yaml"
    if approval_file.exists():
        approval_file.unlink()
    evidence_dir = ROOT / "docs" / "governance" / "evidence" / task_id
    if evidence_dir.exists():
        shutil.rmtree(evidence_dir)
    reports_dir = ROOT / "reports" / task_id
    if reports_dir.exists():
        shutil.rmtree(reports_dir)
    packages_dir = ROOT / "phase_packages" / task_id
    if packages_dir.exists():
        shutil.rmtree(packages_dir)
    workspaces_dir = ROOT / "phase_workspaces" / task_id
    if workspaces_dir.exists():
        shutil.rmtree(workspaces_dir)
    contract_file = ROOT / "docs" / "governance" / "task_contracts" / f"{task_id}_TASK_CONTRACT.json"
    if contract_file.exists():
        contract_file.unlink()
    for spec_file in (ROOT / "docs" / "specs").glob(f"*{task_id}*"):
        spec_file.unlink()
    for story_file in (ROOT / "docs" / "stories").glob(f"*{task_id}*"):
        story_file.unlink()
    for plan_file in (ROOT / "docs" / "implementation-plans").glob(f"*{task_id}*"):
        plan_file.unlink()
        
    # Also clean up NHR-SMOKE specific files
    for spec_file in (ROOT / "docs" / "specs").glob("*NHR-SMOKE*"):
        spec_file.unlink()
    for story_file in (ROOT / "docs" / "stories").glob("*NHR-SMOKE*"):
        story_file.unlink()
    for plan_file in (ROOT / "docs" / "implementation-plans").glob("*NHR-SMOKE*"):
        plan_file.unlink()

def _setup_smoke_task_contract(task_id: str, allowed_paths: list[str]) -> Path:
    contract_path = ROOT / "docs" / "governance" / "task_contracts" / f"{task_id}_TASK_CONTRACT.json"
    contract_path.parent.mkdir(parents=True, exist_ok=True)
    contract_data = {
        "task_id": task_id,
        "objective": "Smoke Test Task",
        "execution_mode": "AUTONOMOUS_UNTIL_OWNER_REVIEW",
        "allowed_paths": allowed_paths,
        "forbidden_paths": [],
        "allowed_databases": [],
        "input_commits": {
            "approved_execution_input_commit": "0000000000000000000000000000000000000000",
            "pre_run_approval_commit": "0000000000000000000000000000000000000000"
        },
        "verification_commands": []
    }
    with open(contract_path, "w", encoding="utf-8") as f:
        json.dump(contract_data, f, indent=2)
    return contract_path

def run_smoke_test_suite(mode: str) -> bool:
    print("\n==========================================")
    print(f"Testing Mode: {mode.upper()}")
    print("==========================================")
    
    run_env = os.environ.copy()
    if mode == "source":
        run_env["HARNESS_RUNTIME_MODE"] = "source"
        run_env["HARNESS_ALLOW_DEV_SOURCE"] = "1"
        runner_bin = [sys.executable, str(WRAPPER_PATH)]
    else:
        run_env["HARNESS_RUNTIME_MODE"] = "binary"
        runner_bin = [str(BINARY_PATH)]
        
    run_env["HARNESS_SKIP_DIRTY_CHECK"] = "1"
    
    # ── Test A: bootstrap ──
    print("\n--- Test A: bootstrap command ---")
    task_a = f"story-auto-20260716-nhr-smoke-a-{mode}"
    try:
        cleanup_resources(task_a)
        
        # Run bootstrap command
        res = subprocess.run(runner_bin + [
            "bootstrap",
            "--task", task_a,
            "--risk", "normal",
            "--phase-package-version", "1.0.0"
        ], env=run_env, capture_output=True, text=True, check=False)
        
        if res.returncode != 0:
            print(f"❌ bootstrap failed (exit {res.returncode}): {res.stderr or res.stdout}")
            return False
            
        # Verify scaffolded files
        contract_file = ROOT / "docs" / "governance" / "task_contracts" / f"{task_a}_TASK_CONTRACT.json"
        pkg_graph = ROOT / "phase_packages" / task_a / "v1.0.0" / "stage_graph.yaml"
        doc_contract = ROOT / "phase_packages" / task_a / "v1.0.0" / "documentation_contract.yaml"
        db_assessment = ROOT / "phase_workspaces" / task_a / "analysis" / "database_capability_assessment.yaml"
        
        if not contract_file.exists() or not pkg_graph.exists() or not doc_contract.exists() or not db_assessment.exists():
            print("❌ Scaffolding missing files after bootstrap.")
            return False
            
        print("✓ bootstrap completed successfully and scaffolded the files.")
    finally:
        cleanup_resources(task_a)

    # ── Test B: doctor ──
    print("\n--- Test B: doctor command ---")
    task_b = f"story-auto-20260716-nhr-smoke-b-{mode}"
    try:
        cleanup_resources(task_b)
        
        # Run bootstrap to generate structure
        subprocess.run(runner_bin + [
            "bootstrap",
            "--task", task_b
        ], env=run_env, capture_output=True, check=True)
        
        # Doctor should fail initially because the story spec plan files do not exist yet
        res = subprocess.run(runner_bin + [
            "doctor",
            "--task", task_b
        ], env=run_env, capture_output=True, text=True, check=False)
        
        if res.returncode == 0:
            print("❌ doctor command passed when required documents are missing.")
            return False
        print("✓ doctor command fail-closed correctly on missing documents.")
        
        # Create dummy documents
        story_file = ROOT / "docs" / "stories" / f"NHR-SMOKE__b-{mode}__STORY.md"
        spec_file = ROOT / "docs" / "specs" / f"NHR-SMOKE__b-{mode}__SPEC.md"
        plan_file = ROOT / "docs" / "implementation-plans" / f"NHR-SMOKE__b-{mode}__PLAN.md"
        
        # Update documentation_contract paths to map these dummy docs
        doc_contract_path = ROOT / "phase_packages" / task_b / "v1.0.0" / "documentation_contract.yaml"
        with open(doc_contract_path, "r", encoding="utf-8") as f:
            doc_data = yaml.safe_load(f)
        
        doc_data["required_before_execution"]["story"]["path"] = f"docs/stories/{story_file.name}"
        doc_data["required_before_execution"]["specification"]["path"] = f"docs/specs/{spec_file.name}"
        doc_data["required_before_execution"]["implementation_plan"]["path"] = f"docs/implementation-plans/{plan_file.name}"
        with open(doc_contract_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(doc_data, f)
            
        story_file.parent.mkdir(parents=True, exist_ok=True)
        spec_file.parent.mkdir(parents=True, exist_ok=True)
        plan_file.parent.mkdir(parents=True, exist_ok=True)
        
        story_file.write_text("# Dummy Story")
        spec_file.write_text("# Dummy Spec")
        plan_file.write_text("# Dummy Plan")
        
        # Doctor should now pass
        res = subprocess.run(runner_bin + [
            "doctor",
            "--task", task_b
        ], env=run_env, capture_output=True, text=True, check=False)
        
        if res.returncode != 0:
            print(f"❌ doctor failed with all required docs present: {res.stderr or res.stdout}")
            return False
        print("✓ doctor command passed with all required documents present.")
    finally:
        cleanup_resources(task_b)

    # ── Test C: framework checks ──
    print("\n--- Test C: doctor --framework checks ---")
    res = subprocess.run(runner_bin + [
        "doctor",
        "--framework"
    ], env=run_env, capture_output=True, text=True, check=False)
    
    if res.returncode != 0:
        print(f"❌ Framework check failed: {res.stderr or res.stdout}")
        return False
    print("✓ Framework doctor checks passed successfully.")

    # ── Test D: cycle missing stage_graph.yaml check ──
    print("\n--- Test D: cycle stage_graph check ---")
    task_d = f"story-auto-20260716-nhr-smoke-d-{mode}"
    try:
        cleanup_resources(task_d)
        _setup_smoke_task_contract(task_d, [])
        # Create phase packages versioned directory but no stage_graph
        pkg_dir = ROOT / "phase_packages" / task_d / "v1.0.0"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "docs" / "governance" / "task_contracts" / f"{task_d}_TASK_CONTRACT.json", pkg_dir / "task_contract.json")
        
        res = subprocess.run(runner_bin + [
            "cycle",
            "--task", task_d
        ], env=run_env, capture_output=True, text=True, check=False)
        
        if res.returncode != 30:
            print(f"❌ cycle did not fail with exit code 30 on missing stage_graph.yaml. Got {res.returncode}")
            return False
        print("✓ cycle fail-closed with exit code 30 (PHASE_STAGE_GRAPH_MISSING) correctly.")
    finally:
        cleanup_resources(task_d)

    # ── Test E: cycle scoped worktree mutation check ──
    print("\n--- Test E: cycle scoped worktree mutation check ---")
    task_e = f"story-auto-20260716-nhr-smoke-e-{mode}"
    try:
        cleanup_resources(task_e)
        _setup_smoke_task_contract(task_e, ["harness/config/**"]) # Only config allowed
        
        pkg_dir = ROOT / "phase_packages" / task_e / "v1.0.0"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "docs" / "governance" / "task_contracts" / f"{task_e}_TASK_CONTRACT.json", pkg_dir / "task_contract.json")
        
        # Write dummy stage_graph
        sg_content = """stages:
  smoke_noop:
    commands: []
"""
        with open(pkg_dir / "stage_graph.yaml", "w") as sf:
            sf.write(sg_content)

        # Create a dirty file outside the allowed config directory
        dirty_file = ROOT / "scratch" / "smoke_unallowed_file.py"
        dirty_file.write_text("# Unallowed modification")
        
        res = subprocess.run(runner_bin + [
            "cycle",
            "--task", task_e
        ], env=run_env, capture_output=True, text=True, check=False)
        
        # Clean file immediately
        if dirty_file.exists():
            dirty_file.unlink()
            
        if res.returncode != 31:
            print(f"❌ cycle did not fail with exit code 31 (OUT_OF_SCOPE_WORKTREE_MUTATION) on unallowed dirty file. Got {res.returncode}")
            return False
        print("✓ cycle fail-closed with exit code 31 correctly.")
    finally:
        cleanup_resources(task_e)

    print(f"\n✓ ALL {mode.upper()} Mode Smoke Tests passed successfully!")
    return True

if __name__ == "__main__":
    # Test source mode first
    if not run_smoke_test_suite("source"):
        sys.exit(1)
        
    # Test binary mode
    if not run_smoke_test_suite("binary"):
        sys.exit(1)
        
    sys.exit(0)
