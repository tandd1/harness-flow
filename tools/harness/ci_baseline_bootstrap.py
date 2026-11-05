"""
tools/harness/ci_baseline_bootstrap.py
Bootstraps CI baseline evidence receipts (prepare_receipt.json and artifact_identity_manifest.json)
for GASD-P runner execution using the current Git HEAD commit and tree hash.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    try:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    except Exception:
        commit = os.environ.get("CI_COMMIT_SHA", "candidate-head")

    try:
        tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip()
    except Exception:
        tree = os.environ.get("CI_COMMIT_SHA", "candidate-tree")

    pipeline_id = os.environ.get("CI_PIPELINE_ID") or os.environ.get("CI_JOB_ID", "manual")
    run_id = os.environ.get("GASD_P_RUN_ID") or f"gitlab-pipeline-{pipeline_id}"

    runtime_release_id = "NHR-1.3.27"

    base_payload = {
        "task_id": "issue-119",
        "run_id": run_id,
        "candidate_commit": commit,
        "candidate_tree_hash": tree,
        "runtime_release_id": runtime_release_id,
    }

    prep_file = reports_dir / "prepare_receipt.json"
    manifest_file = reports_dir / "artifact_identity_manifest.json"

    prep_file.write_text(json.dumps(base_payload, indent=2), encoding="utf-8")
    manifest_file.write_text(json.dumps(base_payload, indent=2), encoding="utf-8")

    print(f"[PASS] Initialized CI baseline receipts for task issue-119 / run {run_id}")
    print(f"       Commit:    {commit}")
    print(f"       Tree Hash: {tree}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
