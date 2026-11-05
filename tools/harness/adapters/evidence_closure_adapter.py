#!/usr/bin/env python
"""Harness Adapter to read, validate, and dry-run evaluate task closure verdicts."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
REPORTS = ROOT / "reports"


def compute_file_sha256(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(8192):
            h.update(chunk)
    return h.hexdigest()


def evaluate_closure_verdict(task_id: str, run_id: str) -> int:
    run_dir = REPORTS / task_id / run_id
    verdict_file = run_dir / "closure_verdict.json"
    seal_file = run_dir / "run_seal.json"
    manifest_file = run_dir / "evidence_manifest.json"

    if not verdict_file.exists() or not seal_file.exists() or not manifest_file.exists():
        print(f"WOULD_REJECT: Verification files missing for {task_id} / {run_id}", file=sys.stderr)
        return 1

    try:
        with open(verdict_file, "r", encoding="utf-8") as f:
            verdict = json.load(f)
        with open(seal_file, "r", encoding="utf-8") as f:
            seal = json.load(f)
        with open(manifest_file, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception as e:
        print(f"WOULD_REJECT: Failed to load verdict/seal/manifest files: {e}", file=sys.stderr)
        return 1

    # 1. Verify closure permission
    if not verdict.get("close_allowed"):
        print("WOULD_REJECT: Task close_allowed is false in verdict.", file=sys.stderr)
        return 2

    # 2. Verify evidence manifest seal integrity
    manifest_sha = compute_file_sha256(manifest_file)
    if manifest_sha != seal.get("evidence_manifest_sha256"):
        print("WOULD_REJECT: Seal verification failed. Manifest file hash mismatch.", file=sys.stderr)
        return 3

    # 3. Verify all evidence files hashes match disk
    for rel_path, expected_sha in manifest.get("files", {}).items():
        file_path = run_dir / rel_path
        if not file_path.exists():
            print(f"WOULD_REJECT: Evidence file missing: {rel_path}", file=sys.stderr)
            return 4
        actual_sha = compute_file_sha256(file_path)
        if actual_sha != expected_sha:
            print(f"WOULD_REJECT: Tampering detected on evidence file '{rel_path}' (hash drifted).", file=sys.stderr)
            return 5

    # 4. Assert Harness Dry-Run only (E1A-E1D Constraint)
    print("WOULD_ACCEPT: Verification run is sealed and validated successfully.")
    print("ℹ️ Harness Adapter Dry-Run mode active: NO phase registry mutations performed.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Harness adapter dry-run evaluator.")
    parser.add_argument("--task", required=True, help="Task ID")
    parser.add_argument("--run-id", required=True, help="Run ID")
    args = parser.parse_args()

    return evaluate_closure_verdict(args.task, args.run_id)


if __name__ == "__main__":
    raise SystemExit(main())
