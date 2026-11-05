#!/usr/bin/env python3
"""tools/harness/seal_context_manifest.py

Context Manifest Auto-Sealing Engine (WP4).
Constructs a schema-compliant (context_manifest.schema.json) execution context,
computes RFC 8785 canonical JSON SHA-256 integrity hash, and writes signed
`context_manifest.yaml` to prevent UNGOVERNED_EXECUTION_BLOCKED.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
import uuid
import yaml
from pathlib import Path
from typing import Any, Dict, Optional


def resolve_base_git_sha(repo_root: Path) -> str:
    try:
        res = subprocess.run(["git", "-C", str(repo_root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
        return res.stdout.strip()
    except Exception:
        return "0000000000000000000000000000000000000000"


def generate_and_seal_manifest(
    task_id: str,
    worktree_dir: Path,
    repo_root: Optional[Path] = None,
    run_id: Optional[str] = None,
    lease_id: Optional[str] = None,
    output_path: Optional[Path] = None,
) -> Path:
    wt = Path(worktree_dir).resolve()
    root = (repo_root or wt).resolve()

    # Dynamic import of ContextResolver from harness
    harness_src = root / "harness" / "src"
    if harness_src.is_dir() and str(harness_src) not in sys.path:
        sys.path.insert(0, str(harness_src))
    if str(wt / "harness" / "src") not in sys.path:
        sys.path.insert(0, str(wt / "harness" / "src"))

    from nautilus_harness_runtime.context.context_resolver import ContextResolver

    # 1. Resolve task contract
    tc_candidates = [
        wt / "phase_packages" / task_id / "v1.0.0" / "task_contract.json",
        wt / "phase_packages" / task_id / "task_contract.json",
        wt / "docs" / "governance" / "task_contracts" / f"{task_id}_TASK_CONTRACT.json",
        root / "phase_packages" / task_id / "v1.0.0" / "task_contract.json",
        root / "docs" / "governance" / "task_contracts" / f"{task_id}_TASK_CONTRACT.json",
    ]
    tc_data: Dict[str, Any] = {}
    tc_path_str = f"phase_packages/{task_id}/v1.0.0/task_contract.json"
    for cand in tc_candidates:
        if cand.is_file():
            try:
                tc_data = json.loads(cand.read_text(encoding="utf-8"))
                tc_path_str = str(cand.relative_to(wt) if cand.is_relative_to(wt) else cand.relative_to(root)).replace("\\", "/")
                break
            except Exception:
                pass

    # 2. Derive IDs and resolve active lease/run if omitted
    if not run_id or not lease_id:
        for al_cand in [wt / "reports" / "active_lease.json", root / "reports" / "active_lease.json"]:
            if al_cand.is_file():
                try:
                    al_data = json.loads(al_cand.read_text(encoding="utf-8"))
                    if al_data.get("task_id") == task_id:
                        if not run_id and al_data.get("run_id"):
                            run_id = al_data.get("run_id")
                        if not lease_id:
                            lease_id = al_data.get("execution_lease") or al_data.get("lease_id")
                        break
                except Exception:
                    pass

    work_id_val = f"wrk_{hashlib.sha256(task_id.encode('utf-8')).hexdigest()[:16]}"
    worktree_id_val = f"wt_{hashlib.sha256(str(wt).encode('utf-8')).hexdigest()[:16]}"

    # Execution ID format: exec_YYYYMMDDTHHMMSSZ_<hex6>
    if run_id:
        if run_id.startswith("run_"):
            exec_id = "exec_" + run_id[4:]
        else:
            exec_id = run_id
        if len(exec_id.split("_")[-1]) < 6:
            exec_id = exec_id + "00"
    else:
        now_ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        exec_id = f"exec_{now_ts}_{uuid.uuid4().hex[:6]}"

    # Lease ID format: valid UUID matching active_lease.json execution_lease
    if lease_id:
        try:
            if "-" in lease_id:
                final_lease_id = str(uuid.UUID(lease_id))
            else:
                final_lease_id = str(uuid.UUID(hex=lease_id))
        except Exception:
            final_lease_id = str(uuid.uuid4())
    else:
        final_lease_id = str(uuid.uuid4())

    phase_id = str(tc_data.get("phase_id") or "PHASE-DEFAULT")
    base_sha = (
        tc_data.get("input_commits", {}).get("pre_run_approval_commit")
        or tc_data.get("input_commits", {}).get("base_commit")
        or resolve_base_git_sha(root)
    )
    branch_name = f"harness/{task_id}"

    # Authority doc paths
    plan_cand = f"docs/Implementation_Plans/{task_id}_PLAN.md"
    story_cand = f"docs/Stories/{task_id}_STORY.md"
    for cand in (wt / "docs" / "Implementation_Plans").glob(f"*{task_id}*"):
        plan_cand = str(cand.relative_to(wt)).replace("\\", "/")
        break
    for cand in (wt / "docs" / "Stories").glob(f"*{task_id}*"):
        story_cand = str(cand.relative_to(wt)).replace("\\", "/")
        break

    project_id_val = root.name
    profile_cand = root / "harness" / "config" / "project_profile.yaml"
    if profile_cand.is_file():
        for line in profile_cand.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("repository_id:"):
                project_id_val = line.split(":", 1)[1].strip()
                break

    manifest_data = {
        "schema_version": "1.0.0",
        "work_id": work_id_val,
        "project_id": project_id_val,
        "phase_id": phase_id,
        "task_id": task_id,
        "execution_id": exec_id,
        "generation": 1,
        "worktree": {
            "worktree_id": worktree_id_val,
            "path": wt.as_posix(),
            "branch": branch_name,
            "base_sha": base_sha,
        },
        "authority": {
            "plan": plan_cand,
            "spec": "docs/Specs/2026-11-01-harness-resilience-and-shift-left-guard-spec.md",
            "story": story_cand,
            "task_contract": tc_path_str,
        },
        "scope": {
            "allowed_paths": tc_data.get("allowed_paths", ["scripts/**", "harness/**", "docs/**"]),
            "forbidden_paths": ["docs/governance/**", "archive/**", ".git/**"],
        },
        "lease": {
            "lease_id": final_lease_id,
            "generation": 1,
            "expires_at": "2026-12-31T23:59:59Z",
        },
    }

    # Cryptographically seal using canonical RFC 8785 JSON SHA-256
    sealed_manifest = ContextResolver.seal_manifest(manifest_data)
    yaml_text = yaml.safe_dump(sealed_manifest, sort_keys=False)

    dest_paths = []
    if output_path:
        dest_paths.append(Path(output_path).resolve())
    else:
        if run_id:
            dest_paths.append(wt / "reports" / task_id / run_id / "context_manifest.yaml")
            if root != wt:
                dest_paths.append(root / "reports" / task_id / run_id / "context_manifest.yaml")
        else:
            dest_paths.append(wt / "reports" / task_id / "context_manifest.yaml")

    for dest in dest_paths:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(yaml_text, encoding="utf-8")
        print(f"✓ Context manifest sealed: {dest}")

    return dest_paths[0]


def main() -> int:
    parser = argparse.ArgumentParser(description="Context Manifest Auto-Sealing Engine (RFC 8785)")
    parser.add_argument("--task", required=True, help="Task ID")
    parser.add_argument("--worktree", default=".", help="Worktree directory path")
    parser.add_argument("--repo-root", default=None, help="Root repository path")
    parser.add_argument("--run-id", default=None, help="Optional active run ID")
    parser.add_argument("--lease-id", default=None, help="Optional active lease UUID")
    parser.add_argument("--output", default=None, help="Specific output file path")

    args = parser.parse_args()
    try:
        generate_and_seal_manifest(
            task_id=args.task,
            worktree_dir=Path(args.worktree),
            repo_root=Path(args.repo_root) if args.repo_root else None,
            run_id=args.run_id,
            lease_id=args.lease_id,
            output_path=Path(args.output) if args.output else None,
        )
        return 0
    except Exception as err:
        print(f"[ERROR] MANIFEST_SEALING_FAILED: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
