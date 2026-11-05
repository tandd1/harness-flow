#!/usr/bin/env python3
"""scripts/guards/runtime_sync_guard.py

OpenJev SemIf Runtime Binary Sync Guard (Gate 9).
Audits whether harness/src/nautilus_harness_runtime/** has modified files in Git
relative to the compiled binary SSOT in harness/config/runtime_registry.yaml.

Returns an OpenJev SemIf closed-set decision receipt.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml

SEMIF_RUNTIME_SYNC_OPTIONS: Dict[str, Dict[str, str]] = {
    "OPT_A_IN_SYNC": {
        "status": "PASS",
        "severity": "INFO",
        "description": "Active runtime binary matches current repository source state (no drift).",
    },
    "OPT_B_SOURCE_DRIFT_NOTICE": {
        "status": "NOTICE",
        "severity": "WARNING",
        "description": "Runtime source code under harness/src/ is modified. Active compiled binary does not contain these uncompiled changes. Release build recommended before production use.",
    },
    "OPT_C_BINARY_MISSING_ERROR": {
        "status": "FAIL",
        "severity": "ERROR",
        "description": "Active runtime binary declared in runtime_registry.yaml is missing from disk.",
    },
}


def _get_git_modified_source_files(repo_root: Path) -> List[str]:
    """Retrieve git modified/untracked files under harness/src/."""
    modified_files: List[str] = []
    try:
        # Check porcelain status (working tree changes + staging)
        res_status = subprocess.run(
            ["git", "-C", str(repo_root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            check=False,
        )
        for line in res_status.stdout.splitlines():
            if len(line) > 3:
                raw_path = line[3:].strip()
                # Handle potential rename format: orig -> new
                if " -> " in raw_path:
                    raw_path = raw_path.split(" -> ")[1].strip()
                norm_path = raw_path.replace("\\", "/")
                if norm_path.startswith("harness/src/"):
                    modified_files.append(norm_path)

        # Check diff against HEAD
        res_diff = subprocess.run(
            ["git", "-C", str(repo_root), "diff", "--name-only", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        for line in res_diff.stdout.splitlines():
            norm_path = line.strip().replace("\\", "/")
            if norm_path.startswith("harness/src/") and norm_path not in modified_files:
                modified_files.append(norm_path)

    except Exception:
        pass
    return sorted(list(set(modified_files)))


def audit_runtime_sync(
    repo_root: Optional[Path] = None,
    custom_git_files: Optional[List[str]] = None,
    custom_binary_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Audits whether harness/src/nautilus_harness_runtime/** has modified files in Git
    relative to the compiled binary SSOT in harness/config/runtime_registry.yaml.
    Returns OpenJev SemIf closed-set decision receipt.
    """
    root = (repo_root or Path.cwd()).resolve()
    registry_file = root / "harness" / "config" / "runtime_registry.yaml"

    active_runtime = "unknown"
    if registry_file.is_file():
        try:
            reg_data = yaml.safe_load(registry_file.read_text(encoding="utf-8")) or {}
            active_runtime = reg_data.get("active_runtime", "unknown")
        except Exception:
            pass

    # Resolve binary path
    if custom_binary_path is not None:
        target_binary = custom_binary_path
    else:
        exe_name = "nautilus-harness-runtime.exe" if sys.platform == "win32" else "nautilus-harness-runtime"
        target_binary = root / "bin" / "releases" / active_runtime / exe_name
        if not target_binary.exists() and sys.platform == "win32":
            # fallback check for non-.exe if built without extension
            alt_binary = root / "bin" / "releases" / active_runtime / "nautilus-harness-runtime"
            if alt_binary.exists():
                target_binary = alt_binary

    # Option C check: Binary missing from disk
    if not target_binary.exists():
        opt = "OPT_C_BINARY_MISSING_ERROR"
        info = SEMIF_RUNTIME_SYNC_OPTIONS[opt]
        return {
            "decision_primitive": "OpenJev.SemIf.RuntimeSyncGuard",
            "selected_option": opt,
            "status": info["status"],
            "severity": info["severity"],
            "description": f"Active runtime binary declared in runtime_registry.yaml ({active_runtime}) is missing at {target_binary}.",
            "remediation": f"Build or restore active runtime binary at '{target_binary}'.",
            "active_runtime": active_runtime,
            "binary_path": str(target_binary),
            "binary_exists": False,
            "drift_detected": False,
            "modified_source_files": [],
        }

    # Detect drift in source files
    if custom_git_files is not None:
        modified_sources = [
            f.replace("\\", "/")
            for f in custom_git_files
            if f.replace("\\", "/").startswith("harness/src/")
        ]
    else:
        modified_sources = _get_git_modified_source_files(root)

    # Option B check: Source drift detected
    if modified_sources:
        opt = "OPT_B_SOURCE_DRIFT_NOTICE"
        info = SEMIF_RUNTIME_SYNC_OPTIONS[opt]
        return {
            "decision_primitive": "OpenJev.SemIf.RuntimeSyncGuard",
            "selected_option": opt,
            "status": info["status"],
            "severity": info["severity"],
            "description": info["description"],
            "remediation": "Changes to harness/src/ detected. Run release build if updates must be included in binary runtime.",
            "active_runtime": active_runtime,
            "binary_path": str(target_binary),
            "binary_exists": True,
            "drift_detected": True,
            "modified_source_files": modified_sources,
        }

    # Option A: In sync
    opt = "OPT_A_IN_SYNC"
    info = SEMIF_RUNTIME_SYNC_OPTIONS[opt]
    return {
        "decision_primitive": "OpenJev.SemIf.RuntimeSyncGuard",
        "selected_option": opt,
        "status": info["status"],
        "severity": info["severity"],
        "description": info["description"],
        "remediation": None,
        "active_runtime": active_runtime,
        "binary_path": str(target_binary),
        "binary_exists": True,
        "drift_detected": False,
        "modified_source_files": [],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="OpenJev SemIf Runtime Binary Sync Guard (Gate 9)")
    parser.add_argument("--repo-root", default=".", help="Repository root path")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON receipt")
    args = parser.parse_args()

    receipt = audit_runtime_sync(repo_root=Path(args.repo_root))

    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        print("\n" + "=" * 80)
        print("     NAUTILUS HARNESS OS — OPENJEV SEMIF RUNTIME BINARY SYNC RECEIPT")
        print("=" * 80)
        print(f"DECISION OPTION:       {receipt['selected_option']}")
        print(f"STATUS:                {receipt['status']} ({receipt['severity']})")
        print(f"ACTIVE RUNTIME:        {receipt['active_runtime']}")
        print(f"BINARY PATH:           {receipt['binary_path']}")
        print(f"BINARY ON DISK:        {'YES' if receipt['binary_exists'] else 'NO'}")
        print(f"DRIFT DETECTED:        {'YES' if receipt['drift_detected'] else 'NO'}")
        if receipt["modified_source_files"]:
            print(f"MODIFIED SOURCES ({len(receipt['modified_source_files'])}):")
            for sf in receipt["modified_source_files"]:
                print(f"  - {sf}")
        print(f"DESCRIPTION:           {receipt['description']}")
        if receipt.get("remediation"):
            print(f"REMEDIATION:           {receipt['remediation']}")
        print("=" * 80 + "\n")

    return 0 if receipt["status"] in ("PASS", "NOTICE") else 1


if __name__ == "__main__":
    sys.exit(main())
