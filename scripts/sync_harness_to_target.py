#!/usr/bin/env python3
"""
scripts/sync_harness_to_target.py

Synchronizes the decoupled CORE layer of D:\\harness-flow into a target repository
(e.g., D:\\nautilus-rust-v2) and updates <target>/harness/config/repository_harness_core.yaml
with the authoritative commit SHA and SHA-256 manifest digest.

Supports --verify mode to enforce zero unapproved drift between D:\\harness-flow and target.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

HARNESS_FLOW_ROOT = Path(__file__).resolve().parents[1]

CORE_SYNC_PATHS = [
    "harness/src/nautilus_harness_runtime",
    "harness/schemas",
    "harness/templates",
    "harness/FLOW.md",
    "tools/harness",
    "scripts/guards",
    "scripts/bin",
    "scripts/checklist_guard.py",
    "scripts/architecture_guard.py",
    "scripts/harness_pipeline.ps1",
    ".agents/governance_command_policy.yaml",
    ".agents/rules",
    ".agents/skills",
    ".agents/workflows",
    "harness.cmd",
    "harness.ps1",
]


def compute_core_manifest_sha256(root: Path) -> tuple[str, int]:
    """Compute deterministic SHA-256 over all synced CORE files under root."""
    hasher = hashlib.sha256()
    file_count = 0
    files_to_hash: list[tuple[str, Path]] = []

    for rel_item in CORE_SYNC_PATHS:
        p = root / rel_item
        if not p.exists():
            continue
        if p.is_file():
            files_to_hash.append((rel_item.replace("\\", "/"), p))
        else:
            for sub in sorted(p.rglob("*")):
                if sub.is_file() and "__pycache__" not in sub.parts and not sub.name.endswith(".pyc"):
                    rel_sub = sub.relative_to(root).as_posix()
                    files_to_hash.append((rel_sub, sub))

    for rel_posix, fpath in sorted(files_to_hash, key=lambda x: x[0]):
        file_digest = hashlib.sha256(fpath.read_bytes()).hexdigest()
        hasher.update(f"{rel_posix}:{file_digest}\n".encode("utf-8"))
        file_count += 1

    return hasher.hexdigest(), file_count


def get_git_head_sha(root: Path) -> str:
    try:
        res = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )
        return res.stdout.strip()
    except Exception:
        return "uncommitted"


def sync_to_target(target_root: Path) -> int:
    if not target_root.exists():
        print(f"ERROR: Target path does not exist: {target_root}", file=sys.stderr)
        return 1

    for rel_item in CORE_SYNC_PATHS:
        src = HARNESS_FLOW_ROOT / rel_item
        dst = target_root / rel_item
        if not src.exists():
            continue
        if src.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        else:
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(
                src,
                dst,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache", ".ruff_cache"),
            )

    source_digest, file_count = compute_core_manifest_sha256(HARNESS_FLOW_ROOT)
    head_sha = get_git_head_sha(HARNESS_FLOW_ROOT)
    synced_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    core_yaml = target_root / "harness" / "config" / "repository_harness_core.yaml"
    core_yaml.parent.mkdir(parents=True, exist_ok=True)
    content = (
        f"schema_version: 2\n"
        f"core_version: 2.0.0-decoupled\n"
        f"source_repository: {HARNESS_FLOW_ROOT.as_posix()}\n"
        f"source_commit: {head_sha}\n"
        f"manifest_sha256: {source_digest}\n"
        f"synced_file_count: {file_count}\n"
        f"synced_at_utc: \"{synced_at}\"\n"
    )
    core_yaml.write_text(content, encoding="utf-8")
    print(f"SYNC_OK: Synced {file_count} CORE files from {HARNESS_FLOW_ROOT} -> {target_root}")
    print(f"manifest_sha256={source_digest}")
    print(f"source_commit={head_sha}")
    return 0


def verify_target(target_root: Path) -> int:
    if not target_root.exists():
        print(f"VERIFY_FAILED: Target path does not exist: {target_root}", file=sys.stderr)
        return 1

    src_digest, src_count = compute_core_manifest_sha256(HARNESS_FLOW_ROOT)
    dst_digest, dst_count = compute_core_manifest_sha256(target_root)

    if src_digest != dst_digest or src_count != dst_count:
        print(
            f"VERIFY_FAILED: CORE digest mismatch (src={src_digest} [{src_count}], dst={dst_digest} [{dst_count}])",
            file=sys.stderr,
        )
        return 1

    print(f"VERIFY_OK: Target {target_root} matches D:\\harness-flow CORE (files={dst_count}, sha256={dst_digest})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync or verify Harness Flow CORE in a target repository.")
    parser.add_argument("--target", type=Path, required=True, help="Target repository root path")
    parser.add_argument("--verify", action="store_true", help="Verify target CORE matches D:\\harness-flow without mutating")
    args = parser.parse_args()

    target_root = args.target.resolve()
    if args.verify:
        return verify_target(target_root)
    return sync_to_target(target_root)


if __name__ == "__main__":
    sys.exit(main())
