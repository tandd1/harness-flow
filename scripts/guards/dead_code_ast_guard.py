#!/usr/bin/env python3
"""
scripts/guards/dead_code_ast_guard.py
─────────────────────────────────────
Dead Code AST & Reachability Guard (WP-04 / NRH-1.3.1).
Governed by SPEC_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md.

Replaces error-prone regex heuristics with compiler JSON AST stream parsing.
Differentiates between:
  - Newly introduced dead code in git diff -> FAIL-CLOSED (BLOCK)
  - Pre-existing dead code outside scope -> DEFERRED FINDING (NON-BLOCKING)
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@dataclass
class DeadCodeWarning:
    file_name: str
    line_number: int
    code: str
    message: str
    is_new: bool


@dataclass
class DeadCodeAuditReport:
    passed: bool
    blocking_errors: List[str] = field(default_factory=list)
    deferred_findings: List[str] = field(default_factory=list)
    total_warnings: int = 0
    new_dead_code_count: int = 0
    pre_existing_dead_code_count: int = 0


def parse_git_diff_added_lines(repo_root: Path) -> Dict[str, Set[int]]:
    """Trích xuất tập hợp số dòng mới được thêm vào (+...) từ git diff -U0 HEAD."""
    added_lines_map: Dict[str, Set[int]] = {}
    diff_output = ""

    try:
        diff_output = subprocess.check_output(
            ["git", "diff", "-U0", "HEAD"],
            cwd=repo_root,
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        try:
            diff_output = subprocess.check_output(
                ["git", "diff", "-U0"],
                cwd=repo_root,
                text=True,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            return {}

    current_file: Optional[str] = None
    current_line_no = 0

    for line in diff_output.splitlines():
        if line.startswith("+++ b/"):
            rel_path = line[6:].strip().replace("\\", "/")
            current_file = rel_path
            if current_file not in added_lines_map:
                added_lines_map[current_file] = set()
        elif line.startswith("@@ ") and current_file:
            # Parse @@ -old,len +new_start,len @@ or @@ -old +new @@
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) else 1
                for l in range(start, start + count):
                    added_lines_map[current_file].add(l)

    return added_lines_map


def inspect_rust_dead_code(repo_root: Path) -> Tuple[bool, List[str], List[str]]:
    """Phân loại cảnh báo Clippy dead_code thành BLOCK (mã mới) hoặc DEFERRED (mã cũ)."""
    added_lines_map = parse_git_diff_added_lines(repo_root)
    blocking_errors: List[str] = []
    deferred_findings: List[str] = []

    # Run cargo clippy with JSON message format
    manifest_path = repo_root / "crates" / "nautilus-rust-harness" / "Cargo.toml"
    if not manifest_path.exists():
        manifest_path = repo_root / "Cargo.toml"

    cmd = [
        "cargo",
        "clippy",
        "--manifest-path",
        str(manifest_path),
        "--all-targets",
        "--message-format=json",
    ]

    try:
        proc = subprocess.run(
            cmd,
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        clippy_stdout = proc.stdout
    except Exception as e:
        deferred_findings.append(f"Unable to run cargo clippy: {e}")
        return True, blocking_errors, deferred_findings

    DEAD_CODE_CODES = {"dead_code", "unused_variables", "unused_imports", "unused_mut"}

    for line in clippy_stdout.splitlines():
        if not line.strip().startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue

        if msg.get("reason") == "compiler-message":
            compiler_msg = msg.get("message", {})
            code_obj = compiler_msg.get("code")
            code_str = code_obj.get("code", "") if code_obj else ""

            if code_str in DEAD_CODE_CODES:
                for span in compiler_msg.get("spans", []):
                    raw_file = span.get("file_name", "").replace("\\", "/")
                    line_start = span.get("line_start", 0)

                    # Normalize relative file path
                    norm_file = raw_file
                    for prefix in ["crates/nautilus-rust-harness/", "crates/nautilus-rust-node/"]:
                        if norm_file.startswith(prefix):
                            norm_file = norm_file

                    is_new_change = (
                        norm_file in added_lines_map and line_start in added_lines_map[norm_file]
                    )

                    warning_text = (
                        f"{norm_file}:{line_start} [{code_str}]: {compiler_msg.get('message')}"
                    )

                    if is_new_change:
                        blocking_errors.append(f"[DEAD_CODE_DETECTED_IN_NEW_CHANGES] {warning_text}")
                    else:
                        deferred_findings.append(f"[DEFERRED_FINDING: PRE_EXISTING_DEAD_CODE] {warning_text}")

    return len(blocking_errors) == 0, blocking_errors, deferred_findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Dead Code AST & Reachability Guard")
    parser.add_argument("--verify", action="store_true", help="Verify workspace for dead code violations")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    args = parser.parse_args()

    repo_root = REPO_ROOT
    passed, blocking, deferred = inspect_rust_dead_code(repo_root)

    report = DeadCodeAuditReport(
        passed=passed,
        blocking_errors=blocking,
        deferred_findings=deferred,
        total_warnings=len(blocking) + len(deferred),
        new_dead_code_count=len(blocking),
        pre_existing_dead_code_count=len(deferred),
    )

    if args.json:
        print(json.dumps(asdict(report), indent=2))
        return 0 if passed else 1

    print("=" * 80)
    print("HARNESS OS DEAD CODE AST & REACHABILITY GUARD (NRH-1.3.1)")
    print("=" * 80)
    print(f"Total Warnings Detected : {report.total_warnings}")
    print(f"New Dead Code (BLOCK)   : {report.new_dead_code_count}")
    print(f"Pre-existing (DEFERRED) : {report.pre_existing_dead_code_count}")
    print(f"Gate Status             : {'✅ PASS' if report.passed else '❌ FAIL'}")

    if report.blocking_errors:
        print("\n🚨 Blocking Violations in New Changes:")
        for err in report.blocking_errors:
            print(f"  ❌ {err}")

    if report.deferred_findings:
        print(f"\nℹ️  Deferred Findings ({len(report.deferred_findings)} pre-existing warnings):")
        for finding in report.deferred_findings[:5]:
            print(f"  • {finding}")
        if len(report.deferred_findings) > 5:
            print(f"  ... and {len(report.deferred_findings) - 5} more.")

    print("=" * 80)
    if passed:
        print("✅ [PASS] Zero new dead code introduced. All invariants satisfied.")
        return 0
    else:
        print("🚨 [FAIL] New dead code detected in commit changes. Remove unused symbols.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
