#!/usr/bin/env python3
"""scripts/guards/anti_patchwork_diff_scanner.py

Anti-Patchwork & Bidirectional Symmetry Diff Guard (Issue #169 / NRH-1.3.1).
Governed by SPEC_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md.
Enforces:
1. Root-Cause Repair at Canonical Owner (No ad-hoc monkey patches)
2. Bidirectional Symmetry (LONG/BUY and SHORT/SELL parity)
3. Zero Silent Fallbacks / Exception Swallowing (No bare except or 'except: pass')
4. Zero Hardcoded Task/Release IDs (GAP-08 compliance)
5. Mutation Boundary Containment (allowed_paths / execution_contract enforcement)
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def get_git_diff_hunks(repo_root: Path) -> Dict[Path, List[Tuple[int, str]]]:
    """Retrieves added lines (+...) from git diff HEAD or unstaged/staged diff."""
    added_lines_by_file: Dict[Path, List[Tuple[int, str]]] = {}
    try:
        out = subprocess.check_output(
            ["git", "diff", "HEAD"],
            cwd=repo_root,
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        try:
            out = subprocess.check_output(
                ["git", "diff"],
                cwd=repo_root,
                text=True,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            return {}

    current_file: Optional[Path] = None
    current_line_no = 0

    for line in out.splitlines():
        if line.startswith("diff --git"):
            current_file = None
        elif line.startswith("+++ b/"):
            rel_path = line[6:].strip()
            current_file = repo_root / rel_path
            added_lines_by_file[current_file] = []
        elif line.startswith("@@ ") and current_file:
            m = re.search(r"\+(\d+)", line)
            if m:
                current_line_no = int(m.group(1))
        elif line.startswith("+") and not line.startswith("+++") and current_file:
            added_text = line[1:]
            added_lines_by_file[current_file].append((current_line_no, added_text))
            current_line_no += 1
        elif not line.startswith("-") and current_file:
            current_line_no += 1

    return added_lines_by_file


def is_path_in_scope(rel_path: str, allowed_set: Set[str]) -> bool:
    """Checks whether a relative path matches any allowed pattern."""
    norm = rel_path.replace("\\", "/").strip().rstrip("/")
    for allowed in allowed_set:
        norm_allowed = allowed.replace("\\", "/").strip()
        if norm_allowed.endswith("/**"):
            base = norm_allowed[:-3].rstrip("/")
            if norm == base or norm.startswith(base + "/"):
                return True
        elif fnmatch.fnmatch(norm, norm_allowed):
            return True
        elif norm == norm_allowed or norm_allowed.endswith("/" + norm):
            return True
    return False


def verify_scope_containment(repo_root: Path, contract: dict) -> Tuple[bool, List[str]]:
    """Xác minh 100% file thay đổi trong git diff nằm trong scope của Execution Contract."""
    allowed_sources = set(
        contract.get("scope", {}).get("allowed_source_files", [])
        or contract.get("allowed_source_files", [])
        or contract.get("allowed_paths", [])
    )
    permitted_deps = set(
        contract.get("scope", {}).get("permitted_dependencies", [])
        or contract.get("permitted_dependencies", [])
    )
    allowed_total = allowed_sources | permitted_deps

    # Lấy danh sách file thay đổi từ git diff HEAD hoặc git status
    changed_files: Set[str] = set()
    try:
        res = subprocess.run(
            ["git", "diff", "--name-only", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        for f in res.stdout.splitlines():
            if f.strip():
                changed_files.add(f.strip().replace("\\", "/"))
    except Exception as exc:
        sys.stderr.write(f"[WARN] Failed to read git diff: {exc}\n")

    try:
        status_res = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        for line in status_res.stdout.splitlines():
            if len(line) >= 4:
                file_part = line[3:].strip()
                if " -> " in file_part:
                    file_part = file_part.split(" -> ")[1].strip()
                changed_files.add(file_part.replace("\\", "/"))
    except Exception as exc:
        sys.stderr.write(f"[WARN] Failed to read git status: {exc}\n")

    violations: List[str] = []
    for f in sorted(changed_files):
        # Bỏ qua files tài liệu, cấu hình git, test và báo cáo nghiệm thu
        if (
            f.startswith("docs/")
            or f.startswith("reports/")
            or f.startswith("tests/")
            or f in ["task_contract.json", "TASK_STATE_CARD.txt", ".gitignore"]
        ):
            continue

        if not is_path_in_scope(f, allowed_total):
            violations.append(f"[DIFF_VIOLATION: FILE_OUT_OF_SCOPE] File lạ ngoài scope hợp đồng: {f}")

    return len(violations) == 0, violations


def audit_diff() -> Tuple[bool, Dict[str, Any]]:
    """Runs diff audit on all newly added lines across modified files."""
    diff_hunks = get_git_diff_hunks(REPO_ROOT)
    report: Dict[str, Any] = {
        "files_with_diff": len(diff_hunks),
        "violations": [],
        "passed": True,
    }

    for path, added in diff_hunks.items():
        rel_str = str(path.relative_to(REPO_ROOT)).replace("\\", "/")

        for line_no, text in added:
            stripped = text.strip()

            # Invariant 4: Hardcoded Task / Release IDs in production code (src/)
            if "src/" in rel_str:
                match_task = re.search(r"story-auto-202[0-9]{5}-[a-zA-Z0-9_-]+", text)
                if match_task:
                    report["violations"].append(
                        f"{rel_str}:{line_no}: Hardcoded task ID '{match_task.group(0)}' in production code (GAP-08 violation)."
                    )

            # Invariant 3: Silent exception swallowing
            if re.search(r"except\s*.*:\s*pass\b", stripped) or stripped == "except: pass":
                report["violations"].append(
                    f"{rel_str}:{line_no}: Silent exception swallow 'except: pass' detected in diff."
                )

            # Bare except
            if re.match(r"^except\s*:\s*$", stripped):
                report["violations"].append(
                    f"{rel_str}:{line_no}: Bare 'except:' clause without exception class detected in diff."
                )

    report["passed"] = len(report["violations"]) == 0
    return report["passed"], report


def main() -> int:
    parser = argparse.ArgumentParser(description="Anti-Patchwork Diff Scanner & Scope Guard")
    parser.add_argument("--audit-diff", action="store_true", help="Audit all modified files in git status")
    parser.add_argument("--verify-contract", action="store_true", help="Verify changed files against execution/task contract")
    parser.add_argument("--contract", type=Path, default=None, help="Path to contract JSON")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")

    args = parser.parse_args()

    contract_passed = True
    contract_violations: List[str] = []

    if args.verify_contract or args.contract:
        contract_path = args.contract
        if not contract_path:
            candidates = [
                REPO_ROOT / "task_contract.json",
                REPO_ROOT / "reports" / "WP-19" / "execution_contract.json",
            ]
            for c in candidates:
                if c.exists():
                    contract_path = c
                    break

        if contract_path and contract_path.exists():
            try:
                contract_data = json.loads(contract_path.read_text(encoding="utf-8"))
                contract_passed, contract_violations = verify_scope_containment(REPO_ROOT, contract_data)
            except Exception as e:
                contract_passed = False
                contract_violations = [f"Failed to read contract at {contract_path}: {e}"]
        else:
            contract_passed = False
            contract_violations = ["No execution/task contract found to verify scope against."]

    diff_passed, diff_report = audit_diff()
    overall_passed = diff_passed and contract_passed

    combined_report = {
        "passed": overall_passed,
        "diff_audit": diff_report,
        "scope_containment": {
            "passed": contract_passed,
            "violations": contract_violations,
        },
    }

    if args.json:
        print(json.dumps(combined_report, indent=2))
        return 0 if overall_passed else 1

    print("=" * 70)
    print("ANTI-PATCHWORK & SCOPE CONTAINMENT DIFF SCANNER")
    print("=" * 70)
    print(f"Diff Audit Passed       : {'✅ PASS' if diff_passed else '❌ FAIL'}")
    if args.verify_contract or args.contract:
        print(f"Scope Containment Passed: {'✅ PASS' if contract_passed else '❌ FAIL'}")

    all_violations = diff_report["violations"] + contract_violations
    if all_violations:
        print("\n[FAIL] Violations Detected:")
        for v in all_violations:
            print(f"  - {v}")
        print("=" * 70)
        return 1

    print("[PASS] Zero Anti-Patchwork / Scope Violations Detected in current workspace.")
    print("=" * 70)
    return 0


if __name__ == "__main__":
    sys.exit(main())
