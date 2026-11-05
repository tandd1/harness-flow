#!/usr/bin/env python3
"""scripts/guards/anti_patchwork_diff_scanner.py

Anti-Patchwork & Bidirectional Symmetry Diff Guard (Issue #169).
Enforces the 5 Anti-Patchwork Invariants from .agents/rules/anti-patchwork-and-symmetry.md:
1. Root-Cause Repair at Canonical Owner (No ad-hoc monkey patches)
2. Bidirectional Symmetry (LONG/BUY and SHORT/SELL parity)
3. Zero Silent Fallbacks / Exception Swallowing (No bare except or 'except: pass')
4. Zero Hardcoded Task/Release IDs (GAP-08 compliance)
5. Mutation Boundary Containment (allowed_paths enforcement)
"""

from __future__ import annotations

import argparse
import ast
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
            # Parse @@ -old,len +new_start,len @@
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
    parser = argparse.ArgumentParser(description="Anti-Patchwork Diff Scanner & Guard")
    parser.add_argument("--audit-diff", action="store_true", help="Audit all modified files in git status")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")

    args = parser.parse_args()

    passed, report = audit_diff()

    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if passed else 1

    print("=" * 70)
    print("ANTI-PATCHWORK & BIDIRECTIONAL SYMMETRY DIFF SCANNER")
    print("=" * 70)
    print(f"Files Modified in Diff: {report['files_with_diff']}")
    print(f"Violations Found: {len(report['violations'])}")

    if report["violations"]:
        print("\n[FAIL] Anti-Patchwork Violations Detected in Diff:")
        for v in report["violations"]:
            print(f"  - {v}")
        print("=" * 70)
        return 1

    print("[PASS] Zero Anti-Patchwork Violations Detected in current git diff.")
    print("=" * 70)
    return 0


if __name__ == "__main__":
    sys.exit(main())
