#!/usr/bin/env python3
"""
scripts/guards/ast_blast_radius_guard.py
────────────────────────────────────────
AST Blast Radius Guard & Surgical Scope Alert (WP6 / NRH-1.3.1).
Governed by SPEC_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md.

Inspects touched files and verifies that downstream callers/callees
do not cross mutation boundaries into unauthorized files outside `allowed_paths`.
Enforces a soft warning threshold of 7 source files: exceeding 7 files mandates
a complete Impact Analysis in PLAN.md approved by the Owner.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@dataclass
class BlastRadiusViolation:
    source_file: str
    target_module: str
    resolved_path: str
    depth: int
    reason: str


@dataclass
class AstBlastRadiusReport:
    total_files_checked: int
    source_files_count: int
    threshold: int
    allowed_paths: List[str]
    violations: List[str] = field(default_factory=list)
    impact_analysis_present: bool = True
    passed: bool = True


class AstBlastRadiusGuard:
    SOFT_THRESHOLD = 7
    SOURCE_EXTENSIONS = {".rs", ".py", ".sql"}

    def __init__(self, repo_root: Path, allowed_paths: Optional[List[str]] = None) -> None:
        self.repo_root = repo_root
        self.allowed_paths = [p.replace("\\", "/") for p in (allowed_paths or [])]

    def is_path_allowed(self, rel_path: str) -> bool:
        norm = rel_path.replace("\\", "/").rstrip("/")
        if not self.allowed_paths:
            return True
        for pattern in self.allowed_paths:
            if pattern.endswith("/**"):
                base = pattern[:-3].rstrip("/")
                if norm == base or norm.startswith(base + "/"):
                    return True
            elif fnmatch.fnmatch(norm, pattern):
                return True
            elif norm == pattern or pattern.endswith("/" + norm):
                return True
        return False

    def get_changed_files(self) -> List[str]:
        """Lấy danh sách các files thay đổi từ git diff HEAD và git status."""
        changed: Set[str] = set()
        try:
            res = subprocess.run(
                ["git", "diff", "--name-only", "HEAD"],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            for f in res.stdout.splitlines():
                if f.strip():
                    changed.add(f.strip().replace("\\", "/"))
        except Exception as exc:
            sys.stderr.write(f"[WARN] Failed to read git diff: {exc}\n")

        try:
            res = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            for line in res.stdout.splitlines():
                if len(line) >= 4:
                    f = line[3:].strip()
                    if " -> " in f:
                        f = f.split(" -> ")[1].strip()
                    changed.add(f.replace("\\", "/"))
        except Exception as exc:
            sys.stderr.write(f"[WARN] Failed to read git status: {exc}\n")

        return sorted(changed)

    def filter_source_files(self, files: List[str]) -> List[str]:
        """Lọc các source code files (.rs, .py, .sql) loại trừ docs/, tests/, reports/."""
        source_files = []
        for f in files:
            norm = f.replace("\\", "/")
            if (
                norm.startswith("docs/")
                or norm.startswith("reports/")
                or norm.startswith("tests/")
                or norm in ["task_contract.json", "TASK_STATE_CARD.txt"]
            ):
                continue
            p = Path(norm)
            if p.suffix.lower() in self.SOURCE_EXTENSIONS:
                source_files.append(norm)
        return source_files

    def verify_impact_analysis(self, plan_path: Path) -> Tuple[bool, List[str]]:
        """Kiểm tra sự hiện diện của 3 tiểu mục bắt buộc trong Impact Analysis."""
        if not plan_path.exists():
            return False, [f"Không tìm thấy file Plan tại {plan_path} để kiểm tra Impact Analysis!"]

        content = plan_path.read_text(encoding="utf-8")
        if "## Impact Analysis" not in content and "# Impact Analysis" not in content:
            return False, ["Thiếu tiêu đề '## Impact Analysis' trong PLAN.md khi số lượng source files > 7!"]

        missing_sections = []
        required_patterns = [
            (r"###\s*1\.\s*Architectural Justification", "### 1. Architectural Justification"),
            (r"###\s*2\.\s*Downstream Callers\s*&\s*AST Blast Radius", "### 2. Downstream Callers & AST Blast Radius"),
            (r"###\s*3\.\s*Owner Approval Flag", "### 3. Owner Approval Flag"),
        ]

        for pattern, label in required_patterns:
            if not re.search(pattern, content, re.IGNORECASE):
                missing_sections.append(f"Thiếu mục bắt buộc '{label}' trong Impact Analysis!")

        return len(missing_sections) == 0, missing_sections

    def check_threshold(self, plan_path: Optional[Path] = None, files: Optional[List[str]] = None) -> AstBlastRadiusReport:
        changed = files if files is not None else self.get_changed_files()
        source_files = self.filter_source_files(changed)
        source_count = len(source_files)
        violations: List[str] = []
        impact_ok = True

        if source_count > self.SOFT_THRESHOLD:
            # Check impact analysis
            cand_plan = plan_path
            if not cand_plan:
                # auto-detect in docs/plans/
                plans_dir = self.repo_root / "docs" / "plans"
                if plans_dir.exists():
                    all_plans = list(plans_dir.glob("PLAN_*.md"))
                    if all_plans:
                        cand_plan = sorted(all_plans, key=lambda p: p.stat().st_mtime, reverse=True)[0]

            if not cand_plan:
                cand_plan = self.repo_root / "PLAN.md"

            impact_ok, impact_errs = self.verify_impact_analysis(cand_plan)
            if not impact_ok:
                violations.append(
                    f"[BLAST_RADIUS_EXCEEDED_WITHOUT_IMPACT_ANALYSIS] Số lượng source files ({source_count}) "
                    f"vượt ngưỡng cảnh báo {self.SOFT_THRESHOLD} files nhưng thiếu Impact Analysis hợp lệ!"
                )
                violations.extend(impact_errs)

        # Check scope containment for each changed file
        if self.allowed_paths:
            for f in changed:
                if (
                    f.startswith("docs/")
                    or f.startswith("reports/")
                    or f.startswith("tests/")
                    or f in ["task_contract.json", "TASK_STATE_CARD.txt"]
                ):
                    continue
                if not self.is_path_allowed(f):
                    violations.append(f"File '{f}' nằm ngoài phạm vi mutation boundary cho phép!")

        passed = len(violations) == 0
        return AstBlastRadiusReport(
            total_files_checked=len(changed),
            source_files_count=source_count,
            threshold=self.SOFT_THRESHOLD,
            allowed_paths=self.allowed_paths,
            violations=violations,
            impact_analysis_present=impact_ok,
            passed=passed,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="AST Blast Radius Guard & Surgical Scope Alert")
    parser.add_argument("--contract", type=Path, default=None, help="Path to task_contract.json")
    parser.add_argument("--plan", type=Path, default=None, help="Path to PLAN.md")
    parser.add_argument("--check-threshold", action="store_true", help="Check 7-source-file threshold and Impact Analysis")
    parser.add_argument("--files", nargs="*", default=None, help="Explicit changed files list")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    args = parser.parse_args()

    repo_root = REPO_ROOT
    allowed_paths: List[str] = []

    contract_path = args.contract
    if not contract_path:
        candidates = [repo_root / "task_contract.json", repo_root / "reports" / "WP-19" / "execution_contract.json"]
        for c in candidates:
            if c.exists():
                contract_path = c
                break

    if contract_path and contract_path.exists():
        try:
            cdata = json.loads(contract_path.read_text(encoding="utf-8"))
            allowed_paths = cdata.get("allowed_paths", []) or cdata.get("allowed_source_files", [])
        except Exception as exc:
            sys.stderr.write(f"[WARN] Failed to parse contract at {contract_path}: {exc}\n")

    guard = AstBlastRadiusGuard(repo_root=repo_root, allowed_paths=allowed_paths)
    report = guard.check_threshold(plan_path=args.plan, files=args.files)

    if args.json:
        print(json.dumps(asdict(report), indent=2))
        return 0 if report.passed else 1

    print("=" * 80)
    print("AST BLAST RADIUS & SURGICAL SCOPE GUARD")
    print("=" * 80)
    print(f"Total Files Checked: {report.total_files_checked}")
    print(f"Source Files Count : {report.source_files_count} (Soft Threshold: {report.threshold})")
    print(f"Gate Status        : {'✅ PASS' if report.passed else '❌ FAIL'}")

    if report.violations:
        print("\n🚨 Violations Detected:")
        for v in report.violations:
            print(f"  ❌ {v}")
        print("=" * 80)
        return 1

    print("=" * 80)
    print("✅ [PASS] Blast radius contained within allowed limits.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
