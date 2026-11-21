#!/usr/bin/env python3
"""
scripts/guards/plan_quality_guard.py
────────────────────────────────────
Plan Quality & Acceptance Criteria Verifiable Gate (NRH-1.3.1).
Governed by SPEC_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md.

Completely eliminates keyword counting and subjective heuristic scoring.
Enforces an unbreakable fail-closed linkage:
  AC -> Target File -> Verification Method -> Executable Command -> Physical Evidence Path.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class ParsedAcceptanceCriteria:
    ac_id: str
    description: str
    target_file: str
    verification_method: str
    command: str
    evidence_path: str


@dataclass
class PlanQualityReport:
    plan_path: str
    passed: bool
    total_acs: int
    acceptance_criteria: List[ParsedAcceptanceCriteria] = field(default_factory=list)
    violations: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


class PlanQualityGuard:
    FORBIDDEN_COMMAND_PATTERNS = ["manual", "todo", "n/a", "later", "verify later", "none"]
    VALID_COMMAND_PREFIXES = [
        "cargo test",
        "cargo run",
        "cargo clippy",
        "python",
        "pytest",
        "docker exec",
        "curl",
        "arch_doc_sync",
        "Get-Content",
        "psql",
        "nautilus-rust-harness",
        "harness-cli",
        ".\\harness.cmd",
        "./harness.cmd",
    ]

    def extract_frontmatter_target_files(self, content: str) -> List[str]:
        """Extracts target_files from YAML frontmatter if present."""
        target_files = []
        if content.startswith("---"):
            parts = content.split("---", 2)
            if len(parts) >= 3:
                frontmatter = parts[1]
                in_target_files = False
                for line in frontmatter.splitlines():
                    trimmed = line.strip()
                    if trimmed.startswith("target_files:"):
                        in_target_files = True
                        continue
                    if in_target_files:
                        if trimmed.startswith("-"):
                            tf = trimmed.lstrip("-").strip().strip('"').strip("'")
                            target_files.append(tf.replace("\\", "/"))
                        elif trimmed and not trimmed.startswith("#"):
                            break
        return target_files

    def parse_markdown_ac_table(self, content: str) -> List[ParsedAcceptanceCriteria]:
        """Bóc tách từng dòng trong bảng Markdown AC Matrix hỗ trợ cả bảng 5 cột và 6 cột."""
        criteria: List[ParsedAcceptanceCriteria] = []
        in_ac_section = False

        for line in content.splitlines():
            trimmed = line.strip()
            if not trimmed:
                continue

            # Detect AC section headers
            if re.search(r"##\s*.*(Acceptance Criteria|Ma Tr\u1eadn Nghi\u1ec7m Thu|Traceability Matrix)", trimmed, re.IGNORECASE):
                in_ac_section = True
                continue
            elif in_ac_section and trimmed.startswith("## ") and not re.search(r"(Acceptance|Nghi\u1ec7m Thu|Matrix)", trimmed, re.IGNORECASE):
                in_ac_section = False
                continue

            if not in_ac_section:
                continue

            if not (trimmed.startswith("|") and trimmed.endswith("|")):
                continue

            # Extract cells
            cells = [c.strip().replace("`", "") for c in trimmed.strip("|").split("|")]
            if len(cells) < 4:
                continue

            # Skip header or divider rows
            col0 = cells[0].lower()
            if any(h in col0 for h in ["gói", "work package", "ac id", "ac-", "---", ":---"]):
                if "---" in col0 or ":---" in col0 or "gói" in col0 or "work package" in col0 or col0 == "ac id":
                    continue

            # Check if this row represents an AC
            row_text = " ".join(cells)
            ac_match = re.search(r"\b(AC[-_][a-zA-Z0-9_\-]+)\b", row_text, re.IGNORECASE) or re.search(r"\b(WP[-_]\d+)\b", cells[0], re.IGNORECASE)
            if not ac_match:
                continue

            clean_ac_id = ac_match.group(1).upper()

            if len(cells) == 5:
                # 5-column layout: | Work Package | Target Files | AC Description | Command | Evidence |
                target_file = cells[1].strip()
                desc = cells[2].strip()
                cmd = cells[3].strip()
                evidence = cells[4].strip()
                method = "automated_test"
            elif len(cells) >= 6:
                # 6-column layout: | AC ID | Description | Target File | Method | Command | Evidence |
                desc = cells[1].strip()
                target_file = cells[2].strip()
                method = cells[3].strip()
                cmd = cells[4].strip()
                evidence = cells[5].strip()
            else:
                continue

            criteria.append(
                ParsedAcceptanceCriteria(
                    ac_id=clean_ac_id,
                    description=desc,
                    target_file=target_file,
                    verification_method=method,
                    command=cmd,
                    evidence_path=evidence,
                )
            )

        return criteria

    def is_path_contained(self, target_path: str, allowed_paths: List[str]) -> bool:
        """Kiểm tra target_path có nằm trong allowed_paths không."""
        norm_target = target_path.replace("\\", "/").strip()
        # Normalization for relative doc paths (e.g. living-architecture-doct.md -> .agents/rules/...)
        for allowed in allowed_paths:
            norm_allowed = allowed.replace("\\", "/").strip()
            if norm_allowed.endswith("/**"):
                base = norm_allowed[:-3]
                if norm_target == base or norm_target.startswith(base + "/"):
                    return True
            elif fnmatch.fnmatch(norm_target, norm_allowed):
                return True
            elif norm_target == norm_allowed or norm_allowed.endswith("/" + norm_target):
                return True
        return False

    def evaluate_plan(
        self,
        plan_content: str,
        plan_path: str = "PLAN.md",
        allowed_paths: Optional[List[str]] = None,
    ) -> PlanQualityReport:
        acs = self.parse_markdown_ac_table(plan_content)
        violations: List[str] = []

        frontmatter_targets = self.extract_frontmatter_target_files(plan_content)
        effective_allowed = list(allowed_paths) if allowed_paths else frontmatter_targets

        # Rule 1: Zero Empty ACs
        if not acs:
            violations.append(f"Không tìm thấy bảng Acceptance Criteria Matrix hợp lệ trong {plan_path}!")

        for ac in acs:
            # Rule 2: Executable Command Check
            cmd_lower = ac.command.lower()
            if any(forbidden == cmd_lower or forbidden in cmd_lower for forbidden in self.FORBIDDEN_COMMAND_PATTERNS):
                violations.append(f"[{ac.ac_id}] Lệnh kiểm chứng chứa từ cấm ('{ac.command}') - Không thể kiểm chứng tự động!")
            
            has_valid_prefix = any(cmd_lower.startswith(prefix.lower()) for prefix in self.VALID_COMMAND_PREFIXES)
            if not has_valid_prefix:
                violations.append(f"[{ac.ac_id}] Lệnh kiểm chứng ('{ac.command}') không bắt đầu bằng công cụ thực thi hợp lệ!")

            # Rule 3: Evidence File Specified
            if not ac.evidence_path.replace("\\", "/").startswith("reports/"):
                violations.append(f"[{ac.ac_id}] File bằng chứng ('{ac.evidence_path}') bắt buộc phải lưu trong thư mục `reports/`!")

            # Rule 4: Allowed Paths Containment
            if effective_allowed:
                targets = [t.strip() for t in ac.target_file.split(",") if t.strip()]
                for tgt in targets:
                    if not self.is_path_contained(tgt, effective_allowed):
                        violations.append(f"[{ac.ac_id}] File đích ('{tgt}') không nằm trong target_files/allowed_paths!")

        passed = len(violations) == 0
        return PlanQualityReport(
            plan_path=str(plan_path),
            passed=passed,
            total_acs=len(acs),
            acceptance_criteria=acs,
            violations=violations,
            metadata={
                "frontmatter_target_files": frontmatter_targets,
                "effective_allowed_paths": effective_allowed,
            },
        )

    def evaluate_file(self, plan_path: Path, allowed_paths: Optional[List[str]] = None) -> PlanQualityReport:
        content = plan_path.read_text(encoding="utf-8")
        return self.evaluate_plan(content, str(plan_path), allowed_paths)


def main() -> int:
    parser = argparse.ArgumentParser(description="Plan Quality Guard (AC-Verify Linkage)")
    parser.add_argument("plan_path", type=Path, help="Path to PLAN.md")
    parser.add_argument("--allowed-paths", nargs="*", default=None, help="Explicit allowed paths list")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()

    guard = PlanQualityGuard()
    report = guard.evaluate_file(args.plan_path, args.allowed_paths)

    if args.json:
        print(json.dumps(asdict(report), indent=2))
        return 0 if report.passed else 1

    print("=" * 80)
    print("HARNESS OS PLAN QUALITY GUARD (AC-VERIFY LINKAGE GATE)")
    print("=" * 80)
    print(f"Plan Path   : {report.plan_path}")
    print(f"Total ACs   : {report.total_acs}")
    print(f"Gate Status : {'✅ APPROVED' if report.passed else '🚨 REJECTED'}")
    print("-" * 80)

    if report.acceptance_criteria:
        print("Detected Acceptance Criteria:")
        for ac in report.acceptance_criteria:
            print(f"  • {ac.ac_id:<8} | Target: {ac.target_file:<35} | Evidence: {ac.evidence_path}")
            print(f"    Command: {ac.command}")

    if report.violations:
        print("\n🚨 Violations Detected (Fail-Closed):")
        for v in report.violations:
            print(f"  ❌ {v}")
        print("=" * 80)
        return 1

    print("=" * 80)
    print(f"✅ [PLAN APPROVED] Phát hiện {report.total_acs} Acceptance Criteria liên kết hoàn hảo với lệnh thực thi và bằng chứng vật lý.")
    print("=" * 80)
    return 0


if __name__ == "__main__":
    sys.exit(main())
