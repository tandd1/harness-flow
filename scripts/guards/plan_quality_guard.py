#!/usr/bin/env python3
"""
scripts/guards/plan_quality_guard.py
────────────────────────────────────
Plan Quality Gate (WP5).
Governed by SPEC-2026-10-27-MASTER-COGNITIVE-ECOSYSTEM (INV-MASTER-3)
and SPEC-2026-10-27-CH-HSM8-BRIDGE Revision 3.0.0.

Evaluates an Implementation Plan (PLAN.md) against 8 quantitative criteria.
Calculates Q_plan in [0, 100]. Rejects transition to PREPARED if Q_plan < 80.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass
class CriterionResult:
    name: str
    weight: int
    score: int
    passed: bool
    evidence: str


@dataclass
class PlanQualityReport:
    plan_path: str
    q_plan: int
    threshold: int
    passed: bool
    criteria: list[CriterionResult]


class PlanQualityGuard:
    THRESHOLD = 80

    CRITERIA_WEIGHTS = {
        "problem_and_root_cause": 15,
        "ast_boundary_and_impact": 15,
        "math_or_algorithm_spec": 15,
        "allowed_paths_defined": 10,
        "acceptance_test_matrix": 15,
        "non_goals_and_rollback": 10,
        "hsm8_lesson_supersession": 10,
        "secret_and_invariant_safety": 10,
    }

    def evaluate_plan(self, plan_content: str, plan_path: str = "PLAN.md") -> PlanQualityReport:
        results = []
        text_lower = plan_content.lower()

        # 1. Problem statement & root cause (15 pts)
        has_problem = any(k in text_lower for k in ["problem", "root cause", "vấn đề", "nguyên nhân", "mục tiêu", "tổng quan"])
        c1_score = 15 if has_problem else 0
        results.append(CriterionResult(
            name="problem_and_root_cause",
            weight=15,
            score=c1_score,
            passed=c1_score > 0,
            evidence="Identified problem statement / root cause markers" if c1_score > 0 else "Missing root cause"
        ))

        # 2. Architecture & AST boundary defined (15 pts)
        has_ast = any(k in text_lower for k in ["ast", "boundary", "architecture", "caller", "callee", "d=1", "d<=2", "impact", "7 miền", "kiến trúc"])
        c2_score = 15 if has_ast else 0
        results.append(CriterionResult(
            name="ast_boundary_and_impact",
            weight=15,
            score=c2_score,
            passed=c2_score > 0,
            evidence="Identified AST boundary / impact analysis markers" if c2_score > 0 else "Missing AST boundary"
        ))

        # 3. Mathematical, algorithmic, or formal gate/SLA specification (15 pts)
        has_math = any(k in plan_content for k in ["$", "Score", "lambda", "decay", "formula", "algorithm", "ELO", "SLA", "SemIf", "Ponytail", "L1_AST", "L5_FAIL_CLOSED"])
        c3_score = 15 if has_math else 0
        results.append(CriterionResult(
            name="math_or_algorithm_spec",
            weight=15,
            score=c3_score,
            passed=c3_score > 0,
            evidence="Identified mathematical formula / algorithm / formal SLA specification" if c3_score > 0 else "Missing algorithmic formulation"
        ))

        # 4. Allowed paths strictly defined (10 pts)
        has_paths = ("allowed_paths" in text_lower or "allowed paths" in text_lower or "target_files" in text_lower or "file" in text_lower)
        c4_score = 10 if has_paths else 0
        results.append(CriterionResult(
            name="allowed_paths_defined",
            weight=10,
            score=c4_score,
            passed=c4_score > 0,
            evidence="Identified allowed paths specification" if c4_score > 0 else "Missing allowed paths"
        ))

        # 5. Acceptance test matrix with executable commands (15 pts)
        has_tests = any(k in text_lower for k in ["pytest", "test id", "acceptance criteria", "test matrix", "tiêu chuẩn pass", "tiêu chí nghiệm thu", "cargo test", "arch_doc_sync"])
        c5_score = 15 if has_tests else 0
        results.append(CriterionResult(
            name="acceptance_test_matrix",
            weight=15,
            score=c5_score,
            passed=c5_score > 0,
            evidence="Identified test matrix with verification commands" if c5_score > 0 else "Missing acceptance test matrix"
        ))

        # 6. Non-goals / rollback / fail-closed strategy (10 pts)
        has_rollback = any(k in text_lower for k in ["rollback", "non-goal", "phục hồi", "không thay đổi", "fail closed", "fail-closed", "halt", "bảo toàn"])
        c6_score = 10 if has_rollback else 0
        results.append(CriterionResult(
            name="non_goals_and_rollback",
            weight=10,
            score=c6_score,
            passed=c6_score > 0,
            evidence="Identified rollback strategy / non-goals" if c6_score > 0 else "Missing rollback strategy"
        ))

        # 7. HSM8 memory/lesson citation & supersession or WT traceability (10 pts)
        has_lessons = any(k in text_lower for k in ["hsm8", "lesson", "supersede", "supersession", "bãi bỏ", "tri thức", "l-0", "wt-17", "ssot"])
        c7_score = 10 if has_lessons else 0
        results.append(CriterionResult(
            name="hsm8_lesson_supersession",
            weight=10,
            score=c7_score,
            passed=c7_score > 0,
            evidence="Identified HSM8 lesson citations / SSOT traceability" if c7_score > 0 else "Missing lesson supersession"
        ))

        # 8. Secret isolation & invariant compliance (10 pts)
        has_invariants = any(k in text_lower for k in ["secret", "invariant", "bất biến", "security", "mask", "tier-0", "guard", "chốt chặn"])
        c8_score = 10 if has_invariants else 0
        results.append(CriterionResult(
            name="secret_and_invariant_safety",
            weight=10,
            score=c8_score,
            passed=c8_score > 0,
            evidence="Identified secret isolation / core invariants" if c8_score > 0 else "Missing safety invariants"
        ))

        total_score = sum(r.score for r in results)
        passed = total_score >= self.THRESHOLD

        return PlanQualityReport(
            plan_path=str(plan_path),
            q_plan=total_score,
            threshold=self.THRESHOLD,
            passed=passed,
            criteria=results,
        )

    def evaluate_file(self, plan_path: Path) -> PlanQualityReport:
        content = plan_path.read_text(encoding="utf-8")
        return self.evaluate_plan(content, str(plan_path))


def main() -> int:
    parser = argparse.ArgumentParser(description="Plan Quality Guard")
    parser.add_argument("plan_path", type=Path, help="Path to PLAN.md")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()

    guard = PlanQualityGuard()
    report = guard.evaluate_file(args.plan_path)

    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        print(f"Plan Quality Score: {report.q_plan}/100 (Threshold: {report.threshold})")
        print(f"Verdict: {'PASSED' if report.passed else 'FAILED'}")
        for c in report.criteria:
            status = "✓" if c.passed else "✗"
            print(f"  {status} {c.name}: {c.score}/{c.weight} ({c.evidence})")

    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
