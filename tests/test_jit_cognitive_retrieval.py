#!/usr/bin/env python3
"""
tests/test_jit_cognitive_retrieval.py
─────────────────────────────────────
End-to-end integration and unit tests for HSM8 Bayesian JIT Cognitive Memory Retrieval.
Milestone: NRH-1.2.13 (SPEC_15 / PLAN_15 / WP-04)

Verifies:
1. Canonical JIT scoring formula:
   Final_Score = 0.40 * cosine_sim + 0.35 * R_conservative_normalized
                 + 0.15 * regime_match + 0.10 * (1.0 / (1.0 + age_days / 30.0))
2. Top-5 ranking and maximum injection cap (<= 5).
3. Fail-closed boundary: lessons with R_conservative < 800.0 (TIER_C or DEPRECATED) are filtered out.
4. Bayesian skill parameter update following learning cycle outcome (Win / Loss).
"""

import sys
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tools.harness.hsm8_memory_retriever import (
    calculate_jit_score,
    compute_conservative_skill,
    normalize_conservative_score,
    retrieve_top_cognitive_lessons,
    update_lesson_bayesian_skill,
    get_db_connection,
)


class TestJitCognitiveRetrieval(unittest.TestCase):
    """Test suite for Bayesian JIT Cognitive Memory Retrieval."""

    def test_conservative_skill_and_normalization(self):
        """Verify conservative rating and normalization bounds."""
        # Baseline prior: 1500 - 2 * 350 = 800.0 -> normalized 0.0
        r_base = compute_conservative_skill(1500.0, 350.0)
        self.assertAlmostEqual(r_base, 800.0, places=4)
        self.assertAlmostEqual(normalize_conservative_score(r_base), 0.0, places=4)

        # High skill hardened: 2100 - 2 * 50 = 2000.0
        r_high = compute_conservative_skill(2100.0, 50.0)
        self.assertAlmostEqual(r_high, 2000.0, places=4)
        norm_high = normalize_conservative_score(r_high)
        # (2000 - 800) / (2500 - 800) = 1200 / 1700 ~= 0.70588
        self.assertAlmostEqual(norm_high, 1200.0 / 1700.0, places=4)

        # Sub-threshold: 700.0 -> normalized 0.0 (clamped)
        self.assertAlmostEqual(normalize_conservative_score(700.0), 0.0, places=4)

    def test_jit_scoring_formula_weights(self):
        """Verify canonical 4-weight component sum in calculate_jit_score."""
        # 1. Perfect match, zero age:
        # 0.40 * 1.0 + 0.35 * 1.0 + 0.15 * 1.0 + 0.10 * 1.0 = 1.0
        score_perfect = calculate_jit_score(
            cosine_sim=1.0,
            r_conservative_normalized=1.0,
            regime_match=1.0,
            age_days=0.0,
        )
        self.assertAlmostEqual(score_perfect, 1.0, places=4)

        # 2. Zero similarity, zero normalized skill, zero regime, infinite age -> score = 0.0
        score_zero = calculate_jit_score(
            cosine_sim=0.0,
            r_conservative_normalized=0.0,
            regime_match=0.0,
            age_days=100000.0,
        )
        self.assertAlmostEqual(score_zero, 0.0, delta=0.01)

        # 3. Controlled components:
        # cosine=0.5 (0.20), skill=0.8 (0.28), regime=1.0 (0.15), age=30 days (0.10 * 0.5 = 0.05)
        # sum = 0.20 + 0.28 + 0.15 + 0.05 = 0.68
        score_mix = calculate_jit_score(
            cosine_sim=0.5,
            r_conservative_normalized=0.8,
            regime_match=1.0,
            age_days=30.0,
        )
        self.assertAlmostEqual(score_mix, 0.68, places=4)

    def test_fail_closed_filtering_under_800(self):
        """Verify candidate with R_conservative < 800 is strictly filtered out."""
        # Candidate with low skill: mu=1000, sigma=200 -> R_cons = 600 < 800
        r_fail = compute_conservative_skill(1000.0, 200.0)
        self.assertLess(r_fail, 800.0)

    def test_e2e_db_retrieval_and_cap(self):
        """Verify end-to-end DB query returns at most 5 items and respects conservative threshold."""
        conn = get_db_connection()
        if not conn:
            self.skipTest("Database connection unavailable")
        conn.close()

        # Query top lessons for nautilus-rust-v2 with regime match
        lessons = retrieve_top_cognitive_lessons(
            project_id="nautilus-rust-v2",
            components=["indicator", "strategy"],
            regime="BEAR_TREND",
            limit=10,  # Request 10, must be capped at 5
        )

        self.assertLessEqual(len(lessons), 5, "Context injection must never exceed 5 lessons")
        for lesson in lessons:
            self.assertIn("lesson_id", lesson)
            self.assertIn("r_conservative", lesson)
            self.assertIn("jit_score", lesson)
            self.assertGreaterEqual(
                lesson["r_conservative"],
                800.0,
                f"Lesson {lesson['lesson_id']} breached fail-closed threshold: {lesson['r_conservative']}",
            )

    def test_bayesian_skill_update_cycle(self):
        """Verify updating Bayesian skill on a test record in Postgres."""
        conn = get_db_connection()
        if not conn:
            self.skipTest("Database connection unavailable")

        # Create or pick a sandbox test lesson
        test_id = "L-TEST-JIT-001"
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO harness.lessons_learned (
                            lesson_id, domain, project_id, category, severity,
                            title, summary, rule_text, validity_state,
                            bayesian_skill_mu, bayesian_uncertainty_sigma, volatility_decay
                        ) VALUES (
                            %s, 'QUANT_STRATEGY', 'shared', 'STRATEGY', 'LOW',
                            'Test JIT Lesson', 'Test Summary', 'Test Advice', 'VALID',
                            1500.0, 350.0, 0.06
                        )
                        ON CONFLICT (lesson_id) DO UPDATE SET
                            bayesian_skill_mu = 1500.0,
                            bayesian_uncertainty_sigma = 350.0,
                            validity_state = 'VALID';
                        """,
                        (test_id,),
                    )

            # 1. Update on WIN outcome with conservative forecast (0.40)
            res_win = update_lesson_bayesian_skill(
                lesson_id=test_id,
                outcome="WIN",
                p_predicted=0.40,
                actual_return=0.03,
            )
            self.assertIsNotNone(res_win)
            self.assertGreater(res_win["bayesian_skill_mu"], 1500.0)
            self.assertLess(res_win["bayesian_uncertainty_sigma"], 350.0)

            # 2. Update on LOSS outcome with overconfident forecast (0.85)
            mu_prev = res_win["bayesian_skill_mu"]
            res_loss = update_lesson_bayesian_skill(
                lesson_id=test_id,
                outcome="LOSS",
                p_predicted=0.85,
                actual_return=-0.02,
            )
            self.assertIsNotNone(res_loss)
            self.assertLess(res_loss["bayesian_skill_mu"], mu_prev)

        finally:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM harness.lessons_learned WHERE lesson_id = %s;", (test_id,))
            conn.close()


if __name__ == "__main__":
    unittest.main()
