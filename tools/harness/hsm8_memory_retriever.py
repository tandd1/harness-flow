#!/usr/bin/env python3
"""
tools/harness/hsm8_memory_retriever.py
──────────────────────────────────────
JIT Distilled Memory Retriever for HSM8 Cognitive Learning Loop.
Milestone: NRH-1.2.13 (SPEC_14 / PLAN_14 / WP-01 & WP-04)

Retrieves strictly the Top-K (default 3) active lessons relevant to specified
project_id, file paths or components, formatted as a concise Markdown block (<= 150 tokens)
to avoid context bloat and agent hallucinations.

Usage:
    python tools/harness/hsm8_memory_retriever.py --project-id harness-flow --limit 3
    python tools/harness/hsm8_memory_retriever.py --project-id nautilus-rust-v2 --components indicator --limit 3
    python tools/harness/hsm8_memory_retriever.py --format json
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

logging.basicConfig(level=logging.WARNING, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("hsm8.retriever")

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_HARNESS_SRC = _REPO_ROOT / "harness" / "src"
if _HARNESS_SRC.is_dir() and str(_HARNESS_SRC) not in sys.path:
    sys.path.insert(0, str(_HARNESS_SRC))

try:
    from dotenv import load_dotenv
    load_dotenv(_REPO_ROOT / ".env")
except ImportError as _env_err:
    log.debug("dotenv module not present: %s", _env_err)

try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    psycopg2 = None


def auto_detect_project_id() -> str:
    """Auto-detect project ID based on current working directory."""
    cwd = Path.cwd().as_posix().lower()
    if "harness-flow" in cwd:
        return "harness-flow"
    if "nautilus-rust-v2" in cwd or "nautilus" in cwd:
        return "nautilus-rust-v2"
    return "nautilus-rust-v2"


def get_db_connection():
    """Establish connection to PostgreSQL 5442 (nautilus_trading_v2_clean)."""
    if not psycopg2:
        return None
    try:
        harness_url = os.getenv("HARNESS_RUNTIME_DB_URL") or os.getenv("HARNESS_DB_URL")
        if harness_url:
            return psycopg2.connect(harness_url)
        return psycopg2.connect(
            host=os.getenv("POSTGRES_HOST", "127.0.0.1"),
            port=int(os.getenv("POSTGRES_PORT", "5442")),
            dbname=os.getenv("POSTGRES_DB", "nautilus_trading_v2_clean"),
            user=os.getenv("POSTGRES_USER", "nautilus_user"),
            password=os.getenv("POSTGRES_PASSWORD", "c0361d009a2fdffba625312e825f304d"),
            connect_timeout=3,
        )
    except Exception as exc:
        log.warning("Direct postgres connection failed: %s", exc)
        return None


def extract_keywords_from_files(files: List[str]) -> List[str]:
    """Extract relevant keywords from file paths to query the memory store."""
    keywords = set()
    for f in files:
        path = Path(f.replace("\\", "/"))
        keywords.add(path.stem.lower())
        for part in path.parts:
            part_lower = part.lower()
            if part_lower not in ("src", "tests", "tools", "docs", "scripts", "harness", "py", "md", "crates"):
                keywords.add(part_lower)
    return [k for k in keywords if len(k) > 2]


def compute_conservative_skill(mu: float, sigma: float) -> float:
    """Computes conservative rating R_conservative = mu - 2.0 * sigma (95% LCB)."""
    if mu is None or sigma is None:
        return 800.0
    return float(mu) - 2.0 * float(sigma)


def normalize_conservative_score(r_cons: float) -> float:
    """Normalizes conservative rating into [0.0, 1.0] across baseline bounds [800.0, 2500.0]."""
    if r_cons is None:
        return 0.0
    val = (float(r_cons) - 800.0) / (2500.0 - 800.0)
    return max(0.0, min(1.0, val))


def calculate_jit_score(
    cosine_sim: float,
    r_conservative_normalized: float,
    regime_match: float,
    age_days: float,
) -> float:
    """Calculates canonical JIT retrieval score (SPEC_15 / WP-04):

    Final_Score = 0.40 * cosine_sim + 0.35 * R_conservative_normalized
                  + 0.15 * regime_match + 0.10 * (1.0 / (1.0 + age_days / 30.0))
    """
    recency = 1.0 / (1.0 + max(0.0, float(age_days)) / 30.0)
    return (
        0.40 * max(0.0, min(1.0, float(cosine_sim)))
        + 0.35 * max(0.0, min(1.0, float(r_conservative_normalized)))
        + 0.15 * max(0.0, min(1.0, float(regime_match)))
        + 0.10 * recency
    )


def retrieve_top_cognitive_lessons(
    project_id: Optional[str] = None,
    files: Optional[List[str]] = None,
    components: Optional[List[str]] = None,
    regime: Optional[str] = None,
    query_text: Optional[str] = None,
    query_embedding: Optional[List[float]] = None,
    limit: int = 5,
) -> List[Dict[str, Any]]:
    """Retrieves Top-K (max 5) lessons using Bayesian JIT Cognitive Memory Retrieval (WP-04).

    Fail-closed: Excludes any lesson with R_conservative < 800.0.
    """
    conn = get_db_connection()
    if not conn:
        return []

    target_project = project_id or auto_detect_project_id()
    effective_limit = min(max(1, limit), 5)

    search_terms = set()
    if files:
        search_terms.update(extract_keywords_from_files(files))
    if components:
        for c in components:
            search_terms.add(c.lower())
    if query_text:
        for w in query_text.lower().split():
            if len(w) > 2:
                search_terms.add(w)

    results: List[Dict[str, Any]] = []
    try:
        with conn:
            with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
                sql = """
                SELECT lesson_id, domain, project_id, category, severity, title, summary,
                       rule_text AS advice, effectiveness_score,
                       bayesian_skill_mu, bayesian_uncertainty_sigma, volatility_decay,
                       lesson_tier, created_at, updated_at
                FROM harness.lessons_learned
                WHERE validity_state = 'VALID'
                  AND (project_id = %s OR project_id = 'shared');
                """
                cur.execute(sql, (target_project,))
                candidates = cur.fetchall()

                import datetime

                now = datetime.datetime.now(datetime.timezone.utc)

                scored: List[tuple[float, Dict[str, Any]]] = []
                for row in candidates:
                    d = dict(row)
                    mu = d.get("bayesian_skill_mu") if d.get("bayesian_skill_mu") is not None else 1500.0
                    sigma = d.get("bayesian_uncertainty_sigma") if d.get("bayesian_uncertainty_sigma") is not None else 350.0
                    r_cons = compute_conservative_skill(mu, sigma)

                    # Fail-closed: Only lessons with R_conservative >= 800.0 (TIER_A or TIER_B)
                    if r_cons < 800.0:
                        continue

                    r_norm = normalize_conservative_score(r_cons)

                    # Text similarity proxy (Jaccard / term overlap)
                    lesson_text = f"{d.get('title', '')} {d.get('category', '')} {d.get('summary', '')} {d.get('advice', '')}".lower()
                    if search_terms:
                        hits = sum(1 for term in search_terms if term in lesson_text)
                        cosine_sim = min(1.0, hits / max(1, len(search_terms)))
                    else:
                        cosine_sim = 0.50

                    # Regime match
                    regime_match = 0.0
                    if regime:
                        reg_lower = regime.lower()
                        if reg_lower in (d.get("category") or "").lower() or reg_lower in lesson_text:
                            regime_match = 1.0

                    # Age in days
                    updated_ts = d.get("updated_at") or d.get("created_at") or now
                    if hasattr(updated_ts, "tzinfo") and updated_ts.tzinfo is None:
                        updated_ts = updated_ts.replace(tzinfo=datetime.timezone.utc)
                    age_days = (now - updated_ts).total_seconds() / 86400.0

                    score = calculate_jit_score(cosine_sim, r_norm, regime_match, age_days)
                    d["r_conservative"] = r_cons
                    d["jit_score"] = score
                    scored.append((score, d))

                # Sort descending by JIT score
                scored.sort(key=lambda x: x[0], reverse=True)
                results = [item[1] for item in scored[:effective_limit]]

    except Exception as exc:
        log.warning("Failed executing cognitive lesson query: %s", exc)
    finally:
        try:
            conn.close()
        except Exception as _close_err:
            log.debug("conn.close failed: %s", _close_err)

    return results


def update_lesson_bayesian_skill(
    lesson_id: str,
    outcome: str,
    p_predicted: float,
    actual_return: float,
    timestamp: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Updates Bayesian skill parameters (mu, sigma, tier) of a lesson in PostgreSQL (WP-04)."""
    conn = get_db_connection()
    if not conn:
        return None

    outcome_upper = outcome.upper()
    target_y = 1.0 if outcome_upper == "WIN" else (0.0 if outcome_upper == "LOSS" else 0.5)

    try:
        with conn:
            with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
                cur.execute(
                    """
                    SELECT lesson_id, bayesian_skill_mu, bayesian_uncertainty_sigma, volatility_decay
                    FROM harness.lessons_learned
                    WHERE lesson_id = %s;
                    """,
                    (lesson_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None

                mu = float(row.get("bayesian_skill_mu") or 1500.0)
                sigma = float(row.get("bayesian_uncertainty_sigma") or 350.0)

                # Conjugate Gaussian Bayesian update
                p_clamped = max(0.01, min(0.99, float(p_predicted)))
                prediction_error = target_y - p_clamped
                obs_noise_var = 100.0**2
                kalman_gain = (sigma**2) / (sigma**2 + obs_noise_var)

                return_scale = max(0.5, min(2.0, 1.0 + min(abs(float(actual_return)), 0.10) * 10.0))
                delta_mu = kalman_gain * prediction_error * 200.0 * return_scale
                new_mu = max(0.0, min(3000.0, mu + delta_mu))

                uncertainty_reduction = max(0.70, min(0.995, 1.0 - kalman_gain * 0.40))
                new_sigma = max(10.0, min(1000.0, sigma * uncertainty_reduction))

                r_cons = new_mu - 2.0 * new_sigma
                if r_cons >= 1800.0:
                    new_tier = "TIER_A_HARDENED"
                elif r_cons >= 800.0:
                    new_tier = "TIER_B_VERIFIED"
                elif r_cons >= 500.0:
                    new_tier = "TIER_C_CANDIDATE"
                else:
                    new_tier = "DEPRECATED"

                import datetime

                now = datetime.datetime.now(datetime.timezone.utc)
                cur.execute(
                    """
                    UPDATE harness.lessons_learned
                    SET bayesian_skill_mu = %s,
                        bayesian_uncertainty_sigma = %s,
                        lesson_tier = %s,
                        last_scored_at = %s,
                        updated_at = %s
                    WHERE lesson_id = %s
                    RETURNING lesson_id, bayesian_skill_mu, bayesian_uncertainty_sigma, lesson_tier;
                    """,
                    (new_mu, new_sigma, new_tier, now, now, lesson_id),
                )
                updated = cur.fetchone()
                return dict(updated) if updated else None

    except Exception as exc:
        log.warning("Failed updating bayesian skill for lesson %s: %s", lesson_id, exc)
        return None
    finally:
        try:
            conn.close()
        except Exception as _close_err:
            log.debug("conn.close failed: %s", _close_err)


def retrieve_top_lessons(
    project_id: Optional[str] = None,
    files: Optional[List[str]] = None,
    components: Optional[List[str]] = None,
    regime: Optional[str] = None,
    limit: int = 5,
) -> List[Dict[str, Any]]:
    """Query PostgreSQL harness.lessons_learned for top applicable lessons with Bayesian cognitive scoring."""
    return retrieve_top_cognitive_lessons(
        project_id=project_id,
        files=files,
        components=components,
        regime=regime,
        limit=limit,
    )


def format_markdown(lessons: List[Dict[str, Any]], project_id: str) -> str:
    """Format lessons into high-density Markdown card (<= 150 tokens)."""
    if not lessons:
        return (
            "> [!NOTE]\n"
            f"> **HSM8 Cognitive Memory Guard ({project_id})**: No active historical friction/lesson constraints identified for current scope.\n"
        )

    lines = [
        "> [!IMPORTANT]",
        f"> **HSM8 Cognitive Memory Guard [{project_id}] (Top {len(lessons)} Scoped Lessons):**",
    ]
    for idx, lesson in enumerate(lessons, 1):
        lid = lesson.get("lesson_id", "")
        title = lesson.get("title", "Lesson")
        advice = lesson.get("advice", "").strip()
        if len(advice) > 130:
            advice = advice[:127] + "..."
        lines.append(f"> {idx}. **{title}** (`{lid}`): {advice}")

    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="JIT Distilled Memory Retriever for HSM8")
    parser.add_argument("--project-id", choices=["harness-flow", "nautilus-rust-v2", "shared"], default=None, help="Target project scope")
    parser.add_argument("--files", nargs="*", default=[], help="File paths under modification")
    parser.add_argument("--components", nargs="*", default=[], help="Target component or category names")
    parser.add_argument("--limit", type=int, default=3, help="Maximum number of lessons to return (default 3)")
    parser.add_argument("--format", choices=["markdown", "json", "raw"], default="markdown", help="Output format")

    args = parser.parse_args()
    target_project = args.project_id or auto_detect_project_id()
    lessons = retrieve_top_lessons(project_id=target_project, files=args.files, components=args.components, limit=args.limit)

    if args.format == "json":
        print(json.dumps(lessons, indent=2, default=str))
    elif args.format == "raw":
        for lesson in lessons:
            print(f"[{lesson['lesson_id']}] ({lesson['project_id']}) {lesson['title']}: {lesson.get('advice')}")
    else:
        print(format_markdown(lessons, target_project))


if __name__ == "__main__":
    main()
