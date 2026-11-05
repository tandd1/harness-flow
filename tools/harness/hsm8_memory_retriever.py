#!/usr/bin/env python3
"""
tools/harness/hsm8_memory_retriever.py
──────────────────────────────────────
JIT Distilled Memory Retriever for HSM8 Cognitive Learning Loop.

Retrieves strictly the Top-K (default 3) active lessons relevant to specified
file paths or components, formatted as a concise Markdown block (<= 150 tokens)
to avoid context bloat and agent hallucinations.

Usage:
    python tools/harness/hsm8_memory_retriever.py --files src/v7_refactored/indicators/orderflow.py
    python tools/harness/hsm8_memory_retriever.py --components indicator websocket --limit 3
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

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_HARNESS_SRC = _REPO_ROOT / "harness" / "src"
if _HARNESS_SRC.is_dir() and str(_HARNESS_SRC) not in sys.path:
    sys.path.insert(0, str(_HARNESS_SRC))

try:
    from dotenv import load_dotenv
    load_dotenv(_REPO_ROOT / ".env")
except ImportError:
    pass

# Dependency fallback
try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    psycopg2 = None

logging.basicConfig(level=logging.WARNING, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("hsm8.retriever")


def get_db_connection():
    """Establish connection to PostgreSQL using canonical Harness SSOT."""
    if not psycopg2:
        return None
    try:
        from tools.harness.search_knowledge import get_connection
        return get_connection()
    except Exception as exc:
        log.debug("search_knowledge.get_connection failed: %s", exc)

    # Fallback to direct environment variables
    try:
        harness_url = os.getenv("HARNESS_RUNTIME_DB_URL") or os.getenv("HARNESS_DB_URL")
        if harness_url:
            return psycopg2.connect(harness_url)
        return psycopg2.connect(
            host=os.getenv("POSTGRES_HOST", "localhost"),
            port=int(os.getenv("POSTGRES_PORT", "5432")),
            dbname=os.getenv("HARNESS_DB_NAME", "os_services_v2_clean"),
            user=os.getenv("POSTGRES_USER", "nautilus_user"),
            password=os.getenv("POSTGRES_PASSWORD", ""),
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
        # Add filename stem and parent directory names
        keywords.add(path.stem.lower())
        for part in path.parts:
            part_lower = part.lower()
            if part_lower not in ("src", "tests", "tools", "docs", "scripts", "harness", "py", "md"):
                keywords.add(part_lower)
    return [k for k in keywords if len(k) > 2]


def retrieve_top_lessons(
    files: Optional[List[str]] = None,
    components: Optional[List[str]] = None,
    limit: int = 3,
) -> List[Dict[str, Any]]:
    """Query PostgreSQL harness.lessons_learned for top applicable lessons."""
    conn = get_db_connection()
    if not conn:
        return []

    search_terms = set()
    if files:
        search_terms.update(extract_keywords_from_files(files))
    if components:
        for c in components:
            search_terms.add(c.lower())

    results: List[Dict[str, Any]] = []
    try:
        with conn:
            with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
                # Query strictly VALID & ACTIVE lessons
                if search_terms:
                    # Construct search conditions
                    likes = ["title ILIKE %s OR category ILIKE %s OR subcategory ILIKE %s OR guidance ILIKE %s" for _ in search_terms]
                    where_clause = " OR ".join(likes)
                    sql = f"""
                    SELECT lesson_id, title, category, subcategory, severity, 
                           COALESCE(NULLIF(guidance, title), NULLIF(problem, title), NULLIF(decision, title), guidance, title) AS advice,
                           COALESCE(elo_rating, 0.75) AS elo,
                           COALESCE(confidence_score, 0.75) AS conf
                    FROM harness.lessons_learned
                    WHERE status = 'ACTIVE' 
                      AND (validity_state IS NULL OR validity_state = 'VALID')
                      AND ({where_clause})
                    ORDER BY elo DESC, conf DESC, created_at DESC
                    LIMIT %s;
                    """
                    params: List[Any] = []
                    for t in search_terms:
                        p = f"%{t}%"
                        params.extend([p, p, p, p])
                    params.append(limit)
                    cur.execute(sql, tuple(params))
                    rows = cur.fetchall()
                    for r in rows:
                        results.append(dict(r))

                # If insufficient results from specific keywords, backfill with top system rules
                if len(results) < limit:
                    needed = limit - len(results)
                    existing_ids = tuple(r["lesson_id"] for r in results) if results else ("__none__",)
                    sql_top = """
                    SELECT lesson_id, title, category, subcategory, severity,
                           COALESCE(NULLIF(guidance, title), NULLIF(problem, title), NULLIF(decision, title), guidance, title) AS advice,
                           COALESCE(elo_rating, 0.75) AS elo,
                           COALESCE(confidence_score, 0.75) AS conf
                    FROM harness.lessons_learned
                    WHERE status = 'ACTIVE' 
                      AND (validity_state IS NULL OR validity_state = 'VALID')
                      AND lesson_id NOT IN %s
                    ORDER BY elo DESC, conf DESC, created_at DESC
                    LIMIT %s;
                    """
                    cur.execute(sql_top, (existing_ids, needed))
                    for r in cur.fetchall():
                        results.append(dict(r))

    except Exception as exc:
        log.warning("Failed executing lesson query: %s", exc)
    finally:
        try:
            conn.close()
        except Exception:
            pass

    return results[:limit]


def format_markdown(lessons: List[Dict[str, Any]]) -> str:
    """Format lessons into high-density Markdown card (<= 150 tokens)."""
    if not lessons:
        return (
            "> [!NOTE]\n"
            "> **HSM8 Cognitive Memory Guard**: No active historical friction/lesson constraints identified for current scope.\n"
        )

    lines = [
        "> [!IMPORTANT]",
        f"> **HSM8 Cognitive Memory Guard (Top {len(lessons)} Applicable Lessons):**",
    ]
    for idx, lesson in enumerate(lessons, 1):
        lid = lesson.get("lesson_id", "")
        title = lesson.get("title", "Lesson")
        advice = lesson.get("advice", "").strip()
        # Clean advice to single sentence if too long
        if len(advice) > 120:
            advice = advice[:117] + "..."
        lines.append(f"> {idx}. **{title}** (`{lid}`): {advice}")

    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="JIT Distilled Memory Retriever for HSM8")
    parser.add_argument("--files", nargs="*", default=[], help="File paths under modification")
    parser.add_argument("--components", nargs="*", default=[], help="Target component or category names")
    parser.add_argument("--limit", type=int, default=3, help="Maximum number of lessons to return (default 3)")
    parser.add_argument("--format", choices=["markdown", "json", "raw"], default="markdown", help="Output format")

    args = parser.parse_args()
    lessons = retrieve_top_lessons(files=args.files, components=args.components, limit=args.limit)

    if args.format == "json":
        print(json.dumps(lessons, indent=2, default=str))
    elif args.format == "raw":
        for lesson in lessons:
            print(f"[{lesson['lesson_id']}] {lesson['title']}: {lesson.get('advice')}")
    else:
        print(format_markdown(lessons))


if __name__ == "__main__":
    main()
