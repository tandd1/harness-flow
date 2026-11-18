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


def retrieve_top_lessons(
    project_id: Optional[str] = None,
    files: Optional[List[str]] = None,
    components: Optional[List[str]] = None,
    limit: int = 3,
) -> List[Dict[str, Any]]:
    """Query PostgreSQL harness.lessons_learned for top applicable lessons."""
    conn = get_db_connection()
    if not conn:
        return []

    target_project = project_id or auto_detect_project_id()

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
                # 1. Query with specific keywords if provided
                if search_terms:
                    likes = ["(title ILIKE %s OR category ILIKE %s OR summary ILIKE %s OR rule_text ILIKE %s)" for _ in search_terms]
                    where_search = " OR ".join(likes)
                    sql = f"""
                    SELECT lesson_id, domain, project_id, category, severity, title, summary,
                           rule_text AS advice, effectiveness_score AS elo
                    FROM harness.lessons_learned
                    WHERE validity_state = 'VALID'
                      AND (project_id = %s OR project_id = 'shared')
                      AND ({where_search})
                    ORDER BY effectiveness_score DESC, hit_count DESC, created_at DESC
                    LIMIT %s;
                    """
                    params: List[Any] = [target_project]
                    for t in search_terms:
                        p = f"%{t}%"
                        params.extend([p, p, p, p])
                    params.append(limit)
                    cur.execute(sql, tuple(params))
                    for r in cur.fetchall():
                        results.append(dict(r))

                # 2. Backfill with top project rules if insufficient keyword matches
                if len(results) < limit:
                    needed = limit - len(results)
                    existing_ids = tuple(r["lesson_id"] for r in results) if results else ("__none__",)
                    sql_top = """
                    SELECT lesson_id, domain, project_id, category, severity, title, summary,
                           rule_text AS advice, effectiveness_score AS elo
                    FROM harness.lessons_learned
                    WHERE validity_state = 'VALID'
                      AND (project_id = %s OR project_id = 'shared')
                      AND lesson_id NOT IN %s
                    ORDER BY effectiveness_score DESC, hit_count DESC, created_at DESC
                    LIMIT %s;
                    """
                    cur.execute(sql_top, (target_project, existing_ids, needed))
                    for r in cur.fetchall():
                        results.append(dict(r))

    except Exception as exc:
        log.warning("Failed executing lesson query: %s", exc)
    finally:
        try:
            conn.close()
        except Exception as _close_err:
            log.debug("conn.close failed: %s", _close_err)

    return results[:limit]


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
