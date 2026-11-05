#!/usr/bin/env python3
"""
tools/harness/search_knowledge.py
───────────────────────────────
Tìm kiếm toàn văn (Full-Text Search) trên PostgreSQL database của Harness OS
để tìm kiếm các Quyết định, Sự cố rủi ro và Bài học kinh nghiệm liên quan đến một concept/từ khóa.

Cách sử dụng:
    python tools/harness/search_knowledge.py <từ khóa tìm kiếm>
    python tools/harness/search_knowledge.py "PostgreSQL"
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_HARNESS_SRC = _REPO_ROOT / "harness" / "src"
if _HARNESS_SRC.is_dir() and str(_HARNESS_SRC) not in sys.path:
    sys.path.insert(0, str(_HARNESS_SRC))

# ── Dependency guard ────────────────────────────────────────────────────────
try:
    import psycopg2
    import psycopg2.extras
    from dotenv import load_dotenv
except ImportError:
    print("[harness-search] ERROR: psycopg2 or python-dotenv not installed.", file=sys.stderr)
    sys.exit(1)

# Setup log
logging.basicConfig(level=logging.INFO, format="%(asctime)s [harness-search] %(levelname)s  %(message)s")
log = logging.getLogger("harness.search")

# Load environment
load_dotenv()

def get_connection():
    try:
        from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
        return psycopg2.connect(resolve_harness_runtime_dsn())
    except (ImportError, RuntimeError, ValueError, OSError) as exc:
        log.debug("Falling back from resolve_harness_runtime_dsn: %s", exc)
    harness_url = os.getenv("HARNESS_RUNTIME_DB_URL") or os.getenv("HARNESS_DB_URL")
    if harness_url:
        return psycopg2.connect(harness_url)
    return psycopg2.connect(
        host=os.getenv("POSTGRES_HOST", "localhost"),
        port=int(os.getenv("POSTGRES_PORT", "5432")),
        dbname=os.getenv("HARNESS_DB_NAME", "os_services_v2_clean"),
        user=os.getenv("POSTGRES_USER", "nautilus_user"),
        password=os.getenv("POSTGRES_PASSWORD", ""),
    )

def search_knowledge(search_query: str):
    """Tìm kiếm song song và xếp hạng trên decisions, frictions và lessons."""
    try:
        conn = get_connection()
    except Exception as exc:
        log.error("DB connection failed: %s", exc)
        sys.exit(1)
        
    # Chuẩn bị truy vấn FTS sử dụng phán đoán mức độ phù hợp (ts_rank)
    # Hỗ trợ tìm kiếm từ khóa linh hoạt bằng tiếng Anh và tiếng Việt không dấu/có dấu (qua ILIKE fallback)
    # 1. Decisions FTS
    dec_query = """
    SELECT decision_id, project, decision_type, decision, reason, status, created_at,
           ts_rank(to_tsvector('english', decision || ' ' || reason || ' ' || decision_type), plainto_tsquery('english', %s)) as rank
    FROM harness.decisions
    WHERE to_tsvector('english', decision || ' ' || reason || ' ' || decision_type) @@ plainto_tsquery('english', %s)
       OR decision ILIKE %s OR reason ILIKE %s
    ORDER BY rank DESC, created_at DESC
    LIMIT 10;
    """
    
    # 2. Frictions FTS
    fri_query = """
    SELECT id, trace_id, tag, pain, status, created_at,
           ts_rank(to_tsvector('english', tag || ' ' || pain), plainto_tsquery('english', %s)) as rank
    FROM harness.frictions
    WHERE to_tsvector('english', tag || ' ' || pain) @@ plainto_tsquery('english', %s)
       OR tag ILIKE %s OR pain ILIKE %s
    ORDER BY rank DESC, created_at DESC
    LIMIT 10;
    """
    
    # 3. Lessons FTS
    les_query = """
    SELECT id, trace_id, title, status, created_at,
           ts_rank(to_tsvector('english', title), plainto_tsquery('english', %s)) as rank
    FROM harness.lesson_candidates
    WHERE to_tsvector('english', title) @@ plainto_tsquery('english', %s)
       OR title ILIKE %s
    ORDER BY rank DESC, created_at DESC
    LIMIT 10;
    """
    
    wildcard_param = f"%{search_query}%"
    
    try:
        with conn:
            with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
                # ── Decisions Search ──
                cur.execute(dec_query, (search_query, search_query, wildcard_param, wildcard_param))
                decisions = cur.fetchall()
                
                # ── Frictions Search ──
                cur.execute(fri_query, (search_query, search_query, wildcard_param, wildcard_param))
                frictions = cur.fetchall()
                
                # ── Lessons Search ──
                cur.execute(les_query, (search_query, search_query, wildcard_param))
                lessons = cur.fetchall()
                
                print("\n" + "=" * 80)
                print(f" HARNESS OS KNOWLEDGE SEARCH RESULTS FOR: '{search_query}' ")
                print("=" * 80)
                
                # Report decisions
                print(f"\n🔍 FOUND DECISIONS: {len(decisions)}")
                print("-" * 80)
                if not decisions:
                    print("  No decisions matching.")
                else:
                    for d in decisions:
                        print(f"  • ID    : {d['decision_id']}")
                        print(f"    Type  : {d['decision_type']} | Status: {d['status']}")
                        print(f"    Text  : {d['decision']}")
                        if d['reason']:
                            print(f"    Reason: {d['reason']}")
                        print("    ---")
                        
                # Report frictions
                print(f"\n🔍 FOUND FRICTIONS: {len(frictions)}")
                print("-" * 80)
                if not frictions:
                    print("  No friction events matching.")
                else:
                    for f in frictions:
                        print(f"  • ID    : Friction #{f['id']} (Trace: {f['trace_id']})")
                        print(f"    Tag   : {f['tag']} | Status: {f['status']}")
                        print(f"    Pain  : {f['pain']}")
                        print("    ---")
                        
                # Report lessons
                print(f"\n🔍 FOUND LESSONS: {len(lessons)}")
                print("-" * 80)
                if not lessons:
                    print("  No lessons matching.")
                else:
                    for les in lessons:
                        print(f"  • ID    : Lesson #{les['id']} (Trace: {les['trace_id']})")
                        print(f"    Title : {les['title']}")
                        print(f"    Status: {les['status']}")
                        print("    ---")
                
                print("=" * 80 + "\n")
                
    except Exception as exc:
        log.error("Search failed: %s", exc)
    finally:
        conn.close()

def main():
    parser = argparse.ArgumentParser(
        prog="search_knowledge",
        description="Search Decisions, Frictions, and Lessons in Harness OS Database."
    )
    parser.add_argument(
        "query",
        help="Search query word or phrase."
    )
    args = parser.parse_args()
    
    search_knowledge(args.query)

if __name__ == "__main__":
    main()
