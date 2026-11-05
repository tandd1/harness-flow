#!/usr/bin/env python3
"""
tools/harness/sla_check.py
──────────────────────────
Quét database PostgreSQL Harness OS để tìm kiếm và lập danh sách các Quyết định (Decisions)
và Sự cố (Friction Events) đã quá hạn nghiệm thu (SLA Review).

Hành động này giúp đảm bảo "Continuous Learning Loop" hoạt động đầy đủ, tránh việc
các quyết định cũ hoặc sự cố bị lãng quên (Outcome Review).
"""

from __future__ import annotations

import os
import sys
import logging
from datetime import datetime, timezone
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
    print("[harness-sla] ERROR: psycopg2 or python-dotenv not installed.", file=sys.stderr)
    sys.exit(1)

# ── Setup logging ───────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [harness-sla] %(levelname)s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
log = logging.getLogger("harness.sla")

# ── Load environment ────────────────────────────────────────────────────────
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

def check_sla_violations():
    try:
        conn = get_connection()
    except Exception as exc:
        log.error("DB connection failed: %s", exc)
        sys.exit(1)
        
    now = datetime.now(timezone.utc)
    log.info("Checking SLA targets at current time: %s", now.strftime("%Y-%m-%d %H:%M:%S UTC"))
    
    decisions_query = """
    SELECT decision_id, project, decision_type, decision, review_after_days, target_review_date, status
    FROM harness.decisions
    WHERE target_review_date <= %s AND status IN ('proposed', 'accepted')
    ORDER BY target_review_date ASC;
    """
    
    frictions_query = """
    SELECT id, trace_id, tag, pain, review_after_days, target_review_date, status
    FROM harness.frictions
    WHERE target_review_date <= %s AND status IN ('open', 'in_progress')
    ORDER BY target_review_date ASC;
    """
    
    try:
        with conn:
            with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
                # ── 1. Decisions SLA Check ──
                cur.execute(decisions_query, (now,))
                overdue_decisions = cur.fetchall()
                
                # ── 2. Frictions SLA Check ──
                cur.execute(frictions_query, (now,))
                overdue_frictions = cur.fetchall()
                
                print("\n" + "=" * 80)
                print(" HARNESS OS SLA MONITORING REPORT ")
                print("=" * 80)
                
                # Report Decisions
                print(f"\n⚠️ OVERDUE DECISIONS NEEDING OUTCOME REVIEW: {len(overdue_decisions)}")
                print("-" * 80)
                if not overdue_decisions:
                    print(" ✓ No overdue decisions. Good job!")
                else:
                    for dec in overdue_decisions:
                        target_str = dec['target_review_date'].strftime("%Y-%m-%d")
                        print(f"  • ID   : {dec['decision_id']}")
                        print(f"    Type : {dec['decision_type']} | Status: {dec['status']}")
                        print(f"    Text : {dec['decision']}")
                        print(f"    SLA  : Overdue since {target_str} (Review SLA: {dec['review_after_days']} days)")
                        print("    ---")
                
                # Report Frictions
                print(f"\n⚠️ OVERDUE FRICTIONS NEEEDING ROOT CAUSE RESOLUTION: {len(overdue_frictions)}")
                print("-" * 80)
                if not overdue_frictions:
                    print(" ✓ No overdue friction events. System is running frictionless!")
                else:
                    for fri in overdue_frictions:
                        target_str = fri['target_review_date'].strftime("%Y-%m-%d")
                        print(f"  • ID   : Friction Event #{fri['id']} (Trace: {fri['trace_id']})")
                        print(f"    Tag  : {fri['tag']} | Status: {fri['status']}")
                        print(f"    Pain : {fri['pain']}")
                        print(f"    SLA  : Overdue since {target_str} (Review SLA: {fri['review_after_days']} days)")
                        print("    ---")
                
                print("=" * 80 + "\n")
                
    except Exception as exc:
        log.error("Failed to query database: %s", exc)
        import traceback
        log.error(traceback.format_exc())
    finally:
        conn.close()

if __name__ == "__main__":
    check_sla_violations()
