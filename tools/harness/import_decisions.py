# tools/harness/import_decisions.py
"""
Harness OS — Architecture Decision Records Ingestion Pipeline.

Imports ADR metadata from docs/Decisions/README.md into canonical os_services_v2_clean.harness.decisions.
"""

import os
import re
import sys
import argparse
import logging
from pathlib import Path
import psycopg2
from datetime import datetime, timezone
from dotenv import load_dotenv

load_dotenv()
log = logging.getLogger("harness.import_decisions")

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_HARNESS_SRC = _REPO_ROOT / "harness" / "src"
if _HARNESS_SRC.is_dir() and str(_HARNESS_SRC) not in sys.path:
    sys.path.insert(0, str(_HARNESS_SRC))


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


def parse_adr_table(readme_path: str) -> list:
    """Parses the markdown table in README.md to extract metadata."""
    decisions = []
    if not os.path.exists(readme_path):
        print(f"Error: README.md not found at {readme_path}")
        return decisions

    with open(readme_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    row_pattern = re.compile(
        r"^\|\s*\*\*\[(ADR-\d+)\]\([^\)]+\)\*\*\s*\|\s*([^\|]+)\|\s*([^\|]+)\|\s*([^\|]+)\|\s*([^\|]+)\|\s*([^\|]+)\|\s*([^\|]+)\|"
    )

    for line in lines:
        match = row_pattern.match(line.strip())
        if match:
            decision_id = match.group(1).strip()
            title = match.group(2).strip()
            status = match.group(3).strip().upper()
            owner = match.group(4).strip()
            review_due = match.group(5).strip()
            depends_on_raw = match.group(6).strip()
            supersedes_raw = match.group(7).strip()

            depends_on = None
            if depends_on_raw and depends_on_raw != "-":
                depends_on = [d.strip() for d in depends_on_raw.split(",") if d.strip()]

            supersedes = None
            if supersedes_raw and supersedes_raw != "-":
                supersedes = supersedes_raw

            next_review = None
            if review_due and review_due != "Never" and review_due != "-":
                try:
                    next_review = datetime.strptime(review_due, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                except ValueError:
                    pass

            source_path = ""
            decisions_dir = os.path.dirname(readme_path)
            for fname in os.listdir(decisions_dir):
                if fname.startswith(decision_id) and fname.endswith(".md"):
                    source_path = f"docs/Decisions/{fname}"
                    break

            decisions.append({
                "decision_id": decision_id,
                "title": title,
                "status": status.lower(),
                "owner": owner,
                "decision_type": "ARCHITECTURE",
                "source_path": source_path,
                "depends_on": depends_on,
                "supersedes": supersedes,
                "next_review_date": next_review,
                "last_reviewed_at": datetime.now(timezone.utc),
            })

    return decisions


def main():
    parser = argparse.ArgumentParser(description="Ingest ADR decisions into PostgreSQL.")
    parser.add_argument("--all", action="store_true", help="Ingest all parsed decisions.")
    parser.add_argument("--dry-run", action="store_true", help="Print decisions without committing.")
    args = parser.parse_args()

    readme_path = "docs/Decisions/README.md"
    decisions = parse_adr_table(readme_path)

    if not decisions:
        print("No decisions parsed.")
        sys.exit(0)

    if args.dry_run:
        print("--- DRY RUN ---")
        for d in decisions:
            print(f"[{d['decision_id']}] {d['title']} | Status: {d['status']} | Owner: {d['owner']} | Depends: {d['depends_on']}")
        sys.exit(0)

    conn = get_connection()

    upsert_sql = """
        INSERT INTO harness.decisions (
            decision_id, trace_id, status, project, decision_type, context,
            decision, reason, review_path, target_review_date, reviewed_at, created_at
        ) VALUES (%s, 'adr-registry', %s, 'nautilus', %s, %s, %s, %s, %s, %s, %s, NOW())
        ON CONFLICT (decision_id) DO UPDATE SET
            status = EXCLUDED.status,
            decision_type = EXCLUDED.decision_type,
            context = EXCLUDED.context,
            decision = EXCLUDED.decision,
            reason = EXCLUDED.reason,
            review_path = EXCLUDED.review_path,
            target_review_date = EXCLUDED.target_review_date,
            reviewed_at = EXCLUDED.reviewed_at;
    """

    print(f"Ingesting {len(decisions)} decisions to 'harness.decisions'...")
    with conn.cursor() as cur:
        for d in decisions:
            cur.execute(
                upsert_sql,
                (
                    d["decision_id"],
                    d["status"],
                    d["decision_type"],
                    d["owner"],
                    d["title"],
                    f"Supersedes: {d['supersedes']}" if d["supersedes"] else "Canonical ADR",
                    d["source_path"],
                    d["next_review_date"],
                    d["last_reviewed_at"],
                ),
            )
    conn.commit()
    conn.close()
    print("Ingestion complete!")


if __name__ == "__main__":
    main()
