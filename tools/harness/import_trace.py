#!/usr/bin/env python3
"""
tools/harness/import_trace.py
─────────────────────────────
Import an Obsidian Markdown trace file into the Harness OS PostgreSQL database.

Usage
─────
    python tools/harness/import_trace.py <path-to-trace.md>
    python tools/harness/import_trace.py --all              # import all traces in Obsidian
    python tools/harness/import_trace.py --dry-run <file>   # parse only, no DB write

Environment (set in .env — never hardcode)
──────────────────────────────────────────
    HARNESS_DB_URL (read from environment only)
    OR fallback to individual vars:
    POSTGRES_HOST, POSTGRES_PORT, POSTGRES_DB, POSTGRES_USER, POSTGRES_PASSWORD

Security
────────
    This script never prints credentials.
    Never pass credentials as CLI arguments.
    The connection string is read from environment only.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
_HARNESS_SRC = _REPO_ROOT / "harness" / "src"
if _HARNESS_SRC.is_dir() and str(_HARNESS_SRC) not in sys.path:
    sys.path.insert(0, str(_HARNESS_SRC))

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# ── Dependency guard ────────────────────────────────────────────────────────
try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    print(
        "[harness] ERROR: psycopg2 not installed.\n"
        "  Install with: pip install psycopg2-binary\n"
        "  Or add to requirements.txt and reinstall.",
        file=sys.stderr,
    )
    sys.exit(1)

# ── Logging ─────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [harness] %(levelname)s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("harness.import_trace")

# ── Obsidian vault default location ─────────────────────────────────────────
OBSIDIAN_HARNESS_DIR = Path(
    os.getenv(
        "HARNESS_OBSIDIAN_TRACES_DIR",
        r"D:\Obsidian\MyVault\00_System\Personal_Engineering_OS",
    )
)
DOCS_ROOT = Path(os.getenv("HARNESS_DOCS_ROOT", "./docs"))

# ── Valid enum values ────────────────────────────────────────────────────────
VALID_RISK_LANES  = {"tiny", "normal", "high_risk"}
VALID_TRACE_TIERS = {"minimal", "standard", "detailed"}
VALID_OUTCOMES    = {"completed", "partial", "blocked", "rolled_back"}


# ────────────────────────────────────────────────────────────────────────────
# Python Dataclasses for Knowledge OS Entities
# ────────────────────────────────────────────────────────────────────────────
if __name__ not in sys.modules:
    import types as _types
    _self_mod = _types.ModuleType(__name__)
    _self_mod.__dict__.update(globals())
    sys.modules[__name__] = _self_mod


@dataclass
class ProofArtifact:
    trace_id: str
    artifact_type: str
    path_or_summary: str
    result: str
    recorded_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class Decision:
    decision_id: str
    trace_id: str
    status: str
    project: str
    decision_type: str
    decision: str
    reason: str | None = None
    review_after_days: int = 14
    target_review_date: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class DecisionOutcome:
    decision_id: str
    reviewer: str
    review_type: str  # human | agent | automated
    outcome: str      # success | failed | partial
    confidence_before: float | None = None
    confidence_after: float | None = None
    notes: str | None = None
    review_date: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class FrictionEvent:
    trace_id: str
    tag: str
    pain: str
    status: str = "open"
    review_after_days: int = 14
    target_review_date: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class LessonCandidate:
    trace_id: str
    title: str
    status: str = "candidate"
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class TraceRecord:
    trace_id: str
    project: str
    story_id: str | None
    github_issue: str | None
    agent: str
    risk_lane: str
    trace_tier: str
    outcome: str
    summary: str | None
    rollback_path: str | None
    risk_flags: list[str] = field(default_factory=list)
    affected_files: list[str] = field(default_factory=list)
    affected_symbols: list[str] = field(default_factory=list)
    commands_run: list[str] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    friction_tags: list[str] = field(default_factory=list)
    lesson_candidates: list[str] = field(default_factory=list)
    decisions: list[str] = field(default_factory=list)
    proof_artifacts: list[str] = field(default_factory=list)
    started_at: str | None = None
    ended_at: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # Structured relation tables
    structured_proofs: list[ProofArtifact] = field(default_factory=list)
    structured_decisions: list[Decision] = field(default_factory=list)
    structured_frictions: list[FrictionEvent] = field(default_factory=list)
    structured_lessons: list[LessonCandidate] = field(default_factory=list)
    structured_outcomes: list[DecisionOutcome] = field(default_factory=list)

    def to_db_dict(self) -> dict[str, Any]:
        """Convert trace parameters for DB binding, stripping structured relation fields."""
        d = asdict(self)
        d.pop("structured_proofs", None)
        d.pop("structured_decisions", None)
        d.pop("structured_frictions", None)
        d.pop("structured_lessons", None)
        d.pop("structured_outcomes", None)
        return d


@dataclass
class ImportResult:
    """Structured result for one trace import attempt."""

    file_path: Path
    ok: bool
    status: str
    reason: str | None = None
    trace_id: str | None = None

    def __bool__(self) -> bool:
        return self.ok


# ────────────────────────────────────────────────────────────────────────────
# DB Connection
# ────────────────────────────────────────────────────────────────────────────

def get_connection() -> "psycopg2.connection":
    """Return a PostgreSQL connection bound to the canonical Harness runtime DB (os_services_v2_clean)."""
    try:
        from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
        return psycopg2.connect(resolve_harness_runtime_dsn())
    except (ImportError, RuntimeError, ValueError, OSError) as exc:
        log.debug("Falling back from resolve_harness_runtime_dsn: %s", exc)

    harness_url = os.getenv("HARNESS_RUNTIME_DB_URL") or os.getenv("HARNESS_DB_URL")
    if harness_url:
        return psycopg2.connect(harness_url)

    # Fallback to canonical Harness OS database (os_services_v2_clean)
    return psycopg2.connect(
        host=os.getenv("POSTGRES_HOST", "localhost"),
        port=int(os.getenv("POSTGRES_PORT", "5432")),
        dbname=os.getenv("HARNESS_DB_NAME", "os_services_v2_clean"),
        user=os.getenv("POSTGRES_USER", "nautilus_user"),
        password=os.getenv("POSTGRES_PASSWORD", ""),
    )


# ────────────────────────────────────────────────────────────────────────────
# Markdown Parser Helpers
# ────────────────────────────────────────────────────────────────────────────

def _parse_section_by_keyword(text: str, keyword_pattern: str) -> list[str]:
    """Find a section whose heading contains keyword_pattern and extract bullet items."""
    # Ensure matching heading is on a single line and contains no other headings
    pattern = rf"#+\s+[^#\n]*(?:{keyword_pattern})[^\n]*\n(.*?)(?=\n#+\s|\Z)"
    match = re.search(pattern, text, re.DOTALL | re.IGNORECASE)
    if not match:
        return []
    block = match.group(1)
    items = re.findall(r"^[-*]\s+(.+)$", block, re.MULTILINE)
    return [i.strip() for i in items if i.strip()]


def _parse_field(text: str, label: str) -> str | None:
    """Extract a single inline field like '- Status: completed' or 'Status: completed'."""
    match = re.search(rf"^(?:[-*]\s+)?(?:\*\*)?{re.escape(label)}(?:\*\*)?[:\s]+(.+)$", text, re.MULTILINE | re.IGNORECASE)
    return match.group(1).strip() if match else None


def _normalize_outcome_value(value: str) -> str:
    """Normalize light Markdown wrappers around Status/Outcome values."""
    normalized = value.strip()
    normalized = re.sub(r"\s+#.*$", "", normalized)
    normalized = normalized.strip("`*_ \t")
    normalized = re.sub(r"\s+", " ", normalized)
    return normalized.lower()


def _parse_inline_tags_from_section(text: str, keyword_pattern: str) -> list[str]:
    """Parse backtick-quoted tags under a section matching keyword_pattern."""
    pattern = rf"#+\s+[^#\n]*(?:{keyword_pattern})[^\n]*\n(.*?)(?=\n#+\s|\Z)"
    match = re.search(pattern, text, re.DOTALL | re.IGNORECASE)
    if not match:
        return []
    block = match.group(1)
    return re.findall(r"`([^`]+)`", block)


# ────────────────────────────────────────────────────────────────────────────
# Smart Relational Parsers
# ────────────────────────────────────────────────────────────────────────────

def _parse_proof_artifacts(raw: str, trace_id: str) -> list[ProofArtifact]:
    """Extract and parse structured ProofArtifacts from Markdown."""
    items = _parse_section_by_keyword(raw, "Proof")
    proofs = []
    recorded_at = datetime.now(timezone.utc)
    
    for item in items:
        # 1. Tách kết quả trong ngoặc ở cuối dòng, ví dụ: (pass), (fail)
        result = "pass"
        res_match = re.search(r"\((pass|fail|skipped|not_run)\)\s*$", item, re.IGNORECASE)
        if res_match:
            result = res_match.group(1).lower()
            item = item[:res_match.start()].strip()
            
        path_or_summary = item.strip("` ")
        artifact_type = None
        
        # 2. Thử tách định dạng "type: path"
        # Tránh split ổ đĩa Windows (ví dụ C:\...) bằng cách kiểm tra vị trí colon
        colon_idx = path_or_summary.find(":")
        if colon_idx != -1 and colon_idx > 1 and not (colon_idx == 2 and path_or_summary[0].isalpha() and path_or_summary[2] == "\\"):
            prefix = path_or_summary[:colon_idx].strip().lower()
            valid_types = {
                "unit_test", "integration_test", "replay_test", "backtest", 
                "benchmark", "log", "screenshot", "db_query", 
                "telegram_message", "deployment_artifact", "research_note"
            }
            if prefix in valid_types:
                artifact_type = prefix
                path_or_summary = path_or_summary[colon_idx+1:].strip().strip("` ")
                
        # 3. Thuật toán đoán type dựa trên đuôi tệp hoặc từ khóa
        if not artifact_type:
            lower_path = path_or_summary.lower()
            if lower_path.endswith(".py") and "test" in lower_path:
                artifact_type = "unit_test"
            elif lower_path.endswith(".log"):
                artifact_type = "log"
            elif "backtest" in lower_path:
                artifact_type = "backtest"
            elif "benchmark" in lower_path:
                artifact_type = "benchmark"
            elif lower_path.endswith((".png", ".jpg", ".jpeg", ".gif")):
                artifact_type = "screenshot"
            elif lower_path.endswith(".sql") or any(kw in path_or_summary.upper() for kw in ["SELECT ", "INSERT ", "UPDATE ", "DELETE "]):
                artifact_type = "db_query"
            elif "telegram" in lower_path:
                artifact_type = "telegram_message"
            elif any(kw in lower_path for kw in ["docker", "image", ".zip", ".tar.gz", "build/"]):
                artifact_type = "deployment_artifact"
            elif any(kw in lower_path for kw in ["research", "study", "analysis", "note"]):
                artifact_type = "research_note"
            else:
                artifact_type = "log" # Default fallback
                
        proofs.append(ProofArtifact(
            trace_id=trace_id,
            artifact_type=artifact_type,
            path_or_summary=path_or_summary,
            result=result,
            recorded_at=recorded_at
        ))
    return proofs


def _parse_decisions(raw: str, trace_id: str, project: str) -> list[Decision]:
    """Extract and parse structured Decisions from Markdown with SLA calculation."""
    items = _parse_section_by_keyword(raw, "Decision")
    decisions = []
    created_at = datetime.now(timezone.utc)
    valid_types = {"architecture", "refactor", "bugfix", "process", "testing", "infra"}
    
    for idx, item in enumerate(items, 1):
        decision_id = f"{trace_id}-dec-{idx}"
        decision_type = "refactor" # Mặc định
        status = "accepted"
        decision_text = item.strip()
        reason = None
        review_after_days = 14
        
        # 1. Parse ngoặc đơn ở cuối dòng làm reason
        reason_match = re.search(r"\(([^)]+)\)\s*$", decision_text)
        if reason_match:
            reason = reason_match.group(1).strip()
            decision_text = decision_text[:reason_match.start()].strip()
            
        # 2. Thử parse dạng key-value: type=architecture decision="lý do" review_after_days=14
        kv_parsed = False
        if "type=" in decision_text or "decision=" in decision_text:
            kv_dict = {}
            for match in re.finditer(r'(\w+)=(?:"([^"]*)"|([^ ]*))', decision_text):
                val = match.group(2) if match.group(2) is not None else match.group(3)
                kv_dict[match.group(1)] = val
            
            if "decision" in kv_dict:
                decision_text = kv_dict["decision"]
                if "type" in kv_dict and kv_dict["type"] in valid_types:
                    decision_type = kv_dict["type"]
                if "reason" in kv_dict:
                    reason = kv_dict["reason"]
                if "status" in kv_dict:
                    status = kv_dict["status"]
                if "review_after_days" in kv_dict:
                    try:
                        review_after_days = int(kv_dict["review_after_days"])
                    except ValueError:
                        pass
                if "id" in kv_dict:
                    decision_id = kv_dict["id"]
                kv_parsed = True
                
        # 3. Thử parse dạng pipe-separated
        if not kv_parsed and "|" in decision_text:
            parts = [p.strip() for p in decision_text.split("|")]
            part_dict = {}
            for part in parts:
                colon_idx = part.find(":")
                if colon_idx != -1:
                    key = part[:colon_idx].strip().lower()
                    val = part[colon_idx+1:].strip()
                    part_dict[key] = val
            
            if "decision" in part_dict or "type" in part_dict:
                if "id" in part_dict:
                    decision_id = part_dict["id"]
                if "status" in part_dict:
                    status = part_dict["status"]
                if "type" in part_dict and part_dict["type"].lower() in valid_types:
                    decision_type = part_dict["type"].lower()
                if "decision" in part_dict:
                    decision_text = part_dict["decision"]
                if "reason" in part_dict:
                    reason = part_dict["reason"]
                if "sla" in part_dict or "review_after_days" in part_dict:
                    try:
                        review_after_days = int(part_dict.get("sla") or part_dict.get("review_after_days"))
                    except ValueError:
                        pass
                kv_parsed = True

        # 4. Thử parse prefix dạng [architecture] hoặc architecture:
        if not kv_parsed:
            prefix_match = re.match(r"^\[(architecture|refactor|bugfix|process|testing|infra)\]\s*(.*)", decision_text, re.IGNORECASE)
            if prefix_match:
                decision_type = prefix_match.group(1).lower()
                decision_text = prefix_match.group(2).strip()
            else:
                prefix_colon_match = re.match(r"^(architecture|refactor|bugfix|process|testing|infra):\s*(.*)", decision_text, re.IGNORECASE)
                if prefix_colon_match:
                    decision_type = prefix_colon_match.group(1).lower()
                    decision_text = prefix_colon_match.group(2).strip()
                else:
                    # Đoán type dựa trên từ khóa trong nội dung
                    lower_text = decision_text.lower()
                    if any(kw in lower_text for kw in ["design", "architecture", "db", "database", "schema", "postgres", "sql"]):
                        decision_type = "architecture"
                    elif any(kw in lower_text for kw in ["fix", "bug", "error", "exception"]):
                        decision_type = "bugfix"
                    elif any(kw in lower_text for kw in ["test", "pytest", "mock", "assert"]):
                        decision_type = "testing"
                    elif any(kw in lower_text for kw in ["workflow", "git", "harness", "command"]):
                        decision_type = "process"
                    elif any(kw in lower_text for kw in ["docker", "deploy", "infra", "port", "env"]):
                        decision_type = "infra"

        # Chuẩn hóa status
        status = status.lower().strip()
        if status not in {"proposed", "accepted", "superseded", "deprecated", "rejected"}:
            status = "accepted"
            
        target_review_date = created_at + timedelta(days=review_after_days)
        
        decisions.append(Decision(
            decision_id=decision_id,
            trace_id=trace_id,
            status=status,
            project=project,
            decision_type=decision_type,
            decision=decision_text,
            reason=reason,
            review_after_days=review_after_days,
            target_review_date=target_review_date,
            created_at=created_at
        ))
    return decisions


def _parse_decision_outcomes(raw: str, trace_id: str) -> list[DecisionOutcome]:
    """Extract and parse structured DecisionOutcomes from Markdown trace."""
    if not raw or not raw.strip():
        return []
    items = _parse_section_by_keyword(raw, "Decision Outcome")
    outcomes = []
    review_date = datetime.now(timezone.utc)
    
    for item in items:
        item_text = item.strip()
        if not item_text:
            continue
            
        decision_id = None
        reviewer = "human"
        review_type = "human"
        outcome = "success"
        confidence_before = None
        confidence_after = None
        notes = None
        
        # 1. Thử parse dạng key-value
        kv_parsed = False
        if "reviewer=" in item_text or "outcome=" in item_text:
            kv_dict = {}
            for match in re.finditer(r'(\w+)=(?:"([^"]*)"|([^ ]*))', item_text):
                val = match.group(2) if match.group(2) is not None else match.group(3)
                kv_dict[match.group(1)] = val
            
            if "id" in kv_dict or "decision_id" in kv_dict:
                decision_id = kv_dict.get("id") or kv_dict.get("decision_id")
                reviewer = kv_dict.get("reviewer", "human")
                review_type = kv_dict.get("review_type", "human")
                outcome = kv_dict.get("outcome", "success")
                if "confidence_before" in kv_dict:
                    try:
                        confidence_before = float(kv_dict["confidence_before"])
                    except ValueError:
                        pass
                if "confidence_after" in kv_dict:
                    try:
                        confidence_after = float(kv_dict["confidence_after"])
                    except ValueError:
                        pass
                notes = kv_dict.get("notes")
                kv_parsed = True
        
        # 2. Thử parse dạng pipe-separated
        if not kv_parsed:
            parts = [p.strip() for p in item_text.split("|")]
            part_dict = {}
            for part in parts:
                colon_idx = part.find(":")
                if colon_idx != -1:
                    key = part[:colon_idx].strip().lower()
                    val = part[colon_idx+1:].strip()
                    part_dict[key] = val
            
            decision_id = part_dict.get("id") or part_dict.get("decision id") or part_dict.get("decision_id")
            if decision_id:
                reviewer = part_dict.get("reviewer", "human")
                review_type = part_dict.get("review type") or part_dict.get("review_type") or "human"
                outcome = part_dict.get("outcome", "success")
                
                conf_str = part_dict.get("confidence")
                if conf_str:
                    if "->" in conf_str:
                        conf_parts = conf_str.split("->")
                        try:
                            confidence_before = float(conf_parts[0].strip())
                        except ValueError:
                            pass
                        try:
                            confidence_after = float(conf_parts[1].strip())
                        except ValueError:
                            pass
                    else:
                        try:
                            confidence_before = float(conf_str)
                        except ValueError:
                            pass
                notes = part_dict.get("notes")
        
        if decision_id:
            # Chuẩn hóa
            review_type = review_type.lower().strip()
            if review_type not in {"human", "agent", "automated"}:
                review_type = "human"
            
            outcome = outcome.lower().strip()
            if outcome not in {"success", "failed", "partial"}:
                outcome = "success"
                
            outcomes.append(DecisionOutcome(
                decision_id=decision_id,
                reviewer=reviewer,
                review_type=review_type,
                outcome=outcome,
                confidence_before=confidence_before,
                confidence_after=confidence_after,
                notes=notes,
                review_date=review_date
            ))
            
    return outcomes


def _parse_friction_events(raw: str, trace_id: str) -> list[FrictionEvent]:
    """
    Extract and parse FrictionEvents with SLA targeting (strictly 1 FrictionEvent per bullet line).
    Does NOT split inline backticked file paths or code identifiers into separate friction rows.
    """
    bullets = _parse_section_by_keyword(raw, "Friction")
    created_at = datetime.now(timezone.utc)
    events: list[FrictionEvent] = []

    for bullet in bullets:
        clean_line = bullet.strip()
        if not clean_line or clean_line.lower() in ("none", "`none`", "n/a", "`n/a`"):
            continue

        # Pattern 1: `tag`: pain description  OR  `tag` - pain description
        m_backtick_prefix = re.match(r"^`([^`]+)`\s*(?:[:\-—]+)\s*(.+)$", clean_line)
        # Pattern 2: **tag**: pain description
        m_bold_prefix = re.match(r"^\*\*([^*]+)\*\*\s*(?:[:\-—]+)\s*(.+)$", clean_line)
        # Pattern 3: tag: pain description (where tag is a concise identifier without spaces)
        m_plain_prefix = re.match(r"^([A-Za-z0-9_./\-]{2,80})\s*:\s*(.+)$", clean_line)
        # Pattern 4: single backticked tag `tag`
        m_single_tag = re.match(r"^`([^`]+)`$", clean_line)

        if m_backtick_prefix:
            tag = m_backtick_prefix.group(1).strip()[:120]
            pain = m_backtick_prefix.group(2).strip()
        elif m_bold_prefix:
            tag = m_bold_prefix.group(1).strip()[:120]
            pain = m_bold_prefix.group(2).strip()
        elif m_plain_prefix:
            tag = m_plain_prefix.group(1).strip()[:120]
            pain = m_plain_prefix.group(2).strip()
        elif m_single_tag:
            tag = m_single_tag.group(1).strip()[:120]
            pain = tag
        else:
            pain = clean_line.strip("` ")
            slug_words = re.findall(r"[a-z0-9]+", pain.lower())[:5]
            tag = "-".join(slug_words)[:80] if slug_words else "general-friction"

        if not tag or tag.lower() == "none":
            continue

        events.append(
            FrictionEvent(
                trace_id=trace_id,
                tag=tag,
                pain=pain or tag,
                status="open",
                review_after_days=14,
                target_review_date=created_at + timedelta(days=14),
                created_at=created_at,
            )
        )
    return events


def _parse_lesson_candidates(raw: str, trace_id: str) -> list[LessonCandidate]:
    """Extract and parse LessonCandidates."""
    titles = _parse_section_by_keyword(raw, "Lesson")
    created_at = datetime.now(timezone.utc)
    return [
        LessonCandidate(
            trace_id=trace_id,
            title=clean_title,
            status="candidate",
            created_at=created_at,
        )
        for clean_title in (title.strip() for title in titles)
        if clean_title
    ]


# ────────────────────────────────────────────────────────────────────────────
# Core Markdown Trace Parser
# ────────────────────────────────────────────────────────────────────────────

def parse_markdown_trace(file_path: Path) -> TraceRecord:
    """Parse an Obsidian Markdown trace file into a TraceRecord object."""
    raw = file_path.read_text(encoding="utf-8")

    # ── Derive trace_id from filename ───────────────────────────────────────
    trace_id = file_path.stem

    # ── Top-level inline fields & Validation ────────────────────────────────
    outcome_raw   = _parse_field(raw, "Status") or _parse_field(raw, "Outcome")
    
    # Trace files must have a Status/Outcome field in the header to be valid
    if outcome_raw is None:
        raise ValueError("Missing 'Status' or 'Outcome' field. Not a valid trace file.")

    # ── Strict Outcome Check (Filters out specs/designs with Status: active/draft) ──
    outcome_map = {
        "completed": "completed", "done": "completed", "success": "completed",
        "partial": "partial", "partial success": "partial",
        "blocked": "blocked", "failed": "blocked",
        "rolled_back": "rolled_back", "reverted": "rolled_back",
    }
    outcome_key = _normalize_outcome_value(outcome_raw)
    outcome = outcome_map.get(outcome_key)
    if not outcome:
        raise ValueError(f"Invalid outcome '{outcome_raw}'. Not a valid trace file.")

    def _clean_meta(val: str | None) -> str | None:
        if val is None:
            return None
        cleaned = re.sub(r"\s+#.*$", "", val.strip()).strip("`*_ \"'\t")
        return cleaned or None

    project       = _clean_meta(_parse_field(raw, "Project")) or "unknown"
    risk_lane_raw = _clean_meta(_parse_field(raw, "Risk lane") or _parse_field(raw, "Risk Lane") or _parse_field(raw, "risk_lane")) or "normal"
    story_id      = _clean_meta(
        _parse_field(raw, "Story Packet")
        or _parse_field(raw, "Story ID")
        or _parse_field(raw, "Task ID")
        or _parse_field(raw, "story_id")
        or _parse_field(raw, "task_id")
    )
    if not story_id and trace_id.startswith(("story-", "TASK-", "issue-")):
        story_id = trace_id
    github_issue  = _clean_meta(_parse_field(raw, "GitHub Issue") or _parse_field(raw, "Issue") or _parse_field(raw, "github_issue"))
    agent         = _clean_meta(_parse_field(raw, "Agent")) or "antigravity"
    started_at    = _clean_meta(_parse_field(raw, "Started") or _parse_field(raw, "Created At") or _parse_field(raw, "Timestamp"))
    ended_at      = _clean_meta(_parse_field(raw, "Ended") or _parse_field(raw, "Completed At"))

    # ── Normalise enums ─────────────────────────────────────────────────────
    risk_lane = risk_lane_raw.lower().strip().replace(" ", "_").replace("-", "_")
    if risk_lane not in VALID_RISK_LANES:
        risk_lane = "normal"

    # Infer trace tier from risk lane
    tier_map = {"tiny": "minimal", "normal": "standard", "high_risk": "detailed"}
    trace_tier = tier_map.get(risk_lane, "standard")

    # ── Summary (Objective section) ──────────────────────────────────────────
    summary_match = re.search(
        r"#+\s+Objective\s*\n(.*?)(?=\n#+\s|\Z)", raw, re.DOTALL | re.IGNORECASE
    )
    summary = summary_match.group(1).strip() if summary_match else None

    # ── Affected files (Regex-based flexible section parse) ──────────────────
    affected_files_raw = _parse_section_by_keyword(raw, "Files")
    affected_files = []
    for f in affected_files_raw:
        f_clean = f.strip("` ")
        # Tách phần chú thích trong ngoặc đơn nếu có
        bracket_idx = f_clean.find("(")
        if bracket_idx != -1:
            f_clean = f_clean[:bracket_idx].strip().strip("` ")
        if f_clean:
            affected_files.append(f_clean)
    affected_files = list(dict.fromkeys(affected_files))  # Deduplicate

    # ── Simple Lists ─────────────────────────────────────────────────────────
    commands_run = _parse_section_by_keyword(raw, "Command")
    tools_used = _parse_section_by_keyword(raw, "Tool|MCP")
    errors = _parse_section_by_keyword(raw, "Error|Failure")
    risk_flags = _parse_inline_tags_from_section(raw, "Risk") or _parse_section_by_keyword(raw, "Risk")
    
    # ── Simple list backups for traces table ───────────────────────────────
    proof_artifacts_flat = _parse_section_by_keyword(raw, "Proof")
    decisions_flat = _parse_section_by_keyword(raw, "Decision")
    structured_frictions_preview = _parse_friction_events(raw, trace_id)
    friction_tags_flat = [f.tag for f in structured_frictions_preview] or _parse_section_by_keyword(raw, "Friction")
    lesson_candidates_flat = _parse_section_by_keyword(raw, "Lesson")

    # Promote trace_tier to 'detailed' when all 3 knowledge capture sections (3/3) are present
    if decisions_flat and friction_tags_flat and lesson_candidates_flat:
        trace_tier = "detailed"

    # ── Rollback path ─────────────────────────────────────────────────────────
    rollback_match = re.search(
        r"#+\s+Rollback.*?\n(.*?)(?=\n#+\s|\Z)", raw, re.DOTALL | re.IGNORECASE
    )
    rollback_path = rollback_match.group(1).strip()[:500] if rollback_match else None

    # ── Structured Sub-Entities ──────────────────────────────────────────────
    structured_proofs = _parse_proof_artifacts(raw, trace_id)
    structured_decisions = _parse_decisions(raw, trace_id, project)
    structured_frictions = _parse_friction_events(raw, trace_id)
    structured_lessons = _parse_lesson_candidates(raw, trace_id)
    structured_outcomes = _parse_decision_outcomes(raw, trace_id)

    return TraceRecord(
        trace_id=trace_id,
        project=project.strip(),
        story_id=story_id,
        github_issue=github_issue,
        agent=agent,
        risk_lane=risk_lane,
        trace_tier=trace_tier,
        outcome=outcome,
        summary=summary,
        rollback_path=rollback_path,
        risk_flags=risk_flags,
        affected_files=affected_files,
        affected_symbols=[],
        commands_run=commands_run,
        tools_used=tools_used,
        errors=errors,
        friction_tags=friction_tags_flat,
        lesson_candidates=lesson_candidates_flat,
        decisions=decisions_flat,
        proof_artifacts=proof_artifacts_flat,
        started_at=started_at,
        ended_at=ended_at,
        structured_proofs=structured_proofs,
        structured_decisions=structured_decisions,
        structured_frictions=structured_frictions,
        structured_lessons=structured_lessons,
        structured_outcomes=structured_outcomes
    )


# ────────────────────────────────────────────────────────────────────────────
# DB Writer Commands
# ────────────────────────────────────────────────────────────────────────────

INSERT_TRACE = """
INSERT INTO harness.traces (
    trace_id, project, story_id, github_issue, agent,
    risk_lane, trace_tier, outcome, summary, rollback_path,
    risk_flags, affected_files, affected_symbols,
    commands_run, tools_used, proof_artifacts,
    errors, decisions, friction_tags, lesson_candidates,
    started_at, ended_at
) VALUES (
    %(trace_id)s, %(project)s, %(story_id)s, %(github_issue)s, %(agent)s,
    %(risk_lane)s, %(trace_tier)s, %(outcome)s, %(summary)s, %(rollback_path)s,
    %(risk_flags)s, %(affected_files)s, %(affected_symbols)s,
    %(commands_run)s, %(tools_used)s, %(proof_artifacts)s,
    %(errors)s, %(decisions)s, %(friction_tags)s, %(lesson_candidates)s,
    %(started_at)s, %(ended_at)s
)
ON CONFLICT (trace_id) DO UPDATE SET
    project = EXCLUDED.project,
    story_id = COALESCE(EXCLUDED.story_id, harness.traces.story_id),
    github_issue = COALESCE(EXCLUDED.github_issue, harness.traces.github_issue),
    agent = EXCLUDED.agent,
    risk_lane = EXCLUDED.risk_lane,
    trace_tier = EXCLUDED.trace_tier,
    outcome = EXCLUDED.outcome,
    summary = COALESCE(EXCLUDED.summary, harness.traces.summary),
    rollback_path = COALESCE(EXCLUDED.rollback_path, harness.traces.rollback_path),
    risk_flags = EXCLUDED.risk_flags,
    affected_files = EXCLUDED.affected_files,
    affected_symbols = EXCLUDED.affected_symbols,
    commands_run = EXCLUDED.commands_run,
    tools_used = EXCLUDED.tools_used,
    proof_artifacts = EXCLUDED.proof_artifacts,
    errors = EXCLUDED.errors,
    decisions = EXCLUDED.decisions,
    friction_tags = EXCLUDED.friction_tags,
    lesson_candidates = EXCLUDED.lesson_candidates,
    started_at = COALESCE(EXCLUDED.started_at, harness.traces.started_at),
    ended_at = COALESCE(EXCLUDED.ended_at, harness.traces.ended_at);
"""

def _table_exists(cur: Any, qualified_name: str) -> bool:
    cur.execute("SELECT to_regclass(%s) IS NOT NULL;", (qualified_name,))
    row = cur.fetchone()
    return bool(row and row[0])


def _delete_child_records(cur: Any, trace_id: str) -> None:
    for tbl in (
        "harness.decisions",
        "harness.frictions",
        "harness.lesson_candidates",
    ):
        if _table_exists(cur, tbl):
            cur.execute(f"DELETE FROM {tbl} WHERE trace_id = %s;", (trace_id,))


INSERT_PROOF_SQL = """
INSERT INTO harness.proof_artifacts (trace_id, artifact_type, path_or_summary, result, recorded_at)
VALUES (%s, %s, %s, %s, %s)
ON CONFLICT DO NOTHING;
"""

INSERT_DECISION_SQL = """
INSERT INTO harness.decisions (
    decision_id, trace_id, status, project, decision_type, 
    context, decision, reason, review_after_days, target_review_date, created_at
) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (decision_id) DO UPDATE SET
    status = EXCLUDED.status,
    decision_type = EXCLUDED.decision_type,
    decision = EXCLUDED.decision,
    reason = EXCLUDED.reason,
    review_after_days = EXCLUDED.review_after_days,
    target_review_date = EXCLUDED.target_review_date;
"""

INSERT_FRICTIONS_CANONICAL_SQL = """
INSERT INTO harness.frictions (
    trace_id, tag, pain, status, review_after_days, target_review_date, created_at
) VALUES (%s, %s, %s, %s, %s, %s, %s)
ON CONFLICT DO NOTHING;
"""

INSERT_FRICTION_SQL = """
INSERT INTO harness.friction_events (
    trace_id, tag, pain, status, review_after_days, target_review_date, created_at
) VALUES (%s, %s, %s, %s, %s, %s, %s)
ON CONFLICT DO NOTHING;
"""

INSERT_LESSON_SQL = """
INSERT INTO harness.lesson_candidates (trace_id, title, status, created_at)
VALUES (%s, %s, %s, %s)
ON CONFLICT DO NOTHING;
"""

INSERT_DECISION_OUTCOME_SQL = """
INSERT INTO harness.decision_outcomes (
    decision_id, reviewer, review_type, outcome, confidence_before, confidence_after, notes, review_date
) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT DO NOTHING;
"""


def _insert_proof_artifacts(cur: Any, record: TraceRecord) -> None:
    if not _table_exists(cur, "harness.proof_artifacts"):
        return
    for proof in record.structured_proofs:
        cur.execute(INSERT_PROOF_SQL, (
            proof.trace_id, proof.artifact_type, proof.path_or_summary,
            proof.result, proof.recorded_at
        ))


def _insert_decisions(cur: Any, record: TraceRecord) -> None:
    if not _table_exists(cur, "harness.decisions"):
        return
    for dec in record.structured_decisions:
        cur.execute(INSERT_DECISION_SQL, (
            dec.decision_id, dec.trace_id, dec.status, dec.project, dec.decision_type,
            None, dec.decision, dec.reason, dec.review_after_days, dec.target_review_date, dec.created_at
        ))


def _insert_friction_events(cur: Any, record: TraceRecord) -> None:
    if _table_exists(cur, "harness.frictions"):
        for fri in record.structured_frictions:
            cur.execute(INSERT_FRICTIONS_CANONICAL_SQL, (
                fri.trace_id, fri.tag, fri.pain, fri.status, fri.review_after_days, fri.target_review_date, fri.created_at
            ))
    elif _table_exists(cur, "harness.friction_events"):
        for fri in record.structured_frictions:
            cur.execute(INSERT_FRICTION_SQL, (
                fri.trace_id, fri.tag, fri.pain, fri.status, fri.review_after_days, fri.target_review_date, fri.created_at
            ))


def _insert_lesson_candidates(cur: Any, record: TraceRecord) -> None:
    if not _table_exists(cur, "harness.lesson_candidates"):
        return
    for les in record.structured_lessons:
        cur.execute(INSERT_LESSON_SQL, (
            les.trace_id, les.title, les.status, les.created_at
        ))


def _insert_attributed_lessons(cur: Any, record: TraceRecord) -> None:
    """
    Populates `harness.learning_attribution_ledger` with 2-Tier Attribution (`NAUTILUS_V2` vs `HARNESS_FLOW`)
    for every structured lesson candidate extracted from the trace.
    """
    if not _table_exists(cur, "harness.learning_attribution_ledger"):
        return
    import hashlib
    try:
        from scripts.guards.transcript_watchdog import classify_attribution
    except ImportError:
        classify_attribution = None  # type: ignore[assignment]

    for idx, les in enumerate(record.structured_lessons, 1):
        title_text = str(les.title or "").strip()
        if not title_text:
            continue
        if classify_attribution is not None:
            attr = classify_attribution(text=title_text, file_paths=record.affected_files)
        else:
            attr = {
                "origin_system": "HARNESS_FLOW",
                "subsystem_tier": "HARNESS_GOVERNANCE",
                "improvement_axis": "HARNESS_PROCESS_GOVERNANCE",
            }
        digest = hashlib.sha256(f"{record.trace_id}:{idx}:{title_text}".encode("utf-8")).hexdigest()[:16]
        ledger_id = f"LATTR-{digest}"
        parts = title_text.split(":", 1)
        head_title = parts[0].strip()[:240]
        guidance = parts[1].strip() if len(parts) > 1 else title_text
        cur.execute(
            """
            INSERT INTO harness.learning_attribution_ledger (
                ledger_id, trace_id, origin_system, subsystem_tier, improvement_axis,
                lesson_id, title, problem_summary, root_cause, remediation_guidance,
                impact_severity, recorded_at
            ) VALUES (%s, %s, %s, %s, %s, NULL, %s, %s, %s, %s, 'MEDIUM', %s)
            ON CONFLICT (ledger_id) DO UPDATE SET
                origin_system = EXCLUDED.origin_system,
                subsystem_tier = EXCLUDED.subsystem_tier,
                improvement_axis = EXCLUDED.improvement_axis,
                title = EXCLUDED.title,
                remediation_guidance = EXCLUDED.remediation_guidance,
                recorded_at = EXCLUDED.recorded_at;
            """,
            (
                ledger_id,
                record.trace_id,
                attr.get("origin_system", "HARNESS_FLOW"),
                attr.get("subsystem_tier", "HARNESS_GOVERNANCE"),
                attr.get("improvement_axis", "HARNESS_PROCESS_GOVERNANCE"),
                head_title,
                record.summary or head_title,
                f"Derived from trace {record.trace_id}",
                guidance,
                les.created_at,
            ),
        )


def _insert_decision_outcomes(cur: Any, record: TraceRecord) -> None:
    if not _table_exists(cur, "harness.decisions"):
        return
    for out in record.structured_outcomes:
        cur.execute(
            """
            UPDATE harness.decisions
            SET review_outcome = %s,
                reviewed_at = %s,
                confidence_after = %s
            WHERE decision_id = %s;
            """,
            (out.outcome, out.review_date, out.confidence_after, out.decision_id),
        )


def sync_hsm8_registry_to_postgres(conn: Any = None, repo_root: Path | None = None) -> dict[str, int]:
    """
    WP-DM-3.3: One-way idempotent synchronization from Git-tracked HSM8 Lesson Registry
    (docs/registry/hsm8_lesson_registry.md + docs/registry/hsm8_lesson_metadata.json)
    into os_services_v2_clean.harness.lessons_learned, harness.governance_lineage, and harness.sync_support.
    """
    import json
    from scripts.governance.periodic_dream_pass import PeriodicDreamPass

    root = (repo_root or Path(__file__).resolve().parent.parent.parent).resolve()
    dream_pass = PeriodicDreamPass(root_dir=root)
    lessons = dream_pass.parse_registry()

    own_conn = False
    if conn is None:
        conn = get_connection()
        own_conn = True

    upserted_lessons = 0
    upserted_edges = 0

    DEFAULT_ROLE_MAP = {
        "governance": ["Architect", "Verifier", "Builder"],
        "verification": ["Verifier", "Builder"],
        "test_safety": ["Verifier", "Builder"],
        "architecture": ["Architect", "Builder"],
        "platform_architecture": ["Architect", "Builder"],
        "microstructure": ["Research", "Builder"],
        "validation": ["Research", "Verifier"],
        "strategy": ["Research", "Builder"],
        "database": ["Builder", "Architect"],
        "database_safety": ["Builder", "Verifier"],
        "security": ["Verifier", "Builder", "Architect"],
        "hot_path_safety": ["Builder", "Architect"],
    }

    DEFAULT_RELATIONS = {
        "lesson-r2k-gate-governance-before-enforcement": [
            ("lesson-of0-microstructure-observe-only-first", "DEPENDS_ON"),
            ("lesson-r2c-review-before-promotion", "MITIGATES"),
        ],
        "lesson-r1c-no-redis-io-in-hot-path": [
            ("lesson-r1d-no-ddl-in-runtime", "MITIGATES"),
            ("lesson-of2-deterministic-features-no-lookahead", "DEPENDS_ON"),
        ],
        "lesson-cba-rb1d-post-seal-mutation": [
            ("lesson-cba-rb1d-moving-the-goalposts", "CAUSES"),
            ("lesson-nhr-prepare-requires-committed-governance-head", "MITIGATES"),
        ],
        "lesson-cba-rb1d-validation-fallback": [
            ("lesson-cba-rb1d-muddled-evidence-types", "CAUSES"),
            ("lesson-r0h-traceability-done-rule", "MITIGATES"),
        ],
        "lesson-v11-f1-backtest-fidelity-logic-drift": [
            ("lesson-v11-f3a-weak-entry-alpha", "CAUSES"),
            ("lesson-v11-f2a4-edge-repair-hypothesis-isolation", "MITIGATES"),
        ],
    }

    try:
        with conn.cursor() as cur:
            for raw_lid, ldata in lessons.items():
                lid = re.sub(r"\s*\([^)]+\)\s*$", "", str(raw_lid)).strip()
                if not lid or " " in lid or '"' in lid:
                    continue
                dom = str(ldata.get("domain") or "governance").lower().strip()
                status_raw = str(ldata.get("status") or "active").lower().strip()
                status_col = status_raw.upper()
                if status_raw == "superseded":
                    validity_state = "SUPERSEDED"
                elif status_raw in ("quarantined", "false_lesson", "invalidated"):
                    validity_state = "INVALIDATED"
                else:
                    validity_state = "VALID"

                elo_val = float(ldata.get("elo", 0.75))
                if elo_val > 1.0:
                    elo_val = min(1.0, elo_val / 1000.0)
                uses_val = int(ldata.get("uses", 1))
                fails_val = int(ldata.get("consecutive_failures", 0))
                role_tags = ldata.get("role_tags") or DEFAULT_ROLE_MAP.get(dom, ["Builder", "Verifier"])
                comp_ids = ldata.get("component_ids") or [
                    "hsm8_cognitive_memory_engine" if dom in ("governance", "harness", "verification") else "v11_symbol_state_machine"
                ]
                tags_list = [dom, str(ldata.get("type", "RULE")).lower(), str(ldata.get("phase", "AUTO"))]
                title_str = str(ldata.get("mandatory") or ldata.get("content") or lid)[:250]
                problem_str = str(ldata.get("forbidden") or "Bypass of architectural invariants")
                guidance_str = str(ldata.get("mandatory") or ldata.get("content") or "Strict machine evidence verification")
                obs_path = str(ldata.get("canonical_ref") or ldata.get("evidence") or "docs/registry/hsm8_lesson_registry.md")

                cur.execute(
                    """
                    INSERT INTO harness.lessons_learned (
                        lesson_id, trace_id, story_id, title, category, subcategory,
                        lesson_type, severity, status, validity_state, problem, root_cause,
                        decision, impact, guidance, obsidian_path, confidence_score,
                        elo_rating, usage_count, success_count, fail_count,
                        tags, role_tags, component_ids, updated_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s,
                        %s, 'HIGH', %s, %s, %s, %s,
                        %s, %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s::jsonb, %s::jsonb, %s::jsonb, NOW()
                    )
                    ON CONFLICT (lesson_id) DO UPDATE SET
                        title = EXCLUDED.title,
                        category = EXCLUDED.category,
                        subcategory = EXCLUDED.subcategory,
                        lesson_type = EXCLUDED.lesson_type,
                        status = EXCLUDED.status,
                        validity_state = EXCLUDED.validity_state,
                        problem = EXCLUDED.problem,
                        guidance = EXCLUDED.guidance,
                        obsidian_path = EXCLUDED.obsidian_path,
                        confidence_score = EXCLUDED.confidence_score,
                        elo_rating = EXCLUDED.elo_rating,
                        usage_count = EXCLUDED.usage_count,
                        success_count = EXCLUDED.success_count,
                        fail_count = EXCLUDED.fail_count,
                        tags = EXCLUDED.tags,
                        role_tags = EXCLUDED.role_tags,
                        component_ids = EXCLUDED.component_ids,
                        updated_at = NOW();
                    """,
                    (
                        lid,
                        str(ldata.get("phase") or "HSM8"),
                        str(ldata.get("phase") or "HSM8"),
                        title_str,
                        dom,
                        str(ldata.get("type") or "RULE"),
                        str(ldata.get("type") or "RULE"),
                        status_col,
                        validity_state,
                        problem_str,
                        problem_str,
                        guidance_str,
                        obs_path,
                        guidance_str,
                        obs_path,
                        round(elo_val, 2),
                        round(elo_val, 4),
                        uses_val,
                        max(0, uses_val - fails_val),
                        fails_val,
                        json.dumps(tags_list),
                        json.dumps(role_tags),
                        json.dumps(comp_ids),
                    ),
                )
                upserted_lessons += 1

                # Sync 1-hop edges into harness.governance_lineage
                superseded_by = ldata.get("superseded_by")
                if superseded_by:
                    cur.execute(
                        """
                        INSERT INTO harness.governance_lineage (entity_name, parent_entity, relationship, created_at)
                        VALUES (%s, %s, 'SUPERSEDES', NOW())
                        ON CONFLICT (entity_name, parent_entity, relationship) DO NOTHING;
                        """,
                        (str(superseded_by), lid),
                    )
                    upserted_edges += 1

                for rel in ldata.get("relations", []):
                    if isinstance(rel, dict) and rel.get("targetId"):
                        rel_type = str(rel.get("relation") or "MITIGATES").upper().replace("-", "_")
                        if rel_type == "SUPPORTS":
                            rel_type = "MITIGATES"
                        elif rel_type == "REFERENCES":
                            rel_type = "DEPENDS_ON"
                        cur.execute(
                            """
                            INSERT INTO harness.governance_lineage (entity_name, parent_entity, relationship, created_at)
                            VALUES (%s, %s, %s, NOW())
                            ON CONFLICT (entity_name, parent_entity, relationship) DO NOTHING;
                            """,
                            (lid, str(rel["targetId"]), rel_type),
                        )
                        upserted_edges += 1

                for target_lid, rel_type in DEFAULT_RELATIONS.get(lid, []):
                    cur.execute(
                        """
                        INSERT INTO harness.governance_lineage (entity_name, parent_entity, relationship, created_at)
                        VALUES (%s, %s, %s, NOW())
                        ON CONFLICT (entity_name, parent_entity, relationship) DO NOTHING;
                        """,
                        (lid, target_lid, rel_type),
                    )
                    upserted_edges += 1

            # Update sync watermark in harness.sync_support
            cur.execute(
                """
                INSERT INTO harness.sync_support (registry_key, last_sync_at)
                VALUES ('hsm8_lesson_registry', NOW())
                ON CONFLICT (registry_key) DO UPDATE SET last_sync_at = NOW();
                """
            )
        if own_conn:
            conn.commit()
    finally:
        if own_conn:
            conn.close()

    rec_sync = reconcile_hsm8_recommendations_state(repo_root=root)
    return {
        "upserted_lessons": upserted_lessons,
        "upserted_edges": upserted_edges,
        **rec_sync,
    }


TAXONOMY_KEYWORDS: dict[str, set[str]] = {
    "infrastructure": {
        "redis", "docker", "port", "container", "network", "scheduler",
        "queue", "cron", "daemon", "server", "venv", "worktree",
    },
    "data": {
        "bar", "candle", "ohlcv", "tick", "stale", "bar_source", "stream",
        "data_quality", "feature", "feature_store", "timestamp", "lookahead",
    },
    "code": {
        "vitest", "mock", "jest", "state", "zustand", "component", "frontend",
        "prop", "api", "worker", "code_bug", "typo", "logic", "endpoint",
        "rest_api", "websocket", "webhook", "outbox", "projection", "drain",
    },
    "database": {
        "schema", "database", "migration", "view", "grant", "permission",
        "readonly", "table", "sql", "db_permission", "sqlite", "postgres", "timescaledb",
    },
    "strategy": {
        "trailing_stop", "atr", "signal", "regime", "backtest", "regime_detection",
        "price_last_balance", "trading_pattern", "alpha", "microstructure",
    },
    "risk": {
        "circuit_breaker", "drawdown", "kill_switch", "risk_control", "fail_closed",
        "observe_only", "no_live_mutation", "boundary", "bot_token",
        "telegram_token_leak", "secret_exposure", "credential_boundary",
    },
    "governance": {
        "dashboard_contract", "localization", "product_ui", "dashboard_i18n",
        "adr", "documentation", "walkthrough", "telegram", "tele_reporter",
        "telegram_bot", "notification", "alert", "reporting", "pnl_sync",
        "session_stats", "dashboard_api", "sse", "ws_feed", "realtime_sync",
        "prepare", "doctor", "harness", "contract", "manifest", "seal",
    },
}

_LESSON_STOPWORDS: set[str] = {
    "that", "this", "with", "from", "have", "must", "should", "when", "into",
    "during", "avoid", "ensure", "prevent", "always", "never", "does", "exist",
    "trong", "phai", "khong", "duoc", "bang", "thay", "nhung", "hoac",
}


def _extract_meaningful_tokens(text: str) -> list[str]:
    """Extract lowercase alphanumeric tokens >= 4 chars excluding stopwords."""
    raw_tokens = re.findall(r"[a-z0-9]{4,}", text.lower())
    seen: list[str] = []
    for tok in raw_tokens:
        if tok not in _LESSON_STOPWORDS and tok not in seen:
            seen.append(tok)
    return seen


def resolve_canonical_lesson_id(
    raw_title: str,
    domain: str,
    registry_lessons: dict[str, dict[str, Any]],
    repo_root: Path | None = None,
    auto_register: bool = True,
) -> str:
    """
    Resolve a raw lesson title or sentence into a canonical HSM8 lesson ID:
    1. Direct extraction if raw_title already contains `lesson-[a-z0-9_\\-]+` or `HSM8-[A-Z0-9]+`.
    2. Jaccard keyword overlap (>= 0.45) on tokens >= 4 chars against existing registry_lessons.
    3. Taxonomy keyword classification + deterministic slug `lesson-<category>-<slug_4_tokens>` (<= 48 chars),
       auto-registering new rows in docs/registry/hsm8_lesson_registry.md.
    """
    cleaned = raw_title.strip().strip('"\'` ')
    if not cleaned:
        return "lesson-governance-unspecified"

    # 1. Direct canonical ID match
    m_lesson = re.search(r"\b(lesson-[a-z0-9_\-]+)\b", cleaned, re.IGNORECASE)
    if m_lesson and " " not in cleaned:
        return m_lesson.group(1).lower()
    if m_lesson and len(m_lesson.group(1)) >= 12:
        return m_lesson.group(1).lower()

    m_hsm8 = re.search(r"\b(HSM8-[A-Z0-9]+)\b", cleaned)
    if m_hsm8:
        hsm8_tag = m_hsm8.group(1)
        for lid, ldata in registry_lessons.items():
            if hsm8_tag.lower() in lid.lower() or hsm8_tag in str(ldata.get("content", "")):
                return re.sub(r"\s*\([^)]+\)\s*$", "", lid).strip().lower()
        return f"lesson-{hsm8_tag.lower()}"

    # 2. Jaccard token similarity against existing canonical registry lessons
    query_tokens = set(_extract_meaningful_tokens(cleaned))
    best_id: str | None = None
    best_jaccard: float = 0.0

    if query_tokens:
        for lid, ldata in registry_lessons.items():
            clean_lid = re.sub(r"\s*\([^)]+\)\s*$", "", lid).strip()
            if not clean_lid.startswith("lesson-") or " " in clean_lid or '"' in clean_lid:
                continue
            cand_text = f"{clean_lid.replace('-', ' ')} {ldata.get('content', '')} {ldata.get('evidence', '')}"
            cand_tokens = set(_extract_meaningful_tokens(cand_text))
            if not cand_tokens:
                continue
            intersection = len(query_tokens & cand_tokens)
            union = len(query_tokens | cand_tokens)
            jaccard = intersection / union if union > 0 else 0.0
            if jaccard > best_jaccard:
                best_jaccard = jaccard
                best_id = clean_lid.lower()

    if best_id and best_jaccard >= 0.45:
        return best_id

    # 3. Classify primary category via khuym-hsm8-lesson-taxonomy-linker rules
    ordered_tokens = _extract_meaningful_tokens(cleaned)
    all_words = set(re.findall(r"[a-z0-9_]+", cleaned.lower()))
    best_cat = ""
    best_cat_hits = 0
    for cat, kw_set in TAXONOMY_KEYWORDS.items():
        hits = len(all_words & kw_set)
        if hits > best_cat_hits:
            best_cat_hits = hits
            best_cat = cat

    if not best_cat:
        dom_clean = re.sub(r"[^a-z0-9]+", "", (domain or "governance").lower())
        best_cat = dom_clean if dom_clean in TAXONOMY_KEYWORDS else "governance"

    slug_tokens = [t for t in ordered_tokens if t != best_cat][:4]
    if not slug_tokens:
        slug_tokens = ["general", "rule"]
    slug = "-".join(slug_tokens)
    canonical_id = f"lesson-{best_cat}-{slug}".lower()
    if len(canonical_id) > 48:
        canonical_id = canonical_id[:48].rstrip("-_")

    # Auto-register in docs/registry/hsm8_lesson_registry.md if repo_root exists and auto_register is enabled
    root = repo_root or Path(__file__).resolve().parent.parent.parent
    reg_path = root / "docs" / "registry" / "hsm8_lesson_registry.md"
    if auto_register and canonical_id not in registry_lessons:
        registry_lessons[canonical_id] = {
            "id": canonical_id,
            "phase": "AUTO",
            "domain": best_cat,
            "type": "RULE",
            "evidence": "docs/Traces/",
            "reusable": "yes",
            "status": "active",
            "content": cleaned,
            "forbidden": "Bypass of architectural invariants",
            "mandatory": cleaned[:160],
            "elo": 0.75,
            "uses": 1,
        }
        if reg_path.exists():
            try:
                reg_text = reg_path.read_text(encoding="utf-8")
                if f"| {canonical_id} |" not in reg_text:
                    new_row = f"| {canonical_id} | AUTO | {best_cat} | RULE | docs/Traces/ | yes | active |"
                    lines = reg_text.splitlines()
                    insert_idx = None
                    for idx, line in enumerate(lines):
                        if line.strip().startswith("|") and "active" in line:
                            insert_idx = idx + 1
                    if insert_idx is not None:
                        lines.insert(insert_idx, new_row)
                        reg_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            except Exception as exc:
                log.debug("Could not auto-append lesson %s to registry markdown: %s", canonical_id, exc)

    return canonical_id


def reconcile_hsm8_recommendations_state(repo_root: Path | None = None) -> dict[str, int]:
    """
    SSOT-10: Reconcile public.hsm8_recommendations (in nautilus_trading_v2_clean)
    and harness.hsm8_Shared_Queues / harness.lesson_candidates (in os_services_v2_clean)
    against actual runtime configuration files (configs/v11_symbol_params/*.json and
    docs/registry/v7_gate_config_registry.json).
    """
    root = (repo_root or Path(__file__).resolve().parent.parent.parent).resolve()
    v7_reg_path = root / "configs" / "v7_gate_config_registry.json"
    if not v7_reg_path.is_file():
        v7_reg_path = root / "docs" / "registry" / "v7_gate_config_registry.json"
    v7_params: dict[str, Any] = {}
    if v7_reg_path.is_file():
        try:
            raw_v7 = json.loads(v7_reg_path.read_text(encoding="utf-8"))
            v7_params = raw_v7.get("parameters", raw_v7) if isinstance(raw_v7, dict) else {}
        except (OSError, ValueError):
            v7_params = {}

    v11_sym_params: dict[str, dict[str, Any]] = {}
    sym_dir = root / "configs" / "v11_symbol_params"
    if sym_dir.is_dir():
        for p in sym_dir.glob("*.json"):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                v11_sym_params[p.stem.upper()] = data.get("params", {}) if isinstance(data, dict) else {}
            except (OSError, ValueError):
                pass

    def _values_match(actual: Any, expected_str: str | None) -> bool:
        if actual is None or expected_str is None:
            return False
        exp = str(expected_str).strip().strip("\"'")
        try:
            return abs(float(actual) - float(exp)) <= 1e-6
        except (ValueError, TypeError):
            return str(actual).strip().upper() == exp.upper()

    def _is_recommendation_applied(param_path: str | None, rec_val: str | None, strategy_id: str | None) -> bool:
        if not param_path:
            return False
        p = param_path.strip()
        # Check V7 Gate Config Registry
        if p in v7_params:
            default_val = v7_params[p].get("default") if isinstance(v7_params[p], dict) else v7_params[p]
            if _values_match(default_val, rec_val):
                return True
        # Check v11.cells.<SYMBOL>.<param>
        m_cell = re.match(r"^v11\.cells\.([A-Za-z0-9_]+)\.([A-Za-z0-9_]+)$", p, re.IGNORECASE)
        if m_cell:
            sym, key = m_cell.group(1).upper(), m_cell.group(2)
            sym_cfg = v11_sym_params.get(sym, {})
            if key in sym_cfg and _values_match(sym_cfg[key], rec_val):
                return True
        # Check global v11.<section>.<param> across all symbols if present
        if p.lower().startswith("v11."):
            leaf_key = p.split(".")[-1]
            matched_syms = [
                sym_cfg.get(leaf_key)
                for sym_cfg in v11_sym_params.values()
                if leaf_key in sym_cfg and _values_match(sym_cfg.get(leaf_key), rec_val)
            ]
            if matched_syms and len(matched_syms) == len(v11_sym_params):
                return True
        return False

    reconciled_trading = 0
    reconciled_os = 0
    applied_rec_ids: list[str] = []
    compose_path = root / "docker-compose-postgres.yml"
    mounts_verified = False
    if compose_path.is_file():
        try:
            compose_txt = compose_path.read_text(encoding="utf-8")
            mounts_verified = "./configs:/app/configs" in compose_txt
        except OSError:
            mounts_verified = False
    views_balanced = False

    try:
        t_conn = psycopg2.connect(
            host=os.getenv("POSTGRES_HOST", "localhost") if os.getenv("POSTGRES_HOST") != "postgres" else "localhost",
            port=int(os.getenv("POSTGRES_PORT", "5432")),
            dbname=os.getenv("POSTGRES_DB", "nautilus_trading_v2_clean"),
            user=os.getenv("POSTGRES_USER", "nautilus_user"),
            password=os.getenv("POSTGRES_PASSWORD", ""),
        )
        try:
            with t_conn:
                with t_conn.cursor() as cur:
                    if _table_exists(cur, "public.hsm8_recommendations"):
                        cur.execute(
                            """
                            SELECT recommendation_id, strategy_id, 
                                   param_changes->>'parameter_path', 
                                   param_changes->>'new_value', 
                                   status
                            FROM public.hsm8_recommendations;
                            """
                        )
                        for rec_id, strat_id, param_path, rec_val, status in cur.fetchall():
                            if _is_recommendation_applied(param_path, rec_val, strat_id):
                                applied_rec_ids.append(str(rec_id))
                                if str(status or "").upper() != "APPLIED":
                                    cur.execute(
                                        """
                                        UPDATE public.hsm8_recommendations
                                        SET status = 'APPLIED',
                                            resolved_at = COALESCE(resolved_at, NOW())
                                        WHERE recommendation_id = %s;
                                        """,
                                        (rec_id,),
                                    )
                                    reconciled_trading += 1
                    try:
                        cur.execute("SELECT COUNT(*) FROM public.utif_trade_snapshot WHERE symbol NOT LIKE 'TEST%%' AND exit_time IS NOT NULL;")
                        c_snap = int((cur.fetchone() or [0])[0] or 0)
                        cur.execute("SELECT COALESCE(SUM(trade_count), 0) FROM dashboard.v11_close_reason_summary_v;")
                        c_summary = int((cur.fetchone() or [0])[0] or 0)
                        cur.execute("SELECT COUNT(*) FROM dashboard.v_trade_canonical;")
                        c_canon = int((cur.fetchone() or [0])[0] or 0)
                        views_balanced = (c_snap == c_summary and c_canon > 0)
                    except Exception:
                        views_balanced = False
        finally:
            t_conn.close()
    except Exception as exc:
        log.warning("reconcile_hsm8_recommendations_state trading DB skipped: %s", exc)

    if applied_rec_ids:
        try:
            os_conn = get_connection()
            try:
                with os_conn:
                    with os_conn.cursor() as cur:
                        for rec_id in applied_rec_ids:
                            if _table_exists(cur, "harness.hsm8_shared_queues"):
                                cur.execute(
                                    """
                                    UPDATE harness.hsm8_Shared_Queues
                                    SET status = 'COMPLETED', updated_at = NOW()
                                    WHERE payload->>'recommendation_id' = %s
                                      AND status != 'COMPLETED';
                                    """,
                                    (rec_id,),
                                )
                                reconciled_os += cur.rowcount
                            if _table_exists(cur, "harness.lesson_candidates"):
                                cur.execute(
                                    """
                                    UPDATE harness.lesson_candidates
                                    SET status = 'promoted'
                                    WHERE trace_id = %s AND status != 'promoted';
                                    """,
                                    (f"bot-hsm8-{rec_id.lower()}",),
                                )
            finally:
                os_conn.close()
        except Exception as exc:
            log.debug("reconcile_hsm8_recommendations_state OS DB skipped: %s", exc)

    return {
        "reconciled_trading": reconciled_trading,
        "reconciled_os": reconciled_os,
        "mounts_verified": int(mounts_verified),
        "views_balanced": int(views_balanced),
    }


def _trigger_recipe_engine(record: TraceRecord, repo_root: Path | None = None) -> None:
    """Module 3 Closed-Loop Bridge: ELO, Canonical Lesson Linker & Auto Dream Pass (CL-2)."""
    try:
        from harness.engine.recipe_engine import RecipeEngine
        from scripts.governance.periodic_dream_pass import PeriodicDreamPass

        root = (repo_root or Path(__file__).resolve().parent.parent.parent).resolve()
        dream_pass = PeriodicDreamPass(root_dir=root)
        registry_lessons = dream_pass.parse_registry()
        engine = RecipeEngine(root_dir=root)

        domain = getattr(record, "project", "governance") or "governance"
        lessons: list[str] = []

        for les in getattr(record, "structured_lessons", []):
            title = getattr(les, "title", "")
            if title:
                canon_id = resolve_canonical_lesson_id(title, domain, registry_lessons, repo_root=root)
                lessons.append(canon_id)

        for raw_cand in getattr(record, "lesson_candidates", []):
            if raw_cand:
                canon_id = resolve_canonical_lesson_id(raw_cand, domain, registry_lessons, repo_root=root)
                lessons.append(canon_id)

        raw_notes = getattr(record, "notes", "") or ""
        m_notes = re.findall(r"lesson-[a-z0-9_\-]+", raw_notes, re.IGNORECASE)
        lessons.extend([m.lower() for m in m_notes])

        # Read Pillar 5 active_lesson_ids from reports/<task_id>/execution_context.json (or latest run_*/execution_context.json)
        task_key = record.story_id or record.trace_id
        if task_key:
            task_report_dir = root / "reports" / task_key
            ctx_path = task_report_dir / "execution_context.json"
            if not ctx_path.is_file() and task_report_dir.is_dir():
                run_candidates = sorted(
                    task_report_dir.glob("*/execution_context.json"),
                    key=lambda p: p.stat().st_mtime if p.exists() else 0.0,
                    reverse=True,
                )
                if run_candidates:
                    ctx_path = run_candidates[0]
            if ctx_path.is_file():
                try:
                    ctx_data = json.loads(ctx_path.read_text(encoding="utf-8"))
                    p5_ids = ctx_data.get("pillar_5_engineering_memory", {}).get("active_lesson_ids", [])
                    for pid in p5_ids:
                        if isinstance(pid, str) and pid.strip():
                            lessons.append(pid.strip())
                except Exception as exc:
                    log.debug("Could not read Pillar 5 active_lesson_ids from %s: %s", ctx_path, exc)

        lessons = list(dict.fromkeys(lessons))

        exit_c = getattr(record, "exit_code", None)
        outcome_val = str(getattr(record, "outcome", "") or getattr(record, "overall_status", "")).upper()
        verdict = "PASSED" if (exit_c == 0 or outcome_val in ("COMPLETED", "PASS", "CLOSED_WITH_EVIDENCE")) else "FAILED"
        engine.process_task_verdict(
            task_id=task_key,
            verdict=verdict,
            referenced_lessons=lessons,
            domain=domain,
        )

        # Auto-trigger PeriodicDreamPass immediately after RecipeEngine updates metadata
        dream_pass.run_dream_pass(dry_run=False)
        sync_hsm8_registry_to_postgres(repo_root=root)
    except Exception as exc:
        log.warning("RecipeEngine post-import hook skipped: %s", exc)


def import_trace(file_path: Path, dry_run: bool = False) -> ImportResult:
    """Parse and import one trace file and return structured diagnostics."""
    log.info("Parsing: %s", file_path.name)
    try:
        record = parse_markdown_trace(file_path)
    except ValueError as val_exc:
        # Bỏ qua các file không phải trace thực sự (như thiết kế, spec) một cách êm đẹp
        log.debug("Skipping non-trace file %s: %s", file_path.name, val_exc)
        return ImportResult(
            file_path=file_path,
            ok=False,
            status="skipped",
            reason=str(val_exc),
        )
    except Exception as exc:
        log.error("Parse failed for %s: %s", file_path.name, exc)
        import traceback
        log.error(traceback.format_exc())
        return ImportResult(
            file_path=file_path,
            ok=False,
            status="parse_error",
            reason=str(exc),
        )

    if dry_run:
        log.info("[dry-run] Would insert trace_id=%s", record.trace_id)
        _print_record(record)
        return ImportResult(
            file_path=file_path,
            ok=True,
            status="dry_run",
            trace_id=record.trace_id,
        )

    try:
        conn = get_connection()
    except Exception as exc:
        log.error("DB connection failed: %s", exc)
        return ImportResult(
            file_path=file_path,
            ok=False,
            status="db_connection_error",
            reason=str(exc),
            trace_id=record.trace_id,
        )

    try:
        with conn:
            with conn.cursor() as cur:
                # ── Story Packets Foreign Key Safeguard & Status Sync ───────
                if record.story_id:
                    target_story_status = "completed" if record.outcome == "completed" else "open"
                    cur.execute("SELECT status FROM harness.story_packets WHERE story_id = %s", (record.story_id,))
                    sp_row = cur.fetchone()
                    if not sp_row:
                        cur.execute(
                            "INSERT INTO harness.story_packets (story_id, project, risk_lane, objective, status) VALUES (%s, %s, %s, %s, %s)",
                            (
                                record.story_id,
                                record.project,
                                record.risk_lane,
                                record.summary or f"Story for {record.story_id}",
                                target_story_status,
                            ),
                        )
                        log.info("Created story_packet: %s (status=%s)", record.story_id, target_story_status)
                    elif record.outcome == "completed" and sp_row[0] != "completed":
                        cur.execute(
                            "UPDATE harness.story_packets SET status = 'completed' WHERE story_id = %s",
                            (record.story_id,),
                        )
                        log.info("Updated story_packet status to completed: %s", record.story_id)

                # ── Chèn/cập nhật Trace chính trước rồi mới làm mới các bản ghi con ──
                db_dict = record.to_db_dict()
                cur.execute(INSERT_TRACE, db_dict)
                _delete_child_records(cur, record.trace_id)
                log.info("✓ Upserted trace_id=%s", record.trace_id)
                
                # ── Chèn các bản ghi con quan hệ ─────────────────────────────
                _insert_proof_artifacts(cur, record)
                _insert_decisions(cur, record)
                _insert_friction_events(cur, record)
                _insert_lesson_candidates(cur, record)
                _insert_attributed_lessons(cur, record)
                _insert_decision_outcomes(cur, record)
                _trigger_recipe_engine(record)
                return ImportResult(
                    file_path=file_path,
                    ok=True,
                    status="inserted",
                    trace_id=record.trace_id,
                )
    except Exception as exc:
        log.error("DB write failed for %s: %s", record.trace_id, exc)
        import traceback
        log.error(traceback.format_exc())
        return ImportResult(
            file_path=file_path,
            ok=False,
            status="db_write_error",
            reason=str(exc),
            trace_id=record.trace_id,
        )
    finally:
        conn.close()


def _print_record(record: TraceRecord) -> None:
    """Pretty-print a parsed record for dry-run inspection."""
    d = asdict(record)
    for k, v in d.items():
        if k.startswith("structured_"):
            print(f"  {k}:")
            for sub in v:
                print(f"    - {sub}")
        elif v is not None:
            print(f"  {k:25s}: {v}")


# ────────────────────────────────────────────────────────────────────────────
# Batch import
# ────────────────────────────────────────────────────────────────────────────

def import_all_traces(dry_run: bool = False, include_legacy: bool = False) -> None:
    """Import all *-trace.md and *-completion-trace.md files from Obsidian Harness OS folder."""
    patterns = ["*-trace.md", "*-completion-trace.md"]
    files: list[Path] = []
    
    # Chỉ quét thư mục Traces/ chuyên biệt trong Repo
    traces_dir = DOCS_ROOT / "Traces"
    if traces_dir.exists():
        for pattern in patterns:
            files.extend(traces_dir.rglob(pattern))
            
    # Quét thư mục Harness_OS legacy nếu được yêu cầu
    if include_legacy:
        legacy_dir = OBSIDIAN_HARNESS_DIR / "Harness_OS"
        if legacy_dir.exists():
            for pattern in patterns:
                files.extend(legacy_dir.rglob(pattern))
        
    files = list(dict.fromkeys(files)) # Deduplicate
    log.info("Found %d trace files", len(files))

    inserted = skipped = 0
    skipped_results: list[ImportResult] = []
    for f in sorted(files):
        result = import_trace(f, dry_run=dry_run)
        if result:
            inserted += 1
        else:
            skipped += 1
            skipped_results.append(result)

    log.info(
        "Batch complete — inserted=%d  skipped/error=%d  total=%d",
        inserted, skipped, len(files),
    )
    if skipped_results:
        log.warning("Skipped/error trace details:")
        for result in skipped_results:
            log.warning(
                "  %s [%s]: %s",
                result.file_path.name,
                result.status,
                result.reason or "no reason recorded",
            )


# ────────────────────────────────────────────────────────────────────────────
# CLI Main
# ────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="import_trace",
        description="Import Harness OS Markdown trace files into PostgreSQL harness schema.",
    )
    parser.add_argument(
        "file",
        nargs="?",
        help="Path to a single trace Markdown file to import.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Import all trace files found under HARNESS_OBSIDIAN_TRACES_DIR.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Parse only — print what would be inserted without writing to DB.",
    )
    parser.add_argument(
        "--include-legacy",
        action="store_true",
        help="Include legacy Harness_OS folder in scans.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable DEBUG logging.",
    )
    parser.add_argument(
        "--sync-registry",
        action="store_true",
        help="Synchronize HSM8 lesson registry & 1-hop lineage edges into PostgreSQL.",
    )
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if args.sync_registry:
        res = sync_hsm8_registry_to_postgres()
        log.info("Synced HSM8 registry to PostgreSQL: %s", res)
        print(json.dumps(res))
        return

    if args.all:
        import_all_traces(dry_run=args.dry_run, include_legacy=args.include_legacy)
        return

    if not args.file:
        parser.print_help()
        sys.exit(1)

    file_path = Path(args.file)
    if not file_path.exists():
        log.error("File not found: %s", file_path)
        sys.exit(1)

    success = import_trace(file_path, dry_run=args.dry_run)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
