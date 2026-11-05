#!/usr/bin/env python3
"""
scripts/guards/transcript_watchdog.py
──────────────────────────────────────
Real-Time Transcript Contamination Watchdog & Execution Telemetry Auditor (WP7 / INV-MASTER-9).
Reads live conversation transcripts (transcript.jsonl), extracts actual tool executions,
calculates the Cognitive Contamination Index C_h in real-time, audits silent command failures,
latency bottlenecks, file-edit churn, and token-efficiency waste, generates concrete remediation
proposals, and optionally auto-appends empirical frictions/lessons into docs/Traces/<task_id>.md.
"""

from __future__ import annotations

import argparse
from datetime import datetime
from enum import Enum
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

# Add repo root to sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))
_HARNESS_SRC = REPO_ROOT / "harness" / "src"
if _HARNESS_SRC.is_dir() and str(_HARNESS_SRC) not in sys.path:
    sys.path.insert(0, str(_HARNESS_SRC))

from harness.engine.contamination_watchdog import ContaminationWatchdog

_SILENT_EXIT_CODE_RE = re.compile(r"(?:Command exited with code|Exit code:?)\s+([1-9]\d*)", re.IGNORECASE)
_READ_FILE_HEADER_RE = re.compile(r"Showing lines \d+-\d+ of \d+", re.IGNORECASE)


class SystemOrigin(str, Enum):
    NAUTILUS_V2 = "NAUTILUS_V2"
    HARNESS_FLOW = "HARNESS_FLOW"


class NautilusModule(str, Enum):
    MODULE_A = "MODULE_A"          # Data Plane & Storage SSOT
    MODULE_B = "MODULE_B"          # Strategy Core, Microstructure & Actors
    MODULE_C = "MODULE_C"          # Closed-Loop Learning, UTIF & Research
    MODULE_D = "MODULE_D"          # Observability, Telegram Alerts & Telemetry
    MODULE_E = "MODULE_E"          # Risk Gates, Portfolio & Execution Kernel
    PRESENTATION = "PRESENTATION"  # Web Dashboard, API Gateway & DTOs


class HarnessDomain(str, Enum):
    HARNESS_RUNTIME = "HARNESS_RUNTIME"
    HARNESS_GOVERNANCE = "HARNESS_GOVERNANCE"
    HARNESS_VERIFIERS = "HARNESS_VERIFIERS"
    HARNESS_INFRA = "HARNESS_INFRA"


class ImprovementAxis(str, Enum):
    STRATEGY_QUANT_LOGIC = "STRATEGY_QUANT_LOGIC"
    DATA_PLANE_STORAGE = "DATA_PLANE_STORAGE"
    OBSERVABILITY_TELEMETRY = "OBSERVABILITY_TELEMETRY"
    RISK_GATE_EXECUTION = "RISK_GATE_EXECUTION"
    PRESENTATION_API_UI = "PRESENTATION_API_UI"
    HARNESS_PROCESS_GOVERNANCE = "HARNESS_PROCESS_GOVERNANCE"
    HARNESS_VERIFIERS_PREFLIGHT = "HARNESS_VERIFIERS_PREFLIGHT"
    INFRA_CICD_AUTOMATION = "INFRA_CICD_AUTOMATION"


def classify_attribution(
    text: str = "",
    file_paths: list[str] | None = None,
) -> dict[str, str]:
    """
    Deterministically classifies an execution event, friction tag, or lesson candidate
    into the 2-Tier Attribution Taxonomy (`NAUTILUS_V2` vs `HARNESS_FLOW`).
    """
    paths = [str(p).strip().replace("\\", "/") for p in (file_paths or []) if p]
    if paths:
        try:
            from nautilus_harness_runtime.application.domain_graph_resolver import DomainGraphResolver
            resolver = DomainGraphResolver(REPO_ROOT)
            for p in paths:
                attr = resolver.resolve_file_attribution(p)
                if attr.get("origin_system") == SystemOrigin.NAUTILUS_V2.value:
                    return attr
            return resolver.resolve_file_attribution(paths[0])
        except Exception:
            pass

    lower = (text or "").lower()

    # Check Nautilus V2 quantitative / trading keywords first when explicitly about trading modules
    if any(
        kw in lower
        for kw in (
            "v7_refactored",
            "v11_portfolio",
            "composite_gate",
            "hawkes",
            "trailing_stop",
            "valid_exit_reasons",
            "microstructure",
            "signal",
            "regime",
            "atr",
        )
    ):
        return {
            "origin_system": SystemOrigin.NAUTILUS_V2.value,
            "subsystem_tier": NautilusModule.MODULE_B.value,
            "improvement_axis": ImprovementAxis.STRATEGY_QUANT_LOGIC.value,
            "canonical_domain": "strategy_runtime",
        }
    if any(kw in lower for kw in ("utif", "r7_research", "counterfactual", "sim2real", "calibration_engine")):
        return {
            "origin_system": SystemOrigin.NAUTILUS_V2.value,
            "subsystem_tier": NautilusModule.MODULE_C.value,
            "improvement_axis": ImprovementAxis.STRATEGY_QUANT_LOGIC.value,
            "canonical_domain": "research",
        }
    if any(kw in lower for kw in ("timescaledb", "market_data", "ohlcv", "orderbook_depth", "funding_rate", "hypertable")):
        return {
            "origin_system": SystemOrigin.NAUTILUS_V2.value,
            "subsystem_tier": NautilusModule.MODULE_A.value,
            "improvement_axis": ImprovementAxis.DATA_PLANE_STORAGE.value,
            "canonical_domain": "market_data",
        }
    if any(kw in lower for kw in ("final_risk_gate", "reconciliation_daemon", "drawdown", "kill_switch", "position_mutex")):
        return {
            "origin_system": SystemOrigin.NAUTILUS_V2.value,
            "subsystem_tier": NautilusModule.MODULE_E.value,
            "improvement_axis": ImprovementAxis.RISK_GATE_EXECUTION.value,
            "canonical_domain": "portfolio",
        }
    if any(kw in lower for kw in ("dashboard_api", "websocket", "fastapi", "frontend", "src/api")):
        return {
            "origin_system": SystemOrigin.NAUTILUS_V2.value,
            "subsystem_tier": NautilusModule.PRESENTATION.value,
            "improvement_axis": ImprovementAxis.PRESENTATION_API_UI.value,
            "canonical_domain": "dashboard",
        }
    if any(kw in lower for kw in ("telegram", "tele_reporter", "bilingual alert")):
        return {
            "origin_system": SystemOrigin.NAUTILUS_V2.value,
            "subsystem_tier": NautilusModule.MODULE_D.value,
            "improvement_axis": ImprovementAxis.OBSERVABILITY_TELEMETRY.value,
            "canonical_domain": "governance",
        }

    # Harness Flow classification
    if any(kw in lower for kw in ("aerospace_icd_guard", "anti_cheat_audit_guard", "checklist_guard", "architecture_guard", "verifier", "preflight")):
        return {
            "origin_system": SystemOrigin.HARNESS_FLOW.value,
            "subsystem_tier": HarnessDomain.HARNESS_VERIFIERS.value,
            "improvement_axis": ImprovementAxis.HARNESS_VERIFIERS_PREFLIGHT.value,
            "canonical_domain": "governance",
        }
    if any(kw in lower for kw in ("github actions", "cicd", "worktree", "crlf", "docker", "harness_pipeline.ps1")):
        return {
            "origin_system": SystemOrigin.HARNESS_FLOW.value,
            "subsystem_tier": HarnessDomain.HARNESS_INFRA.value,
            "improvement_axis": ImprovementAxis.INFRA_CICD_AUTOMATION.value,
            "canonical_domain": "governance",
        }
    if any(kw in lower for kw in ("harness-cli", "nautilus-harness-runtime", "runtime_registry", "pyinstaller")):
        return {
            "origin_system": SystemOrigin.HARNESS_FLOW.value,
            "subsystem_tier": HarnessDomain.HARNESS_RUNTIME.value,
            "improvement_axis": ImprovementAxis.HARNESS_PROCESS_GOVERNANCE.value,
            "canonical_domain": "governance",
        }

    return {
        "origin_system": SystemOrigin.HARNESS_FLOW.value,
        "subsystem_tier": HarnessDomain.HARNESS_GOVERNANCE.value,
        "improvement_axis": ImprovementAxis.HARNESS_PROCESS_GOVERNANCE.value,
        "canonical_domain": "governance",
    }


def _normalize_tracked_path(raw_path: str) -> str:
    """Normalize file paths from transcript args (strip extra quotes, collapse duplicate slashes)."""
    cleaned = str(raw_path).strip().strip("\"'")
    cleaned = cleaned.replace("\\", "/")
    cleaned = re.sub(r"/+", "/", cleaned)
    return cleaned


class AgentExecutionTelemetryExtractor:
    """
    Extracts empirical execution telemetry from Antigravity/Gemini transcript.jsonl:
    1. Silent command failures (`Command exited with code [1-9]\\d*` inside `status == "DONE"` steps,
       excluding read_file content false positives and intentional 2PC `[AWAITING_OWNER_APPROVAL]` pauses).
    2. Latency bottlenecks (`>= 60.0s` step duration).
    3. High-churn files (`>= 3` edit/write attempts on the same file).
    4. Token efficiency metrics (small-slice reads, unbatched single-read turns, tool call breakdown).
    5. Concrete remediation proposals for the self-improving learning loop.
    """

    def __init__(self, latency_threshold_sec: float = 60.0, churn_threshold: int = 3) -> None:
        self.latency_threshold_sec = latency_threshold_sec
        self.churn_threshold = churn_threshold

    @staticmethod
    def _parse_iso_ts(ts_str: str | None) -> float | None:
        if not ts_str or not isinstance(ts_str, str):
            return None
        try:
            return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None

    def extract_telemetry(self, transcript_path: Path) -> dict[str, Any]:
        silent_failures: list[dict[str, Any]] = []
        latency_bottlenecks: list[dict[str, Any]] = []
        edit_counts: dict[str, int] = {}
        full_path = transcript_path.with_name("transcript_full.jsonl")

        full_lines: list[str] | None = None
        prev_ts: float | None = None

        total_steps = 0
        read_file_calls = 0
        small_slice_reads = 0
        single_read_turns = 0
        run_command_calls = 0
        edit_write_calls = 0

        if not transcript_path.exists():
            return {
                "silent_command_failures": [],
                "latency_bottlenecks": [],
                "high_churn_files": {},
                "token_efficiency_metrics": {},
                "remediations": [],
                "frictions": [],
                "lesson_candidates": [],
            }

        raw_lines = transcript_path.read_text(encoding="utf-8", errors="replace").splitlines()
        for line_idx, raw_line in enumerate(raw_lines):
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue

            # Resolve truncated_fields from transcript_full.jsonl if present
            if record.get("truncated_fields") and full_path.exists():
                if full_lines is None:
                    full_lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if line_idx < len(full_lines):
                    try:
                        record = json.loads(full_lines[line_idx])
                    except ValueError:
                        pass

            total_steps += 1
            step_idx = record.get("step_index", line_idx + 1)
            status = str(record.get("status", "DONE"))
            content = str(record.get("content", "") or "")
            tool_calls = record.get("tool_calls") or []
            tool_names = [str(c.get("name", "unknown")) for c in tool_calls if isinstance(c, dict)]

            # 1. Detect silent non-zero exit codes in DONE steps
            # Exclude read_file outputs or compaction summaries that merely contain text matching "Exit code"
            is_read_file_output = bool(_READ_FILE_HEADER_RE.search(content[:300])) or (
                tool_names and all(t == "read_file" for t in tool_names)
            )
            is_compaction_summary = content.lstrip().startswith("# Resuming from a compaction")
            m_exit = _SILENT_EXIT_CODE_RE.search(content)
            if m_exit and status == "DONE" and not is_read_file_output and not is_compaction_summary:
                exit_code = int(m_exit.group(1))
                # Ignore intentional 2PC Maker Stop (Exit Code 2 with [AWAITING_OWNER_APPROVAL])
                if not (exit_code == 2 and "[AWAITING_OWNER_APPROVAL]" in content):
                    silent_failures.append({
                        "step_index": step_idx,
                        "status": status,
                        "exit_code": exit_code,
                        "snippet": content[:240],
                    })

            # 2. Detect step latency bottlenecks (>= 60s)
            curr_ts = self._parse_iso_ts(record.get("created_at"))
            end_ts = self._parse_iso_ts(record.get("completed_at"))
            duration_sec: float | None = None
            if curr_ts is not None and end_ts is not None and end_ts >= curr_ts:
                duration_sec = end_ts - curr_ts
            elif curr_ts is not None and prev_ts is not None and curr_ts >= prev_ts:
                duration_sec = curr_ts - prev_ts
            if curr_ts is not None:
                prev_ts = curr_ts

            if duration_sec is not None and duration_sec >= self.latency_threshold_sec:
                latency_bottlenecks.append({
                    "step_index": step_idx,
                    "duration_sec": round(duration_sec, 2),
                    "tools": tool_names,
                })

            # 3. Track file edit/write churn and token efficiency metrics
            turn_read_count = 0
            for call in tool_calls:
                if not isinstance(call, dict):
                    continue
                tname = str(call.get("name", ""))
                args = call.get("args") or {}
                if tname == "read_file":
                    read_file_calls += 1
                    turn_read_count += 1
                    if isinstance(args, dict):
                        s_line = args.get("StartLine")
                        e_line = args.get("EndLine")
                        if isinstance(s_line, int) and isinstance(e_line, int) and (e_line - s_line) < 120:
                            small_slice_reads += 1
                elif tname == "run_command":
                    run_command_calls += 1
                elif tname in ("edit_file", "write_file"):
                    edit_write_calls += 1
                    if isinstance(args, dict) and args.get("Path"):
                        p_str = _normalize_tracked_path(str(args["Path"]))
                        edit_counts[p_str] = edit_counts.get(p_str, 0) + 1

            if turn_read_count == 1 and len(tool_calls) == 1:
                single_read_turns += 1

        high_churn = {k: v for k, v in edit_counts.items() if v >= self.churn_threshold}
        frictions: list[dict[str, Any]] = []
        lessons: list[str] = []
        attributed_lessons: list[dict[str, str]] = []
        remediations: list[dict[str, str]] = []

        if silent_failures:
            attr_sf = classify_attribution("silent-nonzero-command-exit harness_pipeline.ps1")
            frictions.append({
                "tag": "silent-nonzero-command-exit",
                "pain": f"Detected {len(silent_failures)} command steps with status=DONE but non-zero exit code.",
                **attr_sf,
            })
            l_sf = "lesson-governance-transcript-silent-exit-detection: Inspect command exit codes inside DONE steps in transcript_watchdog.py and pre-validate CLI flags and gate contracts before prepare/close."
            lessons.append(l_sf)
            attributed_lessons.append({
                "title": l_sf,
                **attr_sf,
            })
            remediations.append({
                "issue": f"{len(silent_failures)} non-zero command exits during execution (steps: {[f['step_index'] for f in silent_failures[:8]]})",
                "root_cause": "Commands failed mid-flow due to missing CLI flags (--approval on seal), PowerShell $ErrorActionPreference='Stop' on git CRLF warnings, or pre-prepare contract/plan gaps.",
                "solution": "1) Scope $ErrorActionPreference='Continue' around git add/commit in harness_pipeline.ps1; 2) Pre-run plan_quality_guard.py and verify negative test naming (test_*_failure / pytest.raises) before Gate 3 prepare; 3) Always resume post-approval via `harness.cmd pipeline -TaskId <ID>`.",
                **attr_sf,
            })
        if latency_bottlenecks:
            max_lat = max(b["duration_sec"] for b in latency_bottlenecks)
            attr_lat = classify_attribution("step-latency-bottleneck harness-cli")
            frictions.append({
                "tag": "step-latency-bottleneck",
                "pain": f"Detected {len(latency_bottlenecks)} steps exceeding {self.latency_threshold_sec:.0f}s (max={max_lat:.1f}s).",
                **attr_lat,
            })
            remediations.append({
                "issue": f"{len(latency_bottlenecks)} steps exceeded {self.latency_threshold_sec:.0f}s (max={max_lat:.1f}s)",
                "root_cause": "Interactive close/complete hooks triggered full Code Atlas & Structurizr rebuilds (~300s) or awaited Owner 2PC signature.",
                "solution": "Always pass `--non-interactive` to inner-loop `harness.cmd close` / `complete` calls and set `HARNESS_SKIP_ATLAS=1` during intermediate verification cycles.",
                **attr_lat,
            })
        if high_churn:
            attr_ch = classify_attribution("high-file-edit-churn", file_paths=list(high_churn.keys()))
            frictions.append({
                "tag": "high-file-edit-churn",
                "pain": f"High edit churn (>={self.churn_threshold} edits) on {len(high_churn)} files.",
                **attr_ch,
            })
            l_ch = "lesson-code-batch-edits-reduce-churn: Read full target file context (up to 800 lines) and batch all method additions/updates into a single edit_file call to eliminate multi-turn file churn."
            lessons.append(l_ch)
            attributed_lessons.append({
                "title": l_ch,
                **attr_ch,
            })
            churn_summary = ", ".join(f"{Path(k).name} ({v}x)" for k, v in list(high_churn.items())[:5])
            remediations.append({
                "issue": f"High file-edit churn (>={self.churn_threshold} edits) on {len(high_churn)} files: {churn_summary}",
                "root_cause": "Incremental piecemeal edits across multiple turns instead of single-pass full-file design.",
                "solution": "Read full file window (<=800 lines) in parallel during discovery and apply all changes to each file in a single consolidated `edit_file` / `write_file` call.",
                **attr_ch,
            })
        if small_slice_reads >= 5 or single_read_turns >= 8:
            attr_tok = classify_attribution("unbatched-read-token-waste harness")
            frictions.append({
                "tag": "unbatched-read-token-waste",
                "pain": f"Detected {small_slice_reads} small-slice (<120 lines) read_file calls and {single_read_turns} single-read turns out of {read_file_calls} total reads.",
                **attr_tok,
            })
            l_tok = "lesson-governance-parallel-full-window-reads: Batch multiple read_file calls in parallel per turn and read up to 800 lines per call to minimize round-trip context overhead."
            lessons.append(l_tok)
            attributed_lessons.append({
                "title": l_tok,
                **attr_tok,
            })
            remediations.append({
                "issue": f"Token overhead from {single_read_turns} single-file read turns and {small_slice_reads} small-slice reads (<120 lines)",
                "root_cause": "Sequential narrow-window file reads multiply LLM prompt caching/context round-trips.",
                "solution": "Batch 3-5 `read_file` calls in parallel per turn with full 400-800 line windows.",
                **attr_tok,
            })

        return {
            "silent_command_failures": silent_failures,
            "latency_bottlenecks": latency_bottlenecks,
            "high_churn_files": high_churn,
            "token_efficiency_metrics": {
                "total_steps": total_steps,
                "read_file_calls": read_file_calls,
                "small_slice_reads": small_slice_reads,
                "single_read_turns": single_read_turns,
                "run_command_calls": run_command_calls,
                "edit_write_calls": edit_write_calls,
            },
            "remediations": remediations,
            "frictions": frictions,
            "lesson_candidates": lessons,
            "attributed_lessons": attributed_lessons,
        }


AutonomousTranscriptAuditor = AgentExecutionTelemetryExtractor


def find_latest_transcript(task_id: str | None = None) -> Path | None:
    """
    Auto-detects the latest transcript.jsonl from Antigravity/Gemini brain directories.
    When task_id is provided (and not 'live-session'), prioritizes the newest transcript
    that explicitly references `task_id` to prevent cross-session collisions.
    """
    app_data = Path(os.environ.get("APPDATA", r"C:\Users\daodu\AppData\Roaming"))
    user_home = Path.home()
    candidates = [
        user_home / ".gemini" / "antigravity-cli" / "brain",
        app_data / "antigravity-cli" / "brain",
    ]

    found_files: list[Path] = []
    for base in candidates:
        if base.exists():
            for p in base.glob("*/.system_generated/logs/transcript.jsonl"):
                found_files.append(p)

    if not found_files:
        return None

    # Sort by modification time descending
    found_files.sort(key=lambda f: f.stat().st_mtime, reverse=True)

    if task_id and task_id != "live-session":
        for cand in found_files[:15]:
            try:
                text = cand.read_text(encoding="utf-8", errors="ignore")
                if task_id in text:
                    return cand
            except OSError:
                continue

    return found_files[0]


def append_telemetry_to_trace(trace_path: Path, telemetry: dict[str, Any]) -> bool:
    """
    Idempotently appends empirical friction tags and lesson candidates extracted from
    transcript.jsonl into docs/Traces/<task_id>.md so Gate 5 `import_trace.py` ingests them.
    """
    if not trace_path.is_file():
        return False

    content = trace_path.read_text(encoding="utf-8", errors="replace")
    updated = content

    # 1. Merge friction tags under `## Friction tags`
    for fric in telemetry.get("frictions", []):
        tag = fric.get("tag", "").strip()
        pain = fric.get("pain", "").strip()
        if not tag or tag in updated:
            continue
        bullet = f"- `{tag}`: {pain}"
        m_fric = re.search(r"(^##\s+(?:\d+\.\s+)?Friction\s+[Tt]ags[^\n]*\n)", updated, re.MULTILINE)
        if m_fric:
            insert_pos = m_fric.end()
            updated = updated[:insert_pos] + bullet + "\n" + updated[insert_pos:]

    # 2. Merge lesson candidates under `## Lesson candidates`
    for lesson in telemetry.get("lesson_candidates", []):
        lesson_clean = lesson.strip()
        if not lesson_clean:
            continue
        lesson_key = lesson_clean.split(":", 1)[0].strip()
        if lesson_key in updated:
            continue
        bullet = f"- **{lesson_key}**: {lesson_clean.split(':', 1)[1].strip() if ':' in lesson_clean else lesson_clean}"
        m_les = re.search(r"(^##\s+(?:\d+\.\s+)?Lesson\s+[Cc]andidates[^\n]*\n)", updated, re.MULTILINE)
        if m_les:
            insert_pos = m_les.end()
            updated = updated[:insert_pos] + bullet + "\n" + updated[insert_pos:]

    if updated != content:
        trace_path.write_text(updated, encoding="utf-8")
        return True
    return False


def analyze_transcript(
    transcript_path: Path,
    task_id: str = "live-session",
    auto_append_trace: bool = False,
    trace_path: Path | None = None,
) -> int:
    """Parses transcript.jsonl, evaluates ContaminationWatchdog, and runs AgentExecutionTelemetryExtractor."""
    if not transcript_path.exists():
        print(f"❌ Transcript file not found: {transcript_path}")
        return 1

    watchdog = ContaminationWatchdog(task_id=task_id)

    total_steps = 0
    total_tool_calls = 0
    total_errors = 0

    with open(transcript_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except Exception:
                continue

            total_steps += 1
            step_idx = record.get("step_index", total_steps)
            status = record.get("status", "DONE")
            content_str = str(record.get("content", "") or "")
            tool_calls = record.get("tool_calls", [])
            tool_names = [str(c.get("name", "unknown")) for c in tool_calls if isinstance(c, dict)]
            is_read_only = bool(_READ_FILE_HEADER_RE.search(content_str[:300])) or (
                tool_names and all(t == "read_file" for t in tool_names)
            )
            silent_exit_match = None if is_read_only else _SILENT_EXIT_CODE_RE.search(content_str)
            is_step_error = (status == "ERROR") or (
                silent_exit_match is not None
                and not (int(silent_exit_match.group(1)) == 2 and "[AWAITING_OWNER_APPROVAL]" in content_str)
            )

            if tool_calls:
                for call in tool_calls:
                    total_tool_calls += 1
                    tname = call.get("name", "unknown")
                    args = call.get("args", {})
                    args_bytes = json.dumps(args, sort_keys=True).encode("utf-8")
                    digest = hashlib.sha256(args_bytes).hexdigest()[:16]

                    # Extract file touches
                    if tname in ("read_file", "edit_file", "write_file") and "Path" in args:
                        watchdog.record_file_touch(_normalize_tracked_path(str(args["Path"])))

                    watchdog.record_tool_call(
                        tool_name=tname,
                        args_digest=digest,
                        is_error=is_step_error,
                        error_snippet=content_str[:120] if is_step_error else "",
                    )
            else:
                if is_step_error:
                    total_errors += 1
                    if silent_exit_match is not None:
                        watchdog.record_tool_call(
                            tool_name="run_command_output",
                            args_digest=f"exit_{silent_exit_match.group(1)}",
                            is_error=True,
                            error_snippet=content_str[:120],
                        )

            # Progress check
            has_progress = not is_step_error
            watchdog.record_turn_progress(progress_made=has_progress, marker=f"step_{step_idx}")

    report = watchdog.evaluate()
    extractor = AgentExecutionTelemetryExtractor()
    telemetry = extractor.extract_telemetry(transcript_path)
    tok_metrics = telemetry.get("token_efficiency_metrics", {})

    print("==========================================================")
    print("  Cognitive Contamination Watchdog & Telemetry Audit      ")
    print("==========================================================")
    print(f"Target Transcript: {transcript_path}")
    print(f"Task ID:           {task_id}")
    print(f"Steps Analyzed:    {total_steps} (reads={tok_metrics.get('read_file_calls', 0)}, cmds={tok_metrics.get('run_command_calls', 0)}, edits={tok_metrics.get('edit_write_calls', 0)})")
    print(f"Tool Calls:        {total_tool_calls}")
    print(f"Files Touched:     {len(watchdog.touched_files)}")
    print(f"Contamination C_h: {report.c_h:.4f} (Threshold: {watchdog.threshold_c_h})")
    print(f"Status:            {'🚨 TRIPPED' if report.tripped else '✅ HEALTHY'}")
    print("----------------------------------------------------------")
    print(f"Silent Cmd Exits:  {len(telemetry['silent_command_failures'])}")
    print(f"Latency >= 60s:    {len(telemetry['latency_bottlenecks'])}")
    print(f"High-Churn Files:  {len(telemetry['high_churn_files'])}")
    print(f"Small-Slice Reads: {tok_metrics.get('small_slice_reads', 0)} (Single-Read Turns: {tok_metrics.get('single_read_turns', 0)})")

    if telemetry.get("remediations"):
        print("----------------------------------------------------------")
        print("  Actionable Audit & Token-Efficiency Remediations:")
        for idx, rem in enumerate(telemetry["remediations"], 1):
            print(f"  [{idx}] Issue:      {rem['issue']}")
            print(f"      Root Cause: {rem['root_cause']}")
            print(f"      Solution:   {rem['solution']}")

    # Persist machine-readable audit receipt if task_id is specified
    if task_id and task_id != "live-session":
        try:
            audit_dir = Path.cwd() / "reports" / task_id
            audit_dir.mkdir(parents=True, exist_ok=True)
            audit_file = audit_dir / "execution_telemetry_audit.json"
            audit_payload = {
                "task_id": task_id,
                "transcript_path": str(transcript_path),
                "c_h": round(report.c_h, 4),
                "tripped": report.tripped,
                "telemetry": telemetry,
            }
            audit_file.write_text(json.dumps(audit_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass

    if auto_append_trace and task_id and task_id != "live-session":
        cand_trace = trace_path or (Path.cwd() / "docs" / "Traces" / f"{task_id}.md")
        if not cand_trace.is_file():
            cand_trace = REPO_ROOT / "docs" / "Traces" / f"{task_id}.md"
        if cand_trace.is_file():
            appended = append_telemetry_to_trace(cand_trace, telemetry)
            if appended:
                print(f"✓ Auto-appended empirical frictions & lessons to trace: {cand_trace}")

    if report.tripped:
        print(f"\nTrigger Reason:   {report.trigger_reason}")
        if report.checkpoint:
            checkpoint_file = REPO_ROOT / ".harness" / "checkpoints" / f"{task_id}_checkpoint.json"
            flushed = watchdog.flush_checkpoint(checkpoint_file)
            print(f"Durable Checkpoint Generated: {flushed} ({flushed.stat().st_size} bytes)")
        return 1

    print("Verdict: Context is clean, progression is nominal.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Transcript Contamination Watchdog & Telemetry Auditor")
    parser.add_argument("--transcript", type=Path, default=None, help="Path to transcript.jsonl")
    parser.add_argument("--task-id", "--task", dest="task_id", type=str, default="live-session", help="Active task id")
    parser.add_argument("--auto-append-trace", action="store_true", help="Auto-append telemetry frictions/lessons into docs/Traces/<task_id>.md")
    parser.add_argument("--trace-path", type=Path, default=None, help="Explicit path to trace markdown file")
    args = parser.parse_args()

    target = args.transcript or find_latest_transcript(task_id=args.task_id)
    if not target:
        print("❌ No transcript.jsonl found. Specify path via --transcript <file>.")
        return 1

    return analyze_transcript(
        target,
        task_id=args.task_id,
        auto_append_trace=args.auto_append_trace,
        trace_path=args.trace_path,
    )


if __name__ == "__main__":
    sys.exit(main())
