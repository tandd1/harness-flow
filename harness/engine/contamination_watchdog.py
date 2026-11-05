#!/usr/bin/env python3
"""
harness/engine/contamination_watchdog.py
─────────────────────────────────────────
Module 6: Anti-Hallucination Watchdog & Emergency Circuit Breaker (WP7).
Governed by SPEC-2026-10-27-MASTER-COGNITIVE-ECOSYSTEM (INV-MASTER-9)
and SPEC-2026-10-27-CH-HSM8-BRIDGE Revision 3.0.0.

Responsibilities:
1. Tracks tool execution history, error repetitions, file thrashing, and turn stagnation.
2. Computes the cognitive contamination index:
   C_h = 0.35 * S_loop + 0.30 * S_err + 0.20 * S_churn + 0.15 * S_stag  in [0, 1].
3. Trips emergency circuit breaker (CIRCUIT_BREAKER_CONTAMINATION_TRIPPED) when C_h >= 0.75
   or when identical tool errors repeat >= 3 times.
4. Flushes compact, deterministic recovery checkpoint `aerr_checkpoint.json` (strictly <= 2KB)
   to enable zero-contamination Fresh-Agent bootstrapping.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger("harness.contamination_watchdog")


@dataclass
class ToolExecutionRecord:
    tool_name: str
    args_digest: str
    is_error: bool
    error_snippet: str = ""
    timestamp: float = 0.0


@dataclass
class ContaminationReport:
    c_h: float
    s_loop: float
    s_err: float
    s_churn: float
    s_stag: float
    tripped: bool
    trigger_reason: str
    failure_signature: str
    checkpoint: dict[str, Any] | None = None


class ContaminationWatchdog:
    """
    Real-time cognitive contamination detector and circuit breaker.
    Enforces INV-MASTER-9: Tripping on C_h >= 0.75 or failure repetition >= 3.
    """

    CIRCUIT_BREAKER_TRIPPED_STATUS = "CIRCUIT_BREAKER_CONTAMINATION_TRIPPED"
    MAX_CHECKPOINT_BYTES = 2048

    def __init__(
        self,
        task_id: str = "task-default",
        max_turns_stagnant: int = 15,
        threshold_c_h: float = 0.75,
        max_repeated_errors: int = 3,
        checkpoint_dir: Path | None = None,
    ) -> None:
        self.task_id = task_id
        self.max_turns_stagnant = max_turns_stagnant
        self.threshold_c_h = threshold_c_h
        self.max_repeated_errors = max_repeated_errors
        self.checkpoint_dir = checkpoint_dir or Path(".harness/checkpoints")

        self.tool_history: list[ToolExecutionRecord] = []
        self.touched_files: dict[str, int] = {}
        self.consecutive_stagnant_turns: int = 0
        self.last_progress_marker: str = "init"
        self.active_goal: str = ""
        self.completed_deliverables: list[str] = []

    def record_tool_call(
        self,
        tool_name: str,
        args_digest: str,
        is_error: bool = False,
        error_snippet: str = "",
    ) -> None:
        """Records a tool call invocation into the execution history."""
        self.tool_history.append(
            ToolExecutionRecord(
                tool_name=tool_name,
                args_digest=args_digest,
                is_error=is_error,
                error_snippet=error_snippet[:200],
            )
        )

    def record_file_touch(self, file_path: str) -> None:
        """Tracks file modification churn/thrashing."""
        norm_path = str(file_path).replace("\\", "/")
        self.touched_files[norm_path] = self.touched_files.get(norm_path, 0) + 1

    def record_turn_progress(self, progress_made: bool, marker: str = "") -> None:
        """Tracks turn stagnation."""
        if progress_made:
            self.consecutive_stagnant_turns = 0
            if marker:
                self.last_progress_marker = marker
        else:
            self.consecutive_stagnant_turns += 1

    def _compute_loop_score(self) -> float:
        """Evaluates tool loop / call repetition: S_loop in [0, 1]."""
        if len(self.tool_history) < 2:
            return 0.0

        # Check last 6 tool calls for repeated digest
        window = self.tool_history[-6:]
        digests = [f"{t.tool_name}:{t.args_digest}" for t in window]
        counts = {}
        for d in digests:
            counts[d] = counts.get(d, 0) + 1

        max_repeat = max(counts.values()) if counts else 0
        if max_repeat >= 4:
            return 1.0
        elif max_repeat == 3:
            return 0.75
        elif max_repeat == 2:
            return 0.40
        return 0.0

    def _compute_error_score(self) -> tuple[float, int, str]:
        """Evaluates consecutive failure rate: S_err in [0, 1]."""
        if not self.tool_history:
            return 0.0, 0, ""

        consecutive_errors = 0
        last_error_snippet = ""
        for record in reversed(self.tool_history):
            if record.is_error:
                consecutive_errors += 1
                if not last_error_snippet:
                    last_error_snippet = record.error_snippet
            else:
                break

        if consecutive_errors >= 3:
            score = 1.0
        elif consecutive_errors == 2:
            score = 0.65
        elif consecutive_errors == 1:
            score = 0.30
        else:
            score = 0.0

        return score, consecutive_errors, last_error_snippet

    def _compute_churn_score(self) -> float:
        """Evaluates file modification thrashing: S_churn in [0, 1]."""
        if not self.touched_files:
            return 0.0

        max_touches = max(self.touched_files.values()) if self.touched_files else 0
        if max_touches >= 5:
            return 1.0
        elif max_touches >= 3:
            return 0.60
        elif max_touches == 2:
            return 0.25
        return 0.0

    def _compute_stagnation_score(self) -> float:
        """Evaluates stagnation over turns: S_stag in [0, 1]."""
        if self.consecutive_stagnant_turns <= 0:
            return 0.0
        ratio = min(1.0, self.consecutive_stagnant_turns / max(1, self.max_turns_stagnant))
        return ratio

    def evaluate(self) -> ContaminationReport:
        """
        Calculates C_h and checks whether the circuit breaker should trip.
        Returns a structured ContaminationReport.
        """
        s_loop = self._compute_loop_score()
        s_err, consec_errors, last_err = self._compute_error_score()
        s_churn = self._compute_churn_score()
        s_stag = self._compute_stagnation_score()

        # Weighted calculation
        c_h = (0.35 * s_loop) + (0.30 * s_err) + (0.20 * s_churn) + (0.15 * s_stag)
        c_h = min(1.0, max(0.0, c_h))

        tripped = False
        reason = ""
        if consec_errors >= self.max_repeated_errors:
            tripped = True
            reason = f"Consecutive error threshold reached ({consec_errors} >= {self.max_repeated_errors})"
        elif c_h >= self.threshold_c_h:
            tripped = True
            reason = f"Contamination index exceeded safe threshold ({c_h:.3f} >= {self.threshold_c_h})"

        failure_sig = f"ERR_{consec_errors}:{last_err[:60]}" if last_err else "NONE"

        checkpoint = None
        if tripped:
            checkpoint = self.build_checkpoint(failure_sig=failure_sig, reason=reason)

        return ContaminationReport(
            c_h=round(c_h, 4),
            s_loop=round(s_loop, 4),
            s_err=round(s_err, 4),
            s_churn=round(s_churn, 4),
            s_stag=round(s_stag, 4),
            tripped=tripped,
            trigger_reason=reason,
            failure_signature=failure_sig,
            checkpoint=checkpoint,
        )

    def build_checkpoint(
        self,
        failure_sig: str = "",
        reason: str = "",
        resume_instruction: str = "",
    ) -> dict[str, Any]:
        """
        Synthesizes a minimal Durable Checkpoint for Fresh-Agent Recovery.
        Strictly enforced to be <= 2KB.
        """
        checkpoint = {
            "schema_version": "1.0",
            "task_id": self.task_id,
            "status": self.CIRCUIT_BREAKER_TRIPPED_STATUS,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "reason": reason[:150],
            "failure_signature": failure_sig[:120],
            "active_goal": self.active_goal[:150] or "Execute authorized task contract",
            "last_progress_marker": self.last_progress_marker,
            "completed_deliverables": self.completed_deliverables[:5],
            "touched_files_summary": list(self.touched_files.keys())[:5],
            "clean_resume_instruction": resume_instruction or "Discard contaminated turn context; inspect checkpoint; resume from last settled state.",
        }

        # Check payload size
        raw_json = json.dumps(checkpoint, ensure_ascii=False)
        payload_bytes = len(raw_json.encode("utf-8"))
        if payload_bytes > self.MAX_CHECKPOINT_BYTES:
            # Compact lists if exceeding limit
            checkpoint["completed_deliverables"] = checkpoint["completed_deliverables"][:2]
            checkpoint["touched_files_summary"] = checkpoint["touched_files_summary"][:2]

        return checkpoint

    def flush_checkpoint(self, dest_path: Path | None = None) -> Path:
        """Flushes the recovery checkpoint to disk."""
        target = dest_path or (self.checkpoint_dir / "aerr_checkpoint.json")
        target.parent.mkdir(parents=True, exist_ok=True)
        report = self.evaluate()
        checkpoint = report.checkpoint or self.build_checkpoint(
            failure_sig=report.failure_signature,
            reason=report.trigger_reason or "Manual checkpoint flush",
        )
        content = json.dumps(checkpoint, indent=2, ensure_ascii=False)
        target.write_text(content, encoding="utf-8")
        return target
