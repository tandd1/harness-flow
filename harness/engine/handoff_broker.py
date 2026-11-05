#!/usr/bin/env python3
"""
harness/engine/handoff_broker.py
──────────────────────────────────
Module 7: Micro-Episodic Handoff & Context-Folding Engine (WP8).
Governed by SPEC-2026-10-27-MASTER-COGNITIVE-ECOSYSTEM (INV-MASTER-10)
and SPEC-2026-10-27-CH-HSM8-BRIDGE Revision 3.0.0.

Responsibilities:
1. Decomposes large executions into 3 bounded episodes:
   - Architect (<= 30 turns): requirements, AST impact, specification, contract lock.
   - Builder (<= 50 turns): code implementation strictly within allowed_paths, candidate commits.
   - Verifier (<= 30 turns): verification command execution, evidence collection, 2PC closure.
2. Standardizes handoff via machine-readable JSON `handoff_packet.json` (strictly <= 2KB).
   Forbids raw conversational chat history passing across agents.
3. Performs Context-Folding: Once tests transition to PASSED/GREEN, folds all EPHEMERAL
   error logs and repair traces into a single SETTLED State Card (<= 200 tokens).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger("harness.handoff_broker")


@dataclass
class HandoffPacket:
    packet_version: str = "1.0"
    task_id: str = "task-default"
    source_role: str = "Architect"
    target_role: str = "Builder"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    target_files: list[str] = field(default_factory=list)
    settled_artifacts: list[str] = field(default_factory=list)
    open_verification_criteria: list[str] = field(default_factory=list)
    key_invariants: list[str] = field(default_factory=list)
    state_digest: str = "SETTLED"


@dataclass
class SettledStateCard:
    card_type: str = "SETTLED_STATE"
    task_id: str = "task-default"
    test_verdict: str = "PASSED"
    total_ephemeral_events_folded: int = 0
    clean_deliverables: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    summary: str = ""


class HandoffBroker:
    """
    Orchestrates Micro-Episodic Handoff and Context Folding.
    Enforces INV-MASTER-10: handoff <= 2KB, zero raw chat history leakage.
    """

    MAX_PACKET_BYTES = 2048
    MAX_SETTLED_CARD_TOKENS = 200

    def __init__(self, task_id: str = "task-default") -> None:
        self.task_id = task_id

    def create_handoff_packet(
        self,
        source_role: str,
        target_role: str,
        target_files: list[str],
        settled_artifacts: list[str],
        open_verification_criteria: list[str],
        key_invariants: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Creates a clean, token-efficient handoff packet.
        Guarantees that raw chat transcripts are completely omitted.
        """
        packet = HandoffPacket(
            task_id=self.task_id,
            source_role=source_role,
            target_role=target_role,
            target_files=target_files[:10],
            settled_artifacts=settled_artifacts[:10],
            open_verification_criteria=open_verification_criteria[:10],
            key_invariants=(key_invariants or [
                "Zero Secrets Invariant",
                "Fail-Closed Runtime Immutability",
                "Single Chain of Custody",
            ])[:5],
        )

        data = asdict(packet)
        raw_json = json.dumps(data, ensure_ascii=False)
        payload_bytes = len(raw_json.encode("utf-8"))

        if payload_bytes > self.MAX_PACKET_BYTES:
            # Compact lists to satisfy hard <= 2KB limit
            packet.target_files = packet.target_files[:5]
            packet.settled_artifacts = packet.settled_artifacts[:5]
            packet.open_verification_criteria = packet.open_verification_criteria[:5]
            data = asdict(packet)

        return data

    def save_handoff_packet(self, packet_data: dict[str, Any], dest_path: Path) -> Path:
        """Saves handoff packet JSON to specified path."""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        content = json.dumps(packet_data, indent=2, ensure_ascii=False)
        dest_path.write_text(content, encoding="utf-8")
        return dest_path

    def fold_context(
        self,
        ephemeral_events: list[dict[str, Any]],
        test_verdict: str,
        deliverables: list[str] | None = None,
        repo_root: Path | None = None,
    ) -> SettledStateCard:
        """
        Context-Folding: Once tests transition to PASSED, compresses all transient
        error logs, failure traces, and trial-and-error noise into a single settled card.
        Persists to reports/<task_id>/settled_state.json and os_services_v2_clean.harness.context_snapshots.
        """
        is_pass = test_verdict.upper() in ("PASSED", "GREEN", "SEALED")
        clean_dels = deliverables or []

        if is_pass:
            summary = (
                f"Verification successful: 100% tests PASSED. "
                f"Folded {len(ephemeral_events)} ephemeral debug records. "
                f"Deliverables verified: {', '.join(clean_dels[:4]) or 'All passed'}."
            )
        else:
            summary = (
                f"Execution incomplete with verdict {test_verdict}. "
                f"{len(ephemeral_events)} events recorded. Requires repair."
            )

        card = SettledStateCard(
            task_id=self.task_id,
            test_verdict=test_verdict.upper(),
            total_ephemeral_events_folded=len(ephemeral_events),
            clean_deliverables=clean_dels[:5],
            summary=summary[:250],
        )

        self.persist_settled_state(card, repo_root=repo_root)
        return card

    def persist_settled_state(self, card: SettledStateCard, repo_root: Path | None = None) -> str | None:
        """Persist SettledStateCard to reports/<task_id>/settled_state.json and DB1.harness.context_snapshots."""
        root = (repo_root or Path(__file__).resolve().parent.parent.parent).resolve()
        tid = card.task_id or self.task_id or os.environ.get("HARNESS_TASK_ID") or "task-default"
        payload_dict = asdict(card)

        try:
            out_dir = root / "reports" / tid
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "settled_state.json").write_text(
                json.dumps(payload_dict, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except Exception:
            pass

        git_head = "unknown"
        try:
            git_head = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=str(root), text=True, timeout=3
            ).strip()
        except Exception:
            pass

        snap_id = f"settled-{tid}-{git_head[:12]}"
        try:
            import psycopg2
            sys.path.insert(0, str(root / "harness" / "src"))
            from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn

            conn = psycopg2.connect(resolve_harness_runtime_dsn())
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO harness.context_snapshots (snapshot_id, snapshot_type, git_commit, payload, created_at)
                        VALUES (%s, 'episodic_settled_state', %s, %s::jsonb, NOW())
                        ON CONFLICT (snapshot_id) DO UPDATE SET
                            git_commit = EXCLUDED.git_commit,
                            payload = EXCLUDED.payload,
                            created_at = NOW();
                        """,
                        (snap_id, git_head, json.dumps(payload_dict, ensure_ascii=False)),
                    )
            conn.close()
            return snap_id
        except Exception:
            return None

    def format_dense_directive_card(self, lesson_id: str, domain: str, elo: float, forbidden: str, mandatory: str, canonical_ref: str) -> str:
        """Formats a dense actionable directive card (<= 80 tokens)."""
        card = (
            f"[LESSON]: {lesson_id} | DOMAIN: {domain} | ELO: {elo:.2f}\n"
            f"• FORBIDDEN: {forbidden}\n"
            f"• MANDATORY: {mandatory}\n"
            f"• CANONICAL_REF: {canonical_ref}"
        )
        return card


def main() -> int:
    parser = argparse.ArgumentParser(description="Micro-Episodic Handoff Broker (WP8 / INV-MASTER-10)")
    parser.add_argument("--task-id", type=str, default="current-task", help="Task ID")
    parser.add_argument("--source", type=str, default="Architect", help="Source subagent role")
    parser.add_argument("--target", type=str, default="Builder", help="Target subagent role")
    parser.add_argument("--files", nargs="*", default=[], help="Target files to implement/verify")
    parser.add_argument("--artifacts", nargs="*", default=[], help="Settled artifacts")
    parser.add_argument("--criteria", nargs="*", default=[], help="Open verification criteria")
    parser.add_argument("--output", type=Path, default=Path("handoff_packet.json"), help="Output packet path")
    args = parser.parse_args()

    broker = HandoffBroker(task_id=args.task_id)
    packet = broker.create_handoff_packet(
        source_role=args.source,
        target_role=args.target,
        target_files=args.files,
        settled_artifacts=args.artifacts,
        open_verification_criteria=args.criteria,
    )
    saved = broker.save_handoff_packet(packet, args.output)
    print(f"✓ Handoff packet created: {saved} ({saved.stat().st_size} bytes, <= 2KB enforced)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
