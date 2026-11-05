#!/usr/bin/env python3
"""
harness/engine/recipe_engine.py
───────────────────────────────
Module 3: Automated Outcome-Driven ELO & Playbook Generation Engine (Issue #57)
Governed by SPEC-2026-10-27-CH-HSM8-BRIDGE Revision 2.0.0.

Responsibilities:
1. Reads task execution receipts, trace outcomes, or closure verdicts.
2. If verdict == PASSED / SEALED:
   - Increments ELO by +0.2 for referenced lessons.
   - Resets consecutive_failures counter.
   - Automatically synthesizes Playbook YAML in harness/playbooks/<domain>/<id>.yaml.
3. If verdict == FAILED / REGRESSION:
   - Decrements ELO by -0.5 for referenced lessons.
   - Increments consecutive_failures counter.
   - If consecutive_failures >= 2: flags lesson as 'quarantined' (tombstone).
4. Handles explicit epistemic supersession:
   - Marks superseded lesson as status='superseded', sets invalidated_at=NOW(), superseded_by=new_id.
5. Persists updates to docs/registry/hsm8_lesson_metadata.json (and registry Markdown).
"""

from __future__ import annotations

import argparse
import json
import logging
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

log = logging.getLogger("harness.recipe_engine")


@dataclass
class LessonMetadataRecord:
    id: str
    elo: float = 0.75
    uses: int = 1
    consecutive_failures: int = 0
    status: str = "active"
    last_accessed_at: int = 0
    invalidated_at: int | None = None
    superseded_by: str | None = None
    domain: str = "general"
    forbidden: str = ""
    mandatory: str = ""
    canonical_ref: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if self.invalidated_at is None:
            d["invalidated_at"] = None
        if self.superseded_by is None:
            d["superseded_by"] = None
        return d


class RecipeEngine:
    """Automated ELO Reward/Penalty & Playbook Generation Engine (Issue #57)."""

    def __init__(self, root_dir: Path | str | None = None) -> None:
        self.root_dir = Path(root_dir).resolve() if root_dir else Path.cwd().resolve()
        self.metadata_path = self.root_dir / "docs" / "registry" / "hsm8_lesson_metadata.json"
        self.registry_path = self.root_dir / "docs" / "registry" / "hsm8_lesson_registry.md"
        self.playbooks_dir = self.root_dir / "harness" / "playbooks"

    def load_metadata(self) -> dict[str, dict[str, Any]]:
        """Load lesson metadata JSON sidecar, creating if not present."""
        if self.metadata_path.exists():
            try:
                with open(self.metadata_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                log.warning("Could not parse %s: %s; starting fresh", self.metadata_path, e)
        return {}

    def save_metadata(self, data: dict[str, dict[str, Any]]) -> None:
        """Atomically persist metadata JSON."""
        self.metadata_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.metadata_path.with_suffix(".tmp")
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
        tmp_path.replace(self.metadata_path)
        log.info("Saved %d lesson metadata records to %s", len(data), self.metadata_path)

    def process_task_verdict(
        self,
        task_id: str,
        verdict: str,
        referenced_lessons: list[str],
        supersedes_map: dict[str, str] | None = None,
        domain: str = "governance",
        verification_commands: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Process outcome of a task execution.
        Updates ELO, enforces quarantine on 2 consecutive fails, propagates supersession,
        and generates playbook if PASSED.
        """
        metadata = self.load_metadata()
        now_ms = int(time.time() * 1000)
        norm_verdict = verdict.strip().upper()
        is_pass = norm_verdict in ("PASSED", "SEALED", "COMPLETED", "PASS", "SUCCESS")
        is_fail = norm_verdict in ("FAILED", "REGRESSION", "FAIL")

        updated_lessons: list[dict[str, Any]] = []

        # 1. Update ELO and failure counts for referenced lessons
        for lesson_id in referenced_lessons:
            lesson_id = lesson_id.strip()
            if not lesson_id:
                continue

            record_dict = metadata.get(lesson_id, {})
            current_elo = float(record_dict.get("elo", 0.75))
            current_uses = int(record_dict.get("uses", 1))
            fails = int(record_dict.get("consecutive_failures", 0))
            status = record_dict.get("status", "active")

            if is_pass:
                # ELO Reward: +0.2
                new_elo = round(min(1.0, current_elo + 0.2), 4)
                new_uses = current_uses + 1
                new_fails = 0
                if status == "quarantined":
                    # Remain quarantined unless manually rehabilitated
                    pass
                else:
                    status = "active"
                log.info("ELO Reward for %s: %.2f -> %.2f (uses: %d)", lesson_id, current_elo, new_elo, new_uses)
            elif is_fail:
                # ELO Penalty: -0.5
                new_elo = round(max(0.0, current_elo - 0.5), 4)
                new_uses = current_uses + 1
                new_fails = fails + 1
                if new_fails >= 2:
                    status = "quarantined"
                    log.warning("Lesson %s QUARANTINED after %d consecutive failures (ELO: %.2f)", lesson_id, new_fails, new_elo)
                else:
                    log.info("ELO Penalty for %s: %.2f -> %.2f (fails: %d)", lesson_id, current_elo, new_elo, new_fails)
            else:
                new_elo = current_elo
                new_uses = current_uses
                new_fails = fails

            record_dict.update({
                "id": lesson_id,
                "elo": new_elo,
                "uses": new_uses,
                "consecutive_failures": new_fails,
                "status": status,
                "last_accessed_at": now_ms,
            })
            metadata[lesson_id] = record_dict
            updated_lessons.append(record_dict)

            # WP-DM-5.2: Emit runtime telemetry event for hsm8_lesson_lifecycle state machine
            try:
                tel_dir = self.root_dir / "reports" / "telemetry"
                tel_dir.mkdir(parents=True, exist_ok=True)
                tel_file = tel_dir / "events_learning_loop.jsonl"
                from_state = "ACTIVE" if status == "quarantined" else "VALIDATED"
                to_state = "DEPRECATED" if status == "quarantined" else "ACTIVE"
                ev_payload = {
                    "event_type": "STATE_MACHINE_TRANSITION",
                    "state_machine_id": "hsm8_lesson_lifecycle",
                    "alias_id": "gap_hsm8_lesson_lifecycle",
                    "entity_id": lesson_id,
                    "task_id": task_id,
                    "from_state": from_state,
                    "to_state": to_state,
                    "verdict": norm_verdict,
                    "elo_after": new_elo,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                }
                with open(tel_file, "a", encoding="utf-8") as tf:
                    tf.write(json.dumps(ev_payload, ensure_ascii=False) + "\n")
            except Exception:
                pass

        # 2. Epistemic Supersession Propagation
        if supersedes_map:
            for old_id, new_id in supersedes_map.items():
                old_id = old_id.strip()
                new_id = new_id.strip()
                rec = metadata.setdefault(old_id, {})
                rec.update({
                    "id": old_id,
                    "status": "superseded",
                    "invalidated_at": now_ms,
                    "superseded_by": new_id,
                    "last_accessed_at": now_ms,
                })
                log.info("Epistemic Supersession: %s is now SUPERSEDED by %s", old_id, new_id)
                updated_lessons.append(rec)

        self.save_metadata(metadata)

        # 3. Generate Playbook YAML on PASS (Issue #57)
        playbook_path = None
        if is_pass and referenced_lessons:
            playbook_id = f"pb-{domain}-{task_id.split('-')[-1]}" if task_id else f"pb-{domain}-{now_ms}"
            playbook_path = self.generate_playbook(
                domain=domain,
                playbook_id=playbook_id,
                title=f"Automated Machine Evidence Playbook for {task_id}",
                task_id=task_id,
                referenced_lessons=referenced_lessons,
                verification_commands=verification_commands or ["pytest", "orchestrator_guard.py"],
            )

        return {
            "task_id": task_id,
            "verdict": norm_verdict,
            "is_pass": is_pass,
            "updated_lessons": updated_lessons,
            "playbook_path": str(playbook_path) if playbook_path else None,
        }

    def generate_playbook(
        self,
        domain: str,
        playbook_id: str,
        title: str,
        task_id: str,
        referenced_lessons: list[str],
        verification_commands: list[str] | None = None,
        output_dir: Path | None = None,
    ) -> Path:
        """
        Generate structured YAML playbook adhering to Issue #57 Machine Evidence standards.
        """
        target_dir = (output_dir or (self.playbooks_dir / domain)).resolve()
        target_dir.mkdir(parents=True, exist_ok=True)
        file_path = target_dir / f"{playbook_id}.yaml"

        playbook_data = {
            "schema_version": "1.0",
            "playbook_id": playbook_id,
            "domain": domain,
            "title": title,
            "source_task": task_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": "ACTIVE",
            "lessons_applied": referenced_lessons,
            "preflight_gates": [
                "Verify workspace cleanliness and HEAD parity",
                "Bidirectional impact analysis across AST d=1/d=2 and declarative scopes",
                "Ensure zero secrets in logs, configs, and payloads",
            ],
            "action_sequence": [
                {
                    "step": 1,
                    "name": "Establish Invariant Baseline",
                    "action": "Ensure all relevant lessons from HSM8 are active and un-superseded",
                },
                {
                    "step": 2,
                    "name": "Bounded Implementation",
                    "action": "Confine all edits strictly within task_contract.json allowed_paths",
                },
                {
                    "step": 3,
                    "name": "Zero-Deception Terminal Verification",
                    "action": "Execute required test suite with traceable machine receipts",
                },
            ],
            "machine_evidence_rules": {
                "required_commands": verification_commands or ["pytest"],
                "pass_criteria": "100% tests passed with 0 failures, 0 regressions, 0 skipped mandatory invariants",
                "failure_containment": "Fail-closed on missing evidence; do not simulate execution",
            },
        }

        with open(file_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(playbook_data, f, sort_keys=False)

        log.info("Generated Playbook YAML: %s", file_path)
        return file_path


def main() -> None:
    parser = argparse.ArgumentParser(description="HSM8 Recipe & ELO Engine (Issue #57)")
    parser.add_argument("--task-id", required=True, help="Task or Story ID")
    parser.add_argument("--verdict", required=True, choices=["PASSED", "FAILED", "SEALED", "REGRESSION"], help="Execution verdict")
    parser.add_argument("--lessons", nargs="+", default=[], help="Referenced lesson IDs")
    parser.add_argument("--supersedes", nargs=2, action="append", metavar=("OLD", "NEW"), help="Old lesson superseded by new lesson")
    parser.add_argument("--domain", default="governance", help="Architecture domain")
    parser.add_argument("--root", default=".", help="Repository root path")

    args = parser.parse_args()
    engine = RecipeEngine(root_dir=args.root)

    supersedes_map = {}
    if args.supersedes:
        for old_id, new_id in args.supersedes:
            supersedes_map[old_id] = new_id

    result = engine.process_task_verdict(
        task_id=args.task_id,
        verdict=args.verdict,
        referenced_lessons=args.lessons,
        supersedes_map=supersedes_map,
        domain=args.domain,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
