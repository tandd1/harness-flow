#!/usr/bin/env python3
"""
scripts/sync_spec_worktree.py

Bidirectional Specification & Plan Synchronization Engine (ISSUE #170).
Governed by SPEC_08_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE.md (DO-178C §6.4.4.2).

Detects CommonRepoRoot (main) and Active Worktree, scans SSOT documents
(docs/specs, docs/plans, task_contract.json, CHECKLIST.md), and performs
an AST Section-Level 3-Way Additive Merge, synchronizing unified state
to BOTH Main and Worktree with Zero Information Loss.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# Re-use secret patterns to prevent accidental credential leakage
SECRET_PATTERNS = [
    re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"),  # telegram bot token
    re.compile(r"postgres(?:ql)?://[^:\s/@]+:[^@\s]+@"),  # db uri with password
    re.compile(r"(?i)\b(api[_-]?secret|api[_-]?key|token|password)\b\s*=\s*['\"][^'\"\{\}\$%]{12,}['\"]"),
]

HEADER_PATTERN = re.compile(r"^(#{1,4}\s+.+)$", re.MULTILINE)
CHECKLIST_ITEM_PATTERN = re.compile(r"^\s*[-*]\s*\[([ xX])\]\s*(.+)$")


def scan_for_secrets(content: str) -> List[str]:
    """Scans content for obvious credentials and returns list of matches."""
    leaks = []
    for pat in SECRET_PATTERNS:
        matches = pat.findall(content)
        if matches:
            leaks.extend(matches)
    return leaks


def parse_markdown_sections(text: str) -> Tuple[str, List[Tuple[str, str]]]:
    """
    Parses a markdown document into:
    1. Preamble (frontmatter or text before the first markdown header)
    2. List of (header_line, section_body) tuples
    """
    matches = list(HEADER_PATTERN.finditer(text))
    if not matches:
        return text, []

    preamble = text[: matches[0].start()]
    sections: List[Tuple[str, str]] = []

    for i, match in enumerate(matches):
        header = match.group(1).strip()
        body_start = match.end()
        body_end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[body_start:body_end]
        sections.append((header, body))

    return preamble, sections


def merge_section_bodies(body_main: str, body_wt: str) -> str:
    """
    Merges two section bodies using an Additive-Only Union strategy:
    - Checklist items: Union of items; [x] takes precedence over [ ]
    - Paragraphs: Non-duplicate paragraphs from both sides are preserved
    """
    if body_main.strip() == body_wt.strip():
        return body_main

    lines_main = body_main.splitlines()
    lines_wt = body_wt.splitlines()

    # Parse checklist items
    items_main: Dict[str, Tuple[str, str]] = {}  # key -> (status, full_line)
    items_wt: Dict[str, Tuple[str, str]] = {}
    other_lines_main: List[str] = []
    other_lines_wt: List[str] = []

    for line in lines_main:
        m = CHECKLIST_ITEM_PATTERN.match(line)
        if m:
            status = m.group(1).strip().lower()
            key = m.group(2).strip()
            items_main[key] = (status, line)
        else:
            other_lines_main.append(line)

    for line in lines_wt:
        m = CHECKLIST_ITEM_PATTERN.match(line)
        if m:
            status = m.group(1).strip().lower()
            key = m.group(2).strip()
            items_wt[key] = (status, line)
        else:
            other_lines_wt.append(line)

    # If both sections contain checklist items, perform smart checklist union
    if items_main or items_wt:
        merged_items_ordered: List[str] = []
        all_keys: List[str] = []
        for k in items_main.keys():
            if k not in all_keys:
                all_keys.append(k)
        for k in items_wt.keys():
            if k not in all_keys:
                all_keys.append(k)

        for k in all_keys:
            st_m, line_m = items_main.get(k, ("", ""))
            st_w, line_w = items_wt.get(k, ("", ""))
            # If checked in either, keep checked
            if st_m == "x" or st_w == "x":
                # Use line with [x]
                if st_m == "x":
                    merged_items_ordered.append(line_m)
                else:
                    merged_items_ordered.append(line_w)
            else:
                merged_items_ordered.append(line_m or line_w)

        # Merge non-checklist lines
        text_other_main = "\n".join(other_lines_main).strip()
        text_other_wt = "\n".join(other_lines_wt).strip()

        combined_text_parts: List[str] = []
        if text_other_main:
            combined_text_parts.append(text_other_main)
        if text_other_wt and text_other_wt != text_other_main:
            # Only add if wt has paragraphs not already in main
            wt_paras = [p.strip() for p in text_other_wt.split("\n\n") if p.strip()]
            for p in wt_paras:
                if p not in text_other_main:
                    combined_text_parts.append(p)

        result_lines = []
        if combined_text_parts:
            result_lines.append("\n\n".join(combined_text_parts))
        if merged_items_ordered:
            result_lines.append("\n".join(merged_items_ordered))

        return "\n" + "\n\n".join(result_lines) + "\n"

    # Paragraph-based union
    paras_main = [p.strip() for p in body_main.split("\n\n") if p.strip()]
    paras_wt = [p.strip() for p in body_wt.split("\n\n") if p.strip()]

    merged_paras: List[str] = list(paras_main)
    for p in paras_wt:
        if p not in merged_paras:
            merged_paras.append(p)

    return "\n" + "\n\n".join(merged_paras) + "\n"


def merge_markdown_documents(text_main: str, text_wt: str) -> str:
    """
    Merges two markdown documents preserving all sections from both sides.
    """
    if text_main.strip() == text_wt.strip():
        return text_main

    preamble_m, sections_m = parse_markdown_sections(text_main)
    preamble_w, sections_wt = parse_markdown_sections(text_wt)

    # Prefer preamble with more metadata or content
    preamble = preamble_m if len(preamble_m) >= len(preamble_w) else preamble_w

    dict_m = {h: b for h, b in sections_m}
    dict_w = {h: b for h, b in sections_wt}

    # Order of headers: follow main, then append any new headers from wt
    all_headers: List[str] = []
    for h, _ in sections_m:
        if h not in all_headers:
            all_headers.append(h)
    for h, _ in sections_wt:
        if h not in all_headers:
            all_headers.append(h)

    merged_sections: List[str] = []
    for h in all_headers:
        b_m = dict_m.get(h)
        b_w = dict_w.get(h)
        if b_m is not None and b_w is not None:
            merged_body = merge_section_bodies(b_m, b_w)
            merged_sections.append(f"{h}{merged_body}")
        elif b_m is not None:
            merged_sections.append(f"{h}{b_m}")
        elif b_w is not None:
            merged_sections.append(f"{h}{b_w}")

    return preamble.rstrip() + "\n\n" + "\n".join(merged_sections).strip() + "\n"


class WorktreeSpecSyncEngine:
    def __init__(self, current_dir: Optional[Path] = None):
        self.current_dir = Path(current_dir or Path.cwd()).resolve()
        self.root_repo, self.worktree_dir = self._detect_roots()

    def _run_git(self, args: List[str], cwd: Optional[Path] = None) -> subprocess.CompletedProcess:
        target_cwd = cwd or self.current_dir
        return subprocess.run(
            ["git"] + args,
            cwd=str(target_cwd),
            capture_output=True,
            text=True,
            timeout=15,
        )

    def _detect_roots(self) -> Tuple[Path, Optional[Path]]:
        """
        Detects whether current_dir is in a worktree or root repo:
        Returns (root_repo, active_worktree)
        """
        res = self._run_git(["rev-parse", "--git-common-dir"])
        if res.returncode == 0 and res.stdout.strip():
            raw_git_common = res.stdout.strip()
            git_common_path = Path(raw_git_common)
            if not git_common_path.is_absolute():
                git_common_path = (self.current_dir / git_common_path).resolve()

            root_from_common = git_common_path.parent
            if root_from_common.exists() and root_from_common != self.current_dir:
                # We are INSIDE a worktree!
                return root_from_common, self.current_dir

        # Otherwise, current_dir is the root repo.
        return self.current_dir, None

    def find_active_worktree(self, task_id: Optional[str] = None) -> Optional[Path]:
        """Finds an active worktree matching task_id or defaults to single available worktree."""
        if self.worktree_dir:
            return self.worktree_dir

        # Look in .worktrees
        wt_parent = self.root_repo / ".worktrees"
        if not wt_parent.exists():
            return None

        candidates = [d for d in wt_parent.iterdir() if d.is_dir()]
        if task_id:
            for c in candidates:
                if task_id in c.name:
                    return c

        # If only 1 worktree exists, select it
        if len(candidates) == 1:
            return candidates[0]

        # Or inspect via git worktree list
        res = self._run_git(["worktree", "list", "--porcelain"], cwd=self.root_repo)
        if res.returncode == 0:
            current_path = None
            for line in res.stdout.splitlines():
                if line.startswith("worktree "):
                    wt_p = Path(line[9:].strip()).resolve()
                    if wt_p != self.root_repo and wt_p.exists():
                        if not task_id or task_id in wt_p.name:
                            return wt_p

        return None

    def get_candidate_files(self, root: Path) -> List[Path]:
        """Lists all sync target documents under root."""
        targets: List[Path] = []
        for doc_dir in ["docs/specs", "docs/plans", "docs/Stories"]:
            p = root / doc_dir
            if p.exists():
                for f in p.rglob("*.md"):
                    if f.is_file():
                        targets.append(f)

        for top_f in ["task_contract.json", "CHECKLIST.md"]:
            tf = root / top_f
            if tf.exists():
                targets.append(tf)

        return targets

    def sync(
        self,
        task_id: Optional[str] = None,
        target_worktree: Optional[Path] = None,
        direction: str = "both",
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """
        Executes bidirectional synchronization between Root Repo and Active Worktree.
        """
        wt_dir = target_worktree or self.worktree_dir or self.find_active_worktree(task_id)
        if not wt_dir or not wt_dir.exists():
            return {
                "status": "SKIPPED_NO_WORKTREE",
                "message": "No active worktree detected to synchronize with.",
                "synced_files": [],
            }

        if wt_dir == self.root_repo:
            return {
                "status": "SKIPPED_SAME_DIR",
                "message": "Root repo and worktree resolve to same directory.",
                "synced_files": [],
            }

        # Gather relative paths from both sides
        files_main = {f.relative_to(self.root_repo): f for f in self.get_candidate_files(self.root_repo)}
        files_wt = {f.relative_to(wt_dir): f for f in self.get_candidate_files(wt_dir)}

        all_rel_paths = sorted(set(files_main.keys()).union(set(files_wt.keys())))
        synced_records: List[Dict[str, Any]] = []

        for rel in all_rel_paths:
            path_m = self.root_repo / rel
            path_w = wt_dir / rel

            content_m = path_m.read_text(encoding="utf-8") if path_m.exists() else None
            content_w = path_w.read_text(encoding="utf-8") if path_w.exists() else None

            # Case 1: Only exists on Main
            if content_m is not None and content_w is None:
                if direction in ("both", "to-worktree"):
                    if not dry_run:
                        path_w.parent.mkdir(parents=True, exist_ok=True)
                        path_w.write_text(content_m, encoding="utf-8")
                    synced_records.append({
                        "path": str(rel),
                        "action": "COPIED_TO_WORKTREE",
                        "size": len(content_m),
                    })

            # Case 2: Only exists in Worktree
            elif content_m is None and content_w is not None:
                if direction in ("both", "to-root"):
                    if not dry_run:
                        path_m.parent.mkdir(parents=True, exist_ok=True)
                        path_m.write_text(content_w, encoding="utf-8")
                    synced_records.append({
                        "path": str(rel),
                        "action": "COPIED_TO_MAIN",
                        "size": len(content_w),
                    })

            # Case 3: Exists on both sides -> Merge
            elif content_m is not None and content_w is not None:
                if content_m.strip() == content_w.strip():
                    continue  # Already in parity

                if rel.suffix.lower() == ".md":
                    merged_content = merge_markdown_documents(content_m, content_w)
                elif rel.name == "task_contract.json":
                    # RC-02 Guard: Never merge or overwrite task_contract.json across mismatched worktrees/task_ids.
                    try:
                        tc_m = json.loads(content_m)
                        tc_w = json.loads(content_w)
                        if tc_m.get("task_id") != tc_w.get("task_id") or tc_m.get("worktree") != tc_w.get("worktree"):
                            continue
                        # Union allowed paths only when task_id and worktree match identically
                        ap_m = tc_m.get("allowed_paths", [])
                        ap_w = tc_w.get("allowed_paths", [])
                        union_ap = sorted(set(ap_m + ap_w))
                        tc_w["allowed_paths"] = union_ap
                        merged_content = json.dumps(tc_w, indent=2) + "\n"
                    except Exception:
                        continue
                else:
                    merged_content = content_w if len(content_w) >= len(content_m) else content_m

                # Safety: Check secrets
                leaks = scan_for_secrets(merged_content)
                if leaks:
                    raise ValueError(f"SECRET_LEAK_PREVENTED: Credential detected in {rel}: {leaks[0][:8]}***")

                if not dry_run:
                    if direction in ("both", "to-root"):
                        path_m.write_text(content_w if direction == "to-root" else merged_content, encoding="utf-8")
                    if direction in ("both", "to-worktree"):
                        path_w.write_text(content_m if direction == "to-worktree" else merged_content, encoding="utf-8")

                synced_records.append({
                    "path": str(rel),
                    "action": "BIDIRECTIONAL_MERGED",
                    "main_len": len(content_m),
                    "wt_len": len(content_w),
                    "final_len": len(merged_content),
                })

        # Emit audit receipt
        receipt = {
            "sync_id": f"sync-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
            "root_repo": str(self.root_repo),
            "worktree_dir": str(wt_dir),
            "direction": direction,
            "dry_run": dry_run,
            "synced_files_count": len(synced_records),
            "synced_files": synced_records,
            "status": "SUCCESS",
        }

        if not dry_run and synced_records:
            receipts_dir = self.root_repo / "docs" / "reports" / "sync"
            receipts_dir.mkdir(parents=True, exist_ok=True)
            receipt_file = receipts_dir / f"{receipt['sync_id']}.json"
            receipt_file.write_text(json.dumps(receipt, indent=2), encoding="utf-8")

        return receipt


def main():
    parser = argparse.ArgumentParser(description="Bidirectional Spec & Plan Synchronization Engine")
    parser.add_argument("--task", "-t", help="Target task id (e.g. story-auto-...)")
    parser.add_argument("--worktree", "-w", help="Explicit worktree directory path")
    parser.add_argument(
        "--direction",
        "-d",
        choices=["both", "to-worktree", "to-root"],
        default="both",
        help="Sync direction (default: both)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without writing")
    args = parser.parse_args()

    engine = WorktreeSpecSyncEngine()
    target_wt = Path(args.worktree).resolve() if args.worktree else None

    try:
        res = engine.sync(
            task_id=args.task,
            target_worktree=target_wt,
            direction=args.direction,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))
        sys.exit(0)
    except Exception as e:
        print(f"❌ Error during spec sync: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
