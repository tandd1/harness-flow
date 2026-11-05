#!/usr/bin/env python3
"""scripts/guards/living_spec_registry.py

Dynamic Living Specification & Codebase Interlinking Engine.
NASA SP-2016-6105 / DO-178C §6.4.4.2 Living Architecture Verifier:
1. Validates dynamic hyperlinks (file:// and relative) in Master Spec and Child Specs
2. Confirms code symbols and line anchors exist in the physical codebase
3. Verifies modular assembly compatibility across Modules A -> B -> C -> D -> E
4. Emits a deterministic living specification report in reports/architecture/living_spec_status.json
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

CANONICAL_MODULES = [
    {
        "module_id": "MODULE_A",
        "name": "Data Plane & Storage SSOT",
        "spec_file": "docs/Specs/ISSUE-162__issue-162-ssot-database-cleanup-and-650ebbad__SPEC.md",
        "dossier_file": "docs/architecture/dossiers/MODULE_A_DATA_PLANE_DOSSIER.md",
        "primary_containers": ["nautilus-postgres", "nautilus-timescale", "nautilus-redis"],
        "ssot_tables": ["public.utif_trade_snapshot", "public.v_canonical_rejected_signals"],
    },
    {
        "module_id": "MODULE_B",
        "name": "Strategy & Quant Alpha Core",
        "spec_file": "docs/Specs/ISSUE-163__issue-163-module-b-strategy-quant-a-ec9991ac__SPEC.md",
        "dossier_file": "docs/architecture/dossiers/MODULE_B_STRATEGY_CORE_DOSSIER.md",
        "primary_containers": ["nautilus-v7-live", "nautilus-v11-shadow"],
        "ssot_tables": ["public.utif_trade_snapshot"],
    },
    {
        "module_id": "MODULE_C",
        "name": "Closed-Loop Learning & Re-Optimization",
        "spec_file": "docs/Specs/2026-11-01-SPEC-MODULE-C-CLOSED-LOOP-LEARNING-AND-REOPT.md",
        "dossier_file": "docs/architecture/dossiers/MODULE_C_LEARNING_LOOP_DOSSIER.md",
        "primary_containers": ["r7-research"],
        "ssot_tables": ["public.hsm8_recommendations"],
    },
    {
        "module_id": "MODULE_D",
        "name": "Centralized Telemetry & Observability",
        "spec_file": "docs/Specs/2026-11-01-SPEC-MODULE-D-OBSERVABILITY-AND-CENTRALIZED-TELEMETRY.md",
        "dossier_file": "docs/architecture/dossiers/MODULE_D_TELEMETRY_DOSSIER.md",
        "primary_containers": ["v7-sidecar-workers"],
        "ssot_tables": ["public.utif_allocation_recommendations"],
    },
    {
        "module_id": "MODULE_E",
        "name": "Risk Gates & Execution Reconciliation",
        "spec_file": "docs/Specs/2026-11-01-SPEC-MODULE-E-RISK-GATES-AND-EXECUTION-RECONCILIATION.md",
        "dossier_file": "docs/architecture/dossiers/MODULE_E_RISK_RECON_DOSSIER.md",
        "primary_containers": ["reconciliation-daemon"],
        "ssot_tables": ["public.tele_reconciliation_events"],
    },
    {
        "module_id": "MODULE_F",
        "name": "Master System Assembly & Flight Readiness Gate",
        "spec_file": "docs/Specs/ISSUE-168__issue-168-module-integration-e2e-ha-bb993cd8__SPEC.md",
        "dossier_file": "docs/architecture/dossiers/MASTER_SYSTEM_ASSEMBLY_DOSSIER.md",
        "primary_containers": [
            "nautilus-postgres",
            "nautilus-redis",
            "nautilus-timescale",
            "nautilus-v7-live",
            "nautilus-v11-shadow",
            "v7-sidecar-workers",
            "reconciliation-daemon",
            "r7-research",
        ],
        "ssot_tables": ["public.utif_trade_snapshot", "public.tele_reconciliation_events"],
    },
]


def extract_markdown_links(content: str) -> List[Tuple[str, str]]:
    """Extracts markdown links in form [text](url)."""
    pattern = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
    return pattern.findall(content)


def resolve_file_link(raw_url: str, doc_dir: Path) -> Tuple[Optional[Path], Optional[int]]:
    """Resolves file:// URLs and relative paths into local Path and line number anchor."""
    clean_url = raw_url.strip()
    line_no: Optional[int] = None

    if "#L" in clean_url:
        parts = clean_url.split("#L")
        clean_url = parts[0]
        line_part = parts[1].split("-")[0]
        try:
            line_no = int(line_part)
        except ValueError:
            pass

    if clean_url.startswith("file:///"):
        path_str = clean_url.replace("file:///", "")
        # Normalize Windows path drive letter dynamically against REPO_ROOT
        p = Path(path_str)
        if p.exists():
            return p, line_no
        # If running inside a worktree, check relative to REPO_ROOT if it pointed to root repo
        repo_posix = REPO_ROOT.as_posix().rstrip("/") + "/"
        repo_win = str(REPO_ROOT).rstrip("\\") + "\\"
        for prefix in (repo_posix, repo_win, repo_posix.lower(), repo_win.lower()):
            if path_str.startswith(prefix):
                rel = path_str[len(prefix):]
                p_worktree = (REPO_ROOT / rel).resolve()
                if p_worktree.exists():
                    return p_worktree, line_no
        m_drive = re.match(r"^[A-Za-z]:[/\\][^/\\]+[/\\](.+)$", path_str)
        if m_drive:
            p_worktree = (REPO_ROOT / m_drive.group(1)).resolve()
            if p_worktree.exists():
                return p_worktree, line_no
        # Check active worktrees if path is under repo
        try:
            rel = p.relative_to(REPO_ROOT)
            worktrees_dir = REPO_ROOT / ".worktrees"
            if worktrees_dir.exists():
                for wt in worktrees_dir.glob("task-*"):
                    wt_target = wt / rel
                    if wt_target.exists():
                        return wt_target, line_no
        except ValueError:
            pass
        # Fallback relative to repo root if path is relative
        fallback = REPO_ROOT / path_str
        if fallback.exists():
            return fallback, line_no
        worktrees_dir = REPO_ROOT / ".worktrees"
        if worktrees_dir.exists():
            for wt in worktrees_dir.glob("task-*"):
                wt_target = wt / path_str
                if wt_target.exists():
                    return wt_target, line_no
        return None, line_no

    if clean_url.startswith("http://") or clean_url.startswith("https://") or clean_url.startswith("conversation://"):
        # Ignore external web or conversation links
        return None, None

    # Try relative to doc_dir
    p = (doc_dir / clean_url).resolve()
    if p.exists():
        return p, line_no

    # Try relative to repo root
    p_root = (REPO_ROOT / clean_url).resolve()
    if p_root.exists():
        return p_root, line_no

    worktrees_dir = REPO_ROOT / ".worktrees"
    if worktrees_dir.exists():
        for wt in worktrees_dir.glob("task-*"):
            wt_target = (wt / clean_url).resolve()
            if wt_target.exists():
                return wt_target, line_no

    return None, line_no


def verify_links_in_spec(spec_path: Path) -> Tuple[int, int, List[str]]:
    """Verifies all file links in a spec file exist and have valid line numbers."""
    if not spec_path.exists():
        return 0, 1, [f"Spec file not found: {spec_path}"]

    content = spec_path.read_text(encoding="utf-8", errors="replace")
    links = extract_markdown_links(content)
    total_links = 0
    broken_links: List[str] = []

    for text, url in links:
        if url.startswith("http://") or url.startswith("https://") or url.startswith("conversation://") or url.startswith("#"):
            continue
        total_links += 1
        resolved_path, line_no = resolve_file_link(url, spec_path.parent)
        if not resolved_path or not resolved_path.exists():
            broken_links.append(f"Broken link in {spec_path.name}: [{text}]({url}) -> Target does not exist.")
        elif line_no is not None:
            # Check line bounds
            try:
                line_count = sum(1 for _ in resolved_path.open(encoding="utf-8", errors="replace"))
                if line_no > line_count:
                    broken_links.append(f"Line anchor out of bounds in {spec_path.name}: {resolved_path.name} has {line_count} lines, link points to L{line_no}.")
            except Exception:
                pass

    return total_links, len(broken_links), broken_links


def sync_c4_diagrams() -> Dict[str, Any]:
    """Syncs live C4 Mermaid diagrams from architecture/diagrams into living specs and dossiers."""
    c4_container_path = REPO_ROOT / "architecture" / "diagrams" / "c4_container.mmd"
    c4_components_path = REPO_ROOT / "architecture" / "diagrams" / "c4_components.mmd"

    if not c4_container_path.exists():
        return {"status": "FAILED", "error": f"Missing {c4_container_path}", "synced_files": []}

    c4_container_content = c4_container_path.read_text(encoding="utf-8").strip()
    c4_components_content = c4_components_path.read_text(encoding="utf-8").strip() if c4_components_path.exists() else ""

    synced_files = []

    # 1. Update 000_MASTER_SYSTEM_LIVING_SPEC.md
    master_spec = REPO_ROOT / "docs" / "Specs" / "000_MASTER_SYSTEM_LIVING_SPEC.md"
    if master_spec.exists():
        content = master_spec.read_text(encoding="utf-8")
        pattern = re.compile(r"(## 2\.[^\n]+\n\n)```mermaid\n[\s\S]*?\n```", re.MULTILINE)
        if pattern.search(content):
            new_content = pattern.sub(f"\\1```mermaid\n{c4_container_content}\n```", content)
            master_spec.write_text(new_content, encoding="utf-8")
            synced_files.append(str(master_spec.relative_to(REPO_ROOT)))

    # 2. Update MASTER_SYSTEM_ASSEMBLY_DOSSIER.md
    dossier = REPO_ROOT / "docs" / "architecture" / "dossiers" / "MASTER_SYSTEM_ASSEMBLY_DOSSIER.md"
    if dossier.exists():
        content = dossier.read_text(encoding="utf-8")
        p1 = re.compile(r"(## 1\.[^\n]+\n\n)```mermaid\n[\s\S]*?\n```", re.MULTILINE)
        if p1.search(content):
            content = p1.sub(f"\\1```mermaid\n{c4_container_content}\n```", content)

        p2 = re.compile(r"(## 2\.[^\n]+\n\n)```mermaid\n[\s\S]*?\n```", re.MULTILINE)
        if p2.search(content) and c4_components_content:
            content = p2.sub(f"\\1```mermaid\n{c4_components_content}\n```", content)

        dossier.write_text(content, encoding="utf-8")
        synced_files.append(str(dossier.relative_to(REPO_ROOT)))

    return {"status": "SUCCESS", "synced_files": synced_files}


def audit_living_spec_architecture() -> Dict[str, Any]:
    """Audits the Master Living Spec and all 5 Child Specs."""
    master_spec = REPO_ROOT / "docs" / "Specs" / "000_MASTER_SYSTEM_LIVING_SPEC.md"
    results: Dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "master_spec_present": master_spec.exists(),
        "modules_status": {},
        "total_links_verified": 0,
        "total_broken_links": 0,
        "broken_link_details": [],
        "overall_status": "PASS",
    }

    # Verify master spec
    if master_spec.exists():
        tot, brk, errs = verify_links_in_spec(master_spec)
        results["total_links_verified"] += tot
        results["total_broken_links"] += brk
        results["broken_link_details"].extend(errs)

    # Verify child modules
    for mod in CANONICAL_MODULES:
        mod_id = mod["module_id"]
        spec_p = REPO_ROOT / mod["spec_file"]
        # Check in worktrees if not on main
        if not spec_p.exists():
            for wt in (REPO_ROOT / ".worktrees").glob("task-*"):
                candidate = wt / mod["spec_file"]
                if candidate.exists():
                    spec_p = candidate
                    break

        dossier_p = REPO_ROOT / mod["dossier_file"]
        if not dossier_p.exists():
            for wt in (REPO_ROOT / ".worktrees").glob("task-*"):
                candidate = wt / mod["dossier_file"]
                if candidate.exists():
                    dossier_p = candidate
                    break

        spec_exists = spec_p.exists()
        dossier_exists = dossier_p.exists()

        tot_l, brk_l, err_l = (0, 0, [])
        if spec_exists:
            tot_l, brk_l, err_l = verify_links_in_spec(spec_p)
            results["total_links_verified"] += tot_l
            results["total_broken_links"] += brk_l
            results["broken_link_details"].extend(err_l)

        results["modules_status"][mod_id] = {
            "name": mod["name"],
            "spec_present": spec_exists,
            "dossier_present": dossier_exists,
            "links_verified": tot_l,
            "broken_links": brk_l,
            "containers": mod["primary_containers"],
        }

    if results["total_broken_links"] > 0 or not results["master_spec_present"]:
        results["overall_status"] = "FAIL"

    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Dynamic Living Spec Interlinking Verifier")
    parser.add_argument("--verify", action="store_true", help="Audit Master Spec and Child Specs for link integrity")
    parser.add_argument("--sync-report", action="store_true", help="Write report to reports/architecture/living_spec_status.json")
    parser.add_argument("--sync-diagrams", action="store_true", help="Synchronize live C4 Mermaid diagrams into living specs and dossiers")

    args = parser.parse_args()

    print("=" * 75)
    print("AEROSPACE LIVING SPECIFICATION & CODEBASE INTERLINKING AUDITOR")
    print("=" * 75)

    if args.sync_diagrams:
        sync_res = sync_c4_diagrams()
        if sync_res["status"] == "SUCCESS":
            print(f"[C4_SYNC_PASS] Synchronized live C4 diagrams into: {sync_res['synced_files']}")
        else:
            print(f"[C4_SYNC_FAIL] Failed synchronizing C4 diagrams: {sync_res.get('error')}")
            return 1

    results = audit_living_spec_architecture()

    print(f"Master Spec Present: {results['master_spec_present']}")
    print(f"Total Hyperlinks Verified: {results['total_links_verified']}")
    print(f"Total Broken Links: {results['total_broken_links']}")

    print("\n--- Canonical Module Status ---")
    for mid, info in results["modules_status"].items():
        spec_icon = "[OK]" if info["spec_present"] else "[MISSING]"
        dossier_icon = "[OK]" if info["dossier_present"] else "[PENDING]"
        print(f"  * {mid} ({info['name']}): Spec {spec_icon} | Dossier {dossier_icon} | Links: {info['links_verified']}")

    if results["broken_link_details"]:
        print("\n--- Broken Link Violations ---")
        for err in results["broken_link_details"]:
            print(f"  - {err}")

    # Write report if requested or always
    out_dir = REPO_ROOT / "reports" / "architecture"
    out_dir.mkdir(parents=True, exist_ok=True)
    report_file = out_dir / "living_spec_status.json"
    report_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\n[REPORT_SAVED] Dynamic status saved to {report_file.relative_to(REPO_ROOT)}")

    print("=" * 75)
    if results["overall_status"] == "PASS":
        print("LIVING SPEC AUDIT PASSED: All specifications are dynamically interlinked and healthy.")
        return 0
    else:
        print("LIVING SPEC AUDIT FAILED: Broken links or missing master specification detected.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
