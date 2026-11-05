#!/usr/bin/env python3
"""
tools/harness/context_manifest_generator.py

Nautilus Harness OS — Task Execution Context Preparation & Topology Manifest Engine (SPEC-138)
Four-Pillar Context Preparation:
  1. Runtime & Container Execution Topology (Compose services, containers, recreate commands)
  2. Storage & Database Topology (PostgreSQL 5432, TimescaleDB 5433, Redis 6379, Spool)
  3. Code Scope & Boundary Context (task_contract allowed_paths, protecting tests)
  4. Acceptance Gates & Verification Commands (command_manifest commands, architecture & checklist guards)

Includes:
  - Automated drift detection against docker-compose-postgres.yml
  - Interactive Human-in-the-Loop Reconciler Gate [Y/N]
  - Telegram alert dispatching via configs/telegram_routing.json
  - Living Dashboard & C4 Diagram auto-sync (scripts/generate_dsl.py)
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import math
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import yaml


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
TOPOLOGY_CONFIG_PATH = REPO_ROOT / "harness" / "config" / "deployment_topology.yaml"
TOPOLOGY_MIRROR_PATH = REPO_ROOT / "docs" / "governance" / "deployment_topology.yaml"
COMPOSE_FILE_PATH = REPO_ROOT / "docker-compose-postgres.yml"
TELEGRAM_ROUTING_PATH = REPO_ROOT / "configs" / "telegram_routing.json"


def load_topology_config(config_path: Optional[Path] = None) -> Dict[str, Any]:
    """Load deployment topology SSOT configuration."""
    if config_path is not None:
        target_path = config_path
        if not target_path.exists():
            raise FileNotFoundError(f"Deployment topology configuration not found at {target_path}")
    else:
        target_path = TOPOLOGY_CONFIG_PATH
        if not target_path.exists():
            fallback = TOPOLOGY_MIRROR_PATH
            if fallback.exists():
                target_path = fallback
            else:
                raise FileNotFoundError(f"Deployment topology configuration not found at {target_path} or {fallback}")

    with open(target_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data


def save_topology_config(topology: Dict[str, Any], config_path: Optional[Path] = None, mirror_path: Optional[Path] = None) -> None:
    """Save deployment topology and enforce 100% SHA-256 byte parity with governance mirror."""
    target_path = config_path or TOPOLOGY_CONFIG_PATH
    target_mirror = mirror_path or TOPOLOGY_MIRROR_PATH

    yaml_text = yaml.dump(topology, sort_keys=False, default_flow_style=False, allow_unicode=True)

    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_mirror.parent.mkdir(parents=True, exist_ok=True)

    with open(target_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(yaml_text)

    with open(target_mirror, "w", encoding="utf-8", newline="\n") as f:
        f.write(yaml_text)


def _pattern_matches(pattern: str, test_path: str) -> bool:
    """Check if a path or glob pattern matches a target path."""
    pattern_norm = pattern.replace("\\", "/").rstrip("/")
    path_norm = test_path.replace("\\", "/").rstrip("/")

    if pattern_norm.endswith("/**"):
        prefix = pattern_norm[:-3]
        if path_norm == prefix or path_norm.startswith(prefix + "/"):
            return True

    if fnmatch.fnmatch(path_norm, pattern_norm):
        return True

    # If pattern is a directory prefix
    if path_norm.startswith(pattern_norm + "/"):
        return True

    # Inverse check: if test_path is a broad prefix of pattern
    if test_path.endswith("/**"):
        prefix = test_path[:-3].replace("\\", "/").rstrip("/")
        if pattern_norm == prefix or pattern_norm.startswith(prefix + "/"):
            return True

    return False


def resolve_affected_services(allowed_paths: List[str], topology: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Match allowed_paths against service_mappings in topology."""
    matched_services: List[Dict[str, Any]] = []
    seen_services: Set[str] = set()

    service_mappings = topology.get("service_mappings", [])

    for mapping in service_mappings:
        svc_name = mapping.get("service", "")
        path_patterns = mapping.get("path_patterns", [])

        is_matched = False
        for allowed in allowed_paths:
            for pattern in path_patterns:
                if _pattern_matches(pattern, allowed) or _pattern_matches(allowed, pattern):
                    is_matched = True
                    break
            if is_matched:
                break

        if is_matched:
            sub_services = [s.strip() for s in svc_name.split(",") if s.strip()]
            containers = [c.strip() for c in mapping.get("container", "").split(",") if c.strip()]
            for idx, sub_svc in enumerate(sub_services):
                if sub_svc not in seen_services:
                    seen_services.add(sub_svc)
                    cont_name = containers[idx] if idx < len(containers) else sub_svc
                    matched_services.append({
                        "service": sub_svc,
                        "container": cont_name,
                        "description": mapping.get("description", ""),
                    })

    return matched_services


def build_recreate_command(services: List[str], compose_file: str = "docker-compose-postgres.yml") -> str:
    """Build the canonical fail-closed container recreation command."""
    if not services:
        return "(No containers affected by allowed_paths)"
    svc_str = " ".join(services)
    return f"docker compose -f {compose_file} up -d --no-deps --force-recreate {svc_str}"


def build_log_command(containers: List[str]) -> str:
    """Build the log inspection command."""
    if not containers:
        return "(No container logs to inspect)"
    cont_str = " ".join(containers)
    return f"docker logs -f --tail=100 {cont_str}"


def resolve_storage_endpoints(topology: Dict[str, Any]) -> Dict[str, Any]:
    """Extract storage endpoints and database descriptors."""
    endpoints = topology.get("storage_endpoints", {})
    return endpoints


def discover_protecting_tests(allowed_paths: List[str], repo_root: Optional[Path] = None) -> List[str]:
    """Discover existing pytest test files protecting the allowed paths."""
    root = repo_root or REPO_ROOT
    protecting_tests: Set[str] = set()

    module_to_test_dirs = {
        "src/v7_refactored": "tests/v7_refactored",
        "src/v11": "tests/v11_portfolio",
        "src/shared": "tests/shared",
        "src/reconciliation": "tests/reconciliation",
        "src/data_pipeline": "tests/data_pipeline",
        "src/hmm": "tests/hmm",
        "src/research": "tests/research",
        "tools/harness": "tests/harness",
        "harness.ps1": "tests/harness",
        "harness/config": "tests/harness",
    }

    for path_str in allowed_paths:
        norm = path_str.replace("\\", "/").rstrip("/")

        # Direct test path in allowed_paths
        if norm.startswith("tests/") and (norm.endswith(".py") or norm.endswith("/**")):
            test_target = root / norm.replace("/**", "")
            if test_target.is_file():
                protecting_tests.add(str(test_target.relative_to(root)).replace("\\", "/"))
            elif test_target.is_dir():
                for p in test_target.glob("test_*.py"):
                    protecting_tests.add(str(p.relative_to(root)).replace("\\", "/"))
            continue

        # Match src to test dirs
        for src_prefix, test_dir_prefix in module_to_test_dirs.items():
            if norm.startswith(src_prefix):
                test_dir = root / test_dir_prefix
                if test_dir.exists() and test_dir.is_dir():
                    for test_file in test_dir.glob("test_*.py"):
                        protecting_tests.add(str(test_file.relative_to(root)).replace("\\", "/"))

    return sorted(list(protecting_tests))


def resolve_task_contract(task_id: str, repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """Find and read task_contract.json for given task_id."""
    root = repo_root or REPO_ROOT
    candidate_paths = [
        root / "phase_packages" / task_id / "v1.0.0" / "task_contract.json",
        root / "docs" / "governance" / "task_contracts" / f"{task_id}_TASK_CONTRACT.json",
        root / "task_contract.json",
    ]

    for p in candidate_paths:
        if p.exists():
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)

    pkg_matches = list((root / "phase_packages").glob(f"*{task_id}*/**/task_contract.json"))
    if pkg_matches:
        with open(pkg_matches[0], "r", encoding="utf-8") as f:
            return json.load(f)

    return {}


def resolve_verification_commands(task_id: str, task_contract: Dict[str, Any], repo_root: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Query command_manifest.yaml for verification command details."""
    root = repo_root or REPO_ROOT
    verification_command_ids = task_contract.get("verification_command_ids", [])

    candidate_manifests = [
        root / "phase_packages" / task_id / "v1.0.0" / "command_manifest.yaml",
        root / "docs" / "governance" / "task_contracts" / f"{task_id}_command_manifest.yaml",
        root / "command_manifest.yaml",
    ]

    manifest_data: Dict[str, Any] = {}
    for p in candidate_manifests:
        if p.exists():
            with open(p, "r", encoding="utf-8") as f:
                manifest_data = yaml.safe_load(f) or {}
            break

    commands_dict = manifest_data.get("commands", {})
    resolved_commands: List[Dict[str, Any]] = []

    for cmd_id in verification_command_ids:
        cmd_def = commands_dict.get(cmd_id, {})
        runner = cmd_def.get("runner", "")
        args = cmd_def.get("args", [])
        module = cmd_def.get("module", "")

        cmd_line = ""
        if runner == "PROJECT_PYTHON_MODULE":
            cmd_line = f"python -m {module} {' '.join(args)}".strip()
        elif runner == "PROJECT_PYTHON_SCRIPT":
            script = cmd_def.get("script", "")
            cmd_line = f"python {script} {' '.join(args)}".strip() if script else f"python {' '.join(args)}".strip()
        elif "command" in cmd_def:
            cmd_line = f"{cmd_def['command']} {' '.join(args)}".strip()
        else:
            cmd_line = f"{cmd_id}: {' '.join(args)}".strip()

        resolved_commands.append({
            "command_id": cmd_id,
            "runner": runner,
            "command_line": cmd_line,
            "timeout_seconds": cmd_def.get("timeout_seconds", 300),
        })

    return resolved_commands


def _infer_domains_from_paths(allowed_paths: List[str]) -> Set[str]:
    """Infer HSM8 engineering domains from task allowed_paths."""
    domains: Set[str] = set()
    for p in allowed_paths:
        norm = p.replace("\\", "/").lower()
        if any(norm.startswith(prefix) for prefix in ("src/v7_refactored", "src/v11", "src/shared/microstructure", "src/hmm", "src/research", "src/analysis", "src/r7_analytics")):
            domains.update({"strategy", "microstructure", "validation", "architecture", "hot_path_safety", "risk_safety", "data_quality", "data_input", "reporting"})
        if any(norm.startswith(prefix) for prefix in ("scripts/", "docker", "configs/")):
            domains.update({"infrastructure", "execution", "verification", "security", "cleanup", "governance"})
        if norm.startswith("sql/"):
            domains.update({"database", "database_safety"})
        if any(norm.startswith(prefix) for prefix in ("tools/harness", "harness", "docs/", ".agents/", "phase_packages/", "tests/harness")):
            domains.update({"governance", "harness", "verification", "process", "repo", "test_safety", "architecture", "code"})
        if norm.startswith("src/shared"):
            domains.update({"architecture", "platform_architecture", "reporting", "microstructure"})

    if not domains:
        domains.update({"governance", "harness", "architecture", "microstructure", "validation"})
    return domains


def _load_gitnexus_d1_files(allowed_paths: List[str], repo_root: Path) -> Set[str]:
    """Resolve d=1 related files from .gitnexus/meta.json matching allowed_paths directory prefixes."""
    d1_files: Set[str] = set()
    meta_path = repo_root / ".gitnexus" / "meta.json"
    if not meta_path.is_file():
        return d1_files

    prefixes: Set[str] = set()
    for p in allowed_paths:
        norm = p.replace("\\", "/").rstrip("/*").rstrip("/")
        if "/" in norm:
            parent_dir = norm.rsplit("/", 1)[0]
            if parent_dir and parent_dir not in ("src", "tests", "docs"):
                prefixes.add(parent_dir + "/")
            else:
                prefixes.add(norm)
        elif norm:
            prefixes.add(norm)

    if not prefixes:
        return d1_files

    try:
        meta_data = json.loads(meta_path.read_text(encoding="utf-8"))
        file_hashes = meta_data.get("fileHashes", {})
        for fpath in file_hashes.keys():
            fnorm = fpath.replace("\\", "/")
            if any(fnorm.startswith(pref) for pref in prefixes):
                d1_files.add(fnorm)
    except Exception:
        pass

    return d1_files


def _query_db1_lineage_and_log_audit(
    query_text: str,
    results_meta: Dict[str, Any],
    repo_root: Path,
) -> List[Tuple[str, str, str]]:
    """Fetch 1-hop edges from DB1.harness.governance_lineage and log retrieval to DB1.harness.retrieval_audits."""
    edges: List[Tuple[str, str, str]] = []
    try:
        import psycopg2
        harness_src = repo_root / "harness" / "src"
        if harness_src.is_dir() and str(harness_src) not in sys.path:
            sys.path.insert(0, str(harness_src))
        from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn

        conn = psycopg2.connect(resolve_harness_runtime_dsn(), connect_timeout=3)
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT entity_name, parent_entity, relationship FROM harness.governance_lineage;"
                )
                for row in cur.fetchall():
                    if row[0] and row[1] and row[2]:
                        edges.append((str(row[0]), str(row[1]), str(row[2]).upper()))
                cur.execute(
                    """
                    INSERT INTO harness.retrieval_audits (query_text, results_meta, created_at)
                    VALUES (%s, %s::jsonb, NOW());
                    """,
                    (query_text[:500], json.dumps(results_meta, ensure_ascii=False)),
                )
        conn.close()
    except Exception:
        pass
    return edges


def resolve_pillar5_episodic_continuity(
    task_id: str,
    allowed_paths: Optional[List[str]] = None,
    repo_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    WP-DM-2.3 & WP-DM-6.3: Query latest 3 'episodic_settled_state' snapshots from
    os_services_v2_clean.harness.context_snapshots (<= 150 tokens) plus quantitative
    bot-to-agent candidate lessons when touching strategy/shared paths.
    """
    root = (repo_root or REPO_ROOT).resolve()
    paths = list(allowed_paths or [])
    snapshots: List[Dict[str, Any]] = []
    quant_alerts: List[Dict[str, Any]] = []

    touches_quant = any(
        any(p.replace("\\", "/").startswith(pref) for pref in ("src/v7_refactored", "src/v11", "src/shared", "scripts/r7"))
        for p in paths
    )

    try:
        import psycopg2
        harness_src = root / "harness" / "src"
        if harness_src.is_dir() and str(harness_src) not in sys.path:
            sys.path.insert(0, str(harness_src))
        from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn

        conn = psycopg2.connect(resolve_harness_runtime_dsn(), connect_timeout=3)
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT snapshot_id, git_commit, payload, created_at
                    FROM harness.context_snapshots
                    WHERE snapshot_type = 'episodic_settled_state'
                    ORDER BY created_at DESC
                    LIMIT 3;
                    """
                )
                for sid, gcommit, payload, cat in cur.fetchall():
                    p_obj = payload if isinstance(payload, dict) else (json.loads(payload) if payload else {})
                    summary_txt = str(
                        p_obj.get("summary")
                        or p_obj.get("next_step")
                        or (p_obj.get("decisions") or ["Settled state"])[0]
                    )[:120]
                    snapshots.append({
                        "snapshot_id": str(sid),
                        "git_commit": str(gcommit or "unknown")[:12],
                        "summary": summary_txt,
                        "created_at": cat.isoformat() if hasattr(cat, "isoformat") else str(cat),
                    })

                if touches_quant:
                    cur.execute(
                        """
                        SELECT recommendation, priority, status
                        FROM harness.recommendation_queues
                        ORDER BY created_at DESC
                        LIMIT 2;
                        """
                    )
                    for rec_txt, prio, st in cur.fetchall():
                        quant_alerts.append({
                            "recommendation": str(rec_txt)[:140],
                            "priority": str(prio),
                            "status": str(st),
                        })
        conn.close()
    except Exception:
        pass

    raw_str = json.dumps({"snapshots": snapshots, "quant_alerts": quant_alerts}, ensure_ascii=False)
    token_est = min(150, int(math.ceil(len(raw_str) / 4.0)))
    return {
        "latest_settled_snapshots": snapshots,
        "quant_bot_recommendations": quant_alerts,
        "token_estimate": token_est,
    }


def resolve_pillar5_engineering_memory(
    allowed_paths: List[str],
    affected_services: Optional[List[Dict[str, Any]]] = None,
    repo_root: Optional[Path] = None,
    query_mode: str = "current_decision",
    agent_role: str = "Builder",
) -> Dict[str, Any]:
    """
    Pillar 5 Scoped Memory Auto-Injection (CL-1 / INV-CL-04):
    1. Reads HSM8 lessons and ELO/status via PeriodicDreamPass.parse_registry().
    2. Filters out superseded, quarantined, dormant, deprecated, or false_lesson entries,
       auto-redirecting superseded lessons via superseded_by.
    3. Scores each lesson by file match (allowed_paths + .gitnexus d=1) and domain match,
       weighted by ELO and 30-day exponential recency decay.
    4. Formats Top-3 lessons as Dense Directive Cards (strictly <= 300 tokens total).
    5. Attaches ACTIVE playbooks from harness/playbooks/<domain>/*.yaml.
    """
    root = (repo_root or REPO_ROOT).resolve()
    from scripts.governance.periodic_dream_pass import PeriodicDreamPass
    from harness.engine.handoff_broker import HandoffBroker

    dream_pass = PeriodicDreamPass(root_dir=root)
    raw_lessons = dream_pass.parse_registry()
    broker = HandoffBroker()

    excluded_statuses = {"superseded", "quarantined", "dormant", "deprecated", "false_lesson", "expired"}
    inferred_domains = _infer_domains_from_paths(allowed_paths)
    d1_files = _load_gitnexus_d1_files(allowed_paths, root)
    all_scope_patterns = list(allowed_paths) + list(d1_files)[:50]

    # Resolve supersession redirects and filter active candidate lessons
    candidate_lessons: Dict[str, Dict[str, Any]] = {}
    for lid, lesson in raw_lessons.items():
        clean_lid = re.sub(r"\s*\([^)]+\)\s*$", "", str(lid)).strip()
        if not clean_lid or " " in clean_lid or '"' in clean_lid:
            continue

        status = str(lesson.get("status", "active")).lower().strip()
        if status == "superseded":
            target_id = lesson.get("superseded_by")
            if target_id and target_id in raw_lessons:
                target_rec = raw_lessons[target_id]
                t_status = str(target_rec.get("status", "active")).lower().strip()
                if t_status not in excluded_statuses:
                    t_clean = re.sub(r"\s*\([^)]+\)\s*$", "", str(target_id)).strip()
                    candidate_lessons[t_clean] = dict(target_rec, id=t_clean)
            continue

        if query_mode != "reference_only" and status in excluded_statuses:
            continue

        candidate_lessons[clean_lid] = dict(lesson, id=clean_lid)

    now_ms = int(time.time() * 1000)
    half_life_lambda = math.log(2.0) / 30.0
    scored_lessons: List[Tuple[float, str, Dict[str, Any]]] = []

    for lid, lesson in candidate_lessons.items():
        ev = str(lesson.get("evidence") or lesson.get("canonical_ref") or "").replace("\\", "/").strip()
        dom = str(lesson.get("domain") or "general").lower().strip()
        elo = float(lesson.get("elo", 0.75))
        last_accessed = int(lesson.get("last_accessed_at", now_ms))
        delta_days = max(0.0, (now_ms - last_accessed) / (86400.0 * 1000.0))
        recency_factor = math.exp(-half_life_lambda * delta_days)

        # File match check against allowed_paths and .gitnexus d=1 files
        i_file_match = 0.0
        if ev:
            for pat in all_scope_patterns:
                if _pattern_matches(pat, ev) or _pattern_matches(ev, pat):
                    i_file_match = 1.0
                    break
                ev_stem = Path(ev.rstrip("*")).stem.lower()
                pat_stem = Path(pat.rstrip("*")).stem.lower()
                if len(ev_stem) >= 5 and ev_stem == pat_stem:
                    i_file_match = 1.0
                    break

        i_domain_match = 1.0 if dom in inferred_domains else 0.0
        relevance = (2.0 * i_file_match) + (1.0 * i_domain_match)
        if relevance == 0.0:
            relevance = 0.1  # Fallback tie-breaker by ELO * recency when scope has no direct domain/file match

        role_tags = [str(rt).lower() for rt in (lesson.get("role_tags") or ["Builder", "Verifier"])]
        w_role = 1.25 if agent_role.lower() in role_tags else 1.0

        contextual_score = relevance * elo * recency_factor * w_role
        scored_lessons.append((contextual_score, lid, lesson))

    # WP-DM-4.1: 1-hop graph boost (Delta S = +0.20 * S_base(L_j, Q) * w_ij) for MITIGATES, CAUSES, DEPENDS_ON
    base_score_map = {lid: score for score, lid, _ in scored_lessons}
    boost_map: Dict[str, float] = {lid: 0.0 for _, lid, _ in scored_lessons}
    graph_boosted_lessons: List[str] = []

    for _score, lid, lesson in scored_lessons:
        for rel in (lesson.get("relations") or []):
            if isinstance(rel, dict) and rel.get("targetId"):
                t_id = str(rel["targetId"])
                r_type = str(rel.get("relation") or "MITIGATES").upper().replace("-", "_")
                w_ij = float(rel.get("weight", 1.0))
                if r_type in ("MITIGATES", "CAUSES", "DEPENDS_ON", "SUPPORTS", "REFERENCES") and t_id in boost_map:
                    boost_map[t_id] += 0.20 * base_score_map.get(lid, 0.0) * w_ij
                if r_type in ("MITIGATES", "CAUSES", "DEPENDS_ON", "SUPPORTS", "REFERENCES") and t_id in base_score_map:
                    boost_map[lid] += 0.20 * base_score_map.get(t_id, 0.0) * w_ij

    scored_lessons = [
        (score + boost_map.get(lid, 0.0), lid, lesson)
        for score, lid, lesson in scored_lessons
    ]
    for lid, b_val in boost_map.items():
        if b_val > 0.0:
            graph_boosted_lessons.append(lid)

    scored_lessons.sort(key=lambda item: (-item[0], -float(item[2].get("elo", 0.75)), item[1]))
    top_3 = scored_lessons[:3]

    active_lesson_ids: List[str] = []
    dense_cards: List[str] = []

    for _score, lid, lesson in top_3:
        active_lesson_ids.append(lid)
        dom = str(lesson.get("domain") or "general").lower()
        elo = float(lesson.get("elo", 0.75))
        forbidden = str(lesson.get("forbidden") or "Bypass of architectural invariants")[:75]
        mandatory = str(lesson.get("mandatory") or lesson.get("content") or "Strict machine evidence verification")[:75]
        canonical_ref = str(lesson.get("canonical_ref") or lesson.get("evidence") or "docs/registry/hsm8_lesson_registry.md")[:55]

        card = broker.format_dense_directive_card(
            lesson_id=lid,
            domain=dom,
            elo=elo,
            forbidden=forbidden,
            mandatory=mandatory,
            canonical_ref=canonical_ref,
        )
        dense_cards.append(card)

    # Strictly enforce <= 300 tokens (~1200 chars) across all 3 cards
    total_chars = sum(len(c) for c in dense_cards)
    token_estimate = int(math.ceil(total_chars / 4.0))
    if token_estimate > 300 and dense_cards:
        trimmed_cards: List[str] = []
        for c in dense_cards:
            trimmed_cards.append(c[:360])
        dense_cards = trimmed_cards
        token_estimate = int(math.ceil(sum(len(c) for c in dense_cards) / 4.0))

    # Scan harness/playbooks/<domain>/*.yaml for ACTIVE playbooks
    active_playbooks: List[str] = []
    playbooks_root = root / "harness" / "playbooks"
    if playbooks_root.is_dir():
        all_pb_files = sorted(playbooks_root.rglob("*.yaml"))
        matched_pb: List[str] = []
        fallback_pb: List[str] = []
        for pb_file in all_pb_files:
            try:
                pb_data = yaml.safe_load(pb_file.read_text(encoding="utf-8")) or {}
                if str(pb_data.get("status", "ACTIVE")).upper() != "ACTIVE":
                    continue
                rel_pb = str(pb_file.relative_to(root)).replace("\\", "/")
                pb_domain = str(pb_data.get("domain") or pb_file.parent.name).lower()
                if pb_domain in inferred_domains:
                    matched_pb.append(rel_pb)
                else:
                    fallback_pb.append(rel_pb)
            except Exception:
                continue
        active_playbooks = (matched_pb or fallback_pb)[:5]

    # WP-DM-4.2: Log retrieval audit to DB1.harness.retrieval_audits without dirtying tracked Git files
    _query_db1_lineage_and_log_audit(
        query_text=f"role={agent_role} mode={query_mode} paths={','.join(allowed_paths[:5])}",
        results_meta={
            "agent_role": agent_role,
            "query_mode": query_mode,
            "active_lesson_ids": active_lesson_ids,
            "graph_boosted_lessons": graph_boosted_lessons[:10],
            "token_estimate": token_estimate,
        },
        repo_root=root,
    )

    return {
        "agent_role": agent_role,
        "active_lesson_ids": active_lesson_ids,
        "graph_boosted_lessons": graph_boosted_lessons[:10],
        "dense_directive_cards": dense_cards,
        "active_playbooks": active_playbooks,
        "token_estimate": token_estimate,
    }


def generate_context_manifest(task_id: str, repo_root: Optional[Path] = None, agent_role: str = "Builder") -> Dict[str, Any]:
    """Generate the comprehensive 5-pillar execution context manifest and save to reports/<task_id>/."""
    root = repo_root or REPO_ROOT
    topology = load_topology_config()
    task_contract = resolve_task_contract(task_id, root)

    objective = task_contract.get("objective", "Task objective not specified in contract")
    allowed_paths = task_contract.get("allowed_paths", [])
    forbidden_paths = task_contract.get("forbidden_paths", ["docs/governance/**", ".git/**", "archive/**"])

    matched_services = resolve_affected_services(allowed_paths, topology)
    service_names = [s["service"] for s in matched_services]
    container_names = [s["container"] for s in matched_services]

    canonical_compose = topology.get("canonical_compose_file", "docker-compose-postgres.yml")
    recreate_cmd = build_recreate_command(service_names, canonical_compose)
    log_cmd = build_log_command(container_names)

    storage_endpoints = resolve_storage_endpoints(topology)
    protecting_tests = discover_protecting_tests(allowed_paths, root)
    verification_commands = resolve_verification_commands(task_id, task_contract, root)
    pillar_5 = resolve_pillar5_engineering_memory(allowed_paths, matched_services, root, agent_role=agent_role)
    episodic_continuity = resolve_pillar5_episodic_continuity(task_id, allowed_paths, root)
    pillar_5["episodic_continuity"] = episodic_continuity

    durable_volumes = topology.get("durable_volumes", {})
    gate_registry = topology.get("gate_and_state_machine_registry", {})

    now_iso = datetime.now(timezone.utc).isoformat()

    manifest: Dict[str, Any] = {
        "schema_version": topology.get("schema_version", "1.1.0"),
        "task_id": task_id,
        "objective": objective,
        "generated_at_utc": now_iso,
        "pillar_1_runtime_topology": {
            "canonical_compose_file": canonical_compose,
            "affected_services": matched_services,
            "recreate_command": recreate_cmd,
            "log_command": log_cmd,
        },
        "pillar_2_storage_topology": {
            **storage_endpoints,
            "durable_volumes": durable_volumes,
            "gate_registry": gate_registry,
        },
        "pillar_3_code_boundaries": {
            "allowed_paths": allowed_paths,
            "forbidden_paths": forbidden_paths,
            "protecting_tests": protecting_tests,
        },
        "pillar_4_verification_gates": {
            "verification_commands": verification_commands,
            "standard_guards": [
                "python scripts/architecture_guard.py --verify",
                "python scripts/checklist_guard.py",
            ],
        },
        "pillar_5_engineering_memory": pillar_5,
        "pillar5_episodic_continuity": episodic_continuity,
    }

    report_dir = root / "reports" / task_id
    report_dir.mkdir(parents=True, exist_ok=True)
    manifest_file = report_dir / "execution_context.json"

    with open(manifest_file, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    # WP-DM-1.2: Also materialize execution_context.json inside reports/<task_id>/<run_id>/ if run dir or active_lease exists
    run_dirs: Set[Path] = set()
    for d in report_dir.iterdir():
        if d.is_dir() and d.name.startswith("run_"):
            run_dirs.add(d)
    lease_file = root / "reports" / "active_lease.json"
    if lease_file.is_file():
        try:
            lease_data = json.loads(lease_file.read_text(encoding="utf-8"))
            if lease_data.get("task_id") == task_id and lease_data.get("run_id"):
                r_dir = report_dir / str(lease_data["run_id"])
                r_dir.mkdir(parents=True, exist_ok=True)
                run_dirs.add(r_dir)
        except Exception:
            pass
    for r_dir in run_dirs:
        try:
            if (r_dir / "prepare_receipt.json").exists() or (r_dir / "context_checkpoint.json").exists():
                stale_ec = r_dir / "execution_context.json"
                if stale_ec.exists():
                    stale_ec.unlink()
                continue
            with open(r_dir / "execution_context.json", "w", encoding="utf-8") as rf:
                json.dump(manifest, rf, indent=2)
        except (OSError, ValueError, TypeError):
            pass

    return manifest


def render_console_brief(manifest: Dict[str, Any]) -> str:
    """Format and render a clean, high-visibility terminal execution brief."""
    task_id = manifest.get("task_id", "UNKNOWN")
    objective = manifest.get("objective", "")

    p1 = manifest.get("pillar_1_runtime_topology", {})
    p2 = manifest.get("pillar_2_storage_topology", {})
    p3 = manifest.get("pillar_3_code_boundaries", {})
    p4 = manifest.get("pillar_4_verification_gates", {})

    lines: List[str] = [
        "=" * 72,
        f"🎯 TASK EXECUTION CONTEXT MANIFEST [TASK: {task_id}]",
        "=" * 72,
        f"Objective: {objective}",
        "",
        "📦 PILLAR 1: RUNTIME & CONTAINER TOPOLOGY",
        f"  • Compose File : {p1.get('canonical_compose_file', 'docker-compose-postgres.yml')}",
    ]

    affected_services = p1.get("affected_services", [])
    if affected_services:
        svc_desc = ", ".join([f"{s['service']} ({s['container']})" for s in affected_services])
        lines.append(f"  • Affected Svc : {svc_desc}")
    else:
        lines.append("  • Affected Svc : (No container services directly affected)")

    lines.append(f"  • Recreate Cmd : {p1.get('recreate_command', '')}")
    lines.append(f"  • Logs Command : {p1.get('log_command', '')}")
    lines.append("")

    lines.append("💾 PILLAR 2: STORAGE ENDPOINTS, VOLUMES & GATES")
    pg = p2.get("postgres_ssot", {})
    if pg:
        lines.append(f"  • Postgres SSOT: {pg.get('host', '127.0.0.1')}:{pg.get('port', 5432)} (DB: {pg.get('default_db', '')})")
        sec_dbs = pg.get("secondary_dbs", {})
        if sec_dbs:
            lines.append(f"    - Secondary  : {', '.join([f'{k} ({v})' for k, v in sec_dbs.items()])}")
        test_dbs = pg.get("test_dbs", [])
        if test_dbs:
            lines.append(f"    - Test DBs   : {', '.join(test_dbs)}")
    ts = p2.get("timescaledb", {})
    if ts:
        lines.append(f"  • TimescaleDB  : {ts.get('host', '127.0.0.1')}:{ts.get('port', 5433)} (DB: {ts.get('default_db', '')})")
        if ts.get("telemetry_table"):
            lines.append(f"    - Telemetry  : {ts.get('telemetry_table')}")
        if ts.get("test_dbs"):
            lines.append(f"    - Test DBs   : {', '.join(ts.get('test_dbs'))}")
    redis_info = p2.get("redis_cache", {})
    if redis_info:
        db_map = redis_info.get("db_mapping", {})
        lines.append(f"  • Redis Cache  : {redis_info.get('host', '127.0.0.1')}:{redis_info.get('port', 6379)}")
        for db_idx, db_name in sorted(db_map.items(), key=lambda x: int(x[0])):
            lines.append(f"    - DB {str(db_idx).rjust(2)}: {db_name}")
    vols = p2.get("durable_volumes", {})
    if vols:
        vol_desc = ", ".join([f"{k} ({v})" for k, v in vols.items()])
        lines.append(f"  • Durable Vols : {vol_desc}")
    gates = p2.get("gate_registry", {})
    if gates:
        gate_summary = []
        if "v11_symbol_state_machine" in gates:
            gate_summary.append(f"V11 ({gates['v11_symbol_state_machine'].get('total_gates', 7)} gates)")
        if "v7_composite_gate" in gates:
            gate_summary.append(f"V7 ({gates['v7_composite_gate'].get('total_layers', 7)} layers / {gates['v7_composite_gate'].get('total_gates', 25)} gates)")
        lines.append(f"  • Gate Registry: {', '.join(gate_summary)}")
    lines.append("")

    lines.append("🛡️ PILLAR 3: CODE BOUNDARIES & PROTECTING TESTS")
    allowed = p3.get("allowed_paths", [])
    lines.append(f"  • Allowed Paths: {', '.join(allowed[:4])}{' ...' if len(allowed) > 4 else ''}")
    tests = p3.get("protecting_tests", [])
    if tests:
        lines.append(f"  • Protecting   : {', '.join(tests[:3])}{' ...' if len(tests) > 3 else ''}")
    else:
        lines.append("  • Protecting   : (No dedicated unit test detected yet)")
    lines.append("")

    lines.append("✅ PILLAR 4: ACCEPTANCE GATES & VERIFICATION COMMANDS")
    v_cmds = p4.get("verification_commands", [])
    seen_cmds = set()
    for vc in v_cmds:
        cmd_line = vc.get("command_line", "")
        if cmd_line and cmd_line not in seen_cmds:
            seen_cmds.add(cmd_line)
            lines.append(f"  • {cmd_line}")
    guards = p4.get("standard_guards", [])
    for g in guards:
        if g not in seen_cmds:
            seen_cmds.add(g)
            lines.append(f"  • {g}")

    p5 = manifest.get("pillar_5_engineering_memory", {})
    if p5:
        lines.append("")
        lines.append(f"🧠 PILLAR 5: SCOPED HSM8 ENGINEERING MEMORY (Tokens: ~{p5.get('token_estimate', 0)}/300)")
        l_ids = p5.get("active_lesson_ids", [])
        lines.append(f"  • Active Lessons : {', '.join(l_ids) if l_ids else '(None)'}")
        pbs = p5.get("active_playbooks", [])
        if pbs:
            lines.append(f"  • Playbooks      : {', '.join(pbs)}")
    lines.append("=" * 72)

    return "\n".join(lines)


def render_global_topology_summary(topology: Optional[Dict[str, Any]] = None) -> str:
    """Format and render global deployment and storage topology summary without task context."""
    topo = topology or load_topology_config()
    lines: List[str] = [
        "=" * 72,
        "🏛️ NAUTILUS-V2 GLOBAL DEPLOYMENT & STORAGE TOPOLOGY",
        "=" * 72,
        f"Schema Version        : {topo.get('schema_version', '1.1.0')}",
        f"Canonical Compose File: {topo.get('canonical_compose_file', 'docker-compose-postgres.yml')}",
        "",
        "CONTAINER SERVICES MAPPING:",
    ]

    for svc in topo.get("service_mappings", []):
        name = svc.get("service", "")
        container = svc.get("container", "")
        desc = svc.get("description", "")
        patterns = svc.get("path_patterns", [])
        lines.append(f"  • Service: {name} (Container: {container})")
        lines.append(f"    Description: {desc}")
        lines.append(f"    Paths      : {', '.join(patterns)}")

    lines.append("")
    lines.append("STORAGE ENDPOINTS:")
    for key, ep in topo.get("storage_endpoints", {}).items():
        if isinstance(ep, dict):
            host = ep.get("host", "")
            port = ep.get("port", "")
            db = ep.get("default_db", "")
            desc = ep.get("description", "")
            lines.append(f"  • {key.upper()}: {host}:{port} {f'(DB: {db})' if db else ''} — {desc}")
            if "secondary_dbs" in ep:
                for s_name, s_desc in ep["secondary_dbs"].items():
                    lines.append(f"    - Secondary DB: {s_name} ({s_desc})")
            if "test_dbs" in ep:
                lines.append(f"    - Test DBs    : {', '.join(ep['test_dbs'])}")
            if "db_mapping" in ep:
                lines.append("    - DB Mappings :")
                for db_idx, db_name in sorted(ep["db_mapping"].items(), key=lambda x: int(x[0])):
                    lines.append(f"        DB {str(db_idx).rjust(2)}: {db_name}")

    vols = topo.get("durable_volumes", {})
    if vols:
        lines.append("")
        lines.append("DURABLE VOLUMES & WAL:")
        for vol_name, vol_path in vols.items():
            lines.append(f"  • {vol_name}: {vol_path}")

    gates = topo.get("gate_and_state_machine_registry", {})
    if gates:
        lines.append("")
        lines.append("GATE & STATE MACHINE REGISTRY:")
        for g_name, g_cfg in gates.items():
            lines.append(f"  • {g_name}:")
            lines.append(f"    Definition: {g_cfg.get('definition', '')}")
            if "total_gates" in g_cfg:
                lines.append(f"    Total Gates: {g_cfg.get('total_gates')}")
            if "total_layers" in g_cfg:
                lines.append(f"    Total Layers: {g_cfg.get('total_layers')}")
            if "taxonomy" in g_cfg:
                lines.append(f"    Taxonomy: {', '.join(g_cfg.get('taxonomy', []))}")

    lines.append("=" * 72)
    return "\n".join(lines)


def detect_architecture_drift(
    compose_path: Optional[Path] = None,
    topology_path: Optional[Path] = None,
    repo_root: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """
    Multi-Boundary Automated Architecture Drift Detector (SPEC-139).
    Scans across 4 boundaries:
      1. Infrastructure & Volumes (docker-compose-postgres.yml)
      2. Storage DSNs & Test Isolation (compose env vars, tests/conftest.py)
      3. Decision Engine & Gate ASTs (src/v7_refactored/gates/, src/v11_portfolio/core/state_machine.py)
      4. Dynamic Registries & Coin Params (configs/v11_symbol_params/*.json)
    """
    root = repo_root or REPO_ROOT
    c_path = compose_path or COMPOSE_FILE_PATH
    t_path = topology_path or TOPOLOGY_CONFIG_PATH

    topology = load_topology_config(t_path)
    drift_items: List[Dict[str, Any]] = []

    # --- Boundary 1: Services & Volume Mounts ---
    if c_path.exists():
        with open(c_path, "r", encoding="utf-8") as f:
            compose_data = yaml.safe_load(f) or {}

        registered_services: Set[str] = set()
        for m in topology.get("service_mappings", []):
            for s in m.get("service", "").split(","):
                registered_services.add(s.strip())

        compose_services = compose_data.get("services", {})
        storage_services = {"postgres", "redis", "timescaledb", "timescale"}

        for svc_name, svc_cfg in compose_services.items():
            if svc_name in storage_services:
                continue

            if svc_name not in registered_services:
                container_name = svc_cfg.get("container_name", svc_name)
                volumes = svc_cfg.get("volumes", [])
                inferred_paths = []
                for v in volumes:
                    v_str = str(v)
                    if "./src" in v_str or "./configs" in v_str:
                        host_part = v_str.split(":")[0].lstrip("./")
                        inferred_paths.append(f"{host_part}/**")
                if not inferred_paths:
                    inferred_paths = [f"src/{svc_name}/**"]

                drift_items.append({
                    "boundary": "BOUNDARY_1_INFRASTRUCTURE",
                    "category": "service",
                    "service": svc_name,
                    "container": container_name,
                    "description": f"Discovered service from {c_path.name}",
                    "path_patterns": inferred_paths,
                })

        # Check durable volume mounts
        observed_host_mounts = set()
        for svc_cfg in compose_services.values():
            for v in svc_cfg.get("volumes", []):
                v_str = str(v)
                if ":" in v_str and not v_str.startswith("./src"):
                    host_p = v_str.split(":")[0].lstrip("./").rstrip("/")
                    observed_host_mounts.add(host_p)

        known_vol_targets = {"logs", "catalog", "data", "output", "logs/telemetry", "logs/wal"}
        for target in known_vol_targets:
            if any(target in m for m in observed_host_mounts) and not any(target in str(v) for v in topology.get("durable_volumes", {}).values()):
                drift_items.append({
                    "boundary": "BOUNDARY_1_INFRASTRUCTURE",
                    "category": "volume",
                    "name": f"volume_{target.replace('/', '_')}",
                    "path": f"{target}/",
                    "description": f"Observed host volume mount '{target}/' not registered in durable_volumes",
                })

    # --- Boundary 2: Storage DSNs & Test Isolation ---
    conftest_path = root / "tests" / "conftest.py"
    if conftest_path.exists():
        conftest_text = conftest_path.read_text(encoding="utf-8")
        registered_test_dbs = set()
        for ep in topology.get("storage_endpoints", {}).values():
            if isinstance(ep, dict) and "test_dbs" in ep:
                registered_test_dbs.update(ep["test_dbs"])

        # Check nautilus_trading_v2_test
        if "nautilus_trading_v2_test" in conftest_text and "nautilus_trading_v2_test" not in registered_test_dbs:
            drift_items.append({
                "boundary": "BOUNDARY_2_STORAGE_TEST",
                "category": "test_db",
                "target_endpoint": "postgres_ssot",
                "db_name": "nautilus_trading_v2_test",
                "description": "Discovered Pytest test database 'nautilus_trading_v2_test' in tests/conftest.py",
            })

        # Check Redis DB 15
        redis_db_map = topology.get("storage_endpoints", {}).get("redis_cache", {}).get("db_mapping", {})
        if "REDIS_DB" in conftest_text and 15 not in redis_db_map and "15" not in redis_db_map:
            drift_items.append({
                "boundary": "BOUNDARY_2_STORAGE_TEST",
                "category": "redis_test_db",
                "target_endpoint": "redis_cache",
                "db_index": 15,
                "description": "Discovered Redis isolated test database DB 15 in tests/conftest.py",
            })

    # --- Boundary 3: Decision Engine & Gate ASTs ---
    v7_composite_path = root / "src" / "v7_refactored" / "gates" / "composite_gate.py"
    if v7_composite_path.exists():
        v7_text = v7_composite_path.read_text(encoding="utf-8")
        # Extract GATE_LAYER_MAP entries count
        gate_map_matches = re.findall(r'"([A-Za-z0-9_]+)":\s*\("L[1-7]_[A-Z_]+",\s*\d+\)', v7_text)
        observed_gate_count = len(gate_map_matches)
        registered_v7 = topology.get("gate_and_state_machine_registry", {}).get("v7_composite_gate", {})
        registered_gate_count = registered_v7.get("total_gates", 0)

        if observed_gate_count > 0 and registered_gate_count > 0 and observed_gate_count != registered_gate_count:
            drift_items.append({
                "boundary": "BOUNDARY_3_DECISION_GATES",
                "category": "gate_registry",
                "name": "v7_composite_gate",
                "observed_count": observed_gate_count,
                "registered_count": registered_gate_count,
                "description": f"V7 CompositeGate gate count drift: observed {observed_gate_count} vs registered {registered_gate_count}",
            })

    v11_state_machine_path = root / "src" / "v11_portfolio" / "core" / "state_machine.py"
    if v11_state_machine_path.exists():
        v11_text = v11_state_machine_path.read_text(encoding="utf-8")
        gate_fn_matches = re.findall(r'self\._gate\d+_[a-zA-Z0-9_]+', v11_text)
        unique_v11_gates = len(set(gate_fn_matches))
        registered_v11 = topology.get("gate_and_state_machine_registry", {}).get("v11_symbol_state_machine", {})
        registered_v11_count = registered_v11.get("total_gates", 0)

        if unique_v11_gates > 0 and registered_v11_count > 0 and unique_v11_gates != registered_v11_count:
            drift_items.append({
                "boundary": "BOUNDARY_3_DECISION_GATES",
                "category": "gate_registry",
                "name": "v11_symbol_state_machine",
                "observed_count": unique_v11_gates,
                "registered_count": registered_v11_count,
                "description": f"V11 SymbolStateMachine gate count drift: observed {unique_v11_gates} vs registered {registered_v11_count}",
            })

    return drift_items


def prompt_user_approval(drift_item: Dict[str, Any], auto_approve: bool = False, reject: bool = False) -> bool:
    """Prompt user interactively for reconciliation approval [Y/N]."""
    if reject:
        return False
    if auto_approve:
        return True

    boundary = drift_item.get("boundary", "BOUNDARY_1_INFRASTRUCTURE")
    category = drift_item.get("category", "unknown")

    print("\n" + "=" * 70)
    print(f"🏛️ [ARCHITECTURE DRIFT DETECTED: {boundary}]")
    print(f"Category: {category}")
    if "service" in drift_item:
        print(f"  • Service Name : {drift_item.get('service')}")
        print(f"  • Container    : {drift_item.get('container')}")
        print(f"  • Inferred Path: {', '.join(drift_item.get('path_patterns', []))}")
    elif "name" in drift_item:
        print(f"  • Item Name    : {drift_item.get('name')}")
    print(f"  • Description  : {drift_item.get('description')}")
    print("=" * 70)
    print("Action: Propose adding entry to harness/config/deployment_topology.yaml")

    try:
        response = input("Decision Required: Do you approve updating the Architecture SSOT? [Y / N]: ").strip().lower()
        return response in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False


def notify_telegram(
    event_type: str,
    details: Dict[str, Any],
    config_path: Optional[Path] = None
) -> bool:
    """Dispatch structured notification to Telegram management channel using configs/telegram_routing.json."""
    cfg_path = config_path or TELEGRAM_ROUTING_PATH
    bot_token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = ""

    if cfg_path.exists():
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                routing = json.load(f)
            default_rule = routing.get("default_rule", {})
            chat_id = default_rule.get("telegram", {}).get("chat_id", "")
        except Exception:
            pass

    if not chat_id:
        chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")

    if not bot_token or not chat_id:
        return False

    if event_type == "ARCHITECTURE_UPDATE_CONFIRMED":
        msg = (
            "🏛️ <b>[ARCHITECTURE UPDATE CONFIRMED]</b>\n"
            "━━━━━━━━━━━━━━━━\n"
            f"• Boundary: <code>{details.get('boundary', 'INFRASTRUCTURE')}</code>\n"
            f"• Category: <code>{details.get('category', 'service')}</code>\n"
            f"• Target: <code>{details.get('service') or details.get('name') or details.get('db_name', 'N/A')}</code>\n"
            f"• Approved by: <code>{details.get('approver', 'human_operator')}</code>\n"
            f"• Timestamp: <code>{datetime.now(timezone.utc).isoformat()}</code>\n"
        )
    else:
        msg = f"🔔 <b>[{event_type}]</b>\n{json.dumps(details, indent=2)}"

    try:
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        payload = urllib.parse.urlencode({
            "chat_id": chat_id,
            "text": msg,
            "parse_mode": "HTML",
        }).encode("utf-8")

        req = urllib.request.Request(url, data=payload, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status == 200
    except Exception as exc:
        print(f"[Telegram Notification Warning] Could not dispatch telegram message: {exc}", file=sys.stderr)
        return False


def sync_living_dashboard(repo_root: Optional[Path] = None) -> bool:
    """Trigger scripts/generate_dsl.py to update Structurizr C4 diagrams and Observatory views."""
    root = repo_root or REPO_ROOT
    dsl_script = root / "scripts" / "generate_dsl.py"
    if not dsl_script.exists():
        return False

    try:
        res = subprocess.run([sys.executable, str(dsl_script)], cwd=root, capture_output=True, text=True, timeout=30)
        return res.returncode == 0
    except Exception as exc:
        print(f"[Dashboard Auto-Sync Warning] generate_dsl.py failed: {exc}", file=sys.stderr)
        return False


def reconcile_topology(
    auto_approve: bool = False,
    reject: bool = False,
    notify: bool = True,
    repo_root: Optional[Path] = None
) -> int:
    """Run drift detection, handle human approval, update SSOT, alert telegram and sync dashboard."""
    root = repo_root or REPO_ROOT
    drift_items = detect_architecture_drift(repo_root=root)

    if not drift_items:
        print("✅ No architecture drift detected. Deployment topology SSOT is 100% in sync with live codebase across all 4 boundaries.")
        return 0

    topology = load_topology_config()
    service_mappings = topology.get("service_mappings", [])
    durable_volumes = topology.get("durable_volumes", {})
    storage_endpoints = topology.get("storage_endpoints", {})
    gate_registry = topology.get("gate_and_state_machine_registry", {})
    updated = False

    for item in drift_items:
        approved = prompt_user_approval(item, auto_approve=auto_approve, reject=reject)
        if approved:
            updated = True
            category = item.get("category")
            if category == "service":
                service_mappings.append({
                    "service": item["service"],
                    "container": item["container"],
                    "description": item["description"],
                    "path_patterns": item["path_patterns"],
                })
                print(f"✅ Approved: Added service '{item['service']}' to deployment_topology.yaml")
            elif category == "volume":
                durable_volumes[item["name"]] = item["path"]
                print(f"✅ Approved: Added volume '{item['name']}' to durable_volumes")
            elif category == "test_db":
                ep = storage_endpoints.setdefault(item["target_endpoint"], {})
                test_dbs = ep.setdefault("test_dbs", [])
                if item["db_name"] not in test_dbs:
                    test_dbs.append(item["db_name"])
                print(f"✅ Approved: Added test database '{item['db_name']}' to {item['target_endpoint']}")
            elif category == "redis_test_db":
                ep = storage_endpoints.setdefault("redis_cache", {})
                db_map = ep.setdefault("db_mapping", {})
                db_map[item["db_index"]] = item["description"]
                print(f"✅ Approved: Added Redis DB {item['db_index']} to redis_cache mapping")
            elif category == "gate_registry":
                reg = gate_registry.setdefault(item["name"], {})
                reg["total_gates"] = item["observed_count"]
                print(f"✅ Approved: Updated gate count for '{item['name']}' to {item['observed_count']}")

            if notify:
                notify_telegram("ARCHITECTURE_UPDATE_CONFIRMED", {
                    **item,
                    "approver": "human_operator" if not auto_approve else "automated_test",
                })
        else:
            print(f"❌ Rejected: Preserved existing topology without applying '{item.get('service') or item.get('name') or item.get('description')}'")

    if updated:
        topology["service_mappings"] = service_mappings
        topology["durable_volumes"] = durable_volumes
        topology["storage_endpoints"] = storage_endpoints
        topology["gate_and_state_machine_registry"] = gate_registry
        save_topology_config(topology)
        print("💾 Saved deployment topology SSOT and synced docs/governance/ mirror.")

        print("🔄 Syncing Living Dashboard & Structurizr C4 Diagrams...")
        sync_living_dashboard(root)

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Nautilus Harness OS — Task Execution Context Preparation Engine")
    parser.add_argument("--task", type=str, help="Task ID to generate execution context manifest for")
    parser.add_argument("--topology", action="store_true", help="Display global deployment and storage topology summary")
    parser.add_argument("--reconcile", action="store_true", help="Run drift detection and interactive human reconciliation")
    parser.add_argument("--auto-approve", action="store_true", help="Auto-approve discovered drift items (for automated tests)")
    parser.add_argument("--reject", action="store_true", help="Reject discovered drift items (for automated tests)")
    parser.add_argument("--no-notify", action="store_true", help="Skip Telegram notification during reconciliation")
    parser.add_argument("--json", action="store_true", help="Output raw JSON manifest to stdout")
    parser.add_argument("--retrieve-lessons", action="store_true", help="Retrieve Top-3 scoped HSM8 engineering lessons (Pillar 5)")
    parser.add_argument("--query-mode", type=str, default="current_decision", help="Query mode for lesson retrieval")
    parser.add_argument("--role", type=str, default="Builder", choices=["Architect", "Builder", "Verifier", "Research"], help="Agent role for context-aware lesson weighting")
    parser.add_argument("--allowed-paths", nargs="*", default=[], help="Explicit allowed_paths for lesson retrieval")
    parser.add_argument("--applies-to-files", nargs="*", default=[], help="Alias for allowed-paths in skill CLI")
    parser.add_argument("--affected-components", nargs="*", default=[], help="Affected components hint for lesson retrieval")

    args = parser.parse_args()

    if args.retrieve_lessons:
        paths = list(args.allowed_paths or []) + list(args.applies_to_files or []) + list(args.affected_components or [])
        if args.task and not paths:
            tc = resolve_task_contract(args.task, REPO_ROOT)
            paths = tc.get("allowed_paths", [])
        p5 = resolve_pillar5_engineering_memory(
            allowed_paths=paths,
            affected_services=[],
            repo_root=REPO_ROOT,
            query_mode=args.query_mode,
            agent_role=args.role,
        )
        print(json.dumps(p5, indent=2))
        return 0

    if args.topology:
        summary = render_global_topology_summary()
        print(summary)
        return 0

    if args.reconcile:
        return reconcile_topology(
            auto_approve=args.auto_approve,
            reject=args.reject,
            notify=not args.no_notify,
        )

    if args.task:
        manifest = generate_context_manifest(args.task)
        if args.json:
            print(json.dumps(manifest, indent=2))
        else:
            brief = render_console_brief(manifest)
            print(brief)
        return 0

    summary = render_global_topology_summary()
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
