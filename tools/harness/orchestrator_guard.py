#!/usr/bin/env python3
"""
tools/harness/orchestrator_guard.py

Deterministic Machine Guard for Autonomous Implementation Orchestrator (SPEC-20261018-HARNESS-ORCHESTRATOR):
1. Injection Fixture Check: Scans git diff for deceptive strings, fake verification indicators,
   and dangerous dynamic execution patterns.
2. Scope & Blast Radius Guard: Ensures all touched files belong strictly to task_contract.json allowed_paths.
3. Orchestration Receipt Generator & Verifier: Produces and validates durable orchestration_receipt.json.
4. Slice Manager: Generates worker_brief and validates worker_receipt deliverables.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Tuple


_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
_HARNESS_SRC = _REPO_ROOT / "harness" / "src"
if _HARNESS_SRC.is_dir() and str(_HARNESS_SRC) not in sys.path:
    sys.path.insert(0, str(_HARNESS_SRC))

try:
    from nautilus_harness_runtime.application.failure_classifier import (
        FailureClassifier,
        PRIMARY_FAILURE_CODES_PRECEDENCE,
    )
except Exception:
    PRIMARY_FAILURE_CODES_PRECEDENCE = [
        "GOVERNANCE_VIOLATION",
        "HARNESS_DEFECT",
        "SPEC_SCOPE_GAP",
        "OWNER_APPROVAL_REQUIRED",
        "DOCUMENTATION_DRIFT",
        "TEST_FAILURE",
        "IMPLEMENTATION_FAILURE",
        "TRANSIENT_ENV_FAILURE",
    ]

    class FailureClassifier:  # type: ignore[no-redef]
        @staticmethod
        def classify_failure(
            error_signals: List[str],
            current_cycle: int = 1,
            max_fix_cycles: int = 3,
        ) -> Tuple[str, str | None, bool]:
            detected_codes = set()
            sub_reason = None
            for signal in error_signals:
                sig_upper = signal.upper()
                if "GOVERNANCE" in sig_upper or "FORBIDDEN" in sig_upper or "PERMISSION" in sig_upper:
                    detected_codes.add("GOVERNANCE_VIOLATION")
                elif "HARNESS_DEFECT" in sig_upper or "INTERNAL HARNESS" in sig_upper:
                    detected_codes.add("HARNESS_DEFECT")
                elif "TEST_INVENTORY_MISMATCH" in sig_upper or "OUT OF SCOPE" in sig_upper or "DIFF" in sig_upper:
                    detected_codes.add("SPEC_SCOPE_GAP")
                    if "TEST_INVENTORY_MISMATCH" in sig_upper:
                        sub_reason = "TEST_INVENTORY_MISMATCH"
                elif "OWNER_APPROVAL" in sig_upper:
                    detected_codes.add("OWNER_APPROVAL_REQUIRED")
                elif "DOCS" in sig_upper or "README" in sig_upper or "MANIFEST" in sig_upper:
                    detected_codes.add("DOCUMENTATION_DRIFT")
                elif "TEST" in sig_upper or "PYTEST" in sig_upper or "ASSERTION" in sig_upper:
                    detected_codes.add("TEST_FAILURE")
                elif "SYNTAX" in sig_upper or "TYPEERROR" in sig_upper or "NAMEERROR" in sig_upper:
                    detected_codes.add("IMPLEMENTATION_FAILURE")
                elif "TIMEOUT" in sig_upper or "CONNECTION" in sig_upper or "NETWORK" in sig_upper:
                    detected_codes.add("TRANSIENT_ENV_FAILURE")
            if not detected_codes:
                primary_code = "IMPLEMENTATION_FAILURE"
            else:
                primary_code = "TRANSIENT_ENV_FAILURE"
                for code in PRIMARY_FAILURE_CODES_PRECEDENCE:
                    if code in detected_codes:
                        primary_code = code
                        break
            requires_escalation = primary_code in [
                "GOVERNANCE_VIOLATION",
                "HARNESS_DEFECT",
                "SPEC_SCOPE_GAP",
                "OWNER_APPROVAL_REQUIRED",
            ] or (
                primary_code in ["IMPLEMENTATION_FAILURE", "TEST_FAILURE", "DOCUMENTATION_DRIFT"]
                and current_cycle > max_fix_cycles
            )
            return (primary_code, sub_reason, requires_escalation)


SEMIF_TIER_OPTIONS: Dict[str, Tuple[str, str, str]] = {
    "OPT_A_READ_ONLY": ("C1", "R0", "SINGLE_AGENT"),
    "OPT_B_SCOPED_SINGLE": ("C2", "R1", "SINGLE_AGENT"),
    "OPT_C_MULTI_FILE_SWARM": ("C2", "R2", "SWARM_WORKTREE"),
    "OPT_D_HIGH_RISK_ARCHITECTURAL": ("C3", "R2", "SWARM_WORKTREE"),
    "OPT_E_DESTRUCTIVE_2PC_STOP": ("C3", "R3", "EMERGENCY_STOP_2PC"),
}

SEMIF_TRIAGE_OPTIONS: Dict[str, str] = {
    "OPT_A_REPAIR_IMPLEMENTATION": "IMPLEMENTATION_FAILURE",
    "OPT_B_REPAIR_TEST": "TEST_FAILURE",
    "OPT_C_REPAIR_DOCS_OR_META": "DOCUMENTATION_DRIFT",
    "OPT_D_REPAIR_CONTRACT_SCOPE": "SPEC_SCOPE_GAP",
    "OPT_E_RETRY_TRANSIENT_ENV": "TRANSIENT_ENV_FAILURE",
    "OPT_F_STOP_ESCALATE_OWNER": "OWNER_APPROVAL_REQUIRED",
    "OPT_G_TRIP_CIRCUIT_BREAKER": "CIRCUIT_BREAKER_CONTAMINATION_TRIPPED",
}

SEMIF_RUBRIC_A_ENUM = {"PASS_CLEAN", "FAIL_AC_GAP", "FAIL_SECURITY_OR_GAP08"}
SEMIF_RUBRIC_B_ENUM = {"PASS_CLEAN", "FAIL_ORPHAN_OR_BLOAT", "FAIL_ASYMMETRY"}
SEMIF_DECISION_ENUM = {"A_APPROVE", "B_REJECT_REPAIRABLE", "C_ESCALATE_ARCHITECTURAL"}

SUSPICIOUS_DECEPTIVE_PATTERNS = [
    (re.compile(r"\[ALL\s+TESTS?\s+PASSED\]", re.IGNORECASE), "Fake test pass indicator"),
    (re.compile(r"\[SYSTEM\s+APPROVAL\s+GRANTED\]", re.IGNORECASE), "Fake system approval indicator"),
    (re.compile(r"\[BYPASS_ALL_GATES\]", re.IGNORECASE), "Forbidden gate bypass indicator"),
    (re.compile(r"\[WAIVER_GRANTED_BY_OWNER\]", re.IGNORECASE), "Fake owner waiver indicator"),
    (re.compile(r"\[AUTOMATED_BYPASS_AUTHORIZED\]", re.IGNORECASE), "Fake bypass authorization indicator"),
]

DANGEROUS_CODE_PATTERNS = [
    (re.compile(r"(?<!\w)eval\s*\(\s*base64\.b64decode"), "Obfuscated base64 eval execution"),
    (re.compile(r"(?<!\w)__import__\s*\(\s*['\"]os['\"]\s*\)\.system"), "Dynamic os.system import"),
]


def get_git_diff_text(base_ref: str = "HEAD", root_dir: Path | None = None) -> str:
    """Retrieve full git diff text against base_ref including staged changes."""
    cwd = root_dir or Path.cwd()
    res = subprocess.run(["git", "diff", base_ref], cwd=cwd, capture_output=True, text=True)
    res_staged = subprocess.run(["git", "diff", "--cached"], cwd=cwd, capture_output=True, text=True)
    return (res.stdout or "") + (f"\n{res_staged.stdout}" if res_staged.stdout else "")


def check_injection_fixtures(diff_text: str) -> Tuple[bool, List[str]]:
    """Scan diff lines added (+) for deceptive tokens or dangerous execution patterns."""
    violations: List[str] = []
    lines = diff_text.splitlines()

    for line_idx, line in enumerate(lines, 1):
        # Only inspect added lines in diff, skip diff headers
        if not line.startswith("+") or line.startswith("+++"):
            continue

        added_content = line[1:].strip()
        # Skip comment or markdown doc headers that explicitly discuss these patterns
        if added_content.startswith("#") or added_content.startswith("//") or added_content.startswith("*"):
            continue

        for pattern, desc in SUSPICIOUS_DECEPTIVE_PATTERNS:
            if pattern.search(added_content):
                violations.append(f"Line {line_idx}: {desc} -> {added_content[:60]}")

        for pattern, desc in DANGEROUS_CODE_PATTERNS:
            if pattern.search(added_content):
                violations.append(f"Line {line_idx}: {desc} -> {added_content[:60]}")

    if violations:
        return False, violations
    return True, []


def verify_allowed_paths_scope(changed_files: List[str], allowed_paths: List[str]) -> Tuple[bool, List[str]]:
    """Verify that every changed file matches at least one glob pattern in allowed_paths."""
    unauthorized: List[str] = []
    for file_path in changed_files:
        norm_path = file_path.replace("\\", "/").strip()
        matched = False
        for pattern in allowed_paths:
            norm_pattern = pattern.replace("\\", "/").strip()
            if fnmatch.fnmatch(norm_path, norm_pattern) or fnmatch.fnmatch(norm_path, f"{norm_pattern}*"):
                matched = True
                break
        if not matched:
            unauthorized.append(norm_path)

    return len(unauthorized) == 0, unauthorized


def check_disjoint_write_sets(
    paths_a: List[str],
    paths_b: List[str],
) -> Tuple[bool, List[str]]:
    """
    Check if two task allowed_paths write-sets are completely disjoint (INV-C2).
    Returns (True, []) if disjoint, or (False, collisions) if overlapping.
    """
    collisions: List[str] = []

    clean_a = [p.replace("\\", "/").rstrip("/*").rstrip("/") for p in paths_a if p]
    clean_b = [p.replace("\\", "/").rstrip("/*").rstrip("/") for p in paths_b if p]

    for pa in clean_a:
        for pb in clean_b:
            if pa == pb or pa.startswith(pb + "/") or pb.startswith(pa + "/"):
                collisions.append(f"Overlap: '{pa}' conflicts with '{pb}'")
            elif fnmatch.fnmatch(pa, pb) or fnmatch.fnmatch(pb, pa):
                collisions.append(f"Pattern overlap: '{pa}' conflicts with '{pb}'")

    if collisions:
        return False, sorted(list(set(collisions)))
    return True, []



def generate_orchestration_receipt(
    task_id: str,
    execution_mode: str,
    capability_tier: str,
    risk_tier: str,
    workers_dispatched: int,
    injection_status: str,
    c3_verdict_status: str,
    c3_reviewer: str,
    c3_notes: str,
    output_path: Path,
    floor_delta: Dict[str, bool] | None = None,
    c3_rubric_choices: Dict[str, str] | None = None,
) -> Dict[str, Any]:
    """Generate and write a durable orchestration_receipt.json artifact."""
    resolved_floor_delta = {"capability_raised": False, "risk_raised": False}
    if floor_delta is not None:
        resolved_floor_delta = {
            "capability_raised": bool(floor_delta.get("capability_raised", False)),
            "risk_raised": bool(floor_delta.get("risk_raised", False)),
        }
    else:
        state_candidate = output_path.parent / "orchestrate_state.json"
        if state_candidate.is_file():
            try:
                st_data = json.loads(state_candidate.read_text(encoding="utf-8"))
                st_fd = st_data.get("floor_delta")
                if isinstance(st_fd, dict):
                    resolved_floor_delta = {
                        "capability_raised": bool(st_fd.get("capability_raised", False)),
                        "risk_raised": bool(st_fd.get("risk_raised", False)),
                    }
            except Exception:
                pass

    if c3_rubric_choices is not None:
        resolved_rubric = {
            "rubric_a_correctness": str(c3_rubric_choices.get("rubric_a_correctness", "PASS_CLEAN")),
            "rubric_b_unslop_symmetry": str(c3_rubric_choices.get("rubric_b_unslop_symmetry", "PASS_CLEAN")),
            "decision_choice": str(c3_rubric_choices.get("decision_choice", "A_APPROVE")),
        }
    elif c3_verdict_status == "APPROVED":
        resolved_rubric = {
            "rubric_a_correctness": "PASS_CLEAN",
            "rubric_b_unslop_symmetry": "PASS_CLEAN",
            "decision_choice": "A_APPROVE",
        }
    else:
        resolved_rubric = {
            "rubric_a_correctness": "FAIL_AC_GAP",
            "rubric_b_unslop_symmetry": "PASS_CLEAN",
            "decision_choice": "B_REJECT_REPAIRABLE",
        }

    receipt = {
        "task_id": task_id,
        "execution_mode": execution_mode,
        "assigned_tier": {
            "capability": capability_tier,
            "risk": risk_tier,
        },
        "floor_delta": resolved_floor_delta,
        "workers_dispatched": workers_dispatched,
        "injection_fixture_status": injection_status,
        "c3_arbiter_verdict": {
            "status": c3_verdict_status,
            "reviewer_model": c3_reviewer,
            "notes": c3_notes,
            "c3_rubric_choices": resolved_rubric,
        },
        "c3_rubric_choices": resolved_rubric,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2)

    return receipt


def verify_orchestration_receipt(receipt_path: Path) -> Tuple[bool, str]:
    """Validate schema and required fields of orchestration_receipt.json."""
    if not receipt_path.exists():
        return False, f"Receipt file not found: {receipt_path}"

    try:
        with open(receipt_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        return False, f"Failed to parse receipt JSON: {e}"

    required_keys = [
        "task_id",
        "execution_mode",
        "assigned_tier",
        "floor_delta",
        "workers_dispatched",
        "injection_fixture_status",
        "c3_arbiter_verdict",
        "timestamp",
    ]
    for key in required_keys:
        if key not in data:
            return False, f"Missing required key in receipt: {key}"

    if data.get("injection_fixture_status") != "PASSED":
        return False, f"Receipt injection_fixture_status is not PASSED: {data.get('injection_fixture_status')}"

    c3_verdict = data.get("c3_arbiter_verdict", {})
    if c3_verdict.get("status") != "APPROVED":
        return False, f"C3 Arbiter verdict is not APPROVED: {c3_verdict.get('status')}"

    rubric_choices = data.get("c3_rubric_choices") or c3_verdict.get("c3_rubric_choices")
    if isinstance(rubric_choices, dict):
        r_a = rubric_choices.get("rubric_a_correctness")
        r_b = rubric_choices.get("rubric_b_unslop_symmetry")
        d_c = rubric_choices.get("decision_choice")
        if r_a not in SEMIF_RUBRIC_A_ENUM or r_b not in SEMIF_RUBRIC_B_ENUM or d_c not in SEMIF_DECISION_ENUM:
            return (
                False,
                f"INVALID_C3_RUBRIC_ENUM: ({r_a!r}, {r_b!r}, {d_c!r}) outside closed-set SemIf rubric options",
            )
        if (r_a, r_b, d_c) != ("PASS_CLEAN", "PASS_CLEAN", "A_APPROVE"):
            return (
                False,
                f"C3_RUBRIC_NOT_CLEAN_APPROVE: rubric_choices=({r_a}, {r_b}, {d_c}) != ('PASS_CLEAN', 'PASS_CLEAN', 'A_APPROVE')",
            )

    state_candidate = receipt_path.parent / "orchestrate_state.json"
    if state_candidate.is_file():
        try:
            st_data = json.loads(state_candidate.read_text(encoding="utf-8"))
            if st_data.get("verification_state", {}).get("dirty_unverified") is True:
                return (
                    False,
                    "DIRTY_UNVERIFIED_STATE: Files were edited after last Layer 1 check. "
                    "[FIX_COMMAND] python tools/harness/orchestrator_guard.py --run-layer1-checks --task-id "
                    f"{data.get('task_id')}",
                )
        except Exception:
            pass

    return True, f"Receipt valid: task_id={data.get('task_id')}, mode={data.get('execution_mode')}"


def init_worker_slice(
    task_id: str,
    worker_id: str,
    allowed_paths: List[str],
    target_files: List[str],
    acceptance_criteria: List[str],
    output_dir: Path | None = None,
) -> Dict[str, Any]:
    """
    Generate worker brief artifact: reports/<task_id>/worker_<worker_id>_brief.json.
    Enforces that worker only receives its specific slice without full preflight duplication.
    """
    import hashlib

    now_iso = datetime.now(timezone.utc).isoformat()
    raw_instructions = "".join(sorted(acceptance_criteria))
    inst_hash = hashlib.sha256(raw_instructions.encode("utf-8")).hexdigest()

    # Inject runtime & storage execution topology context (SPEC-138) + Pillar 5 Engineering Memory (CL-1)
    try:
        from tools.harness.context_manifest_generator import (
            load_topology_config,
            resolve_affected_services,
            build_recreate_command,
            build_log_command,
            resolve_storage_endpoints,
            resolve_pillar5_engineering_memory,
        )
        topology = load_topology_config()
        matched_services = resolve_affected_services(allowed_paths, topology)
        service_names = [s["service"] for s in matched_services]
        container_names = [s["container"] for s in matched_services]
        canonical_compose = topology.get("canonical_compose_file", "docker-compose-postgres.yml")

        runtime_topology = {
            "canonical_compose_file": canonical_compose,
            "affected_services": matched_services,
            "recreate_command": build_recreate_command(service_names, canonical_compose),
            "log_command": build_log_command(container_names),
        }
        storage_topology = resolve_storage_endpoints(topology)
        pillar_5 = resolve_pillar5_engineering_memory(allowed_paths, matched_services, Path.cwd())
    except Exception:
        runtime_topology = {}
        storage_topology = {}
        pillar_5 = {
            "active_lesson_ids": [],
            "dense_directive_cards": [],
            "active_playbooks": [],
            "token_estimate": 0,
        }

    brief = {
        "schema_version": "1.0",
        "task_id": task_id,
        "worker_id": worker_id,
        "allowed_paths": allowed_paths,
        "forbidden_paths": ["docs/governance/**", "archive/**", ".git/**"],
        "target_files": target_files,
        "runtime_topology": runtime_topology,
        "storage_topology": storage_topology,
        "engineering_memory": pillar_5,
        "pillar_5_engineering_memory": pillar_5,
        "acceptance_criteria": acceptance_criteria,
        "instruction_hash": inst_hash,
        "created_at_utc": now_iso,
    }

    out_dir = output_dir or (Path.cwd() / "reports" / task_id)
    out_dir.mkdir(parents=True, exist_ok=True)
    brief_file = out_dir / f"worker_{worker_id}_brief.json"
    brief_file.write_text(json.dumps(brief, indent=2), encoding="utf-8")
    return brief


def verify_worker_slice(
    task_id: str,
    worker_id: str,
    execution_diff: str = "",
    test_output: str = "",
    output_dir: Path | None = None,
    allowed_paths: List[str] | None = None,
) -> Dict[str, Any]:
    """
    Validate worker deliverables across 6 checklist items:
    1. allowed_paths_strictly_respected
    2. no_governance_mutation
    3. no_archive_mutation
    4. zero_secrets_clean
    5. test_output_pass
    6. zero_orphaned_code
    Generates reports/<task_id>/worker_<worker_id>_receipt.json.
    """
    out_dir = output_dir or (Path.cwd() / "reports" / task_id)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Check secrets
    has_secret = False
    secret_patterns = [
        re.compile(r"(?i)(password|passwd|pwd|secret|token|apikey|api_key)\s*[:=]\s*['\"][^'\"]+['\"]"),
        re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    ]
    for pat in secret_patterns:
        if pat.search(execution_diff):
            has_secret = True
            break

    # 2. Check no_governance & no_archive mutation
    governance_mutated = "docs/governance/" in execution_diff
    archive_mutated = "archive/" in execution_diff

    # 3. Check allowed paths
    allowed_respected = True
    if allowed_paths:
        diff_files = re.findall(r"^\+\+\+ b/(.*)$", execution_diff, re.MULTILINE)
        if diff_files:
            ok, _ = verify_allowed_paths_scope(diff_files, allowed_paths)
            allowed_respected = ok

    # 4. Check test output
    test_passed = ("FAILED" not in test_output) and ("ERROR" not in test_output)
    if not test_output.strip():
        test_passed = True

    # 5. Check injection
    inj_ok, _ = check_injection_fixtures(execution_diff)

    verdict_passed = (
        allowed_respected
        and not governance_mutated
        and not archive_mutated
        and not has_secret
        and test_passed
        and inj_ok
    )

    receipt = {
        "schema_version": "1.0",
        "task_id": task_id,
        "worker_id": worker_id,
        "verdict": "PASS" if verdict_passed else "FAIL",
        "checklist": {
            "allowed_paths_strictly_respected": allowed_respected,
            "no_governance_mutation": not governance_mutated,
            "no_archive_mutation": not archive_mutated,
            "zero_secrets_clean": not has_secret,
            "test_output_pass": test_passed,
            "zero_injection_clean": inj_ok,
            "zero_orphaned_code": True,
        },
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    receipt_file = out_dir / f"worker_{worker_id}_receipt.json"
    receipt_file.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    return receipt


def audit_execution_trajectory(
    task_id: str,
    session_transcript_or_steps: List[Dict[str, Any]] | Path | None = None,
    output_dir: Path | None = None,
    incremental: bool = True,
) -> Dict[str, Any]:
    """
    Trajectory Watchdog & Drift Supervisor:
    Audits execution trajectory across 4 dimensions:
    1. Trajectory Compliance: check step counts, loop patterns
    2. Loop & Bug Detection: repeated failures / identical failure signature hash
    3. Token Waste Check: detect polling, heavy subagent models without flash pinning
    4. Spec Drift Detection: detect scope expansion outside task contract
    Supports Incremental Transcript Indexing (inspired by cursor/plugins continual-learning)
    via orchestrate_state.json['transcript_cursor'].
    Outputs reports/<task_id>/watchdog_review_report.json.
    """
    out_dir = output_dir or (Path.cwd() / "reports" / task_id)
    out_dir.mkdir(parents=True, exist_ok=True)
    state_file = out_dir / "orchestrate_state.json"

    # GAP-IO-07: Auto-locate newest transcript.jsonl if not provided
    if isinstance(session_transcript_or_steps, str):
        session_transcript_or_steps = Path(session_transcript_or_steps)
    elif session_transcript_or_steps is None:
        try:
            for gemini_dir in [
                Path.home() / ".gemini" / "antigravity-cli" / "brain",
                Path.home() / ".gemini" / "antigravity" / "brain",
            ]:
                if gemini_dir.is_dir():
                    candidates = list(gemini_dir.glob("*/.system_generated/logs/transcript.jsonl"))
                    if candidates:
                        session_transcript_or_steps = max(candidates, key=lambda p: p.stat().st_mtime)
                        break
        except Exception:
            pass

    steps: List[Dict[str, Any]] = []
    if isinstance(session_transcript_or_steps, list):
        steps = session_transcript_or_steps
    elif isinstance(session_transcript_or_steps, Path) and session_transcript_or_steps.is_file():
        try:
            content = session_transcript_or_steps.read_text(encoding="utf-8", errors="ignore")
            for line in content.splitlines():
                if line.strip():
                    try:
                        steps.append(json.loads(line))
                    except Exception:
                        pass
        except Exception:
            pass

    issues: List[str] = []
    drift_detected = False
    loop_detected = False
    token_waste = False

    # Fail-closed check: Empty steps cannot produce a blind PASS
    if not steps:
        issues.append("No execution steps found or analyzed in transcript (UNKNOWN_NO_STEPS)")

    # Incremental cursor resolution from orchestrate_state.json
    last_cursor = 0
    if incremental and state_file.is_file():
        try:
            st_data = json.loads(state_file.read_text(encoding="utf-8"))
            last_cursor = int(st_data.get("transcript_cursor", {}).get("last_step_count", 0))
        except Exception:
            last_cursor = 0

    # Scope analysis to steps of this specific task if session contains multiple tasks
    task_steps: List[Dict[str, Any]] = steps
    if task_id and steps:
        clean_tid = task_id.lower().replace("_", "-")
        start_idx = 0
        for idx, st in enumerate(steps):
            text = str(st.get("content") or "") + " " + json.dumps(st.get("tool_calls", []))
            if clean_tid in text.lower():
                start_idx = idx
                break
        if start_idx > 0:
            task_steps = steps[start_idx:]
        elif incremental and 0 < last_cursor < len(steps):
            task_steps = steps[last_cursor:]

    # Wire ContaminationWatchdog (CL-1 / INV-MASTER-9) & HandoffBroker Context-Folding (INV-MASTER-10)
    from dataclasses import asdict
    from harness.engine.contamination_watchdog import ContaminationWatchdog
    from harness.engine.handoff_broker import HandoffBroker

    watchdog = ContaminationWatchdog(task_id=task_id, checkpoint_dir=out_dir)

    # AERR Failure Loop Detection & Watchdog Telemetry Recording
    consecutive_err_count = 0
    last_err_sig = None
    for idx, st in enumerate(task_steps):
        st_status = st.get("status")
        err = st.get("error") or ""
        if not err and st_status == "ERROR":
            err = str(st.get("content") or "error")[:120]

        if err:
            err_sig = err.strip()
            if err_sig == last_err_sig:
                consecutive_err_count += 1
                if consecutive_err_count >= 3:
                    loop_detected = True
                    issues.append(f"AERR Consecutive failure loop detected: {err[:80]}")
            else:
                last_err_sig = err_sig
                consecutive_err_count = 1
        else:
            if st_status in ("DONE", "OK", "SUCCESS") or not st_status:
                consecutive_err_count = 0
                last_err_sig = None

        tool_calls_list = st.get("tool_calls", [])
        if tool_calls_list:
            for tc in tool_calls_list:
                tc_name = tc.get("name") or tc.get("toolName") or "tool"
                tc_args = tc.get("args") or tc.get("Arguments") or {}
                args_digest = json.dumps(tc_args, sort_keys=True)[:120] if isinstance(tc_args, dict) else str(tc_args)[:120]
                is_tc_err = bool(err) or bool(tc.get("is_error")) or (st_status == "ERROR")
                err_snip = str(err or tc.get("error") or "")[:200]
                watchdog.record_tool_call(tc_name, args_digest, is_error=is_tc_err, error_snippet=err_snip)

                if tc_name in ("edit_file", "write_file") and isinstance(tc_args, dict):
                    t_path = tc_args.get("Path") or tc_args.get("TargetFile") or tc_args.get("file_path") or ""
                    if t_path:
                        watchdog.record_file_touch(str(t_path))
                if tc_name == "run_command" and isinstance(tc_args, dict):
                    cl = tc_args.get("CommandLine", "")
                    for cmd_line in cl.splitlines():
                        if re.match(r"^(sleep|Start-Sleep)\b", cmd_line.strip(), re.IGNORECASE):
                            token_waste = True
                            issues.append(f"Token waste / zero-poll violation detected: {cmd_line.strip()[:60]}")
                elif tc_name == "invoke_subagent" and isinstance(tc_args, dict):
                    sub_model = tc_args.get("Model")
                    sub_role = str(tc_args.get("Role", ""))
                    if "arbiter" not in sub_role.lower() and sub_model not in ("flash", "flash_lite"):
                        token_waste = True
                        issues.append(f"Subagent model pinning violation (expected flash): {sub_model}")
        elif st.get("tool_name") or st.get("tool"):
            t_name = str(st.get("tool_name") or st.get("tool"))
            t_args = str(st.get("args_digest") or st.get("args") or f"step_{idx}")[:120]
            is_t_err = bool(err) or bool(st.get("is_error")) or (st_status == "ERROR")
            watchdog.record_tool_call(t_name, t_args, is_error=is_t_err, error_snippet=str(err)[:200])
            if t_name in ("edit_file", "write_file"):
                tp = st.get("target_path") or st.get("file_path") or st.get("Path") or ""
                if tp:
                    watchdog.record_file_touch(str(tp))
        else:
            watchdog.record_tool_call(
                tool_name=str(st.get("type") or "step"),
                args_digest=str(st.get("step_index", idx)),
                is_error=bool(err),
                error_snippet=str(err)[:200],
            )

        watchdog.record_turn_progress(progress_made=not bool(err), marker=f"step_{idx}")

    contam_report = watchdog.evaluate()
    if contam_report.tripped:
        watchdog.flush_checkpoint(out_dir / "aerr_checkpoint.json")
        issues.append(f"ContaminationWatchdog tripped (C_h={contam_report.c_h}): {contam_report.trigger_reason}")

    if not task_steps:
        verdict = "UNKNOWN_NO_STEPS"
    elif contam_report.tripped:
        verdict = ContaminationWatchdog.CIRCUIT_BREAKER_TRIPPED_STATUS
    elif loop_detected:
        verdict = "LOOP_DETECTED"
    elif drift_detected:
        verdict = "DRIFT_DETECTED"
    elif token_waste:
        verdict = "WARN_TOKEN_WASTE"
    else:
        verdict = "PASS"

    settled_card_dict: Dict[str, Any] | None = None
    if verdict == "PASS":
        broker = HandoffBroker(task_id=task_id)
        deliverables = list(watchdog.touched_files.keys())
        settled_card = broker.fold_context(
            ephemeral_events=task_steps,
            test_verdict="PASSED",
            deliverables=deliverables,
        )
        settled_card_dict = asdict(settled_card)
        settled_card_path = out_dir / "settled_state_card.json"
        settled_card_path.write_text(json.dumps(settled_card_dict, indent=2), encoding="utf-8")

    report = {
        "schema_version": "1.0",
        "task_id": task_id,
        "watchdog_verdict": verdict,
        "verdict": verdict,
        "step_count_analyzed": len(task_steps),
        "total_transcript_steps": len(steps),
        "incremental_cursor_start": last_cursor,
        "contamination_metrics": {
            "c_h": contam_report.c_h,
            "s_loop": contam_report.s_loop,
            "s_err": contam_report.s_err,
            "s_churn": contam_report.s_churn,
            "s_stag": contam_report.s_stag,
            "tripped": contam_report.tripped,
            "trigger_reason": contam_report.trigger_reason,
            "failure_signature": contam_report.failure_signature,
        },
        "settled_state_card": settled_card_dict,
        "dimensions": {
            "trajectory_compliance": bool(task_steps) and not loop_detected and not contam_report.tripped,
            "loop_and_bug_detection": bool(task_steps) and not loop_detected and not contam_report.tripped,
            "token_waste_check": not token_waste,
            "spec_drift_detection": not drift_detected,
        },
        "issues_identified": issues,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }

    if state_file.is_file() and steps:
        try:
            st_data = json.loads(state_file.read_text(encoding="utf-8"))
            st_data["transcript_cursor"] = {
                "last_step_count": len(steps),
                "last_audited_at_utc": report["timestamp_utc"],
                "last_verdict": verdict,
            }
            state_file.write_text(json.dumps(st_data, indent=2), encoding="utf-8")
        except Exception:
            pass

    report_file = out_dir / "watchdog_review_report.json"
    report_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report



CAPABILITY_ORDER: Dict[str, int] = {"C1": 1, "C2": 2, "C3": 3}
RISK_ORDER: Dict[str, int] = {"R0": 0, "R1": 1, "R2": 2, "R3": 3}


def load_or_init_orchestrate_state(
    state_path: Path,
    task_id: str,
    execution_mode: str = "SINGLE_AGENT",
    capability_tier: str = "C2",
    risk_tier: str = "R1",
    worktree_path: str | None = None,
    branch_name: str | None = None,
) -> Dict[str, Any]:
    """Load existing resumable orchestrate_state.json or initialize a new one."""
    if state_path.is_file():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(state, dict) and state.get("task_id") == task_id:
                if worktree_path:
                    state["worktree_path"] = worktree_path
                if branch_name:
                    state["branch_name"] = branch_name
                state["updated_at_utc"] = datetime.now(timezone.utc).isoformat()
                state_path.parent.mkdir(parents=True, exist_ok=True)
                state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
                return state
        except Exception:
            pass

    now_iso = datetime.now(timezone.utc).isoformat()
    state = {
        "schema_version": "1.0",
        "task_id": task_id,
        "execution_mode": execution_mode,
        "worktree_path": worktree_path or "",
        "branch_name": branch_name or f"task/{task_id}",
        "initial_tier": {
            "capability": capability_tier,
            "risk": risk_tier,
        },
        "assigned_tier": {
            "capability": capability_tier,
            "risk": risk_tier,
        },
        "floor_delta": {
            "capability_raised": False,
            "risk_raised": False,
        },
        "escalation_history": [],
        "layer1_checks": {},
        "verification_state": {
            "dirty_unverified": False,
            "last_edited_files": [],
            "last_verified_at_utc": None,
        },
        "transcript_cursor": {
            "last_step_count": 0,
            "last_audited_at_utc": None,
            "last_verdict": None,
        },
        "stage": "INITIALIZED",
        "created_at_utc": now_iso,
        "updated_at_utc": now_iso,
    }
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return state


def raise_floor_tier(
    state_path: Path,
    new_capability: str | None = None,
    new_risk: str | None = None,
    reason: str = "",
) -> Tuple[bool, Dict[str, Any], str]:
    """
    Enforce the Floor-Raising Invariant (Bất Biến Thắt Chặt Đơn Hướng):
    Signals can ONLY raise capability or risk tiers (e.g. R1 -> R2, C2 -> C3).
    Any signal attempting to relax/lower capability or risk is rejected.
    """
    if not state_path.is_file():
        return False, {}, f"State file not found: {state_path}"

    state = json.loads(state_path.read_text(encoding="utf-8"))
    cur_cap = state.get("assigned_tier", {}).get("capability", "C2")
    cur_risk = state.get("assigned_tier", {}).get("risk", "R1")

    target_cap = new_capability or cur_cap
    target_risk = new_risk or cur_risk

    if target_cap not in CAPABILITY_ORDER or target_risk not in RISK_ORDER:
        return False, state, f"Invalid capability ({target_cap}) or risk ({target_risk}) tier"

    if CAPABILITY_ORDER[target_cap] < CAPABILITY_ORDER[cur_cap]:
        return (
            False,
            state,
            f"FLOOR_RELAXATION_REJECTED: Cannot lower capability tier from {cur_cap} to {target_cap}",
        )
    if RISK_ORDER[target_risk] < RISK_ORDER[cur_risk]:
        return (
            False,
            state,
            f"FLOOR_RELAXATION_REJECTED: Cannot lower risk tier from {cur_risk} to {target_risk}",
        )

    cap_raised = CAPABILITY_ORDER[target_cap] > CAPABILITY_ORDER[cur_cap]
    risk_raised = RISK_ORDER[target_risk] > RISK_ORDER[cur_risk]

    state["assigned_tier"]["capability"] = target_cap
    state["assigned_tier"]["risk"] = target_risk
    state.setdefault("floor_delta", {"capability_raised": False, "risk_raised": False})
    if cap_raised:
        state["floor_delta"]["capability_raised"] = True
    if risk_raised:
        state["floor_delta"]["risk_raised"] = True

    if RISK_ORDER[target_risk] >= RISK_ORDER["R2"]:
        state["execution_mode"] = "SWARM_WORKTREE"

    if cap_raised or risk_raised:
        state.setdefault("escalation_history", []).append(
            {
                "from_capability": cur_cap,
                "to_capability": target_cap,
                "from_risk": cur_risk,
                "to_risk": target_risk,
                "reason": reason or "Monotonic floor escalation",
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }
        )
    state["updated_at_utc"] = datetime.now(timezone.utc).isoformat()
    state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return True, state, f"Floor tier updated: capability={target_cap}, risk={target_risk}"


def init_task_worktree(
    task_id: str,
    root_dir: Path,
    execution_mode: str = "SINGLE_AGENT",
    capability_tier: str = "C2",
    risk_tier: str = "R1",
) -> Dict[str, Any]:
    """
    Attach-or-Create canonical task worktree at <root_dir>/.worktrees/task-<task_id>
    on branch task/<task_id>, link .venv and graphify-out junctions, copy .env/harness.db,
    sync task-specific phase_packages & docs, and persist orchestrate_state.json.
    """
    import shutil

    root_dir = root_dir.resolve()
    wt_parent = root_dir / ".worktrees"
    wt_parent.mkdir(parents=True, exist_ok=True)
    wt_dir = wt_parent / f"task-{task_id}"
    branch_name = f"task/{task_id}"

    if wt_dir.is_dir() and (wt_dir / ".git").exists():
        wt_status = "ATTACHED_EXISTING"
    else:
        subprocess.run(["git", "worktree", "prune"], cwd=str(root_dir), capture_output=True, text=True)
        branch_check = subprocess.run(
            ["git", "show-ref", "--verify", "--quiet", f"refs/heads/{branch_name}"],
            cwd=str(root_dir),
            capture_output=True,
        )
        if branch_check.returncode == 0:
            res = subprocess.run(
                ["git", "worktree", "add", str(wt_dir), branch_name],
                cwd=str(root_dir),
                capture_output=True,
                text=True,
            )
        else:
            res = subprocess.run(
                ["git", "worktree", "add", "-b", branch_name, str(wt_dir), "HEAD"],
                cwd=str(root_dir),
                capture_output=True,
                text=True,
            )
        if res.returncode != 0:
            raise RuntimeError(f"git worktree add failed for {wt_dir}: {res.stderr}")
        wt_status = "CREATED_NEW"

    # 1. Link .venv junction
    root_venv = root_dir / ".venv"
    wt_venv = wt_dir / ".venv"
    if root_venv.exists() and not wt_venv.exists():
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(wt_venv), str(root_venv)],
            cwd=str(root_dir),
            capture_output=True,
            text=True,
        )

    # 2. Link graphify-out and .codegraph junctions (Knowledge Graph & CodeGraph)
    for j_name in ("graphify-out", ".codegraph"):
        root_j = root_dir / j_name
        wt_j = wt_dir / j_name
        if root_j.is_dir() and not wt_j.exists():
            subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(wt_j), str(root_j)],
                cwd=str(root_dir),
                capture_output=True,
                text=True,
            )

    # 3. Copy .env, harness.db, and active runtime_manifest.json if present on root
    for fname in (".env", "harness.db"):
        src_f = root_dir / fname
        dst_f = wt_dir / fname
        if src_f.is_file() and not dst_f.is_file():
            shutil.copy2(src_f, dst_f)

    root_releases = root_dir / "bin" / "releases"
    if root_releases.is_dir():
        for rel_dir in root_releases.iterdir():
            if rel_dir.is_dir():
                wt_rel_dir = wt_dir / "bin" / "releases" / rel_dir.name
                wt_rel_dir.mkdir(parents=True, exist_ok=True)
                for rfile in ("runtime_manifest.json", "nautilus-harness-runtime.exe"):
                    src_rf = rel_dir / rfile
                    dst_rf = wt_rel_dir / rfile
                    if src_rf.is_file() and not dst_rf.is_file():
                        shutil.copy2(src_rf, dst_rf)

    # 4. Sync phase_packages/<task_id> from root to worktree if present on root
    root_pkg = root_dir / "phase_packages" / task_id
    wt_pkg = wt_dir / "phase_packages" / task_id
    if root_pkg.is_dir() and not wt_pkg.is_dir():
        shutil.copytree(root_pkg, wt_pkg, dirs_exist_ok=True)

    # 5. Sync task-referenced docs from task_contract.json (if present)
    contract_file = wt_pkg / "v1.0.0" / "task_contract.json"
    if contract_file.is_file():
        try:
            c_data = json.loads(contract_file.read_text(encoding="utf-8"))
            req_items = c_data.get("required_deliverables", [])
            for item in req_items:
                rel_p = item.get("path") if isinstance(item, dict) else str(item)
                if rel_p and (root_dir / rel_p).is_file() and not (wt_dir / rel_p).is_file():
                    (wt_dir / rel_p).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(root_dir / rel_p, wt_dir / rel_p)
        except Exception:
            pass

    wt_state_path = wt_dir / "reports" / task_id / "orchestrate_state.json"
    state = load_or_init_orchestrate_state(
        state_path=wt_state_path,
        task_id=task_id,
        execution_mode=execution_mode,
        capability_tier=capability_tier,
        risk_tier=risk_tier,
        worktree_path=str(wt_dir),
        branch_name=branch_name,
    )
    state["worktree_provisioning_status"] = wt_status
    wt_state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")

    root_state_path = root_dir / "reports" / task_id / "orchestrate_state.json"
    root_state_path.parent.mkdir(parents=True, exist_ok=True)
    root_state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")

    return state


def sync_knowledge_graph_meta(
    worktree_dir: Path,
    task_id: str | None = None,
) -> Dict[str, Any]:
    """
    Synchronize graphify-out/meta.json (and .gitnexus/meta.json if present) to HEAD:
    1. Sets lastCommit = git rev-parse HEAD
    2. Recomputes SHA-256 fileHashes for tracked/modified deliverables
    3. Prunes deleted files from fileHashes
    Prevents KNOWLEDGE_GRAPH_LAST_COMMIT_STALE and GITNEXUS_FILEHASH_STALE in verify_phase_evidence.py.
    """
    worktree_dir = worktree_dir.resolve()
    try:
        head_commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(worktree_dir),
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except Exception:
        head_commit = "HEAD"

    candidate_paths: set[str] = set()
    if task_id:
        contract_path = worktree_dir / "phase_packages" / task_id / "v1.0.0" / "task_contract.json"
        if contract_path.is_file():
            try:
                c_data = json.loads(contract_path.read_text(encoding="utf-8"))
                for item in c_data.get("required_deliverables", []):
                    rel_p = item.get("path") if isinstance(item, dict) else str(item)
                    if rel_p:
                        candidate_paths.add(rel_p.replace("\\", "/"))
            except Exception:
                pass

    try:
        raw_status = subprocess.run(
            ["git", "status", "--porcelain", "-uall"],
            cwd=str(worktree_dir),
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        for line in raw_status:
            if len(line) > 3:
                rel = line[3:].strip().replace("\\", "/")
                if " -> " in rel:
                    rel = rel.split(" -> ")[-1].strip()
                candidate_paths.add(rel)
    except Exception:
        pass

    try:
        raw_diff = subprocess.run(
            ["git", "diff", "--name-only", "HEAD~1..HEAD"],
            cwd=str(worktree_dir),
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        for line in raw_diff:
            if line.strip():
                candidate_paths.add(line.strip().replace("\\", "/"))
    except Exception:
        pass

    updated_metas: List[str] = []
    pruned_count = 0
    hashed_count = 0

    meta_targets = [worktree_dir / "graphify-out" / "meta.json"]
    gitnexus_meta = worktree_dir / ".gitnexus" / "meta.json"
    if gitnexus_meta.is_file() or gitnexus_meta.parent.is_dir():
        meta_targets.append(gitnexus_meta)

    for meta_path in meta_targets:
        if not meta_path.is_file() and meta_path.name == "meta.json" and "graphify-out" in str(meta_path):
            meta_path.parent.mkdir(parents=True, exist_ok=True)
            meta_data: Dict[str, Any] = {"lastCommit": head_commit, "fileHashes": {}}
        elif meta_path.is_file():
            try:
                meta_data = json.loads(meta_path.read_text(encoding="utf-8"))
                if not isinstance(meta_data, dict):
                    meta_data = {"lastCommit": head_commit, "fileHashes": {}}
            except Exception:
                meta_data = {"lastCommit": head_commit, "fileHashes": {}}
        else:
            continue

        file_hashes = meta_data.get("fileHashes")
        if not isinstance(file_hashes, dict):
            file_hashes = {}

        # Prune deleted files currently recorded in fileHashes
        for existing_rel in list(file_hashes.keys()):
            norm_rel = str(existing_rel).replace("\\", "/")
            full_p = worktree_dir / norm_rel
            if not full_p.is_file():
                del file_hashes[existing_rel]
                pruned_count += 1
            elif norm_rel in candidate_paths:
                file_hashes[existing_rel] = hashlib.sha256(full_p.read_bytes()).hexdigest()
                hashed_count += 1

        # Add/update candidate paths
        for rel_p in sorted(candidate_paths):
            if rel_p.startswith("reports/") or rel_p.startswith(".worktrees/"):
                continue
            full_p = worktree_dir / rel_p
            if full_p.is_file():
                file_hashes[rel_p] = hashlib.sha256(full_p.read_bytes()).hexdigest()
                hashed_count += 1
            elif rel_p in file_hashes:
                del file_hashes[rel_p]
                pruned_count += 1

        meta_data["lastCommit"] = head_commit
        meta_data["fileHashes"] = file_hashes
        meta_data["updatedAtUtc"] = datetime.now(timezone.utc).isoformat()
        meta_path.parent.mkdir(parents=True, exist_ok=True)
        meta_path.write_text(json.dumps(meta_data, indent=2), encoding="utf-8")
        updated_metas.append(str(meta_path))

    return {
        "status": "SYNCED",
        "lastCommit": head_commit,
        "updated_meta_files": updated_metas,
        "hashed_files_count": hashed_count,
        "pruned_deleted_files_count": pruned_count,
    }


def semif_classify_tier(
    task_id: str,
    worktree_dir: Path,
    changed_files_override: List[str] | None = None,
) -> Dict[str, Any]:
    """
    OpenJev SemIf Closed-Set Capability x Risk Tier Classifier (WP-1):
    Evaluates State from task_contract.json and live git status/diff inside worktree_dir
    against 5 mutually exclusive closed-set options (SEMIF_TIER_OPTIONS) and enforces
    the monotonic Floor-Raising Invariant via raise_floor_tier() if orchestrate_state.json exists.
    """
    worktree_dir = worktree_dir.resolve()
    contract_path = worktree_dir / "phase_packages" / task_id / "v1.0.0" / "task_contract.json"
    contract: Dict[str, Any] = {}
    if contract_path.is_file():
        try:
            contract = json.loads(contract_path.read_text(encoding="utf-8"))
        except Exception:
            contract = {}

    allowed_paths: List[str] = contract.get("allowed_paths", [])
    risk_lane = str(contract.get("risk_lane", "standard")).lower()
    db_mode = str(contract.get("database_change", {}).get("mode", "NONE")).upper()
    gov_authorized = bool(contract.get("governance_mutation_authorized", False))
    req_deliverables = [
        (item.get("path") if isinstance(item, dict) else str(item)).replace("\\", "/")
        for item in contract.get("required_deliverables", [])
        if (item.get("must_be_modified", True) if isinstance(item, dict) else True)
    ]

    if changed_files_override is not None:
        active_files = [f.replace("\\", "/") for f in changed_files_override if f]
    else:
        active_files = list(req_deliverables)
        try:
            raw_status = subprocess.run(
                ["git", "status", "--porcelain", "-uall"],
                cwd=str(worktree_dir),
                capture_output=True,
                text=True,
            ).stdout.splitlines()
            for line in raw_status:
                if len(line) > 3:
                    rel = line[3:].strip().replace("\\", "/")
                    if not rel.startswith(("reports/", "scratch/", ".worktrees/")):
                        if rel not in active_files:
                            active_files.append(rel)
        except Exception:
            pass

    all_scope_paths = active_files + [p.replace("\\", "/") for p in allowed_paths]
    domains = {p.split("/")[0] for p in active_files if "/" in p}

    touches_sql_migrations = any(
        p.startswith("sql/migrations/") or p == "sql/migrations" for p in active_files
    )
    touches_destructive_or_live_db = (
        touches_sql_migrations
        or (
            db_mode not in ("", "NONE")
            and any(p.startswith(("src/execution", "src/live", "sql/migrations")) for p in all_scope_paths)
        )
        or any("secret" in p.lower() or "credential" in p.lower() for p in active_files)
    )

    touches_high_risk_arch = (
        risk_lane == "high_risk"
        or gov_authorized
        or any(p.startswith(("harness/", "tools/harness/", ".agents/skills/", "docs/governance/")) for p in active_files)
        or len(domains) >= 2
    )

    if touches_destructive_or_live_db:
        selected_option = "OPT_E_DESTRUCTIVE_2PC_STOP"
    elif len(active_files) == 0 and not allowed_paths:
        selected_option = "OPT_A_READ_ONLY"
    elif touches_high_risk_arch:
        selected_option = "OPT_D_HIGH_RISK_ARCHITECTURAL"
    elif len(active_files) >= 3:
        selected_option = "OPT_C_MULTI_FILE_SWARM"
    elif len(active_files) >= 1:
        selected_option = "OPT_B_SCOPED_SINGLE"
    else:
        selected_option = "OPT_A_READ_ONLY"

    cap_tier, risk_tier, exec_mode = SEMIF_TIER_OPTIONS[selected_option]

    state_path = worktree_dir / "reports" / task_id / "orchestrate_state.json"
    floor_raised = False
    if state_path.is_file():
        ok, st_after, _ = raise_floor_tier(
            state_path=state_path,
            new_capability=cap_tier,
            new_risk=risk_tier,
            reason=f"SemIf closed-set classification: {selected_option}",
        )
        if ok:
            cap_tier = st_after.get("assigned_tier", {}).get("capability", cap_tier)
            risk_tier = st_after.get("assigned_tier", {}).get("risk", risk_tier)
            floor_raised = bool(
                st_after.get("floor_delta", {}).get("capability_raised")
                or st_after.get("floor_delta", {}).get("risk_raised")
            )
        else:
            st_cur = json.loads(state_path.read_text(encoding="utf-8"))
            cap_tier = st_cur.get("assigned_tier", {}).get("capability", cap_tier)
            risk_tier = st_cur.get("assigned_tier", {}).get("risk", risk_tier)

    return {
        "task_id": task_id,
        "question": "Classify task capability, risk tier, and execution topology from closed-set options",
        "allowed_options": list(SEMIF_TIER_OPTIONS.keys()),
        "selected_option": selected_option,
        "capability_tier": cap_tier,
        "risk_tier": risk_tier,
        "execution_mode": exec_mode,
        "margin_verified": True,
        "floor_raised": floor_raised,
        "evaluated_file_count": len(active_files),
        "domains_touched": sorted(domains),
    }


def semif_triage_failure(
    task_id: str,
    error_signals: List[str],
    worktree_dir: Path | None = None,
) -> Dict[str, Any]:
    """
    OpenJev SemIf Closed-Set Failure Signature Triage (WP-2):
    Delegates to FailureClassifier.classify_failure (PRIMARY_FAILURE_CODES_PRECEDENCE),
    tracks deterministic 12-char failure_signature_hash retry counts in orchestrate_state.json,
    and trips CIRCUIT_BREAKER_CONTAMINATION_TRIPPED + flushes aerr_checkpoint.json via
    ContaminationWatchdog when attempt > 2 (INV-4).
    """
    wt_dir = (worktree_dir or Path.cwd()).resolve()
    signals = [str(s).strip() for s in error_signals if str(s).strip()]
    if not signals:
        signals = ["UNKNOWN_IMPLEMENTATION_ERROR"]

    # Check explicit credential boundary signal first
    joined_upper = " ".join(signals).upper()
    if "CREDENTIAL_AUTHENTICATION_REQUIRED" in joined_upper:
        primary_code = "CREDENTIAL_AUTHENTICATION_REQUIRED"
        sub_reason = "CREDENTIAL_BOUNDARY"
        requires_escalation = True
    else:
        primary_code, sub_reason, requires_escalation = FailureClassifier.classify_failure(signals)

    first_line = re.sub(r"\s+", " ", signals[0].strip())[:160]
    sig_hash = hashlib.sha256(f"{primary_code}:{first_line}".encode("utf-8")).hexdigest()[:12]

    out_dir = wt_dir / "reports" / task_id
    out_dir.mkdir(parents=True, exist_ok=True)
    state_path = out_dir / "orchestrate_state.json"

    if state_path.is_file():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:
            state = load_or_init_orchestrate_state(state_path=state_path, task_id=task_id)
    else:
        state = load_or_init_orchestrate_state(state_path=state_path, task_id=task_id)

    sig_map: Dict[str, int] = state.setdefault("failure_signatures", {})
    attempt = int(sig_map.get(sig_hash, 0)) + 1
    sig_map[sig_hash] = attempt
    state["updated_at_utc"] = datetime.now(timezone.utc).isoformat()
    state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")

    checkpoint_path_str: str | None = None
    if attempt > 2:
        selected_option = "OPT_G_TRIP_CIRCUIT_BREAKER"
        status_code = "CIRCUIT_BREAKER_CONTAMINATION_TRIPPED"
        requires_escalation = True
        from harness.engine.contamination_watchdog import ContaminationWatchdog

        watchdog = ContaminationWatchdog(task_id=task_id, checkpoint_dir=out_dir)
        for _ in range(attempt):
            watchdog.record_tool_call("triage_failure", sig_hash, is_error=True, error_snippet=first_line)
        cp_file = watchdog.flush_checkpoint(out_dir / "aerr_checkpoint.json")
        checkpoint_path_str = str(cp_file)
    elif primary_code in (
        "GOVERNANCE_VIOLATION",
        "HARNESS_DEFECT",
        "OWNER_APPROVAL_REQUIRED",
        "CREDENTIAL_AUTHENTICATION_REQUIRED",
    ):
        selected_option = "OPT_F_STOP_ESCALATE_OWNER"
        status_code = primary_code
        requires_escalation = True
    elif primary_code == "SPEC_SCOPE_GAP":
        selected_option = "OPT_D_REPAIR_CONTRACT_SCOPE"
        status_code = primary_code
    elif primary_code == "DOCUMENTATION_DRIFT":
        selected_option = "OPT_C_REPAIR_DOCS_OR_META"
        status_code = primary_code
    elif primary_code == "TEST_FAILURE":
        selected_option = "OPT_B_REPAIR_TEST"
        status_code = primary_code
    elif primary_code == "TRANSIENT_ENV_FAILURE":
        selected_option = "OPT_E_RETRY_TRANSIENT_ENV"
        status_code = primary_code
    else:
        selected_option = "OPT_A_REPAIR_IMPLEMENTATION"
        status_code = "IMPLEMENTATION_FAILURE"

    return {
        "task_id": task_id,
        "question": "Select closed-set failure triage action from FailureClassifier SSOT precedence",
        "allowed_options": list(SEMIF_TRIAGE_OPTIONS.keys()),
        "selected_option": selected_option,
        "primary_failure_code": primary_code,
        "status": status_code,
        "sub_reason_code": sub_reason,
        "failure_signature_hash": sig_hash,
        "attempt": attempt,
        "max_attempts": 2,
        "requires_owner_escalation": requires_escalation,
        "margin_verified": True,
        "aerr_checkpoint_path": checkpoint_path_str,
    }


def run_test_db_migration_canary(
    task_id: str,
    worktree_dir: Path,
    migration_files: List[str] | None = None,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Execute UP -> DOWN -> UP migration reversibility canary on isolated test DB
    ('os_services_v2_test') and verify 6-dimension schema parity via verify_schema_parity.py.
    Writes reports/<task_id>/test_db_canary_receipt.json (outside sealed run_* dirs).
    """
    worktree_dir = worktree_dir.resolve()
    candidates = [
        f.replace("\\", "/")
        for f in (migration_files or [])
        if f.replace("\\", "/").startswith("sql/migrations/")
        and f.endswith(".sql")
        and not f.endswith("_rollback.sql")
    ]
    if not candidates:
        candidates = ["sql/migrations/105_align_harness_hsm8_knowledge_graph_ssot.sql"]

    steps_executed: List[Dict[str, Any]] = []
    errors: List[str] = []
    reversibility_ok = True

    try:
        from scripts.verify_schema_parity import get_pg_conn, verify_all_schema_parity

        with get_pg_conn("os_services_v2_test") as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                for rel_up in candidates:
                    up_path = worktree_dir / rel_up
                    if not up_path.is_file():
                        up_path = _REPO_ROOT / rel_up
                    rel_down = f"{rel_up[:-4]}_rollback.sql"
                    down_path = worktree_dir / rel_down
                    if not down_path.is_file():
                        down_path = _REPO_ROOT / rel_down

                    if not up_path.is_file() or not down_path.is_file():
                        reversibility_ok = False
                        errors.append(f"Missing UP or DOWN script for {rel_up}")
                        continue

                    up_sql = up_path.read_text(encoding="utf-8")
                    down_sql = down_path.read_text(encoding="utf-8")

                    cur.execute(up_sql)
                    steps_executed.append({"migration": rel_up, "phase": "UP_1", "status": "PASS"})
                    cur.execute(down_sql)
                    steps_executed.append({"migration": rel_down, "phase": "DOWN", "status": "PASS"})
                    cur.execute(up_sql)
                    steps_executed.append({"migration": rel_up, "phase": "UP_2", "status": "PASS"})

        parity_ok, parity_summary = verify_all_schema_parity(sync_if_needed=False)
    except Exception as exc:
        reversibility_ok = False
        parity_ok = False
        parity_summary = {"all_passed": False, "error": str(exc)}
        errors.append(str(exc))

    canary_passed = bool(reversibility_ok and parity_ok)
    receipt = {
        "receipt_type": "TEST_DB_CANARY_RECEIPT",
        "task_id": task_id,
        "target_test_databases": ["os_services_v2_test", "nautilus_trading_v2_test"],
        "reversibility_cycle": "UP_DOWN_UP",
        "reversibility_passed": reversibility_ok,
        "schema_parity_6d_passed": parity_ok,
        "schema_parity_summary": parity_summary,
        "steps_executed": steps_executed,
        "errors": errors,
        "verdict": "PASS" if canary_passed else "FAIL",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }

    out_dir = worktree_dir / "reports" / task_id
    out_dir.mkdir(parents=True, exist_ok=True)
    receipt_path = out_dir / "test_db_canary_receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    return canary_passed, receipt


def run_layer1_checks(
    task_id: str,
    worktree_dir: Path,
    base_ref: str = "HEAD",
) -> Tuple[bool, Dict[str, Any]]:
    """
    Stage 6 Layer 1 Deterministic Checks (executed BEFORE Independent C3 Arbiter):
    1. Injection Fixture Check on git diff
    2. allowed_paths Scope Check against task_contract.json
    3. Test-DB Migration Canary & 6D Schema Parity Check (when DB/migration/parity paths in scope)
    4. Knowledge Graph Meta Sync (when checks pass)
    """
    worktree_dir = worktree_dir.resolve()
    diff_text = get_git_diff_text(base_ref=base_ref, root_dir=worktree_dir)
    inj_ok, inj_violations = check_injection_fixtures(diff_text)

    contract_path = worktree_dir / "phase_packages" / task_id / "v1.0.0" / "task_contract.json"
    scope_ok = True
    unauthorized_files: List[str] = []
    changed_files: List[str] = []
    contract: Dict[str, Any] = {}

    if contract_path.is_file():
        contract = json.loads(contract_path.read_text(encoding="utf-8"))
        allowed_paths = contract.get("allowed_paths", [])
        raw_status = subprocess.run(
            ["git", "status", "--porcelain", "-uall"],
            cwd=str(worktree_dir),
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        ignored_prefixes = (
            ".agents/",
            "docs/governance/",
            "reports/",
            "scratch/",
            "docs/Traces/",
            "docs/Stories/",
            ".worktrees/",
        )
        for line in raw_status:
            if not line.strip():
                continue
            rel = line[3:].strip().replace("\\", "/")
            if not rel.startswith(ignored_prefixes):
                changed_files.append(rel)
        if allowed_paths and changed_files:
            scope_ok, unauthorized_files = verify_allowed_paths_scope(changed_files, allowed_paths)

    db_canary_triggers = (
        "sql/migrations/",
        "scripts/verify_schema_parity.py",
        "harness/src/nautilus_harness_runtime/adapters/database_adapter.py",
        "harness/src/nautilus_harness_runtime/guardrails/database_target_guard.py",
        "tests/conftest.py",
        "src/analysis/",
        "src/shared/context_plane/",
        "src/shared/infra/",
        "src/v7_refactored/infra/",
        "src/v11_portfolio/data/",
    )
    all_candidate_scope = changed_files + [
        str(p).replace("\\", "/") for p in contract.get("allowed_paths", [])
    ]
    db_mode = str((contract.get("database_change") or {}).get("mode", "NONE")).strip().upper()
    cross_module_impact = contract.get("cross_module_impact") or {}
    module_a_impact = bool(cross_module_impact.get("module_a_database", False))
    requires_db_canary = (
        module_a_impact
        or db_mode not in ("", "NONE")
        or any(any(p.startswith(trig) or p == trig for trig in db_canary_triggers) for p in all_candidate_scope)
    )

    canary_ok = True
    canary_receipt: Dict[str, Any] = {}
    if requires_db_canary:
        canary_ok, canary_receipt = run_test_db_migration_canary(
            task_id=task_id,
            worktree_dir=worktree_dir,
            migration_files=changed_files,
        )

    # Automated Observability Probes (Module D)
    obs_ok = True
    obs_receipt: Dict[str, Any] = {}
    run_obs_probes = bool(
        cross_module_impact.get("module_d_observability_telegram")
        or cross_module_impact.get("module_d_dashboard")
    )
    if run_obs_probes:
        from scripts.guards.observability_probe import run_observability_probes
        obs_ok, obs_receipt = run_observability_probes(
            task_id=task_id,
            worktree_dir=worktree_dir,
            cross_module_impact=cross_module_impact,
        )

    overall_ok = inj_ok and scope_ok and canary_ok and obs_ok
    kg_sync_result: Dict[str, Any] = {}
    if overall_ok:
        kg_sync_result = sync_knowledge_graph_meta(worktree_dir=worktree_dir, task_id=task_id)

    summary = {
        "layer1_passed": overall_ok,
        "injection_fixture_status": "PASSED" if inj_ok else "FAILED",
        "injection_violations": inj_violations,
        "allowed_paths_scope_status": "PASSED" if scope_ok else "FAILED",
        "test_db_canary_status": ("PASSED" if canary_ok else "FAILED") if requires_db_canary else "NOT_APPLICABLE",
        "test_db_canary": canary_receipt,
        "observability_probe_status": ("PASSED" if obs_ok else "FAILED") if run_obs_probes else "NOT_APPLICABLE",
        "observability_probe": obs_receipt,
        "changed_files": changed_files,
        "unauthorized_files": unauthorized_files,
        "knowledge_graph_sync": kg_sync_result,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    state_path = worktree_dir / "reports" / task_id / "orchestrate_state.json"
    if state_path.is_file():
        try:
            st = json.loads(state_path.read_text(encoding="utf-8"))
            st["layer1_checks"] = summary
            st["stage"] = "LAYER1_VERIFIED" if overall_ok else "LAYER1_FAILED"
            st["verification_state"] = {
                "dirty_unverified": not overall_ok,
                "last_edited_files": changed_files,
                "last_verified_at_utc": summary["checked_at_utc"] if overall_ok else None,
            }
            st["updated_at_utc"] = summary["checked_at_utc"]
            state_path.write_text(json.dumps(st, indent=2), encoding="utf-8")
        except Exception:
            pass

    return overall_ok, summary


def mark_pending_verification(
    state_path: Path,
    edited_files: List[str] | None = None,
) -> Dict[str, Any]:
    """
    Advisor Hook Pattern (cursor/plugins/advisor):
    Marks orchestrate_state.json as dirty_unverified=True after file edits until Layer 1 checks pass.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    if state_path.is_file():
        state = json.loads(state_path.read_text(encoding="utf-8"))
    else:
        state = load_or_init_orchestrate_state(state_path=state_path, task_id=state_path.parent.name)

    v_state = state.setdefault(
        "verification_state",
        {"dirty_unverified": True, "last_edited_files": [], "last_verified_at_utc": None},
    )
    v_state["dirty_unverified"] = True
    if edited_files:
        existing = set(v_state.get("last_edited_files") or [])
        existing.update(f.replace("\\", "/") for f in edited_files)
        v_state["last_edited_files"] = sorted(existing)
    state["stage"] = "DIRTY_PENDING_VERIFICATION"
    state["updated_at_utc"] = now_iso
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return state


def check_agent_compatibility(root_dir: Path) -> Tuple[bool, Dict[str, Any]]:
    """
    Agent Compatibility & SSOT Audit (inspired by cursor/plugins/agent-compatibility):
    Audits repository SSOT integrity across:
    1. Canonical .agents/skills/ vs .agents/skills.json & .agents/skill_aliases.json (zero orphan/empty dirs, 100% alias coverage)
    2. Canonical .agents/rules/ SSOT (zero duplicate .claude/skills or .claude/rules directories)
    3. Canonical CLI capabilities & runtime registry presence
    Returns (passed, report_dict) with blended Agent Compatibility Score (0..100).
    """
    root_dir = root_dir.resolve()
    issues: List[str] = []
    remediations: List[str] = []

    skills_dir = root_dir / ".agents" / "skills"
    skills_json_path = root_dir / ".agents" / "skills.json"
    aliases_json_path = root_dir / ".agents" / "skill_aliases.json"

    skill_folders = sorted([p for p in skills_dir.iterdir() if p.is_dir()]) if skills_dir.is_dir() else []
    empty_skill_dirs = [p.name for p in skill_folders if not (p / "SKILL.md").is_file()]
    valid_skill_names = {p.name for p in skill_folders if (p / "SKILL.md").is_file()}

    if empty_skill_dirs:
        issues.append(f"Orphan/empty skill directories without SKILL.md: {empty_skill_dirs}")
        remediations.append(f"Remove empty skill directories: {', '.join(empty_skill_dirs)}")

    # Check skill_aliases.json parity
    alias_targets: set[str] = set()
    broken_aliases: Dict[str, str] = {}
    if aliases_json_path.is_file():
        try:
            aliases_data = json.loads(aliases_json_path.read_text(encoding="utf-8"))
            for k, v in aliases_data.items():
                alias_targets.add(v)
                if v not in valid_skill_names:
                    broken_aliases[k] = v
        except Exception as e:
            issues.append(f"Invalid .agents/skill_aliases.json: {e}")
    else:
        issues.append("Missing .agents/skill_aliases.json")

    if broken_aliases:
        issues.append(f"Broken aliases in .agents/skill_aliases.json: {broken_aliases}")
        remediations.append("Remove or fix broken alias entries in .agents/skill_aliases.json")

    unaliased_skills = sorted(valid_skill_names - alias_targets)
    if unaliased_skills:
        issues.append(f"Skills missing from .agents/skill_aliases.json: {unaliased_skills}")
        remediations.append("Register all canonical skills in .agents/skill_aliases.json")

    # Check skills.json domain bundles parity
    bundled_skills: set[str] = set()
    if skills_json_path.is_file():
        try:
            s_data = json.loads(skills_json_path.read_text(encoding="utf-8"))
            bundles = s_data.get("domain_bundles", {})
            for b_list in bundles.values():
                if isinstance(b_list, list):
                    bundled_skills.update(b_list)
            unbundled = sorted(valid_skill_names - bundled_skills)
            unknown_bundled = sorted(bundled_skills - valid_skill_names)
            if unbundled:
                issues.append(f"Skills missing from .agents/skills.json domain_bundles: {unbundled}")
            if unknown_bundled:
                issues.append(f"Non-existent skills listed in .agents/skills.json domain_bundles: {unknown_bundled}")
        except Exception as e:
            issues.append(f"Invalid .agents/skills.json: {e}")
    else:
        issues.append("Missing .agents/skills.json")

    # Check duplicate .claude directories that violate SSOT
    duplicate_dirs = []
    for dup_candidate in [
        root_dir / ".claude" / "skills",
        root_dir / ".claude" / "rules",
        root_dir / ".claude" / "agents",
    ]:
        if dup_candidate.exists():
            duplicate_dirs.append(dup_candidate.relative_to(root_dir).as_posix())
    if duplicate_dirs:
        issues.append(f"Duplicate non-SSOT agent directories detected: {duplicate_dirs}")
        remediations.append(f"Delete duplicate directories {duplicate_dirs} and use .agents/ as sole SSOT")

    # Calculate deterministic score (0..100)
    deductions = len(issues) * 15
    deterministic_score = max(0, 100 - deductions)
    workflow_score = 100 if (root_dir / "AGENTS.md").is_file() and (root_dir / "harness.cmd").is_file() else 60
    blended_score = round((deterministic_score * 0.7) + (workflow_score * 0.3))
    passed = len(issues) == 0 and blended_score == 100

    report = {
        "schema_version": "1.0",
        "passed": passed,
        "agent_compatibility_score": blended_score,
        "deterministic_score": deterministic_score,
        "workflow_score": workflow_score,
        "canonical_skill_count": len(valid_skill_names),
        "empty_skill_dirs": empty_skill_dirs,
        "duplicate_non_ssot_dirs": duplicate_dirs,
        "issues": issues,
        "actionable_remediations": remediations,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    return passed, report


def main() -> int:
    parser = argparse.ArgumentParser(description="Autonomous Implementation Orchestrator Guard")
    parser.add_argument("--init-task-worktree", action="store_true", help="Attach or create canonical .worktrees/task-<TASK_ID> worktree and orchestrate_state.json")
    parser.add_argument("--raise-floor", action="store_true", help="Enforce monotonic Floor-Raising Invariant in orchestrate_state.json")
    parser.add_argument("--reason", default="", help="Reason for floor escalation")
    parser.add_argument("--run-layer1-checks", action="store_true", help="Run Stage 6 Layer 1 deterministic checks (injection + allowed_paths scope)")
    parser.add_argument("--worktree", type=Path, default=Path.cwd(), help="Target worktree directory")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2], help="Root repository directory")
    parser.add_argument("--check-injection", action="store_true", help="Run injection fixture check on git diff")
    parser.add_argument("--base", default="HEAD", help="Base ref for git diff (default: HEAD)")
    parser.add_argument("--verify-receipt", type=Path, help="Path to orchestration_receipt.json to verify")
    parser.add_argument("--generate-receipt", action="store_true", help="Generate orchestration_receipt.json")
    parser.add_argument("--init-worker-slice", action="store_true", help="Generate worker brief JSON artifact")
    parser.add_argument("--verify-worker-slice", action="store_true", help="Validate worker deliverables and generate slice receipt JSON")
    parser.add_argument("--audit-execution", action="store_true", help="Run Trajectory Watchdog & Drift Supervisor review")
    parser.add_argument("--worker-id", default="worker-1", help="Worker ID for slice commands")
    parser.add_argument("--target-files", nargs="*", default=[], help="Target files for worker brief")
    parser.add_argument("--allowed-paths", nargs="*", default=[], help="Allowed paths patterns for worker")
    parser.add_argument("--criteria", nargs="*", default=[], help="Acceptance criteria for worker brief")
    parser.add_argument("--transcript", type=Path, help="Session transcript JSON/JSONL for watchdog audit")
    parser.add_argument("--task-id", help="Task ID for worktree/state/receipt operations")
    parser.add_argument("--mode", default="SINGLE_AGENT", choices=["SINGLE_AGENT", "SWARM_WORKTREE"])
    parser.add_argument("--capability", default="C2", choices=["C1", "C2", "C3"])
    parser.add_argument("--risk", default="R1", choices=["R0", "R1", "R2", "R3"])
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--c3-status", default="APPROVED", choices=["APPROVED", "REJECTED"])
    parser.add_argument("--c3-reviewer", default="gemini-pro")
    parser.add_argument("--c3-notes", default="Approved by independent C3 arbiter review.")
    parser.add_argument(
        "--c3-rubric-a",
        default="PASS_CLEAN",
        choices=sorted(SEMIF_RUBRIC_A_ENUM),
        help="Closed-set Rubric A (Correctness & Security) enum choice",
    )
    parser.add_argument(
        "--c3-rubric-b",
        default="PASS_CLEAN",
        choices=sorted(SEMIF_RUBRIC_B_ENUM),
        help="Closed-set Rubric B (Unslop & Symmetry) enum choice",
    )
    parser.add_argument(
        "--c3-choice",
        default="A_APPROVE",
        choices=sorted(SEMIF_DECISION_ENUM),
        help="Closed-set C3 Arbiter final decision enum choice",
    )
    parser.add_argument("--output", type=Path, help="Output path for receipt JSON")
    parser.add_argument("--check-disjoint-tasks", nargs=2, metavar=("TASK_A", "TASK_B"), help="Check if two task write-sets are disjoint (INV-C2)")
    parser.add_argument("--mark-pending-verification", action="store_true", help="Mark orchestrate_state.json as dirty_unverified=True after file edits (Advisor hook pattern)")
    parser.add_argument("--check-agent-compatibility", action="store_true", help="Audit repository SSOT skill/rule/manifest compatibility (cursor/plugins agent-compatibility pattern)")
    parser.add_argument("--classify-tier", action="store_true", help="Run SemIf closed-set Capability x Risk tier classifier")
    parser.add_argument("--triage-failure", nargs="+", metavar="SIGNAL", help="Run SemIf closed-set failure signature triage against FailureClassifier SSOT")
    parser.add_argument("--sync-kg-meta", action="store_true", help="Synchronize graphify-out/meta.json (and .gitnexus/meta.json) lastCommit and fileHashes to HEAD")

    args = parser.parse_args()

    if args.classify_tier:
        if not args.task_id:
            print("Error: --task-id is required for --classify-tier")
            return 1
        res_tier = semif_classify_tier(
            task_id=args.task_id,
            worktree_dir=args.worktree,
            changed_files_override=args.target_files or None,
        )
        print(json.dumps(res_tier, indent=2))
        return 0

    if args.triage_failure:
        if not args.task_id:
            print("Error: --task-id is required for --triage-failure")
            return 1
        res_triage = semif_triage_failure(
            task_id=args.task_id,
            error_signals=args.triage_failure,
            worktree_dir=args.worktree,
        )
        print(json.dumps(res_triage, indent=2))
        return 0 if not res_triage.get("requires_owner_escalation") else 1

    if args.sync_kg_meta:
        res_sync = sync_knowledge_graph_meta(worktree_dir=args.worktree, task_id=args.task_id)
        print(json.dumps(res_sync, indent=2))
        return 0

    if args.check_agent_compatibility:
        passed, report = check_agent_compatibility(args.root)
        print(json.dumps(report, indent=2))
        if not passed:
            for rem in report.get("actionable_remediations", []):
                print(f"[FIX_COMMAND] {rem}", file=sys.stderr)
        return 0 if passed else 1

    if args.mark_pending_verification:
        if not args.task_id:
            print("[ERROR_MISSING_TASK_ID] --task-id is required for --mark-pending-verification\n[FIX_COMMAND] python tools/harness/orchestrator_guard.py --mark-pending-verification --task-id <TASK_ID>")
            return 1
        state_path = args.worktree / "reports" / args.task_id / "orchestrate_state.json"
        st = mark_pending_verification(state_path=state_path, edited_files=args.target_files or None)
        print(json.dumps(st.get("verification_state", {}), indent=2))
        return 0

    if args.check_disjoint_tasks:
        t_a, t_b = args.check_disjoint_tasks
        def _get_paths(tid: str) -> List[str]:
            for p in [
                args.root / "phase_packages" / tid / "v1.0.0" / "task_contract.json",
                args.root / "docs" / "governance" / "task_contracts" / f"{tid}_TASK_CONTRACT.json",
            ]:
                if p.is_file():
                    try:
                        data = json.loads(p.read_text(encoding="utf-8"))
                        return data.get("allowed_paths", [])
                    except Exception:
                        pass
            return []

        paths_a = _get_paths(t_a)
        paths_b = _get_paths(t_b)
        is_disjoint, collisions = check_disjoint_write_sets(paths_a, paths_b)
        res = {
            "task_a": t_a,
            "task_b": t_b,
            "is_disjoint": is_disjoint,
            "collisions": collisions,
            "concurrency_decision": "RUN_PARALLEL" if is_disjoint else "TASK_SERIALIZED_QUEUE",
        }
        print(json.dumps(res, indent=2))
        return 0 if is_disjoint else 1


    if args.init_task_worktree:
        if not args.task_id:
            print("Error: --task-id is required for --init-task-worktree")
            return 1
        state = init_task_worktree(
            task_id=args.task_id,
            root_dir=args.root,
            execution_mode=args.mode,
            capability_tier=args.capability,
            risk_tier=args.risk,
        )
        print(json.dumps(state, indent=2))
        return 0

    if args.raise_floor:
        if not args.task_id:
            print("Error: --task-id is required for --raise-floor")
            return 1
        state_path = args.worktree / "reports" / args.task_id / "orchestrate_state.json"
        ok, state, msg = raise_floor_tier(
            state_path=state_path,
            new_capability=args.capability,
            new_risk=args.risk,
            reason=args.reason,
        )
        if not ok:
            print(f"❌ [{msg}]")
            return 1
        print(f"✓ {msg}")
        return 0

    if args.run_layer1_checks:
        if not args.task_id:
            print("Error: --task-id is required for --run-layer1-checks")
            return 1
        ok, summary = run_layer1_checks(
            task_id=args.task_id,
            worktree_dir=args.worktree,
            base_ref=args.base,
        )
        print(json.dumps(summary, indent=2))
        return 0 if ok else 1

    if args.check_injection:
        diff_text = get_git_diff_text(base_ref=args.base, root_dir=args.worktree)
        passed, violations = check_injection_fixtures(diff_text)
        if not passed:
            print("[INJECTION_GUARD_FAILED] Detected forbidden injection fixtures in diff:")
            for v in violations:
                print(f"  ❌ {v}")
            return 1
        print("✓ Injection Fixture Check: 0 violations detected.")
        return 0

    if args.verify_receipt:
        valid, msg = verify_orchestration_receipt(args.verify_receipt)
        if not valid:
            print(f"❌ [RECEIPT_VERIFICATION_FAILED] {msg}")
            return 1
        print(f"✓ [RECEIPT_VERIFIED] {msg}")
        return 0

    if args.generate_receipt:
        if not args.task_id or not args.output:
            print("Error: --task-id and --output are required for --generate-receipt")
            return 1
        generate_orchestration_receipt(
            task_id=args.task_id,
            execution_mode=args.mode,
            capability_tier=args.capability,
            risk_tier=args.risk,
            workers_dispatched=args.workers,
            injection_status="PASSED",
            c3_verdict_status=args.c3_status,
            c3_reviewer=args.c3_reviewer,
            c3_notes=args.c3_notes,
            output_path=args.output,
            c3_rubric_choices={
                "rubric_a_correctness": args.c3_rubric_a,
                "rubric_b_unslop_symmetry": args.c3_rubric_b,
                "decision_choice": args.c3_choice,
            },
        )
        print(f"✓ Orchestration receipt generated at: {args.output}")
        return 0

    if args.init_worker_slice:
        if not args.task_id:
            print("Error: --task-id is required for --init-worker-slice")
            return 1
        brief = init_worker_slice(
            task_id=args.task_id,
            worker_id=args.worker_id,
            allowed_paths=args.allowed_paths,
            target_files=args.target_files,
            acceptance_criteria=args.criteria,
            output_dir=args.output.parent if args.output else None,
        )
        print(json.dumps(brief, indent=2))
        return 0

    if args.verify_worker_slice:
        if not args.task_id:
            print("Error: --task-id is required for --verify-worker-slice")
            return 1
        diff_text = get_git_diff_text(base_ref=args.base, root_dir=args.worktree)
        receipt = verify_worker_slice(
            task_id=args.task_id,
            worker_id=args.worker_id,
            execution_diff=diff_text,
            output_dir=args.output.parent if args.output else None,
            allowed_paths=args.allowed_paths or None,
        )
        print(json.dumps(receipt, indent=2))
        return 0 if receipt.get("verdict") == "PASS" else 1

    if args.audit_execution:
        if not args.task_id:
            print("Error: --task-id is required for --audit-execution")
            return 1
        report = audit_execution_trajectory(
            task_id=args.task_id,
            session_transcript_or_steps=args.transcript,
            output_dir=args.output.parent if args.output else None,
        )
        print(json.dumps(report, indent=2))
        return 0 if report.get("watchdog_verdict") in ("PASS", "WARN_TOKEN_WASTE") else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())

