"""
tools/harness/reconcile_acceptance.py

Tier C: Acceptance Reconciliation Authority (GASD-P v2.3.1).
Task Completion Truth Layer: reconciles Task Contract Acceptance Criteria (AC Evidence Binding Schema)
against Authoritative Evidence Index receipts and candidate_tree_hash binding.
Enforces the Derived Done Invariant: Agent claims are never authoritative; DONE is strictly derived.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_HARNESS_SRC = _REPO_ROOT / "harness" / "src"
if str(_HARNESS_SRC) not in sys.path:
    sys.path.insert(0, str(_HARNESS_SRC))

from nautilus_harness_runtime.engine.evidence_provenance_validator import (
    EvidenceProvenanceValidator,
    EvidenceProvenanceValidationError,
)
from nautilus_harness_runtime.application.execution_runtime_resolver import (
    ExecutionRuntimeResolver,
    RuntimeBinding,
)
from nautilus_harness_runtime.errors import PolicyViolationError, ContractValidationError


class AcceptanceReconciliationError(RuntimeError):
    """Raised when acceptance reconciliation fails or detects invalid state."""
    pass


PURE_LIFECYCLE_RECEIPTS = {
    "prepare_receipt.json",
    "artifact_identity_manifest.json",
    "context_baseline.json",
    "agent_context_package.json",
    "authoritative_evidence_index.json",
    "acceptance_reconciliation_receipt.json",
}

PURE_LIFECYCLE_VERIFIERS = {
    "prepare",
    "prepare_receipt",
    "prepare_receipt.json",
    "artifact_identity",
    "artifact_identity_manifest",
    "artifact_identity_manifest.json",
    "context_baseline",
    "context_baseline.json",
    "agent_context_package",
    "agent_context_package.json",
}

AERR_PLATFORM_VERIFIERS = {
    "tests/test_aerr_runtime.py",
}



RECOGNIZED_PLATFORM_RECEIPTS = {
    "prepare_receipt.json",
    "traceability_receipt.json",
    "artifact_identity_manifest.json",
    "evidence_applicability_receipt.json",
    "binary_acceptance_receipt.json",
    "capability_boundary_receipt.json",
    "checklist_guard_receipt.json",
    "architecture_guard_receipt.json",
    "authoritative_evidence_index.json",
    "projection_sync_receipt.json",
    "runtime_binding.json",
    "context_baseline.json",
    "agent_context_package.json",
    # Code Atlas Observatory & Autonomous Orchestrator platform receipts
    "prepare_atlas_impact.json",
    "observed_impact_report.json",
    "orchestration_receipt.json",
    "watchdog_review_report.json",
    "learning_record.json",
    # AERR reliability plane platform receipts
    "aerr_ac17_receipt.json",
    "aerr_ac18_receipt.json",
    "aerr_ac19_receipt.json",
    "aerr_ac20_receipt.json",
    "aerr_ac21_receipt.json",
    "aerr_ac22_receipt.json",
    "aerr_ac23_receipt.json",
    "aerr_ac24_receipt.json",
}

RECOGNIZED_PLATFORM_VERIFIERS = {
    "prepare",
    "prepare_receipt",
    "prepare_receipt.json",
    "traceability",
    "traceability_receipt",
    "traceability_receipt.json",
    "artifact_identity",
    "artifact_identity_manifest",
    "artifact_identity_manifest.json",
    "evidence_applicability",
    "evidence_applicability_receipt",
    "evidence_applicability_receipt.json",
    "binary_acceptance",
    "binary_acceptance_receipt",
    "binary_acceptance_receipt.json",
    "capability_boundary",
    "capability_boundary_verifier",
    "capability_boundary_receipt",
    "capability_boundary_receipt.json",
    "checklist_guard",
    "checklist_guard_receipt",
    "checklist_guard_receipt.json",
    "architecture_guard",
    "architecture_guard_receipt",
    "architecture_guard_receipt.json",
    "projection_sync",
    "projection_sync_receipt",
    "projection_sync_receipt.json",
    "runtime_binding",
    "runtime_binding.json",
    "context_baseline",
    "context_baseline.json",
    "agent_context_package",
    "agent_context_package.json",
    # Canonical platform guard scripts and AERR runtime suite
    "scripts/checklist_guard.py",
    "scripts/architecture_guard.py",
    "tools/harness/capability_boundary_verifier.py",
    "tests/test_aerr_runtime.py",
}

CANONICAL_PLATFORM_VERIFIER_RECEIPTS: Dict[str, Set[str]] = {
    "checklist_guard": {"checklist_guard_receipt.json"},
    "checklist_guard_receipt": {"checklist_guard_receipt.json"},
    "checklist_guard_receipt.json": {"checklist_guard_receipt.json"},
    "scripts/checklist_guard.py": {"checklist_guard_receipt.json"},
    "architecture_guard": {"architecture_guard_receipt.json"},
    "architecture_guard_receipt": {"architecture_guard_receipt.json"},
    "architecture_guard_receipt.json": {"architecture_guard_receipt.json"},
    "scripts/architecture_guard.py": {"architecture_guard_receipt.json"},
    "capability_boundary": {"capability_boundary_receipt.json"},
    "capability_boundary_verifier": {"capability_boundary_receipt.json"},
    "capability_boundary_receipt": {"capability_boundary_receipt.json"},
    "capability_boundary_receipt.json": {"capability_boundary_receipt.json"},
    "tools/harness/capability_boundary_verifier.py": {"capability_boundary_receipt.json"},
    "prepare": {"prepare_receipt.json"},
    "prepare_receipt": {"prepare_receipt.json"},
    "prepare_receipt.json": {"prepare_receipt.json"},
    "artifact_identity": {"artifact_identity_manifest.json"},
    "artifact_identity_manifest": {"artifact_identity_manifest.json"},
    "artifact_identity_manifest.json": {"artifact_identity_manifest.json"},
    "context_baseline": {"context_baseline.json"},
    "context_baseline.json": {"context_baseline.json"},
    "agent_context_package": {"agent_context_package.json"},
    "agent_context_package.json": {"agent_context_package.json"},
    "traceability": {"traceability_receipt.json"},
    "traceability_receipt": {"traceability_receipt.json"},
    "traceability_receipt.json": {"traceability_receipt.json"},
    "evidence_applicability": {"evidence_applicability_receipt.json"},
    "evidence_applicability_receipt": {"evidence_applicability_receipt.json"},
    "evidence_applicability_receipt.json": {"evidence_applicability_receipt.json"},
    "binary_acceptance": {"binary_acceptance_receipt.json"},
    "binary_acceptance_receipt": {"binary_acceptance_receipt.json"},
    "binary_acceptance_receipt.json": {"binary_acceptance_receipt.json"},
    "projection_sync": {"projection_sync_receipt.json"},
    "projection_sync_receipt": {"projection_sync_receipt.json"},
    "projection_sync_receipt.json": {"projection_sync_receipt.json"},
    "runtime_binding": {"runtime_binding.json"},
    "runtime_binding.json": {"runtime_binding.json"},
    "tests/test_aerr_runtime.py": {f"aerr_ac{i}_receipt.json" for i in range(17, 25)},
}


class AcceptanceReconciler:
    """
    Tier C Reconciliation Authority.
    Validates that every required Acceptance Criterion (AC-01..AC-N) in the Task Contract
    is backed by an authentic, fresh, and cryptographically verified receipt.
    """

    def __init__(
        self,
        run_dir: Path,
        contract_path: Optional[Path] = None,
        candidate_tree_hash: Optional[str] = None,
        secret_key: Optional[str] = None,
        manifest_path: Optional[Path] = None,
    ):
        self.run_dir = Path(run_dir)
        self.contract_path = Path(contract_path) if contract_path else None
        self.candidate_tree_hash = candidate_tree_hash
        # Retained for API compatibility only; caller-supplied keys never establish trust.
        self.manifest_path = Path(manifest_path) if manifest_path else None
        self.authority_secret = os.environ.get("HARNESS_AUTHORITY_SECRET")
        self.validator = EvidenceProvenanceValidator(run_dir=self.run_dir, secret_key=self.authority_secret)
        self.resolved_manifest_path: Optional[Path] = None
        self.resolved_contract_path: Optional[Path] = None

    @staticmethod
    def get_git_tree_hash(git_ref: str = "HEAD") -> Optional[str]:
        """Query actual Git tree object hash (Lock C4: git rev-parse <ref>^{tree})."""
        try:
            res = subprocess.run(
                ["git", "rev-parse", f"{git_ref}^{{tree}}"],
                capture_output=True,
                text=True,
                check=True,
            )
            return res.stdout.strip()
        except Exception:
            return None

    @staticmethod
    def compute_seal_signature(task_id: str, run_id: str, index_sha256: str, secret_key: str) -> str:
        """Compute authoritative HMAC-SHA256 signature binding task_id, run_id, and sealed index."""
        msg = f"{task_id}:{run_id}:{index_sha256}".encode("utf-8")
        return hmac.new(secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()

    def load_contract(self, task_id: str) -> Dict[str, Any]:
        """Resolve and load task_contract.json."""
        candidates = []
        if self.contract_path and self.contract_path.exists():
            candidates.append(self.contract_path)

        candidates.extend([
            self.run_dir / "task_contract.json",
            Path(f"docs/Tasks/{task_id}/task_contract.json"),
            Path(f"phase_packages/{task_id}/v1.0.0/task_contract.json"),
        ])

        for c in candidates:
            if c.exists():
                try:
                    data = json.loads(c.read_text(encoding="utf-8"))
                    self.resolved_contract_path = c
                    return data
                except Exception as err:
                    raise AcceptanceReconciliationError(f"MALFORMED_TASK_CONTRACT: {c}: {err}") from err

        raise AcceptanceReconciliationError(f"TASK_CONTRACT_NOT_FOUND: Could not resolve task contract for {task_id}")

    def load_manifest(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Resolve and load command_manifest.yaml if present."""
        import yaml

        candidates = []
        if self.manifest_path is not None:
            if not self.manifest_path.exists():
                raise AcceptanceReconciliationError(
                    f"MANIFEST_NOT_FOUND: Specified manifest does not exist: {self.manifest_path}"
                )
            candidates.append(self.manifest_path)
        else:
            if self.contract_path:
                parent = self.contract_path.parent
                stem = self.contract_path.stem
                clean_stem = stem.replace("_TASK_CONTRACT", "").replace("_task_contract", "")
                candidates.extend([
                    parent / "command_manifest.yaml",
                    parent / "command_manifest.yml",
                    parent / f"{clean_stem}_command_manifest.yaml",
                    parent / f"{clean_stem}_command_manifest.yml",
                ])

            candidates.extend([
                self.run_dir / "command_manifest.yaml",
                self.run_dir / "command_manifest.yml",
                Path(f"docs/Tasks/{task_id}/command_manifest.yaml"),
                Path(f"docs/Tasks/{task_id}/command_manifest.yml"),
                Path(f"docs/governance/task_contracts/{task_id}_command_manifest.yaml"),
                Path(f"docs/governance/task_contracts/{task_id}_command_manifest.yml"),
                Path(f"docs/governance/task_contracts/TASK-{task_id.upper()}_command_manifest.yaml"),
                Path(f"phase_packages/{task_id}/v1.0.0/command_manifest.yaml"),
            ])

        for c in candidates:
            if c.exists():
                try:
                    data = yaml.safe_load(c.read_text(encoding="utf-8"))
                except Exception as err:
                    raise AcceptanceReconciliationError(f"MALFORMED_COMMAND_MANIFEST: {c}: {err}") from err

                if not isinstance(data, dict):
                    raise AcceptanceReconciliationError(
                        f"INVALID_MANIFEST_STRUCTURE: {c} must be a YAML mapping (dict), got {type(data).__name__}."
                    )
                if "commands" not in data or not isinstance(data["commands"], dict):
                    raise AcceptanceReconciliationError(
                        f"INVALID_MANIFEST_STRUCTURE: {c} is missing a valid 'commands' dictionary."
                    )
                manifest_task = data.get("task_id") or data.get("task")
                if manifest_task:
                    if str(manifest_task).strip() != task_id:
                        raise AcceptanceReconciliationError(
                            f"MANIFEST_TASK_MISMATCH: Manifest {c} explicitly specifies task '{manifest_task}', "
                            f"which does not match target task '{task_id}'."
                        )
                else:
                    # R7.3: Manifest lacks task_id/task declaration; must verify independent provenance
                    c_resolved = c.resolve() if hasattr(c, "resolve") else c
                    c_parent = c_resolved.parent

                    repo_gov_dir = (_REPO_ROOT / "docs" / "governance" / "task_contracts").resolve()

                    # Only the active worktree's canonical governance directory is trusted.
                    # Never infer repository identity from run_dir or process CWD: both can
                    # point at caller-selected paths or another worktree.
                    is_in_gov_dir = c_parent == repo_gov_dir

                    is_canonical_governance = is_in_gov_dir and (
                        c.name == f"{task_id}_command_manifest.yaml"
                        or c.name == f"{task_id}_command_manifest.yml"
                        or c.name == f"TASK-{task_id.upper()}_command_manifest.yaml"
                    )

                    canonical_task_dirs = {
                        (_REPO_ROOT / "reports" / task_id).resolve(),
                        (_REPO_ROOT / "docs" / "Tasks" / task_id).resolve(),
                        (_REPO_ROOT / "phase_packages" / task_id / "v1.0.0").resolve(),
                    }
                    is_in_canonical_dir = c_parent in canonical_task_dirs

                    has_prepare_receipt_match = False
                    prep_receipt_path = self.run_dir / "prepare_receipt.json"
                    if prep_receipt_path.exists():
                        try:
                            p_data = json.loads(prep_receipt_path.read_text(encoding="utf-8"))
                            p_hash = p_data.get("command_manifest_sha256") or p_data.get("manifest_sha256")
                            if p_hash and hashlib.sha256(c.read_bytes()).hexdigest() == p_hash:
                                has_prepare_receipt_match = True
                        except Exception:
                            pass

                    if not (is_canonical_governance or is_in_canonical_dir or has_prepare_receipt_match):
                        raise AcceptanceReconciliationError(
                            f"MANIFEST_TASK_IDENTITY_UNVERIFIED: Manifest {c} does not declare task_id and has no independent proof of binding to target task '{task_id}'."
                        )
                self.resolved_manifest_path = c
                return data
        return None

    def compute_quality_score(self, task_id: str, run_dir: Optional[Path] = None) -> Dict[str, Any]:
        """
        Evaluate 5-component automated Quality Score (20/20/25/20/15%):
        1. Preflight Bidirectional Impact (20%): prepare_atlas_impact.json
        2. Observed Blast Radius (20%): observed_impact_report.json
        3. Autonomous Guard & C3 Arbiter (25%): orchestration_receipt.json
        4. Trajectory Watchdog & Anti-Loop (20%): watchdog_review_report.json
        5. Trace & Learning Loop (15%): learning_record.json
        Returns structured dict with individual component scores, total_score (0-100), and rating tier.
        """
        base_dir = Path(run_dir) if run_dir else self.run_dir
        rep_dir = _REPO_ROOT / "reports" / task_id

        def _read_json(fname: str) -> Optional[Dict[str, Any]]:
            for d in (base_dir, rep_dir, base_dir / "reports" / task_id):
                cand = d / fname
                if cand.is_file():
                    try:
                        return json.loads(cand.read_text(encoding="utf-8"))
                    except Exception:
                        pass
            return None

        # 1. Preflight Impact (20%)
        c1_score = 0
        c1_data = _read_json("prepare_atlas_impact.json")
        if c1_data:
            if c1_data.get("target") or c1_data.get("task_id"):
                c1_score += 10
            freshness = c1_data.get("index_freshness", {})
            if freshness.get("is_fresh") or c1_data.get("inspection"):
                c1_score += 10

        # 2. Observed Blast Radius (20%)
        c2_score = 0
        c2_data = _read_json("observed_impact_report.json")
        if c2_data:
            if c2_data.get("target") or c2_data.get("ast_diff_observed") is not None:
                c2_score += 10
            if c2_data.get("unauthorized_mutations") == [] or c2_data.get("status") == "PASS":
                c2_score += 10
        elif c1_data and (c1_data.get("inspection", {}).get("2_who_calls_it")):
            c2_score = 15

        # 3. Autonomous Guard & C3 Arbiter (25%)
        c3_score = 0
        c3_data = _read_json("orchestration_receipt.json")
        if c3_data:
            if c3_data.get("injection_fixture_status") == "PASSED":
                c3_score += 10
            arb = c3_data.get("c3_arbiter_verdict", {})
            if arb.get("status") == "APPROVED":
                c3_score += 10
            if c3_data.get("assigned_tier"):
                c3_score += 5

        # 4. Trajectory Watchdog & Anti-Loop (20%)
        c4_score = 0
        c4_data = _read_json("watchdog_review_report.json")
        if c4_data:
            verdict = c4_data.get("watchdog_verdict")
            if verdict in ("PASS", "WARN_TOKEN_WASTE"):
                c4_score += 10
            dims = c4_data.get("dimensions", {})
            if dims.get("loop_and_bug_detection", False) and dims.get("trajectory_compliance", False):
                c4_score += 10

        # 5. Trace & Learning Loop (15%)
        c5_score = 0
        c5_data = _read_json("learning_record.json")
        if c5_data:
            if c5_data.get("decisions") or c5_data.get("lessons") or c5_data.get("friction_tags"):
                c5_score += 10
            if c5_data.get("sync_status") in ("COMPLETED", "SYNCED", "PASSED"):
                c5_score += 5
        else:
            trace_candidates = [
                _REPO_ROOT / "docs" / "Traces" / f"{task_id}.md",
                _REPO_ROOT / "docs" / "Traces" / f"TRACE-{task_id.upper()}.md",
            ]
            for tc in trace_candidates:
                if tc.is_file():
                    t_text = tc.read_text(encoding="utf-8", errors="ignore")
                    if "## Decisions" in t_text and "## Friction tags" in t_text:
                        c5_score = 10
                        break

        total_score = c1_score + c2_score + c3_score + c4_score + c5_score

        if total_score >= 85:
            rating = "A_EXEMPLARY"
        elif total_score >= 70:
            rating = "B_SATISFACTORY"
        else:
            rating = "C_NEEDS_IMPROVEMENT"

        return {
            "task_id": task_id,
            "quality_score": total_score,
            "rating": rating,
            "breakdown": {
                "1_preflight_bidirectional_impact": {"score": c1_score, "max": 20},
                "2_observed_blast_radius": {"score": c2_score, "max": 20},
                "3_autonomous_guard_and_c3_arbiter": {"score": c3_score, "max": 25},
                "4_trajectory_watchdog": {"score": c4_score, "max": 20},
                "5_trace_and_learning_loop": {"score": c5_score, "max": 15},
            },
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }

    def reconcile(
        self,
        task_id: str,
        run_id: str,
        expected_contract_sha: Optional[str] = None,
        expected_manifest_sha: Optional[str] = None,
        expected_candidate_sha: Optional[str] = None,
        expected_sealed_index_sha256: Optional[str] = None,
        seal_signature: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Execute 6-Step Acceptance Reconciliation Algorithm:
        1. Validate Cryptographic Provenance via EvidenceProvenanceValidator.
        2. Resolve and Match candidate_tree_hash (Lock C4).
        3. Load Task Contract and extract AC Evidence Binding Schema (Lock C3).
        4. Match each AC against index receipts and verify exit_code/verdict.
        5. Check evidence freshness against Git HEAD commit and tree.
        6. Compute effective_status: VERIFIED vs CLAIMED_DONE_BUT_UNVERIFIED vs STALE.
        """
        if not self.run_dir.exists():
            raise AcceptanceReconciliationError(f"RUN_DIR_NOT_FOUND: '{self.run_dir}' does not exist")

        # Step 1 & 2: Provenance & Tree Hash Verification
        resolved_tree_hash = self.candidate_tree_hash or self.get_git_tree_hash("HEAD")

        authoritative_index_path = self.run_dir / "authoritative_evidence_index.json"
        if not authoritative_index_path.exists():
            return {
                "receipt_type": "ACCEPTANCE_RECONCILIATION",
                "task_id": task_id,
                "run_id": run_id,
                "effective_status": "CLAIMED_DONE_BUT_UNVERIFIED",
                "is_done_eligible": False,
                "reason": "Missing authoritative_evidence_index.json in run directory",
                "candidate_tree_hash": resolved_tree_hash,
                "verified_count": 0,
                "total_count": 0,
                "missing_acs": ["ALL"],
                "failed_acs": [],
                "stale_acs": [],
                "ac_results": {},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

        try:
            auth_index_raw = json.loads(authoritative_index_path.read_text(encoding="utf-8"))
            if isinstance(auth_index_raw, dict) and "entries" in auth_index_raw:
                auth_index = {entry["name"]: entry.get("sha256", "") for entry in auth_index_raw["entries"]}
            elif isinstance(auth_index_raw, dict):
                auth_index = auth_index_raw
            else:
                auth_index = {}
        except Exception as err:
            raise AcceptanceReconciliationError(f"MALFORMED_AUTHORITATIVE_INDEX: {err}") from err

        # Resolve authoritative index seal source (G3: Do not conceal unsealed offline index)
        sealed_index_sha = expected_sealed_index_sha256
        seal_source = None

        ledger_seal = None
        try:
            from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
            import psycopg2
            runtime_dsn = resolve_harness_runtime_dsn()
            conn = psycopg2.connect(runtime_dsn, connect_timeout=2, options="-c statement_timeout=5000")
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT file_sha256 FROM harness.canonical_ledger
                    WHERE task_id = %s AND run_id = %s AND event_type = 'AUTHORITATIVE_EVIDENCE_INDEX_SEAL'
                    ORDER BY ledger_seq DESC LIMIT 1;
                    """,
                    (task_id, run_id),
                )
                row = cur.fetchone()
                if row and row[0]:
                    ledger_seal = row[0]
            conn.close()
        except Exception:
            pass

        if ledger_seal:
            if sealed_index_sha and sealed_index_sha != ledger_seal:
                raise AcceptanceReconciliationError(
                    f"INDEX_SEAL_MISMATCH: Caller provided index seal '{sealed_index_sha}' "
                    f"does not match canonical ledger seal '{ledger_seal}'"
                )
            disk_index_sha = hashlib.sha256(authoritative_index_path.read_bytes()).hexdigest()
            if disk_index_sha != ledger_seal:
                raise AcceptanceReconciliationError(
                    f"INDEX_SEAL_MISMATCH: On-disk authoritative evidence index SHA-256 '{disk_index_sha}' "
                    f"does not match canonical ledger seal '{ledger_seal}'"
                )
            sealed_index_sha = ledger_seal
            seal_source = "CANONICAL_LEDGER_SEAL"
        elif sealed_index_sha:
            authority_key = self.authority_secret
            if authority_key and seal_signature:
                expected_sig = self.compute_seal_signature(task_id, run_id, sealed_index_sha, authority_key)
                if hmac.compare_digest(seal_signature, expected_sig):
                    seal_source = "AUTHENTICATED_CALLER_SEAL"
                else:
                    raise AcceptanceReconciliationError(
                        f"INVALID_SEAL_SIGNATURE: Cryptographic HMAC signature verification failed for index seal '{sealed_index_sha}'"
                    )
            else:
                seal_source = "UNTRUSTED_CALLER_SEAL"
        else:
            sealed_index_sha = self.validator.compute_index_digest(auth_index)
            seal_source = "OFFLINE_LOCAL_SELF_COMPUTED_UNVERIFIED"

        # Step 1: Run canonical provenance validation
        try:
            provenance_summary = self.validator.validate_provenance(
                task_id=task_id,
                run_id=run_id,
                expected_contract_sha=expected_contract_sha,
                expected_manifest_sha=expected_manifest_sha,
                expected_candidate_sha=expected_candidate_sha,
                expected_candidate_tree_hash=resolved_tree_hash,
                authoritative_index=auth_index,
                expected_sealed_index_sha256=sealed_index_sha,
            )
        except EvidenceProvenanceValidationError as err:
            err_msg = str(err)
            is_stale = "mismatch" in err_msg.lower() and ("tree hash" in err_msg.lower() or "commit" in err_msg.lower())
            return {
                "receipt_type": "ACCEPTANCE_RECONCILIATION",
                "task_id": task_id,
                "run_id": run_id,
                "effective_status": "STALE" if is_stale else "CLAIMED_DONE_BUT_UNVERIFIED",
                "is_done_eligible": False,
                "reason": f"PROVENANCE_VALIDATION_FAILED: {err}",
                "candidate_tree_hash": resolved_tree_hash,
                "verified_count": 0,
                "total_count": 0,
                "missing_acs": ["PROVENANCE_ERROR"] if not is_stale else [],
                "failed_acs": [],
                "stale_acs": ["PROVENANCE_STALE"] if is_stale else [],
                "ac_results": {},
                "index_seal_source": seal_source,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

        # Step 3: Load Task Contract, Command Manifest & Evidence Binding (Lock C3)
        contract = self.load_contract(task_id)
        raw_ac = contract.get("acceptance_criteria")
        raw_cmd_ids = contract.get("verification_command_ids")

        # Load prepare_receipt.json if present for provenance cross-referencing and platform release verification
        prep_receipt_path = self.run_dir / "prepare_receipt.json"
        prep_receipt_data: Optional[Dict[str, Any]] = None
        if prep_receipt_path.exists():
            try:
                prep_receipt_data = json.loads(prep_receipt_path.read_text(encoding="utf-8"))
            except Exception as err:
                raise AcceptanceReconciliationError(
                    f"MALFORMED_PREPARE_RECEIPT: Could not parse '{prep_receipt_path}': {err}"
                ) from err

        # Validate runtime_binding.json against real schema and integrity requirements
        runtime_binding_path = self.run_dir / "runtime_binding.json"
        disk_binding_data: Optional[Dict[str, Any]] = None
        has_verified_runtime_binding = False
        if runtime_binding_path.exists():
            rb_content = runtime_binding_path.read_text(encoding="utf-8").strip()
            if not rb_content:
                raise AcceptanceReconciliationError(
                    f"EMPTY_RUNTIME_BINDING: '{runtime_binding_path}' is empty."
                )
            try:
                disk_binding_data = json.loads(rb_content)
            except Exception as err:
                raise AcceptanceReconciliationError(
                    f"MALFORMED_RUNTIME_BINDING: '{runtime_binding_path}' is not valid JSON: {err}"
                ) from err

            if not isinstance(disk_binding_data, dict):
                raise AcceptanceReconciliationError(
                    f"INVALID_RUNTIME_BINDING: '{runtime_binding_path}' must be a JSON object, got {type(disk_binding_data).__name__}."
                )

            allowed_kinds = {"INTERNAL", "PYTHON", "NATIVE", "SHELL", "CONTAINER_DB"}
            kind = disk_binding_data.get("kind")
            if not kind or kind not in allowed_kinds:
                raise AcceptanceReconciliationError(
                    f"INVALID_RUNTIME_BINDING: '{runtime_binding_path}' kind '{kind}' is invalid. Allowed: {sorted(allowed_kinds)}."
                )

            details = disk_binding_data.get("details")
            if details is not None and not isinstance(details, dict):
                raise AcceptanceReconciliationError(
                    f"INVALID_RUNTIME_BINDING: '{runtime_binding_path}' details must be a dict, got {type(details).__name__}."
                )

            if kind in ("PYTHON", "NATIVE"):
                exe_path = disk_binding_data.get("executable_path")
                exe_sha = disk_binding_data.get("executable_sha256")
                if not exe_path or not isinstance(exe_path, str) or not exe_path.strip():
                    raise AcceptanceReconciliationError(
                        f"INVALID_RUNTIME_BINDING: '{runtime_binding_path}' kind '{kind}' requires a non-empty executable_path."
                    )
                if not exe_sha or not isinstance(exe_sha, str) or len(exe_sha) != 64 or not all(c in "0123456789abcdefABCDEF" for c in exe_sha):
                    raise AcceptanceReconciliationError(
                        f"INVALID_RUNTIME_BINDING: '{runtime_binding_path}' kind '{kind}' requires a 64-hex executable_sha256 string, got {exe_sha!r}."
                    )

            has_verified_runtime_binding = True

        # Determine whether this contract requires verification commands / manifest (R1, R6, R8.1, R8.2)
        requires_commands = bool(raw_cmd_ids)
        if not requires_commands and raw_ac:
            if isinstance(raw_ac, dict):
                for ac_id, binding in raw_ac.items():
                    if isinstance(binding, dict):
                        if binding.get("command_id"):
                            requires_commands = True
                            break
                        v = binding.get("verifier")
                        r = binding.get("receipt_id")
                        is_platform_managed = (
                            ((v in PURE_LIFECYCLE_VERIFIERS or not v) and (r in PURE_LIFECYCLE_RECEIPTS))
                            or (v in AERR_PLATFORM_VERIFIERS)
                        )
                        if not is_platform_managed:
                            requires_commands = True
                            break
            elif isinstance(raw_ac, list):
                for item in raw_ac:
                    if isinstance(item, dict):
                        if item.get("command_id"):
                            requires_commands = True
                            break
                        v = item.get("verifier")
                        r = item.get("receipt_id")
                        if not r and item.get("evidence_requirements"):
                            reqs = item.get("evidence_requirements")
                            if isinstance(reqs, list) and reqs and isinstance(reqs[0], str) and reqs[0].endswith(".json"):
                                r = reqs[0]
                        is_platform_managed = (
                            ((v in PURE_LIFECYCLE_VERIFIERS or not v) and (r in PURE_LIFECYCLE_RECEIPTS))
                            or (v in AERR_PLATFORM_VERIFIERS)
                        )
                        if not is_platform_managed:
                            requires_commands = True
                            break

        if requires_commands and disk_binding_data is not None and disk_binding_data.get("kind") == "INTERNAL":
            raise AcceptanceReconciliationError(
                f"INVALID_RUNTIME_BINDING: Task '{task_id}' requires workload verification commands, "
                f"but runtime_binding.json declares kind='INTERNAL' without commands."
            )

        manifest_data = self.load_manifest(task_id)

        # R1, R6, R8.1, R8.2: If contract requires verification commands, manifest is mandatory!
        if requires_commands:
            if manifest_data is None:
                raise AcceptanceReconciliationError(
                    f"MANIFEST_NOT_FOUND: Contract for task '{task_id}' requires verification commands or verifiers, "
                    f"but command_manifest.yaml could not be resolved."
                )

        manifest_commands = manifest_data.get("commands", {}) if isinstance(manifest_data, dict) else {}

        # R2 & R6: If contract requires verification commands, 'commands' mapping in manifest cannot be empty!
        if requires_commands and not manifest_commands:
            raise AcceptanceReconciliationError(
                f"INVALID_MANIFEST_STRUCTURE: command_manifest.yaml has empty 'commands' section, "
                f"but task '{task_id}' requires verification commands."
            )

        if requires_commands and not has_verified_runtime_binding:
            raise AcceptanceReconciliationError(
                f"RUNTIME_BINDING_MISSING: Task '{task_id}' requires workload verification commands, "
                f"but 'runtime_binding.json' was not found in run directory '{self.run_dir}' or could not be verified. "
                f"A verified runtime binding snapshot from prepare is mandatory."
            )

        # Cross-reference command_manifest.yaml against prepare_receipt.json (Lock C2)
        if prep_receipt_data and isinstance(prep_receipt_data, dict):
            prep_manifest_sha = prep_receipt_data.get("command_manifest_sha256") or prep_receipt_data.get("manifest_sha256")
            if prep_manifest_sha and self.resolved_manifest_path and self.resolved_manifest_path.exists():
                actual_manifest_sha = hashlib.sha256(self.resolved_manifest_path.read_bytes()).hexdigest()
                if actual_manifest_sha != prep_manifest_sha:
                    raise AcceptanceReconciliationError(
                        f"MANIFEST_HASH_MISMATCH: command_manifest.yaml SHA-256 ({actual_manifest_sha}) "
                        f"does not match prepare_receipt.json sealed hash ({prep_manifest_sha})."
                    )
                if expected_manifest_sha is None:
                    expected_manifest_sha = prep_manifest_sha

            prep_contract_sha = prep_receipt_data.get("task_contract_sha256") or prep_receipt_data.get("contract_sha256")
            if prep_contract_sha and expected_contract_sha is None:
                expected_contract_sha = prep_contract_sha

        # Validate verification_command_ids if present
        if raw_cmd_ids is not None:
            if not isinstance(raw_cmd_ids, list):
                raise AcceptanceReconciliationError(
                    f"INVALID_CONTRACT_STRUCTURE: 'verification_command_ids' must be a list, "
                    f"got {type(raw_cmd_ids).__name__}."
                )
            for cid in raw_cmd_ids:
                if not isinstance(cid, str) or not cid.strip():
                    raise AcceptanceReconciliationError(
                        f"INVALID_CONTRACT_STRUCTURE: Every item in 'verification_command_ids' must be a non-empty string, got {cid!r}."
                    )
            if len(raw_cmd_ids) != len(set(raw_cmd_ids)):
                raise AcceptanceReconciliationError(
                    f"INVALID_CONTRACT_STRUCTURE: Duplicate command IDs in 'verification_command_ids': {raw_cmd_ids}."
                )
            if manifest_commands:
                for cid in raw_cmd_ids:
                    if cid not in manifest_commands:
                        raise AcceptanceReconciliationError(
                            f"UNBOUND_COMMAND: Verification command '{cid}' is not declared in command_manifest.yaml."
                        )

        referenced_commands_in_ac: Set[str] = set()
        ac_binding_schema: Dict[str, Any] = {}

        if raw_ac is not None:
            if isinstance(raw_ac, dict):
                # Case 1: Legacy issue-119 style dictionary mapping
                for ac_id, binding in raw_ac.items():
                    if not isinstance(binding, dict):
                        raise AcceptanceReconciliationError(
                            f"INVALID_CONTRACT_STRUCTURE: AC binding for '{ac_id}' must be a dictionary, "
                            f"got {type(binding).__name__}."
                        )
                    cmd_id = binding.get("command_id")
                    verifier = binding.get("verifier")
                    receipt_id = binding.get("receipt_id")

                    if cmd_id:
                        referenced_commands_in_ac.add(cmd_id)
                        if manifest_commands and cmd_id not in manifest_commands:
                            raise AcceptanceReconciliationError(
                                f"UNBOUND_COMMAND: Legacy AC '{ac_id}' references command '{cmd_id}' not declared in command_manifest.yaml."
                            )

                    # R3 & R7.2: If verifier is specified, verify it can be mapped to a manifest command
                    if manifest_commands and verifier:
                        is_manifest_cmd = verifier in manifest_commands
                        has_matching_command = False
                        if is_manifest_cmd:
                            referenced_commands_in_ac.add(verifier)
                        else:
                            for m_name, m_cfg in manifest_commands.items():
                                if isinstance(m_cfg, dict):
                                    m_args = m_cfg.get("args", [])
                                    m_module = m_cfg.get("module", "")
                                    m_script = m_cfg.get("script", "")
                                    m_cmd = m_cfg.get("command", "")
                                    if (
                                        verifier == m_module
                                        or verifier == m_script
                                        or verifier == m_cmd
                                        or verifier in m_args
                                        or any(verifier in str(a) for a in m_args)
                                    ):
                                        has_matching_command = True
                                        referenced_commands_in_ac.add(m_name)
                                        break
                        is_canonical_platform_pair = (
                            verifier in CANONICAL_PLATFORM_VERIFIER_RECEIPTS
                            and receipt_id in CANONICAL_PLATFORM_VERIFIER_RECEIPTS[verifier]
                        )
                        if not is_manifest_cmd and not has_matching_command and not is_canonical_platform_pair:
                            raise AcceptanceReconciliationError(
                                f"UNBOUND_COMMAND: Legacy AC '{ac_id}' specifies verifier '{verifier}' with receipt '{receipt_id}' which cannot be mapped to any command in command_manifest.yaml or recognized canonical platform pair."
                            )

                    # R4: If manifest is present and receipt is specified, verify it binds to a command or recognized platform receipt
                    if manifest_commands and receipt_id:
                        maps_to_command = any(
                            receipt_id == f"{c}_receipt.json"
                            or (isinstance(cfg, dict) and cfg.get("receipt_id") == receipt_id)
                            for c, cfg in manifest_commands.items()
                        )
                        if not maps_to_command and receipt_id not in RECOGNIZED_PLATFORM_RECEIPTS:
                            raise AcceptanceReconciliationError(
                                f"UNBOUND_EVIDENCE: Legacy AC '{ac_id}' declares receipt '{receipt_id}' with no corresponding command in command_manifest.yaml."
                            )

                ac_binding_schema = raw_ac

            elif isinstance(raw_ac, list):
                # Case 2: Canonical schema format (array of objects per task_contract.schema.json)
                ac_binding_schema = {}
                for item in raw_ac:
                    if not isinstance(item, dict):
                        raise AcceptanceReconciliationError(
                            f"INVALID_CONTRACT_STRUCTURE: Items in 'acceptance_criteria' array must be objects, got {type(item).__name__}."
                        )
                    ac_id = item.get("id")
                    if not ac_id or not isinstance(ac_id, str):
                        raise AcceptanceReconciliationError(
                            f"INVALID_CONTRACT_STRUCTURE: AC object missing valid 'id' string: {item}."
                        )
                    if ac_id in ac_binding_schema:
                        raise AcceptanceReconciliationError(
                            f"INVALID_CONTRACT_STRUCTURE: Duplicate AC id '{ac_id}' in acceptance_criteria."
                        )

                    receipt_id = item.get("receipt_id")
                    if not receipt_id and item.get("evidence_requirements"):
                        reqs = item.get("evidence_requirements")
                        if isinstance(reqs, list) and reqs and isinstance(reqs[0], str) and reqs[0].endswith(".json"):
                            receipt_id = reqs[0]
                    if not receipt_id and item.get("command_id"):
                        receipt_id = f"{item['command_id']}_receipt.json"

                    cmd_id = item.get("command_id")
                    if cmd_id:
                        referenced_commands_in_ac.add(cmd_id)
                        if manifest_commands and cmd_id not in manifest_commands:
                            raise AcceptanceReconciliationError(
                                f"UNBOUND_COMMAND: Array AC '{ac_id}' references command '{cmd_id}' not declared in command_manifest.yaml."
                            )

                    # R3 & R7.2: If verifier is specified in array AC, verify it can be mapped to a manifest command
                    verifier = item.get("verifier")
                    if manifest_commands and verifier:
                        is_manifest_cmd = verifier in manifest_commands
                        has_matching_command = False
                        if is_manifest_cmd:
                            referenced_commands_in_ac.add(verifier)
                        else:
                            for m_name, m_cfg in manifest_commands.items():
                                if isinstance(m_cfg, dict):
                                    m_args = m_cfg.get("args", [])
                                    m_module = m_cfg.get("module", "")
                                    m_script = m_cfg.get("script", "")
                                    m_cmd = m_cfg.get("command", "")
                                    if (
                                        verifier == m_module
                                        or verifier == m_script
                                        or verifier == m_cmd
                                        or verifier in m_args
                                        or any(verifier in str(a) for a in m_args)
                                    ):
                                        has_matching_command = True
                                        referenced_commands_in_ac.add(m_name)
                                        break
                        is_canonical_platform_pair = (
                            verifier in CANONICAL_PLATFORM_VERIFIER_RECEIPTS
                            and receipt_id in CANONICAL_PLATFORM_VERIFIER_RECEIPTS[verifier]
                        )
                        if not is_manifest_cmd and not has_matching_command and not is_canonical_platform_pair:
                            raise AcceptanceReconciliationError(
                                f"UNBOUND_COMMAND: Array AC '{ac_id}' specifies verifier '{verifier}' with receipt '{receipt_id}' which cannot be mapped to any command in command_manifest.yaml or recognized canonical platform pair."
                            )

                    # R4: If manifest is present and receipt is specified, verify it binds to a command or recognized platform receipt
                    if manifest_commands and receipt_id:
                        maps_to_command = any(
                            receipt_id == f"{c}_receipt.json"
                            or (isinstance(cfg, dict) and cfg.get("receipt_id") == receipt_id)
                            for c, cfg in manifest_commands.items()
                        )
                        if not maps_to_command and receipt_id not in RECOGNIZED_PLATFORM_RECEIPTS:
                            raise AcceptanceReconciliationError(
                                f"UNBOUND_EVIDENCE: AC '{ac_id}' declares receipt '{receipt_id}' with no corresponding command in command_manifest.yaml."
                            )

                    expected_exit = item.get("expected_exit_code", 0)
                    expected_verdict = item.get("expected_verdict", "PASS")
                    required = (item.get("priority", "mandatory").lower() == "mandatory") if "priority" in item else item.get("required", True)

                    ac_binding_schema[ac_id] = {
                        "verifier": item.get("verifier") or item.get("command_id") or ac_id,
                        "receipt_id": receipt_id,
                        "expected_exit_code": expected_exit,
                        "expected_verdict": expected_verdict,
                        "required": required,
                        "title": item.get("title", ""),
                    }
            else:
                raise AcceptanceReconciliationError(
                    f"INVALID_CONTRACT_STRUCTURE: 'acceptance_criteria' must be a list or dict, got {type(raw_ac).__name__}."
                )

        elif raw_cmd_ids:
            # Case 3: Canonical P1-A format (No acceptance_criteria, only verification_command_ids)
            # Decision B: Preserve native command IDs, DO NOT generate fake "AC-CMD-*" keys!
            ac_binding_schema = {
                cmd_id: {
                    "verifier": cmd_id,
                    "required_evidence_type": "COMMAND_EXECUTION",
                    "receipt_id": f"{cmd_id}_receipt.json",
                    "expected_exit_code": 0,
                    "expected_verdict": "PASS",
                    "required": True,
                }
                for cmd_id in raw_cmd_ids
            }
        else:
            ac_binding_schema = {}

        # R5: Verify consistency between acceptance_criteria and verification_command_ids
        if raw_cmd_ids and referenced_commands_in_ac:
            missing_in_cmds = referenced_commands_in_ac - set(raw_cmd_ids)
            if missing_in_cmds:
                raise AcceptanceReconciliationError(
                    f"CONTRACT_AC_COMMAND_MISMATCH: acceptance_criteria references commands {sorted(missing_in_cmds)} "
                    f"not declared in verification_command_ids ({sorted(raw_cmd_ids)})."
                )

        # Step 3.5: ExecutionRuntimeResolver drift detection (G3)
        if manifest_data and manifest_commands:
            cmds_to_resolve = list(raw_cmd_ids or [])
            if not cmds_to_resolve and referenced_commands_in_ac:
                cmds_to_resolve = [c for c in sorted(referenced_commands_in_ac) if c in manifest_commands]
            if not cmds_to_resolve:
                cmds_to_resolve = list(manifest_commands.keys())

            resolver = ExecutionRuntimeResolver(_REPO_ROOT)
            try:
                resolved_binding = resolver.resolve_runtime_binding(manifest_data, cmds_to_resolve)
            except (PolicyViolationError, ContractValidationError) as err:
                raise AcceptanceReconciliationError(f"RUNTIME_RESOLUTION_FAILED: {err}") from err

            if disk_binding_data is None:
                raise AcceptanceReconciliationError(
                    f"RUNTIME_BINDING_MISSING: Task '{task_id}' requires verification commands {cmds_to_resolve}, "
                    f"but 'runtime_binding.json' was not found in run directory '{self.run_dir}'. "
                    f"Dynamically computing runtime via ExecutionRuntimeResolver does not substitute for the prepared snapshot."
                )

            try:
                resolver.verify_binding_drift(expected_binding=disk_binding_data, current_binding=resolved_binding)
            except PolicyViolationError as err:
                raise AcceptanceReconciliationError(f"RUNTIME_BINDING_DRIFT: {err}") from err
        elif disk_binding_data is not None and not requires_commands:
            if disk_binding_data.get("kind") != "INTERNAL":
                raise AcceptanceReconciliationError(
                    f"INVALID_RUNTIME_BINDING: Task '{task_id}' has no workload commands, "
                    f"but runtime_binding.json declares kind='{disk_binding_data.get('kind')}' instead of 'INTERNAL'."
                )

        # Step 4: Evaluate each AC
        ac_results: Dict[str, Any] = {}
        missing_acs: List[str] = []
        failed_acs: List[str] = []
        blocked_acs: List[str] = []
        stale_acs: List[str] = []

        for ac_id, binding in ac_binding_schema.items():
            if not isinstance(binding, dict):
                raise AcceptanceReconciliationError(
                    f"INVALID_CONTRACT_STRUCTURE: AC binding for '{ac_id}' must be a dictionary, "
                    f"got {type(binding).__name__}."
                )

            receipt_id = binding.get("receipt_id")
            required = binding.get("required", True)
            expected_exit = binding.get("expected_exit_code")
            expected_verdict = binding.get("expected_verdict")

            # Validate expected_exit_code format if declared in contract; default to 0 if omitted
            if expected_exit is not None:
                if isinstance(expected_exit, bool) or not isinstance(expected_exit, int) or expected_exit < 0:
                    raise AcceptanceReconciliationError(
                        f"INVALID_CONTRACT_STRUCTURE: expected_exit_code for '{ac_id}' must be a non-negative integer (not bool/str), "
                        f"got {expected_exit!r} ({type(expected_exit).__name__})."
                    )
            else:
                expected_exit = 0

            # Validate expected_verdict format if declared in contract
            if expected_verdict is not None:
                if not isinstance(expected_verdict, str) or not expected_verdict.strip():
                    raise AcceptanceReconciliationError(
                        f"INVALID_CONTRACT_STRUCTURE: expected_verdict for '{ac_id}' must be a non-empty string, "
                        f"got {expected_verdict!r} ({type(expected_verdict).__name__})."
                    )

            if not receipt_id:
                if required:
                    missing_acs.append(ac_id)
                ac_results[ac_id] = {
                    "status": "UNBOUND",
                    "error": "No receipt_id declared in AC binding schema",
                    "required": required,
                }
                continue

            receipt_file = self.run_dir / receipt_id
            if not receipt_file.exists() or receipt_id not in auth_index:
                if required:
                    missing_acs.append(ac_id)
                ac_results[ac_id] = {
                    "status": "MISSING",
                    "receipt_id": receipt_id,
                    "error": "Receipt missing from disk or unindexed",
                    "required": required,
                }
                continue

            try:
                receipt_data = json.loads(receipt_file.read_text(encoding="utf-8"))
            except Exception as e:
                if required:
                    failed_acs.append(ac_id)
                ac_results[ac_id] = {
                    "status": "CORRUPTED",
                    "receipt_id": receipt_id,
                    "error": str(e),
                    "required": required,
                }
                continue

            # Verify exit code (Fail-closed & strict type checking)
            actual_exit = receipt_data.get("exit_code")
            actual_verdict = receipt_data.get("verdict")

            exit_match = True
            exit_failure_reason = None
            if expected_exit is not None:
                if actual_exit is None:
                    exit_match = False
                    exit_failure_reason = "REJECTED_MISSING_EXIT_CODE"
                elif isinstance(actual_exit, bool) or not isinstance(actual_exit, int):
                    exit_match = False
                    exit_failure_reason = "REJECTED_INVALID_EXIT_CODE_TYPE"
                elif actual_exit != expected_exit:
                    exit_match = False
                    exit_failure_reason = "FAILED"

            # Verify verdict (Multi-state classification)
            # 1. Missing or non-string verdict is rejected immediately
            if actual_verdict is None or not isinstance(actual_verdict, str) or not actual_verdict.strip():
                if required:
                    failed_acs.append(ac_id)
                ac_results[ac_id] = {
                    "status": "REJECTED_MISSING_VERDICT",
                    "receipt_id": receipt_id,
                    "actual_exit_code": actual_exit,
                    "expected_exit_code": expected_exit,
                    "actual_verdict": actual_verdict,
                    "expected_verdict": expected_verdict,
                    "required": required,
                }
                continue

            actual_verdict_norm = actual_verdict.strip().upper()

            # 2. Blocked or Not Observed
            if actual_verdict_norm in ("BLOCKED", "NOT_OBSERVED"):
                if required:
                    blocked_acs.append(ac_id)
                ac_results[ac_id] = {
                    "status": "BLOCKED",
                    "receipt_id": receipt_id,
                    "actual_exit_code": actual_exit,
                    "actual_verdict": actual_verdict,
                    "expected_verdict": expected_verdict,
                    "reason": f"Verification blocked: receipt verdict is '{actual_verdict}'",
                    "required": required,
                }
                continue

            # 3. Verdict matching (Fail-closed: only PASS or explicit expected verdict can pass)
            verdict_match = True
            verdict_failure_reason = None
            if expected_verdict is not None:
                if actual_verdict_norm != expected_verdict.strip().upper():
                    verdict_match = False
                    verdict_failure_reason = "FAILED" if actual_verdict_norm in ("FAIL", "FAILED", "ERROR") else actual_verdict
            else:
                if actual_verdict_norm != "PASS":
                    verdict_match = False
                    verdict_failure_reason = "FAILED" if actual_verdict_norm in ("FAIL", "FAILED", "ERROR") else actual_verdict

            if not exit_match or not verdict_match:
                if required:
                    failed_acs.append(ac_id)
                status_code = exit_failure_reason or verdict_failure_reason or "FAILED"
                ac_results[ac_id] = {
                    "status": status_code,
                    "receipt_id": receipt_id,
                    "actual_exit_code": actual_exit,
                    "expected_exit_code": expected_exit,
                    "actual_verdict": actual_verdict,
                    "expected_verdict": expected_verdict,
                    "required": required,
                }
                continue

            # Freshness check: check commit_sha and candidate_tree_hash if present
            receipt_commit = receipt_data.get("commit_sha") or receipt_data.get("candidate_sha")
            receipt_tree = receipt_data.get("candidate_tree_hash") or receipt_data.get("tree_hash")

            if expected_candidate_sha and receipt_commit and receipt_commit != expected_candidate_sha:
                if required:
                    stale_acs.append(ac_id)
                ac_results[ac_id] = {
                    "status": "STALE",
                    "receipt_id": receipt_id,
                    "reason": f"Commit mismatch ({receipt_commit} != {expected_candidate_sha})",
                    "required": required,
                }
                continue

            if resolved_tree_hash and receipt_tree and receipt_tree != resolved_tree_hash:
                if required:
                    stale_acs.append(ac_id)
                ac_results[ac_id] = {
                    "status": "STALE",
                    "receipt_id": receipt_id,
                    "reason": f"Tree hash mismatch ({receipt_tree} != {resolved_tree_hash})",
                    "required": required,
                }
                continue

            ac_results[ac_id] = {
                "status": "VERIFIED",
                "receipt_id": receipt_id,
                "verifier": binding.get("verifier"),
                "required": required,
            }

        # Step 5 & 6: Compute Effective Status (Derived Done Invariant)
        if len(ac_binding_schema) == 0:
            effective_status = "CLAIMED_DONE_BUT_UNVERIFIED"
            is_done_eligible = False
            reason = "Task contract has 0 declared acceptance criteria or verification commands"
        elif stale_acs:
            effective_status = "STALE"
            is_done_eligible = False
            reason = f"Stale receipts detected for ACs: {sorted(stale_acs)}"
        elif blocked_acs:
            effective_status = "BLOCKED"
            is_done_eligible = False
            reason = f"Acceptance blocked on unverified platform/capability requirements: {sorted(blocked_acs)}"
        elif missing_acs or failed_acs:
            effective_status = "CLAIMED_DONE_BUT_UNVERIFIED"
            is_done_eligible = False
            unverified = sorted(missing_acs + failed_acs)
            reason = f"Unverified AC requirements: missing={missing_acs}, failed={failed_acs}"
        elif seal_source in ("OFFLINE_LOCAL_SELF_COMPUTED_UNVERIFIED", "UNTRUSTED_CALLER_SEAL"):
            effective_status = "CLAIMED_DONE_BUT_UNVERIFIED"
            is_done_eligible = False
            if seal_source == "UNTRUSTED_CALLER_SEAL":
                reason = (
                    "UNVERIFIED_CALLER_SEAL: Authoritative evidence index seal was provided by an unauthenticated caller "
                    "without canonical ledger verification or cryptographic provenance"
                )
            else:
                reason = "OFFLINE_UNSEALED_INDEX: Authoritative evidence index has no independent cryptographic seal (unverified offline local digest)"
        else:
            effective_status = "VERIFIED"
            is_done_eligible = True
            reason = "100% of required Acceptance Criteria verified with authentic evidence receipts"

        receipt_payload = {
            "receipt_type": "ACCEPTANCE_RECONCILIATION",
            "task_id": task_id,
            "run_id": run_id,
            "effective_status": effective_status,
            "is_done_eligible": is_done_eligible,
            "reason": reason,
            "candidate_tree_hash": resolved_tree_hash,
            "verified_count": len([ac for ac in ac_results.values() if ac["status"] == "VERIFIED"]),
            "total_count": len(ac_binding_schema),
            "missing_acs": missing_acs,
            "failed_acs": failed_acs,
            "blocked_acs": blocked_acs,
            "stale_acs": stale_acs,
            "ac_results": ac_results,
            "provenance_summary": provenance_summary,
            "index_seal_source": seal_source,
            "sealed_index_sha256": sealed_index_sha,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        # Write acceptance reconciliation receipt
        out_receipt = self.run_dir / "acceptance_reconciliation_receipt.json"
        out_receipt.write_text(json.dumps(receipt_payload, indent=2), encoding="utf-8")

        return receipt_payload


def main() -> int:
    parser = argparse.ArgumentParser(description="GASD-P Tier C Acceptance Reconciliation Authority")
    parser.add_argument("--task", "--task-id", dest="task", required=True, help="Task ID (e.g. issue-119)")
    parser.add_argument("--run-id", required=True, help="Run ID (e.g. run-001)")
    parser.add_argument("--run-dir", help="Path to run directory (default: reports/<task>/<run_id>)")
    parser.add_argument("--contract", help="Path to task_contract.json")
    parser.add_argument("--manifest", help="Path to command_manifest.yaml")
    parser.add_argument("--tree-hash", help="Expected candidate tree hash (git rev-parse HEAD^{tree})")
    parser.add_argument("--commit-sha", help="Expected candidate commit SHA")
    parser.add_argument("--sealed-index-sha", help="Expected authoritative evidence index seal SHA-256")
    parser.add_argument("--seal-signature", help="HMAC-SHA256 signature proving cryptographic authority of sealed index")
    parser.add_argument("--json", action="store_true", help="Print result as JSON")

    args = parser.parse_args()

    run_dir = Path(args.run_dir) if args.run_dir else Path(f"reports/{args.task}/{args.run_id}")
    reconciler = AcceptanceReconciler(
        run_dir=run_dir,
        contract_path=Path(args.contract) if args.contract else None,
        candidate_tree_hash=args.tree_hash,
        manifest_path=Path(args.manifest) if args.manifest else None,
    )

    try:
        res = reconciler.reconcile(
            task_id=args.task,
            run_id=args.run_id,
            expected_candidate_sha=args.commit_sha,
            expected_sealed_index_sha256=args.sealed_index_sha,
            seal_signature=args.seal_signature,
        )
    except AcceptanceReconciliationError as e:
        print(f"[RECONCILIATION_ERROR] {e}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        status = res["effective_status"]
        print(f"============================================================")
        print(f" Acceptance Reconciliation Authority: {args.task} / {args.run_id}")
        print(f" Effective Status: {status}")
        print(f" Done Eligible:    {res['is_done_eligible']}")
        print(f" Verified ACs:     {res['verified_count']} / {res['total_count']}")
        print(f" Tree Hash:        {res.get('candidate_tree_hash')}")
        print(f" Reason:           {res['reason']}")
        print(f"============================================================")

    return 0 if res["is_done_eligible"] else 1


if __name__ == "__main__":
    sys.exit(main())
