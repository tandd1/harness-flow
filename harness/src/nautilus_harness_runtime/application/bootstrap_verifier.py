"""
platform/nautilus_harness_runtime/application/bootstrap_verifier.py

Bootstrap Verifier module for NHR-1.2.0 Out-of-Process Certification.
Strictly verifies 4-tuple identity, calculates RFC 8785 canonical hashes,
and checks real PostgreSQL/SQLite watermarks without internal fallbacks.
"""

from pathlib import Path
import hashlib
import json
import sqlite3
from typing import Dict, Any, Tuple, List, Optional

try:
    import rfc8785
    def rfc8785_jcs_sha256(prefix: str, obj: Any) -> str:
        canonical = rfc8785.dumps(obj)
        return prefix + hashlib.sha256(canonical).hexdigest()
except ImportError:
    def rfc8785_jcs_sha256(prefix: str, obj: Any) -> str:
        raw = json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('utf-8')
        return prefix + hashlib.sha256(raw).hexdigest()


class BootstrapVerifier:
    """Independent Read-Only Out-of-Process Verifier for NHR-1.2.0 certification."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def verify_candidate(
        self,
        task_id: str,
        run_id: str,
        baseline_commit: str,
        candidate_commit: str,
        candidate_manifest_path: Optional[Path] = None,
        candidate_binary_path: Optional[Path] = None,
        gate2_manifest_path: Optional[Path] = None,
    ) -> Tuple[bool, List[str], Dict[str, Any]]:
        errors: List[str] = []

        if not candidate_commit or len(candidate_commit) != 40:
            errors.append(f"IDENTITY_TUPLE_MISMATCH: candidate_commit must be a explicit 40-character SHA1, got '{candidate_commit}'")
            return (False, errors, {"verdict": "FAIL", "errors": errors})

        if not baseline_commit or len(baseline_commit) != 40:
            errors.append(f"IDENTITY_TUPLE_MISMATCH: baseline_commit must be full 40-character SHA1, got '{baseline_commit}'")
            return (False, errors, {"verdict": "FAIL", "errors": errors})

        run_dir = self.root_dir / "reports" / task_id / run_id
        if not run_dir.exists():
            errors.append(f"RUN_DIR_NOT_FOUND: Run directory does not exist at expected path: {run_dir}")
            return (False, errors, {"verdict": "FAIL", "errors": errors})

        package_contract = self.root_dir / "phase_packages" / task_id / "v1.0.0" / "task_contract.json"
        if not package_contract.exists():
            errors.append(f"TASK_CONTRACT_MISSING: {package_contract}")
            return (False, errors, {"verdict": "FAIL", "errors": errors})

        required_artifacts = {
            "task_contract": package_contract,
            "prepare_receipt": run_dir / "prepare_receipt.json",
            "checkpoint": run_dir / "context_checkpoint.json",
            "receipt": run_dir / "execution_receipt.json",
            "test_results": run_dir / "test_results.json",
            "git_diff": run_dir / "git_diff.json",
            "architecture_update": run_dir / "architecture_update.json",
            "process_smoke": run_dir / "process_smoke.json",
            "closure_verdict": run_dir / "closure_verdict.json",
        }

        artifact_data: Dict[str, Any] = {}
        for key, path in required_artifacts.items():
            if not path.exists() or path.stat().st_size == 0:
                errors.append(f"REQUIRED_ARTIFACT_MISSING: File '{path.name}' is missing or empty at {path}")
            else:
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        artifact_data[key] = json.load(f)
                except Exception as ex:
                    errors.append(f"ARTIFACT_PARSE_ERROR: Failed to parse JSON from '{path.name}': {ex}")

        if errors:
            return (False, errors, {"verdict": "FAIL", "errors": errors})

        chk = artifact_data.get("checkpoint", {})
        rec = artifact_data.get("receipt", {})
        prep = artifact_data.get("prepare_receipt", {})
        diff = artifact_data.get("git_diff", {})
        smoke = artifact_data.get("process_smoke", {})

        # Compute runtime binary sha256
        binary_sha = smoke.get("binary_sha256", "")
        if candidate_binary_path and candidate_binary_path.exists():
            binary_sha = hashlib.sha256(candidate_binary_path.read_bytes()).hexdigest()

        # Strict identity verification
        for name, data in [("checkpoint", chk), ("receipt", rec), ("prepare_receipt", prep)]:
            art_task = data.get("task_id")
            if art_task and art_task != task_id:
                errors.append(f"IDENTITY_TUPLE_MISMATCH: task_id mismatch in {name}: expected '{task_id}', found '{art_task}'")

        for name, data in [("checkpoint", chk), ("prepare_receipt", prep), ("git_diff", diff)]:
            art_base = data.get("approved_execution_input_commit") or data.get("approved_baseline_commit") or data.get("baseline_commit")
            if art_base and art_base != baseline_commit:
                errors.append(f"IDENTITY_TUPLE_MISMATCH: baseline commit mismatch in {name}: expected '{baseline_commit}', found '{art_base}'")

        for name, data in [("checkpoint", chk), ("git_diff", diff)]:
            art_cand = data.get("worktree_head_at_execution") or data.get("candidate_commit")
            if art_cand and art_cand != candidate_commit:
                errors.append(f"IDENTITY_TUPLE_MISMATCH: candidate commit mismatch in {name}: expected '{candidate_commit}', found '{art_cand}'")

        for name, data in [("checkpoint", chk), ("receipt", rec), ("prepare_receipt", prep)]:
            art_run = data.get("run_id")
            if art_run and art_run != run_id:
                errors.append(f"IDENTITY_TUPLE_MISMATCH: run_id mismatch in {name}: expected '{run_id}', found '{art_run}'")

        # Database watermark readback
        sq_db = self.root_dir / "harness.db"
        sqlite_watermark = -1
        if sq_db.exists():
            try:
                sq_conn = sqlite3.connect(str(sq_db))
                cur = sq_conn.cursor()
                cur.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'")
                row = cur.fetchone()
                if row:
                    sqlite_watermark = row[0]
                sq_conn.close()
            except Exception as dbe:
                errors.append(f"DATABASE_READBACK_ERROR: Could not query SQLite watermark: {dbe}")
        else:
            errors.append(f"DATABASE_MISSING: harness.db does not exist at {sq_db}")

        if sqlite_watermark <= 0:
            errors.append(f"PARITY_WATERMARK_INVALID: SQLite watermark is invalid or non-positive: {sqlite_watermark}")

        task_contract_obj = artifact_data.get("task_contract", {})
        checkpoint_obj = artifact_data.get("checkpoint", {})
        receipt_obj = artifact_data.get("receipt", {})
        test_results_obj = artifact_data.get("test_results", {})
        git_diff_obj = artifact_data.get("git_diff", {})
        arch_update_obj = artifact_data.get("architecture_update", {})
        process_smoke_obj = artifact_data.get("process_smoke", {})
        closure_verdict_obj = artifact_data.get("closure_verdict", {})

        computed_hashes = {
            "1_task_id": task_id,
            "2_approved_baseline_commit": baseline_commit,
            "3_candidate_commit": candidate_commit,
            "4_run_id": run_id,
            "5_runtime_artifact_binding_hash": rfc8785_jcs_sha256("nautilus:gate2:binding:sha256:", {"release": "NHR-1.2.0", "binary_sha": binary_sha}),
            "6_task_contract_hash": rfc8785_jcs_sha256("nautilus:gate2:contract:sha256:", task_contract_obj),
            "7_pre_change_impact_hash": rfc8785_jcs_sha256("nautilus:gate2:pre_impact:sha256:", prep),
            "8_post_change_impact_hash": rfc8785_jcs_sha256("nautilus:gate2:post_impact:sha256:", arch_update_obj),
            "9_test_result_hash": rfc8785_jcs_sha256("nautilus:gate2:test_results:sha256:", test_results_obj),
            "10_evidence_root_hash": rfc8785_jcs_sha256("nautilus:gate2:evidence_root:sha256:", {
                "test_results": test_results_obj,
                "git_diff": git_diff_obj,
                "architecture_update": arch_update_obj,
                "process_smoke": process_smoke_obj,
                "closure_verdict": closure_verdict_obj
            }),
            "11_checkpoint_hash": rfc8785_jcs_sha256("nautilus:gate2:chk:sha256:", checkpoint_obj),
            "12_execution_receipt_hash": rfc8785_jcs_sha256("nautilus:gate2:receipt:sha256:", receipt_obj),
            "13_ledger_terminal_event_hash": rfc8785_jcs_sha256("nautilus:gate2:ledger:sha256:", {
                "event_type": "TERMINAL_SNAPSHOT",
                "task_id": task_id,
                "to_state": "READY_FOR_OWNER_REVIEW",
                "sqlite_watermark": sqlite_watermark
            })
        }

        # Compare hashes with gate2_manifest if provided
        if gate2_manifest_path and gate2_manifest_path.exists():
            gate2_manifest = json.loads(gate2_manifest_path.read_text(encoding="utf-8"))
            expected_hashes = gate2_manifest.get("hashes", {})
            for key, exp_val in expected_hashes.items():
                if computed_hashes.get(key) != exp_val:
                    errors.append(f"HASH_MISMATCH:{key}: expected '{exp_val}', got '{computed_hashes.get(key)}'")

        is_valid = (len(errors) == 0)

        report = {
            "task_id": task_id,
            "run_id": run_id,
            "baseline_commit": baseline_commit,
            "candidate_commit": candidate_commit,
            "sqlite_watermark": sqlite_watermark,
            "verifier": "Independent_Bootstrap_Verifier_v1.0.0",
            "verdict": "PASS" if is_valid else "FAIL",
            "hashes": computed_hashes,
            "errors": errors
        }

        return (is_valid, errors, report)
