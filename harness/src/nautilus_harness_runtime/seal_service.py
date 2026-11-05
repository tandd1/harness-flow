"""
platform/nautilus_harness_runtime/seal_service.py
"""
import json
import hashlib
import subprocess
from pathlib import Path
from datetime import datetime, timezone
from typing import List
from nautilus_harness_runtime.fingerprint_provider import FingerprintProvider

class SealService:
    def __init__(self, run_dir: Path, root_dir: Path):
        self.run_dir = run_dir
        self.root_dir = root_dir
        self.fingerprint_provider = FingerprintProvider()

    def _compute_hash(self, path: Path) -> str:
        if not path.exists():
            return "NOT_FOUND"
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def seal_run(self, 
                 task_id: str, 
                 checkpoint: dict, 
                 allowed_db_mutations: list,
                 runtime_release_id: str,
                 runtime_executable_sha256: str,
                 runtime_signer_thumbprint: str,
                 phase_package_sha256: str,
                 contract_snapshot_sha256: str,
                 stage_graph_hash: str,
                 checkpoint_graph_hash: str,
                 command_results: List[dict],
                 challenge_result: dict,
                 closure_claims: dict,
                 evidence_manifest_sha256: str,
                 journal_final_hash: str) -> Path:
                 
        seal_path = self.run_dir / "run_seal.json"
        
        # Calculate database fingerprints dynamically
        db_fingerprints = {}
        for db in allowed_db_mutations:
            fp = self.fingerprint_provider.get_database_fingerprint(db)
            if fp and "error" not in fp:
                db_fingerprints[db] = fp

        # Git Head
        try:
            res = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.root_dir, capture_output=True, text=True)
            git_head_res = res.stdout.strip()
        except Exception:
            git_head_res = "UNKNOWN"

        seal_data = {
            "task_id": task_id,
            "run_id": self.run_dir.name,
            "sealed_at_utc": datetime.now(timezone.utc).isoformat(),
            "runtime_release_id": runtime_release_id,
            "runtime_executable_sha256": runtime_executable_sha256,
            "runtime_signer_thumbprint": runtime_signer_thumbprint,
            "phase_package_sha256": phase_package_sha256,
            "contract_snapshot_sha256": contract_snapshot_sha256,
            "execution_git_head": git_head_res,
            "stage_graph_hash": stage_graph_hash,
            "checkpoint_graph_hash": checkpoint_graph_hash,
            "validator_hashes": checkpoint.get("validator_hashes", {}),
            "command_results": command_results,
            "challenge_result": challenge_result,
            "closure_claims": closure_claims,
            "database_fingerprints": db_fingerprints,
            "evidence_manifest_sha256": evidence_manifest_sha256,
            "journal_final_hash": journal_final_hash
        }

        with open(seal_path, "w", encoding="utf-8") as f:
            json.dump(seal_data, f, indent=2)

        return seal_path
