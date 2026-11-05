"""
platform/nautilus_harness_runtime/seal_verifier.py
"""
import json
import hashlib
from pathlib import Path
from typing import Optional
from nautilus_harness_runtime.errors import SealVerificationError

class SealVerifier:
    def __init__(self, run_dir: Path, root_dir: Path):
        self.run_dir = run_dir
        self.root_dir = root_dir

    def _compute_file_sha256(self, path: Path) -> str:
        if not path.exists():
            return "NOT_FOUND"
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def verify_seal(self, seal_path: Path, expected_seal_sha: Optional[str] = None) -> bool:
        if not seal_path.exists():
            raise SealVerificationError(f"Seal file missing: {seal_path}", "SEAL_FILE_MISSING")

        # 1. Compute seal file SHA-256
        actual_seal_sha = self._compute_file_sha256(seal_path)
        if expected_seal_sha and actual_seal_sha != expected_seal_sha:
            raise SealVerificationError(
                f"Seal file checksum mismatch: expected {expected_seal_sha}, got {actual_seal_sha}",
                "SEAL_TAMPER_DETECTED"
            )

        try:
            with open(seal_path, "r", encoding="utf-8") as f:
                json.load(f)
        except Exception as e:
            raise SealVerificationError(f"Invalid JSON format in seal file: {e}", "SEAL_TAMPER_DETECTED")

        # 2. Recalculate and verify evidence files from evidence manifest
        evidence_manifest_path = self.run_dir / "evidence_manifest.json"
        if not evidence_manifest_path.exists():
            raise SealVerificationError("Evidence manifest file missing.", "MANIFEST_MISMATCH_HARD_FAIL")
            
        try:
            with open(evidence_manifest_path, "r", encoding="utf-8") as f:
                manifest_data = json.load(f)
        except Exception as e:
            raise SealVerificationError(f"Invalid JSON in evidence manifest: {e}", "MANIFEST_MISMATCH_HARD_FAIL")

        manifest_files = manifest_data.get("files", {})
        for rel_path, expected_meta in manifest_files.items():
            file_path = self.run_dir / rel_path
            if not file_path.exists():
                raise SealVerificationError(f"Evidence file missing: {rel_path}", "MANIFEST_MISMATCH_HARD_FAIL")
                
            actual_sha = self._compute_file_sha256(file_path)
            expected_sha = expected_meta.get("sha256")
            if actual_sha != expected_sha:
                raise SealVerificationError(
                    f"Evidence file tamper detected: {rel_path} (expected {expected_sha}, got {actual_sha})",
                    "EVIDENCE_TAMPER_DETECTED"
                )

        # 3. Verify execution journal hash chain chaining
        journal_file = self.run_dir / "execution_journal.jsonl"
        if journal_file.exists():
            journal_entries = []
            try:
                with open(journal_file, "r", encoding="utf-8") as f:
                    for line in f:
                        if line.strip():
                            journal_entries.append(json.loads(line))
            except Exception as e:
                raise SealVerificationError(f"Invalid JSON in execution journal: {e}", "JOURNAL_CONTENT_TAMPER")

            # Validate chain hashes
            for i in range(1, len(journal_entries)):
                curr = journal_entries[i]
                prev = journal_entries[i-1]
                
                # Check previous hash binding
                # In generic design, calculate entry hash to prove integrity
                prev_copy = prev.copy()
                prev_copy.pop("entry_hash", None)
                serialized_prev = json.dumps(prev_copy, sort_keys=True)
                computed_prev_hash = hashlib.sha256(serialized_prev.encode("utf-8")).hexdigest()
                
                if curr.get("previous_entry_hash") != computed_prev_hash:
                    raise SealVerificationError("Execution journal hash chaining verification broken!", "JOURNAL_CONTENT_TAMPER")

        print("✓ Seal verification successful.")
        return True
