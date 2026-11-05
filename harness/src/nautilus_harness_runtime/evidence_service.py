"""
platform/nautilus_harness_runtime/evidence_service.py
"""
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

from nautilus_harness_runtime.engine.evidence_output_recorder import (
    verify_evidence_mutation_authority,
)

class EvidenceService:
    def __init__(self, run_dir: Path):
        self.run_dir = run_dir
        self.journal_path = run_dir / "execution_journal.jsonl"
        self.manifest_path = run_dir / "evidence_manifest.json"

    def _compute_hash(self, path: Path) -> str:
        if not path.exists():
            return "NOT_FOUND"
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def append_journal_entry(self, event_type: str, details: dict):
        verify_evidence_mutation_authority()
        # Calculate previous hash
        prev_hash = None
        if self.journal_path.exists():
            with open(self.journal_path, "r", encoding="utf-8") as f:
                lines = [line.strip() for line in f if line.strip()]
                if lines:
                    last_entry = json.loads(lines[-1])
                    prev_hash = last_entry.get("entry_hash")

        # Create entry
        timestamp = datetime.now(timezone.utc).isoformat()
        entry_data = {
            "event_type": event_type,
            "timestamp": timestamp,
            "details": details,
            "previous_entry_hash": prev_hash
        }
        
        # Compute self entry hash
        entry_bytes = json.dumps(entry_data, sort_keys=True).encode("utf-8")
        entry_data["entry_hash"] = hashlib.sha256(entry_bytes).hexdigest()

        with open(self.journal_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry_data) + "\n")

    def generate_evidence_manifest(self, evidence_files: list[Path]) -> dict:
        verify_evidence_mutation_authority()
        files_manifest = {}
        for f in evidence_files:
            rel_path = f.relative_to(self.run_dir).as_posix()
            files_manifest[rel_path] = {
                "size_bytes": f.stat().st_size if f.exists() else 0,
                "sha256": self._compute_hash(f)
            }
            
        manifest = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "evidence_files": files_manifest
        }
        
        with open(self.manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
            
        return manifest
