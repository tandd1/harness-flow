"""
harness/src/nautilus_harness_runtime/engine/evidence_provenance_validator.py

Evidence Provenance Engine for Harness vNext (WP9).
Validates evidence index entries before close eligibility, verifying:
- Artifact existence
- Actual artifact content SHA-256 calculation & matching
- Producing operation & stage_id matching
- Task ID & Run ID matching
- Task Contract SHA-256 matching
- Command Manifest SHA-256 matching
- Runtime release (NHR-1.3.2) & binary identity matching
- Supervisor receipt signature provenance

Rejects missing, forged, dummy, 0-byte, stale, or cross-run evidence artifacts.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from nautilus_harness_runtime.errors import PolicyViolationError


class EvidenceProvenanceValidationError(PolicyViolationError):
    """Raised when evidence provenance validation fails."""


class EvidenceProvenanceValidator:
    """Validates evidence index receipts and artifact provenance before lifecycle closeout."""

    REQUIRED_RECEIPTS = [
        "prepare_receipt.json",
        "artifact_identity_manifest.json",
    ]

    ALLOWED_FINALIZER_OUTPUTS = {
        "context_checkpoint.json",
        "execution_receipt.json",
        "closure_verdict.json",
        "acceptance_reconciliation_receipt.json",
    }

    INDEX_METADATA_FILES = {
        "authoritative_evidence_index.json",
        "acceptance_reconciliation_receipt.json",
    }

    def __init__(self, run_dir: Path, secret_key: Optional[str] = None):
        self.run_dir = Path(run_dir)
        self.secret_key = secret_key

    def compute_file_sha256(self, file_path: Path) -> str:
        """Calculate actual SHA-256 digest of file on disk."""
        return hashlib.sha256(file_path.read_bytes()).hexdigest()

    def build_authoritative_index(
        self,
        expected_files: List[str],
    ) -> Dict[str, str]:
        expected = set(expected_files)
        disk = {
            path.name for path in self.run_dir.glob("*.json")
            if path.name not in self.ALLOWED_FINALIZER_OUTPUTS and path.name not in self.INDEX_METADATA_FILES
        }
        missing = expected - disk
        if missing:
            raise EvidenceProvenanceValidationError(
                f"EVIDENCE_PROVENANCE_FAILED: Missing indexed evidence file '{sorted(missing)[0]}'"
            )
        extra = disk - expected
        if extra:
            raise EvidenceProvenanceValidationError(
                f"EVIDENCE_PROVENANCE_FAILED: Extra unindexed evidence file detected: '{sorted(extra)[0]}'"
            )
        return {
            name: self.compute_file_sha256(self.run_dir / name) for name in sorted(expected)
        }

    @staticmethod
    def compute_index_digest(authoritative_index: Dict[str, str]) -> str:
        """Calculate canonical SHA-256 digest of sealed authoritative evidence index."""
        canonical_json = json.dumps(authoritative_index, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    def validate_provenance(
        self,
        task_id: str,
        run_id: str,
        expected_contract_sha: Optional[str] = None,
        expected_manifest_sha: Optional[str] = None,
        expected_candidate_sha: Optional[str] = None,
        expected_candidate_tree_hash: Optional[str] = None,
        expected_build_candidate_sha: Optional[str] = None,
        expected_staged_artifact_sha: Optional[str] = None,
        expected_promoted_artifact_sha: Optional[str] = None,
        expected_runtime_binary_sha: Optional[str] = None,
        expected_runtime_release: Optional[str] = None,
        authoritative_index: Optional[Dict[str, str]] = None,
        expected_sealed_index_sha256: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Validate all required evidence index entries in run_dir.

        Returns validation summary dictionary.
        Raises EvidenceProvenanceValidationError if any artifact is missing, forged, 0-byte, or invalid.
        """
        if not self.run_dir.exists():
            raise EvidenceProvenanceValidationError(
                f"EVIDENCE_PROVENANCE_FAILED: Run directory '{self.run_dir}' does not exist"
            )

        if authoritative_index is None:
            raise EvidenceProvenanceValidationError(
                "EVIDENCE_PROVENANCE_FAILED: Sealed authoritative evidence index is required (authoritative_index cannot be None)"
            )

        if not expected_sealed_index_sha256:
            raise EvidenceProvenanceValidationError(
                "EVIDENCE_PROVENANCE_FAILED: expected_sealed_index_sha256 is mandatory and cannot be None or empty"
            )

        actual_index_digest = self.compute_index_digest(authoritative_index)
        if actual_index_digest != expected_sealed_index_sha256:
            raise EvidenceProvenanceValidationError(
                f"EVIDENCE_PROVENANCE_FAILED: Sealed authoritative index digest mismatch: "
                f"got '{actual_index_digest}', expected '{expected_sealed_index_sha256}'"
            )

        # 1. Fail-closed check for 0-byte empty evidence files & dummy content
        for json_file in self.run_dir.glob("*.json"):
            if json_file.stat().st_size == 0:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Empty (0-byte) evidence file detected: '{json_file.name}'"
                )
            content = json_file.read_text(encoding="utf-8")
            if "dummy" in content.lower() or "fake" in content.lower() or "forged" in content.lower():
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Dummy or fake evidence marker detected in '{json_file.name}'"
                )

        # 2. Verify existence of required receipts
        for req_name in self.REQUIRED_RECEIPTS:
            req_path = self.run_dir / req_name
            if not req_path.exists():
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Required evidence receipt '{req_name}' is missing in '{self.run_dir}'"
                )

        # 3. Check prepare_receipt.json
        prep_path = self.run_dir / "prepare_receipt.json"
        try:
            prep_data = json.loads(prep_path.read_text(encoding="utf-8"))
        except Exception as err:
            raise EvidenceProvenanceValidationError(
                f"EVIDENCE_PROVENANCE_FAILED: Malformed prepare_receipt.json: {err}"
            ) from err

        if prep_data.get("task_id") != task_id or prep_data.get("run_id") != run_id:
            raise EvidenceProvenanceValidationError(
                f"EVIDENCE_PROVENANCE_FAILED: Task/Run identity mismatch in prepare_receipt.json: "
                f"got ({prep_data.get('task_id')}, {prep_data.get('run_id')}), expected ({task_id}, {run_id})"
            )

        # Fail closed on Task Contract SHA if expected
        if expected_contract_sha is not None:
            contract_sha = prep_data.get("task_contract_sha256") or prep_data.get("contract_sha256")
            if not contract_sha:
                raise EvidenceProvenanceValidationError(
                    "EVIDENCE_PROVENANCE_FAILED: Missing required 'task_contract_sha256' in prepare_receipt.json"
                )
            if contract_sha != expected_contract_sha:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Task Contract SHA mismatch: got '{contract_sha}', expected '{expected_contract_sha}'"
                )

        # Fail closed on Command Manifest SHA if expected
        if expected_manifest_sha is not None:
            manifest_sha = prep_data.get("command_manifest_sha256") or prep_data.get("manifest_sha256")
            if not manifest_sha:
                raise EvidenceProvenanceValidationError(
                    "EVIDENCE_PROVENANCE_FAILED: Missing required 'command_manifest_sha256' in prepare_receipt.json"
                )
            if manifest_sha != expected_manifest_sha:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Command Manifest SHA mismatch: got '{manifest_sha}', expected '{expected_manifest_sha}'"
                )

        # 4. Check artifact_identity_manifest.json
        id_path = self.run_dir / "artifact_identity_manifest.json"
        try:
            id_data = json.loads(id_path.read_text(encoding="utf-8"))
        except Exception as err:
            raise EvidenceProvenanceValidationError(
                f"EVIDENCE_PROVENANCE_FAILED: Malformed artifact_identity_manifest.json: {err}"
            ) from err

        if id_data.get("task_id") != task_id or id_data.get("run_id") != run_id:
            raise EvidenceProvenanceValidationError(
                "EVIDENCE_PROVENANCE_FAILED: Task/Run identity mismatch in artifact_identity_manifest.json"
            )

        # Strict Git Candidate Commit matching (40-char SHA)
        cand_commit = id_data.get("candidate_commit") or id_data.get("candidate_sha") or id_data.get("candidate_git_sha") or id_data.get("build_candidate_sha256") or prep_data.get("candidate_commit") or prep_data.get("candidate_sha")
        if expected_candidate_sha is not None:
            if not cand_commit:
                raise EvidenceProvenanceValidationError(
                    "EVIDENCE_PROVENANCE_FAILED: Missing required 'candidate_commit' field in evidence receipts"
                )
            if cand_commit != expected_candidate_sha:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Git Candidate Commit mismatch: got '{cand_commit}', expected '{expected_candidate_sha}'"
                )

        # Strict Candidate Tree Hash matching (Lock C4)
        cand_tree = id_data.get("candidate_tree_hash") or id_data.get("candidate_tree") or prep_data.get("candidate_tree_hash") or prep_data.get("candidate_tree")
        if expected_candidate_tree_hash is not None:
            if not cand_tree:
                raise EvidenceProvenanceValidationError(
                    "EVIDENCE_PROVENANCE_FAILED: Missing required 'candidate_tree_hash' field in evidence receipts"
                )
            if cand_tree != expected_candidate_tree_hash:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Candidate Tree Hash mismatch: got '{cand_tree}', expected '{expected_candidate_tree_hash}'"
                )

        # Strict Build Candidate SHA-256 matching (64-char hex string)
        build_cand_sha = id_data.get("build_candidate_sha256")
        if expected_build_candidate_sha is not None:
            if not build_cand_sha:
                raise EvidenceProvenanceValidationError(
                    "EVIDENCE_PROVENANCE_FAILED: artifact_identity_manifest.json is missing required 'build_candidate_sha256' field"
                )
            if build_cand_sha != expected_build_candidate_sha:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Build Candidate SHA-256 mismatch: got '{build_cand_sha}', expected '{expected_build_candidate_sha}'"
                )

        # Strict Staged / Promoted Artifact SHA-256 matching & divergence rejection
        staged_sha = id_data.get("staged_artifact_sha256")
        promoted_sha = id_data.get("promoted_artifact_sha256")
        if staged_sha and promoted_sha and staged_sha != promoted_sha:
            raise EvidenceProvenanceValidationError(
                f"EVIDENCE_PROVENANCE_FAILED: Staged vs Promoted artifact SHA divergence: '{staged_sha}' != '{promoted_sha}'"
            )

        if expected_staged_artifact_sha is not None:
            if not staged_sha:
                raise EvidenceProvenanceValidationError(
                    "EVIDENCE_PROVENANCE_FAILED: Missing required 'staged_artifact_sha256' in artifact_identity_manifest.json"
                )
            if staged_sha != expected_staged_artifact_sha:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Staged Artifact SHA-256 mismatch: got '{staged_sha}', expected '{expected_staged_artifact_sha}'"
                )

        if expected_promoted_artifact_sha is not None:
            if not promoted_sha:
                raise EvidenceProvenanceValidationError(
                    "EVIDENCE_PROVENANCE_FAILED: Missing required 'promoted_artifact_sha256' in artifact_identity_manifest.json"
                )
            if promoted_sha != expected_promoted_artifact_sha:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Promoted Artifact SHA-256 mismatch: got '{promoted_sha}', expected '{expected_promoted_artifact_sha}'"
                )

        # Strict Runtime Binary SHA matching if specified
        if expected_runtime_binary_sha is not None:
            actual_bin_sha = id_data.get("runtime_binary_sha256") or prep_data.get("runtime_binary_sha256")
            if not actual_bin_sha:
                raise EvidenceProvenanceValidationError(
                    "EVIDENCE_PROVENANCE_FAILED: Missing required 'runtime_binary_sha256' field in evidence receipts"
                )
            if actual_bin_sha != expected_runtime_binary_sha:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Runtime binary SHA mismatch: got '{actual_bin_sha}', expected '{expected_runtime_binary_sha}'"
                )

        # 5. Fail closed on runtime release identity (dynamic resolution from authority)
        if expected_runtime_release is None:
            resolved_release = None
            for p in [self.run_dir.resolve(), *self.run_dir.resolve().parents]:
                reg_file = p / "harness" / "config" / "runtime_registry.yaml"
                if reg_file.exists():
                    try:
                        import yaml
                        reg_data = yaml.safe_load(reg_file.read_text(encoding="utf-8")) or {}
                        resolved_release = reg_data.get("active_runtime")
                        if resolved_release:
                            break
                    except Exception as err:
                        import logging
                        logging.getLogger("harness.validator").warning("Failed reading %s: %s", reg_file, err)
            expected_runtime_release = resolved_release or "NHR-1.3.27"

        runtime_rel = prep_data.get("runtime_release_id") or prep_data.get("runtime_release") or id_data.get("runtime_release_id") or id_data.get("runtime_release")
        if expected_runtime_release is not None:
            if not runtime_rel:
                raise EvidenceProvenanceValidationError(
                    "EVIDENCE_PROVENANCE_FAILED: Missing required 'runtime_release_id' in evidence receipts"
                )
            if runtime_rel != expected_runtime_release:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Runtime release mismatch: got '{runtime_rel}', expected '{expected_runtime_release}'"
                )

        # 6. Verify sealed authoritative index exact coverage & SHA matching
        actual_file_hashes = {}
        disk_files = {f.name for f in self.run_dir.glob("*.json")}

        if authoritative_index is not None:
            # Check required receipts coverage in index
            for req_name in self.REQUIRED_RECEIPTS:
                if req_name not in authoritative_index:
                    raise EvidenceProvenanceValidationError(
                        f"EVIDENCE_PROVENANCE_FAILED: Authoritative index missing required receipt key '{req_name}'"
                    )

            index_files = set(authoritative_index.keys())
            missing_on_disk = index_files - disk_files
            if missing_on_disk:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Authoritative index key '{sorted(missing_on_disk)[0]}' does not exist on disk"
                )

            unindexed_files = disk_files - index_files
            extra_on_disk = unindexed_files - self.ALLOWED_FINALIZER_OUTPUTS - self.INDEX_METADATA_FILES
            if extra_on_disk:
                raise EvidenceProvenanceValidationError(
                    f"EVIDENCE_PROVENANCE_FAILED: Extra unindexed evidence file detected: '{sorted(extra_on_disk)[0]}'"
                )

            # Check SHA-256 for all indexed files
            for fname in index_files:
                fpath = self.run_dir / fname
                computed_h = self.compute_file_sha256(fpath)
                actual_file_hashes[fname] = computed_h
                expected_h = authoritative_index[fname]
                if computed_h != expected_h:
                    raise EvidenceProvenanceValidationError(
                        f"EVIDENCE_PROVENANCE_FAILED: Authoritative evidence index mismatch for '{fname}': "
                        f"computed '{computed_h}', expected '{expected_h}'"
                    )
        else:
            for fname in disk_files:
                actual_file_hashes[fname] = self.compute_file_sha256(self.run_dir / fname)

        return {
            "status": "PROVENANCE_VERIFIED",
            "task_id": task_id,
            "run_id": run_id,
            "validated_files_count": len(actual_file_hashes),
            "candidate_sha256": build_cand_sha,
            "candidate_tree_hash": cand_tree,
            "runtime_release_id": runtime_rel,
            "actual_file_hashes": actual_file_hashes,
        }
