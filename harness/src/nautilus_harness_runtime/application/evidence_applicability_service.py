"""Resolve and attest the exact evidence set used by terminal finalization."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List

from nautilus_harness_runtime.errors import PolicyViolationError


class EvidenceApplicabilityService:
    """Build the canonical evidence set and bind it to one task/run identity."""

    TERMINAL_RECEIPTS = [
        "prepare_receipt.json",
        "traceability_receipt.json",
        "artifact_identity_manifest.json",
        "evidence_applicability_receipt.json",
        "binary_acceptance_receipt.json",
    ]

    SUPPORTING_EVIDENCE = [
        "projection_sync_receipt.json",
        "runtime_binding.json",
        "context_baseline.json",
        "agent_context_package.json",
    ]

    OPTIONAL_EVIDENCE = [
        "change_assurance_manifest.json",
        "change_assurance_contract.json",
        "change_target_lock.json",
        "post_change_impact.json",
        "closure_impact_receipt.json",
        "observed_impact_report.json",
    ]

    INDEX_METADATA_FILES = {
        "authoritative_evidence_index.json",
    }

    def __init__(self, root_dir: Path):
        self.root_dir = Path(root_dir)

    @staticmethod
    def _validate_command_ids(verification_command_ids: Iterable[str]) -> List[str]:
        command_ids = list(verification_command_ids)
        if any(not isinstance(command_id, str) or not command_id.strip() for command_id in command_ids):
            raise PolicyViolationError(
                "INVALID_VERIFICATION_COMMAND_IDS: every verification command ID must be a non-empty string",
                "INVALID_VERIFICATION_COMMAND_IDS",
            )
        normalized = [command_id.strip() for command_id in command_ids]
        if len(normalized) != len(set(normalized)):
            raise PolicyViolationError(
                "DUPLICATE_VERIFICATION_COMMAND_IDS: verification command IDs must be unique",
                "DUPLICATE_VERIFICATION_COMMAND_IDS",
            )
        return normalized

    def resolve_evidence_set(
        self,
        verification_command_ids: Iterable[str],
        run_dir: Path,
    ) -> Dict[str, List[str]]:
        """Return one deterministic receipt/support/index classification.

        The applicability receipt cannot classify itself.  It is nevertheless
        included in the authoritative index after it has been generated.
        """
        run_dir = Path(run_dir)
        command_ids = self._validate_command_ids(verification_command_ids)
        command_receipts = [f"{command_id}_receipt.json" for command_id in command_ids]
        terminal_receipts = list(self.TERMINAL_RECEIPTS)
        supporting_evidence = list(self.SUPPORTING_EVIDENCE)
        supporting_evidence.extend(
            name for name in self.OPTIONAL_EVIDENCE if (run_dir / name).exists()
        )

        index_files = sorted(
            set(terminal_receipts + supporting_evidence + command_receipts)
        )
        classifiable_files = [
            name
            for name in index_files
            if name != "evidence_applicability_receipt.json"
            and name not in self.INDEX_METADATA_FILES
        ]
        return {
            "terminal_receipts": terminal_receipts,
            "supporting_evidence": supporting_evidence,
            "command_receipts": command_receipts,
            "classifiable_files": classifiable_files,
            "index_files": index_files,
        }

    @staticmethod
    def _first_present(data: Dict[str, Any], keys: Iterable[str]) -> Any:
        for key in keys:
            value = data.get(key)
            if value not in (None, ""):
                return value
        return None

    def generate_evidence_applicability_receipt(
        self,
        task_id: str,
        run_id: str,
        candidate_sha: str,
        staged_binary_sha256: str,
        evidence_files: Iterable[str],
    ) -> Dict[str, Any]:
        """Classify evidence only when every declared identity agrees.

        Files without identity fields remain eligible as supporting evidence;
        their bytes are still bound by ``evidence_sha256`` and later by the
        authoritative evidence index.  Any identity field that is present must
        match exactly.
        """
        run_dir = self.root_dir / "reports" / task_id / run_id
        classifications: Dict[str, str] = {}
        evidence_sha256: Dict[str, str] = {}

        for name in sorted(set(evidence_files)):
            if name == "evidence_applicability_receipt.json" or name in self.INDEX_METADATA_FILES:
                raise PolicyViolationError(
                    f"INVALID_APPLICABILITY_INPUT: '{name}' cannot be used to generate its own applicability proof",
                    "INVALID_APPLICABILITY_INPUT",
                )

            path = run_dir / name
            classification = "INVALID"
            if path.is_file() and path.stat().st_size > 0:
                raw = path.read_bytes()
                evidence_sha256[name] = hashlib.sha256(raw).hexdigest()
                try:
                    data = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    data = None

                if isinstance(data, dict):
                    bound_task = self._first_present(data, ("task_id",))
                    bound_run = self._first_present(data, ("run_id",))
                    bound_candidate = self._first_present(
                        data,
                        ("candidate_sha", "candidate_commit", "candidate_git_sha"),
                    )
                    bound_binary = self._first_present(
                        data,
                        (
                            "staged_binary_sha256",
                            "staged_artifact_sha256",
                            "runtime_binary_sha256",
                        ),
                    )

                    identity_matches = (
                        (bound_task is None or bound_task == task_id)
                        and (bound_run is None or bound_run == run_id)
                        and (bound_candidate is None or bound_candidate == candidate_sha)
                        and (bound_binary is None or bound_binary == staged_binary_sha256)
                    )
                    classification = (
                        "PROVEN_EXACT_ARTIFACT"
                        if identity_matches
                        else "PROVEN_DIFFERENT_ARTIFACT"
                    )

            classifications[name] = classification

        all_exact = all(
            value == "PROVEN_EXACT_ARTIFACT"
            for value in classifications.values()
        )
        return {
            "schema_version": 1,
            "task_id": task_id,
            "run_id": run_id,
            "candidate_sha": candidate_sha,
            "staged_binary_sha256": staged_binary_sha256,
            "status": "VALID_AND_APPLICABLE" if all_exact else "BLOCK",
            "applicability_status": "VALID_AND_APPLICABLE" if all_exact else "BLOCK",
            "evidence_classifications": classifications,
            "evidence_sha256": evidence_sha256,
        }
