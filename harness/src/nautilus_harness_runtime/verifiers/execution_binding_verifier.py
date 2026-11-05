"""
harness/src/nautilus_harness_runtime/verifiers/execution_binding_verifier.py

ExecutionBinding Preflight Verifier for Harness vNext (WP3).
Validates exact 26-field ExecutionBinding schema (additionalProperties=false) per WP1 contract,
RFC 8785 hash integrity, path safety, and performs real disk workspace manifest drift checks.
"""

import hashlib
import os
import re
from pathlib import Path
from typing import Any, Dict

from nautilus_harness_runtime.serializers.jcs_rfc8785 import (
    compute_binding_sha256,
)

HEX_40_OR_64 = re.compile(r"^[0-9a-fA-F]{40,64}$")
HEX_64_EXACT = re.compile(r"^[0-9a-fA-F]{64}$")
IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")

REQUIRED_26_FIELDS = {
    "schema_version",
    "canonicalization_version",
    "task_id",
    "run_id",
    "git_object_format",
    "candidate_git_oid",
    "candidate_tree_oid",
    "candidate_content_manifest_sha256",
    "contract_sha256",
    "package_revision",
    "package_sha256",
    "stage_graph_sha256",
    "command_manifest_sha256",
    "runtime_release_id",
    "runtime_source_git_oid",
    "runtime_manifest_sha256",
    "binary_artifact_id",
    "binary_relative_path",
    "binary_sha256",
    "binary_signature_envelope_sha256",
    "signer_key_id",
    "trust_policy_sha256",
    "workload_artifact_id",
    "workload_relative_path",
    "workload_sha256",
    "binding_sha256",
}


class ExecutionBindingValidationError(ValueError):
    """Raised when an ExecutionBinding fails schema, hash, or workspace manifest verification."""
    pass


def validate_execution_binding_schema(binding: Dict[str, Any]) -> None:
    """Validate exact 26-field ExecutionBinding schema, additionalProperties=false, RFC 8785 hash, and path safety."""
    if not isinstance(binding, dict):
        raise ExecutionBindingValidationError("INVALID_BINDING: ExecutionBinding must be a dictionary")

    actual_keys = set(binding.keys())

    # additionalProperties=false check
    extra_keys = actual_keys - REQUIRED_26_FIELDS
    if extra_keys:
        raise ExecutionBindingValidationError(f"ADDITIONAL_PROPERTIES_FORBIDDEN: Extra properties not allowed by schema: {sorted(extra_keys)}")

    # required keys check
    missing_keys = REQUIRED_26_FIELDS - actual_keys
    if missing_keys:
        raise ExecutionBindingValidationError(f"MISSING_KEYS: Missing required schema properties: {sorted(missing_keys)}")

    # Enums
    if binding["schema_version"] != "1":
        raise ExecutionBindingValidationError(f"INVALID_VALUE: schema_version must be '1', got '{binding['schema_version']}'")
    if binding["canonicalization_version"] != "RFC8785":
        raise ExecutionBindingValidationError(f"INVALID_VALUE: canonicalization_version must be 'RFC8785', got '{binding['canonicalization_version']}'")
    if binding["git_object_format"] not in ("sha1", "sha256"):
        raise ExecutionBindingValidationError(f"INVALID_VALUE: git_object_format must be 'sha1' or 'sha256', got '{binding['git_object_format']}'")

    # Identifiers
    if not IDENTIFIER_PATTERN.match(str(binding["task_id"])):
        raise ExecutionBindingValidationError(f"INVALID_IDENTIFIER: task_id '{binding['task_id']}' fails pattern ^[A-Za-z0-9_-]+$")
    if not IDENTIFIER_PATTERN.match(str(binding["run_id"])):
        raise ExecutionBindingValidationError(f"INVALID_IDENTIFIER: run_id '{binding['run_id']}' fails pattern ^[A-Za-z0-9_-]+$")

    # OID Patterns
    for field in ("candidate_git_oid", "candidate_tree_oid", "runtime_source_git_oid"):
        if not HEX_40_OR_64.match(str(binding[field])):
            raise ExecutionBindingValidationError(f"INVALID_OID: {field} must be 40-64 hex chars, got '{binding[field]}'")

    # SHA256 Patterns
    for field in (
        "candidate_content_manifest_sha256", "contract_sha256", "package_sha256",
        "stage_graph_sha256", "command_manifest_sha256", "runtime_manifest_sha256",
        "binary_sha256", "binary_signature_envelope_sha256", "trust_policy_sha256",
        "workload_sha256", "binding_sha256"
    ):
        if not HEX_64_EXACT.match(str(binding[field])):
            raise ExecutionBindingValidationError(f"INVALID_HASH: {field} must be 64 hex chars, got '{binding[field]}'")

    # Path Safety Checks for relative paths
    for path_field in ("binary_relative_path", "workload_relative_path"):
        path_str = str(binding[path_field])
        if not path_str or os.path.isabs(path_str) or path_str.startswith("/") or path_str.startswith("\\") or ":" in path_str:
            raise ExecutionBindingValidationError(f"PATH_TRAVERSAL_RISK: {path_field} '{path_str}' must be a relative path")
        if ".." in Path(path_str).parts:
            raise ExecutionBindingValidationError(f"PATH_TRAVERSAL_RISK: {path_field} '{path_str}' contains path traversal ('..')")

    # RFC 8785 SHA-256 Hash Integrity Verification
    expected_hash = binding["binding_sha256"]
    actual_hash = compute_binding_sha256(binding)
    if expected_hash.lower() != actual_hash.lower():
        raise ExecutionBindingValidationError(
            f"HASH_MISMATCH: binding_sha256 mismatch. Expected '{expected_hash}', computed '{actual_hash}'"
        )


def _compute_file_sha256(filepath: Path) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def verify_preflight_workspace_safety(binding: Dict[str, Any], workspace_abs_dir: str) -> None:
    """Verify preflight workspace existence, relative paths, and real disk binary/workload artifact presence and hash match."""
    validate_execution_binding_schema(binding)

    base = Path(workspace_abs_dir).resolve()
    if not base.exists() or not base.is_dir():
        raise ExecutionBindingValidationError(f"WORKSPACE_NOT_FOUND: Absolute workspace root '{workspace_abs_dir}' does not exist")

    # Check relative artifact paths within workspace
    for path_field, hash_field in (("binary_relative_path", "binary_sha256"), ("workload_relative_path", "workload_sha256")):
        rel_path = binding[path_field]
        artifact_path = (base / rel_path).resolve()
        try:
            artifact_path.relative_to(base)
        except ValueError:
            raise ExecutionBindingValidationError(f"PATH_TRAVERSAL_RISK: Artifact path '{rel_path}' escapes workspace '{base}'")

        if not artifact_path.exists() or not artifact_path.is_file():
            raise ExecutionBindingValidationError(f"WORKSPACE_DRIFT_DETECTED: Required artifact '{rel_path}' missing from workspace disk")

        actual_sha = _compute_file_sha256(artifact_path)
        expected_sha = binding[hash_field]
        if actual_sha.lower() != expected_sha.lower():
            raise ExecutionBindingValidationError(
                f"WORKSPACE_DRIFT_DETECTED: File '{rel_path}' content modified. Expected SHA256 '{expected_sha}', actual '{actual_sha}'"
            )


def verify_and_enforce_preflight_invalidation(repo, binding: Dict[str, Any], workspace_abs_dir: str) -> None:
    """Verify preflight binding & real disk workspace. If drift/invalidation detected, transition run to INVALIDATED."""
    run_id = binding.get("run_id")
    try:
        verify_preflight_workspace_safety(binding, workspace_abs_dir)
    except ExecutionBindingValidationError as err:
        if run_id and hasattr(repo, "transition_run_state"):
            try:
                run_rec = repo.runs.get(run_id) if hasattr(repo, "runs") else None
                current_state = run_rec.current_state if run_rec else "PREPARED"
                repo.transition_run_state(
                    run_id=run_id,
                    expected_current_state=current_state,
                    new_state="INVALIDATED",
                    idempotency_key=f"idemp-invalidation-{run_id}",
                    payload={"invalidation_reason": str(err)}
                )
            except Exception:
                pass
        raise err
