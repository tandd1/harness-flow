"""
harness/tests/unit/test_execution_binding_verifier.py

Unit test suite for RFC 8785 canonical serializer & ExecutionBinding preflight verifier (WP3).
"""

import pytest
from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import (
    FakePostgresLifecycleRepository,
)
from nautilus_harness_runtime.serializers.jcs_rfc8785 import (
    canonicalize_rfc8785,
    compute_binding_sha256,
)
from nautilus_harness_runtime.verifiers.execution_binding_verifier import (
    ExecutionBindingValidationError,
    validate_execution_binding_schema,
    verify_and_enforce_preflight_invalidation,
    verify_preflight_workspace_safety,
)


def make_valid_26_field_binding():
    binding = {
        "schema_version": "1",
        "canonicalization_version": "RFC8785",
        "task_id": "TASK-WP3-100",
        "run_id": "RUN-WP3-100",
        "git_object_format": "sha1",
        "candidate_git_oid": "a" * 40,
        "candidate_tree_oid": "b" * 40,
        "candidate_content_manifest_sha256": "c" * 64,
        "contract_sha256": "c" * 64,
        "package_revision": "rev-1",
        "package_sha256": "d" * 64,
        "stage_graph_sha256": "e" * 64,
        "command_manifest_sha256": "f" * 64,
        "runtime_release_id": "NHR-1.3.2",
        "runtime_source_git_oid": "a" * 40,
        "runtime_manifest_sha256": "b" * 64,
        "binary_artifact_id": "nautilus-harness-runtime-win64",
        "binary_relative_path": "bin/nhr.exe",
        "binary_sha256": "c" * 64,
        "binary_signature_envelope_sha256": "d" * 64,
        "signer_key_id": "key-gov-primary",
        "trust_policy_sha256": "e" * 64,
        "workload_artifact_id": "workload-core",
        "workload_relative_path": "bin/workload.exe",
        "workload_sha256": "f" * 64,
    }
    binding["binding_sha256"] = compute_binding_sha256(binding)
    return binding


def test_jcs_rfc8785_number_exponent_formatting():
    """Verify exact RFC 8785 / ES6 float exponent serialization vectors."""
    assert canonicalize_rfc8785(1e-6) == b"0.000001"
    assert canonicalize_rfc8785(1e20) == b"100000000000000000000"
    assert canonicalize_rfc8785(9007199254740992.0) == b"9007199254740992"
    assert canonicalize_rfc8785(9007199254740994.0) == b"9007199254740994"
    assert canonicalize_rfc8785(1e-7) == b"1e-7"
    assert canonicalize_rfc8785(1e21) == b"1e+21"
    assert canonicalize_rfc8785(1e30) == b"1e+30"
    assert canonicalize_rfc8785(-0.0) == b"0"
    assert canonicalize_rfc8785(1.0) == b"1"
    assert canonicalize_rfc8785(3.14159) == b"3.14159"


def test_jcs_rfc8785_utf16_code_unit_key_sorting():
    """Verify UTF-16 code unit key sorting per RFC 8785 Section 3.2.3."""
    data = {"z": 1, "a": "hello", "\uFFFF": "max_bmp", "m": [3, 2, 1], "b": True, "c": None}
    canonical_bytes = canonicalize_rfc8785(data)
    assert canonical_bytes == b'{"a":"hello","b":true,"c":null,"m":[3,2,1],"z":1,"\xef\xbf\xbf":"max_bmp"}'


def test_compute_binding_sha256_reproducibility():
    binding1 = make_valid_26_field_binding()
    hash1 = binding1["binding_sha256"]
    assert len(hash1) == 64

    # Re-computing hash over dictionary with binding_sha256 present returns exact same hash
    assert compute_binding_sha256(binding1) == hash1


def test_validate_execution_binding_schema_success():
    binding = make_valid_26_field_binding()
    validate_execution_binding_schema(binding)


def test_validate_execution_binding_schema_failures():
    binding = make_valid_26_field_binding()

    # 1. Missing required key
    missing_key = dict(binding)
    del missing_key["candidate_git_oid"]
    missing_key["binding_sha256"] = compute_binding_sha256(missing_key)
    with pytest.raises(ExecutionBindingValidationError) as exc:
        validate_execution_binding_schema(missing_key)
    assert "MISSING_KEYS" in str(exc.value)

    # 2. additionalProperties=false check: extra key forbidden
    extra_property = dict(binding)
    extra_property["extra_unauthorized_key"] = "forbidden"
    extra_property["binding_sha256"] = compute_binding_sha256(extra_property)
    with pytest.raises(ExecutionBindingValidationError) as exc:
        validate_execution_binding_schema(extra_property)
    assert "ADDITIONAL_PROPERTIES_FORBIDDEN" in str(exc.value)

    # 3. Invalid version
    bad_version = dict(binding)
    bad_version["canonicalization_version"] = "JCS1"
    bad_version["binding_sha256"] = compute_binding_sha256(bad_version)
    with pytest.raises(ExecutionBindingValidationError) as exc:
        validate_execution_binding_schema(bad_version)
    assert "RFC8785" in str(exc.value)

    # 4. Hash mismatch
    bad_hash = dict(binding)
    bad_hash["binding_sha256"] = "0" * 64
    with pytest.raises(ExecutionBindingValidationError) as exc:
        validate_execution_binding_schema(bad_hash)
    assert "HASH_MISMATCH" in str(exc.value)

    # 5. Path traversal in binary_relative_path
    bad_path = dict(binding)
    bad_path["binary_relative_path"] = "../etc/passwd"
    bad_path["binding_sha256"] = compute_binding_sha256(bad_path)
    with pytest.raises(ExecutionBindingValidationError) as exc:
        validate_execution_binding_schema(bad_path)
    assert "PATH_TRAVERSAL_RISK" in str(exc.value)


def test_verify_preflight_real_disk_artifact_drift(tmp_path):
    import hashlib

    bin_file = tmp_path / "bin" / "nhr.exe"
    workload_file = tmp_path / "bin" / "workload.exe"
    bin_file.parent.mkdir(parents=True)

    bin_content = b"binary_executable_v1"
    workload_content = b"workload_executable_v1"
    bin_file.write_bytes(bin_content)
    workload_file.write_bytes(workload_content)

    bin_sha = hashlib.sha256(bin_content).hexdigest()
    workload_sha = hashlib.sha256(workload_content).hexdigest()

    binding = make_valid_26_field_binding()
    binding["binary_relative_path"] = "bin/nhr.exe"
    binding["binary_sha256"] = bin_sha
    binding["workload_relative_path"] = "bin/workload.exe"
    binding["workload_sha256"] = workload_sha
    binding["binding_sha256"] = compute_binding_sha256(binding)

    # Happy path: artifacts match on disk
    verify_preflight_workspace_safety(binding, str(tmp_path))

    # Drift: Modify workload artifact on disk -> triggers invalidation
    workload_file.write_bytes(b"modified_workload")
    repo = FakePostgresLifecycleRepository()
    repo.create_task("TASK-WP3-100", "OWNER_APPROVED")
    repo.create_run("RUN-WP3-100", "TASK-WP3-100", "PREPARED")

    with pytest.raises(ExecutionBindingValidationError) as exc_info:
        verify_and_enforce_preflight_invalidation(repo, binding, str(tmp_path))
    assert "WORKSPACE_DRIFT_DETECTED" in str(exc_info.value)
    assert repo.runs["RUN-WP3-100"].current_state == "INVALIDATED"
