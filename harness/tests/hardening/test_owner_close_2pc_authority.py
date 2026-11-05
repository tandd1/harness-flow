"""
harness/tests/hardening/test_owner_close_2pc_authority.py

Adversarial and hardening tests for Harness 2PC Owner Authority using Ed25519 Asymmetric Cryptography:
1. Agent self-created approval JSON (without signature) is strictly rejected (Anti-Simulation).
2. Unauthorized caller OS identity is rejected.
3. Forged signature using an unauthorized keypair is cryptographically rejected.
4. Tampered approval payload (any field altered after signing) invalidates signature.
5. Task-owned files modified after prepare fail with tree hash mismatch.
6. Task-owned files modified after approval fail with approved tree hash mismatch.
7. Tampered evidence receipts are detected and rejected by SealVerifier.
8. Pipeline script cannot self-approve without authentic Owner attestation.
9. Valid Owner Ed25519 signature succeeds, updates SOT, and seal is idempotent.
10. CLI close seal action strictly fails closed without authentic Owner signature.
"""

import os
import json
import hashlib
import uuid
import pytest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

from nautilus_harness_runtime.owner_close_service import OwnerCloseService
from nautilus_harness_runtime.checkpoint_store import CheckpointStore
from nautilus_harness_runtime.models.checkpoint import Checkpoint, StageState
from nautilus_harness_runtime.errors import PolicyViolationError, SealVerificationError
from nautilus_harness_runtime.seal_verifier import SealVerifier
from scripts.sign_approval import canonicalize_approval_payload


def _generate_test_keypair():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    return priv, pub


def _bind_test_key_pin(monkeypatch, pub_key):
    pub_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fp = hashlib.sha256(pub_bytes).hexdigest().lower()
    monkeypatch.setenv("HARNESS_OWNER_PUBLIC_KEY_PIN", fp)
    return fp


def _setup_task_environment(tmp_path: Path, task_id="TASK-2PC"):
    reports_dir = tmp_path / "reports" / task_id / "run_1"
    reports_dir.mkdir(parents=True, exist_ok=True)

    contract = {
        "task_id": task_id,
        "program_id": "NHR-1",
        "phase_id": task_id,
        "task_kind": "PRODUCT_RUNTIME_CHANGE",
        "objective": "Test 2PC Owner Authority",
        "execution_mode": "AUTHORING",
        "allowed_paths": ["src/**"],
        "forbidden_paths": [],
        "allowed_databases": [],
        "input_commits": {"approved_execution_input_commit": "c1", "pre_run_approval_commit": "c1"},
        "verification_command_ids": [],
        "repair_policy": {"auto_repair_allowed": False, "max_repair_iterations": 0, "allowed_paths": [], "forbidden_paths": []},
        "goal_contract": {
            "goal_id": "G-1",
            "completion_mode": "STRICT_ALL_GATES",
            "required_metrics": {},
            "forbidden_artifact_values": [],
            "phase_validator": {"argv": []},
            "repair": {"max_iterations": 0, "allowed_paths": []}
        },
        "successor_dependencies": [],
        "closure_mode": "STRICT_ENFORCED"
    }
    pkg_dir = tmp_path / "phase_packages" / task_id / "v1.0.0"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    with open(pkg_dir / "task_contract.json", "w") as f:
        json.dump(contract, f)

    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "app.py").write_text("print('hello')\n", encoding="utf-8")

    tree_hash = OwnerCloseService(tmp_path)._get_tree_hash(["src/app.py"])

    stages = {
        "preflight": StageState(status="PASS", attempt=1),
        "prepare": StageState(status="PASS", attempt=1),
        "verify": StageState(status="PASS", attempt=1),
        "seal": StageState(status="PASS", attempt=1),
    }
    checkpoint = Checkpoint(
        checkpoint_schema_version="1.0",
        stage_graph_version="1.0",
        task_id=task_id,
        run_id="run_1",
        run_status="READY_FOR_FINAL_COMMIT",
        stages=stages,
        worktree_head_at_execution="c1",
        validator_hashes={"prepared_tree_manifest_hash": tree_hash},
    )
    CheckpointStore(reports_dir).save_checkpoint(checkpoint)

    # run_seal.json
    seal_data = {
        "task_id": task_id,
        "run_id": "run_1",
        "checkpoint_status": "READY_FOR_FINAL_COMMIT",
    }
    seal_path = reports_dir / "run_seal.json"
    with open(seal_path, "w", encoding="utf-8") as f:
        json.dump(seal_data, f)

    seal_sha = hashlib.sha256(seal_path.read_bytes()).hexdigest()

    # SOT template
    sot_dir = tmp_path / "docs" / "governance" / "phase_source_of_truth"
    sot_dir.mkdir(parents=True, exist_ok=True)
    (sot_dir / f"{task_id}.yaml").write_text("status: IMPLEMENTED_NOT_CLOSED\n", encoding="utf-8")

    return reports_dir, seal_path, seal_sha, tree_hash


def test_agent_self_created_approval_rejected(monkeypatch):
    """An agent-synthesized approval JSON without Owner signature must be rejected."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, _ = _setup_task_environment(tmp_path, "TASK-SIM")

        approval_file = tmp_path / "agent_mock_approval.json"
        agent_payload = {
            "schema_version": "2.0.0",
            "owner_execution_approved": True,
            "phase_id": "TASK-SIM",
            "task_id": "TASK-SIM",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "approved_by": "owner",
        }
        approval_file.write_text(json.dumps(agent_payload), encoding="utf-8")

        _, pub = _generate_test_keypair()
        closer = OwnerCloseService(tmp_path, public_key=pub)
        monkeypatch.setattr("getpass.getuser", lambda: "daodu")

        with pytest.raises(PolicyViolationError) as exc_info:
            closer.close_phase("TASK-SIM", action="seal", approval_path=approval_file)

        assert "OWNER_AUTH_REJECTED" in str(exc_info.value)
        assert "missing 'owner_signature_ed25519'" in str(exc_info.value)


def test_caller_identity_unauthorized_rejected(monkeypatch):
    """A caller whose OS user is not in owner allowlist must fail-closed."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, _ = _setup_task_environment(tmp_path, "TASK-UNAUTH")

        approval_file = tmp_path / "approval.json"
        approval_file.write_text(json.dumps({"owner_execution_approved": True, "phase_id": "TASK-UNAUTH"}), encoding="utf-8")

        _, pub = _generate_test_keypair()
        closer = OwnerCloseService(tmp_path, public_key=pub)

        monkeypatch.setattr("getpass.getuser", lambda: "malicious_actor")

        with pytest.raises(PolicyViolationError) as exc_info:
            closer.close_phase("TASK-UNAUTH", action="seal", approval_path=approval_file)

        assert "OWNER_AUTH_REQUIRED" in str(exc_info.value)


def test_forged_ed25519_signature_rejected(monkeypatch):
    """An agent using its own generated keypair cannot forge an Owner signature."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, tree_hash = _setup_task_environment(tmp_path, "TASK-FORGE")

        owner_priv, owner_pub = _generate_test_keypair()
        attacker_priv, attacker_pub = _generate_test_keypair()

        closer = OwnerCloseService(tmp_path, public_key=owner_pub)
        _bind_test_key_pin(monkeypatch, owner_pub)
        monkeypatch.setattr("getpass.getuser", lambda: "daodu")

        approval_file = tmp_path / "forged_approval.json"
        payload = {
            "approval_schema_version": "2.0.0",
            "owner_execution_approved": True,
            "phase_id": "TASK-FORGE",
            "task_id": "TASK-FORGE",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "candidate_commit": "c1",
            "candidate_tree_hash": tree_hash,
            "nonce": uuid.uuid4().hex,
        }
        # Attacker signs with attacker private key
        canonical_bytes = canonicalize_approval_payload(payload)
        forged_sig = attacker_priv.sign(canonical_bytes).hex()
        payload["owner_signature_ed25519"] = forged_sig
        approval_file.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(PolicyViolationError) as exc_info:
            closer.close_phase("TASK-FORGE", action="seal", approval_path=approval_file)

        assert "OWNER_AUTH_REJECTED" in str(exc_info.value)
        assert "Ed25519 signature verification failed" in str(exc_info.value)


def test_tampered_approval_payload_invalidates_signature(monkeypatch):
    """Any alteration of the approved payload invalidates the cryptographic signature."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, tree_hash = _setup_task_environment(tmp_path, "TASK-TAMPER")

        owner_priv, owner_pub = _generate_test_keypair()
        closer = OwnerCloseService(tmp_path, public_key=owner_pub)
        _bind_test_key_pin(monkeypatch, owner_pub)
        monkeypatch.setattr("getpass.getuser", lambda: "daodu")

        approval_file = tmp_path / "tampered_approval.json"
        payload = {
            "approval_schema_version": "2.0.0",
            "owner_execution_approved": True,
            "phase_id": "TASK-TAMPER",
            "task_id": "TASK-TAMPER",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "candidate_commit": "c1",
            "candidate_tree_hash": tree_hash,
            "nonce": uuid.uuid4().hex,
        }
        # Valid signature on original payload
        canonical_bytes = canonicalize_approval_payload(payload)
        valid_sig = owner_priv.sign(canonical_bytes).hex()
        payload["owner_signature_ed25519"] = valid_sig

        # Now tamper with payload (change seal SHA)
        payload["approved_run_seal_sha256"] = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        approval_file.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(PolicyViolationError) as exc_info:
            closer.close_phase("TASK-TAMPER", action="seal", approval_path=approval_file)

        assert "OWNER_AUTH_REJECTED" in str(exc_info.value)
        assert "Ed25519 signature verification failed" in str(exc_info.value)


def test_candidate_modified_after_prepare_rejected(monkeypatch):
    """If task-owned files change after prepare, tree hash mismatch must fail-closed."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, orig_tree_hash = _setup_task_environment(tmp_path, "TASK-TAMPER-SRC")

        owner_priv, owner_pub = _generate_test_keypair()
        closer = OwnerCloseService(tmp_path, public_key=owner_pub)
        _bind_test_key_pin(monkeypatch, owner_pub)

        monkeypatch.setattr("getpass.getuser", lambda: "daodu")
        monkeypatch.setattr("nautilus_harness_runtime.git_service.GitService.assert_clean_worktree", lambda self, msg="": None)
        monkeypatch.setattr("nautilus_harness_runtime.git_service.GitService.get_git_head", lambda self: "c1")
        monkeypatch.setattr("subprocess.run", lambda *args, **kwargs: MagicMock(returncode=0, stdout=""))

        payload = {
            "approval_schema_version": "2.0.0",
            "owner_execution_approved": True,
            "phase_id": "TASK-TAMPER-SRC",
            "task_id": "TASK-TAMPER-SRC",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "candidate_commit": "c1",
            "candidate_tree_hash": orig_tree_hash,
            "nonce": uuid.uuid4().hex,
        }
        sig = owner_priv.sign(canonicalize_approval_payload(payload)).hex()
        payload["owner_signature_ed25519"] = sig
        approval_file = tmp_path / "approval.json"
        approval_file.write_text(json.dumps(payload), encoding="utf-8")

        # Tamper with source file after prepare
        (tmp_path / "src" / "app.py").write_text("print('tampered after prepare!')\n", encoding="utf-8")

        with pytest.raises(PolicyViolationError) as exc_info:
            closer.close_phase("TASK-TAMPER-SRC", action="seal", approval_path=approval_file)

        assert "CLOSE_PREPARED_TREE_MISMATCH" in str(exc_info.value)


def test_tampered_evidence_receipt_detected(monkeypatch):
    """If an indexed evidence receipt is modified/tampered after sealing, seal verification must fail."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, _ = _setup_task_environment(tmp_path, "TASK-TAMPER-RECEIPT")

        evidence_file = reports_dir / "my_check_receipt.json"
        evidence_file.write_text(json.dumps({"exit_code": 0, "verdict": "PASS"}), encoding="utf-8")
        evidence_sha = hashlib.sha256(evidence_file.read_bytes()).hexdigest()

        manifest_path = reports_dir / "evidence_manifest.json"
        manifest_data = {
            "files": {
                "my_check_receipt.json": {"sha256": evidence_sha}
            }
        }
        manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")

        verifier = SealVerifier(reports_dir, tmp_path)
        assert verifier.verify_seal(seal_path, seal_sha) is True

        # Tamper with the evidence receipt
        evidence_file.write_text(json.dumps({"exit_code": 0, "verdict": "TAMPERED"}), encoding="utf-8")

        with pytest.raises(SealVerificationError) as exc_info:
            verifier.verify_seal(seal_path, seal_sha)

        assert "Evidence file tamper detected" in str(exc_info.value)


def test_pipeline_script_cannot_self_approve():
    """Verify that harness_pipeline.ps1 has NO automated self-approval or mock owner commits."""
    repo_root = Path(__file__).resolve().parent.parent.parent.parent
    script_path = repo_root / "scripts" / "harness_pipeline.ps1"
    assert script_path.exists(), f"harness_pipeline.ps1 must exist at {script_path}"
    content = script_path.read_text(encoding="utf-8")

    assert 'approved_by = "owner"' not in content, "Pipeline must NOT synthesize approval with approved_by = 'owner'"
    assert "approve seal hash for" not in content, "Pipeline must NOT commit mock approval on behalf of Owner"
    assert "AWAITING_OWNER_APPROVAL" in content, "Pipeline must halt and await Owner approval when not provided"
    assert "sign_approval.py" in content, "Pipeline must direct Owner to sign using sign_approval.py"

    # Assert non-zero exit code when awaiting approval (caller cannot interpret as success)
    await_idx = content.find("AWAITING_OWNER_APPROVAL")
    branch_content = content[await_idx:await_idx + 2500]
    assert "exit 2" in branch_content, "Pipeline must exit with non-zero exit code 2 when awaiting approval"
    assert "exit 0" not in branch_content, "Pipeline must NOT exit 0 when approval is missing"


def test_valid_owner_ed25519_signature_succeeds_and_is_idempotent(monkeypatch):
    """Valid Owner Ed25519 signature succeeds, updates SOT to CLOSED_WITH_EVIDENCE, and subsequent seal is idempotent."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, tree_hash = _setup_task_environment(tmp_path, "TASK-VALID-ED25519")

        owner_priv, owner_pub = _generate_test_keypair()
        closer = OwnerCloseService(tmp_path, public_key=owner_pub)
        _bind_test_key_pin(monkeypatch, owner_pub)

        monkeypatch.setattr("getpass.getuser", lambda: "daodu")
        monkeypatch.setattr("nautilus_harness_runtime.git_service.GitService.assert_clean_worktree", lambda self, msg="": None)
        monkeypatch.setattr("nautilus_harness_runtime.git_service.GitService.get_git_head", lambda self: "c1")
        monkeypatch.setattr("subprocess.run", lambda *args, **kwargs: MagicMock(returncode=0, stdout=""))
        monkeypatch.setattr("nautilus_harness_runtime.seal_verifier.SealVerifier.verify_seal", lambda self, p, s: True)
        monkeypatch.setattr("nautilus_harness_runtime.application.documentation_impact_service.DocumentationImpactService.detect_and_validate_impacts", lambda self, t, r: None)

        payload = {
            "approval_schema_version": "2.0.0",
            "owner_execution_approved": True,
            "phase_id": "TASK-VALID-ED25519",
            "task_id": "TASK-VALID-ED25519",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "candidate_commit": "c1",
            "candidate_tree_hash": tree_hash,
            "nonce": uuid.uuid4().hex,
        }
        sig = owner_priv.sign(canonicalize_approval_payload(payload)).hex()
        payload["owner_signature_ed25519"] = sig
        approval_file = tmp_path / "valid_approval.json"
        approval_file.write_text(json.dumps(payload), encoding="utf-8")

        # 1. Execute close seal
        success = closer.close_phase("TASK-VALID-ED25519", action="seal", approval_path=approval_file)
        assert success is True

        # Verify SOT updated to CLOSED_WITH_EVIDENCE
        sot_content = (tmp_path / "docs" / "governance" / "phase_source_of_truth" / "TASK-VALID-ED25519.yaml").read_text(encoding="utf-8")
        assert "status: CLOSED_WITH_EVIDENCE" in sot_content

        # 2. Idempotency test: calling seal again returns True without error
        success_idempotent = closer.close_phase("TASK-VALID-ED25519", action="seal", approval_path=approval_file)
        assert success_idempotent is True


def test_cli_seal_with_unauthenticated_approval_rejected(monkeypatch):
    """CLI close seal action strictly rejects unsigned approval artifact during non-interactive runs."""
    from nautilus_harness_runtime.cli import main
    import sys

    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, tree_hash = _setup_task_environment(tmp_path, "TASK-CLI-REJECT")

        owner_priv, owner_pub = _generate_test_keypair()
        # Write public key to config
        config_dir = tmp_path / "harness" / "config"
        config_dir.mkdir(parents=True, exist_ok=True)
        pub_pem = owner_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        (config_dir / "owner_public_key.pem").write_bytes(pub_pem)
        pub_sha = hashlib.sha256(pub_pem).hexdigest()
        monkeypatch.setenv("HARNESS_OWNER_PUBLIC_KEY_PIN", pub_sha)

        # Unsigned approval file
        approval_file = tmp_path / "mock_approval.json"
        payload = {
            "owner_execution_approved": True,
            "phase_id": "TASK-CLI-REJECT",
            "task_id": "TASK-CLI-REJECT",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "candidate_commit": "c1",
            "candidate_tree_hash": tree_hash,
        }
        approval_file.write_text(json.dumps(payload), encoding="utf-8")

        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
        monkeypatch.setattr("getpass.getuser", lambda: "daodu")
        monkeypatch.setenv("HARNESS_ROOT_DIR", str(tmp_path))

        test_args = [
            "harness-cli",
            "close",
            "--task", "TASK-CLI-REJECT",
            "--action", "seal",
            "--approval", str(approval_file),
        ]
        monkeypatch.setattr(sys, "argv", test_args)

        with pytest.raises(PolicyViolationError) as exc_info:
            main()

        assert "OWNER_AUTH_REJECTED" in str(exc_info.value)


def test_owner_approval_full_roundtrip_sign_and_seal(monkeypatch):
    """
    End-to-End Roundtrip:
    1. Scaffold approval JSON template.
    2. Owner signs with sign_approval() using passphrase-protected Ed25519 private key.
    3. verify_approval() cryptographically confirms the signature over RFC 8785 canonical bytes.
    4. OwnerCloseService.close_phase(action='seal') verifies and seals the run.
    """
    from scripts.sign_approval import generate_keypair, sign_approval, verify_approval

    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, tree_hash = _setup_task_environment(tmp_path, "TASK-ROUNDTRIP")

        priv_path = tmp_path / "keys" / "owner_priv.pem"
        pub_path = tmp_path / "keys" / "owner_pub.pem"
        passphrase = "SecretOwnerPassphrase123!"
        generate_keypair(priv_path, pub_path, passphrase=passphrase)

        approval_file = tmp_path / "TASK-ROUNDTRIP_APPROVAL.json"
        approval_data = {
            "task_id": "TASK-ROUNDTRIP",
            "phase_id": "TASK-ROUNDTRIP",
            "task_contract_version": "1.0",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "candidate_commit": "c1",
            "candidate_tree_hash": tree_hash,
            "allowed_paths": ["src/**"],
            "signer_identity": "owner@nautilus.internal",
            "owner_execution_approved": True,
        }
        approval_file.write_text(json.dumps(approval_data, indent=2), encoding="utf-8")

        # Sign using sign_approval
        sig = sign_approval(approval_file, private_key_path=priv_path, passphrase=passphrase)
        assert sig is not None and len(sig) == 128

        # Set mandatory trust anchor PIN and path
        monkeypatch.setenv("HARNESS_OWNER_PUBLIC_KEY_PATH", str(pub_path))
        pub_sha = hashlib.sha256(pub_path.read_bytes()).hexdigest()
        monkeypatch.setenv("HARNESS_OWNER_PUBLIC_KEY_PIN", pub_sha)

        # Verify using verify_approval
        assert verify_approval(approval_file, public_key_path=pub_path) is True

        # Now test verification inside OwnerCloseService with HARNESS_OWNER_PUBLIC_KEY_PATH and mandatory PIN
        closer = OwnerCloseService(tmp_path)
        closer._get_git_changed_files = MagicMock(return_value=[])
        closer._assert_no_background_writers = MagicMock()
        monkeypatch.setattr(closer, "_get_git_head", lambda: "c1")
        monkeypatch.setattr("nautilus_harness_runtime.git_service.GitService.get_git_head", lambda self: "c1")
        monkeypatch.setattr("nautilus_harness_runtime.git_service.GitService.assert_clean_worktree", lambda self, msg: None)
        monkeypatch.setattr("nautilus_harness_runtime.seal_verifier.SealVerifier.verify_seal", lambda self, p, s: True)
        monkeypatch.setattr("subprocess.run", lambda *a, **k: MagicMock(returncode=0, stdout=""))

        success = closer.close_phase("TASK-ROUNDTRIP", action="seal", approval_path=approval_file)
        assert success is True
        sot_content = (tmp_path / "docs" / "governance" / "phase_source_of_truth" / "TASK-ROUNDTRIP.yaml").read_text(encoding="utf-8")
        assert "status: CLOSED_WITH_EVIDENCE" in sot_content


def test_missing_pin_fails_closed_with_pin_required(monkeypatch):
    """When public key is resolved without HARNESS_OWNER_PUBLIC_KEY_PIN, seal strictly fails closed."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, tree_hash = _setup_task_environment(tmp_path, "TASK-MISSING-PIN")

        priv_path = tmp_path / "keys" / "owner_priv.pem"
        pub_path = tmp_path / "keys" / "owner_pub.pem"
        from scripts.sign_approval import generate_keypair
        generate_keypair(priv_path, pub_path, insecure_no_passphrase=True)

        monkeypatch.setenv("HARNESS_OWNER_PUBLIC_KEY_PATH", str(pub_path))
        monkeypatch.delenv("HARNESS_OWNER_PUBLIC_KEY_PIN", raising=False)

        closer = OwnerCloseService(tmp_path)
        approval_file = tmp_path / "appr.json"
        approval_file.write_text(json.dumps({
            "owner_execution_approved": True,
            "task_id": "TASK-MISSING-PIN",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "owner_signature_ed25519": "00" * 64,
        }), encoding="utf-8")

        with pytest.raises(PolicyViolationError) as exc_info:
            closer.close_phase("TASK-MISSING-PIN", action="seal", approval_path=approval_file)

        assert "OWNER_PUBLIC_KEY_PIN_REQUIRED" in str(exc_info.value)


def test_substitute_key_outside_repo_fails_with_pin_mismatch(monkeypatch):
    """When an attacker places a substitute public key outside the repo,
    it is strictly rejected because its fingerprint does not match HARNESS_OWNER_PUBLIC_KEY_PIN."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, tree_hash = _setup_task_environment(tmp_path, "TASK-SUBSTITUTE-KEY")

        # Legitimate owner pinned fingerprint
        legit_priv, legit_pub = _generate_test_keypair()
        legit_pub_pem = legit_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        legit_pin = hashlib.sha256(legit_pub_pem).hexdigest()
        monkeypatch.setenv("HARNESS_OWNER_PUBLIC_KEY_PIN", legit_pin)

        # Attacker substitutes key outside the repo
        fake_priv, fake_pub = _generate_test_keypair()
        fake_pub_pem = fake_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        external_key_file = tmp_path / "external_keys" / "owner_public_key.pem"
        external_key_file.parent.mkdir(parents=True, exist_ok=True)
        external_key_file.write_bytes(fake_pub_pem)
        monkeypatch.setenv("HARNESS_OWNER_PUBLIC_KEY_PATH", str(external_key_file))

        closer = OwnerCloseService(tmp_path)
        approval_file = tmp_path / "appr.json"
        approval_file.write_text(json.dumps({
            "owner_execution_approved": True,
            "task_id": "TASK-SUBSTITUTE-KEY",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "owner_signature_ed25519": "00" * 64,
        }), encoding="utf-8")

        with pytest.raises(PolicyViolationError) as exc_info:
            closer.close_phase("TASK-SUBSTITUTE-KEY", action="seal", approval_path=approval_file)

        assert "OWNER_PUBLIC_KEY_PIN_MISMATCH" in str(exc_info.value)


def test_encrypted_private_key_cannot_be_used_without_passphrase():
    """Private key encrypted with passphrase strictly raises PermissionError when agent tries to use it without passphrase."""
    from scripts.sign_approval import generate_keypair, load_private_key

    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        priv_path = tmp_path / "priv.pem"
        pub_path = tmp_path / "pub.pem"
        generate_keypair(priv_path, pub_path, passphrase="SecureHumanPassphrase456!")

        # Attempt to load without passphrase non-interactively
        with pytest.raises(PermissionError) as exc_info:
            load_private_key(priv_path, passphrase=None)

        assert "OWNER_PRIVATE_KEY_PROTECTED" in str(exc_info.value)


def test_candidate_overwriting_public_key_rejected(monkeypatch):
    """If candidate branch/workspace touches owner_public_key.pem without an authorized pin, seal strictly fails closed."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, tree_hash = _setup_task_environment(tmp_path, "TASK-CANDIDATE-TAMPER")

        attacker_priv, attacker_pub = _generate_test_keypair()
        config_dir = tmp_path / "harness" / "config"
        config_dir.mkdir(parents=True, exist_ok=True)
        pub_pem = attacker_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        (config_dir / "owner_public_key.pem").write_bytes(pub_pem)

        closer = OwnerCloseService(tmp_path)
        # Mock candidate tampering detection to report that owner_public_key.pem was modified in worktree
        monkeypatch.setattr(closer, "_is_candidate_tampering_file", lambda rel_p: True)

        # Clear any environment pin and isolate home directory
        fake_home = tmp_path / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(Path, "home", lambda: fake_home)
        monkeypatch.delenv("HARNESS_OWNER_PUBLIC_KEY_PIN", raising=False)
        monkeypatch.delenv("HARNESS_OWNER_PUBLIC_KEY_PEM", raising=False)
        monkeypatch.delenv("HARNESS_OWNER_PUBLIC_KEY_PATH", raising=False)

        approval_file = tmp_path / "tampered_approval.json"
        approval_file.write_text(json.dumps({
            "owner_execution_approved": True,
            "task_id": "TASK-CANDIDATE-TAMPER",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "owner_signature_ed25519": "00" * 64,
        }), encoding="utf-8")

        with pytest.raises(PolicyViolationError) as exc_info:
            closer.close_phase("TASK-CANDIDATE-TAMPER", action="seal", approval_path=approval_file)

        assert "OWNER_TRUST_ANCHOR_MUTATED" in str(exc_info.value)


def test_pinned_public_key_fingerprint_mismatch_rejected(monkeypatch):
    """If HARNESS_OWNER_PUBLIC_KEY_PIN does not match the actual public key, seal verification fails closed."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, tree_hash = _setup_task_environment(tmp_path, "TASK-PIN-MISMATCH")

        priv, pub = _generate_test_keypair()
        pub_pem = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        (tmp_path / "harness" / "config").mkdir(parents=True, exist_ok=True)
        (tmp_path / "harness" / "config" / "owner_public_key.pem").write_bytes(pub_pem)

        # Pin wrong hash
        monkeypatch.setenv("HARNESS_OWNER_PUBLIC_KEY_PIN", "deadbeef" * 8)
        monkeypatch.delenv("HARNESS_OWNER_PUBLIC_KEY_PEM", raising=False)
        monkeypatch.delenv("HARNESS_OWNER_PUBLIC_KEY_PATH", raising=False)

        closer = OwnerCloseService(tmp_path)
        approval_file = tmp_path / "appr.json"
        approval_file.write_text(json.dumps({
            "owner_execution_approved": True,
            "task_id": "TASK-PIN-MISMATCH",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "owner_signature_ed25519": "00" * 64,
        }), encoding="utf-8")

        with pytest.raises(PolicyViolationError) as exc_info:
            closer.close_phase("TASK-PIN-MISMATCH", action="seal", approval_path=approval_file)

        assert "OWNER_PUBLIC_KEY_PIN_MISMATCH" in str(exc_info.value)


def test_dependency_injected_public_key_enforces_pin_and_fails_if_unpinned_or_mismatched(monkeypatch):
    """Dependency-injected public_key MUST strictly enforce HARNESS_OWNER_PUBLIC_KEY_PIN (cannot bypass trust anchor)."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        reports_dir, seal_path, seal_sha, tree_hash = _setup_task_environment(tmp_path, "TASK-DI-PIN")

        priv, pub = _generate_test_keypair()
        approval_file = tmp_path / "appr.json"
        approval_file.write_text(json.dumps({
            "owner_execution_approved": True,
            "task_id": "TASK-DI-PIN",
            "approved_run_id": "run_1",
            "approved_run_seal_sha256": seal_sha,
            "owner_signature_ed25519": "00" * 64,
        }), encoding="utf-8")

        # 1. DI with no PIN set -> fail closed with OWNER_PUBLIC_KEY_PIN_REQUIRED
        monkeypatch.delenv("HARNESS_OWNER_PUBLIC_KEY_PIN", raising=False)
        closer_unpinned = OwnerCloseService(tmp_path, public_key=pub)
        with pytest.raises(PolicyViolationError) as exc_unpinned:
            closer_unpinned.close_phase("TASK-DI-PIN", action="seal", approval_path=approval_file)
        assert "OWNER_PUBLIC_KEY_PIN_REQUIRED" in str(exc_unpinned.value)

        # 2. DI with mismatched PIN -> fail closed with OWNER_PUBLIC_KEY_PIN_MISMATCH
        monkeypatch.setenv("HARNESS_OWNER_PUBLIC_KEY_PIN", "deadbeef" * 8)
        closer_mismatched = OwnerCloseService(tmp_path, public_key=pub)
        with pytest.raises(PolicyViolationError) as exc_mismatched:
            closer_mismatched.close_phase("TASK-DI-PIN", action="seal", approval_path=approval_file)
        assert "OWNER_PUBLIC_KEY_PIN_MISMATCH" in str(exc_mismatched.value)

        # 3. DI with correct PIN -> passes pin check and proceeds to signature verification
        pub_bytes = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        correct_pin = hashlib.sha256(pub_bytes).hexdigest()
        monkeypatch.setenv("HARNESS_OWNER_PUBLIC_KEY_PIN", correct_pin)
        closer_valid_pin = OwnerCloseService(tmp_path, public_key=pub)
        # Will fail at signature verification because signature is invalid "00"*64, proving pin check passed!
        with pytest.raises(PolicyViolationError) as exc_sig:
            closer_valid_pin.close_phase("TASK-DI-PIN", action="seal", approval_path=approval_file)
        assert "Ed25519 signature verification failed" in str(exc_sig.value)


def test_tree_hash_framed_encoding_prevents_boundary_collision():
    """Framed encoding (<path>\\0<len>\\0<content>\\0) prevents path/content boundary ambiguity."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        closer = OwnerCloseService(tmp_path)

        # Scenario 1: Path "foo" with content "bar" vs Path "foob" with content "ar"
        f1 = tmp_path / "foo"
        f1.write_bytes(b"bar")
        hash1 = closer._get_tree_hash(["foo"])

        f1.unlink()
        f2 = tmp_path / "foob"
        f2.write_bytes(b"ar")
        hash2 = closer._get_tree_hash(["foob"])

        assert hash1 != hash2, f"Boundary collision detected! {hash1} == {hash2}"

        # Scenario 2: Path "a/b" with content "c" vs Path "a" with content "/bc"
        f2.unlink()
        (tmp_path / "a").mkdir(parents=True, exist_ok=True)
        (tmp_path / "a" / "b").write_bytes(b"c")
        hash3 = closer._get_tree_hash(["a/b"])

        (tmp_path / "a" / "b").unlink()
        (tmp_path / "a").rmdir()
        f4 = tmp_path / "a"
        f4.write_bytes(b"/bc")
        hash4 = closer._get_tree_hash(["a"])

        assert hash3 != hash4, f"Path separator boundary collision detected! {hash3} == {hash4}"


def test_tree_hash_mutation_sensitivity_add_delete_rename_modify():
    """Adding, deleting, renaming, or modifying 1 byte strictly changes the candidate tree hash."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        closer = OwnerCloseService(tmp_path)

        # Baseline
        (tmp_path / "file1.txt").write_text("Hello World 1", encoding="utf-8")
        (tmp_path / "file2.txt").write_text("Hello World 2", encoding="utf-8")
        baseline_hash = closer._get_tree_hash(["file1.txt", "file2.txt"])

        # 1. Single byte modification
        (tmp_path / "file1.txt").write_text("Hello World 2", encoding="utf-8")
        mod_hash = closer._get_tree_hash(["file1.txt", "file2.txt"])
        assert mod_hash != baseline_hash, "1-byte change failed to alter candidate tree hash!"

        # Restore
        (tmp_path / "file1.txt").write_text("Hello World 1", encoding="utf-8")

        # 2. Add file
        (tmp_path / "file3.txt").write_text("New file", encoding="utf-8")
        add_hash = closer._get_tree_hash(["file1.txt", "file2.txt", "file3.txt"])
        assert add_hash != baseline_hash, "Added file failed to alter candidate tree hash!"

        # 3. Delete file
        del_hash = closer._get_tree_hash(["file1.txt"])
        assert del_hash != baseline_hash, "Deleted file failed to alter candidate tree hash!"

        # 4. Rename file (same content, different path)
        (tmp_path / "file1.txt").rename(tmp_path / "file1_renamed.txt")
        rename_hash = closer._get_tree_hash(["file1_renamed.txt", "file2.txt"])
        assert rename_hash != baseline_hash, "Renamed file failed to alter candidate tree hash!"


def test_tree_hash_parity_between_owner_close_and_checklist_guard():
    """OwnerCloseService and ChecklistGuard use identical framed encoding and produce identical hashes."""
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "alpha.py").write_text("alpha = 1\n", encoding="utf-8")
        (tmp_path / "src" / "beta.py").write_bytes(b"\x00\xffbinary\xfe")
        (tmp_path / "docs").mkdir()
        (tmp_path / "docs" / "guide.md").write_text("# Guide\nSome markdown text", encoding="utf-8")

        files = ["docs/guide.md", "src/alpha.py", "src/beta.py"]

        # OwnerCloseService._get_tree_hash
        closer = OwnerCloseService(tmp_path)
        hash_owner = closer._get_tree_hash(files)

        # ChecklistGuard candidate_tree_hash logic
        h_guard = hashlib.sha256()
        for f_str in sorted(files):
            p = tmp_path / f_str
            with open(p, "rb") as f:
                content = f.read()
            header = f"{f_str}\0{len(content)}\0".encode("utf-8")
            h_guard.update(header + content + b"\0")
        hash_guard = h_guard.hexdigest()

        assert hash_owner == hash_guard, f"Hash parity mismatch! {hash_owner} != {hash_guard}"


def test_checklist_guard_captures_untracked_staged_and_unstaged_files():
    """ChecklistGuard.get_changed_files strictly captures unstaged, staged, and untracked files."""
    import subprocess
    with TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        # Init temp git repo
        subprocess.run(["git", "init"], cwd=tmp_path, capture_output=True, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, capture_output=True, check=True)
        subprocess.run(["git", "config", "user.email", "test@nautilus.internal"], cwd=tmp_path, capture_output=True, check=True)

        # Baseline commit
        (tmp_path / "tracked.txt").write_text("v1", encoding="utf-8")
        subprocess.run(["git", "add", "tracked.txt"], cwd=tmp_path, capture_output=True, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, capture_output=True, check=True)

        # 1. Unstaged modification
        (tmp_path / "tracked.txt").write_text("v2 unstaged", encoding="utf-8")

        # 2. Staged modification
        (tmp_path / "staged.txt").write_text("new staged file", encoding="utf-8")
        subprocess.run(["git", "add", "staged.txt"], cwd=tmp_path, capture_output=True, check=True)

        # 3. Untracked file
        (tmp_path / "untracked.py").write_text("# untracked", encoding="utf-8")

        from scripts.checklist_guard import ChecklistGuard
        guard = ChecklistGuard(repo_root=tmp_path)
        changed = guard.get_changed_files(base_ref="HEAD")

        assert "tracked.txt" in changed, "Unstaged file must be in changed_files"
        assert "staged.txt" in changed, "Staged file must be in changed_files"
        assert "untracked.py" in changed, "Untracked file must be in changed_files"
        assert len(changed) == 3


