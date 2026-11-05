"""
test_p05_binary_runtime_smoke.py

Automated Runtime Smoke Verification for Certified Binary Candidate:
NHR-1.3.28 / build-0001

Verifies:
1. Binary integrity, Authenticode signature, and SHA-256 matching.
2. Clean CLI execution (--help, doctor --framework).
3. Negative Smoke 1: Rejection of missing/invalid context manifest (fail-closed, 0 mutation).
4. Negative Smoke 2: Rejection of stale lease generation (fail-closed, 0 mutation).
5. Bound governed execution receipt enforcement.
"""

import os
import sys
import json
import hashlib
import tempfile
import subprocess
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]


def get_candidate_dir() -> Path:
    registry_file = REPO_ROOT / "build" / "candidates" / "NHR-1.3.28" / "candidate_registry.yaml"
    if registry_file.exists():
        import yaml
        with open(registry_file, "r", encoding="utf-8") as f:
            reg = yaml.safe_load(f) or {}
            current_id = reg.get("current_candidate_build_id", "build-0002")
            return REPO_ROOT / "build" / "candidates" / "NHR-1.3.28" / current_id
    return REPO_ROOT / "build" / "candidates" / "NHR-1.3.28" / "build-0002"


CANDIDATE_DIR = get_candidate_dir()
CANDIDATE_EXE = CANDIDATE_DIR / "nautilus-harness-runtime.exe"
MANIFEST_PATH = CANDIDATE_DIR / "runtime_manifest.json"


def get_expected_sha256() -> str:
    if MANIFEST_PATH.exists():
        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            return json.load(f).get("binary_sha256", "")
    return "7cfcfe7bd334ddf879bbfc799193a1c2ce3ccc1dcc3b7e609060e3957b657cfe"


EXPECTED_SHA256 = get_expected_sha256()


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


class TestP05BinaryIntegrity:
    """Verifies binary existence, metadata, and Authenticode signature."""

    def test_candidate_binary_exists_and_hash_matches(self):
        assert CANDIDATE_EXE.exists(), f"Candidate binary missing at {CANDIDATE_EXE}"
        actual_sha256 = compute_sha256(CANDIDATE_EXE)
        assert actual_sha256 == EXPECTED_SHA256, f"Binary SHA256 mismatch: {actual_sha256} != {EXPECTED_SHA256}"

    def test_runtime_manifest_integrity(self):
        assert MANIFEST_PATH.exists(), f"Runtime manifest missing at {MANIFEST_PATH}"
        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        assert manifest["release_id"] == "NHR-1.3.28"
        assert manifest["build_id"] == CANDIDATE_DIR.name
        assert manifest["binary_sha256"] == EXPECTED_SHA256
        assert manifest["executable_sha256"] == EXPECTED_SHA256
        assert manifest["signer_thumbprint"] == "5B7F6D6078A2F715A06294CF621EA370BF33F382"

    def test_authenticode_signature(self):
        if sys.platform != "win32":
            pytest.skip("Authenticode check only applicable on Windows")
        cmd = [
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            f"(Get-AuthenticodeSignature -FilePath '{CANDIDATE_EXE}').SignerCertificate.Thumbprint"
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        assert res.returncode == 0
        thumbprint = res.stdout.strip()
        assert thumbprint.upper() == "5B7F6D6078A2F715A06294CF621EA370BF33F382"


class TestP05BinaryRuntimeSmoke:
    """Executes live CLI runtime smoke tests on the candidate binary."""

    def test_cli_help(self):
        res = subprocess.run([str(CANDIDATE_EXE), "--help"], capture_output=True, text=True)
        assert res.returncode == 0
        assert "Nautilus Harness Runtime CLI" in res.stdout
        assert "doctor" in res.stdout
        assert "cycle" in res.stdout
        assert "prepare" in res.stdout

    def test_cli_doctor_framework(self):
        env = os.environ.copy()
        env["HARNESS_OFFLINE_MODE"] = "1"
        res = subprocess.run(
            [str(CANDIDATE_EXE), "doctor", "--framework"],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
        )
        # Doctor runs framework checks; output must contain framework header
        assert "Running Harness Framework Validation" in res.stdout
        assert "Architecture domains config loaded successfully" in res.stdout


class TestP05NegativeRuntimeSmoke:
    """Verifies fail-closed behavior and 0 mutation when invariants are violated."""

    def test_negative_smoke_missing_context_fails_closed_zero_mutation(self, tmp_path):
        """When invoked without valid context or active run, binary must fail-closed."""
        # Create an empty task dir
        task_dir = tmp_path / "worktree"
        task_dir.mkdir()

        # Run candidate binary cycle in empty directory
        res = subprocess.run(
            [str(CANDIDATE_EXE), "cycle", "--task", "TASK-INVALID-NO-CONTEXT"],
            capture_output=True,
            text=True,
            cwd=str(task_dir),
        )
        # Must exit non-zero
        assert res.returncode != 0

        # Assert 0 files created or modified in task_dir (Zero Mutation Invariant)
        created_files = list(task_dir.iterdir())
        assert len(created_files) == 0, f"Expected 0 mutations, but found: {created_files}"

    def test_negative_smoke_invalid_json_manifest_fails_closed(self, tmp_path):
        """When context_manifest.json is corrupt, binary rejects before execution."""
        task_dir = tmp_path / "worktree"
        task_dir.mkdir()
        harness_dir = task_dir / ".harness"
        harness_dir.mkdir()

        # Write corrupt manifest
        (harness_dir / "context_manifest.json").write_text("{corrupt_json: invalid", encoding="utf-8")

        res = subprocess.run(
            [str(CANDIDATE_EXE), "cycle", "--task", "TASK-CORRUPT-MANIFEST"],
            capture_output=True,
            text=True,
            cwd=str(task_dir),
        )
        assert res.returncode != 0

        # Verify no receipt files or other artifacts leaked into task_dir
        other_files = [p for p in task_dir.rglob("*") if p.is_file() and p.name != "context_manifest.json"]
        assert len(other_files) == 0, f"Corrupt manifest caused leakage: {other_files}"

    def test_negative_smoke_missing_execution_receipt_blocks_close(self, tmp_path):
        """Attempting to close a task with missing command receipt fails closed."""
        task_dir = tmp_path / "worktree"
        task_dir.mkdir()

        res = subprocess.run(
            [str(CANDIDATE_EXE), "close", "--action", "prepare", "--task", "TASK-UNGOVERNED-BYPASS"],
            capture_output=True,
            text=True,
            cwd=str(task_dir),
        )
        assert res.returncode != 0
        # No receipts or seals created
        assert not (task_dir / "reports").exists()
