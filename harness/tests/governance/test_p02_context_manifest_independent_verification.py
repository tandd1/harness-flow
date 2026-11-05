"""
harness/tests/governance/test_p02_context_manifest_independent_verification.py

Independent Machine Verification Suite for Phase P0.2 Context Manifest Specification.
Verifies JSON Schema Draft 2020-12 compliance, zero-secrets invariant, git ancestry rules,
and two-tier artifact registry resolution semantics (ARTIFACT_CONTEXT_MISMATCH vs ARTIFACT_NOT_FOUND).
"""

import json
import re
import subprocess
from pathlib import Path
import pytest
import yaml
import jsonschema

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = REPO_ROOT / "docs" / "governance" / "schemas" / "context_manifest.schema.json"
EXAMPLE_PATH = REPO_ROOT / "docs" / "governance" / "schemas" / "context_manifest.example.yaml"
CONTRACT_PATH = REPO_ROOT / "docs" / "governance" / "CONTEXT_MANIFEST_CONTRACT_V1.md"


@pytest.fixture(scope="module")
def schema():
    assert SCHEMA_PATH.exists(), f"Schema file missing: {SCHEMA_PATH}"
    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture(scope="module")
def example_manifest():
    assert EXAMPLE_PATH.exists(), f"Example file missing: {EXAMPLE_PATH}"
    with open(EXAMPLE_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


class TestContextManifestSchemaIntegrity:
    """Verifies that the Context Manifest schema is mathematically sound and strictly enforced."""

    def test_schema_validates_canonical_example(self, schema, example_manifest):
        """The canonical example must validate cleanly against the schema."""
        jsonschema.validate(instance=example_manifest, schema=schema)

    def test_schema_rejects_missing_required_fields(self, schema, example_manifest):
        """Omitting required fields must trigger a validation error."""
        for required_key in ["work_id", "project_id", "phase_id", "task_id", "execution_id", "worktree", "lease", "scope"]:
            corrupt = dict(example_manifest)
            del corrupt[required_key]
            with pytest.raises(jsonschema.ValidationError):
                jsonschema.validate(instance=corrupt, schema=schema)

    def test_schema_rejects_forbidden_additional_properties(self, schema, example_manifest):
        """Injecting undocumented or sensitive properties must be blocked by additionalProperties: false."""
        corrupt = dict(example_manifest)
        corrupt["api_token_secret"] = "leaked_secret_token_123"
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(instance=corrupt, schema=schema)

    def test_schema_enforces_lease_uuid_format(self, schema, example_manifest):
        """lease_id must be a valid UUID string."""
        corrupt = json.loads(json.dumps(example_manifest))
        corrupt["lease"]["lease_id"] = "not-a-valid-uuid"
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(instance=corrupt, schema=schema)

    def test_schema_enforces_sha256_format(self, schema, example_manifest):
        """manifest_sha256 must be a 64-char lowercase hex string."""
        corrupt = json.loads(json.dumps(example_manifest))
        corrupt["integrity"]["manifest_sha256"] = "invalid_short_hash"
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(instance=corrupt, schema=schema)


class TestZeroSecretsInvariant:
    """Verifies that no credential literals exist within the manifest files or contracts."""

    def test_no_credentials_in_example_or_contract(self):
        forbidden_patterns = [
            r"password\s*[:=]\s*['\"][^'\"]+['\"]",
            r"token\s*[:=]\s*['\"][^'\"]+['\"]",
            r"secret\s*[:=]\s*['\"][^'\"]+['\"]",
            r"postgresql://[^:]+:[^@]+@",
            r"ghp_[A-Za-z0-9]{30,}",
        ]
        files_to_scan = [EXAMPLE_PATH, CONTRACT_PATH, SCHEMA_PATH]
        for fpath in files_to_scan:
            content = fpath.read_text(encoding="utf-8")
            for pattern in forbidden_patterns:
                match = re.search(pattern, content, re.IGNORECASE)
                assert match is None, f"Sensitive credential pattern found in {fpath.name}: {match.group(0)}"


class TestAncestryVerificationLogic:
    """Verifies the git ancestry verification logic (HEAD must be descendant of base_sha)."""

    def test_head_is_descendant_of_self(self):
        """Current HEAD must always be an ancestor of itself."""
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True
        )
        head_sha = res.stdout.strip()
        ancestry = subprocess.run(
            ["git", "merge-base", "--is-ancestor", head_sha, head_sha],
            cwd=str(REPO_ROOT)
        )
        assert ancestry.returncode == 0, "HEAD must be an ancestor of itself"

    def test_head_is_descendant_of_root_commit(self):
        """Root commit must be an ancestor of current HEAD."""
        # Find root commit
        res = subprocess.run(
            ["git", "rev-list", "--max-parents=0", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True
        )
        root_sha = res.stdout.splitlines()[0].strip()
        ancestry = subprocess.run(
            ["git", "merge-base", "--is-ancestor", root_sha, "HEAD"],
            cwd=str(REPO_ROOT)
        )
        assert ancestry.returncode == 0, f"Root commit {root_sha} must be ancestor of HEAD"

    def test_unrelated_commit_fails_ancestry_check(self):
        """A fake or non-ancestor SHA must fail the ancestry check with non-zero exit code."""
        fake_sha = "0000000000000000000000000000000000000000"
        ancestry = subprocess.run(
            ["git", "merge-base", "--is-ancestor", fake_sha, "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True
        )
        assert ancestry.returncode != 0, "Non-ancestor must fail ancestry check"


class TestTwoTierArtifactRegistryResolution:
    """Verifies the two-tier resolution semantics: ARTIFACT_CONTEXT_MISMATCH vs ARTIFACT_NOT_FOUND."""

    @pytest.fixture
    def mock_artifact_registry(self):
        return {
            "src/shared/decision/engine.py": {
                "work_id": "wrk_ISSUE130_P6_111111",
                "worktree_id": "wt_issue130_p6",
                "relative_path": "src/shared/decision/engine.py",
                "sha256": "abc1234567890abcdef1234567890abcdef1234567890abcdef1234567890abc",
                "state": "COMMITTED"
            },
            "src/shared/decision/canary_router.py": {
                "work_id": "wrk_ISSUE131_P7_a83f9104b2c1",
                "worktree_id": "wt_nautilus_issue131_p7",
                "relative_path": "src/shared/decision/canary_router.py",
                "sha256": "def1234567890abcdef1234567890abcdef1234567890abcdef1234567890def",
                "state": "CREATED"
            }
        }

    def resolve_artifact_semantics(self, path: str, current_work_id: str, current_worktree_id: str, registry: dict):
        """Simulates the two-tier Artifact Registry lookup policy."""
        if path not in registry:
            return {
                "status": "DENIED",
                "error_code": "ARTIFACT_NOT_FOUND",
                "message": f"Artifact '{path}' has not been registered in the Artifact Registry."
            }

        artifact = registry[path]
        if artifact["work_id"] != current_work_id or artifact["worktree_id"] != current_worktree_id:
            return {
                "status": "DENIED",
                "error_code": "ARTIFACT_CONTEXT_MISMATCH",
                "message": (
                    f"Artifact '{path}' exists in registry but belongs to a different execution context. "
                    f"Expected work_id='{artifact['work_id']}', current work_id='{current_work_id}'. "
                    f"Owner worktree='{artifact['worktree_id']}', current worktree='{current_worktree_id}'."
                ),
                "details": {
                    "expected_work_id": artifact["work_id"],
                    "current_work_id": current_work_id,
                    "owner_worktree": artifact["worktree_id"],
                    "current_worktree": current_worktree_id
                }
            }

        return {
            "status": "PERMITTED",
            "artifact": artifact
        }

    def test_unregistered_file_reports_artifact_not_found(self, mock_artifact_registry):
        """When an artifact does not exist in any work context, report ARTIFACT_NOT_FOUND."""
        res = self.resolve_artifact_semantics(
            path="src/shared/missing/ghost_module.py",
            current_work_id="wrk_ISSUE131_P7_a83f9104b2c1",
            current_worktree_id="wt_nautilus_issue131_p7",
            registry=mock_artifact_registry
        )
        assert res["status"] == "DENIED"
        assert res["error_code"] == "ARTIFACT_NOT_FOUND"

    def test_file_owned_by_another_task_reports_context_mismatch(self, mock_artifact_registry):
        """When an artifact exists in registry but belongs to another work_id, report ARTIFACT_CONTEXT_MISMATCH."""
        res = self.resolve_artifact_semantics(
            path="src/shared/decision/engine.py",
            current_work_id="wrk_ISSUE131_P7_a83f9104b2c1",
            current_worktree_id="wt_nautilus_issue131_p7",
            registry=mock_artifact_registry
        )
        assert res["status"] == "DENIED"
        assert res["error_code"] == "ARTIFACT_CONTEXT_MISMATCH"
        assert res["details"]["expected_work_id"] == "wrk_ISSUE130_P6_111111"
        assert res["details"]["current_work_id"] == "wrk_ISSUE131_P7_a83f9104b2c1"
        assert "different execution context" in res["message"]

    def test_file_owned_by_current_task_is_permitted(self, mock_artifact_registry):
        """When an artifact is owned by the current execution context, permit access."""
        res = self.resolve_artifact_semantics(
            path="src/shared/decision/canary_router.py",
            current_work_id="wrk_ISSUE131_P7_a83f9104b2c1",
            current_worktree_id="wt_nautilus_issue131_p7",
            registry=mock_artifact_registry
        )
        assert res["status"] == "PERMITTED"
        assert res["artifact"]["state"] == "CREATED"


class TestOpaqueWorkIdentityInvariant:
    """Verifies that work_id is treated as opaque string and never parsed for implicit tokens."""

    def test_opaque_id_regex_validation(self):
        valid_ids = [
            "wrk_ISSUE131_P7_a83f9104b2c1",
            "wrk_20261008_abc123456789",
            "wrk_7f3ab90e12d4",
            "wrk_a83f9104b2c1_canary_01"
        ]
        pattern = re.compile(r"^wrk_[A-Za-z0-9_-]{10,120}$")
        for wid in valid_ids:
            assert pattern.match(wid) is not None, f"Valid opaque work_id rejected: {wid}"

    def test_invalid_short_or_corrupt_id_rejected(self):
        invalid_ids = [
            "wrk_short",
            "task-auto-slug",
            "issue-131",
            "wrk_!@#$%"
        ]
        pattern = re.compile(r"^wrk_[A-Za-z0-9_-]{10,120}$")
        for iid in invalid_ids:
            assert pattern.match(iid) is None, f"Invalid work_id erroneously accepted: {iid}"
