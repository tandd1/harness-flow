"""
harness/tests/governance/test_p03_runtime_guards_and_regression.py

Phase P0.3 Verification and Core Regression Test Suite.
Validates:
  1. WorktreeAdapter (Git worktree allocation, inspection, ancestry verification)
  2. LeaseManager (Atomic lease acquisition, heartbeat renewal, generation protection)
  3. ContextResolver (RFC 8785 canonical hash integrity, schema enforcement, opaque work_id)
  4. PreMutationGuard (5-step fail-closed verification: CWD, Branch, Ancestry, Scope, Lease)
  5. ArtifactResolver (Two-tier registry resolution: ARTIFACT_NOT_FOUND vs ARTIFACT_CONTEXT_MISMATCH)
  6. Core Regression: Reproducing the "Created -> File Not Found" defect and verifying
     that cross-worktree queries strictly raise ARTIFACT_CONTEXT_MISMATCH.
"""

import datetime
import tempfile
import uuid
from pathlib import Path
import pytest
import yaml
from unittest.mock import MagicMock

from nautilus_harness_runtime.worktree.worktree_adapter import WorktreeAdapter
from nautilus_harness_runtime.lease.lease_manager import LeaseManager
from nautilus_harness_runtime.context.context_resolver import ContextResolver, ContextManifest
from nautilus_harness_runtime.guardrails.pre_mutation_guard import PreMutationGuard
from nautilus_harness_runtime.guardrails.interceptor import InFlightGuardrailInterceptor
from nautilus_harness_runtime.artifact.artifact_resolver import ArtifactResolver, ArtifactRecord
from nautilus_harness_runtime.errors import (
    WorktreeBoundaryViolationError,
    BranchBoundaryViolationError,
    HeadStateViolationError,
    OutOfScopeMutationError,
    LeaseExpiredOrStaleError,
    ArtifactNotFoundError,
    ArtifactContextMismatchError,
    ManifestIntegrityCompromisedError,
    PolicyViolationError,
    HarnessRuntimeError,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
EXAMPLE_MANIFEST_PATH = REPO_ROOT / "docs" / "governance" / "schemas" / "context_manifest.example.yaml"


@pytest.fixture
def example_manifest_dict():
    with open(EXAMPLE_MANIFEST_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


@pytest.fixture
def loaded_manifest():
    resolver = ContextResolver()
    return resolver.load_and_validate(EXAMPLE_MANIFEST_PATH)


class TestWorktreeAdapter:
    """Tests for WorktreeAdapter."""

    def test_list_worktrees(self):
        adapter = WorktreeAdapter(REPO_ROOT)
        wts = adapter.list_worktrees()
        assert len(wts) >= 1
        paths = [w["path"] for w in wts]
        # Current worktree must be in the list
        assert str(REPO_ROOT.resolve()) in paths

    def test_inspect_current_worktree(self):
        adapter = WorktreeAdapter(REPO_ROOT)
        info = adapter.inspect_worktree(REPO_ROOT)
        assert info["path"] == str(REPO_ROOT.resolve())
        assert info["branch"] is not None and len(info["branch"]) > 0
        assert len(info["head"]) == 40

    def test_reject_allocating_repo_root(self):
        adapter = WorktreeAdapter(REPO_ROOT)
        with pytest.raises(PolicyViolationError) as exc_info:
            adapter.allocate_worktree(
                work_id="wrk_test_repo_root",
                branch_name="feature/test",
                target_dir=REPO_ROOT,
            )
        assert exc_info.value.code == "WORKTREE_CANNOT_BE_REPO_ROOT"

    def test_verify_ancestry_with_self(self):
        adapter = WorktreeAdapter(REPO_ROOT)
        info = adapter.inspect_worktree(REPO_ROOT)
        assert adapter.verify_ancestry(REPO_ROOT, info["head"]) is True

    def test_verify_ancestry_with_invalid_sha(self):
        adapter = WorktreeAdapter(REPO_ROOT)
        # Random non-existent commit sha
        fake_sha = "0000000000000000000000000000000000000000"
        assert adapter.verify_ancestry(REPO_ROOT, fake_sha) is False


class TestLeaseManager:
    """Tests for LeaseManager atomic leases and heartbeat renewals."""

    def test_acquire_and_validate(self):
        lm = LeaseManager()
        lease = lm.acquire(
            conn_or_state=None,
            work_id="wrk_test_101",
            worktree_id="wt_test_101",
            agent_id="agent_alpha",
            session_id="sess_alpha_1",
            duration_seconds=300,
            generation=1,
        )
        assert lease["status"] == "ACQUIRED"
        assert lm.validate(None, lease["lease_id"], expected_generation=1) is True

    def test_concurrency_conflict_on_same_work_id(self):
        lm = LeaseManager()
        lm.acquire(
            conn_or_state=None,
            work_id="wrk_shared_id",
            worktree_id="wt_alpha",
            agent_id="agent_1",
            session_id="sess_1",
            duration_seconds=300,
        )
        with pytest.raises(LeaseExpiredOrStaleError) as exc:
            lm.acquire(
                conn_or_state=None,
                work_id="wrk_shared_id",
                worktree_id="wt_beta",
                agent_id="agent_2",
                session_id="sess_2",
                duration_seconds=300,
            )
        assert exc.value.code == "LEASE_CONCURRENCY_CONFLICT"

    def test_heartbeat_renewal(self):
        lm = LeaseManager()
        lease = lm.acquire(
            conn_or_state=None,
            work_id="wrk_hb_test",
            worktree_id="wt_hb_test",
            agent_id="agent_1",
            session_id="sess_1",
            duration_seconds=10,
            generation=2,
        )
        old_expiry = lease["expires_at"]
        renewed = lm.heartbeat(None, lease["lease_id"], expected_generation=2, extend_seconds=600)
        assert renewed["status"] == "RENEWED"
        assert renewed["expires_at"] > old_expiry

    def test_heartbeat_generation_mismatch_fails(self):
        lm = LeaseManager()
        lease = lm.acquire(
            conn_or_state=None,
            work_id="wrk_gen_test",
            worktree_id="wt_gen_test",
            agent_id="agent_1",
            session_id="sess_1",
            generation=1,
        )
        with pytest.raises(LeaseExpiredOrStaleError):
            lm.heartbeat(None, lease["lease_id"], expected_generation=99)

    def test_lease_release(self):
        lm = LeaseManager()
        lease = lm.acquire(
            conn_or_state=None,
            work_id="wrk_rel_test",
            worktree_id="wt_rel_test",
            agent_id="agent_1",
            session_id="sess_1",
        )
        assert lm.release(None, lease["lease_id"], expected_generation=1) is True
        with pytest.raises(LeaseExpiredOrStaleError):
            lm.validate(None, lease["lease_id"], expected_generation=1)


class TestContextResolver:
    """Tests for ContextResolver."""

    def test_canonical_example_loads_and_verifies_hash(self, loaded_manifest):
        assert loaded_manifest.work_id == "wrk_ISSUE131_P7_a83f9104b2c1"
        assert loaded_manifest.integrity["algorithm"] == "SHA256-RFC8785"
        assert len(loaded_manifest.integrity["manifest_sha256"]) == 64

    def test_tampered_manifest_fails_integrity(self, example_manifest_dict):
        resolver = ContextResolver()
        tampered = dict(example_manifest_dict)
        # Modify a field without re-computing hash
        tampered["generation"] = 999
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
            yaml.safe_dump(tampered, tf)
            t_path = Path(tf.name)

        try:
            with pytest.raises(ManifestIntegrityCompromisedError) as exc:
                resolver.load_and_validate(t_path)
            assert exc.value.code == "MANIFEST_INTEGRITY_COMPROMISED"
        finally:
            if t_path.exists():
                t_path.unlink()

    def test_reject_non_opaque_work_id(self, example_manifest_dict):
        resolver = ContextResolver()
        bad_id_manifest = dict(example_manifest_dict)
        bad_id_manifest["work_id"] = "invalid_short_id"
        sealed = resolver.seal_manifest(bad_id_manifest)

        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
            yaml.safe_dump(sealed, tf)
            t_path = Path(tf.name)

        try:
            with pytest.raises(PolicyViolationError) as exc:
                resolver.load_and_validate(t_path)
            assert "invalid_short_id" in exc.value.message or "opaque token format" in exc.value.message
        finally:
            if t_path.exists():
                t_path.unlink()


class TestPreMutationGuard:
    """Tests for PreMutationGuard 5-step verification."""

    def _setup_mock_manifest_and_lease(self, worktree_dir: Path):
        lm = LeaseManager()
        lease = lm.acquire(
            conn_or_state=None,
            work_id="wrk_guard_test_0123456789",
            worktree_id="wt_guard_test",
            agent_id="agent_test",
            session_id="sess_test",
            duration_seconds=300,
            generation=1,
        )

        adapter = WorktreeAdapter(REPO_ROOT)
        try:
            wt_info = adapter.inspect_worktree(worktree_dir)
            real_head = wt_info["head"]
            current_branch = wt_info["branch"]
        except Exception:
            real_head = "46265c70382ff737b0f90af9f8fb2ed17059a2d2"
            current_branch = "main"

        manifest_data = {
            "schema_version": "1.0.0",
            "work_id": "wrk_guard_test_0123456789",
            "project_id": "nautilus-v2",
            "phase_id": "PHASE-P0",
            "task_id": "task_guard_test",
            "execution_id": "exec_test",
            "generation": 1,
            "worktree": {
                "worktree_id": "wt_guard_test",
                "path": str(worktree_dir.resolve()).replace("\\", "/"),
                "branch": current_branch,
                "base_sha": real_head,
            },
            "authority": {
                "plan": "docs/Implementation_Plans/PLAN.md",
                "spec": "docs/Specs/SPEC.md",
                "story": "docs/Stories/STORY.md",
                "task_contract": "docs/governance/task_contracts/TASK_CONTRACT.json",
            },
            "scope": {
                "allowed_paths": ["src/shared/decision/**", "tests/shared/decision/**"],
                "forbidden_paths": ["../**", "sql/migrations/**", ".git/**"],
            },
            "lease": {
                "lease_id": lease["lease_id"],
                "generation": 1,
                "agent_id": "agent_test",
                "session_id": "sess_test",
            },
            "integrity": {
                "algorithm": "SHA256-RFC8785",
                "manifest_sha256": "0" * 64,
            },
        }
        manifest = ContextManifest(
            schema_version="1.0.0",
            work_id="wrk_guard_test_0123456789",
            project_id="nautilus-v2",
            phase_id="PHASE-P0",
            task_id="task_guard_test",
            execution_id="exec_test",
            generation=1,
            worktree=manifest_data["worktree"],
            authority=manifest_data["authority"],
            scope=manifest_data["scope"],
            lease=manifest_data["lease"],
            integrity=manifest_data["integrity"],
            raw_dict=manifest_data,
        )
        return manifest, lm

    def test_guard_step1_cwd_boundary_violation(self):
        guard = PreMutationGuard()
        manifest, lm = self._setup_mock_manifest_and_lease(REPO_ROOT)

        wrong_cwd = REPO_ROOT.parent / "another_dir"
        with pytest.raises(WorktreeBoundaryViolationError) as exc:
            guard.check_mutation(
                manifest=manifest,
                target_path=Path("src/shared/decision/test.py"),
                current_cwd=wrong_cwd,
                conn_or_lease_state=None,
            )
        assert exc.value.code == "WORKTREE_BOUNDARY_VIOLATION"

    def test_guard_step2_branch_boundary_violation(self):
        guard = PreMutationGuard()
        manifest, lm = self._setup_mock_manifest_and_lease(REPO_ROOT)

        with pytest.raises(BranchBoundaryViolationError) as exc:
            guard.check_mutation(
                manifest=manifest,
                target_path=Path("src/shared/decision/test.py"),
                current_cwd=REPO_ROOT,
                current_branch="wrong_branch",
                conn_or_lease_state=None,
            )
        assert exc.value.code == "BRANCH_BOUNDARY_VIOLATION"

    def test_guard_step3_ancestry_failure_triggers_head_state_violation(self):
        # Create a mock worktree adapter where verify_ancestry returns False
        class MockFailingAdapter(WorktreeAdapter):
            def verify_ancestry(self, worktree_path: Path, base_sha: str) -> bool:
                return False

        guard = PreMutationGuard(worktree_adapter=MockFailingAdapter(REPO_ROOT))
        manifest, lm = self._setup_mock_manifest_and_lease(REPO_ROOT)

        with pytest.raises(HeadStateViolationError) as exc:
            guard.check_mutation(
                manifest=manifest,
                target_path=Path("src/shared/decision/test.py"),
                current_cwd=REPO_ROOT,
                current_branch=manifest.worktree_branch,
                current_head="deadbeef" * 5,
                conn_or_lease_state=None,
            )
        assert exc.value.code == "HEAD_STATE_VIOLATION"

    def test_guard_step4_forbidden_path_triggers_out_of_scope(self):
        class MockPassingAdapter(WorktreeAdapter):
            def verify_ancestry(self, worktree_path: Path, base_sha: str) -> bool:
                return True

        manifest, lm = self._setup_mock_manifest_and_lease(REPO_ROOT)
        guard = PreMutationGuard(worktree_adapter=MockPassingAdapter(REPO_ROOT), lease_manager=lm)

        with pytest.raises(OutOfScopeMutationError) as exc:
            guard.check_mutation(
                manifest=manifest,
                target_path=Path("sql/migrations/102_bad.sql"),
                current_cwd=REPO_ROOT,
                current_branch=manifest.worktree_branch,
                conn_or_lease_state=None,
            )
        assert exc.value.code == "OUT_OF_SCOPE_MUTATION"
        assert "forbidden" in exc.value.message

    def test_guard_step4_unallowed_path_triggers_out_of_scope(self):
        class MockPassingAdapter(WorktreeAdapter):
            def verify_ancestry(self, worktree_path: Path, base_sha: str) -> bool:
                return True

        manifest, lm = self._setup_mock_manifest_and_lease(REPO_ROOT)
        guard = PreMutationGuard(worktree_adapter=MockPassingAdapter(REPO_ROOT), lease_manager=lm)

        with pytest.raises(OutOfScopeMutationError) as exc:
            guard.check_mutation(
                manifest=manifest,
                target_path=Path("random_dir/file.py"),
                current_cwd=REPO_ROOT,
                current_branch=manifest.worktree_branch,
                conn_or_lease_state=None,
            )
        assert exc.value.code == "OUT_OF_SCOPE_MUTATION"
        assert "allowed_paths" in exc.value.message

    def test_guard_step5_stale_lease_triggers_lease_expired(self):
        class MockPassingAdapter(WorktreeAdapter):
            def verify_ancestry(self, worktree_path: Path, base_sha: str) -> bool:
                return True

        manifest, lm = self._setup_mock_manifest_and_lease(REPO_ROOT)
        # Release the lease to simulate expiration / release
        lm.release(None, manifest.lease_id, manifest.generation)
        guard = PreMutationGuard(worktree_adapter=MockPassingAdapter(REPO_ROOT), lease_manager=lm)

        with pytest.raises(LeaseExpiredOrStaleError) as exc:
            guard.check_mutation(
                manifest=manifest,
                target_path=Path("src/shared/decision/test.py"),
                current_cwd=REPO_ROOT,
                current_branch=manifest.worktree_branch,
                conn_or_lease_state=None,
            )
        assert exc.value.code == "LEASE_EXPIRED_OR_STALE"

    def test_guard_passes_when_all_5_steps_satisfied(self):
        class MockPassingAdapter(WorktreeAdapter):
            def verify_ancestry(self, worktree_path: Path, base_sha: str) -> bool:
                return True

        manifest, lm = self._setup_mock_manifest_and_lease(REPO_ROOT)
        guard = PreMutationGuard(worktree_adapter=MockPassingAdapter(REPO_ROOT), lease_manager=lm)

        result = guard.check_mutation(
            manifest=manifest,
            target_path=Path("src/shared/decision/filter.py"),
            current_cwd=REPO_ROOT,
            current_branch=manifest.worktree_branch,
            conn_or_lease_state=None,
        )
        assert result is True


class TestArtifactResolverAndCoreRegression:
    """
    Two-tier resolution tests and Core Regression reproducing
    the 'Created -> File Not Found' defect.
    """

    def test_unregistered_file_raises_artifact_not_found(self):
        resolver = ArtifactResolver()
        with pytest.raises(ArtifactNotFoundError) as exc:
            resolver.resolve_artifact(
                conn_or_state=None,
                current_work_id="wrk_current_123",
                current_worktree_id="wt_current",
                current_worktree_path=REPO_ROOT,
                target_path=Path("docs/unregistered_file.json"),
            )
        assert exc.value.code == "ARTIFACT_NOT_FOUND"

    def test_core_regression_cross_worktree_artifact_context_mismatch(self):
        """
        CORE REGRESSION TEST:
        Task A (WT-A) creates and registers file_x.py.
        Task B (WT-B) queries file_x.py.
        ASSERTION:
          Must raise ARTIFACT_CONTEXT_MISMATCH with clear diagnostic.
          Must NEVER raise generic FileNotFoundError or false ARTIFACT_NOT_FOUND.
        """
        resolver = ArtifactResolver()

        work_id_A = "wrk_TASK_A_999999999999"
        worktree_id_A = "wt_nautilus_task_a"
        target_file = "src/shared/decision/p1b_acceptance_contract.json"

        # 1. Task A registers artifact
        resolver.register_artifact(
            conn_or_state=None,
            work_id=work_id_A,
            worktree_id=worktree_id_A,
            relative_path=target_file,
            sha256="abcd" * 16,
            kind="CONTRACT",
            lifecycle_state="PRODUCED",
        )

        # 2. Task B (in WT-B) attempts to resolve the same artifact
        work_id_B = "wrk_TASK_B_888888888888"
        worktree_id_B = "wt_nautilus_task_b"
        worktree_path_B = REPO_ROOT.parent / "nautilus-wt-b"

        with pytest.raises(ArtifactContextMismatchError) as exc:
            resolver.resolve_artifact(
                conn_or_state=None,
                current_work_id=work_id_B,
                current_worktree_id=worktree_id_B,
                current_worktree_path=worktree_path_B,
                target_path=Path(target_file),
            )

        error = exc.value
        assert error.code == "ARTIFACT_CONTEXT_MISMATCH"
        # Diagnostic message must clearly identify both contexts
        assert work_id_A in error.message
        assert worktree_id_A in error.message
        assert work_id_B in error.message
        assert worktree_id_B in error.message
        print("\n[SUCCESS] Core Regression passed: Cross-worktree query correctly diagnosed as ARTIFACT_CONTEXT_MISMATCH!")

    def test_registered_artifact_missing_physically_raises_error(self, tmp_path):
        resolver = ArtifactResolver()
        work_id = "wrk_OWNED_123456789012"
        worktree_id = "wt_owned"
        missing_rel = "src/missing_file.py"

        resolver.register_artifact(
            conn_or_state=None,
            work_id=work_id,
            worktree_id=worktree_id,
            relative_path=missing_rel,
        )

        with pytest.raises(HarnessRuntimeError) as exc:
            resolver.resolve_artifact(
                conn_or_state=None,
                current_work_id=work_id,
                current_worktree_id=worktree_id,
                current_worktree_path=tmp_path,
                target_path=Path(missing_rel),
            )
        assert exc.value.code == "FILE_MISSING_FROM_OWNING_WORKTREE"

    def test_registered_and_physically_present_resolves_cleanly(self, tmp_path):
        resolver = ArtifactResolver()
        work_id = "wrk_OWNED_123456789012"
        worktree_id = "wt_owned"
        rel_path = "src/real_file.py"

        # Create physical file in tmp worktree
        file_path = tmp_path / rel_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text("print('hello world')", encoding="utf-8")

        resolver.register_artifact(
            conn_or_state=None,
            work_id=work_id,
            worktree_id=worktree_id,
            relative_path=rel_path,
            sha256="1234" * 16,
        )

        record = resolver.resolve_artifact(
            conn_or_state=None,
            current_work_id=work_id,
            current_worktree_id=worktree_id,
            current_worktree_path=tmp_path,
            target_path=Path(rel_path),
        )
        assert isinstance(record, ArtifactRecord)
        assert record.relative_path == rel_path
        assert record.work_id == work_id
        assert record.physical_path.exists()


class TestInFlightGuardrailInterceptorIntegration:
    """Tests for InFlightGuardrailInterceptor integration with PreMutationGuard."""

    def test_interceptor_with_manifest_permitted(self):
        class MockPassingAdapter(WorktreeAdapter):
            def verify_ancestry(self, worktree_path: Path, base_sha: str) -> bool:
                return True

        test_guard = TestPreMutationGuard()
        manifest, lm = test_guard._setup_mock_manifest_and_lease(REPO_ROOT)
        interceptor = InFlightGuardrailInterceptor(REPO_ROOT)
        guard = PreMutationGuard(worktree_adapter=MockPassingAdapter(REPO_ROOT), lease_manager=lm)

        verdict = interceptor.intercept_with_manifest(
            manifest=manifest,
            target_path=Path("src/shared/decision/adaptive_filter.py"),
            current_cwd=REPO_ROOT,
            conn_or_lease_state=lm._memory_leases,
            pre_mutation_guard=guard,
        )
        assert verdict.allowed is True
        assert verdict.reason_code == "PERMITTED"

    def test_interceptor_with_manifest_forbidden(self):
        class MockPassingAdapter(WorktreeAdapter):
            def verify_ancestry(self, worktree_path: Path, base_sha: str) -> bool:
                return True

        interceptor = InFlightGuardrailInterceptor(REPO_ROOT)
        test_guard = TestPreMutationGuard()
        manifest, lm = test_guard._setup_mock_manifest_and_lease(REPO_ROOT)
        guard = PreMutationGuard(worktree_adapter=MockPassingAdapter(REPO_ROOT), lease_manager=lm)

        verdict = interceptor.intercept_with_manifest(
            manifest=manifest,
            target_path=Path("sql/migrations/102_bad.sql"),
            current_cwd=REPO_ROOT,
            conn_or_lease_state=lm._memory_leases,
            pre_mutation_guard=guard,
        )
        assert verdict.allowed is False
        assert verdict.reason_code == "OUT_OF_SCOPE_MUTATION"


class TestArtifactClassificationAndRegistration:
    """Verifies that transient files (.pyc, logs, tmp) are ignored and only declared deliverables are registered."""

    def test_is_ignorable_path(self):
        resolver = ArtifactResolver(REPO_ROOT)
        assert resolver.is_ignorable_path("src/__pycache__/mod.cpython-313.pyc") is True
        assert resolver.is_ignorable_path("tests/sub/.pytest_cache/v/cache") is True
        assert resolver.is_ignorable_path("logs/runtime.log") is True
        assert resolver.is_ignorable_path("temp.tmp") is True
        assert resolver.is_ignorable_path("reports/active_lease.json") is True
        assert resolver.is_ignorable_path(".git/HEAD") is True

        assert resolver.is_ignorable_path("src/nautilus/strategy.py") is False
        assert resolver.is_ignorable_path("tests/test_strategy.py") is False
        assert resolver.is_ignorable_path("sql/migrations/101_init.sql") is False

    def test_register_deliverables_filters_transients_and_out_of_scope(self, tmp_path):
        resolver = ArtifactResolver(tmp_path)
        # Create dummy context
        ctx = MagicMock()
        ctx.work_id = "wrk_artifact_test_123456"
        ctx.worktree_id = "wt_artifact_test"
        ctx.worktree_path = tmp_path
        ctx.allowed_paths = ["src/**", "tests/**"]

        # Create files on disk
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "alpha.py").write_text("print(1)")
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "test_alpha.py").write_text("assert True")

        changed_files = [
            "src/alpha.py",
            "tests/test_alpha.py",
            "src/__pycache__/alpha.cpython-313.pyc",
            "logs/execution.log",
            "unauthorized/rogue.py",
        ]

        memory_state = {}
        registered = resolver.register_deliverables_from_worktree(
            conn_or_state=memory_state,
            context=ctx,
            changed_files=changed_files,
        )

        assert len(registered) == 2
        paths = [r["relative_path"] for r in registered]
        assert "src/alpha.py" in paths
        assert "tests/test_alpha.py" in paths
        assert "src/__pycache__/alpha.cpython-313.pyc" not in paths
        assert "logs/execution.log" not in paths
        assert "unauthorized/rogue.py" not in paths

        # Verify kinds
        for r in registered:
            if r["relative_path"] == "src/alpha.py":
                assert r["kind"] == "SOURCE_CODE"
                assert len(r["sha256"]) == 64
            elif r["relative_path"] == "tests/test_alpha.py":
                assert r["kind"] == "TEST_CODE"
                assert len(r["sha256"]) == 64
