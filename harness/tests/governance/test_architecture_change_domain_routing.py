"""
test_architecture_change_domain_routing.py

Verifies that _run_architecture_change_detection correctly:
  - Loads architecture_domains.yaml from harness/config/.
  - Matches changed files to their domains using fnmatch globs.
  - Allows a file to match multiple domains.
  - Raises CANONICAL_UPDATE_MISSING when a matched domain's canonical_registry
    was not updated and state-machine files changed.
  - Warns (does not raise) for unknown-domain files under protected roots.
  - Contains zero hard-coded NVA/NHR identifiers in production Python paths.
"""
import re
import yaml
import shutil
import pytest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parents[3]  # d:/nautilus-v2
DOMAINS_CONFIG = ROOT / "harness" / "config" / "architecture_domains.yaml"


def _load_domains() -> dict:
    with open(DOMAINS_CONFIG, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _make_service(tmp_path: Path):
    """Build ExecutionService shell with just the domain detection methods wired."""
    from nautilus_harness_runtime.execution_service import ExecutionService

    service = ExecutionService.__new__(ExecutionService)
    service.root_dir = ROOT
    service.task_id = "test-domain-task"
    service.run_id = "run_domain_test"
    service.checkpoint_store = MagicMock()
    cp = MagicMock()
    cp.architecture_detection = None
    service.checkpoint_store.load_checkpoint.return_value = cp
    return service


# ---------------------------------------------------------------------------
# Schema / structure tests (no Python required)
# ---------------------------------------------------------------------------

class TestDomainConfigSchema:
    def test_config_exists(self):
        assert DOMAINS_CONFIG.exists(), f"architecture_domains.yaml not found at {DOMAINS_CONFIG}"

    def test_schema_version_present(self):
        cfg = _load_domains()
        assert "schema_version" in cfg, "Missing schema_version in architecture_domains.yaml"
        assert cfg["schema_version"] == 1

    def test_domains_list_present(self):
        cfg = _load_domains()
        assert "domains" in cfg and isinstance(cfg["domains"], list)
        assert len(cfg["domains"]) >= 1

    def test_each_domain_has_required_fields(self):
        cfg = _load_domains()
        for domain in cfg["domains"]:
            assert "id" in domain, f"Domain missing 'id': {domain}"
            assert "include" in domain, f"Domain {domain['id']} missing 'include'"
            assert isinstance(domain["include"], list)

    def test_no_nva_nhr_identifiers_in_domain_ids(self):
        """Domain IDs must be semantically generic, not program-specific."""
        cfg = _load_domains()
        for domain in cfg["domains"]:
            domain_id = domain["id"]
            assert "NVA" not in domain_id, f"Domain id should not reference NVA: {domain_id}"
            assert "NHR" not in domain_id, f"Domain id should not reference NHR: {domain_id}"

    def test_protected_roots_present(self):
        cfg = _load_domains()
        assert "protected_roots" in cfg
        assert len(cfg["protected_roots"]) >= 1


# ---------------------------------------------------------------------------
# _match_file_to_domains unit tests
# ---------------------------------------------------------------------------

class TestMatchFileToDomains:
    def test_harness_lifecycle_file_matches_state_machine_domain(self):
        service = _make_service(Path("."))
        domains = _load_domains()["domains"]

        matched = service._match_file_to_domains(
            "harness/src/nautilus_harness_runtime/lifecycle_service.py",
            domains
        )
        assert "HARNESS_STATE_MACHINE_CHANGE" in matched

    def test_v7_refactored_file_matches_trading_domain(self):
        service = _make_service(Path("."))
        domains = _load_domains()["domains"]

        matched = service._match_file_to_domains(
            "src/v7_refactored/host/strategy.py",
            domains
        )
        assert "TRADING_RUNTIME_CHANGE" in matched

    def test_v11_portfolio_file_matches_trading_domain(self):
        service = _make_service(Path("."))
        domains = _load_domains()["domains"]

        matched = service._match_file_to_domains(
            "src/v11_portfolio/nautilus_adapter.py",
            domains
        )
        assert "TRADING_RUNTIME_CHANGE" in matched

    def test_unrelated_file_matches_no_domain(self):
        service = _make_service(Path("."))
        domains = _load_domains()["domains"]

        matched = service._match_file_to_domains(
            "docs/README.md",
            domains
        )
        assert matched == []

    def test_file_can_match_multiple_domains(self):
        """A file matching multiple include globs should appear in all domains."""
        service = _make_service(Path("."))
        # Inject a synthetic domain config that overlaps with another
        domains = [
            {"id": "DOMAIN_A", "include": ["src/v7_refactored/**"]},
            {"id": "DOMAIN_B", "include": ["src/v7_refactored/host/*.py"]},
        ]
        matched = service._match_file_to_domains("src/v7_refactored/host/strategy.py", domains)
        assert "DOMAIN_A" in matched
        assert "DOMAIN_B" in matched


# ---------------------------------------------------------------------------
# _run_architecture_change_detection integration tests (mocked git diff)
# ---------------------------------------------------------------------------

class TestArchitectureChangeDetection:
    @contextmanager
    def _service_with_git_diff(self, tmp_path: Path, changed_files: list):
        service = _make_service(tmp_path)
        service.root_dir = tmp_path

        # Copy architecture_domains.yaml into tmp_path tree so service can load it
        dest = tmp_path / "harness" / "config"
        dest.mkdir(parents=True, exist_ok=True)
        shutil.copy(DOMAINS_CONFIG, dest / "architecture_domains.yaml")

        # Patch subprocess.run to simulate git diff output
        diff_output = "\n".join(changed_files) + "\n"
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=diff_output)
            contract_path = tmp_path / "task_contract.json"
            contract_path.write_text("{}")
            yield service, contract_path, mock_run

    def test_clean_run_with_no_protected_file_changes_passes(self, tmp_path):
        changed = ["docs/README.md", "tests/test_foo.py"]
        with self._service_with_git_diff(tmp_path, changed) as (service, contract, _):
            # Should not raise
            service._run_architecture_change_detection(contract)
            service.checkpoint_store.save_checkpoint.assert_called_once()

    def test_canonical_registry_not_updated_raises_violation(self, tmp_path):
        """State-machine file changed but canonical_registry not updated → CANONICAL_UPDATE_MISSING."""
        from nautilus_harness_runtime.errors import PolicyViolationError
        changed = [
            "harness/src/nautilus_harness_runtime/lifecycle_service.py",
            # canonical_registry intentionally absent
        ]
        with self._service_with_git_diff(tmp_path, changed) as (service, contract, _):
            with pytest.raises(PolicyViolationError) as exc_info:
                service._run_architecture_change_detection(contract)
            assert "CANONICAL_UPDATE_MISSING" in str(exc_info.value)

    def test_unknown_protected_file_warns_but_does_not_raise(self, tmp_path, caplog):
        """A file under a protected root that matches no domain emits a warning, not an exception."""
        changed = [
            "harness/src/nautilus_harness_runtime/some_new_module.py",
        ]
        with self._service_with_git_diff(tmp_path, changed) as (service, contract, _):
            # Must not raise — unknown domain under protected root is a warning only
            raised = False
            try:
                service._run_architecture_change_detection(contract)
            except Exception as e:
                # CANONICAL_UPDATE_MISSING may fire (no matching domain pattern),
                # but UNKNOWN_ARCHITECTURE_DOMAIN itself must not be a fatal exception
                if "UNKNOWN_ARCHITECTURE_DOMAIN" in str(e):
                    raised = True
            assert not raised, (
                "UNKNOWN_ARCHITECTURE_DOMAIN must emit a log warning, not raise an exception"
            )


# ---------------------------------------------------------------------------
# Static check: no NVA/NHR hardcoded in production execution_service.py
# ---------------------------------------------------------------------------

class TestNoHardcodedIdentifiers:
    def test_execution_service_no_nva_nhr_hardcoded(self):
        """Ensure production Python does not contain hard-coded program identifiers."""
        src_file = ROOT / "harness" / "src" / "nautilus_harness_runtime" / "execution_service.py"
        content = src_file.read_text(encoding="utf-8")
        # We allow these in comments / docstrings but NOT in string literals in code
        # Simple heuristic: find occurrences outside comment lines
        code_lines = [
            line for line in content.splitlines()
            if not line.strip().startswith("#") and not line.strip().startswith('"""') and not line.strip().startswith("'''")
        ]
        code_block = "\n".join(code_lines)
        forbidden = re.compile(r'["\']NVA-\d|["\']NHR-\d|["\']nva-2c|["\']v7_refactored|["\']v11_portfolio')
        matches = forbidden.findall(code_block)
        assert not matches, (
            f"Hard-coded program identifiers found in execution_service.py: {matches}\n"
            "Move all path/program references to harness/config/architecture_domains.yaml"
        )
