from pathlib import Path
from typing import List, Optional, Set
from nautilus_harness_runtime.models.change_assurance import GateFinding


class TraceabilityVerifier:
    """Verifier ensuring codebase changes synchronize with registries and observe doc placement rules (GAP-01 / GAP-11)."""

    ALLOWED_ROOT_MD: Set[str] = {
        "README.md",
        "AGENTS.md",
        "TRACEABILITY.md",
        "CLAUDE.md",
    }

    ALLOWED_DOCS_DIRS: tuple = (
        "docs/current/",
        "docs/Specs/",
        "docs/Stories/",
        "docs/Implementation_Plans/",
        "docs/Traces/",
        "docs/registry/",
        "docs/governance/",
    )

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    @staticmethod
    def is_sql_migration(path: str) -> bool:
        norm = path.replace("\\", "/").lower()
        if not norm.endswith(".sql"):
            return False
        return (
            "migration" in norm
            or norm.startswith("sql/migrations/")
            or norm.startswith("harness/migrations/")
            or "/migrations/" in norm
        )

    def verify(self, changed_files: Optional[List[str]] = None) -> GateFinding:
        if changed_files is None or not isinstance(changed_files, list):
            return GateFinding(
                gate_id="TRACEABILITY_REGISTRY_OUT_OF_SYNC",
                rule_id="TRACEABILITY_REGISTRY_OUT_OF_SYNC",
                verdict="BLOCK",
                reason="MISSING_CANDIDATE_DIFF_INPUT: TraceabilityVerifier requires explicit changed_files list from CandidateDiffSnapshot",
                details={"error": "MISSING_CANDIDATE_DIFF_INPUT"},
            )

        norm_files = [f.replace("\\", "/") for f in changed_files]

        violations: List[str] = []
        missing_registries: List[str] = []
        invalid_markdown: List[str] = []

        has_src = any(f.startswith("src/") for f in norm_files)
        has_tests = any(f.startswith("tests/") for f in norm_files)
        has_migrations = any(self.is_sql_migration(f) for f in norm_files)

        if has_src:
            has_impl_reg = any(
                f == "docs/registry/implementation_registry.md"
                or f.endswith("/docs/registry/implementation_registry.md")
                for f in norm_files
            )
            if not has_impl_reg:
                violations.append("Modified src/ files without updating 'docs/registry/implementation_registry.md'")
                missing_registries.append("docs/registry/implementation_registry.md")

        if has_tests:
            has_test_reg = any(
                f == "docs/registry/test_coverage_registry.md"
                or f.endswith("/docs/registry/test_coverage_registry.md")
                for f in norm_files
            )
            if not has_test_reg:
                violations.append("Modified tests/ files without updating 'docs/registry/test_coverage_registry.md'")
                missing_registries.append("docs/registry/test_coverage_registry.md")

        if has_migrations:
            has_mig_reg = any(
                f == "docs/registry/migration_registry.md"
                or f.endswith("/docs/registry/migration_registry.md")
                for f in norm_files
            )
            if not has_mig_reg:
                violations.append("Modified SQL migration files without updating 'docs/registry/migration_registry.md'")
                missing_registries.append("docs/registry/migration_registry.md")

        for f in norm_files:
            if not f.endswith(".md"):
                continue

            if "/" not in f:
                if f not in self.ALLOWED_ROOT_MD:
                    invalid_markdown.append(f)
                    violations.append(f"Markdown file '{f}' is forbidden directly at repository root")

            elif f.startswith("docs/"):
                if f == "docs/README.md":
                    continue
                if not any(f.startswith(prefix) for prefix in self.ALLOWED_DOCS_DIRS):
                    invalid_markdown.append(f)
                    violations.append(
                        f"Markdown file '{f}' is in forbidden docs location. Allowed subdirectories: {list(self.ALLOWED_DOCS_DIRS)}"
                    )

        if violations:
            return GateFinding(
                gate_id="TRACEABILITY_REGISTRY_OUT_OF_SYNC",
                rule_id="TRACEABILITY_REGISTRY_OUT_OF_SYNC",
                verdict="BLOCK",
                reason="; ".join(violations),
                details={
                    "violations": violations,
                    "missing_registries": missing_registries,
                    "invalid_markdown_files": invalid_markdown,
                },
            )

        return GateFinding(
            gate_id="TRACEABILITY_REGISTRY_OUT_OF_SYNC",
            rule_id="TRACEABILITY_REGISTRY_OUT_OF_SYNC",
            verdict="PASS",
            reason="All modified files satisfy traceability registry and documentation location rules",
            details={},
        )
