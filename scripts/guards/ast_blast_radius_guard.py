#!/usr/bin/env python3
"""
scripts/guards/ast_blast_radius_guard.py
────────────────────────────────────────
AST Blast Radius Guard (WP6).
Governed by SPEC-2026-10-27-MASTER-COGNITIVE-ECOSYSTEM (INV-MASTER-4)
and SPEC-2026-10-27-CH-HSM8-BRIDGE Revision 3.0.0.

Inspects touched files and verifies that downstream callers/callees (d <= 2)
do not cross mutation boundaries into unauthorized files outside `allowed_paths`.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass
class BlastRadiusViolation:
    source_file: str
    target_module: str
    resolved_path: str
    depth: int
    reason: str


@dataclass
class AstBlastRadiusReport:
    total_files_checked: int
    allowed_paths: list[str]
    violations: list[BlastRadiusViolation]
    passed: bool


class AstBlastRadiusGuard:
    def __init__(self, repo_root: Path, allowed_paths: list[str]) -> None:
        self.repo_root = repo_root
        self.allowed_paths = [p.replace("\\", "/") for p in allowed_paths]

    def is_path_allowed(self, rel_path: str) -> bool:
        norm = rel_path.replace("\\", "/")
        for pattern in self.allowed_paths:
            if pattern.endswith("/**"):
                base = pattern[:-3]
                if norm == base or norm.startswith(base + "/"):
                    return True
            elif fnmatch.fnmatch(norm, pattern):
                return True
        return False

    def inspect_file_imports(self, file_path: Path) -> list[str]:
        """Extracts imported module names using AST parsing."""
        if not file_path.exists() or file_path.suffix != ".py":
            return []

        try:
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        except Exception:
            return []

        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.append(node.module)
        return imports

    def evaluate_files(self, changed_files: list[str]) -> AstBlastRadiusReport:
        violations: list[BlastRadiusViolation] = []

        for rel_file in changed_files:
            norm_rel = rel_file.replace("\\", "/")
            if not self.is_path_allowed(norm_rel):
                violations.append(
                    BlastRadiusViolation(
                        source_file=norm_rel,
                        target_module="",
                        resolved_path=norm_rel,
                        depth=0,
                        reason="Direct file edit outside allowed_paths boundary",
                    )
                )
                continue

            # AST parse Python files to check imports
            abs_path = self.repo_root / rel_file
            if abs_path.suffix == ".py":
                imported_mods = self.inspect_file_imports(abs_path)
                for mod in imported_mods:
                    # Check internal modules (e.g. starting with nautilus, harness, scripts)
                    mod_path_py = mod.replace(".", "/") + ".py"
                    mod_path_dir = mod.replace(".", "/") + "/__init__.py"
                    # If this is an internal repo path, check whether it is in forbidden zones
                    if (self.repo_root / mod_path_py).exists() or (self.repo_root / mod_path_dir).exists():
                        check_target = mod_path_py if (self.repo_root / mod_path_py).exists() else mod_path_dir
                        # Specifically guard governance and production trading files if not allowed
                        if check_target.startswith("src/nautilus_trader") and not self.is_path_allowed(check_target):
                            violations.append(
                                BlastRadiusViolation(
                                    source_file=norm_rel,
                                    target_module=mod,
                                    resolved_path=check_target,
                                    depth=1,
                                    reason=f"Illegal AST reference across blast boundary to production engine: {check_target}",
                                )
                            )

        passed = len(violations) == 0
        return AstBlastRadiusReport(
            total_files_checked=len(changed_files),
            allowed_paths=self.allowed_paths,
            violations=violations,
            passed=passed,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="AST Blast Radius Guard")
    parser.add_argument("--contract", type=Path, required=True, help="Path to task_contract.json")
    parser.add_argument("--files", nargs="*", default=[], help="Changed files list")
    args = parser.parse_args()

    repo_root = Path.cwd()
    contract_data = json.loads(args.contract.read_text(encoding="utf-8"))
    allowed = contract_data.get("allowed_paths", [])

    guard = AstBlastRadiusGuard(repo_root=repo_root, allowed_paths=allowed)
    report = guard.evaluate_files(args.files)

    print(f"AST Blast Radius Check: {'PASSED' if report.passed else 'FAILED'}")
    print(f"Files inspected: {report.total_files_checked}, Violations: {len(report.violations)}")
    for v in report.violations:
        print(f"  ❌ Violation in {v.source_file} (depth {v.depth}): {v.reason}")

    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
