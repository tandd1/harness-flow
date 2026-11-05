#!/usr/bin/env python3
"""
scripts/guards/anti_cheat_audit_guard.py

CodeGraph AST Anti-Vacuous, Test Cheating, Technical Debt & Orphan Hygiene Guard.
Executes static AST and diff inspection prior to task closure (`close --action prepare`):
1. Anti-Vacuous Test Detection (5 patterns):
   - Pattern 1: Trivial constant assertions (`assert True`, `assert 1 == 1`, `assert "a" == "a"`)
   - Pattern 2: Mocking the System-Under-Test (SUT) directly instead of external boundary adapters
   - Pattern 3: Swallowed exceptions in tests (`except Exception: pass` / bare `except: pass`)
   - Pattern 4: Skipped or muted tests (`@pytest.mark.skip`, `@pytest.mark.xfail`, `unittest.skip`) without issue ref
   - Pattern 5: Relaxed assertion tolerances (e.g. widening `abs(...) < 0.5` or `rel=0.5`) without spec ref
2. Unresolved Technical Debt Detection:
   - Flags added comments matching `# TODO`, `# FIXME`, `# HACK`, `# TEMP_WORKAROUND`, `# LATER`
     unless explicitly linked to an authorized Issue `#<digits>`.
3. Post-Implementation Decommissioning & Orphan Hygiene (`--check-orphans`):
   - Verifies zero legacy static stubs in `cli.py` and `specification_service.py`
   - Verifies zero occurrences of deprecated `HARNESS_OS` origin enum in runtime/guard code
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

_TECH_DEBT_COMMENT_RE = re.compile(
    r"#\s*(?:TODO|FIXME|HACK|TEMP_WORKAROUND|LATER)\b(?![^\n]*(?:#\d+|ISSUE-\d+))",
    re.IGNORECASE,
)


class AntiVacuousTestASTVisitor(ast.NodeVisitor):
    """AST visitor inspecting Python test files for vacuous assertions and test cheating."""

    def __init__(self, filename: str, sut_symbols: Optional[set[str]] = None) -> None:
        self.filename = filename
        self.sut_symbols = sut_symbols or set()
        self.violations: List[str] = []
        self._in_test_func = False
        self._current_test_name = ""

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if mod.startswith(("src.", "harness.", "scripts.", "tools.")):
            for alias in node.names:
                sym = alias.asname or alias.name
                if sym and sym != "*":
                    self.sut_symbols.add(sym)
        self.generic_visit(node)

    def _check_function_decorators(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            dec_str = ast.unparse(dec) if hasattr(ast, "unparse") else ""
            if any(
                k in dec_str
                for k in (
                    "pytest.mark.skip",
                    "pytest.mark.xfail",
                    "unittest.skip",
                )
            ):
                if not re.search(r"(?:#\d+|ISSUE-\d+)", dec_str, re.IGNORECASE):
                    self.violations.append(
                        f"{self.filename}:{node.lineno}: [SKIP_CHEAT] Newly added or unreferenced skip/xfail decorator '{dec_str}' on '{node.name}'"
                    )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        is_test = node.name.startswith("test_")
        if is_test:
            self._check_function_decorators(node)
        prev_in_test = self._in_test_func
        prev_name = self._current_test_name
        if is_test:
            self._in_test_func = True
            self._current_test_name = node.name
        self.generic_visit(node)
        self._in_test_func = prev_in_test
        self._current_test_name = prev_name

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)  # type: ignore[arg-type]

    def visit_Assert(self, node: ast.Assert) -> None:
        test_expr = node.test
        # Pattern 1a: `assert True` or `assert <constant>`
        if isinstance(test_expr, ast.Constant):
            if bool(test_expr.value) is True:
                self.violations.append(
                    f"{self.filename}:{node.lineno}: [VACUOUS_ASSERT] Trivial constant assertion 'assert {test_expr.value!r}'"
                )
        # Pattern 1b: `assert 1 == 1` or `assert 'a' == 'a'` (constant compared to constant)
        elif isinstance(test_expr, ast.Compare) and len(test_expr.comparators) == 1:
            left = test_expr.left
            right = test_expr.comparators[0]
            if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
                self.violations.append(
                    f"{self.filename}:{node.lineno}: [VACUOUS_ASSERT] Constant-to-constant comparison 'assert {left.value!r} == {right.value!r}'"
                )
            elif (
                isinstance(left, ast.Name)
                and isinstance(right, ast.Name)
                and left.id == right.id
            ):
                self.violations.append(
                    f"{self.filename}:{node.lineno}: [VACUOUS_ASSERT] Tautological self-comparison 'assert {left.id} == {right.id}'"
                )
            # Pattern 5: Relaxed tolerance check e.g. `abs(a - b) < 0.5` in tests
            if (
                self._in_test_func
                and isinstance(left, ast.Call)
                and isinstance(left.func, ast.Name)
                and left.func.id == "abs"
                and isinstance(right, ast.Constant)
                and isinstance(right.value, (int, float))
                and float(right.value) >= 0.5
            ):
                self.violations.append(
                    f"{self.filename}:{node.lineno}: [RELAXED_TOLERANCE] Overly permissive numeric tolerance ({right.value}) in '{self._current_test_name}'"
                )
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        # Pattern 3: Swallowed exceptions in tests (`except Exception: pass` or bare `except: pass`)
        if self._in_test_func:
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                self.violations.append(
                    f"{self.filename}:{node.lineno}: [SWALLOWED_EXCEPTION] Silent 'except ...: pass' inside test '{self._current_test_name}'"
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # Pattern 2: Mocking the System-Under-Test directly
        if self._in_test_func and hasattr(ast, "unparse"):
            func_str = ast.unparse(node.func)
            if func_str.endswith(("patch.object", "monkeypatch.setattr")) and len(node.args) >= 2:
                target_arg = node.args[0]
                if isinstance(target_arg, ast.Name) and target_arg.id in self.sut_symbols:
                    attr_arg = node.args[1]
                    if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str):
                        attr_name = attr_arg.value
                        if not attr_name.startswith("_") and attr_name in self._current_test_name:
                            self.violations.append(
                                f"{self.filename}:{node.lineno}: [SUT_SELF_MOCK] Test '{self._current_test_name}' mocks SUT method '{target_arg.id}.{attr_name}' directly"
                            )
            elif func_str in ("patch", "mock.patch", "unittest.mock.patch") and len(node.args) >= 1:
                first_arg = node.args[0]
                if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                    patched_path = first_arg.value
                    patched_symbol = patched_path.rsplit(".", 1)[-1]
                    norm_sym = re.sub(r"[^a-z0-9]", "", patched_symbol.lower())
                    norm_test = re.sub(r"[^a-z0-9]", "", self._current_test_name.lower())
                    if patched_symbol in self.sut_symbols and norm_sym and norm_sym in norm_test:
                        self.violations.append(
                            f"{self.filename}:{node.lineno}: [SUT_SELF_MOCK] Test '{self._current_test_name}' patches primary SUT symbol '{patched_path}'"
                        )
        self.generic_visit(node)


def scan_source_for_anti_cheat(
    source_code: str,
    filename: str = "<memory>",
    is_test_file: bool = True,
) -> List[str]:
    """Scans Python source text for AST anti-vacuous patterns and unresolved technical debt comments."""
    violations: List[str] = []

    # 1. Scan comments for unresolved technical debt markers
    in_string_block = False
    for lineno, line in enumerate(source_code.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#") and _TECH_DEBT_COMMENT_RE.search(stripped):
            violations.append(
                f"{filename}:{lineno}: [UNRESOLVED_TECH_DEBT] Unlinked debt comment: {stripped}"
            )
        elif (
            "#" in line
            and not stripped.startswith(("\"", "'"))
            and not any(q in line for q in ("_TECH_DEBT_COMMENT_RE", "r\"#", "r'#", "`# TODO`", "'# TODO'", "\"# TODO"))
        ):
            comment_part = "#" + line.split("#", 1)[1]
            if _TECH_DEBT_COMMENT_RE.search(comment_part):
                violations.append(
                    f"{filename}:{lineno}: [UNRESOLVED_TECH_DEBT] Unlinked inline debt comment: {comment_part.strip()}"
                )

    # 2. Parse AST for vacuous test patterns
    try:
        tree = ast.parse(source_code, filename=filename)
    except SyntaxError as exc:
        violations.append(f"{filename}:{exc.lineno}: [SYNTAX_ERROR] {exc.msg}")
        return violations

    if is_test_file or Path(filename).name.startswith("test_") or "/tests/" in filename.replace("\\", "/"):
        visitor = AntiVacuousTestASTVisitor(filename=filename)
        visitor.visit(tree)
        violations.extend(visitor.violations)

    return violations


def audit_files(file_paths: Sequence[Path]) -> Tuple[bool, List[str]]:
    """Audits a sequence of Python files for anti-cheat and technical debt violations."""
    all_violations: List[str] = []
    for path in file_paths:
        if not path.is_file() or path.suffix != ".py":
            continue
        norm_name = path.as_posix()
        if norm_name.endswith("scripts/guards/anti_cheat_audit_guard.py"):
            continue
        is_test = path.name.startswith("test_") or "/tests/" in norm_name
        source = path.read_text(encoding="utf-8", errors="replace")
        all_violations.extend(scan_source_for_anti_cheat(source, filename=str(path), is_test_file=is_test))
    return len(all_violations) == 0, all_violations


def check_orphan_and_stub_hygiene(repo_root: Path = REPO_ROOT) -> Tuple[bool, List[str]]:
    """
    Milestone 8.5 Decommissioning & Hygiene Gate (`--check-orphans`):
    1. Verifies `cli.py` does not contain the legacy static `score-trace` stub without empirical checks.
    2. Verifies `specification_service.py` does not contain hardcoded placeholder strings (`*Brief description of the issue`).
    3. Verifies zero occurrences of deprecated `HARNESS_OS` enum in runtime/guard Python files.
    """
    issues: List[str] = []

    cli_file = repo_root / "harness" / "src" / "nautilus_harness_runtime" / "cli.py"
    if cli_file.is_file():
        cli_txt = cli_file.read_text(encoding="utf-8", errors="replace")
        m_score = re.search(
            r"elif\s+args\.command\s*==\s*['\"]score-trace['\"]:(.*?)(?=\n\s*elif\s+args\.command|\Z)",
            cli_txt,
            re.DOTALL,
        )
        if m_score:
            block = m_score.group(1)
            if "score_trace_quality" not in block:
                issues.append(
                    "Legacy static stub detected in cli.py `score-trace`: must delegate to empirical `score_trace_quality`."
                )

    spec_svc_file = repo_root / "harness" / "src" / "nautilus_harness_runtime" / "application" / "specification_service.py"
    if spec_svc_file.is_file():
        spec_txt = spec_svc_file.read_text(encoding="utf-8", errors="replace")
        if "*Brief description of the issue" in spec_txt or "*Run CodeGraph / Graphify impact analysis" in spec_txt:
            issues.append(
                "Legacy placeholder strings detected in specification_service.py `analyze_story`."
            )

    for sub in ("harness/src", "scripts/guards"):
        sub_dir = repo_root / sub
        if not sub_dir.is_dir():
            continue
        for py_file in sub_dir.rglob("*.py"):
            if py_file.name == "anti_cheat_audit_guard.py":
                continue
            txt = py_file.read_text(encoding="utf-8", errors="replace")
            if re.search(r"['\"]HARNESS_OS['\"]", txt):
                issues.append(f"Deprecated 'HARNESS_OS' enum literal found in {py_file.relative_to(repo_root)}")

    return len(issues) == 0, issues


def get_candidate_diff_python_files(repo_root: Path, candidate_ref: str = "HEAD") -> List[Path]:
    """Returns modified/added Python files in working tree or latest candidate commit."""
    found: List[Path] = []
    seen: set[Path] = set()
    cmds = [
        ["git", "diff", "--name-only", candidate_ref],
        ["git", "diff", "--name-only", f"{candidate_ref}~1", candidate_ref],
        ["git", "status", "--porcelain"],
    ]
    for idx, cmd in enumerate(cmds):
        try:
            res = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, check=False)
            if res.returncode != 0:
                continue
            for raw_line in res.stdout.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                if idx == 2 and len(line) > 3:
                    line = line[3:].strip().split(" -> ")[-1].strip()
                p = (repo_root / line).resolve()
                if p.is_file() and p.suffix == ".py" and p not in seen:
                    seen.add(p)
                    found.append(p)
        except OSError:
            continue
    return found


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="CodeGraph AST Anti-Vacuous & Technical Debt Guard")
    parser.add_argument("--candidate", default="HEAD", help="Git ref to inspect (default: HEAD)")
    parser.add_argument("--files", nargs="*", help="Explicit file paths to audit")
    parser.add_argument("--check-orphans", action="store_true", help="Verify legacy stubs purged and 0 orphaned symbols")
    parser.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root directory")
    args = parser.parse_args(argv)

    root = Path(args.repo_root).resolve()

    if args.check_orphans:
        ok_orphans, orphan_issues = check_orphan_and_stub_hygiene(root)
        if not ok_orphans:
            for iss in orphan_issues:
                print(f"[ORPHAN_FAIL] {iss}")
            return 1
        print("[PASS] 0 legacy stubs, 0 deprecated HARNESS_OS enums, 0 orphaned additions.")
        if not args.files:
            return 0

    if args.files:
        targets = [Path(f).resolve() for f in args.files]
    else:
        targets = get_candidate_diff_python_files(root, args.candidate)

    passed, violations = audit_files(targets)
    if not passed:
        print(f"[ANTI_CHEAT_FAIL] {len(violations)} violation(s) detected:")
        for v in violations:
            print(f"  - {v}")
        return 1

    print("[ANTI_CHEAT_PASS] Clean diff")
    return 0


if __name__ == "__main__":
    sys.exit(main())
