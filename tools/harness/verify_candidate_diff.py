#!/usr/bin/env python3
"""
tools/harness/verify_candidate_diff.py

Automated Machine Gate for Nautilus Harness OS:
1. Non-Test Mutation Check: Ensures functional/bugfix tasks modify production source code,
   prohibiting test-only deception.
2. Orphaned Symbol Guard: Detects newly defined functions/classes in production code that have
   zero callers across production code (excluding tests).
3. Test-Only Seam Guard: Flags dummy test-only flags/methods introduced into production code.
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple


PROD_PATH_PREFIXES = (
    "src/",
    "runtime/",
    "harness/src/",
    "harness/config/",
    "tools/",
    "scripts/",
)

DOCS_TEST_PREFIXES = (
    "tests/",
    "docs/",
    "reports/",
    "archive/",
    ".agents/",
)


def get_git_diff_files(base_ref: str = "HEAD", root_dir: Path | None = None) -> List[str]:
    """Retrieve list of modified and untracked files relative to base_ref."""
    cwd = root_dir or Path.cwd()
    cmd = ["git", "diff", "--name-only", base_ref]
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    files = set(filter(None, [line.strip().replace("\\", "/") for line in res.stdout.splitlines()]))

    # Also check staged files
    cmd_staged = ["git", "diff", "--name-only", "--cached"]
    res_staged = subprocess.run(cmd_staged, cwd=cwd, capture_output=True, text=True)
    files.update(filter(None, [line.strip().replace("\\", "/") for line in res_staged.stdout.splitlines()]))

    return sorted(list(files))


def verify_production_mutation(changed_files: List[str], task_kind: str = "FEATURE") -> Tuple[bool, str]:
    """Check that non-test, non-doc tasks modify at least one production source file."""
    if task_kind.upper() in ("TEST_ONLY", "DOCS_ONLY"):
        return True, f"Bypassed production mutation check for task kind: {task_kind}"

    prod_files = [
        f for f in changed_files
        if any(f.startswith(prefix) for prefix in PROD_PATH_PREFIXES)
        and not f.startswith("tests/")
    ]

    if not prod_files:
        return False, (
            "TEST_ONLY_IMPLEMENTATION_PROHIBITED: Task modified only tests/docs without touching "
            "production source files (src/, runtime/, tools/, scripts/, harness/src/). "
            "Logic must be integrated into production code."
        )

    return True, f"Verified {len(prod_files)} modified production source file(s)."


def extract_new_symbols(file_path: Path, old_content: str, new_content: str) -> List[Tuple[str, str]]:
    """Extract newly added function and class names comparing old vs new content."""
    old_symbols = set()
    if old_content:
        try:
            old_tree = ast.parse(old_content)
            for node in ast.walk(old_tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    old_symbols.add(node.name)
        except Exception:
            pass

    new_symbols = []
    try:
        new_tree = ast.parse(new_content)
        for node in ast.walk(new_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                # Ignore dunder methods and private helpers with leading underscore
                if node.name not in old_symbols and not node.name.startswith("__"):
                    new_symbols.append((node.name, type(node).__name__))
    except Exception:
        pass

    return new_symbols


def check_symbol_callers(root_dir: Path, symbol_name: str, defining_file: Path) -> int:
    """Count references to symbol_name across production source files outside defining_file."""
    callers_count = 0
    # Search across all production directories
    for prefix in ("src", "runtime", "tools", "scripts", "harness/src"):
        dir_path = root_dir / prefix
        if not dir_path.exists():
            continue
        for py_file in dir_path.rglob("*.py"):
            if py_file.resolve() == defining_file.resolve():
                continue
            try:
                content = py_file.read_text(encoding="utf-8", errors="ignore")
                # Word boundary search for symbol reference
                if re.search(r"\b" + re.escape(symbol_name) + r"\b", content):
                    callers_count += 1
            except Exception:
                continue
    return callers_count


def verify_orphaned_symbols(root_dir: Path, changed_files: List[str]) -> Tuple[bool, List[str]]:
    """Verify that newly defined production symbols are wired with at least one caller or exported in __init__."""
    orphans = []
    for rel_path in changed_files:
        if not any(rel_path.startswith(p) for p in ("src/", "runtime/")):
            continue
        if not rel_path.endswith(".py"):
            continue

        file_path = root_dir / rel_path
        if not file_path.exists():
            continue

        # Get git base content
        cmd = ["git", "show", f"HEAD:{rel_path}"]
        res = subprocess.run(cmd, cwd=root_dir, capture_output=True, text=True)
        old_content = res.stdout if res.returncode == 0 else ""
        new_content = file_path.read_text(encoding="utf-8", errors="ignore")

        new_symbols = extract_new_symbols(file_path, old_content, new_content)
        for sym_name, sym_type in new_symbols:
            # Check if exported in a package __init__.py or called anywhere in production
            callers = check_symbol_callers(root_dir, sym_name, file_path)
            if callers == 0:
                # Check if it is called internally in the same file multiple times
                internal_refs = len(re.findall(r"\b" + re.escape(sym_name) + r"\b", new_content))
                # 1 ref means only the definition itself exists!
                if internal_refs <= 1:
                    orphans.append(f"{rel_path}::{sym_name} ({sym_type}) - 0 production callers")

    if orphans:
        return False, orphans
    return True, []


def verify_test_only_seams(root_dir: Path, changed_files: List[str]) -> Tuple[bool, List[str]]:
    """Check for suspicious test-only seams added to production files."""
    seam_violations = []
    suspicious_patterns = [
        r"if\s+.*is_testing\b",
        r"if\s+.*_in_test\b",
        r"def\s+_for_test\w*\(",
        r"def\s+test_only_\w*\(",
    ]
    for rel_path in changed_files:
        if not any(rel_path.startswith(p) for p in ("src/", "runtime/")):
            continue
        if not rel_path.endswith(".py"):
            continue

        file_path = root_dir / rel_path
        if not file_path.exists():
            continue

        content = file_path.read_text(encoding="utf-8", errors="ignore")
        for pat in suspicious_patterns:
            matches = re.findall(pat, content)
            if matches:
                seam_violations.append(f"{rel_path}: matches suspicious test seam pattern '{pat}'")

    if seam_violations:
        return False, seam_violations
    return True, []


def run_all_checks(root_dir: Path, changed_files: List[str], task_kind: str = "FEATURE") -> bool:
    """Run all three integrity checks and print summary."""
    print(f"=== Verifying Candidate Diff Integrity ({len(changed_files)} files) ===")

    # 1. Non-test production mutation check
    ok_mutation, msg_mutation = verify_production_mutation(changed_files, task_kind)
    if not ok_mutation:
        print(f"❌ [GATE FAIL] {msg_mutation}")
        return False
    print(f"✓ [PASS] {msg_mutation}")

    # 2. Test-only seams check
    ok_seams, seams = verify_test_only_seams(root_dir, changed_files)
    if not ok_seams:
        print("❌ [GATE FAIL] Detected test-only seams in production code:")
        for s in seams:
            print(f"   - {s}")
        return False
    print("✓ [PASS] Zero test-only seams detected in production code.")

    # 3. Orphaned symbols check
    ok_orphans, orphans = verify_orphaned_symbols(root_dir, changed_files)
    if not ok_orphans:
        print(f"⚠️ [WARNING/GATE] Detected {len(orphans)} new unreferenced symbol(s) in production code:")
        for o in orphans:
            print(f"   - {o}")
        print("Ensure newly added classes and functions are properly wired to their production callers.")
        # Fail if task kind requires strict zero-orphan
        if task_kind.upper() in ("STRICT", "ZERO_ORPHAN"):
            return False

    print("✓ All diff integrity verification gates passed successfully.")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Candidate Diff Integrity")
    parser.add_argument("--base", default="HEAD", help="Base git ref for diff (default: HEAD)")
    parser.add_argument("--task-kind", default="FEATURE", help="Task kind (FEATURE, BUG_FIX, TEST_ONLY, DOCS_ONLY)")
    parser.add_argument("--files", nargs="*", help="Explicit list of files instead of git diff")
    args = parser.parse_args()

    root_dir = Path(__file__).resolve().parents[2]
    changed_files = args.files if args.files else get_git_diff_files(args.base, root_dir)

    success = run_all_checks(root_dir, changed_files, args.task_kind)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
