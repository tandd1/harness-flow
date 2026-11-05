#!/usr/bin/env python3
"""
tools/harness/unslop_guard.py
───────────────────────────────
In-Flight AST Linter & Slop Pruner (Shift-Left Quality Engine).

Proactively enforces production quality standards inside worktrees before
candidate commits reach backend gates (checklist_guard.py, verify_candidate_diff.py).

Checks:
  1. GAP-08 Hardcoded Identifiers: Flags TASK-*, story-*, WP-*, NHR-* literals.
  2. Exception Swallowing: Flags bare except:, pass-only excepts, and silent fallbacks.
  3. Orphaned Symbols: Detects new functions/classes with zero production callers.
  4. Conversational Slop: Flags or prunes low-value LLM chatter comments.

Usage:
    python tools/harness/unslop_guard.py --diff-only
    python tools/harness/unslop_guard.py --check [paths ...]
    python tools/harness/unslop_guard.py --fix [paths ...]
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
from pathlib import Path
from typing import List, Set, Tuple

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent

# GAP-08 Regex patterns aligned with checklist_guard.py
TASK_ID_LITERAL_RE = re.compile(r"\b(?:TASK-[A-Za-z0-9_.-]{2,}|story-(?:auto-)?\d{8}-[A-Za-z0-9_.-]+)\b")
PHASE_ID_LITERAL_RE = re.compile(r"\b(?:WP-?\d+[A-Za-z0-9_.-]*|P\d+[A-Z]?-[A-Z0-9_.-]{2,}|CBA-[A-Z0-9_.-]+)\b")
RELEASE_ID_LITERAL_RE = re.compile(r"\b(?:NHR-\d+(?:\.\d+)*|NVA-\d+(?:\.\d+)*)\b")

# Low-value conversational chatter comments from LLM generation
SLOP_COMMENT_PATTERNS = [
    re.compile(r"^\s*#\s*(?:This function|This method|This class)\s+(?:is used to|does|will|handles|implements)\b.*$", re.IGNORECASE),
    re.compile(r"^\s*#\s*(?:Initialize|Instantiate)\s+(?:the|a)\s+(?:class|instance|variable|object)\b.*$", re.IGNORECASE),
    re.compile(r"^\s*#\s*Return\s+(?:the\s+)?(?:result|output|value|response)\b.*$", re.IGNORECASE),
    re.compile(r"^\s*#\s*(?:Helper|Utility)\s+function\s+for\b.*$", re.IGNORECASE),
    re.compile(r"^\s*#\s*(?:Step\s+\d+|TODO:\s+implement)\b.*$", re.IGNORECASE),
]

PROD_PREFIXES = ("src/", "runtime/", "harness/src/")


def get_git_diff_files(root: Path) -> List[Path]:
    """Retrieve list of modified and staged python files relative to HEAD."""
    files: Set[Path] = set()
    for cmd in (["git", "diff", "--name-only", "HEAD"], ["git", "diff", "--name-only", "--cached"]):
        res = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                path_str = line.strip().replace("\\", "/")
                if path_str.endswith(".py"):
                    p = root / path_str
                    if p.is_file():
                        files.add(p)
    return sorted(list(files))


def get_rel_path(file_path: Path) -> str:
    """Safely get relative path if within repo root, else return string path."""
    try:
        return str(file_path.relative_to(_REPO_ROOT)).replace("\\", "/")
    except ValueError:
        return str(file_path).replace("\\", "/")


def check_gap08_literals(file_path: Path, content: str) -> List[Tuple[int, str, str]]:
    """Check for hardcoded Task/Phase/Release ID literals in code (GAP-08)."""
    violations = []
    lines = content.splitlines()
    rel = get_rel_path(file_path)
    if rel.startswith("tests/") or rel.startswith("docs/"):
        return []

    for lineno, line in enumerate(lines, 1):
        
        # Check task literals
        m = TASK_ID_LITERAL_RE.search(line)
        if m and "guard-pattern" not in line and "RE = " not in line:
            violations.append((lineno, "GAP-08_TASK_ID_LITERAL", f"Hardcoded Task ID literal: '{m.group(0)}'"))
        
        m_phase = PHASE_ID_LITERAL_RE.search(line)
        if m_phase and "guard-pattern" not in line and "RE = " not in line:
            violations.append((lineno, "GAP-08_PHASE_ID_LITERAL", f"Hardcoded Phase/WP ID literal: '{m_phase.group(0)}'"))

        m_rel = RELEASE_ID_LITERAL_RE.search(line)
        if m_rel and "guard-pattern" not in line and "RE = " not in line:
            violations.append((lineno, "GAP-08_RELEASE_ID_LITERAL", f"Hardcoded Release ID literal: '{m_rel.group(0)}'"))

    return violations


def check_silent_exceptions(file_path: Path, content: str) -> List[Tuple[int, str, str]]:
    """Detect bare except:, pass-only excepts, or exception swallowing using AST."""
    violations = []
    rel = get_rel_path(file_path)
    # Check production prefixes, or any standalone python file if not in repo root
    if file_path.is_relative_to(_REPO_ROOT) and not any(rel.startswith(p) for p in PROD_PREFIXES):
        return []

    try:
        tree = ast.parse(content, filename=str(file_path))
    except SyntaxError:
        return []

    for node in ast.walk(tree):
        if isinstance(node, ast.Try):
            for handler in node.handlers:
                lineno = handler.lineno
                # Check 1: Bare except (handler.type is None)
                if handler.type is None:
                    violations.append((lineno, "BARE_EXCEPT", "Bare 'except:' caught without specifying exception class."))
                    continue

                exc_name = ast.unparse(handler.type) if hasattr(ast, "unparse") else ""
                body = handler.body

                # Check 2: Empty or pass-only handler
                if len(body) == 1 and isinstance(body[0], ast.Pass):
                    violations.append((lineno, "PASS_ONLY_EXCEPT", f"Except block for '{exc_name}' contains only 'pass'."))
                    continue

                # Check 3: Broad exception swallowing without raise or log
                is_broad = exc_name in ("Exception", "BaseException", "object")
                has_raise = any(isinstance(stmt, ast.Raise) for stmt in ast.walk(handler))
                has_log = False
                for stmt in ast.walk(handler):
                    if isinstance(stmt, ast.Call):
                        func_repr = (ast.unparse(stmt.func) if hasattr(ast, "unparse") else "").lower()
                        if any(x in func_repr for x in ["log", "warn", "error", "exception", "critical", "info"]):
                            has_log = True
                            break

                if is_broad and not has_raise and not has_log:
                    violations.append((lineno, "SILENT_EXCEPTION_SWALLOWED", f"Broad '{exc_name}' caught without re-raise or logging."))

    return violations


def check_conversational_slop(file_path: Path, content: str) -> List[Tuple[int, str, str]]:
    """Scan for conversational filler comments left by LLMs."""
    violations = []
    rel = get_rel_path(file_path)
    if rel.startswith("tests/") or rel.startswith("docs/"):
        return []
    lines = content.splitlines()
    for lineno, line in enumerate(lines, 1):
        # Ignore comments with architectural annotation or guard comments
        if "# reason:" in line or "# guard-" in line or "# pragma:" in line:
            continue
        for pat in SLOP_COMMENT_PATTERNS:
            if pat.match(line):
                violations.append((lineno, "CONVERSATIONAL_SLOP", f"Conversational comment: '{line.strip()}'"))
                break
    return violations


def check_orphaned_symbols(file_path: Path, content: str) -> List[Tuple[int, str, str]]:
    """Check if newly defined symbols in production files have 0 callers."""
    rel = get_rel_path(file_path)
    if not (rel.startswith("src/") or rel.startswith("runtime/")):
        return []

    # Get base HEAD version
    cmd = ["git", "show", f"HEAD:{rel}"]
    res = subprocess.run(cmd, cwd=_REPO_ROOT, capture_output=True, text=True)
    old_content = res.stdout if res.returncode == 0 else ""

    from tools.harness.verify_candidate_diff import extract_new_symbols, check_symbol_callers
    new_symbols = extract_new_symbols(file_path, old_content, content)
    violations = []

    for sym_name, sym_type in new_symbols:
        callers = check_symbol_callers(_REPO_ROOT, sym_name, file_path)
        if callers == 0:
            # Check internal references
            internal_refs = len(re.findall(r"\b" + re.escape(sym_name) + r"\b", content))
            if internal_refs <= 1:
                violations.append((1, "ORPHANED_SYMBOL", f"Newly added {sym_type} '{sym_name}' has 0 production callers."))

    return violations


def fix_file(file_path: Path) -> int:
    """Apply automatic fixes: prune conversational slop comments."""
    content = file_path.read_text(encoding="utf-8", errors="ignore")
    lines = content.splitlines(keepends=True)
    new_lines = []
    removed_count = 0

    for line in lines:
        if "# reason:" in line or "# guard-" in line or "# pragma:" in line:
            new_lines.append(line)
            continue
        is_slop = any(pat.match(line) for pat in SLOP_COMMENT_PATTERNS)
        if is_slop:
            removed_count += 1
            continue
        new_lines.append(line)

    if removed_count > 0:
        file_path.write_text("".join(new_lines), encoding="utf-8")
        print(f"  [FIXED] {file_path.name}: Stripped {removed_count} conversational slop line(s).")
    return removed_count


def audit_file(file_path: Path) -> List[Tuple[int, str, str]]:
    """Run all unslop checks on a single file."""
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except Exception as exc:
        return [(0, "FILE_READ_ERROR", str(exc))]

    violations = []
    violations.extend(check_gap08_literals(file_path, content))
    violations.extend(check_silent_exceptions(file_path, content))
    violations.extend(check_conversational_slop(file_path, content))
    violations.extend(check_orphaned_symbols(file_path, content))
    return violations


def main():
    parser = argparse.ArgumentParser(description="Shift-Left AST Linter & Unslop Guard")
    parser.add_argument("paths", nargs="*", help="File or directory paths to audit")
    parser.add_argument("--diff-only", action="store_true", help="Audit only modified git files")
    parser.add_argument("--check", action="store_true", help="Audit files and return exit code 1 on violations")
    parser.add_argument("--fix", action="store_true", help="Automatically prune slop comments")

    args = parser.parse_args()

    target_files: List[Path] = []
    if args.diff_only or (not args.paths and not args.diff_only):
        target_files = get_git_diff_files(_REPO_ROOT)
    else:
        for p_str in args.paths:
            p = Path(p_str)
            if not p.is_absolute():
                p = _REPO_ROOT / p
            if p.is_file() and p.suffix == ".py":
                target_files.append(p)
            elif p.is_dir():
                target_files.extend(list(p.rglob("*.py")))

    if not target_files:
        print("[unslop_guard] No candidate Python files found to inspect.")
        sys.exit(0)

    if args.fix:
        print(f"[unslop_guard] Running fix on {len(target_files)} file(s)...")
        total_fixes = 0
        for f in target_files:
            total_fixes += fix_file(f)
        print(f"[unslop_guard] Fix completed ({total_fixes} total improvements).")

    print(f"[unslop_guard] Auditing {len(target_files)} file(s) for slop, GAP-08, and exceptions...")
    total_violations = 0
    for f in target_files:
        rel = get_rel_path(f)
        v_list = audit_file(f)
        if v_list:
            total_violations += len(v_list)
            print(f"\n[FAIL] {rel} ({len(v_list)} issue(s)):")
            for lineno, vtype, msg in v_list:
                print(f"  Line {lineno:4d} | [{vtype}] {msg}")

    print("\n" + "=" * 60)
    if total_violations == 0:
        print("[unslop_guard] PASS: 100% clean! Zero slop, zero GAP-08 literals, zero orphaned symbols.")
        sys.exit(0)
    else:
        print(f"[unslop_guard] FAILED: {total_violations} violation(s) detected. Please resolve before commit.")
        sys.exit(1 if args.check else 0)


if __name__ == "__main__":
    main()
