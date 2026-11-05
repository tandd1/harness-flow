#!/usr/bin/env python3
"""scripts/guards/virtualenv_hygiene_guard.py

Virtualenv Hygiene & Rogue Hook Annihilator Guard (WP1).
Prevents stealth environment contamination, unauthorized `.pth` execution hooks,
and ghost file deletions (such as the cleanup_migration_attestation.pth bug in Issue #163).

Distinguishes between:
  1. Standard packaging hooks installed by legitimate wheels (distutils, pywin32, pytest-cov, nspkg, editable)
  2. Malicious / rogue destructive hooks (containing os.remove, unlink, deletion logic, or unindexed scripts)
"""

from __future__ import annotations

import argparse
import fnmatch
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

# Approved legitimate packages known to use .pth startup hooks
APPROVED_KNOWN_PTH_PATTERNS = [
    "distutils-precedence.pth",
    "setuptools.pth",
    "setuptools-*.pth",
    "pip.pth",
    "easy-install.pth",
    "pytest-cov.pth",
    "pywin32.pth",
    "coloredlogs.pth",
    "*-nspkg.pth",
    "__editable__*.pth",
    "*_editable*.pth",
    "coverage.pth",
    "*.dist-info.pth",
]

# Destructive patterns that have NO legitimate place inside a .pth file
DESTRUCTIVE_HOOK_PATTERNS = [
    "os.remove",
    "os.unlink",
    "shutil.rmtree",
    "Path.unlink",
    ".unlink()",
    "migration_attestation",
    "cleanup_",
]


@dataclass
class PthViolation:
    file_path: Path
    reason: str
    is_destructive: bool
    evidence_lines: List[str] = field(default_factory=list)


def resolve_site_packages_dirs() -> List[Path]:
    """Resolve all active site-packages directories in current python environment."""
    candidates: List[Path] = []
    prefix = Path(sys.prefix).resolve()

    win_sp = prefix / "Lib" / "site-packages"
    if win_sp.is_dir():
        candidates.append(win_sp)

    py_ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
    posix_sp = prefix / "lib" / py_ver / "site-packages"
    if posix_sp.is_dir():
        candidates.append(posix_sp)

    for p_str in sys.path:
        p = Path(p_str).resolve()
        if p.is_dir() and p.name == "site-packages" and p not in candidates:
            candidates.append(p)

    return candidates


def inspect_pth_file(pth_path: Path) -> Optional[PthViolation]:
    """Inspect a single .pth file against destruction patterns and allowlist."""
    name = pth_path.name
    is_known_wheel_hook = any(fnmatch.fnmatch(name, pat) for pat in APPROVED_KNOWN_PTH_PATTERNS)

    try:
        content = pth_path.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
    except Exception as err:
        return PthViolation(
            file_path=pth_path,
            reason=f"Failed to read .pth file: {err}",
            is_destructive=True,
        )

    # 1. Critical Check: Destructive deletion patterns (The Issue 163 Bug)
    destructive_lines = []
    for line in lines:
        for dpat in DESTRUCTIVE_HOOK_PATTERNS:
            if dpat in line:
                destructive_lines.append(line.strip()[:120])
                break

    if destructive_lines or any(dpat in name for dpat in ("cleanup", "delete", "rm_")):
        return PthViolation(
            file_path=pth_path,
            reason="CRITICAL: Destructive deletion pattern or rogue cleanup hook detected inside .pth!",
            is_destructive=True,
            evidence_lines=destructive_lines or [name],
        )

    # 2. Unknown un-indexed .pth file check
    if not is_known_wheel_hook:
        return PthViolation(
            file_path=pth_path,
            reason=f"Unrecognized third-party .pth file '{name}' not in standard approved packages",
            is_destructive=False,
            evidence_lines=[line.strip() for line in lines[:3] if line.strip()],
        )

    return None


def audit_virtualenv_hygiene(purge: bool = False) -> Tuple[bool, List[PthViolation]]:
    """Audit all site-packages directories for rogue .pth files."""
    sp_dirs = resolve_site_packages_dirs()
    violations: List[PthViolation] = []

    for sp in sp_dirs:
        for pth in sp.glob("*.pth"):
            v = inspect_pth_file(pth)
            if v:
                violations.append(v)
                if purge and v.is_destructive:
                    try:
                        backup_dir = sp / ".quarantine_pth"
                        backup_dir.mkdir(parents=True, exist_ok=True)
                        shutil.move(str(pth), str(backup_dir / pth.name))
                        print(f"✓ Purged/Quarantined destructive hook: {pth.name} -> .quarantine_pth/")
                    except Exception as purge_err:
                        print(f"[ERROR] Failed to purge {pth}: {purge_err}", file=sys.stderr)

    passed = len(violations) == 0
    return passed, violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Virtualenv Hygiene & Rogue Hook Annihilator Guard")
    parser.add_argument("--audit", action="store_true", default=True, help="Perform non-mutating audit (default)")
    parser.add_argument("--purge", action="store_true", help="Quarantine and remove detected rogue .pth files")
    parser.add_argument("--quiet", action="store_true", help="Suppress output on pass")

    args = parser.parse_args()
    passed, violations = audit_virtualenv_hygiene(purge=args.purge)

    if passed:
        if not args.quiet:
            print("======================================================================")
            print("VIRTUALENV HYGIENE GUARD: 100% CLEAN (Zero destructive hooks or rogue .pth)")
            print("======================================================================")
        return 0
    else:
        print("======================================================================", file=sys.stderr)
        print("CRITICAL ENVIRONMENT HAZARD: Rogue .pth hook(s) detected in virtualenv!", file=sys.stderr)
        print("======================================================================", file=sys.stderr)
        for v in violations:
            tag = "[DESTRUCTIVE HAZARD]" if v.is_destructive else "[UNRECOGNIZED HOOK]"
            print(f"- {tag} {v.file_path.name}: {v.reason}", file=sys.stderr)
            for ev in v.evidence_lines:
                print(f"    Line: {ev}", file=sys.stderr)
        if not args.purge:
            print("\nRun with --purge to automatically quarantine rogue hooks.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
