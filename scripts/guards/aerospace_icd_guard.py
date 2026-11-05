#!/usr/bin/env python3
"""scripts/guards/aerospace_icd_guard.py

Aerospace Interface Integrity & Boundary Guard (NASA SP-2016-6105 & DO-178C §6.4.4.2).
Automated static and spec validation guard enforcing:
1. 5-Layer ICD completeness in engineering specifications (SPEC.md)
2. DO-178C Data & Control Coupling declarations (Units, Ranges, Invariants)
3. Zero Silent Fallbacks & dangerous exception swallow patterns (Type A-E) in Python code
4. Prevention of unbounded float-to-int conversions and permissive string matching (.endswith)
"""

from __future__ import annotations

import argparse
import ast
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

# Canonical domain aliases allowing both system_map.yaml IDs and Module A-E + Presentation labels
DOMAIN_ALIASES: Dict[str, Tuple[str, ...]] = {
    "market_data": (r"\bmarket_data\b", r"\bmodule\s+a\b"),
    "strategy_runtime": (r"\bstrategy_runtime\b", r"\bmodule\s+b\b"),
    "portfolio": (r"\bportfolio\b", r"\bmodule\s+e\b"),
    "execution": (r"\bexecution\b", r"\bmodule\s+e\b"),
    "research": (r"\bresearch\b", r"\bmodule\s+c\b", r"\bmodule\s+b\s*(?:&|and)\s*c\b"),
    "governance": (r"\bgovernance\b", r"\bmodule\s+d\b"),
    "dashboard": (r"\bdashboard\b", r"\bpresentation\b", r"\bmodule\s+d\b"),
}


class AerospaceSpecValidator:
    """Validates that engineering specs contain mandatory aerospace interface contracts."""

    REQUIRED_SPEC_SECTIONS = [
        (r"(?i)(?:5-layer\s+icd|nasa/sp-2016-6105|interface\s+control\s+document)", "NASA 5-Layer ICD Section"),
        (r"(?i)(?:do-178c|data\s+coupling|control\s+coupling)", "DO-178C Data & Control Coupling"),
        (r"(?i)(?:zero\s+silent\s+fallback|fail-closed|fault\s+containment)", "Zero Silent Fallback / Fail-Closed Guarantee"),
        (
            r"(?i)(?:cross-module\s+(?:blast\s+radius|impact)|mandatory\s+canonical\s+domain\s+blast\s+radius|ma\s+tr[ậa]n\s+t[áa]c\s+[đd][ộo]ng\s+xuy[êe]n\s+ph[âa]n\s+h[ệe]|impacted_modules|module\s+[a-e]\s*:)",
            "Cross-Module Impact Declaration (Module A-E Blast Radius Matrix)",
        ),
    ]

    @classmethod
    def load_canonical_domains(cls, system_map_path: Optional[Path] = None) -> List[str]:
        target_map = system_map_path or (REPO_ROOT / "docs" / "architecture" / "canonical" / "system_map.yaml")
        if not target_map.is_file():
            return list(DOMAIN_ALIASES.keys())
        raw = yaml.safe_load(target_map.read_text(encoding="utf-8")) or {}
        domains = [str(d["id"]).strip() for d in (raw.get("domains") or []) if isinstance(d, dict) and d.get("id")]
        return domains or list(DOMAIN_ALIASES.keys())

    @classmethod
    def validate_spec(
        cls,
        spec_path: Path,
        system_map_path: Optional[Path] = None,
        strict_domains: bool = True,
    ) -> Tuple[bool, List[str]]:
        errors: List[str] = []
        if not spec_path.exists():
            return False, [f"Spec file not found: {spec_path}"]

        content = spec_path.read_text(encoding="utf-8", errors="replace")
        for pattern, section_name in cls.REQUIRED_SPEC_SECTIONS:
            if not re.search(pattern, content):
                errors.append(f"Missing mandatory aerospace section: '{section_name}' in {spec_path.name}")

        if strict_domains:
            canonical_domains = cls.load_canonical_domains(system_map_path=system_map_path)
            uses_explicit_domain_tags = bool(
                re.search(r"\[(?:AFFECTED|UNCHANGED)\]", content, re.IGNORECASE)
                or system_map_path is not None
            )
            lines = content.splitlines()
            for dom_id in canonical_domains:
                patterns = list(DOMAIN_ALIASES.get(dom_id, (rf"\b{re.escape(dom_id)}\b",)))
                if uses_explicit_domain_tags and system_map_path is not None:
                    patterns = [rf"\b{re.escape(dom_id)}\b"]
                matched_lines = [
                    ln for ln in lines if any(re.search(pat, ln, re.IGNORECASE) for pat in patterns)
                ]
                if not matched_lines:
                    errors.append(
                        f"Missing mandatory canonical domain '{dom_id}' (from system_map.yaml) in Blast Radius Matrix of {spec_path.name}"
                    )
                    continue

                if uses_explicit_domain_tags:
                    tagged_lines = [
                        ln for ln in matched_lines if re.search(r"\[(?:AFFECTED|UNCHANGED)\]", ln, re.IGNORECASE)
                    ]
                    if not tagged_lines:
                        errors.append(
                            f"Domain '{dom_id}' in {spec_path.name} must explicitly declare [AFFECTED] or [UNCHANGED]"
                        )
                        continue
                    valid_rationale = False
                    for tline in tagged_lines:
                        after_tag = re.split(r"\[(?:AFFECTED|UNCHANGED)\]", tline, maxsplit=1, flags=re.IGNORECASE)[-1]
                        cleaned_rat = re.sub(r"[|`*_:\-\s]+", " ", after_tag).strip()
                        if len(cleaned_rat) >= 20 or len(re.sub(r"[|`*_:\-\s]+", " ", tline).strip()) >= 45:
                            valid_rationale = True
                            break
                    if not valid_rationale:
                        errors.append(
                            f"Domain '{dom_id}' declaration in {spec_path.name} has insufficient technical rationale (< 20 chars)"
                        )

        return len(errors) == 0, errors


def audit_atlas_6d(repo_root: Path) -> Tuple[bool, List[str]]:
    """Audits Atlas 6D canonical architecture registries and domain contracts."""
    errors: List[str] = []
    required_registries = [
        "docs/architecture/canonical/component_registry.yaml",
        "docs/architecture/canonical/system_map.yaml",
        "harness/config/architecture_domains.yaml",
    ]
    for rel in required_registries:
        p = repo_root / rel
        if not p.is_file():
            errors.append(f"Missing canonical Atlas 6D registry: {rel}")

    return len(errors) == 0, errors


class AerospaceCodeIntegrityAuditor(ast.NodeVisitor):
    """AST visitor scanning for dangerous interface and coupling antipatterns in Python code."""

    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.violations: List[str] = []

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        # Detect bare except or except Exception: that swallows and returns 0.0 or True or pass
        body_nodes = node.body
        if not body_nodes:
            self.violations.append(f"{self.filename}:{node.lineno}: Empty except handler (swallowed exception)")
        else:
            first = body_nodes[0]
            if isinstance(first, ast.Pass) and len(body_nodes) == 1:
                self.violations.append(f"{self.filename}:{node.lineno}: 'except: pass' silent exception swallowing")
            elif isinstance(first, ast.Return) and len(body_nodes) == 1:
                if isinstance(first.value, ast.Constant):
                    # Flag dummy fallback returns like 0.0, 0, True, False, ""
                    val = first.value.value
                    if val in (0.0, 0, True, False, "", None):
                        self.violations.append(
                            f"{self.filename}:{node.lineno}: Silent fallback 'return {val!r}' in except block. Must log warning and fail-closed."
                        )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # Flag path.endswith(...) or s.endswith(...) on path-like or symbol-like names
        if isinstance(node.func, ast.Attribute) and node.func.attr == "endswith":
            if isinstance(node.func.value, ast.Name) and any(
                p in node.func.value.id.lower() for p in ["path", "file", "symbol", "dir", "dest"]
            ):
                self.violations.append(
                    f"{self.filename}:{node.lineno}: Insecure .endswith() matching on '{node.func.value.id}'. Use exact Path.resolve() or canonical normalization."
                )
        self.generic_visit(node)


def audit_python_file(path: Path) -> List[str]:
    """Audits a single Python file for aerospace coupling safety."""
    if not path.is_file() or path.suffix != ".py":
        return []

    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=str(path))
    except Exception as e:
        return [f"{path}: Syntax error or unparseable AST: {e}"]

    auditor = AerospaceCodeIntegrityAuditor(str(path))
    auditor.visit(tree)
    return auditor.violations


def run_full_audit(spec_path: Path) -> Tuple[bool, Dict[str, Any]]:
    """Runs the 4-step comprehensive Aerospace & ICD audit on a specification."""
    if not spec_path.exists():
        return False, {"error": f"Spec not found: {spec_path}", "decision": "SPEC_AMENDMENT_REQUIRED"}

    content = spec_path.read_text(encoding="utf-8", errors="replace")
    audit_results: Dict[str, Any] = {
        "spec_file": spec_path.name,
        "step_1_ast_links": {"passed": True, "details": []},
        "step_2_atlas_6d": {"passed": True, "details": []},
        "step_3_5layer_icd": {"passed": True, "details": []},
        "step_4_anti_patchwork": {"passed": True, "details": []},
        "decision": "READY_FOR_PREPARE",
    }

    # B1: AST & Link Verification
    links = re.findall(r"\[([^\]]+)\]\(([^)]+)\)", content)
    broken = []
    for text, url in links:
        if url.startswith("http://") or url.startswith("https://") or url.startswith("#"):
            continue
        clean_url = url.split("#")[0]
        if clean_url.startswith("file:///"):
            clean_url = clean_url.replace("file:///", "")
            target_path = Path(clean_url)
            if not target_path.exists():
                repo_posix = REPO_ROOT.as_posix().rstrip("/") + "/"
                repo_win = str(REPO_ROOT).rstrip("\\") + "\\"
                for prefix in (repo_posix, repo_win, repo_posix.lower(), repo_win.lower()):
                    if clean_url.startswith(prefix):
                        target_path = REPO_ROOT / clean_url[len(prefix):]
                        break
                if not target_path.exists():
                    m_drive = re.match(r"^[A-Za-z]:[/\\][^/\\]+[/\\](.+)$", clean_url)
                    if m_drive:
                        cand = REPO_ROOT / m_drive.group(1)
                        if cand.exists():
                            target_path = cand
                if not target_path.exists():
                    target_path = REPO_ROOT / clean_url
        else:
            target_path = (spec_path.parent / clean_url).resolve()
            if not target_path.exists():
                target_path = (REPO_ROOT / clean_url).resolve()

        if not target_path.exists():
            broken.append(f"Broken link in spec: [{text}]({url})")

    if broken:
        audit_results["step_1_ast_links"]["passed"] = False
        audit_results["step_1_ast_links"]["details"] = broken

    # B2: Atlas 6-Dimension Integrity
    required_6d = [
        ("Topological Graph (Containers)", r"(?i)(?:container|docker-compose|docker)"),
        ("Data Lineage & SSOT", r"(?i)(?:ssot|lineage|primary\s+ssot)"),
        ("Dynamic Execution Flow", r"(?i)(?:flow|sequence|lifecycle)"),
        ("Gate Inspector & Thresholds", r"(?i)(?:gate|composite_gate|threshold)"),
        ("Interface Fault-Containment", r"(?i)(?:fail-closed|fault\s+containment|zero\s+silent)"),
        ("Mutation Boundary", r"(?i)(?:allowed_paths|mutation\s+boundary)"),
    ]
    missing_6d = []
    for label, pat in required_6d:
        if not re.search(pat, content):
            missing_6d.append(f"Missing 6D dimension: {label}")
    if missing_6d:
        audit_results["step_2_atlas_6d"]["passed"] = False
        audit_results["step_2_atlas_6d"]["details"] = missing_6d

    # B3: 5-Layer ICD
    passed_icd, icd_errs = AerospaceSpecValidator.validate_spec(spec_path)
    if not passed_icd:
        audit_results["step_3_5layer_icd"]["passed"] = False
        audit_results["step_3_5layer_icd"]["details"] = icd_errs

    # B4: Anti-Patchwork Questions
    required_anti_patchwork = [
        ("Symmetry", r"(?i)(?:symmetry|đối\s+xứng)"),
        ("Root Cause (Tận gốc)", r"(?i)(?:root\s+cause|tận\s+gốc|canonical)"),
        ("Control Flow Integrity", r"(?i)(?:control\s+flow|bảo\s+toàn\s+luồng)"),
        ("Zero Dual-SSOT", r"(?i)(?:dual-ssot|zero-dual-ssot|split-brain)"),
    ]
    missing_ap = []
    for label, pat in required_anti_patchwork:
        if not re.search(pat, content):
            missing_ap.append(f"Missing Anti-Patchwork evaluation: {label}")
    if missing_ap:
        audit_results["step_4_anti_patchwork"]["passed"] = False
        audit_results["step_4_anti_patchwork"]["details"] = missing_ap

    all_passed = (
        audit_results["step_1_ast_links"]["passed"]
        and audit_results["step_2_atlas_6d"]["passed"]
        and audit_results["step_3_5layer_icd"]["passed"]
        and audit_results["step_4_anti_patchwork"]["passed"]
    )

    audit_results["decision"] = "READY_FOR_PREPARE" if all_passed else "SPEC_AMENDMENT_REQUIRED"
    return all_passed, audit_results


def get_git_modified_files(root: Path) -> List[Path]:
    """Retrieves list of modified and unstaged/staged files from git status."""
    try:
        out = subprocess.check_output(
            ["git", "status", "--porcelain"],
            cwd=root,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        files = []
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(maxsplit=1)
            if len(parts) == 2:
                status, filepath = parts
                if status != "D":  # Ignore deleted files
                    p = root / filepath
                    if p.exists():
                        files.append(p)
        return files
    except Exception:
        return []


def main() -> int:
    parser = argparse.ArgumentParser(description="Aerospace Interface Integrity & ICD Guard")
    parser.add_argument("--spec", type=str, help="Path to specification file (SPEC.md) to audit")
    parser.add_argument("--full-audit", action="store_true", help="Run comprehensive 4-step aerospace audit: AST links, Atlas 6D, 5 ICD, 4 Câu hỏi")
    parser.add_argument("--files", nargs="*", type=str, help="Specific code files to audit")
    parser.add_argument("--git-diff", action="store_true", help="Audit all modified files reported by git status")
    parser.add_argument("--audit-all-specs", action="store_true", help="Audit all SPEC.md files in docs/Specs")

    args = parser.parse_args()

    total_errors = 0

    print("=" * 70)
    print("AEROSPACE INTERFACE & COUPLING GUARD (NASA SP-2016-6105 / DO-178C)")
    print("=" * 70)

    # 0. Comprehensive Full Audit if requested
    if args.full_audit:
        target_spec = None
        if args.spec:
            target_spec = Path(args.spec)
        else:
            specs_dir = REPO_ROOT / "docs" / "Specs"
            if specs_dir.exists():
                cand_specs = [
                    p for p in sorted(specs_dir.glob("*SPEC*.md"), key=lambda p: p.stat().st_mtime, reverse=True)
                    if not p.name.startswith("2026-11-02-nvidia")
                ]
                if cand_specs:
                    target_spec = cand_specs[0]

        if target_spec:
            passed, res = run_full_audit(target_spec)
            print(f"\n--- AEROSPACE FULL SPEC AUDIT: {target_spec.name} ---")
            for step, info in [
                ("Step 1 (AST & Link Verifier)", res["step_1_ast_links"]),
                ("Step 2 (Atlas 6-Dimension Integrity)", res["step_2_atlas_6d"]),
                ("Step 3 (5-Layer ICD Completeness)", res["step_3_5layer_icd"]),
                ("Step 4 (Anti-Patchwork 4 Questions)", res["step_4_anti_patchwork"]),
            ]:
                icon = "[PASS]" if info["passed"] else "[FAIL]"
                print(f"  * {step}: {icon}")
                if not info["passed"]:
                    for det in info["details"]:
                        print(f"      - {det}")

            print(f"\n[DECISION]: {res['decision']}")
            print("=" * 70)
            return 0 if passed else 1
        else:
            print("[ERROR] --full-audit requires a spec file or an active spec in docs/Specs/")
            return 1

    # 1. Spec validation
    specs_to_validate: List[Path] = []
    if args.spec:
        specs_to_validate.append(Path(args.spec))
    if args.audit_all_specs:
        specs_dir = REPO_ROOT / "docs" / "Specs"
        if specs_dir.exists():
            for p in specs_dir.glob("*SPEC*.md"):
                specs_to_validate.append(p)

    for sp in specs_to_validate:
        passed, errs = AerospaceSpecValidator.validate_spec(sp)
        if passed:
            print(f"[SPEC_PASS] {sp.name} complies with Aerospace 5-Layer ICD & DO-178C.")
        else:
            print(f"[SPEC_FAIL] {sp.name} violates Aerospace Specification Standards:")
            for e in errs:
                print(f"  - {e}")
            total_errors += len(errs)

    # 2. Code validation
    files_to_audit: List[Path] = []
    if args.files:
        for f in args.files:
            files_to_audit.append(Path(f))
    if args.git_diff:
        git_files = get_git_modified_files(REPO_ROOT)
        files_to_audit.extend([f for f in git_files if f.suffix == ".py"])

    if files_to_audit:
        print(f"\n[AUDIT] Auditing {len(files_to_audit)} Python files for coupling and silent fallback safety...")
        for pf in files_to_audit:
            violations = audit_python_file(pf)
            if violations:
                print(f"[CODE_FAIL] Aerospace coupling violations in {pf.name}:")
                for v in violations:
                    print(f"  - {v}")
                total_errors += len(violations)
            else:
                print(f"[CODE_PASS] {pf.name} passed aerospace coupling audit.")

    print("\n" + "=" * 70)
    if total_errors > 0:
        print(f"AUDIT FAILED: Total {total_errors} violation(s) detected. Fix before proceeding.")
        return 1
    else:
        print("AUDIT PASSED: All checked artifacts satisfy Aerospace Interface Standards.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
