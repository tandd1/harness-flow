"""
nautilus_harness_runtime.verifiers.deliverable_content_verifier

Verifies non-empty, non-stub deliverable content, checklist artifact links,
and required deliverable contract assertions (Rules 10A..10D / GAP-06).
"""
import ast
import hashlib
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.git_service import normalize_repo_path
from nautilus_harness_runtime.models.change_assurance import GateFinding

logger = logging.getLogger("harness.runtime.deliverable_content_verifier")

EXEMPT_EMPTY_FILENAMES: Set[str] = {"__init__.py", ".gitkeep", "py.typed"}
CHECKLIST_LINE_RE = re.compile(r"^\s*[-*]\s*\[[xX]\]\s+(.+)$", re.MULTILINE)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
BACKTICK_PATH_RE = re.compile(
    r"`((?:src|runtime|harness|docs|scripts|tests|sql|config|\.agents)/[^`\s]+)`"
)


class DeliverableContentVerifier:
    """Verifier enforcing deliverable substance and contract completeness (GAP-06)."""

    def __init__(self, root_dir: Path):
        self.root_dir = Path(root_dir)

    @staticmethod
    def _is_hollow_stmt(stmt: ast.stmt) -> bool:
        if isinstance(stmt, ast.Pass):
            return True
        if isinstance(stmt, ast.Expr):
            val = stmt.value
            if isinstance(val, ast.Constant) and (val.value is Ellipsis or isinstance(val.value, str)):
                return True
        if isinstance(stmt, ast.Raise):
            exc = stmt.exc
            if isinstance(exc, ast.Name) and exc.id == "NotImplementedError":
                return True
            if (
                isinstance(exc, ast.Call)
                and isinstance(exc.func, ast.Name)
                and exc.func.id == "NotImplementedError"
            ):
                return True
        return False

    @classmethod
    def _check_python_hollow_stub(cls, tree: ast.Module) -> bool:
        body_non_doc = [
            stmt
            for stmt in tree.body
            if not (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            )
            and not isinstance(stmt, (ast.Import, ast.ImportFrom))
        ]
        if not body_non_doc:
            return False

        functions_and_classes = [
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ]
        if not functions_and_classes:
            return all(cls._is_hollow_stmt(s) for s in body_non_doc)

        for node in functions_and_classes:
            if not all(cls._is_hollow_stmt(s) for s in node.body):
                return False
        return True

    def _check_checklist_claims(self, norm_path: str, text: str) -> List[str]:
        violations: List[str] = []
        for match in CHECKLIST_LINE_RE.finditer(text):
            line_text = match.group(1)
            candidate_targets: List[str] = []
            for m_link in MD_LINK_RE.finditer(line_text):
                raw_target = m_link.group(1).strip()
                if raw_target.startswith(("http://", "https://", "mailto:", "#", "conversation://")):
                    continue
                if raw_target.startswith("file:///"):
                    continue
                clean_target = raw_target.split("#", 1)[0].strip()
                if clean_target:
                    candidate_targets.append(clean_target)
            for m_bt in BACKTICK_PATH_RE.finditer(line_text):
                bt_target = m_bt.group(1).split("#", 1)[0].strip()
                if bt_target and "*" not in bt_target and "<" not in bt_target:
                    candidate_targets.append(bt_target)

            for raw_t in candidate_targets:
                try:
                    rel_t = normalize_repo_path(raw_t)
                except PolicyViolationError as ex:
                    logger.warning("Checklist claim references invalid path '%s': %s", raw_t, ex)
                    violations.append(
                        f"UNVERIFIED_CHECKLIST_CLAIM: {norm_path} references invalid path '{raw_t}' ({ex.code})"
                    )
                    continue
                if not rel_t:
                    continue
                target_file = self.root_dir / rel_t
                if not target_file.exists():
                    violations.append(
                        f"UNVERIFIED_CHECKLIST_CLAIM: {norm_path} checks off missing target '{rel_t}'"
                    )
                elif target_file.is_file():
                    content_str = target_file.read_text(encoding="utf-8", errors="replace").strip()
                    if not content_str and target_file.name not in EXEMPT_EMPTY_FILENAMES:
                        violations.append(
                            f"UNVERIFIED_CHECKLIST_CLAIM: {norm_path} checks off empty target '{rel_t}'"
                        )
        return violations

    def verify(
        self,
        changed_files: List[str],
        required_deliverables: Optional[List[Any]] = None,
    ) -> GateFinding:
        violations: List[str] = []
        details: Dict[str, Any] = {
            "empty_files": [],
            "hollow_stubs": [],
            "checklist_claim_violations": [],
            "incomplete_deliverables": [],
        }

        norm_changed: List[str] = []
        for f in changed_files or []:
            try:
                nf = normalize_repo_path(f)
                if nf:
                    norm_changed.append(nf)
            except PolicyViolationError as ex:
                logger.warning("Changed file path traversal rejected for '%s': %s", f, ex)
                violations.append(f"PATH_TRAVERSAL_REJECTED: {f} ({ex})")

        changed_set = set(norm_changed)

        # Rules 10A, 10B, 10C on changed_files
        for norm_f in norm_changed:
            full_p = self.root_dir / norm_f
            if not full_p.exists() or not full_p.is_file():
                continue
            if full_p.name in EXEMPT_EMPTY_FILENAMES:
                continue

            raw_bytes = full_p.read_bytes()
            text = raw_bytes.decode("utf-8", errors="replace")
            non_ws_bytes = len("".join(text.split()).encode("utf-8"))

            if non_ws_bytes == 0:
                details["empty_files"].append(norm_f)
                violations.append(f"EMPTY_FILE_DELIVERABLE_PROHIBITED: '{norm_f}' is empty or whitespace-only")
                continue

            if norm_f.endswith(".py"):
                try:
                    tree = ast.parse(text, filename=norm_f)
                    if self._check_python_hollow_stub(tree):
                        details["hollow_stubs"].append(norm_f)
                        violations.append(
                            f"HOLLOW_STUB_DELIVERABLE_PROHIBITED: Python file '{norm_f}' contains only pass/ellipsis/NotImplementedError stubs"
                        )
                except SyntaxError as syn_err:
                    logger.warning("SyntaxError parsing %s in DeliverableContentVerifier: %s", norm_f, syn_err)
                    details["hollow_stubs"].append(norm_f)
                    violations.append(
                        f"HOLLOW_STUB_DELIVERABLE_PROHIBITED: Python file '{norm_f}' has SyntaxError: {syn_err}"
                    )

            elif norm_f.endswith(".md"):
                headings = re.findall(r"^#{1,6}\s+\S+", text, flags=re.MULTILINE)
                if non_ws_bytes < 50 or not headings:
                    details["hollow_stubs"].append(norm_f)
                    violations.append(
                        f"HOLLOW_STUB_DELIVERABLE_PROHIBITED: Markdown file '{norm_f}' has <50 non-whitespace UTF-8 bytes or 0 headings"
                    )
                chk_errs = self._check_checklist_claims(norm_f, text)
                if chk_errs:
                    details["checklist_claim_violations"].extend(chk_errs)
                    violations.extend(chk_errs)

        # Rule 10D: required_deliverables contract assertions
        for entry in required_deliverables or []:
            if isinstance(entry, str):
                spec: Dict[str, Any] = {"path": entry}
            elif isinstance(entry, dict):
                spec = entry
            else:
                continue

            raw_path = str(spec.get("path", "")).strip()
            if not raw_path:
                continue
            try:
                norm_deliv = normalize_repo_path(raw_path)
            except PolicyViolationError as ex:
                logger.warning("Required deliverable path traversal rejected for '%s': %s", raw_path, ex)
                violations.append(f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: {raw_path} ({ex})")
                details["incomplete_deliverables"].append(raw_path)
                continue

            deliv_path = self.root_dir / norm_deliv
            if not deliv_path.exists() or not deliv_path.is_file():
                violations.append(
                    f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: Required deliverable '{norm_deliv}' does not exist"
                )
                details["incomplete_deliverables"].append(norm_deliv)
                continue

            if spec.get("must_be_modified") and norm_deliv not in changed_set:
                violations.append(
                    f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: Required deliverable '{norm_deliv}' was not modified in candidate diff"
                )
                details["incomplete_deliverables"].append(norm_deliv)

            raw_bytes = deliv_path.read_bytes()
            text = raw_bytes.decode("utf-8", errors="replace")
            non_ws_bytes = len("".join(text.split()).encode("utf-8"))
            min_bytes = int(spec.get("min_bytes", 1))
            if non_ws_bytes < min_bytes:
                violations.append(
                    f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: '{norm_deliv}' has {non_ws_bytes} non-whitespace UTF-8 bytes (required >= {min_bytes})"
                )
                details["incomplete_deliverables"].append(norm_deliv)

            for req_heading in spec.get("required_headings", []) or []:
                if req_heading not in text:
                    violations.append(
                        f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: '{norm_deliv}' missing required heading '{req_heading}'"
                    )
                    details["incomplete_deliverables"].append(norm_deliv)

            for req_sub in spec.get("required_substrings", []) or []:
                if req_sub not in text:
                    violations.append(
                        f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: '{norm_deliv}' missing required substring '{req_sub}'"
                    )
                    details["incomplete_deliverables"].append(norm_deliv)

            for forb_sub in spec.get("forbidden_substrings", []) or []:
                if forb_sub in text:
                    violations.append(
                        f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: '{norm_deliv}' contains forbidden substring '{forb_sub}'"
                    )
                    details["incomplete_deliverables"].append(norm_deliv)

            req_symbols = spec.get("required_ast_symbols", []) or []
            min_tests = int(spec.get("min_test_functions", 0))
            if (req_symbols or min_tests > 0) and norm_deliv.endswith(".py"):
                try:
                    tree = ast.parse(text, filename=norm_deliv)
                    defined_symbols = {
                        node.name
                        for node in ast.walk(tree)
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    }
                    for sym in req_symbols:
                        if sym not in defined_symbols:
                            violations.append(
                                f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: '{norm_deliv}' missing AST symbol '{sym}'"
                            )
                            details["incomplete_deliverables"].append(norm_deliv)
                    if min_tests > 0:
                        test_Count = sum(
                            1
                            for node in ast.walk(tree)
                            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and node.name.startswith("test_")
                        )
                        if test_Count < min_tests:
                            violations.append(
                                f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: '{norm_deliv}' has {test_Count} test functions (required >= {min_tests})"
                            )
                            details["incomplete_deliverables"].append(norm_deliv)
                except SyntaxError as syn_err:
                    logger.warning("SyntaxError parsing required deliverable %s: %s", norm_deliv, syn_err)
                    violations.append(
                        f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: '{norm_deliv}' has SyntaxError: {syn_err}"
                    )
                    details["incomplete_deliverables"].append(norm_deliv)

            mirror_of = spec.get("mirror_sha256_of")
            if mirror_of:
                norm_mirror = normalize_repo_path(str(mirror_of))
                mirror_path = self.root_dir / norm_mirror
                if not mirror_path.exists():
                    violations.append(
                        f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: Mirror source '{norm_mirror}' for '{norm_deliv}' does not exist"
                    )
                    details["incomplete_deliverables"].append(norm_deliv)
                else:
                    sha_a = hashlib.sha256(raw_bytes.replace(b"\r\n", b"\n")).hexdigest()
                    sha_b = hashlib.sha256(mirror_path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                    if sha_a != sha_b:
                        violations.append(
                            f"REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE: SHA-256 mismatch between '{norm_deliv}' and mirror '{norm_mirror}'"
                        )
                        details["incomplete_deliverables"].append(norm_deliv)

        if violations:
            return GateFinding(
                gate_id="DELIVERABLE_CONTENT_ATTESTATION",
                rule_id="DELIVERABLE_CONTENT_ATTESTATION",
                verdict="BLOCK",
                reason="; ".join(violations),
                details=details,
            )

        return GateFinding(
            gate_id="DELIVERABLE_CONTENT_ATTESTATION",
            rule_id="DELIVERABLE_CONTENT_ATTESTATION",
            verdict="PASS",
            reason="All changed files and required deliverables satisfy substance and attestation rules",
            details=details,
        )
