import ast
from pathlib import Path
from typing import List, Optional, Set
import yaml

from nautilus_harness_runtime.models.change_assurance import GateFinding


class FailureInjectionVerifier:
    """Verifier ensuring high_risk tasks contain mandatory negative / failure injection test cases."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def _extract_manifest_test_files(self, task_id: str) -> List[str]:
        pkg_dir = self.root_dir / "phase_packages" / task_id / "v1.0.0"
        manifest_path = pkg_dir / "command_manifest.yaml"
        if not manifest_path.exists():
            return []
        test_files: List[str] = []
        try:
            content = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
            cmds = content.get("commands", [])
            if isinstance(cmds, dict):
                cmds = list(cmds.values())
            for cmd in cmds:
                argv = cmd.get("argv") or cmd.get("args") or []
                for arg in argv:
                    if isinstance(arg, str) and (arg.startswith("tests/") or "test_" in arg) and arg.endswith(".py"):
                        test_files.append(arg)
        except Exception:
            pass
        return test_files

    def inspect_test_file(self, file_path: str) -> List[str]:
        p = Path(file_path)
        if not p.is_absolute():
            p = self.root_dir / p
        if not p.exists() or not p.is_file():
            return []

        try:
            content = p.read_text(encoding="utf-8")
        except Exception:
            return []

        negative_tests: List[str] = []
        try:
            tree = ast.parse(content, filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fname = node.name
                    if fname.startswith("test_"):
                        lower_name = fname.lower()
                        # Check decorators for @pytest.mark.xfail
                        has_xfail = False
                        for dec in node.decorator_list:
                            dec_str = ast.unparse(dec) if hasattr(ast, "unparse") else ""
                            if "xfail" in dec_str:
                                has_xfail = True
                                break
                        if has_xfail:
                            negative_tests.append(f"{p.name}::{fname} (@pytest.mark.xfail)")
                            continue

                        # Check body for pytest.raises
                        has_raises = False
                        for child in ast.walk(node):
                            if isinstance(child, ast.Call):
                                call_str = ast.unparse(child.func) if hasattr(ast, "unparse") else ""
                                if "raises" in call_str or "pytest.raises" in call_str:
                                    has_raises = True
                                    break
                            elif isinstance(child, ast.With):
                                for item in child.items:
                                    context_expr = ast.unparse(item.context_expr) if hasattr(ast, "unparse") else ""
                                    if "raises" in context_expr or "pytest.raises" in context_expr:
                                        has_raises = True
                                        break
                                if has_raises:
                                    break
                        if has_raises:
                            negative_tests.append(f"{p.name}::{fname} (pytest.raises)")
                            continue

                        # Check function name pattern
                        if any(sub in lower_name for sub in ("_failure", "_error", "_exception", "_fail", "negative")):
                            negative_tests.append(f"{p.name}::{fname} (name pattern)")
                            continue
        except Exception:
            pass

        # Text fallback if AST didn't capture or failed to parse
        if not negative_tests:
            if "pytest.raises" in content:
                negative_tests.append(f"{p.name} (pytest.raises text match)")
            elif "@pytest.mark.xfail" in content:
                negative_tests.append(f"{p.name} (@pytest.mark.xfail text match)")
            else:
                for line in content.splitlines():
                    line_s = line.strip()
                    if line_s.startswith("def test_") and any(
                        sub in line_s.lower() for sub in ("_failure", "_error", "_exception", "_fail")
                    ):
                        negative_tests.append(f"{p.name}::{line_s.split('(')[0]} (regex name match)")

        return negative_tests

    def verify(
        self,
        test_files: Optional[List[str]] = None,
        risk_lane: str = "normal",
        changed_files: Optional[List[str]] = None,
        task_id: Optional[str] = None,
    ) -> GateFinding:
        if risk_lane != "high_risk":
            return GateFinding(
                gate_id="FAILURE_INJECTION_TEST_REQUIRED",
                rule_id="FAILURE_INJECTION_TEST_REQUIRED",
                verdict="PASS",
                reason=f"Failure injection test verification skipped for risk_lane '{risk_lane}' (only required for high_risk)",
                details={"risk_lane": risk_lane},
            )

        candidate_files: Set[str] = set(test_files or [])
        if changed_files:
            for f in changed_files:
                norm = f.replace("\\", "/")
                if (norm.startswith("tests/") or "/tests/" in norm) and norm.endswith(".py") and not norm.endswith("__init__.py"):
                    candidate_files.add(f)
        if task_id:
            for f in self._extract_manifest_test_files(task_id):
                candidate_files.add(f)

        sorted_files = sorted(candidate_files)
        all_negative_tests: List[str] = []

        for tf in sorted_files:
            negs = self.inspect_test_file(tf)
            all_negative_tests.extend(negs)

        if not all_negative_tests:
            return GateFinding(
                gate_id="FAILURE_INJECTION_TEST_REQUIRED",
                rule_id="FAILURE_INJECTION_TEST_REQUIRED",
                verdict="BLOCK",
                reason=(
                    "No failure injection or negative test cases found for high_risk task. "
                    "At least 1 test case with failure/exception handling "
                    "(e.g. test_*_failure, test_*_error, test_*_exception, pytest.raises, @pytest.mark.xfail) is mandatory."
                ),
                details={
                    "scanned_test_files": sorted_files,
                    "negative_tests_found": 0,
                    "risk_lane": risk_lane,
                },
            )

        return GateFinding(
            gate_id="FAILURE_INJECTION_TEST_REQUIRED",
            rule_id="FAILURE_INJECTION_TEST_REQUIRED",
            verdict="PASS",
            reason=f"Found {len(all_negative_tests)} failure/exception injection test case(s) across test suite",
            details={
                "scanned_test_files": sorted_files,
                "negative_tests": all_negative_tests,
                "risk_lane": risk_lane,
            },
        )
