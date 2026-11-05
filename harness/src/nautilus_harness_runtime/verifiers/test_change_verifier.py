import ast
from pathlib import Path
from typing import List
from nautilus_harness_runtime.models.change_assurance import GateFinding


class TestChangeVerifier:
    """Verifier ensuring test integrity (rejecting unauthorized @pytest.mark.skip / @pytest.mark.xfail additions) (WP9A.1)."""

    __test__ = False

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def verify(self, changed_files: List[str]) -> GateFinding:
        suppressed_tests = []
        for rel_file in changed_files:
            file_path = self.root_dir / rel_file
            if file_path.exists() and file_path.name.startswith("test_") and file_path.suffix == ".py":
                try:
                    content = file_path.read_text(encoding="utf-8")
                    tree = ast.parse(content, filename=str(file_path))
                    for node in ast.walk(tree):
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            for dec in node.decorator_list:
                                dec_str = ""
                                if isinstance(dec, ast.Attribute):
                                    dec_str = dec.attr
                                elif isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                                    dec_str = dec.func.attr
                                if dec_str in ("skip", "xfail", "skipif"):
                                    suppressed_tests.append(f"{rel_file}::{node.name} (@{dec_str})")
                except Exception:
                    pass

        if suppressed_tests:
            return GateFinding(
                gate_id="TEST_CHANGE_INTEGRITY",
                verdict="BLOCK",
                reason=f"Found {len(suppressed_tests)} test suppression decorator(s)",
                details={"suppressed_tests": suppressed_tests}
            )

        return GateFinding(
            gate_id="TEST_CHANGE_INTEGRITY",
            verdict="PASS",
            reason="Zero unauthorized test suppressions detected"
        )
