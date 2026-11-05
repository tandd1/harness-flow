import ast
from pathlib import Path
from typing import List, Tuple
from nautilus_harness_runtime.models.change_assurance import GateFinding


def find_duplicate_methods_in_file(file_path: Path) -> List[Tuple[str, str, int, int]]:
    """Scan a Python file for duplicate method names within the same class definition."""
    if not file_path.is_file():
        return []
    try:
        source = file_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(file_path))
    except Exception:
        return []

    duplicates = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            cls_name = node.name
            seen = {}
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    method_name = item.name
                    if method_name in seen:
                        duplicates.append((cls_name, method_name, seen[method_name], item.lineno))
                    else:
                        seen[method_name] = item.lineno
    return duplicates


class DuplicateDefinitionVerifier:
    """Verifier checking for duplicate method definitions in class scope (WP9A.1)."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def verify(self, changed_files: List[str]) -> GateFinding:
        duplicates = []
        for rel_path in changed_files:
            file_path = self.root_dir / rel_path
            if file_path.exists() and file_path.suffix == ".py":
                found = find_duplicate_methods_in_file(file_path)
                for cls_name, method_name, line1, line2 in found:
                    duplicates.append(f"{rel_path}::{cls_name}.{method_name} (lines {line1} & {line2})")

        if duplicates:
            return GateFinding(
                gate_id="DUPLICATE_DEFINITION",
                verdict="BLOCK",
                reason=f"Found {len(duplicates)} duplicate method definition(s)",
                details={"duplicates": duplicates}
            )

        return GateFinding(
            gate_id="DUPLICATE_DEFINITION",
            verdict="PASS",
            reason="Zero duplicate method definitions found"
        )

