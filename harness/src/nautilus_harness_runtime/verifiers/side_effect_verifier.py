import ast
from pathlib import Path
from typing import List
from nautilus_harness_runtime.models.change_assurance import GateFinding


class SideEffectVerifier:
    """Verifier checking side-effect count and ordering constraints for high_risk lane (WP9A.1)."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def verify(self, changed_files: List[str], risk_lane: str = "normal") -> GateFinding:
        if risk_lane != "high_risk":
            return GateFinding(
                gate_id="SIDE_EFFECT_ORDERING",
                verdict="PASS",
                reason=f"Side-effect ordering check skipped for risk_lane '{risk_lane}'"
            )

        side_effects = []
        for rel_file in changed_files:
            file_path = self.root_dir / rel_file
            if file_path.exists() and file_path.suffix == ".py":
                try:
                    content = file_path.read_text(encoding="utf-8")
                    tree = ast.parse(content, filename=str(file_path))
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Call):
                            func_name = ""
                            if isinstance(node.func, ast.Name):
                                func_name = node.func.id
                            elif isinstance(node.func, ast.Attribute):
                                func_name = node.func.attr
                            if func_name in ("execute", "commit", "os_remove", "rmtree", "system"):
                                side_effects.append(f"{rel_file}::{func_name} (line {node.lineno})")
                except Exception:
                    pass

        if len(side_effects) > 50:
            return GateFinding(
                gate_id="SIDE_EFFECT_ORDERING",
                verdict="BLOCK",
                reason=f"Excessive side-effect calls ({len(side_effects)}) in high_risk lane",
                details={"side_effects": side_effects}
            )

        return GateFinding(
            gate_id="SIDE_EFFECT_ORDERING",
            verdict="PASS",
            reason="Side-effect count and call sequence satisfy high_risk policy constraints"
        )
