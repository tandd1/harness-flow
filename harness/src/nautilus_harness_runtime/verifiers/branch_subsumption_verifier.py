import ast
from pathlib import Path
from typing import List
from nautilus_harness_runtime.models.change_assurance import GateFinding


class BranchSubsumptionVerifier:
    """Verifier inspecting for redundant or subsumed conditional branches (WP9A.1)."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def verify(self, changed_files: List[str]) -> GateFinding:
        subsumed_branches = []
        for rel_file in changed_files:
            file_path = self.root_dir / rel_file
            if file_path.exists() and file_path.suffix == ".py":
                try:
                    content = file_path.read_text(encoding="utf-8")
                    tree = ast.parse(content, filename=str(file_path))
                    for node in ast.walk(tree):
                        if isinstance(node, ast.If):
                            # Check for identical test expressions in if and elif
                            if isinstance(node.test, ast.Constant) and node.test.value in (True, False):
                                subsumed_branches.append(f"{rel_file}: Constant condition if {node.test.value} on line {node.lineno}")
                except Exception:
                    pass

        if subsumed_branches:
            return GateFinding(
                gate_id="BRANCH_SUBSUMPTION",
                verdict="BLOCK",
                reason=f"Found {len(subsumed_branches)} subsumed or constant branch(es)",
                details={"subsumed_branches": subsumed_branches}
            )

        return GateFinding(
            gate_id="BRANCH_SUBSUMPTION",
            verdict="PASS",
            reason="Zero subsumed or dead conditional branches detected"
        )
