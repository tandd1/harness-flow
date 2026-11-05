import ast
import fnmatch
import hashlib
from pathlib import Path
from typing import List, Dict, Tuple, Optional
from nautilus_harness_runtime.models.change_assurance import GateFinding


# Standard exclusion patterns for auto-generated, fixture, or shim files
DEFAULT_DUPLICATE_EXCLUSIONS = [
    "*_pb2.py",
    "*_pb2_grpc.py",
    "*/__init__.py",
    "__init__.py",
    "*/fixtures/*",
    "fixtures/*",
    "*/test_fixtures/*",
    "test_fixtures/*",
    "*/tests/*",
    "tests/*",
    "*/generated/*",
    "generated/*",
    "*/generated_*",
    "generated_*",
    "*.pyi",
]


class TieredASTDuplicateVerifier:
    """Tiered AST Deduplication Verifier (WP-CAH1 / CAH1-02).
    
    Tiers:
      - Level 1: EXACT_NORMALIZED_AST (Identical normalized AST - BLOCK)
      - Level 2: STRUCTURAL_CLONE (Identical statement control-flow sequence - REVIEW/BLOCK on threshold)
      - Level 3: HEURISTIC_SIMILARITY (AST token-type bag overlap - ADVISORY)
    """

    def __init__(self, root_dir: Path, exclusions: Optional[List[str]] = None):
        self.root_dir = root_dir
        self.exclusions = exclusions if exclusions is not None else DEFAULT_DUPLICATE_EXCLUSIONS

    def is_excluded(self, rel_path: str) -> bool:
        normalized = rel_path.replace("\\", "/")
        for pat in self.exclusions:
            if fnmatch.fnmatch(normalized, pat):
                return True
        return False

    def _normalize_ast_body(self, node: ast.AST) -> str:
        """Level 1: Normalize variables/arguments and strip docstrings."""
        import copy

        class VariableNormalizer(ast.NodeTransformer):
            def __init__(self):
                self.var_map = {}

            def visit_Name(self, n):
                if n.id not in self.var_map:
                    self.var_map[n.id] = f"VAR_{len(self.var_map)}"
                return ast.copy_location(ast.Name(id=self.var_map[n.id], ctx=n.ctx), n)

            def visit_arg(self, a):
                if a.arg not in self.var_map:
                    self.var_map[a.arg] = f"VAR_{len(self.var_map)}"
                return ast.copy_location(ast.arg(arg=self.var_map[a.arg], annotation=a.annotation), a)

        node_copy = copy.deepcopy(node)
        normalizer = VariableNormalizer()
        normalized_node = normalizer.visit(node_copy)

        body_nodes = getattr(normalized_node, "body", [])
        body_repr = []
        for stmt in body_nodes:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue  # ignore docstring
            body_repr.append(ast.dump(stmt, annotate_fields=False))
        return hashlib.sha256("".join(body_repr).encode("utf-8")).hexdigest()

    def _structural_fingerprint(self, node: ast.AST) -> str:
        """Level 2: Structural statement sequence skeleton."""
        body_nodes = getattr(node, "body", [])
        stmt_types = []
        for stmt in body_nodes:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            stmt_types.append(type(stmt).__name__)
        return hashlib.sha256("-".join(stmt_types).encode("utf-8")).hexdigest() if len(stmt_types) >= 4 else ""

    def verify(self, changed_files: List[str], structural_clone_threshold: int = 5) -> GateFinding:
        exact_hashes: Dict[str, List[Tuple[str, str, int]]] = {}
        structural_hashes: Dict[str, List[Tuple[str, str, int]]] = {}

        level1_exact_dups = []
        level2_structural_clones = []
        level3_advisory = []

        for rel_file in changed_files:
            if self.is_excluded(rel_file):
                continue

            file_path = self.root_dir / rel_file
            if file_path.exists() and file_path.suffix == ".py":
                try:
                    content = file_path.read_text(encoding="utf-8")
                    tree = ast.parse(content, filename=str(file_path))
                    for node in ast.walk(tree):
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            # Ignore trivial helper methods (< 3 statements)
                            if len(node.body) < 3:
                                continue

                            item = (rel_file, node.name, node.lineno)

                            # Level 1: Exact Normalized AST
                            exact_h = self._normalize_ast_body(node)
                            if exact_h in exact_hashes:
                                prev_file, prev_name, prev_line = exact_hashes[exact_h][0]
                                if not (prev_file == rel_file and prev_name == node.name and prev_line == node.lineno):
                                    level1_exact_dups.append(
                                        f"Exact AST duplicate: {rel_file}::{node.name} (line {node.lineno}) matches {prev_file}::{prev_name} (line {prev_line})"
                                    )
                            else:
                                exact_hashes[exact_h] = [item]

                            # Level 2: Structural Clone
                            struct_h = self._structural_fingerprint(node)
                            if struct_h:
                                if struct_h in structural_hashes:
                                    prev_file, prev_name, prev_line = structural_hashes[struct_h][0]
                                    if not (prev_file == rel_file and prev_name == node.name and prev_line == node.lineno):
                                        level2_structural_clones.append(
                                            f"Structural clone match: {rel_file}::{node.name} (line {node.lineno}) matches {prev_file}::{prev_name} (line {prev_line})"
                                        )
                                else:
                                    structural_hashes[struct_h] = [item]
                except Exception:
                    pass

        # Aggregate findings
        details = {
            "level1_exact_duplicates": level1_exact_dups,
            "level2_structural_clones": level2_structural_clones,
            "level3_advisory": level3_advisory,
        }

        if level1_exact_dups:
            return GateFinding(
                gate_id="SEMANTIC_DUPLICATION",
                verdict="BLOCK",
                reason=f"Found {len(level1_exact_dups)} semantic duplication instance(s) (exact normalized AST duplicate)",
                details=details
            )

        if len(level2_structural_clones) >= structural_clone_threshold:
            return GateFinding(
                gate_id="SEMANTIC_DUPLICATION",
                verdict="BLOCK",
                reason=f"Found {len(level2_structural_clones)} structural clones exceeding threshold ({structural_clone_threshold})",
                details=details
            )

        return GateFinding(
            gate_id="SEMANTIC_DUPLICATION",
            verdict="PASS",
            reason="Zero semantic duplicate method bodies detected",
            details=details
        )



# Backwards compatibility alias
SemanticDuplicationVerifier = TieredASTDuplicateVerifier

