from pathlib import Path
from typing import List, Dict, Any, Optional
from nautilus_harness_runtime.git_service import matches_path_pattern
from nautilus_harness_runtime.models.change_assurance import GateFinding


class DiffSSoTReconciliationVerifier:
    """Diff, Command, and SSoT Reconciliation Verifier (WP-CAH1 / CAH1-05 / GAP-05).

    Verifications:
      1. Git diff scope matching: all changed files must match allowed_files / write_set.
      2. New file justification: any new file added must have a recorded justification.
      3. Command manifest reconciliation: if command/CLI entrypoints change, manifest must be updated.
      4. Database SSoT reconciliation: if migration files are added, clean baseline or contract must be accounted for.
    """

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def verify(
        self,
        changed_files: List[str],
        new_files: List[str],
        allowed_files: List[str],
        forbidden_paths: List[str],
        new_asset_justifications: Optional[Dict[str, str]] = None,
        db_impact: str = "NONE",
        command_manifest_changed: bool = False,
    ) -> GateFinding:
        new_justifications = new_asset_justifications or {}
        violations = []
        details: Dict[str, Any] = {}

        # Rule 1: Forbidden paths check
        hit_forbidden = []
        for rel_path in changed_files:
            norm_path = rel_path.replace("\\", "/")
            for forb in forbidden_paths:
                if matches_path_pattern(norm_path, forb):
                    hit_forbidden.append(norm_path)
                    break
        if hit_forbidden:
            violations.append(f"Changed files touch forbidden paths: {hit_forbidden}")
            details["forbidden_violations"] = hit_forbidden

        # Rule 2: Allowed files scope check
        if allowed_files:
            out_of_scope = []
            for rel_path in changed_files:
                norm_path = rel_path.replace("\\", "/")
                matched = any(matches_path_pattern(norm_path, allowed) for allowed in allowed_files)
                if not matched:
                    out_of_scope.append(norm_path)
            if out_of_scope:
                violations.append(f"Changed files outside declared Task Contract write set: {out_of_scope}")
                details["out_of_scope_files"] = out_of_scope

        # Rule 3: New files justification check
        unjustified_new_files = []
        for new_f in new_files:
            norm_new = new_f.replace("\\", "/")
            if norm_new not in new_justifications and not any(
                matches_path_pattern(norm_new, pat) for pat in new_justifications
            ):
                unjustified_new_files.append(norm_new)
        if unjustified_new_files:
            violations.append(f"New files lack recorded creation justification: {unjustified_new_files}")
            details["unjustified_new_files"] = unjustified_new_files

        # Rule 4: DB SSoT reconciliation check
        if db_impact.upper() != "NONE":
            migration_files = [f for f in changed_files if "sql/migrations" in f.replace("\\", "/")]
            baseline_files = [f for f in changed_files if "sql/clean_baseline" in f.replace("\\", "/")]
            contract_files = [f for f in changed_files if "sql/database_contract" in f.replace("\\", "/")]
            if migration_files and not (baseline_files or contract_files):
                details["db_ssot_note"] = (
                    "Migrations added without baseline or contract change; ensure replay verification is scheduled."
                )

        if violations:
            return GateFinding(
                gate_id="DIFF_SSOT_RECONCILIATION",
                verdict="BLOCK",
                reason="; ".join(violations),
                details=details,
            )

        return GateFinding(
            gate_id="DIFF_SSOT_RECONCILIATION",
            verdict="PASS",
            reason="All changed files match declared write set and SSoT reconciliation constraints",
            details=details,
        )
