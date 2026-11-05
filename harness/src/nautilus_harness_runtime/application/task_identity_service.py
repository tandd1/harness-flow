import re
import datetime
import fnmatch
import json
import logging
import subprocess
import unicodedata
import hashlib
import yaml
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
from nautilus_harness_runtime.errors import PolicyViolationError, HarnessRuntimeError
from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository

log = logging.getLogger("harness.runtime.task_identity")

IGNORED_WRITESET_PREFIXES = (
    ".agents/",
    "docs/governance/",
    "reports/",
    "scratch/",
    "docs/Traces/",
    "docs/Stories/",
    ".worktrees/",
)


def _matches_allowed_pattern(rel_path: str, allowed_patterns: List[str]) -> bool:
    norm = rel_path.replace("\\", "/").removeprefix("./").strip("/")
    if not norm:
        return False
    if not allowed_patterns:
        return True
    for raw_pat in allowed_patterns:
        pat = str(raw_pat or "").replace("\\", "/").removeprefix("./").strip("/")
        if not pat:
            continue
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        elif fnmatch.fnmatch(norm, pat) or norm == pat or norm.startswith(pat + "/"):
            return True
    return False


def reconcile_writeset_and_doc_impacts(
    worktree_dir: Path,
    task_id: str,
    diff_entries: Optional[List[Tuple[str, str]]] = None,
) -> Dict[str, Any]:
    """
    Deterministically partition candidate diff entries into required_deliverables (existing A/M/R files)
    vs decommissioned_paths (deleted D files) in task_contract.json, and infer declared_impacts
    (runtime_architecture, database_schema, deployment) in documentation_contract.yaml.
    """
    wt = Path(worktree_dir).resolve()
    pkg_dir = wt / "phase_packages" / task_id / "v1.0.0"
    if not pkg_dir.is_dir() and (wt / "phase_packages" / task_id).is_dir():
        sub_contracts = list((wt / "phase_packages" / task_id).rglob("task_contract.json"))
        if sub_contracts:
            pkg_dir = sub_contracts[0].parent

    tc_path = pkg_dir / "task_contract.json"
    doc_path = pkg_dir / "documentation_contract.yaml"
    gov_tc_path = wt / "docs" / "governance" / "task_contracts" / f"{task_id}_TASK_CONTRACT.json"

    tc_data: Dict[str, Any] = {}
    if tc_path.is_file():
        tc_data = json.loads(tc_path.read_text(encoding="utf-8"))
    elif gov_tc_path.is_file():
        tc_data = json.loads(gov_tc_path.read_text(encoding="utf-8"))

    allowed_paths = tc_data.get("allowed_paths", [])
    existing_req = tc_data.get("required_deliverables", [])
    existing_req_map: Dict[str, Any] = {}
    explicit_paths = set()
    for item in existing_req:
        if isinstance(item, dict) and item.get("path"):
            p_norm = str(item["path"]).replace("\\", "/").removeprefix("./")
            existing_req_map[p_norm] = item
            explicit_paths.add(p_norm)
        elif isinstance(item, str) and item.strip():
            p_norm = item.strip().replace("\\", "/").removeprefix("./")
            existing_req_map[p_norm] = p_norm
            explicit_paths.add(p_norm)
    for d_item in tc_data.get("decommissioned_paths", []):
        if isinstance(d_item, str) and d_item.strip():
            explicit_paths.add(d_item.strip().replace("\\", "/").removeprefix("./"))

    entries_by_path: Dict[str, str] = {}
    active_diff_paths: set[str] = set()
    uncommitted_set: set[str] = set()
    if diff_entries is not None:
        for st, raw_p in diff_entries:
            norm_p = str(raw_p).replace("\\", "/").removeprefix("./")
            if norm_p:
                entries_by_path[norm_p] = str(st).strip().upper()[:1] or "M"
                active_diff_paths.add(norm_p)
    else:
        base_commit = (
            tc_data.get("input_commits", {}).get("base_commit")
            or tc_data.get("input_commits", {}).get("pre_run_approval_commit")
        )
        res_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(wt), capture_output=True, text=True)
        head_sha = res_head.stdout.strip() if res_head.returncode == 0 else ""
        diff_cmds = []
        if base_commit and head_sha and head_sha != base_commit:
            diff_cmds.append(["git", "diff", "--name-status", f"{base_commit}...HEAD"])
            diff_cmds.append(["git", "diff", "--name-status", "HEAD~1...HEAD"])
        elif not base_commit:
            diff_cmds.append(["git", "diff", "--name-status", "HEAD~1...HEAD"])
        for cmd in diff_cmds:
            res = subprocess.run(cmd, cwd=str(wt), capture_output=True, text=True)
            if res.returncode == 0:
                is_head1 = "HEAD~1...HEAD" in cmd
                for line in res.stdout.splitlines():
                    parts = line.strip().split("\t")
                    if len(parts) >= 2:
                        st_code = parts[0].strip().upper()[:1]
                        rel_p = parts[-1].strip().replace("\\", "/").removeprefix("./")
                        if rel_p:
                            entries_by_path[rel_p] = st_code
                            if is_head1:
                                active_diff_paths.add(rel_p)
        res_st = subprocess.run(["git", "status", "--porcelain", "-uall"], cwd=str(wt), capture_output=True, text=True)
        if res_st.returncode == 0:
            for line in res_st.stdout.splitlines():
                if len(line) < 4:
                    continue
                st_raw = line[:2].strip().upper()
                rel_p = line[3:].strip().replace("\\", "/").removeprefix("./")
                if " -> " in rel_p:
                    rel_p = rel_p.split(" -> ")[-1].strip()
                if rel_p:
                    entries_by_path[rel_p] = "D" if "D" in st_raw else ("A" if "?" in st_raw or "A" in st_raw else "M")
                    if not any(rel_p.startswith(pfx) for pfx in IGNORED_WRITESET_PREFIXES):
                        uncommitted_set.add(rel_p)
            if uncommitted_set:
                active_diff_paths.update(uncommitted_set)

    if tc_data and any(p.startswith(("tests/", "src/", "sql/migrations/")) for p in entries_by_path):
        if "docs/registry/**" not in allowed_paths:
            allowed_paths.append("docs/registry/**")
            tc_data["allowed_paths"] = allowed_paths
        rp = tc_data.get("repair_policy")
        if isinstance(rp, dict) and isinstance(rp.get("allowed_paths"), list):
            if "docs/registry/**" not in rp["allowed_paths"]:
                rp["allowed_paths"].append("docs/registry/**")

    req_deliverables: List[Any] = []
    decomm_paths: List[str] = []
    all_touched_paths: List[str] = []

    for rel_p in sorted(entries_by_path.keys()):
        st_code = entries_by_path[rel_p]
        if any(rel_p.startswith(pfx) for pfx in IGNORED_WRITESET_PREFIXES) and rel_p not in explicit_paths:
            continue
        if not _matches_allowed_pattern(rel_p, allowed_paths) and rel_p not in explicit_paths:
            continue
        all_touched_paths.append(rel_p)
        disk_file = wt / rel_p
        if st_code == "D" or not disk_file.exists():
            decomm_paths.append(rel_p)
        elif disk_file.is_file():
            existing_entry = existing_req_map.get(rel_p)
            if diff_entries is None and rel_p not in uncommitted_set:
                if isinstance(existing_entry, dict):
                    merged = dict(existing_entry)
                    merged["path"] = rel_p
                    merged["must_be_modified"] = False
                    req_deliverables.append(merged)
                else:
                    req_deliverables.append({"path": rel_p, "must_be_modified": False})
            elif active_diff_paths and rel_p not in active_diff_paths:
                req_deliverables.append({"path": rel_p, "must_be_modified": False})
            elif isinstance(existing_entry, dict):
                req_deliverables.append(existing_entry)
            else:
                req_deliverables.append(rel_p)

    if tc_data:
        tc_data["required_deliverables"] = req_deliverables
        tc_data["decommissioned_paths"] = decomm_paths
        tc_just = tc_data.setdefault("new_asset_justifications", {})
        if isinstance(tc_just, dict):
            tc_just.clear()
            for pat in allowed_paths:
                tc_just[pat] = f"Authorized path pattern for {task_id}"
            for p_rel in all_touched_paths:
                tc_just[p_rel] = f"Authorized deliverable for {task_id}"
        new_tc_text = json.dumps(tc_data, indent=2) + "\n"
        for target_tc in (tc_path, gov_tc_path):
            if target_tc.is_file():
                if target_tc.read_text(encoding="utf-8") != new_tc_text:
                    target_tc.write_text(new_tc_text, encoding="utf-8")

    ca_path = pkg_dir / "change_assurance_contract.json"
    if ca_path.is_file():
        try:
            ca_data = json.loads(ca_path.read_text(encoding="utf-8"))
            if allowed_paths:
                ca_data["allowed_paths"] = list(allowed_paths)
            justifications: Dict[str, str] = {}
            for pat in allowed_paths:
                justifications[pat] = f"Authorized path pattern for {task_id}"
            for p_rel in all_touched_paths:
                justifications[p_rel] = f"Authorized deliverable for {task_id}"
            ca_data["new_asset_justifications"] = justifications
            new_ca_text = json.dumps(ca_data, indent=2) + "\n"
            if ca_path.read_text(encoding="utf-8") != new_ca_text:
                ca_path.write_text(new_ca_text, encoding="utf-8")
        except (OSError, ValueError):
            pass

    inferred_impacts = {
        "runtime_architecture": any(
            p.startswith(("src/", "harness/src/", "runtime/")) and p.endswith(".py")
            for p in all_touched_paths
        ),
        "database_schema": any(
            p.startswith("sql/migrations/") or p.endswith(".sql")
            for p in all_touched_paths
        ),
        "deployment": any(
            p.startswith(("docker-compose", "scripts/deploy/"))
            or Path(p).name.startswith("docker-compose")
            or p.endswith((".service", ".env.example"))
            for p in all_touched_paths
        ),
    }

    if doc_path.is_file():
        doc_data = yaml.safe_load(doc_path.read_text(encoding="utf-8")) or {}
        declared = doc_data.setdefault("declared_impacts", {})
        for k, v in inferred_impacts.items():
            if v:
                declared[k] = True
            else:
                declared.setdefault(k, False)
        new_doc_text = yaml.safe_dump(doc_data, sort_keys=False)
        if doc_path.read_text(encoding="utf-8") != new_doc_text:
            doc_path.write_text(new_doc_text, encoding="utf-8")

    return {
        "required_deliverables": [
            (item["path"] if isinstance(item, dict) else item) for item in req_deliverables
        ],
        "decommissioned_paths": decomm_paths,
        "declared_impacts": inferred_impacts,
    }


class TaskIdentityService:
    def __init__(self, root_dir: Optional[Path] = None, repository: Optional[HarnessRepository] = None):
        self.root_dir = Path(root_dir) if root_dir else getattr(repository, "root_dir", Path.cwd())
        if repository is not None:
            self.repo = repository
        else:
            self.repo = HarnessRepository(self.root_dir)

    @staticmethod
    def normalize_phase_id(phase_id: str, max_len: int = 24) -> str:
        """Normalize phase_id, collapse duplicate issue- prefixes, and cap length at max_len."""
        raw = str(phase_id or "").strip()
        if raw.isdigit() or re.match(r"^(?:issue[-_]?|#)+", raw, flags=re.IGNORECASE):
            raw = "issue-" + re.sub(r"^(?:issue[-_]?|#)+", "", raw, flags=re.IGNORECASE)
        clean = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
        clean = re.sub(r"^(?:issue-)+", "issue-", clean)
        if not clean:
            clean = "issue-0"
        if len(clean) > max_len:
            clean = clean[:max_len].rstrip("-")
        return clean

    def generate_canonical_id(self, phase_id: str, title: str) -> str:
        """
        Generates task ID from phase_id and title following normalization rules.
        Enforces len(phase_clean) <= 24 and len(task_id) <= 64 to prevent Windows MAX_PATH overflow.
        """
        date_str = datetime.datetime.now().strftime("%Y%m%d")

        # 1. Unicode NFKD normalization
        title_norm = unicodedata.normalize("NFKD", title)
        # 2. Transliterate to ASCII
        title_ascii = title_norm.encode("ascii", "ignore").decode("ascii")
        # 3. Lowercase
        title_lower = title_ascii.lower()
        # 4. Spaces/dash/punctuation to "-"
        title_replaced = re.sub(r"[^a-z0-9]", "-", title_lower)
        # 5. Collapse multiple "-" and trim
        title_collapsed = re.sub(r"-+", "-", title_replaced).strip("-")
        title_collapsed = re.sub(r"^(?:issue-)+", "issue-", title_collapsed)

        # Process phase_id with duplicate prefix stripping and <= 24 char bound
        phase_clean = self.normalize_phase_id(phase_id, max_len=24)

        # Deduplicate if title already starts with phase_clean to avoid "nva-2f-nva-2f-..." or "issue-147-issue-147-..."
        if title_collapsed.startswith(f"{phase_clean}-"):
            title_collapsed = title_collapsed[len(phase_clean) + 1:]
        elif title_collapsed == phase_clean:
            title_collapsed = ""

        full_id = f"story-auto-{date_str}-{phase_clean}-{title_collapsed}".rstrip("-")

        # Limit: 64 characters to guarantee Windows MAX_PATH (< 240 chars) in nested worktrees
        if len(full_id) > 64:
            full_hash = hashlib.sha256(full_id.encode("utf-8")).hexdigest()[:8]
            # 64 - 9 (dash + 8 chars hash) = 55
            full_id = full_id[:55].rstrip("-") + "-" + full_hash

        # Strict regex verification
        if not re.match(r"^[a-z0-9]+(?:-[a-z0-9]+)*$", full_id):
            raise PolicyViolationError(
                f"Generated task ID '{full_id}' is not canonical.",
                "TASK_ID_NOT_CANONICAL"
            )

        return full_id

    def reconcile_task_contracts(
        self,
        worktree_dir: Optional[Path] = None,
        task_id: str = "",
        diff_entries: Optional[List[Tuple[str, str]]] = None,
    ) -> Dict[str, Any]:
        return reconcile_writeset_and_doc_impacts(
            worktree_dir=worktree_dir or self.root_dir,
            task_id=task_id,
            diff_entries=diff_entries,
        )

    def check_collision(self, task_id: str, plan_sha256: str) -> Optional[Dict[str, Any]]:
        """
        Checks if the task_id already exists.
        If it does:
          - If the plan hash matches, return the existing identity details.
          - If the plan hash differs, raise PolicyViolationError("TASK_ID_COLLISION").
        Returns None if the task does not exist.
        """
        package_dir = self.root_dir / "phase_packages" / task_id / "v1.0.0"
        mapping_file = package_dir / "identity_mapping.yaml"

        if mapping_file.exists():
            try:
                with open(mapping_file, "r", encoding="utf-8") as f:
                    mapping = yaml.safe_load(f)
                if mapping and mapping.get("plan_sha256") == plan_sha256:
                    return mapping
                else:
                    from nautilus_harness_runtime.errors import PlanHashConflictError
                    raise PlanHashConflictError(
                        f"TASK_ID_COLLISION: PLAN_HASH_CONFLICT: Task ID '{task_id}' already exists but with a different plan hash.",
                        "PLAN_HASH_CONFLICT"
                    )
            except Exception as e:
                if isinstance(e, (PolicyViolationError, HarnessRuntimeError)):
                    raise
                # Corrupted file is treated as a collision / invalid task state
                from nautilus_harness_runtime.errors import TaskIdConflictError
                raise TaskIdConflictError(
                    f"TASK_ID_CONFLICT: Mapping file exists but is corrupted: {e}",
                    "TASK_ID_CONFLICT"
                )

        # Also check database story packets
        try:
            story = self.repo.get_story(task_id, consistency="cached")
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            log.warning("Non-critical story lookup error for %s: %s", task_id, exc)
            story = None
        if story:
            from nautilus_harness_runtime.errors import TaskIdConflictError
            raise TaskIdConflictError(
                f"TASK_ID_CONFLICT: Story '{task_id}' exists in DB but phase package identity is missing.",
                "TASK_ID_CONFLICT"
            )

        return None

    def verify_exact_identity_alignment(self, plan_task_id: str, package_task_id: str, mapping_task_id: str) -> None:
        """
        Verifies exact identity alignment across plan, package, and mapping file.
        Rejects mismatched or truncated IDs.
        """
        if not (plan_task_id == package_task_id == mapping_task_id):
            raise PolicyViolationError(
                f"IDENTITY_MAPPING_MISMATCH: Identity mismatch between plan ('{plan_task_id}'), package ('{package_task_id}'), and mapping ('{mapping_task_id}').",
                "IDENTITY_MAPPING_MISMATCH"
            )

    def validate_legacy_task_id(self, task_id: str, risk: str, title: str) -> None:
        """
        Validates task ID identity against exact PostgreSQL record and package mapping.
        Rejects non-canonical or truncated legacy IDs.
        """
        if not re.match(r"^[a-z0-9]+(?:-[a-z0-9]+)*$", task_id) or len(task_id) > 96:
            clean_id = re.sub(r"^story-auto-\d+-", "", task_id)
            match = re.search(r"^(nhr|cba|r7|hsm8|phase)-?([0-9a-zA-Z.]+)", clean_id, re.IGNORECASE)
            phase_id = f"{match.group(1).lower()}-{match.group(2).lower()}" if match else "phase-unknown"
            suggested = self.generate_canonical_id(phase_id, title or task_id)
            raise PolicyViolationError(
                f"LEGACY_ID_GENERATOR_FORBIDDEN: TASK_ID_NOT_CANONICAL: Task ID '{task_id}' is not canonical. Legacy ID generation is forbidden. Suggested canonical ID: {suggested}",
                "LEGACY_ID_GENERATOR_FORBIDDEN"
            )

        # Exact PostgreSQL lookup check: verify if task exists under an alias or truncated mapping
        conn = self.repo._get_pg_conn()
        if conn:
            try:
                with conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT canonical_task_id FROM harness.task_identity_aliases WHERE alias_id = %s;", (task_id,))
                        row = cur.fetchone()
                        if row and row[0] != task_id:
                            raise PolicyViolationError(
                                f"LEGACY_ID_GENERATOR_FORBIDDEN: Task ID '{task_id}' is a truncated alias for canonical task '{row[0]}'. Direct legacy invocation forbidden.",
                                "LEGACY_ID_GENERATOR_FORBIDDEN"
                            )
            except Exception as e:
                if "LEGACY_ID_GENERATOR_FORBIDDEN" in str(e):
                    raise
            finally:
                conn.close()

    def resolve_alias(self, alias_id: str) -> str:
        """
        P3B Alias Resolution: Exact alias equality lookup via harness.task_identity_aliases.
        Returns the exact canonical_task_id.
        Raises TaskAliasNotFoundError, TaskAliasAmbiguousError, or TaskAliasCycleError on violations.
        """
        from nautilus_harness_runtime.errors import TaskAliasNotFoundError, TaskAliasAmbiguousError, TaskAliasCycleError
        
        visited = set()
        current_id = alias_id
        
        conn = self.repo._get_pg_conn()
        if not conn:
            raise TaskAliasNotFoundError(f"TASK_ALIAS_NOT_FOUND: Cannot connect to database to resolve alias '{alias_id}'.", "TASK_ALIAS_NOT_FOUND")
            
        try:
            while True:
                if current_id in visited:
                    raise TaskAliasCycleError(f"TASK_ALIAS_CYCLE: Alias cycle detected for '{alias_id}'.", "TASK_ALIAS_CYCLE")
                visited.add(current_id)
                
                with conn.cursor() as cur:
                    cur.execute("SELECT canonical_task_id FROM harness.task_identity_aliases WHERE alias_id = %s;", (current_id,))
                    rows = cur.fetchall()
                    
                if not rows:
                    if len(visited) > 1:
                        # Reached terminal canonical_task_id
                        return current_id
                    raise TaskAliasNotFoundError(f"TASK_ALIAS_NOT_FOUND: Alias '{alias_id}' not found in task_identity_aliases.", "TASK_ALIAS_NOT_FOUND")
                    
                canonical_ids = list({r[0] for r in rows})
                if len(canonical_ids) > 1:
                    raise TaskAliasAmbiguousError(f"TASK_ALIAS_AMBIGUOUS: Ambiguous alias '{current_id}' maps to multiple canonical IDs: {canonical_ids}.", "TASK_ALIAS_AMBIGUOUS")
                    
                next_id = canonical_ids[0]
                if next_id == current_id:
                    return current_id
                current_id = next_id
        finally:
            conn.close()
