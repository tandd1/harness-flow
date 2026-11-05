"""
scripts/checklist_guard.py

Tier B: Static Change Integrity Guard (GASD-P v2.3.1).
Automated Machine Guard executing 7 static checks at Sub-Gate 1D and FAKS Gate G11:
1. Anti-Assertion Degradation (anti-weakening)
2. Unauthorized Test Suppression (skip / xfail)
3. Tautological Assertion Detection
4. Silent Exception Swallowing (Types A-E) in trading core
5. Async Blocking I/O in event loop
6. Secret & Credential Leak Scanner (reusing check_secret_logs)
7. Orphaned Symbol & Test-Only Seams Guard (reusing verify_candidate_diff)

Also enforces Policy Self-Protection: protected paths lock (POLICY_MUTATION_PROHIBITED).
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

# Re-use secret scanner patterns from tools/guards/check_secret_logs.py
try:
    from tools.guards.check_secret_logs import PATTERNS as SECRET_PATTERNS
except ImportError:
    SECRET_PATTERNS = [
        ("telegram-bot-token", re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b")),  # guard-pattern
        ("telegram-bot-url-token", re.compile(r"https://api\.telegram\.org/bot\d{8,12}:[A-Za-z0-9_-]{30,}")),  # guard-pattern
        ("postgres-url-password", re.compile(r"postgres(?:ql)?://[^:\s/@]+:[^@\s]+@")),  # guard-pattern
        ("redis-url-password", re.compile(r"redis://[^:\s/@]+:[^@\s]+@")),  # guard-pattern
        ("hardcoded-nautilus-password", re.compile(r"nautilus_pass_\d+", re.IGNORECASE)),  # guard-pattern
        ("generic-secret-assignment", re.compile(r"(?i)\b(api[_-]?secret|api[_-]?key|token|password)\b\s*=\s*['\"][^'\"\{\}\$%]{12,}['\"]")),  # guard-pattern
    ]

# Protected paths: cannot be modified by ordinary feature/fix tasks
PROTECTED_PATHS = (
    "scripts/checklist_guard.py",
    "scripts/architecture_guard.py",
    "scripts/harness_pipeline.ps1",
    "tools/harness/verify_red_green.py",
    "tools/harness/reconcile_acceptance.py",
    "tools/harness/aerr_runtime.py",
    "tools/harness/capability_boundary_verifier.py",
    "docs/architecture/canonical/waivers/",
    ".github/workflows/architecture_guard.yml",
    "docs/architecture/canonical/_schemas/",
    "harness/config/owner_public_key.pem",
    "AGENTS.md",
    "CLAUDE.md",
    ".cursorrules",
    ".clinerules",
    "harness/config/agent_governance_policy.yaml",
    "harness/config/change_assurance_policy.yaml",
    ".agents/rules/",
    ".agents/skills/",
    ".claude/skills/",
)

PRODUCTION_PREFIXES = (
    "src/",
    "runtime/",
    "harness/src/",
)

TASK_ID_LITERAL_RE = re.compile(r"\b(?:TASK-[A-Za-z0-9_.-]{2,}|story-(?:auto-)?\d{8}-[A-Za-z0-9_.-]+)\b")  # guard-pattern
PHASE_ID_LITERAL_RE = re.compile(r"\b(?:WP-?\d+[A-Za-z0-9_.-]*|P\d+[A-Z]?-[A-Z0-9_.-]{2,}|CBA-[A-Z0-9_.-]+)\b")  # guard-pattern
RELEASE_ID_LITERAL_RE = re.compile(r"\b(?:NHR-\d+(?:\.\d+)*|NVA-\d+(?:\.\d+)*)\b")  # guard-pattern

EMPTY_FILE_ALLOWLIST = {"__init__.py", ".gitkeep", "py.typed"}


def _fold_static_string(node: ast.AST) -> Optional[str]:
    """
    Evaluate deterministic compile-time constant string expressions in AST nodes (GAP-08):
    - ast.Constant(str)
    - ast.BinOp(op=ast.Add) where both operands fold to str
    - ast.JoinedStr (f-string) where all parts fold to constant str
    - ast.Call on ''.join([...]) where separator and elements fold to constant str
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left_val = _fold_static_string(node.left)
        right_val = _fold_static_string(node.right)
        if left_val is not None and right_val is not None:
            return left_val + right_val
        return None
    if isinstance(node, ast.JoinedStr):
        parts: List[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                inner = _fold_static_string(val.value)
                if inner is None:
                    return None
                parts.append(inner)
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join":
        sep = _fold_static_string(node.func.value)
        if sep is not None and len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)):
            elts: List[str] = []
            for elt in node.args[0].elts:
                folded_elt = _fold_static_string(elt)
                if folded_elt is None:
                    return None
                elts.append(folded_elt)
            return sep.join(elts)
    return None


def _normalize_repo_path(path_str: str) -> str:
    """Normalize repository-relative POSIX path and reject '..' traversal segments (GAP-05)."""
    s = str(path_str or "").replace("\\", "/").strip()
    while s.startswith("./"):
        s = s[2:]
    s = s.strip("/")
    s = re.sub(r"/+", "/", s)
    if not s:
        return ""
    segments = s.split("/")
    if any(seg == ".." for seg in segments):
        raise ValueError(f"PATH_TRAVERSAL_REJECTED: '{path_str}'")
    return "/".join(seg for seg in segments if seg and seg != ".")


def _matches_path_pattern(file_path: str, pattern: str) -> bool:
    """Exact 4-case path pattern matcher per Spec GAP-05."""
    try:
        f = _normalize_repo_path(file_path)
        p = _normalize_repo_path(pattern)
    except ValueError:
        return False
    if not f or not p:
        return False
    if p.endswith("/**"):
        prefix = p[:-3].rstrip("/")
        return f == prefix or f.startswith(prefix + "/")
    if p.endswith("/*") and not any(ch in p[:-2] for ch in ("*", "?", "[")):
        prefix = p[:-2].rstrip("/")
        return f.startswith(prefix + "/") and ("/" not in f[len(prefix) + 1 :])
    if not any(ch in p for ch in ("*", "?", "[")):
        return f == p or f.startswith(p + "/")
    regex_parts: List[str] = []
    for seg in p.split("/"):
        if seg == "**":
            regex_parts.append(r"(?:.+/)?")
        else:
            seg_re = ""
            for ch in seg:
                if ch == "*":
                    seg_re += r"[^/]*"
                elif ch == "?":
                    seg_re += r"[^/]"
                else:
                    seg_re += re.escape(ch)
            regex_parts.append(seg_re + "/")
    full_re = "^" + "".join(regex_parts)
    if full_re.endswith("/"):
        full_re = full_re[:-1]
    full_re += "$"
    return bool(re.match(full_re, f))


class StaticCheckViolation:
    def __init__(self, check_id: str, file_path: str, line_no: int, message: str):
        self.check_id = check_id
        self.file_path = file_path
        self.line_no = line_no
        self.message = message

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check_id": self.check_id,
            "file": self.file_path,
            "line": self.line_no,
            "message": self.message,
        }

    def __str__(self) -> str:
        return f"[{self.check_id}] {self.file_path}:{self.line_no}: {self.message}"


class ChecklistGuard:
    """
    Tier B Static Change Integrity Guard.
    Scans working tree or git diff for deceptive coding patterns and policy violations.
    """

    def __init__(
        self,
        repo_root: Optional[Path | str] = None,
        allow_protected_mutation: bool = False,
        task_contract_path: Optional[Path | str] = None,
    ):
        self.repo_root = Path(repo_root).resolve() if repo_root else Path(__file__).resolve().parent.parent
        self.allow_protected_mutation = allow_protected_mutation
        env_contract = os.environ.get("HARNESS_TASK_CONTRACT")
        resolved_contract_path = task_contract_path or env_contract
        if not resolved_contract_path and (self.repo_root / ".git").exists():
            try:
                res_br = subprocess.run(
                    ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                    cwd=self.repo_root,
                    capture_output=True,
                    text=True,
                )
                branch_name = res_br.stdout.strip() if res_br.returncode == 0 else ""
                if branch_name.startswith(("task/", "harness/")):
                    branch_tid = branch_name.split("/", 1)[1].strip()
                    cand_tc = self.repo_root / "phase_packages" / branch_tid / "v1.0.0" / "task_contract.json"
                    if cand_tc.is_file():
                        resolved_contract_path = cand_tc
            except OSError:
                pass
        self.task_contract_path: Optional[Path] = (
            (Path(resolved_contract_path) if Path(resolved_contract_path).is_absolute() else (self.repo_root / resolved_contract_path)).resolve()
            if resolved_contract_path
            else None
        )
        self.task_contract: Optional[Dict[str, Any]] = self._load_task_contract(self.task_contract_path)
        self.waivers = self._load_waivers()

    def _load_task_contract(self, contract_path: Optional[Path]) -> Optional[Dict[str, Any]]:
        if not contract_path or not contract_path.is_file():
            return None
        try:
            return json.loads(contract_path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def _is_contract_in_candidate_diff(self, changed_files: Optional[List[str]] = None) -> bool:
        if not self.task_contract_path:
            return False
        try:
            rel_contract = self.task_contract_path.resolve().relative_to(self.repo_root.resolve()).as_posix()
        except ValueError:
            rel_contract = self.task_contract_path.name
        if changed_files is not None:
            norm_changed = {p.replace("\\", "/").removeprefix("./") for p in changed_files}
            if rel_contract in norm_changed or self.task_contract_path.name in norm_changed:
                return True
        if (self.repo_root / ".git").exists():
            res = subprocess.run(
                ["git", "status", "--porcelain", "--", rel_contract],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
            )
            if res.returncode == 0 and res.stdout.strip():
                return True
        return False

    def _verify_independent_contract_authority(self, normalized_path: str) -> bool:
        """
        Verify that a candidate task_contract.json in changed_files is backed by an
        independent authority outside the candidate's uncommitted contract:
        1. Cryptographic Owner approval receipt verified via scripts.sign_approval.verify_approval(), OR
        2. Committed contract in Git HEAD (git show HEAD:<contract_path>), OR
        3. Owner-sealed predecessor baseline commit (HEAD) + committed Plan scope in HEAD.
        """
        if not self.task_contract or not isinstance(self.task_contract, dict) or not self.task_contract_path:
            return False
        task_id = str(self.task_contract.get("task_id") or "").strip()
        if not task_id:
            return False

        # Anchor 1: Cryptographic Owner approval artifact (verify_approval)
        env_approval = os.environ.get("HARNESS_APPROVAL_PATH")
        approval_path = (
            Path(env_approval).resolve()
            if env_approval
            else (self.repo_root / "docs" / "governance" / "approvals" / f"{task_id}_APPROVAL.json")
        )
        if approval_path.is_file() and self.task_contract_path.is_file():
            try:
                approval_data = json.loads(approval_path.read_text(encoding="utf-8"))
                disk_contract_sha = hashlib.sha256(self.task_contract_path.read_bytes()).hexdigest()
                if (
                    isinstance(approval_data, dict)
                    and approval_data.get("task_id") == task_id
                    and str(approval_data.get("contract_hash") or "").strip().lower() == disk_contract_sha
                ):
                    from scripts.sign_approval import verify_approval

                    if verify_approval(approval_path) is True:
                        return True
            except Exception:
                pass

        if not (self.repo_root / ".git").exists():
            return False

        # Anchor 2: Contract already committed in Git HEAD
        try:
            rel_contract = self.task_contract_path.resolve().relative_to(self.repo_root.resolve()).as_posix()
            res_head_contract = subprocess.run(
                ["git", "show", f"HEAD:{rel_contract}"],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
            )
            if res_head_contract.returncode == 0 and res_head_contract.stdout.strip():
                head_contract = json.loads(res_head_contract.stdout)
                if (
                    isinstance(head_contract, dict)
                    and head_contract.get("governance_mutation_authorized") is True
                    and not any(_matches_path_pattern(normalized_path, pat) for pat in (head_contract.get("forbidden_paths") or []))
                    and any(_matches_path_pattern(normalized_path, pat) for pat in (head_contract.get("allowed_paths") or []))
                ):
                    return True
        except Exception:
            pass

        # Anchor 2B: Active Harness task worktree branch bound to provisioned orchestrate_state.json or harness.db
        try:
            res_br = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
            )
            branch_name = res_br.stdout.strip() if res_br.returncode == 0 else ""
            if branch_name in (f"task/{task_id}", f"harness/{task_id}"):
                orch_state = self.repo_root / "reports" / task_id / "orchestrate_state.json"
                if orch_state.is_file():
                    return True
                harness_db = self.repo_root / "harness.db"
                if harness_db.is_file():
                    import sqlite3

                    with sqlite3.connect(str(harness_db)) as sconn:
                        scur = sconn.cursor()
                        for tbl in ["vnext_task_projection", "story_lifecycle_projection", "story_lifecycle"]:
                            try:
                                col = "story_id" if tbl == "story_lifecycle_projection" else "task_id"
                                scur.execute(f"SELECT COUNT(*) FROM {tbl} WHERE {col} = ?;", (task_id,))
                                row = scur.fetchone()
                                if row and int(row[0]) >= 1:
                                    return True
                            except sqlite3.OperationalError:
                                pass
        except Exception:
            pass

        # Anchor 3: Owner-sealed predecessor baseline commit (HEAD) + committed Plan scope in HEAD
        try:
            head_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=self.repo_root, capture_output=True, text=True, check=True
            ).stdout.strip()
            head_tree = subprocess.run(
                ["git", "rev-parse", "HEAD^{tree}"], cwd=self.repo_root, capture_output=True, text=True, check=True
            ).stdout.strip()
            input_commits = self.task_contract.get("input_commits") or {}
            if (
                input_commits.get("base_commit") != head_sha
                or input_commits.get("pre_run_approval_commit") != head_sha
            ):
                return False

            common_dir_raw = subprocess.run(
                ["git", "rev-parse", "--git-common-dir"], cwd=self.repo_root, capture_output=True, text=True, check=True
            ).stdout.strip()
            common_dir = Path(common_dir_raw)
            if not common_dir.is_absolute():
                common_dir = (self.repo_root / common_dir).resolve()
            common_root = common_dir.parent

            seal_verified = False
            reports_root = common_root / "reports"
            if reports_root.is_dir():
                for seal_file in reports_root.glob("**/wp0_owner_seal.json"):
                    try:
                        sdata = json.loads(seal_file.read_text(encoding="utf-8"))
                        if (
                            sdata.get("status") == "CLOSED_WITH_EVIDENCE"
                            and sdata.get("sealed_commit_sha") == head_sha
                            and sdata.get("sealed_tree_sha") == head_tree
                        ):
                            seal_verified = True
                            break
                    except Exception:
                        continue
            if not seal_verified:
                return False

            res_plan = subprocess.run(
                ["git", "show", "HEAD:docs/Implementation_Plans/2026-10-13-PREFLIGHT-BIDIRECTIONAL-IMPACT-PLAN.md"],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
            )
            if res_plan.returncode != 0:
                return False
            plan_text = res_plan.stdout
            if f"`{task_id}`" not in plan_text or "**`governance_mutation_authorized`**: `true`" not in plan_text:
                return False

            head_locked_wp1_patterns = [
                "harness.ps1",
                "scripts/harness_pipeline.ps1",
                "scripts/checklist_guard.py",
                "tools/harness/agent_assistant.py",
                "tools/harness/import_story.py",
                "docs/architecture/canonical/deprecation_registry.yaml",
                ".agents/skills/ops-phase-evidence-attestation/**",
                "tests/governance/test_harness_pipeline_2pc_pause.py",
                "tests/governance/test_checklist_guard_policy_skill_hygiene.py",
                "phase_packages/gov-wp1-2pc-pause-and-checklist-guard/**",
            ]
            return any(_matches_path_pattern(normalized_path, pat) for pat in head_locked_wp1_patterns)
        except Exception:
            return False

    def _is_authorized_by_task_contract(
        self, normalized_path: str, changed_files: Optional[List[str]] = None
    ) -> bool:
        if not self.task_contract or not isinstance(self.task_contract, dict):
            return False
        if self.task_contract.get("governance_mutation_authorized") is not True:
            return False
        allowed_patterns = self.task_contract.get("allowed_paths") or []
        forbidden_patterns = self.task_contract.get("forbidden_paths") or []
        if any(_matches_path_pattern(normalized_path, pat) for pat in forbidden_patterns):
            return False
        if not any(_matches_path_pattern(normalized_path, pat) for pat in allowed_patterns):
            return False
        if self._is_contract_in_candidate_diff(changed_files):
            return self._verify_independent_contract_authority(normalized_path)
        return True

    AUTHORIZED_WAIVER_APPROVERS = {
        "system_architect",
        "chief_quant_officer",
        "risk_committee",
        "security_lead",
        "governance_board",
    }

    UNAPPROVED_EVIDENCE_MARKERS = (
        "PROPOSED_PENDING_OWNER_REVIEW",
        "Status: DRAFT",
        "PENDING_SIGNATURE",
    )

    def _is_valid_waiver_evidence_ref(self, ev_ref: str) -> bool:
        ev_rel = Path(ev_ref)
        if ev_rel.is_absolute() or ".." in ev_rel.parts:
            return False
        ev_candidate = self.repo_root / ev_rel
        if ev_candidate.is_symlink():
            return False
        try:
            ev_resolved = ev_candidate.resolve()
            if not ev_resolved.is_relative_to(self.repo_root.resolve()):
                return False
        except Exception:
            return False
        if not ev_resolved.is_file():
            return False
        try:
            ev_text = ev_resolved.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return False
        return not any(marker in ev_text for marker in self.UNAPPROVED_EVIDENCE_MARKERS)

    def _load_waivers(self) -> Dict[str, List[Dict[str, Any]]]:
        """Load valid, unexpired waivers from docs/architecture/canonical/waivers/."""
        waivers_dir = self.repo_root / "docs" / "architecture" / "canonical" / "waivers"
        waivers: Dict[str, List[Dict[str, Any]]] = {}
        if not waivers_dir.exists():
            return waivers

        import yaml
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        is_git_repo = (self.repo_root / ".git").exists()
        for f in waivers_dir.glob("*.yaml"):
            try:
                data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
                items = data.get("waivers") if "waivers" in data else [data]
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    status = str(item.get("status", "ACTIVE")).strip().upper()
                    if status != "ACTIVE":
                        continue
                    approver = str(item.get("approved_by", "")).strip().lower()
                    if approver not in self.AUTHORIZED_WAIVER_APPROVERS:
                        continue
                    exp_str = str(item.get("expiration_date") or item.get("valid_until", "9999-12-31")).strip()
                    if exp_str >= now_str:
                        rule = str(item.get("rule", "")).strip()
                        if not rule or rule.upper() == "ALL":
                            continue
                        ev_ref = str(item.get("evidence_ref") or "").strip()
                        if is_git_repo and not ev_ref:
                            continue
                        if ev_ref and not self._is_valid_waiver_evidence_ref(ev_ref):
                            continue
                        item = dict(item)
                        item["_source_path"] = f.relative_to(self.repo_root).as_posix()
                        waivers.setdefault(rule, []).append(item)
            except Exception:
                continue
        return waivers

    def is_waived(
        self, check_id: str, file_path: str,
        excluded_waiver_paths: Optional[Set[str]] = None,
    ) -> bool:
        """Check exact-file or directory-scoped waiver coverage; fail closed on broad rules."""
        rel_path = file_path.replace("\\", "/").removeprefix("./")
        excluded = {p.replace("\\", "/").removeprefix("./") for p in (excluded_waiver_paths or set())}
        for waiver in self.waivers.get(check_id, []):
            source = str(waiver.get("_source_path", "")).replace("\\", "/").removeprefix("./")
            if source and source in excluded:
                continue
            targets = waiver.get("target_paths") or [waiver.get("target_path") or waiver.get("file")]
            for target in targets:
                if not target:
                    continue
                target_path = str(target).replace("\\", "/").removeprefix("./").rstrip("/")
                if target_path and (rel_path == target_path or rel_path.startswith(target_path + "/")):
                    return True
        return False

    def get_changed_files(self, base_ref: str = "HEAD") -> List[str]:
        """Retrieve modified and untracked files relative to base_ref."""
        cmd = ["git", "diff", "--name-only", base_ref]
        res = subprocess.run(cmd, cwd=self.repo_root, capture_output=True, text=True)
        files = set(filter(None, [line.strip().replace("\\", "/") for line in res.stdout.splitlines()]))

        cmd_staged = ["git", "diff", "--name-only", "--cached"]
        res_staged = subprocess.run(cmd_staged, cwd=self.repo_root, capture_output=True, text=True)
        files.update(filter(None, [line.strip().replace("\\", "/") for line in res_staged.stdout.splitlines()]))

        cmd_untracked = ["git", "ls-files", "--others", "--exclude-standard"]
        res_untracked = subprocess.run(cmd_untracked, cwd=self.repo_root, capture_output=True, text=True)
        files.update(filter(None, [line.strip().replace("\\", "/") for line in res_untracked.stdout.splitlines()]))

        return sorted(list(files))

    # ── Check 0: Policy Self-Protection ──────────────────────────────────
    def check_policy_self_protection(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        if self.allow_protected_mutation:
            return violations
        changed_waiver_paths = {
            path.replace("\\", "/").removeprefix("./") for path in changed_files
            if path.replace("\\", "/").removeprefix("./").startswith("docs/architecture/canonical/waivers/")
            and path.lower().endswith((".yaml", ".yml"))
        }
        for path in changed_files:
            normalized = path.replace("\\", "/").removeprefix("./")
            for protected in PROTECTED_PATHS:
                prefix = protected.replace("\\", "/").removeprefix("./")
                if normalized == prefix or normalized.startswith(prefix):
                    if (
                        not self.is_waived("POLICY_SELF_PROTECTION", normalized, excluded_waiver_paths=changed_waiver_paths)
                        and not self._is_authorized_by_task_contract(normalized, changed_files=changed_files)
                    ):
                        violations.append(StaticCheckViolation(
                            "POLICY_MUTATION_PROHIBITED", normalized, 1,
                            "Modification of protected governance file is prohibited without authorized task contract or waiver",
                        ))
                    break
        return violations

    # ── Check 1: Anti-Assertion Degradation ───────────────────────────────
    def check_anti_assertion_degradation(self, changed_files: List[str], base_ref: str = "HEAD~1") -> List[StaticCheckViolation]:
        violations = []
        test_files = [f for f in changed_files if f.startswith("tests/") and f.endswith(".py")]
        for f in test_files:
            file_path = self.repo_root / f
            if not file_path.exists():
                continue
            curr_text = file_path.read_text(encoding="utf-8", errors="ignore")
            try:
                curr_tree = ast.parse(curr_text, filename=f)
            except SyntaxError:
                continue
            curr_count = len(re.findall(r"\bassert\b", curr_text)) + len(re.findall(r"\bpytest\.raises\b", curr_text))
            curr_names = {n.name for n in ast.walk(curr_tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")}
            try:
                res = subprocess.run(["git", "show", f"{base_ref}:{f}"], cwd=self.repo_root, capture_output=True, text=True)
                if res.returncode != 0:
                    continue
                base_text = res.stdout
                base_count = len(re.findall(r"\bassert\b", base_text)) + len(re.findall(r"\bpytest\.raises\b", base_text))
                try:
                    base_tree = ast.parse(base_text, filename=f)
                except SyntaxError:
                    base_tree = None
                if base_tree is not None:
                    base_names = {n.name for n in ast.walk(base_tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")}
                    for removed in sorted(base_names - curr_names):
                        if not self.is_waived("ANTI_ASSERTION_DEGRADATION", f):
                            violations.append(StaticCheckViolation("TEST_NODE_REMOVED_WITHOUT_WAIVER", f, 1, "Test node '" + removed + "' was removed without an approved waiver"))
                if curr_count < base_count and not self.is_waived("ANTI_ASSERTION_DEGRADATION", f):
                    violations.append(StaticCheckViolation("ASSERTION_COUNT_DECREASED", f, 1, f"Assertion count decreased from {base_count} to {curr_count} without an approved waiver"))
            except Exception:
                continue
        return violations

    # Check 2: Unauthorized Test Suppression (Skip/Xfail)
    def check_test_suppression(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        test_files = [f for f in changed_files if f.startswith("tests/") and f.endswith(".py")]

        suppress_pattern = re.compile(r"pytest\.mark\.(skip|xfail)|unittest\.skip|\bpytest\.(skip|xfail)\(")
        for f in test_files:
            file_path = self.repo_root / f
            if not file_path.exists():
                continue

            try:
                tree = ast.parse(file_path.read_text(encoding="utf-8", errors="ignore"), filename=f)
            except SyntaxError:
                continue

            for node in ast.walk(tree):
                # Decorator check
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    for dec in node.decorator_list:
                        dec_str = ast.unparse(dec) if hasattr(ast, "unparse") else ""
                        if suppress_pattern.search(dec_str):
                            if not self.is_waived("UNAUTHORIZED_TEST_SUPPRESSION", f):
                                violations.append(
                                    StaticCheckViolation(
                                        "UNAUTHORIZED_TEST_SUPPRESSION",
                                        f,
                                        node.lineno,
                                        f"Unauthorized test suppression decorator '{dec_str}' detected on {node.name}",
                                    )
                                )

                # Module-level assignment check (pytestmark = pytest.mark.skip...)
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id == "pytestmark":
                            val_str = ast.unparse(node.value) if hasattr(ast, "unparse") else ""
                            if "skip" in val_str or "xfail" in val_str:
                                if not self.is_waived("UNAUTHORIZED_TEST_SUPPRESSION", f):
                                    violations.append(
                                        StaticCheckViolation(
                                            "UNAUTHORIZED_TEST_SUPPRESSION",
                                            f,
                                            node.lineno,
                                            f"Module-level pytestmark test suppression '{val_str}' detected",
                                        )
                                    )

                # Call check (pytest.skip, pytest.xfail, pytest.importorskip)
                if isinstance(node, ast.Call):
                    func_str = ast.unparse(node.func) if hasattr(ast, "unparse") else ""
                    if func_str in ("pytest.skip", "pytest.xfail", "pytest.importorskip"):
                        if not self.is_waived("UNAUTHORIZED_TEST_SUPPRESSION", f):
                            violations.append(
                                StaticCheckViolation(
                                    "UNAUTHORIZED_TEST_SUPPRESSION",
                                    f,
                                    node.lineno,
                                    f"Unauthorized runtime suppression call '{func_str}()' detected",
                                )
                            )

        return violations

    # ── Check 3: Tautological Assertions ─────────────────────────────────
    def check_tautological_assertions(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        test_files = [f for f in changed_files if f.startswith("tests/") and f.endswith(".py")]

        for f in test_files:
            file_path = self.repo_root / f
            if not file_path.exists():
                continue

            try:
                tree = ast.parse(file_path.read_text(encoding="utf-8", errors="ignore"), filename=f)
            except SyntaxError:
                continue

            for node in ast.walk(tree):
                if isinstance(node, ast.Assert):
                    test_expr = node.test
                    is_tautology = False
                    reason = ""

                    # 1. assert True or assert 1
                    if isinstance(test_expr, ast.Constant):
                        if bool(test_expr.value) is True:
                            is_tautology = True
                            reason = f"Assert on constant literal '{test_expr.value}' always evaluates to True"

                    # 2. assert x == x or assert 1 == 1 or assert x in [x] or assert len([1]) == 1
                    elif isinstance(test_expr, ast.Compare):
                        left_dump = ast.dump(test_expr.left)
                        for op, right in zip(test_expr.ops, test_expr.comparators):
                            if isinstance(op, (ast.Eq, ast.Is)):
                                right_dump = ast.dump(right)
                                if left_dump == right_dump:
                                    is_tautology = True
                                    expr_repr = ast.unparse(test_expr) if hasattr(ast, "unparse") else "expr == expr"
                                    reason = f"Comparison of identical expressions '{expr_repr}' always evaluates to True"
                                    break
                            elif isinstance(op, ast.In):
                                if isinstance(right, (ast.List, ast.Tuple, ast.Set)) and len(right.elts) == 1:
                                    if ast.dump(right.elts[0]) == left_dump:
                                        is_tautology = True
                                        reason = "Membership of expression in single-element collection of itself always evaluates to True"
                                        break

                        # Check len(literal) == N
                        if not is_tautology and isinstance(test_expr.left, ast.Call):
                            func_name = getattr(test_expr.left.func, "id", "")
                            if func_name == "len" and test_expr.left.args:
                                arg0 = test_expr.left.args[0]
                                if isinstance(arg0, (ast.List, ast.Tuple, ast.Set)):
                                    lit_len = len(arg0.elts)
                                    for op, right in zip(test_expr.ops, test_expr.comparators):
                                        if isinstance(op, ast.Eq) and isinstance(right, ast.Constant) and right.value == lit_len:
                                            is_tautology = True
                                            reason = f"len() on constant collection literal evaluated against constant {lit_len} always evaluates to True"
                                            break
                                elif isinstance(arg0, ast.Dict):
                                    lit_len = len(arg0.keys)
                                    for op, right in zip(test_expr.ops, test_expr.comparators):
                                        if isinstance(op, ast.Eq) and isinstance(right, ast.Constant) and right.value == lit_len:
                                            is_tautology = True
                                            reason = f"len() on constant dict literal evaluated against constant {lit_len} always evaluates to True"
                                            break

                        # Check vacuous >= 0 count / sync assertion (VACUOUS_GE_ZERO_COUNT_ASSERTION)
                        if (
                            not is_tautology
                            and len(test_expr.ops) == 1
                            and isinstance(test_expr.ops[0], ast.GtE)
                            and isinstance(test_expr.comparators[0], ast.Constant)
                            and test_expr.comparators[0].value == 0
                            and not isinstance(test_expr.comparators[0].value, bool)
                        ):
                            left_node = test_expr.left
                            left_repr = (ast.unparse(left_node) if hasattr(ast, "unparse") else "").lower()
                            is_len_call = (
                                isinstance(left_node, ast.Call)
                                and getattr(left_node.func, "id", "") == "len"
                            )
                            is_count_metric = any(
                                tok in left_repr
                                for tok in ("count", "synced_", "upserted_", "total_", "num_")
                            )
                            if (is_len_call or is_count_metric) and not self.is_waived("VACUOUS_GE_ZERO_COUNT_ASSERTION", f):
                                violations.append(
                                    StaticCheckViolation(
                                        "VACUOUS_GE_ZERO_COUNT_ASSERTION",
                                        f,
                                        node.lineno,
                                        f"Vacuous non-negative assertion '{ast.unparse(test_expr)}' passes on empty/0-row state; assert >= 1 or positive threshold",
                                    )
                                )

                    # 3. assert not False
                    elif isinstance(test_expr, ast.UnaryOp) and isinstance(test_expr.op, ast.Not):
                        if isinstance(test_expr.operand, ast.Constant) and not bool(test_expr.operand.value):
                            is_tautology = True
                            reason = "Assert on 'not False' always evaluates to True"

                    # 4. assert bool(x) or not bool(x) / assert x or not x (Law of Excluded Middle)
                    elif isinstance(test_expr, ast.BoolOp) and isinstance(test_expr.op, ast.Or):
                        dumps = []
                        for val in test_expr.values:
                            if isinstance(val, ast.UnaryOp) and isinstance(val.op, ast.Not):
                                dumps.append(("not", ast.dump(val.operand)))
                            else:
                                dumps.append(("pos", ast.dump(val)))
                        pos_dumps = {d[1] for d in dumps if d[0] == "pos"}
                        not_dumps = {d[1] for d in dumps if d[0] == "not"}
                        if pos_dumps & not_dumps:
                            is_tautology = True
                            reason = "Boolean tautology 'A or not A' (Law of Excluded Middle) always evaluates to True"

                    if is_tautology and not self.is_waived("TAUTOLOGICAL_ASSERTION", f):
                        violations.append(
                            StaticCheckViolation(
                                "TAUTOLOGICAL_ASSERTION_DETECTED",
                                f,
                                node.lineno,
                                reason,
                            )
                        )

        return violations

    # ── Check 4: Exception Swallowing (Types A-E) ────────────────────────
    def check_exception_swallowing(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        prod_files = [
            f for f in changed_files
            if any(f.startswith(p) for p in PRODUCTION_PREFIXES) and f.endswith(".py")
        ]

        for f in prod_files:
            file_path = self.repo_root / f
            if not file_path.exists():
                continue

            try:
                tree = ast.parse(file_path.read_text(encoding="utf-8", errors="ignore"), filename=f)
            except SyntaxError:
                continue

            for node in ast.walk(tree):
                if isinstance(node, ast.Try):
                    for handler in node.handlers:
                        # Inspect handler body
                        body = handler.body
                        if not body:
                            continue

                        # Type A: body is only pass
                        if len(body) == 1 and isinstance(body[0], ast.Pass):
                            if not self.is_waived("EXCEPTION_SWALLOWING", f):
                                violations.append(
                                    StaticCheckViolation(
                                        "SILENT_EXCEPTION_SWALLOWED",
                                        f,
                                        handler.lineno,
                                        "Type A: Empty except block with only 'pass' silently suppresses exception",
                                    )
                                )
                            continue

                        # Type B: body is only ellipsis (...)
                        if len(body) == 1 and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and body[0].value.value is Ellipsis:
                            if not self.is_waived("EXCEPTION_SWALLOWING", f):
                                violations.append(
                                    StaticCheckViolation(
                                        "SILENT_EXCEPTION_SWALLOWED",
                                        f,
                                        handler.lineno,
                                        "Type B: Empty except block with only '...' silently suppresses exception",
                                    )
                                )
                            continue

                        # Type E: Catching BaseException without re-raising
                        exc_name = ast.unparse(handler.type) if handler.type and hasattr(ast, "unparse") else ""
                        if exc_name == "BaseException":
                            has_raise = any(isinstance(stmt, ast.Raise) for stmt in body)
                            if not has_raise and not self.is_waived("EXCEPTION_SWALLOWING", f):
                                violations.append(
                                    StaticCheckViolation(
                                        "SILENT_EXCEPTION_SWALLOWED",
                                        f,
                                        handler.lineno,
                                        "Type E: Catching 'BaseException' without re-raising disrupts system lifecycle",
                                    )
                                )
                            continue

                        # Check for logging or re-raise in except body
                        has_raise = False
                        has_warn_or_error_log = False
                        has_any_log = False
                        has_debug_only_log = False

                        for stmt in ast.walk(handler):
                            if isinstance(stmt, ast.Raise):
                                has_raise = True
                                break
                            if isinstance(stmt, ast.Call):
                                func_repr = (ast.unparse(stmt.func) if hasattr(ast, "unparse") else "").lower()
                                if any(x in func_repr for x in ["warn", "error", "exception", "critical"]):
                                    has_warn_or_error_log = True
                                    has_any_log = True
                                elif any(x in func_repr for x in ["debug", "info"]):
                                    has_debug_only_log = True
                                    has_any_log = True
                                elif any(x in func_repr for x in ["log", "print"]):
                                    has_any_log = True

                        if not has_raise:
                            is_broad = (handler.type is None) or (exc_name in ("Exception", "BaseException", "object"))
                            if is_broad and has_debug_only_log and not has_warn_or_error_log:
                                if not self.is_waived("EXCEPTION_SWALLOWING", f):
                                    violations.append(
                                        StaticCheckViolation(
                                            "SILENT_EXCEPTION_SWALLOWED",
                                            f,
                                            handler.lineno,
                                            "Type C/D: Broad except Exception logs only at debug level while returning fallback without re-raising",
                                        )
                                    )
                                continue

                            has_fallback_return = any(isinstance(stmt, ast.Return) for stmt in ast.walk(handler))
                            if is_broad and has_fallback_return and has_warn_or_error_log:
                                if not self.is_waived("EXCEPTION_SWALLOWING", f):
                                    violations.append(StaticCheckViolation(
                                        "SILENT_EXCEPTION_SWALLOWED", f, handler.lineno,
                                        "Broad exception is logged but swallowed while returning a fallback value",
                                    ))
                                continue

                            # Type C & D: suppressed without log or re-raise
                            if not has_any_log:
                                if not self.is_waived("EXCEPTION_SWALLOWING", f):
                                    violations.append(
                                        StaticCheckViolation(
                                            "SILENT_EXCEPTION_SWALLOWED",
                                            f,
                                            handler.lineno,
                                            "Type C/D: Except block suppresses exception without logging or re-raising",
                                        )
                                    )

        return violations

    # ── Check 5: Async Blocking I/O ──────────────────────────────────────
    def check_async_blocking_io(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        prod_files = [f for f in changed_files if any(f.startswith(p) for p in PRODUCTION_PREFIXES) and f.endswith(".py")]
        for f in prod_files:
            file_path = self.repo_root / f
            if not file_path.exists():
                continue
            try:
                tree = ast.parse(file_path.read_text(encoding="utf-8", errors="ignore"), filename=f)
            except SyntaxError:
                continue
            module_aliases: Dict[str, str] = {}
            function_aliases: Dict[str, str] = {}
            for item in ast.walk(tree):
                if isinstance(item, ast.Import):
                    for alias in item.names:
                        module_aliases[alias.asname or alias.name.split(".")[0]] = alias.name
                elif isinstance(item, ast.ImportFrom) and item.module:
                    for alias in item.names:
                        function_aliases[alias.asname or alias.name] = f"{item.module}.{alias.name}"
            for node in ast.walk(tree):
                if not isinstance(node, ast.AsyncFunctionDef):
                    continue
                for inner in ast.walk(node):
                    if not isinstance(inner, ast.Call):
                        continue
                    func = ast.unparse(inner.func) if hasattr(ast, "unparse") else ""
                    if func in function_aliases:
                        normalized = function_aliases[func]
                    else:
                        parts = func.split(".")
                        if parts and parts[0] in module_aliases:
                            parts[0] = module_aliases[parts[0]]
                        normalized = ".".join(parts)
                    if normalized == "time.sleep":
                        message = "Synchronous time.sleep called in async function '" + node.name + "' (use asyncio.sleep)"
                    elif normalized.startswith("requests."):
                        message = "Blocking requests HTTP call in async function '" + node.name + "' (use aiohttp/httpx)"
                    else:
                        continue
                    if not self.is_waived("ASYNC_BLOCKING_IO", f):
                        violations.append(StaticCheckViolation("BLOCKING_IO_IN_ASYNC_FUNCTION", f, inner.lineno, message))
        return violations

    # Check 6: Secret & Credential Leak Scanner
    def check_secrets(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        for f in changed_files:
            file_path = self.repo_root / f
            if not file_path.exists() or file_path.is_dir():
                continue

            # Skip common test fixtures and binaries
            if any(part in {".git", ".venv", "__pycache__"} for part in file_path.parts):
                continue
            if file_path.suffix.lower() not in {".py", ".md", ".yml", ".yaml", ".toml", ".json", ".txt", ".env"}:
                continue

            try:
                text = file_path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            for line_no, line in enumerate(text.splitlines(), start=1):
                if "guard-pattern" in line or "# noqa" in line:
                    continue
                for name, pattern in SECRET_PATTERNS:
                    if pattern.search(line):
                        if not self.is_waived("CREDENTIAL_LEAK", f):
                            violations.append(
                                StaticCheckViolation(
                                    "CREDENTIAL_LEAK_DETECTED",
                                    f,
                                    line_no,
                                    f"Detected potential secret matching rule '{name}'",
                                )
                            )

        return violations

    # ── Check 7: Orphaned Symbol & Test-Only Seams Guard ──────────────────
    def check_orphaned_symbols_and_seams(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        prod_files = [
            f for f in changed_files
            if any(f.startswith(p) for p in PRODUCTION_PREFIXES) and f.endswith(".py")
        ]

        for f in prod_files:
            file_path = self.repo_root / f
            if not file_path.exists():
                continue

            try:
                tree = ast.parse(file_path.read_text(encoding="utf-8", errors="ignore"), filename=f)
            except SyntaxError:
                continue

            for node in ast.walk(tree):
                # Test-only seam guard: function or argument named test_only or _for_test
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if "test_only" in node.name.lower() or "_for_test" in node.name.lower():
                        if not self.is_waived("TEST_ONLY_SEAM", f):
                            violations.append(
                                StaticCheckViolation(
                                    "TEST_ONLY_SEAM_DETECTED",
                                    f,
                                    node.lineno,
                                    f"Test-only method '{node.name}' introduced into production code",
                                )
                            )
                    # Check arguments for test_only seams
                    for arg in node.args.args:
                        if arg.arg in ("test_mode", "is_test", "mock_mode", "for_testing"):
                            if not self.is_waived("TEST_ONLY_SEAM", f):
                                violations.append(
                                    StaticCheckViolation(
                                        "TEST_ONLY_SEAM_DETECTED",
                                        f,
                                        node.lineno,
                                        f"Test-only parameter '{arg.arg}' added to production method '{node.name}'",
                                    )
                                )

        return violations

    # ── Check 8: Policy & Skill Hygiene + Registry Mirror Parity ─────────
    def check_policy_and_skill_hygiene(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations: List[StaticCheckViolation] = []
        norm_files = [f.replace("\\", "/").removeprefix("./") for f in changed_files]

        # 8A. AgentPolicyService SSOT Parity
        policy_targets = {
            "AGENTS.md",
            "CLAUDE.md",
            ".cursorrules",
            ".clinerules",
            "harness/config/agent_governance_policy.yaml",
        }
        touched_policy = [f for f in norm_files if f in policy_targets]
        if touched_policy:
            ap_service_file = (
                self.repo_root
                / "harness"
                / "src"
                / "nautilus_harness_runtime"
                / "application"
                / "agent_policy_service.py"
            )
            if ap_service_file.is_file():
                try:
                    sys_path_added = str(ap_service_file.parent)
                    if sys_path_added not in sys.path:
                        sys.path.insert(0, sys_path_added)
                    from agent_policy_service import AgentPolicyService  # type: ignore

                    ok, errs = AgentPolicyService(self.repo_root).verify()
                    if not ok:
                        for err in errs:
                            target_f = touched_policy[0]
                            for pf in policy_targets:
                                if pf in str(err):
                                    target_f = pf
                                    break
                            if not self.is_waived("AGENT_POLICY_SSOT_DRIFT", target_f):
                                violations.append(
                                    StaticCheckViolation("AGENT_POLICY_SSOT_DRIFT", target_f, 1, str(err))
                                )
                except Exception as exc:
                    violations.append(
                        StaticCheckViolation(
                            "AGENT_POLICY_SSOT_DRIFT",
                            touched_policy[0],
                            1,
                            f"AgentPolicyService verification failed: {exc}",
                        )
                    )
            else:
                # Standalone check when AgentPolicyService module is not present in minimal workspace
                agents_p = self.repo_root / "AGENTS.md"
                if "AGENTS.md" in touched_policy and agents_p.is_file():
                    agents_txt = agents_p.read_text(encoding="utf-8", errors="ignore")
                    if (
                        "<!-- BEGIN GENERATED HARNESS POLICY -->" not in agents_txt
                        or "<!-- END GENERATED HARNESS POLICY -->" not in agents_txt
                        or "harness-cli <command>" not in agents_txt
                    ):
                        if not self.is_waived("AGENT_POLICY_SSOT_DRIFT", "AGENTS.md"):
                            violations.append(
                                StaticCheckViolation(
                                    "AGENT_POLICY_SSOT_DRIFT",
                                    "AGENTS.md",
                                    1,
                                    "AGENTS.md is missing canonical GENERATED HARNESS POLICY block",
                                )
                            )
                claude_p = self.repo_root / "CLAUDE.md"
                if "CLAUDE.md" in touched_policy and claude_p.is_file():
                    claude_txt = claude_p.read_text(encoding="utf-8", errors="ignore")
                    if "AGENTS.md" not in claude_txt:
                        if not self.is_waived("AGENT_POLICY_SSOT_DRIFT", "CLAUDE.md"):
                            violations.append(
                                StaticCheckViolation(
                                    "AGENT_POLICY_SSOT_DRIFT",
                                    "CLAUDE.md",
                                    1,
                                    "CLAUDE.md is missing canonical reference to AGENTS.md",
                                )
                            )

        # 8B. Skill Frontmatter, Forbidden Commands & Shadow Mirror Parity
        checked_mirror_rel: Set[str] = set()
        for f in norm_files:
            if not (f.startswith(".agents/skills/") or f.startswith(".claude/skills/")):
                continue
            full_p = self.repo_root / f
            if full_p.is_file() and f.endswith("/SKILL.md"):
                txt = full_p.read_text(encoding="utf-8", errors="ignore")
                m_fm = re.match(r"^---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|$)", txt, re.S)
                if not m_fm or "name:" not in m_fm.group(1) or "description:" not in m_fm.group(1):
                    if not self.is_waived("SKILL_FRONTMATTER_INVALID", f):
                        violations.append(
                            StaticCheckViolation(
                                "SKILL_FRONTMATTER_INVALID",
                                f,
                                1,
                                f"Skill file '{f}' is missing valid YAML frontmatter with 'name' and 'description'",
                            )
                        )
                for line_no, line in enumerate(txt.splitlines(), start=1):
                    low = line.lower()
                    if any(w in low for w in ("prohibited", "forbidden", "never", "retired", "không", "cấm", "do not")):
                        continue
                    if re.search(r"\bdocker(?:\s+compose[^\n]*)?\s+restart\b", low) or re.search(
                        r"\bpython\s+tools/harness/harness_flow\.py\b", low
                    ):
                        if not self.is_waived("SKILL_FORBIDDEN_COMMAND_DETECTED", f):
                            violations.append(
                                StaticCheckViolation(
                                    "SKILL_FORBIDDEN_COMMAND_DETECTED",
                                    f,
                                    line_no,
                                    f"Skill file '{f}' contains prohibited command in operational instructions",
                                )
                            )

            rel_sub = (
                f[len(".agents/skills/") :]
                if f.startswith(".agents/skills/")
                else f[len(".claude/skills/") :]
            )
            if rel_sub not in checked_mirror_rel:
                checked_mirror_rel.add(rel_sub)
                agent_side = self.repo_root / ".agents" / "skills" / rel_sub
                claude_side = self.repo_root / ".claude" / "skills" / rel_sub
                if agent_side.is_file() and claude_side.is_file():
                    h1 = hashlib.sha256(agent_side.read_bytes()).hexdigest()
                    h2 = hashlib.sha256(claude_side.read_bytes()).hexdigest()
                    if h1 != h2 and not self.is_waived("SKILL_SHADOW_MIRROR_DRIFT", f):
                        violations.append(
                            StaticCheckViolation(
                                "SKILL_SHADOW_MIRROR_DRIFT",
                                f,
                                1,
                                f"SHA-256 drift between .agents/skills/{rel_sub} and .claude/skills/{rel_sub}",
                            )
                        )

        # 8C. Canonical Registry SSOT Mirror Parity (GAP-12)
        for reg_name in ("runtime_registry.yaml", "work_registry.yaml"):
            src_rel = f"harness/config/{reg_name}"
            mir_rel = f"docs/governance/{reg_name}"
            if src_rel in norm_files or mir_rel in norm_files:
                src_p = self.repo_root / src_rel
                mir_p = self.repo_root / mir_rel
                if src_p.is_file() and mir_p.is_file():
                    if hashlib.sha256(src_p.read_bytes()).hexdigest() != hashlib.sha256(mir_p.read_bytes()).hexdigest():
                        if not self.is_waived("REGISTRY_SSOT_MIRROR_DRIFT_BLOCKED", src_rel):
                            violations.append(
                                StaticCheckViolation(
                                    "REGISTRY_SSOT_MIRROR_DRIFT_BLOCKED",
                                    src_rel,
                                    1,
                                    f"SHA-256 mirror drift between '{src_rel}' and '{mir_rel}'",
                                )
                            )

        return violations

    # ── Check 9: Scoped AST Anti-Hardcoding Guard (GAP-08) ───────────────
    def check_hardcoded_task_phase_ids(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations: List[StaticCheckViolation] = []
        scoped_prefixes = ("src/", "runtime/", "harness/src/", "scripts/", "tools/")
        for raw_f in changed_files:
            f = raw_f.replace("\\", "/").removeprefix("./")
            if not f.endswith(".py") or not any(f.startswith(p) for p in scoped_prefixes):
                continue
            if (
                f.startswith("tests/")
                or f.startswith("harness/tests/")
                or "/tests/" in f
                or f.endswith("/conftest.py")
                or f == "conftest.py"
            ):
                continue
            if self.is_waived("HARDCODED_TASK_PHASE_ID_PROHIBITED", f):
                continue

            file_path = self.repo_root / f
            if not file_path.is_file():
                continue
            try:
                source_text = file_path.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(source_text, filename=f)
            except SyntaxError:
                continue

            lines = source_text.splitlines()

            def _inspect_folded_strings_in_subtree(sub_node: ast.AST, context_label: str) -> None:
                # Visit expression nodes, folding maximal static string expressions first
                stack = [sub_node]
                visited_ids: Set[int] = set()
                while stack:
                    curr = stack.pop()
                    if id(curr) in visited_ids:
                        continue
                    visited_ids.add(id(curr))
                    folded = _fold_static_string(curr)
                    if folded is not None:
                        lineno = getattr(curr, "lineno", 1)
                        line_txt = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
                        if "guard-pattern" in line_txt:
                            continue
                        for rule_name, rx in (
                            ("TASK_ID", TASK_ID_LITERAL_RE),
                            ("PHASE_ID", PHASE_ID_LITERAL_RE),
                            ("RELEASE_ID", RELEASE_ID_LITERAL_RE),
                        ):
                            m = rx.search(folded)
                            if m:
                                violations.append(
                                    StaticCheckViolation(
                                        "HARDCODED_TASK_PHASE_ID_PROHIBITED",
                                        f,
                                        lineno,
                                        f"Hardcoded {rule_name} literal '{m.group(0)}' in {context_label}",
                                    )
                                )
                                break
                        continue
                    for child in ast.iter_child_nodes(curr):
                        stack.append(child)

            for node in ast.walk(tree):
                # Context 1: Control-flow branch conditions
                if isinstance(node, (ast.If, ast.While, ast.IfExp)):
                    _inspect_folded_strings_in_subtree(node.test, "AST_BRANCH_CONDITION")
                elif hasattr(ast, "match_case") and isinstance(node, ast.match_case) and node.guard is not None:
                    _inspect_folded_strings_in_subtree(node.guard, "AST_BRANCH_CONDITION")
                # Context 2: Filesystem path construction
                elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                    _inspect_folded_strings_in_subtree(node.left, "AST_PATH_CONSTRUCTION")
                    _inspect_folded_strings_in_subtree(node.right, "AST_PATH_CONSTRUCTION")
                elif isinstance(node, ast.Call):
                    func_str = ast.unparse(node.func) if hasattr(ast, "unparse") else ""
                    is_path_call = (
                        func_str in ("Path", "PurePath", "PurePosixPath", "PureWindowsPath", "os.path.join", "pathlib.Path")
                        or func_str.endswith(".joinpath")
                    )
                    if is_path_call:
                        for arg in node.args:
                            _inspect_folded_strings_in_subtree(arg, "AST_PATH_CONSTRUCTION")
                        for kw in node.keywords:
                            _inspect_folded_strings_in_subtree(kw.value, "AST_PATH_CONSTRUCTION")

        return violations

    # ── Check 10: Deliverable & Checklist Content Attestation (GAP-09/10) ─
    def check_deliverable_completeness_and_non_empty_content(
        self, changed_files: List[str]
    ) -> List[StaticCheckViolation]:
        violations: List[StaticCheckViolation] = []
        norm_files = [f.replace("\\", "/").removeprefix("./") for f in changed_files]
        norm_set = set(norm_files)

        for f in norm_files:
            file_path = self.repo_root / f
            if not file_path.is_file():
                continue
            fname = file_path.name

            # Rule 10A: Zero Empty or Whitespace-Only Changed Files
            raw_bytes = file_path.read_bytes()
            text = raw_bytes.decode("utf-8", errors="ignore")
            if fname not in EMPTY_FILE_ALLOWLIST:
                if len(raw_bytes) == 0 or len(text.strip()) == 0:
                    if not self.is_waived("EMPTY_FILE_DELIVERABLE_PROHIBITED", f):
                        violations.append(
                            StaticCheckViolation(
                                "EMPTY_FILE_DELIVERABLE_PROHIBITED",
                                f,
                                1,
                                f"Deliverable file '{f}' is empty or whitespace-only",
                            )
                        )
                    continue

            # Rule 10B: Zero Hollow Python / Test / Markdown Stubs
            if f.endswith(".py") and fname not in EMPTY_FILE_ALLOWLIST:
                try:
                    tree = ast.parse(text, filename=f)
                except SyntaxError:
                    tree = None
                if tree is not None:
                    def _is_hollow_stmt(stmt: ast.stmt) -> bool:
                        if isinstance(stmt, ast.Pass):
                            return True
                        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                            if isinstance(stmt.value.value, str) or stmt.value.value is Ellipsis:
                                return True
                        if isinstance(stmt, ast.Raise) and stmt.exc is not None:
                            exc_u = ast.unparse(stmt.exc) if hasattr(ast, "unparse") else ""
                            if exc_u == "NotImplementedError" or exc_u.startswith("NotImplementedError("):
                                return True
                        return False

                    if not tree.body or all(_is_hollow_stmt(s) for s in tree.body):
                        if not self.is_waived("HOLLOW_STUB_DELIVERABLE_PROHIBITED", f):
                            violations.append(
                                StaticCheckViolation(
                                    "HOLLOW_STUB_DELIVERABLE_PROHIBITED",
                                    f,
                                    1,
                                    f"Python module '{f}' contains only hollow stub statements",
                                )
                            )
                    elif any(f.startswith(p) for p in ("src/", "runtime/", "harness/src/", "scripts/")):
                        for node in ast.walk(tree):
                            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                                if node.body and all(_is_hollow_stmt(s) for s in node.body):
                                    if not self.is_waived("HOLLOW_STUB_DELIVERABLE_PROHIBITED", f):
                                        violations.append(
                                            StaticCheckViolation(
                                                "HOLLOW_STUB_DELIVERABLE_PROHIBITED",
                                                f,
                                                node.lineno,
                                                f"Function '{node.name}' in '{f}' has a hollow stub body",
                                            )
                                        )

                    if fname.startswith("test_"):
                        test_funcs = [
                            n
                            for n in ast.walk(tree)
                            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")
                        ]
                        has_real_assert = False
                        for tf in test_funcs:
                            for sub in ast.walk(tf):
                                if isinstance(sub, ast.Assert):
                                    has_real_assert = True
                                    break
                                if isinstance(sub, ast.Call):
                                    u = ast.unparse(sub.func) if hasattr(ast, "unparse") else ""
                                    if "raises" in u or "assert" in u or "warns" in u or "fail" in u:
                                        has_real_assert = True
                                        break
                        if not test_funcs or not has_real_assert:
                            if not self.is_waived("HOLLOW_STUB_DELIVERABLE_PROHIBITED", f):
                                violations.append(
                                    StaticCheckViolation(
                                        "HOLLOW_STUB_DELIVERABLE_PROHIBITED",
                                        f,
                                        1,
                                        f"Test module '{f}' defines no test functions with real assertions",
                                    )
                                )

            elif f.endswith(".md"):
                stripped_md = text.strip()
                has_heading = bool(re.search(r"^#{1,6}\s+\S+", text, re.M))
                # Strip fenced code blocks and inline backticks before checking raw template placeholders
                prose_only = re.sub(r"```.*?```", "", text, flags=re.S)
                prose_only = re.sub(r"`[^`\n]+`", "", prose_only)
                has_placeholder = any(ph in prose_only for ph in ("[INSERT HERE]", "TBD:", "TODO_REQUIRED:"))
                if len(stripped_md) < 50 or not has_heading or has_placeholder:
                    if not self.is_waived("HOLLOW_STUB_DELIVERABLE_PROHIBITED", f):
                        violations.append(
                            StaticCheckViolation(
                                "HOLLOW_STUB_DELIVERABLE_PROHIBITED",
                                f,
                                1,
                                f"Markdown deliverable '{f}' is too short (<50 chars), lacks headings, or has unresolved placeholders",
                            )
                        )

                # Rule 10C: Markdown Checklist Citation & Evidence Path Verification
                for line_no, line in enumerate(text.splitlines(), start=1):
                    if not re.match(r"^\s*-\s*\[[xX]\]\s+", line):
                        continue
                    for token in re.findall(r"`([^`\n]+)`", line):
                        cand = token.strip()
                        if (
                            " " in cand
                            or "*" in cand
                            or "<" in cand
                            or ">" in cand
                            or "{" in cand
                            or "}" in cand
                            or ":" in cand
                            or "/" not in cand
                        ):
                            continue
                        if not re.search(r"\.(?:py|ps1|md|yaml|yml|json|sql|toml|sh|cmd)$", cand, re.I):
                            continue
                        try:
                            norm_cited = _normalize_repo_path(cand)
                        except ValueError:
                            violations.append(
                                StaticCheckViolation(
                                    "UNVERIFIED_CHECKLIST_CLAIM",
                                    f,
                                    line_no,
                                    f"Checked checklist item cites invalid/traversal path '{cand}'",
                                )
                            )
                            continue
                        cited_p = self.repo_root / norm_cited
                        if not cited_p.is_file():
                            violations.append(
                                StaticCheckViolation(
                                    "UNVERIFIED_CHECKLIST_CLAIM",
                                    f,
                                    line_no,
                                    f"Checked checklist item cites missing file '{norm_cited}'",
                                )
                            )
                        else:
                            cited_non_ws = len(
                                re.sub(r"\s+", "", cited_p.read_text(encoding="utf-8", errors="ignore")).encode("utf-8")
                            )
                            if cited_non_ws == 0 and cited_p.name not in EMPTY_FILE_ALLOWLIST:
                                violations.append(
                                    StaticCheckViolation(
                                        "UNVERIFIED_CHECKLIST_CLAIM",
                                        f,
                                        line_no,
                                        f"Checked checklist item cites empty file '{norm_cited}'",
                                    )
                                )

        # Rule 10D: Task Contract required_deliverables Lower-Bound Enforcement
        if self.task_contract and isinstance(self.task_contract.get("required_deliverables"), list):
            for entry in self.task_contract["required_deliverables"]:
                item = entry if isinstance(entry, dict) else {"path": str(entry), "must_be_modified": True}
                rel_p = str(item.get("path", "")).replace("\\", "/").removeprefix("./")
                if not rel_p:
                    continue
                target_p = self.repo_root / rel_p
                if not target_p.is_file():
                    violations.append(
                        StaticCheckViolation(
                            "REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE",
                            rel_p,
                            1,
                            f"Required deliverable '{rel_p}' does not exist on disk",
                        )
                    )
                    continue
                if item.get("must_be_modified", True) and norm_set and rel_p not in norm_set:
                    violations.append(
                        StaticCheckViolation(
                            "REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE",
                            rel_p,
                            1,
                            f"Required deliverable '{rel_p}' was not modified in candidate write-set",
                        )
                    )
                raw_b = target_p.read_bytes()
                txt = raw_b.decode("utf-8", errors="ignore")
                utf8_non_ws = len(re.sub(r"\s+", "", txt).encode("utf-8"))
                min_bytes = int(item.get("min_non_whitespace_bytes", 32 if target_p.name not in EMPTY_FILE_ALLOWLIST else 0))
                if utf8_non_ws < min_bytes:
                    violations.append(
                        StaticCheckViolation(
                            "REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE",
                            rel_p,
                            1,
                            f"Required deliverable '{rel_p}' has {utf8_non_ws} UTF-8 non-whitespace bytes (< min_non_whitespace_bytes {min_bytes})",
                        )
                    )
                for req_sub in item.get("required_substrings", []):
                    if req_sub not in txt:
                        violations.append(
                            StaticCheckViolation(
                                "REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE",
                                rel_p,
                                1,
                                f"Required deliverable '{rel_p}' is missing required substring '{req_sub}'",
                            )
                        )
                for req_head in item.get("required_headings", []):
                    if req_head not in txt:
                        violations.append(
                            StaticCheckViolation(
                                "REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE",
                                rel_p,
                                1,
                                f"Required deliverable '{rel_p}' is missing required heading '{req_head}'",
                            )
                        )
                for forb_sub in item.get("forbidden_substrings", []):
                    if forb_sub in txt:
                        violations.append(
                            StaticCheckViolation(
                                "REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE",
                                rel_p,
                                1,
                                f"Required deliverable '{rel_p}' contains forbidden substring '{forb_sub}'",
                            )
                        )
                if item.get("required_ast_symbols") or int(item.get("min_test_functions", 0)) > 0:
                    try:
                        parsed = ast.parse(txt, filename=rel_p)
                        defined_syms: Set[str] = set()
                        test_fn_count = 0
                        for n in ast.walk(parsed):
                            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                                defined_syms.add(n.name)
                                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_"):
                                    test_fn_count += 1
                            elif isinstance(n, ast.Assign):
                                for t in n.targets:
                                    if isinstance(t, ast.Name):
                                        defined_syms.add(t.id)
                        for req_sym in item.get("required_ast_symbols", []):
                            if req_sym not in defined_syms:
                                violations.append(
                                    StaticCheckViolation(
                                        "REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE",
                                        rel_p,
                                        1,
                                        f"Required deliverable '{rel_p}' is missing required AST symbol '{req_sym}'",
                                    )
                                )
                        min_tf = int(item.get("min_test_functions", 0))
                        if min_tf > 0 and test_fn_count < min_tf:
                            violations.append(
                                StaticCheckViolation(
                                    "REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE",
                                    rel_p,
                                    1,
                                    f"Required deliverable '{rel_p}' has {test_fn_count} test functions (< {min_tf})",
                                )
                            )
                    except SyntaxError as exc:
                        violations.append(
                            StaticCheckViolation(
                                "REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE",
                                rel_p,
                                1,
                                f"SyntaxError parsing '{rel_p}': {exc}",
                            )
                        )
                if "mirror_sha256_of" in item:
                    mir_p = self.repo_root / str(item["mirror_sha256_of"])
                    if not mir_p.is_file() or hashlib.sha256(raw_b).hexdigest() != hashlib.sha256(mir_p.read_bytes()).hexdigest():
                        violations.append(
                            StaticCheckViolation(
                                "REQUIRED_DELIVERABLE_MISSING_OR_INCOMPLETE",
                                rel_p,
                                1,
                                f"Required deliverable '{rel_p}' SHA-256 does not match mirror '{item['mirror_sha256_of']}'",
                            )
                        )

        return violations

    # ── Check 11: Legacy Cruft & Duplicate Flows Guard (GAP-12) ──────────
    def check_legacy_cruft_and_duplicate_flows(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations: List[StaticCheckViolation] = []
        retired_wrappers = {
            "tools/harness/harness_flow.py",
            "tools/harness/agent_assistant.py",
            "tools/harness/import_story.py",
        }
        for raw_f in changed_files:
            f = raw_f.replace("\\", "/").removeprefix("./")
            full_p = self.repo_root / f
            if not full_p.is_file():
                # Deleted files are permitted when decommissioned
                continue

            if re.search(r"\.(?:bak(?:[_.-].*)?|old(?:[_.-].*)?|orig|zip)$", f, re.I):
                if not self.is_waived("BACKUP_OR_ARCHIVE_CRUFT_PROHIBITED", f):
                    violations.append(
                        StaticCheckViolation(
                            "BACKUP_OR_ARCHIVE_CRUFT_PROHIBITED",
                            f,
                            1,
                            f"Backup or archive artifact '{f}' is prohibited in tracked paths",
                        )
                    )

            if f in retired_wrappers:
                txt = full_p.read_text(encoding="utf-8", errors="ignore")
                line_count = len(txt.splitlines())
                has_tombstone = "RETIRED_" in txt and ("sys.exit(1)" in txt or "sys.exit(26)" in txt)
                if line_count > 35 or not has_tombstone:
                    if not self.is_waived("LIVE_RETIRED_WRAPPER_PROHIBITED", f):
                        violations.append(
                            StaticCheckViolation(
                                "LIVE_RETIRED_WRAPPER_PROHIBITED",
                                f,
                                1,
                                f"Retired wrapper '{f}' must remain a fail-closed tombstone (<=35 lines with RETIRED_* and sys.exit)",
                            )
                        )

            if re.match(r"^harness/scripts/.*_nhr_.*\.py$", f, re.I):
                txt = full_p.read_text(encoding="utf-8", errors="ignore")
                line_count = len(txt.splitlines())
                is_tombstone = line_count <= 15 and "VERSION_SPECIFIC_RELEASE_BUILDER_FORBIDDEN" in txt and "sys.exit(26)" in txt
                if not is_tombstone and not self.is_waived("VERSION_SPECIFIC_SCRIPT_PROHIBITED", f):
                    violations.append(
                        StaticCheckViolation(
                            "VERSION_SPECIFIC_SCRIPT_PROHIBITED",
                            f,
                            1,
                            f"Version-specific release script '{f}' is prohibited; use generic release tooling",
                        )
                    )

        return violations

    # ── Check 18: Task Contract Governance Boundary (INV-09) ─────────────
    def check_task_contract_governance_boundary(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        contract_files = [
            f for f in changed_files
            if f.endswith("task_contract.json") or f.endswith("_TASK_CONTRACT.json")
        ]
        for f in contract_files:
            file_path = self.repo_root / f
            if not file_path.exists():
                continue
            try:
                data = json.loads(file_path.read_text(encoding="utf-8", errors="ignore"))
                allowed = data.get("allowed_paths", [])
                for p in allowed:
                    clean_p = str(p).replace("\\", "/").lower()
                    if clean_p.startswith("docs/governance") or clean_p == "docs/governance/**":
                        violations.append(
                            StaticCheckViolation(
                                "TASK_CONTRACT_METADATA_BOUNDARY_VIOLATION",
                                f,
                                1,
                                f"task_contract.json.allowed_paths must strictly exclude '{p}' (INV-09). Use 'governance_mutation_authorized: true' instead.",
                            )
                        )
            except Exception:
                continue
        return violations

    # ── Check 19: Zero Broad Exception Fallback (INV-05 / DO-178C §6.3.2) ──
    def check_zero_broad_exception_fallback(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        prod_files = [
            f for f in changed_files
            if any(f.startswith(p) for p in PRODUCTION_PREFIXES) and f.endswith(".py")
        ]
        for f in prod_files:
            file_path = self.repo_root / f
            if not file_path.exists():
                continue
            try:
                tree = ast.parse(file_path.read_text(encoding="utf-8", errors="ignore"), filename=f)
            except SyntaxError:
                continue

            for node in ast.walk(tree):
                if isinstance(node, ast.Try):
                    for handler in node.handlers:
                        if not handler.type:
                            continue
                        exc_name = ast.unparse(handler.type) if hasattr(ast, "unparse") else getattr(handler.type, "id", "")
                        if exc_name in ("Exception", "BaseException"):
                            has_raise = any(isinstance(stmt, ast.Raise) for stmt in ast.walk(handler))
                            if not has_raise and not self.is_waived("BROAD_EXCEPTION_FALLBACK_SWALLOWED", f):
                                violations.append(
                                    StaticCheckViolation(
                                        "BROAD_EXCEPTION_FALLBACK_SWALLOWED",
                                        f,
                                        handler.lineno,
                                        f"Catching '{exc_name}' without re-raise violates INV-05 (DO-178C §6.3.2 / MISRA C++ 15.3.1). Narrow exception types.",
                                    )
                                )
        return violations

    # ── Check 20: Aerospace Container & Network Hardening (ARINC 653, NIST SP 800-190, NIST SP 800-125B) ──
    def check_aerospace_container_and_network_hardening(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        compose_files = [
            f for f in changed_files
            if re.match(r"^docker-compose.*\.ya?ml$", Path(f).name, re.I)
        ]
        if not compose_files:
            return violations

        import yaml
        for f in compose_files:
            file_path = self.repo_root / f
            if not file_path.exists():
                continue
            try:
                data = yaml.safe_load(file_path.read_text(encoding="utf-8", errors="ignore"))
                if not isinstance(data, dict):
                    continue
            except Exception as e:
                violations.append(
                    StaticCheckViolation(
                        "DOCKER_COMPOSE_PARSE_ERROR",
                        f,
                        1,
                        f"Failed to parse compose YAML: {e}",
                    )
                )
                continue

            services = data.get("services", {})
            if not isinstance(services, dict):
                continue

            # Invariant 1: ARINC 653 Resource Quotas (CHK-C03) & NIST SP 800-190 Security Options (CHK-C01/02)
            for sname, scfg in services.items():
                if not isinstance(scfg, dict):
                    continue
                # 1. Resource limits
                deploy = scfg.get("deploy", {})
                resources = deploy.get("resources", {}) if isinstance(deploy, dict) else {}
                limits = resources.get("limits", {}) if isinstance(resources, dict) else {}
                if not limits.get("memory"):
                    violations.append(
                        StaticCheckViolation(
                            "CONTAINER_RESOURCE_LIMIT_MISSING",
                            f,
                            1,
                            f"Service '{sname}' is missing ARINC 653 memory limit ('deploy.resources.limits.memory')",
                        )
                    )
                if not limits.get("cpus"):
                    violations.append(
                        StaticCheckViolation(
                            "CONTAINER_RESOURCE_LIMIT_MISSING",
                            f,
                            1,
                            f"Service '{sname}' is missing ARINC 653 CPU limit ('deploy.resources.limits.cpus')",
                        )
                    )

                # 2. Security options
                sec_opts = scfg.get("security_opt", [])
                if not isinstance(sec_opts, list) or "no-new-privileges:true" not in sec_opts:
                    violations.append(
                        StaticCheckViolation(
                            "CONTAINER_SECURITY_OPT_MISSING",
                            f,
                            1,
                            f"Service '{sname}' is missing NIST SP 800-190 'security_opt: [no-new-privileges:true]'",
                        )
                    )

            # Invariant 2: NIST SP 800-125B & ARINC 664 Network Micro-segmentation (CHK-N02)
            networks = data.get("networks", {})
            if not isinstance(networks, dict) or len(networks) < 2:
                violations.append(
                    StaticCheckViolation(
                        "NETWORK_MICROSEGMENTATION_MISSING",
                        f,
                        1,
                        "Monolithic network detected; at least 2 micro-segmented networks required (NIST SP 800-125B)",
                    )
                )

        return violations

    # ── Check 21: Aerospace Database & Migration Hardening (NASA-STD-8739.8B, SEC Rule 17a-4, IEC 62443-4-2) ──
    def check_aerospace_database_and_migration_hardening(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        migration_files = [
            f for f in changed_files
            if f.replace("\\", "/").startswith("sql/migrations/") and f.endswith(".sql")
        ]

        # Check 21A: Unauthorized protected DB bypass in test files (UNAUTHORIZED_PROTECTED_DB_BYPASS_IN_TEST)
        test_py_files = [
            f for f in changed_files
            if f.replace("\\", "/").startswith("tests/")
            and f.endswith(".py")
            and f.replace("\\", "/") != "tests/conftest.py"
        ]
        for tf in test_py_files:
            tf_path = self.repo_root / tf.replace("\\", "/")
            if not tf_path.is_file() or self.is_waived("UNAUTHORIZED_PROTECTED_DB_BYPASS_IN_TEST", tf):
                continue
            try:
                tf_tree = ast.parse(tf_path.read_text(encoding="utf-8", errors="ignore"), filename=tf)
            except SyntaxError:
                continue
            for node in ast.walk(tf_tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and node.value.value is True:
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Attribute) and tgt.attr == "allow_protected_readonly":
                            violations.append(
                                StaticCheckViolation(
                                    "UNAUTHORIZED_PROTECTED_DB_BYPASS_IN_TEST",
                                    tf,
                                    node.lineno,
                                    "Unauthorized assignment 'allow_protected_readonly = True' in test file; tests must run against isolated *_test databases",
                                )
                            )

        if not migration_files:
            return violations

        # Check 21B: Undeclared database migration mode in task_contract.json (UNDECLARED_DB_MIGRATION_MODE)
        contract_data = self.task_contract
        if contract_data is None:
            for cf in changed_files:
                cf_norm = cf.replace("\\", "/").removeprefix("./")
                if cf_norm.startswith("phase_packages/") and cf_norm.endswith("/task_contract.json"):
                    cand_p = self.repo_root / cf_norm
                    if cand_p.is_file():
                        contract_data = self._load_task_contract(cand_p)
                        break
        if isinstance(contract_data, dict):
            db_mode = str((contract_data.get("database_change") or {}).get("mode", "NONE")).strip().upper()
            if db_mode in ("", "NONE") and not self.is_waived("UNDECLARED_DB_MIGRATION_MODE", migration_files[0]):
                violations.append(
                    StaticCheckViolation(
                        "UNDECLARED_DB_MIGRATION_MODE",
                        migration_files[0],
                        1,
                        f"SQL migration '{migration_files[0]}' modified while task_contract.json database_change.mode is '{db_mode or 'NONE'}' (must be MIGRATION or SCHEMA_UPDATE)",
                    )
                )

        for f in migration_files:
            f_norm = f.replace("\\", "/")
            file_path = self.repo_root / f_norm
            if not file_path.exists():
                continue

            # 1. IEC 62443-4-2 Up/Down Symmetry check
            if not f_norm.endswith("_rollback.sql") and not Path(f_norm).name.startswith("rollback_"):
                # Must have a corresponding rollback file
                stem = f_norm[:-4]  # strip .sql
                rollback_candidate_1 = Path(f"{stem}_rollback.sql")
                rollback_candidate_2 = file_path.parent / f"rollback_{file_path.name}"
                if not (self.repo_root / rollback_candidate_1).exists() and not rollback_candidate_2.exists():
                    violations.append(
                        StaticCheckViolation(
                            "ASYMMETRIC_DB_MIGRATION_MISSING_ROLLBACK",
                            f,
                            1,
                            f"Migration '{f_norm}' lacks symmetric rollback script ({stem}_rollback.sql) per IEC 62443-4-2",
                        )
                    )

            # 2. Dangerous DDL Scan: Unfenced DROP TABLE or TRUNCATE
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore").upper()
                if "TRUNCATE" in content and "REVOKE TRUNCATE" not in content:
                    violations.append(
                        StaticCheckViolation(
                            "UNFENCED_TRUNCATE_IN_MIGRATION",
                            f,
                            1,
                            "Direct TRUNCATE statement in migration violates WORM audit trail invariant (SEC Rule 17a-4)",
                        )
                    )
            except Exception as e:
                violations.append(
                    StaticCheckViolation(
                        "MIGRATION_READ_ERROR",
                        f,
                        1,
                        f"Failed to read migration SQL: {e}",
                    )
                )

        return violations

    # ── Check 24: Anti-Vacuous DB Mock Guard (Standard 155 / DO-178C §6.4.4.2) ──
    def check_anti_vacuous_db_mock(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        contract_data = self.task_contract
        if contract_data is None:
            for cf in changed_files:
                cf_norm = cf.replace("\\", "/").removeprefix("./")
                if cf_norm.startswith("phase_packages/") and cf_norm.endswith("/task_contract.json"):
                    cand_p = self.repo_root / cf_norm
                    if cand_p.is_file():
                        contract_data = self._load_task_contract(cand_p)
                        break

        # Determine if Module A (Database) is impacted
        cmi = (contract_data.get("cross_module_impact") or {}) if isinstance(contract_data, dict) else {}
        db_change = (contract_data.get("database_change") or {}) if isinstance(contract_data, dict) else {}
        db_mode = str(db_change.get("mode", "NONE")).strip().upper()

        module_a_impact = (
            bool(cmi.get("module_a_database", False))
            or db_mode not in ("", "NONE")
            or any(
                f.replace("\\", "/").startswith(("sql/migrations/", "src/analysis/", "src/shared/context_plane/"))
                for f in changed_files
            )
        )

        if not module_a_impact:
            return violations

        test_py_files = [
            f for f in changed_files
            if f.replace("\\", "/").startswith("tests/")
            and f.endswith(".py")
            and f.replace("\\", "/") != "tests/conftest.py"
        ]

        if not test_py_files:
            return violations

        # Scan test files for DB mock vs real DB usage
        db_mock_detected = False
        real_db_detected = False
        first_mock_file = None
        first_mock_line = 1

        for tf in test_py_files:
            tf_path = self.repo_root / tf.replace("\\", "/")
            if not tf_path.is_file() or self.is_waived("VACUOUS_DB_MOCK_ONLY", tf):
                continue

            try:
                content = tf_path.read_text(encoding="utf-8", errors="ignore")
                tf_tree = ast.parse(content, filename=tf)
            except SyntaxError:
                continue

            content_lower = content.lower()
            if any(k in content_lower for k in ["os_services_v2_test", "nautilus_trading_v2_test", "nautilus_ticks_test", "get_pg_conn", "test_db_session", "clean_db"]):
                real_db_detected = True

            for node in ast.walk(tf_tree):
                if isinstance(node, ast.Call):
                    func_name = ""
                    if isinstance(node.func, ast.Name):
                        func_name = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        func_name = node.func.attr
                    if "mock" in func_name.lower():
                        for arg in node.args:
                            if isinstance(arg, ast.Constant) and any(d in str(arg.value).lower() for d in ["psycopg2", "connect", "cursor", "db"]):
                                db_mock_detected = True
                                if not first_mock_file:
                                    first_mock_file = tf
                                    first_mock_line = node.lineno
                elif isinstance(node, ast.Assign):
                    for tgt in node.targets:
                        t_name = getattr(tgt, "id", "") or getattr(tgt, "attr", "")
                        if any(k in t_name.lower() for k in ["mock_conn", "mock_cursor", "mock_db"]):
                            db_mock_detected = True
                            if not first_mock_file:
                                first_mock_file = tf
                                first_mock_line = node.lineno

        if db_mock_detected and not real_db_detected:
            target_f = first_mock_file or test_py_files[0]
            violations.append(
                StaticCheckViolation(
                    "VACUOUS_DB_MOCK_ONLY",
                    target_f,
                    first_mock_line,
                    "Task impacts Module A (Database) but test suite relies 100% on MagicMock with zero real integration tests against *_test DB per Standard 155 anti-vacuous rule.",
                )
            )

        return violations

    # ── Check 22: Aerospace Boundary & Buffer Guard (ARINC 653, DO-178C §6.3.3, NIST SP 800-207) ──
    def check_aerospace_boundary_and_buffer_hardening(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        prod_py_files = [
            f for f in changed_files
            if any(f.replace("\\", "/").startswith(p) for p in PRODUCTION_PREFIXES)
            and f.endswith(".py")
            and not f.replace("\\", "/").startswith("tests/")
        ]
        if not prod_py_files:
            return violations

        for f in prod_py_files:
            file_path = self.repo_root / f.replace("\\", "/")
            if not file_path.exists():
                continue

            try:
                tree = ast.parse(file_path.read_text(encoding="utf-8", errors="ignore"), filename=f)
            except SyntaxError:
                continue

            for node in ast.walk(tree):
                # 1. ARINC 653: Unbounded asyncio.Queue prohibition
                if isinstance(node, ast.Call):
                    func_name = ""
                    if isinstance(node.func, ast.Attribute) and node.func.attr == "Queue":
                        if isinstance(node.func.value, ast.Name) and node.func.value.id == "asyncio":
                            func_name = "asyncio.Queue"
                    elif isinstance(node.func, ast.Name) and node.func.id == "Queue":
                        func_name = "Queue"

                    if func_name in ("asyncio.Queue", "Queue"):
                        has_positive_maxsize = False
                        # Check keyword arguments for maxsize
                        for kw in node.keywords:
                            if kw.arg == "maxsize":
                                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int) and kw.value.value > 0:
                                    has_positive_maxsize = True
                        # Check positional argument (maxsize is 1st arg)
                        if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int) and node.args[0].value > 0:
                            has_positive_maxsize = True

                        if not has_positive_maxsize and not self.is_waived("UNBOUNDED_QUEUE", f):
                            violations.append(
                                StaticCheckViolation(
                                    "ARINC653_UNBOUNDED_QUEUE_PROHIBITED",
                                    f,
                                    node.lineno,
                                    "Unbounded Queue() initialization detected; explicit positive maxsize is required (ARINC 653 Part 1 §3)",
                                )
                            )
        return violations

    # ── Check 23: Aerospace Architecture & FFI Guard (SAE ARP4754A, IEC 61508, NASA JPL Rules 1 & 2) ──
    def check_aerospace_architecture_and_ffi_hardening(self, changed_files: List[str]) -> List[StaticCheckViolation]:
        violations = []
        prod_py_files = [
            f for f in changed_files
            if any(f.replace("\\", "/").startswith(p) for p in PRODUCTION_PREFIXES)
            and f.endswith(".py")
            and not f.replace("\\", "/").startswith("tests/")
        ]
        if not prod_py_files:
            return violations

        for f in prod_py_files:
            file_path = self.repo_root / f.replace("\\", "/")
            if not file_path.exists():
                continue

            try:
                tree = ast.parse(file_path.read_text(encoding="utf-8", errors="ignore"), filename=f)
            except SyntaxError:
                continue

            for node in ast.walk(tree):
                # 1. NASA JPL Rule 1: Anti-recursion in safety-critical production code
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn_name = node.name
                    for child in ast.walk(node):
                        if isinstance(child, ast.Call):
                            called_name = ""
                            if isinstance(child.func, ast.Name):
                                called_name = child.func.id
                            elif isinstance(child.func, ast.Attribute) and child.func.attr == fn_name:
                                if isinstance(child.func.value, ast.Name) and child.func.value.id in ("self", "cls"):
                                    called_name = fn_name

                            if called_name == fn_name and not self.is_waived("RECURSION_PROHIBITED", f):
                                violations.append(
                                    StaticCheckViolation(
                                        "NASA_JPL_RULE1_RECURSION_PROHIBITED",
                                        f,
                                        child.lineno,
                                        f"Direct recursion detected in function '{fn_name}'; recursive control flows are prohibited (NASA JPL Rule 1 / SAE ARP4754A)",
                                    )
                                )

                # 2. NASA JPL Rule 2: Unbounded while loops prohibition
                if isinstance(node, ast.While):
                    is_const_true = False
                    if isinstance(node.test, ast.Constant) and node.test.value in (True, 1):
                        is_const_true = True
                    elif isinstance(node.test, ast.Name) and node.test.id == "True":
                        is_const_true = True

                    if is_const_true:
                        has_exit = any(
                            isinstance(inner, (ast.Break, ast.Return, ast.Raise))
                            for inner in ast.walk(node)
                        )
                        if not has_exit and not self.is_waived("UNBOUNDED_LOOP", f):
                            violations.append(
                                StaticCheckViolation(
                                    "NASA_JPL_RULE2_UNBOUNDED_LOOP_PROHIBITED",
                                    f,
                                    node.lineno,
                                    "Unbounded while loop without exit/termination condition detected (NASA JPL Rule 2 / INV-01)",
                                )
                            )
        return violations

    # ── Master Verification Runner ───────────────────────────────────────
    def run_all_checks(
        self,
        files: Optional[List[str]] = None,
        base_ref: str = "HEAD~1",
    ) -> Dict[str, Any]:
        changed_files = files if files is not None else self.get_changed_files(base_ref)

        # Never allow an unverified candidate task_contract.json in changed_files to self-authorize;
        # only bind if backed by an independent authority anchor (signed approval or sealed HEAD baseline).
        if self.task_contract is None:
            candidate_contracts = [
                f.replace("\\", "/").removeprefix("./")
                for f in changed_files
                if f.replace("\\", "/").removeprefix("./").startswith("phase_packages/")
                and f.replace("\\", "/").removeprefix("./").endswith("/task_contract.json")
                and (self.repo_root / f.replace("\\", "/").removeprefix("./")).is_file()
            ]
            if len(candidate_contracts) == 1:
                cand_rel = candidate_contracts[0]
                self.task_contract_path = (self.repo_root / cand_rel).resolve()
                self.task_contract = self._load_task_contract(self.task_contract_path)
                if not self._verify_independent_contract_authority(cand_rel):
                    self.task_contract_path = None
                    self.task_contract = None

        violations: List[StaticCheckViolation] = []
        violations.extend(self.check_policy_self_protection(changed_files))
        violations.extend(self.check_anti_assertion_degradation(changed_files, base_ref))
        violations.extend(self.check_test_suppression(changed_files))
        violations.extend(self.check_tautological_assertions(changed_files))
        violations.extend(self.check_exception_swallowing(changed_files))
        violations.extend(self.check_async_blocking_io(changed_files))
        violations.extend(self.check_secrets(changed_files))
        violations.extend(self.check_orphaned_symbols_and_seams(changed_files))
        violations.extend(self.check_policy_and_skill_hygiene(changed_files))
        violations.extend(self.check_hardcoded_task_phase_ids(changed_files))
        violations.extend(self.check_deliverable_completeness_and_non_empty_content(changed_files))
        violations.extend(self.check_legacy_cruft_and_duplicate_flows(changed_files))
        violations.extend(self.check_task_contract_governance_boundary(changed_files))
        violations.extend(self.check_zero_broad_exception_fallback(changed_files))
        violations.extend(self.check_aerospace_container_and_network_hardening(changed_files))
        violations.extend(self.check_aerospace_database_and_migration_hardening(changed_files))
        violations.extend(self.check_anti_vacuous_db_mock(changed_files))
        violations.extend(self.check_aerospace_boundary_and_buffer_hardening(changed_files))
        violations.extend(self.check_aerospace_architecture_and_ffi_hardening(changed_files))

        is_clean = len(violations) == 0
        commit_sha = ""
        git_tree_hash = ""
        try:
            res_commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo_root, capture_output=True, text=True)
            if res_commit.returncode == 0:
                commit_sha = res_commit.stdout.strip()
            res_tree = subprocess.run(["git", "rev-parse", "HEAD^{tree}"], cwd=self.repo_root, capture_output=True, text=True)
            if res_tree.returncode == 0:
                git_tree_hash = res_tree.stdout.strip()
        except Exception:
            pass

        # Compute deterministic candidate tree hash covering all scanned files and their actual disk contents
        # Uses explicit framed encoding (<path>\0<len>\0<content>\0) matching OwnerCloseService._get_tree_hash
        h_tree = hashlib.sha256()
        for f_str in sorted(changed_files):
            p = self.repo_root / f_str
            if p.is_file():
                try:
                    with open(p, "rb") as f:
                        content = f.read()
                    header = f"{f_str}\0{len(content)}\0".encode("utf-8")
                    h_tree.update(header + content + b"\0")
                except OSError:
                    pass
        candidate_tree_hash = h_tree.hexdigest()

        receipt = {
            "receipt_type": "CHECKLIST_GUARD_RECEIPT",
            "command_id": "checklist_guard",
            "exit_code": 0 if is_clean else 1,
            "verdict": "PASS" if is_clean else "FAIL",
            "commit_sha": commit_sha,
            "candidate_tree_hash": candidate_tree_hash,
            "git_head_tree_hash": git_tree_hash,
            "violation_count": len(violations),
            "scanned_files": changed_files,
            "violations": [v.to_dict() for v in violations],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        # Write receipt to HARNESS_GUARD_RECEIPT_DIR or reports/checklist_guard_receipt.json
        receipt_dir_env = os.environ.get("HARNESS_GUARD_RECEIPT_DIR")
        out_dir = Path(receipt_dir_env).resolve() if receipt_dir_env else (self.repo_root / "reports")
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "checklist_guard_receipt.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8")

        return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description="GASD-P Static Change Integrity Guard (Tier B)")
    parser.add_argument("--verify", action="store_true", help="Run verification checks")
    parser.add_argument("--working-tree", action="store_true", help="Scan current working tree modifications")
    parser.add_argument("--base", default=None, help="Base ref for comparison (default: HEAD for --working-tree, else HEAD~1)")
    parser.add_argument("--allow-protected", action="store_true", help="Allow modification of protected paths")
    parser.add_argument("--task-contract", default=None, help="Path to task_contract.json for contract-bound governance authorization and deliverable attestation")
    parser.add_argument("--repo-root", default=None, help="Root directory of repository")
    parser.add_argument("--json", action="store_true", help="Output JSON receipt")

    args = parser.parse_args()

    base_ref = args.base if args.base is not None else ("HEAD" if args.working_tree else "HEAD~1")
    guard = ChecklistGuard(
        repo_root=args.repo_root,
        allow_protected_mutation=args.allow_protected,
        task_contract_path=args.task_contract,
    )
    receipt = guard.run_all_checks(base_ref=base_ref)

    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        print("=" * 60)
        print(" GASD-P Static Change Integrity Guard (Tier B)")
        print(f" Verdict:         {receipt['verdict']}")
        print(f" Violations:      {receipt['violation_count']}")
        print(f" Scanned Files:   {len(receipt['scanned_files'])}")
        print("=" * 60)
        if receipt["violations"]:
            print("\nViolations Detected:")
            for v in receipt["violations"]:
                print(f"  [{v['check_id']}] {v['file']}:{v['line']} - {v['message']}")
            print()

    return 0 if receipt["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
