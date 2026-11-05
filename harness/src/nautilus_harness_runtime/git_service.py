"""
platform/nautilus_harness_runtime/git_service.py
"""
import os
import posixpath
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List, Set

from nautilus_harness_runtime.errors import PolicyViolationError


def is_runtime_transient(filepath: str) -> bool:
    norm = filepath.replace("\\", "/")
    return (
        norm.startswith((
            "harness.db",
            "reports/",
            "docs/governance/",
            "harness/generated/",
            "build/",
            "bin/releases/",
            "pytest.ini",
            "harness/config/runtime_registry.yaml",
            "phase_packages",
            "scratch",
            "graphify-out",
            ".gitnexus",
            ".codegraph",
        ))
        or norm.endswith("change_assurance_contract.json")
        or "__pycache__" in norm
    )


def normalize_repo_path(path_str: str) -> str:
    """Normalize a repository-relative path and fail closed on path traversal (`..`)."""
    raw = str(path_str or "").strip().replace("\\", "/")
    while raw.startswith("./"):
        raw = raw[2:]
    raw = raw.lstrip("/")
    if not raw:
        return ""
    parts = [p for p in raw.split("/") if p and p != "."]
    if ".." in parts:
        raise PolicyViolationError(
            f"PATH_TRAVERSAL_REJECTED: Path '{path_str}' contains parent directory traversal ('..')",
            "PATH_TRAVERSAL_REJECTED",
        )
    norm = posixpath.normpath("/".join(parts)).replace("\\", "/")
    if norm == "." or norm.startswith("../") or "/../" in f"/{norm}/":
        raise PolicyViolationError(
            f"PATH_TRAVERSAL_REJECTED: Path '{path_str}' resolved outside repository root",
            "PATH_TRAVERSAL_REJECTED",
        )
    return norm


def _glob_to_regex(glob_pat: str) -> re.Pattern[str]:
    """Convert a POSIX path glob with `*`, `?`, and `**` into an anchored regex."""
    i = 0
    n = len(glob_pat)
    out: List[str] = ["^"]
    while i < n:
        c = glob_pat[i]
        if c == "*":
            if i + 1 < n and glob_pat[i + 1] == "*":
                # Handle /**/ or /** or **/
                if i + 2 < n and glob_pat[i + 2] == "/":
                    out.append("(?:.+/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            else:
                out.append("[^/]*")
                i += 1
                continue
        elif c == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def matches_path_pattern(file_path: str, pattern: str) -> bool:
    """
    Canonical path-boundary-aware glob matcher (GAP-05).
    Rejects sibling prefix collisions like `src/risk_bypass/a.py` against `src/risk`.
    """
    norm_file = normalize_repo_path(file_path)
    raw_pat = str(pattern or "").strip().replace("\\", "/")
    while raw_pat.startswith("./"):
        raw_pat = raw_pat[2:]
    raw_pat = raw_pat.strip("/")
    if not raw_pat or not norm_file:
        return False

    # Case 1: Recursive glob ending with /** or /**/*
    if raw_pat.endswith("/**"):
        prefix = raw_pat[:-3].rstrip("/")
        if not prefix:
            return True
        return norm_file == prefix or norm_file.startswith(prefix + "/")
    if raw_pat.endswith("/**/*"):
        prefix = raw_pat[:-5].rstrip("/")
        if not prefix:
            return True
        return norm_file == prefix or norm_file.startswith(prefix + "/")

    # Case 2: Single-level wildcard ending with /*
    if raw_pat.endswith("/*") and "**" not in raw_pat[:-2]:
        prefix = raw_pat[:-2].rstrip("/")
        if not norm_file.startswith(prefix + "/"):
            return False
        remainder = norm_file[len(prefix) + 1 :]
        return "/" not in remainder and bool(remainder)

    # Case 3: Wildcard pattern (*, ?, [)
    if any(ch in raw_pat for ch in ("*", "?", "[")):
        regex = _glob_to_regex(raw_pat)
        return bool(regex.match(norm_file))

    # Case 4: Exact file or directory prefix (path-segment boundary enforced)
    norm_pat = normalize_repo_path(raw_pat)
    return norm_file == norm_pat or norm_file.startswith(norm_pat + "/")


@dataclass(frozen=True)
class CandidateDiffSnapshot:
    base_commit: str
    head_commit: str
    changed_files: List[str]
    new_files: List[str]
    deleted_files: List[str]
    all_touched_paths: List[str]


def collect_candidate_diff(root_dir: Path, base_commit: str) -> CandidateDiffSnapshot:
    """Module-level canonical helper for unified candidate diff collection."""
    return GitService(root_dir).collect_candidate_diff(base_commit)


class GitService:
    def __init__(self, root_dir: Path):
        self.root_dir = Path(root_dir)

    def run_git(self, args: list[str]) -> tuple[int, str, str]:
        # Block forbidden Git actions
        forbidden = ["push", "merge", "checkout", "switch", "restore", "reset", "clean", "rebase"]
        if args and args[0] in forbidden:
            raise PolicyViolationError(f"Forbidden Git command attempted: git {args[0]}")
        if "--amend" in args or "--force" in args:
            raise PolicyViolationError("Forbidden Git flag attempted: --amend or --force")

        cmd = ["git"] + args
        res = subprocess.run(cmd, cwd=self.root_dir, capture_output=True, text=True)
        return res.returncode, res.stdout, res.stderr

    def collect_candidate_diff(
        self, base_commit: str, include_transient: bool = False
    ) -> CandidateDiffSnapshot:
        """
        Collect unified candidate diff across committed (base_commit...HEAD),
        staged (--cached), unstaged working tree, and untracked files (GAP-01).
        Fails closed with PolicyViolationError(code='CANDIDATE_DIFF_RESOLUTION_FAILED')
        if base_commit is missing/invalid or any git query fails.
        """
        clean_base = str(base_commit or "").strip()
        if not clean_base or clean_base.lower() == "unknown":
            raise PolicyViolationError(
                "CANDIDATE_DIFF_RESOLUTION_FAILED: base_commit is empty or unknown",
                "CANDIDATE_DIFF_RESOLUTION_FAILED",
            )

        code_cat, _, err_cat = self.run_git(["cat-file", "-e", f"{clean_base}^{{commit}}"])
        if code_cat != 0:
            raise PolicyViolationError(
                f"CANDIDATE_DIFF_RESOLUTION_FAILED: Invalid base_commit '{clean_base}': {err_cat.strip()}",
                "CANDIDATE_DIFF_RESOLUTION_FAILED",
            )

        code_head, out_head, err_head = self.run_git(["rev-parse", "HEAD"])
        if code_head != 0:
            raise PolicyViolationError(
                f"CANDIDATE_DIFF_RESOLUTION_FAILED: Failed to resolve HEAD: {err_head.strip()}",
                "CANDIDATE_DIFF_RESOLUTION_FAILED",
            )
        head_commit = out_head.strip()

        queries = [
            ["diff", "--name-status", f"{clean_base}...HEAD"],
            ["diff", "--name-status", "--cached"],
            ["diff", "--name-status"],
        ]

        modified_or_added: Set[str] = set()
        added_candidates: Set[str] = set()
        deleted_candidates: Set[str] = set()

        for q in queries:
            q_code, q_out, q_err = self.run_git(q)
            if q_code != 0:
                raise PolicyViolationError(
                    f"CANDIDATE_DIFF_RESOLUTION_FAILED: git {' '.join(q)} failed: {q_err.strip()}",
                    "CANDIDATE_DIFF_RESOLUTION_FAILED",
                )
            for raw_line in q_out.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                parts = line.split("\t")
                status_token = parts[0].strip().upper()
                if status_token.startswith("R") and len(parts) >= 3:
                    old_p = normalize_repo_path(parts[1])
                    new_p = normalize_repo_path(parts[2])
                    if old_p:
                        deleted_candidates.add(old_p)
                    if new_p:
                        modified_or_added.add(new_p)
                        added_candidates.add(new_p)
                elif len(parts) >= 2:
                    p = normalize_repo_path(parts[-1])
                    if not p:
                        continue
                    if status_token.startswith("D"):
                        deleted_candidates.add(p)
                    elif status_token.startswith("A"):
                        modified_or_added.add(p)
                        added_candidates.add(p)
                    else:
                        modified_or_added.add(p)
                elif len(parts) == 1:
                    p = normalize_repo_path(parts[0])
                    if p:
                        modified_or_added.add(p)

        u_code, u_out, u_err = self.run_git(["ls-files", "--others", "--exclude-standard"])
        if u_code != 0:
            raise PolicyViolationError(
                f"CANDIDATE_DIFF_RESOLUTION_FAILED: git ls-files failed: {u_err.strip()}",
                "CANDIDATE_DIFF_RESOLUTION_FAILED",
            )
        for raw_line in u_out.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            p = normalize_repo_path(line)
            if p:
                modified_or_added.add(p)
                added_candidates.add(p)

        changed_files: Set[str] = set()
        new_files: Set[str] = set()
        deleted_files: Set[str] = set()

        has_git_dir = (self.root_dir / ".git").exists()
        all_candidate_paths = modified_or_added | deleted_candidates
        for rel_p in all_candidate_paths:
            if not include_transient and is_runtime_transient(rel_p):
                continue
            disk_p = self.root_dir / rel_p
            if rel_p in deleted_candidates and not disk_p.exists():
                deleted_files.add(rel_p)
            elif disk_p.exists() or not has_git_dir:
                changed_files.add(rel_p)
                if rel_p in added_candidates:
                    new_files.add(rel_p)
            else:
                deleted_files.add(rel_p)

        sorted_changed = sorted(changed_files)
        sorted_new = sorted(new_files)
        sorted_deleted = sorted(deleted_files)
        all_touched = sorted(changed_files | deleted_files)

        return CandidateDiffSnapshot(
            base_commit=clean_base,
            head_commit=head_commit,
            changed_files=sorted_changed,
            new_files=sorted_new,
            deleted_files=sorted_deleted,
            all_touched_paths=all_touched,
        )

    def is_ignored(self, path: Path) -> bool:
        rel_p = str(path.relative_to(self.root_dir)).replace("\\", "/")
        code, _, _ = self.run_git(["check-ignore", rel_p])
        return code == 0

    def is_untracked(self, path: Path) -> bool:
        rel_p = str(path.relative_to(self.root_dir)).replace("\\", "/")
        code, out, _ = self.run_git(["status", "--porcelain", rel_p])
        if code == 0:
            for line in out.splitlines():
                if line.startswith("??"):
                    return True
        return False

    def assert_clean_worktree(self, error_message: str = "Working tree is dirty.") -> None:
        if os.getenv("HARNESS_SKIP_DIRTY_CHECK") == "1":
            return

        code, out, err = self.run_git(["status", "--porcelain"])
        if code != 0:
            raise PolicyViolationError(f"Failed to check git status: {err}")

        lines = [
            line for line in out.splitlines()
            if line and not line.startswith("!!") and not is_runtime_transient(line[3:].strip())
        ]
        if lines:
            dirty_files = [line[3:].strip() for line in lines]
            raise PolicyViolationError(f"{error_message} Dirty files: {dirty_files}")

    def verify_cycle_worktree(self, allowed_paths: list[str]) -> None:
        if os.getenv("HARNESS_SKIP_DIRTY_CHECK") == "1":
            return

        code, out, err = self.run_git(["status", "--porcelain"])
        if code != 0:
            raise PolicyViolationError(f"Failed to check git status: {err}")

        lines = [line for line in out.splitlines() if line and not line.startswith("!!")]

        for line in lines:
            filepath = line[3:].strip().replace("\\", "/")
            if is_runtime_transient(filepath):
                continue

            matched = any(matches_path_pattern(filepath, pattern) for pattern in allowed_paths)
            if not matched:
                raise PolicyViolationError(
                    f"OUT_OF_SCOPE_WORKTREE_MUTATION: File '{filepath}' has been modified outside the task contract allowed_paths. Stash or commit changes to proceed.",
                    "OUT_OF_SCOPE_WORKTREE_MUTATION",
                )

    def get_git_head(self) -> str:
        code, out, _ = self.run_git(["rev-parse", "HEAD"])
        if code != 0:
            return "unknown"
        return out.strip()
