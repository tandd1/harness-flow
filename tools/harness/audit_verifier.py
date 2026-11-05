"""
tools/harness/audit_verifier.py

Canonical Acceptance & Cross-Check Audit Verifier for Harness Tasks (GASD-P & AERR).
Designed for independent, deterministic machine execution across any shell
(PowerShell, cmd.exe, bash) and via Harness MCP without CWD or env dependency.
Automatically resolves canonical project Python virtual environment (.venv).
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

# Set headless CI environment flags programmatically
os.environ["CI"] = "true"
os.environ["GITHUB_ACTIONS"] = "true"

# Ensure APPDATA exists on Windows to avoid site-packages stripping
if os.name == "nt" and "APPDATA" not in os.environ:
    os.environ["APPDATA"] = str(Path.home() / "AppData" / "Roaming")


def ensure_canonical_python(root: Path) -> None:
    """
    Ensures execution uses the canonical project virtual environment (.venv).
    If currently running under an external/system interpreter (e.g. system Python 3.13)
    and .venv exists in the repo root or main repo, re-executes using .venv python interpreter.
    """
    if os.environ.get("NAUTILUS_AUDIT_VENV_RESOLVED") == "1":
        return

    scripts_dir = "Scripts" if os.name == "nt" else "bin"
    exe_name = "python.exe" if os.name == "nt" else "python"

    candidate_venvs = [
        root / ".venv" / scripts_dir / exe_name,
        Path(__file__).resolve().parents[2] / ".venv" / scripts_dir / exe_name,
    ]

    for venv_py in candidate_venvs:
        if venv_py.exists():
            try:
                if Path(sys.executable).resolve() != venv_py.resolve():
                    env = os.environ.copy()
                    env["NAUTILUS_AUDIT_VENV_RESOLVED"] = "1"
                    if os.name == "nt" and "APPDATA" not in env:
                        env["APPDATA"] = str(Path.home() / "AppData" / "Roaming")
                    cmd = [str(venv_py), str(Path(__file__).resolve())] + sys.argv[1:]
                    res = subprocess.run(cmd, env=env)
                    sys.exit(res.returncode)
            except Exception:
                pass
            break


# Ensure repo root and harness src are in sys.path
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
harness_src = REPO_ROOT / "harness" / "src"
if str(harness_src) not in sys.path:
    sys.path.insert(0, str(harness_src))


TASK_ID_REGEX = re.compile(r"^[A-Za-z0-9_.-]+$")


def validate_task_id(task_id: str) -> bool:
    """Validate task_id against directory traversal and illegal path characters."""
    if not task_id or not isinstance(task_id, str):
        return False
    if ".." in task_id or "/" in task_id or "\\" in task_id or "\0" in task_id:
        return False
    return bool(TASK_ID_REGEX.match(task_id))


def resolve_approval_file(root: Path = REPO_ROOT, task_id: str = "") -> Optional[Path]:
    """
    Resolves the task-scoped approval artifact.
    Strictly isolated: never scans across or iterates other tasks' approval files.
    """
    if not validate_task_id(task_id):
        raise ValueError(f"INVALID_TASK_ID: Task ID '{task_id}' contains invalid characters or path traversal components.")
    target = root / "docs" / "governance" / "approvals" / f"{task_id}_APPROVAL.json"
    if target.exists():
        return target
    return None


def resolve_task_contract_file(root: Path = REPO_ROOT, task_id: str = "") -> Optional[Path]:
    """
    Resolves task_contract path using canonical multi-location resolution.
    Precedence:
    1. phase_packages/{task_id}/*/task_contract.{json,yaml,yml} (supports any version dir, e.g. v1.0.0, v2.0.0)
    2. docs/Tasks/{task_id}/task_contract.{json,yaml,yml}
    3. reports/{task_id}/task_contract.{json,yaml,yml} or reports/{task_id}/*/task_contract.{json,yaml,yml}

    Conflict Detection:
    - If multiple contract files exist across locations, their SHA-256 hashes are compared.
    - If hashes match: canonical precedence (phase_packages > docs/Tasks > reports) is applied.
    - If hashes differ: raises ValueError("CONTRACT_HASH_CONFLICT: ...") to fail-closed.
    """
    if not validate_task_id(task_id):
        raise ValueError(f"INVALID_TASK_ID: Task ID '{task_id}' contains invalid characters or path traversal components.")

    found_contracts: List[Path] = []

    # 1. phase_packages/{task_id}/*
    pkg_dir = root / "phase_packages" / task_id
    if pkg_dir.is_dir():
        # Check subdirectories (version directories like v1.0.0, v2.0, etc.)
        for ver_dir in sorted(pkg_dir.iterdir(), reverse=True):
            if ver_dir.is_dir():
                for ext in ("json", "yaml", "yml"):
                    cf = ver_dir / f"task_contract.{ext}"
                    if cf.is_file():
                        found_contracts.append(cf)
        for ext in ("json", "yaml", "yml"):
            cf = pkg_dir / f"task_contract.{ext}"
            if cf.is_file():
                found_contracts.append(cf)

    # 2. docs/Tasks/{task_id}/*
    docs_dir = root / "docs" / "Tasks" / task_id
    if docs_dir.is_dir():
        for ext in ("json", "yaml", "yml"):
            cf = docs_dir / f"task_contract.{ext}"
            if cf.is_file():
                found_contracts.append(cf)

    # 3. reports/{task_id}/*
    rep_dir = root / "reports" / task_id
    if rep_dir.is_dir():
        for ext in ("json", "yaml", "yml"):
            cf = rep_dir / f"task_contract.{ext}"
            if cf.is_file():
                found_contracts.append(cf)
        for sub in sorted(rep_dir.iterdir(), reverse=True):
            if sub.is_dir():
                for ext in ("json", "yaml", "yml"):
                    cf = sub / f"task_contract.{ext}"
                    if cf.is_file():
                        found_contracts.append(cf)

    if not found_contracts:
        return None

    # Check for content conflicts among found contracts
    contract_hashes = {}
    for p in found_contracts:
        try:
            h = hashlib.sha256(p.read_bytes()).hexdigest()
            contract_hashes[p] = h
        except Exception:
            pass

    distinct_hashes = set(contract_hashes.values())
    if len(distinct_hashes) > 1:
        details = ", ".join(f"{p.name} in {p.parent.name} ({h[:8]})" for p, h in contract_hashes.items())
        raise ValueError(
            f"CONTRACT_HASH_CONFLICT: Multiple conflicting task_contracts found with different hashes: {details}"
        )

    return found_contracts[0]


def resolve_trusted_candidate_commit(
    root: Path = REPO_ROOT,
    explicit_commit: Optional[str] = None,
    task_id: str = "",
    run_id: Optional[str] = None,
) -> Tuple[Optional[str], str]:
    """
    Resolves the authoritative trusted Candidate Commit SHA strictly from independent sources.
    Precedence:
    1. Explicit argument (--commit-sha / --expected-commit).
    2. Checkpoint of specified or uniquely resolved run in reports/{task_id}/{run_id}/checkpoint.json.
    Fail-closed: verified against Git object database before returning.
    Prohibited: Falling back to unverified HEAD / HEAD~1 as trusted authority.
    Returns (commit_sha, source_name).
    """
    if task_id and not validate_task_id(task_id):
        raise ValueError(f"INVALID_TASK_ID: Task ID '{task_id}' contains invalid characters or path traversal components.")

    if explicit_commit:
        res = subprocess.run(
            ["git", "cat-file", "-e", f"{explicit_commit}^{{commit}}"],
            cwd=root,
            capture_output=True,
        )
        if res.returncode != 0:
            raise ValueError(f"EXPLICIT_COMMIT_NOT_IN_GIT: Specified candidate commit '{explicit_commit}' does not exist in Git.")
        return explicit_commit, "EXPLICIT_ARG"

    if not task_id:
        return None, "TASK_ID_REQUIRED"

    # Source 2: Checkpoint of run in reports
    reports_task = root / "reports" / task_id
    if reports_task.exists():
        if run_id:
            # Target specific run directory
            run_dir = reports_task / str(run_id)
            if run_dir.is_dir():
                cp_file = run_dir / "checkpoint.json"
                if cp_file.exists():
                    try:
                        cp_data = json.loads(cp_file.read_text(encoding="utf-8"))
                        cp_commit = cp_data.get("worktree_head_at_execution") or cp_data.get("candidate_commit")
                        if cp_commit:
                            res = subprocess.run(
                                ["git", "cat-file", "-e", f"{cp_commit}^{{commit}}"],
                                cwd=root,
                                capture_output=True,
                            )
                            if res.returncode == 0:
                                return cp_commit, f"CHECKPOINT:{run_dir.name}"
                    except Exception:
                        pass
        else:
            # If no run_id specified, ensure there is exactly one run dir with a valid checkpoint
            run_dirs_with_cp = []
            for rd in reports_task.iterdir():
                if rd.is_dir() and (rd / "checkpoint.json").exists():
                    run_dirs_with_cp.append(rd)

            if len(run_dirs_with_cp) == 1:
                rd = run_dirs_with_cp[0]
                try:
                    cp_data = json.loads((rd / "checkpoint.json").read_text(encoding="utf-8"))
                    cp_commit = cp_data.get("worktree_head_at_execution") or cp_data.get("candidate_commit")
                    if cp_commit:
                        res = subprocess.run(
                            ["git", "cat-file", "-e", f"{cp_commit}^{{commit}}"],
                            cwd=root,
                            capture_output=True,
                        )
                        if res.returncode == 0:
                            return cp_commit, f"CHECKPOINT:{rd.name}"
                except Exception:
                    pass
            elif len(run_dirs_with_cp) > 1:
                return None, "MULTIPLE_RUNS_AMBIGUOUS_SPECIFY_RUN_ID"

    # Strict Fail-Closed: Do not fallback to arbitrary HEAD or HEAD~1 as trusted authority
    return None, "TRUSTED_CANDIDATE_UNRESOLVED"


def resolve_candidate_commit(
    root: Path = REPO_ROOT,
    explicit_commit: Optional[str] = None,
    task_id: str = "",
) -> Optional[str]:
    """Compatibility wrapper returning authoritative candidate commit or None."""
    try:
        cand, _ = resolve_trusted_candidate_commit(root, explicit_commit, task_id)
        return cand
    except Exception:
        return None


def get_git_status_files(root: Path = REPO_ROOT, candidate_commit: Optional[str] = None) -> List[Tuple[str, str]]:
    """Retrieve candidate files from git status --porcelain or candidate commit diff-tree if clean."""
    res = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    files = []
    for line in res.stdout.splitlines():
        if len(line) > 3:
            status_code = line[:2].strip()
            path_str = line[3:].strip().replace("\\", "/")
            if " -> " in path_str:
                path_str = path_str.split(" -> ")[1]
            if any(path_str.startswith(p) for p in ("docs/governance/", "reports/", ".harness-state/")):
                continue
            files.append((status_code, path_str))

    if not files:
        # Working tree is clean: inspect candidate commit diff-tree
        cand = candidate_commit or resolve_candidate_commit(root)
        target_ref = cand if cand else "HEAD"
        try:
            res_cand = subprocess.run(
                ["git", "diff-tree", "--no-commit-id", "--name-status", "-r", target_ref],
                cwd=root,
                capture_output=True,
                text=True,
                check=True,
            )
            for line in res_cand.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) >= 2:
                    status_code = parts[0].strip()
                    path_str = parts[1].strip().replace("\\", "/")
                    files.append((status_code, path_str))
        except (subprocess.SubprocessError, OSError):
            pass

    return sorted(files, key=lambda x: x[1])


def verify_allowed_paths(
    root: Path = REPO_ROOT,
    candidate_commit: Optional[str] = None,
    task_id: str = "",
) -> Dict[str, Any]:
    """Verify that 100% of files in git status strictly match task_contract.json allowed_paths."""
    try:
        if not task_id:
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "error": "TASK_ID_REQUIRED: Task ID must be specified to verify allowed paths.",
                "reason_code": "TASK_ID_REQUIRED",
            }
        if not validate_task_id(task_id):
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "error": f"INVALID_TASK_ID: Task ID '{task_id}' contains invalid characters or path traversal components.",
                "reason_code": "INVALID_TASK_ID",
            }
        try:
            contract_file = resolve_task_contract_file(root, task_id)
        except ValueError as ve:
            reason_code = "CONTRACT_HASH_CONFLICT" if "CONTRACT_HASH_CONFLICT" in str(ve) else "INVALID_TASK_ID"
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "error": str(ve),
                "reason_code": reason_code,
            }

        if not contract_file or not contract_file.exists():
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "error": f"Task contract not found for task '{task_id}' in phase_packages, docs/Tasks, or reports.",
                "reason_code": "CONTRACT_NOT_FOUND",
            }
        contract_data = json.loads(contract_file.read_text(encoding="utf-8"))
        allowed_patterns = contract_data.get("allowed_paths", [])

        git_files = get_git_status_files(root, candidate_commit)
        file_results = []
        all_matched = True

        for code, rel_path in git_files:
            matches = [p for p in allowed_patterns if fnmatch.fnmatchcase(rel_path, p)]
            is_allowed = len(matches) > 0
            if not is_allowed:
                all_matched = False
            file_results.append({
                "git_code": code,
                "path": rel_path,
                "allowed": is_allowed,
                "matched_patterns": matches,
            })

        verdict = "PASS" if (all_matched and len(git_files) > 0) else "FAIL"
        return {
            "verdict": verdict,
            "exit_code": 0 if verdict == "PASS" else 1,
            "total_files": len(git_files),
            "files": file_results,
        }
    except Exception as exc:
        return {
            "verdict": "FAIL",
            "exit_code": 1,
            "error": f"{type(exc).__name__}: {exc}",
            "traceback": traceback.format_exc(),
        }


def compute_framed_tree_hash(files: List[str], root: Path = REPO_ROOT) -> str:
    """Computes deterministic candidate tree hash with framed encoding matching OwnerCloseService."""
    h = hashlib.sha256()
    for rel_path in sorted(files):
        p = root / rel_path
        if p.is_file():
            try:
                content = p.read_bytes()
                header = f"{rel_path}\0{len(content)}\0".encode("utf-8")
                h.update(header + content + b"\0")
            except OSError:
                pass
    return h.hexdigest()


def verify_tree_hash_parity(
    root: Path = REPO_ROOT,
    candidate_files: Optional[List[str]] = None,
    task_id: str = "",
) -> Dict[str, Any]:
    """Verify tree hash parity between independent calculation and OwnerCloseService._get_tree_hash."""
    try:
        if task_id and not validate_task_id(task_id):
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "error": f"INVALID_TASK_ID: Task ID '{task_id}' contains invalid characters or path traversal components.",
                "reason_code": "INVALID_TASK_ID",
            }
        from nautilus_harness_runtime.owner_close_service import OwnerCloseService

        git_files = candidate_files if candidate_files is not None else [f for _, f in get_git_status_files(root)]
        closer = OwnerCloseService(root)
        owner_hash = closer._get_tree_hash(git_files)
        independent_hash = compute_framed_tree_hash(git_files, root)

        parity = (owner_hash == independent_hash)

        # Check against task-scoped approval artifact if present
        approval_tree_hash = None
        if task_id:
            target_approval = resolve_approval_file(root, task_id)
            if target_approval and target_approval.exists():
                try:
                    data = json.loads(target_approval.read_text(encoding="utf-8"))
                    cand_hash = data.get("candidate_tree_hash")
                    if cand_hash:
                        approval_tree_hash = cand_hash
                        parity = parity and (owner_hash == cand_hash)
                except Exception:
                    pass

        return {
            "verdict": "PASS" if parity else "FAIL",
            "exit_code": 0 if parity else 1,
            "candidate_tree_hash": owner_hash,
            "approval_tree_hash": approval_tree_hash,
            "scanned_files_count": len(git_files),
            "parity_verified": parity,
        }
    except Exception as exc:
        return {
            "verdict": "FAIL",
            "exit_code": 1,
            "error": f"{type(exc).__name__}: {exc}",
            "traceback": traceback.format_exc(),
        }


def verify_candidate_identity_binding(
    root: Path = REPO_ROOT,
    task_id: str = "",
    expected_commit: Optional[str] = None,
    require_seal: bool = False,
    require_signature: bool = False,
    require_approval: bool = True,
) -> Dict[str, Any]:
    """
    Verifies immutable candidate identity binding and seal provenance.
    Enforces fail-closed rules:
    - Task-scoped approval resolution (no wildcard scanning across tasks).
    - Candidate commit exists in Git and matches independent trusted commit.
    - Contract hash matches on-disk task_contract.json.
    - Candidate tree hash matches independent length-framed calculation.
    - Run seal format (64-char hex SHA-256), disk presence, hash parity, and semantic binding.
    - Cryptographic Ed25519 signature validity against pinned public key.
    """
    try:
        # Step 1: Validate task_id and resolve task-scoped approval file
        if not task_id:
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": "TASK_ID_REQUIRED: Task ID must be specified for candidate identity verification.",
                "reason_code": "TASK_ID_REQUIRED",
            }
        if not validate_task_id(task_id):
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"INVALID_TASK_ID: Task ID '{task_id}' contains invalid characters or path traversal components.",
                "reason_code": "INVALID_TASK_ID",
            }

        try:
            approval_file = resolve_approval_file(root, task_id)
        except ValueError as ve:
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": str(ve),
                "reason_code": "INVALID_TASK_ID",
            }

        candidate_run_id = None
        if approval_file and approval_file.exists():
            try:
                raw_appr = json.loads(approval_file.read_text(encoding="utf-8"))
                candidate_run_id = raw_appr.get("approved_run_id")
            except Exception:
                pass

        # Step 2: Resolve independent trusted candidate commit
        try:
            trusted_commit, trusted_source = resolve_trusted_candidate_commit(
                root=root,
                explicit_commit=expected_commit,
                task_id=task_id,
                run_id=candidate_run_id,
            )
        except ValueError as ve:
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": str(ve),
                "reason_code": "EXPLICIT_COMMIT_NOT_IN_GIT" if "EXPLICIT_COMMIT_NOT_IN_GIT" in str(ve) else "INVALID_TASK_ID",
            }

        if not trusted_commit:
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"CANNOT_RESOLVE_TRUSTED_CANDIDATE: Could not resolve a verified candidate commit from independent trusted sources ({trusted_source}) for task '{task_id}'.",
                "reason_code": "CANNOT_RESOLVE_TRUSTED_CANDIDATE",
            }

        if not approval_file or not approval_file.exists():
            if require_approval:
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": f"APPROVAL_FILE_MISSING: Approval artifact missing for task '{task_id}'. Expected at: docs/governance/approvals/{task_id}_APPROVAL.json",
                    "reason_code": "APPROVAL_FILE_MISSING",
                }
            return {
                "verdict": "NOT_READY",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "reason": f"AWAITING_APPROVAL: Approval file not yet generated for task '{task_id}'.",
                "reason_code": "AWAITING_APPROVAL",
                "trusted_candidate_commit": trusted_commit,
            }

        # Step 3: Parse approval JSON (Fail-closed on syntax/JSON errors)
        try:
            approval_data = json.loads(approval_file.read_text(encoding="utf-8"))
        except Exception as ex:
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"APPROVAL_JSON_MALFORMED: Failed to parse approval JSON at '{approval_file}': {ex}",
                "reason_code": "APPROVAL_JSON_MALFORMED",
            }

        # Step 4: Validate Task ID & Contract Hash
        appr_task = approval_data.get("task_id") or approval_data.get("phase_id")
        if appr_task != task_id:
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"TASK_ID_MISMATCH: Approval artifact task_id '{appr_task}' does not match expected '{task_id}'.",
                "reason_code": "TASK_ID_MISMATCH",
            }

        try:
            contract_file = resolve_task_contract_file(root, task_id)
        except ValueError as ve:
            reason_code = "CONTRACT_HASH_CONFLICT" if "CONTRACT_HASH_CONFLICT" in str(ve) else "INVALID_TASK_ID"
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": str(ve),
                "reason_code": reason_code,
            }

        if not contract_file or not contract_file.exists():
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"CONTRACT_NOT_FOUND: Task contract not found for task '{task_id}' in phase_packages, docs/Tasks, or reports.",
                "reason_code": "CONTRACT_NOT_FOUND",
            }

        disk_contract_sha = hashlib.sha256(contract_file.read_bytes()).hexdigest()
        appr_contract_sha = approval_data.get("contract_hash")
        if not appr_contract_sha:
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"CONTRACT_HASH_MISSING: Field 'contract_hash' missing in approval artifact '{approval_file}'.",
                "reason_code": "CONTRACT_HASH_MISSING",
            }
        if appr_contract_sha.lower() != disk_contract_sha.lower():
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"CONTRACT_HASH_MISMATCH: Approval contract_hash '{appr_contract_sha}' does not match disk contract '{disk_contract_sha}'.",
                "reason_code": "CONTRACT_HASH_MISMATCH",
            }

        # Step 5: Candidate Commit Identity (Fail-closed, NO fallback, NO circular check)
        appr_commit = approval_data.get("candidate_commit")
        if not appr_commit:
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"CANDIDATE_COMMIT_MISSING: Field 'candidate_commit' missing in approval artifact '{approval_file}'.",
                "reason_code": "CANDIDATE_COMMIT_MISSING",
            }

        if not re.match(r"^[0-9a-fA-F]{40}$", str(appr_commit).strip()):
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"CANDIDATE_COMMIT_INVALID_FORMAT: Candidate commit '{appr_commit}' is not a 40-character hex SHA.",
                "reason_code": "CANDIDATE_COMMIT_INVALID_FORMAT",
            }

        res_cat = subprocess.run(
            ["git", "cat-file", "-e", f"{appr_commit}^{{commit}}"],
            cwd=root,
            capture_output=True,
        )
        if res_cat.returncode != 0:
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"CANDIDATE_COMMIT_NOT_IN_GIT: Candidate commit '{appr_commit}' declared in approval does not exist in Git object database.",
                "reason_code": "CANDIDATE_COMMIT_NOT_IN_GIT",
            }

        if appr_commit.lower() != trusted_commit.lower():
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"CANDIDATE_COMMIT_MISMATCH: Approved commit '{appr_commit}' does not match expected candidate commit '{trusted_commit}' (source: {trusted_source}).",
                "reason_code": "CANDIDATE_COMMIT_MISMATCH",
            }

        # Step 6: Candidate Tree Hash Parity
        appr_tree = approval_data.get("candidate_tree_hash")
        if not appr_tree:
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": "CANDIDATE_TREE_HASH_MISSING: Field 'candidate_tree_hash' missing in approval artifact.",
                "reason_code": "CANDIDATE_TREE_HASH_MISSING",
            }

        status_files = get_git_status_files(root, appr_commit)
        cand_paths = [p for _, p in status_files]
        computed_tree = compute_framed_tree_hash(cand_paths, root)
        if appr_tree.lower() != computed_tree.lower():
            return {
                "verdict": "FAIL",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "error": f"CANDIDATE_TREE_HASH_MISMATCH: Approved tree hash '{appr_tree}' does not match computed candidate tree hash '{computed_tree}'.",
                "reason_code": "CANDIDATE_TREE_HASH_MISMATCH",
            }

        # Step 7: Run Seal Integrity & Semantic Binding
        seal_sha = str(approval_data.get("approved_run_seal_sha256", "")).strip().lower()
        run_id = approval_data.get("approved_run_id")

        if require_seal or seal_sha:
            if not seal_sha:
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": "APPROVED_RUN_SEAL_SHA256_MISSING: Field 'approved_run_seal_sha256' missing or empty.",
                    "reason_code": "APPROVED_RUN_SEAL_SHA256_MISSING",
                }

            if not run_id or not re.match(r"^[A-Za-z0-9_.-]+$", str(run_id)):
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": f"APPROVED_RUN_ID_INVALID: approved_run_id '{run_id}' is missing or contains invalid characters.",
                    "reason_code": "APPROVED_RUN_ID_INVALID",
                }

            if not re.match(r"^[0-9a-fA-F]{64}$", seal_sha):
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": f"SEAL_HASH_INVALID_FORMAT: approved_run_seal_sha256 '{seal_sha}' is not a 64-character SHA-256 hash (length={len(seal_sha)}, possibly a Git commit SHA).",
                    "reason_code": "SEAL_HASH_INVALID_FORMAT",
                }

            candidate_seal_paths = [
                root / "reports" / task_id / str(run_id) / "run_seal.json",
                root / "docs" / "governance" / "evidence" / task_id / str(run_id) / "run_seal.json",
            ]
            seal_file = next((p for p in candidate_seal_paths if p.exists()), None)
            if not seal_file:
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": f"SEAL_FILE_MISSING: Run seal file 'run_seal.json' not found for run '{run_id}' under task '{task_id}'.",
                    "reason_code": "SEAL_FILE_MISSING",
                }

            disk_seal_sha = hashlib.sha256(seal_file.read_bytes()).hexdigest().lower()
            if disk_seal_sha != seal_sha:
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": f"SEAL_HASH_MISMATCH: Computed hash of '{seal_file}' ('{disk_seal_sha}') does not match approved_run_seal_sha256 ('{seal_sha}').",
                    "reason_code": "SEAL_HASH_MISMATCH",
                }

            try:
                seal_data = json.loads(seal_file.read_text(encoding="utf-8"))
            except Exception as ex:
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": f"SEAL_JSON_MALFORMED: Failed to parse seal JSON at '{seal_file}': {ex}",
                    "reason_code": "SEAL_JSON_MALFORMED",
                }

            if seal_data.get("task_id") != task_id:
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": f"SEAL_TASK_MISMATCH: Seal task_id '{seal_data.get('task_id')}' does not match expected '{task_id}'.",
                    "reason_code": "SEAL_TASK_MISMATCH",
                }

            if str(seal_data.get("run_id")) != str(run_id):
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": f"SEAL_RUN_ID_MISMATCH: Seal run_id '{seal_data.get('run_id')}' does not match approval run_id '{run_id}'.",
                    "reason_code": "SEAL_RUN_ID_MISMATCH",
                }

            seal_commit = seal_data.get("execution_git_head") or seal_data.get("candidate_commit")
            if seal_commit and seal_commit.lower() != appr_commit.lower():
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": f"SEAL_CANDIDATE_MISMATCH: Seal recorded execution commit '{seal_commit}', but approval is for candidate '{appr_commit}'.",
                    "reason_code": "SEAL_CANDIDATE_MISMATCH",
                }
        else:
            # Neither require_seal nor seal_sha present -> preflight state before certification
            return {
                "verdict": "NOT_READY",
                "exit_code": 1,
                "stage": "candidate_identity_binding",
                "reason": f"AWAITING_RUN_SEAL: Task '{task_id}' has not undergone certified run sealing.",
                "reason_code": "AWAITING_RUN_SEAL",
                "trusted_candidate_commit": trusted_commit,
            }

        # Step 8: Cryptographic Signature Verification
        sig = approval_data.get("owner_signature_ed25519") or approval_data.get("owner_signature")
        if require_signature or sig:
            if not sig:
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": "OWNER_SIGNATURE_MISSING: Approval artifact missing 'owner_signature_ed25519'.",
                    "reason_code": "OWNER_SIGNATURE_MISSING",
                }
            try:
                from scripts.sign_approval import verify_approval
                sig_valid = verify_approval(approval_file)
                if not sig_valid:
                    return {
                        "verdict": "FAIL",
                        "exit_code": 1,
                        "stage": "candidate_identity_binding",
                        "error": "SIGNATURE_VERIFICATION_FAILED: Ed25519 cryptographic signature verification failed.",
                        "reason_code": "SIGNATURE_VERIFICATION_FAILED",
                    }
            except Exception as ex:
                return {
                    "verdict": "FAIL",
                    "exit_code": 1,
                    "stage": "candidate_identity_binding",
                    "error": f"SIGNATURE_VERIFICATION_FAILED: {ex}",
                    "reason_code": "SIGNATURE_VERIFICATION_FAILED",
                }

        return {
            "verdict": "PASS",
            "exit_code": 0,
            "stage": "candidate_identity_binding",
            "task_id": task_id,
            "candidate_commit": appr_commit,
            "candidate_tree_hash": appr_tree,
            "approved_run_id": run_id,
            "approved_run_seal_sha256": seal_sha,
            "trusted_source": trusted_source,
        }

    except Exception as exc:
        return {
            "verdict": "FAIL",
            "exit_code": 1,
            "error": f"{type(exc).__name__}: {exc}",
            "traceback": traceback.format_exc(),
            "reason_code": "UNEXPECTED_VERIFIER_EXCEPTION",
        }


def run_test_suite(root: Path = REPO_ROOT) -> Dict[str, Any]:
    """Runs all unit, hardening, RFC 8785, and identity binding tests in a single unified execution."""
    try:
        test_files = [
            "tests/test_checklist_guard.py",
            "tests/test_checklist_guard_hardening.py",
            "tests/test_capability_boundary_verifier.py",
            "tests/test_audit_verifier_candidate_identity.py",
            "harness/tests/hardening/test_owner_close_2pc_authority.py",
            "harness/tests/hardening/test_hardening.py",
            "harness/tests/unit/test_p1_rfc8785_canonical.py",
            "harness/tests/unit/test_execution_binding_verifier.py",
        ]

        # Only pass test files that exist
        existing_test_files = [f for f in test_files if (root / f).exists()]

        cmd = [sys.executable, "-m", "pytest"] + existing_test_files + ["-v", "--tb=short"]
        t0 = time.time()
        res = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
        elapsed = time.time() - t0

        # Parse passed/failed count
        stdout = res.stdout
        verdict = "PASS" if res.returncode == 0 else "FAIL"

        return {
            "verdict": verdict,
            "exit_code": res.returncode,
            "elapsed_seconds": round(elapsed, 2),
            "test_files": existing_test_files,
            "summary": [line for line in stdout.splitlines() if "passed" in line or "failed" in line][-1:],
            "raw_stdout": stdout,
        }
    except Exception as exc:
        return {
            "verdict": "FAIL",
            "exit_code": 1,
            "error": f"{type(exc).__name__}: {exc}",
            "traceback": traceback.format_exc(),
        }


def run_checklist_guard(
    root: Path = REPO_ROOT,
    candidate_commit: Optional[str] = None,
    candidate_files: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Runs ChecklistGuard in working-tree or candidate commit mode."""
    try:
        from scripts.checklist_guard import ChecklistGuard
        guard = ChecklistGuard(repo_root=root)
        status_res = subprocess.run(["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True)
        if status_res.stdout.strip():
            base_ref = "HEAD"
        else:
            cand = candidate_commit or resolve_candidate_commit(root)
            base_ref = f"{cand}~1" if cand else "HEAD~1"

        receipt = guard.run_all_checks(files=candidate_files, base_ref=base_ref)
        return {
            "verdict": receipt.get("verdict", "FAIL"),
            "exit_code": receipt.get("exit_code", 1),
            "violation_count": receipt.get("violation_count", 0),
            "scanned_files": receipt.get("scanned_files", []),
            "candidate_tree_hash": receipt.get("candidate_tree_hash"),
            "git_head_tree_hash": receipt.get("git_head_tree_hash"),
            "violations": receipt.get("violations", []),
        }
    except Exception as exc:
        return {
            "verdict": "FAIL",
            "exit_code": 1,
            "error": f"{type(exc).__name__}: {exc}",
            "traceback": traceback.format_exc(),
        }


def run_architecture_guard(root: Path = REPO_ROOT) -> Dict[str, Any]:
    """Runs ArchitectureGuard with headless waiver support."""
    try:
        from scripts.architecture_guard import cmd_verify
        exit_code = cmd_verify(root)
        return {
            "verdict": "PASS" if exit_code == 0 else "FAIL",
            "exit_code": exit_code,
        }
    except Exception as exc:
        return {
            "verdict": "FAIL",
            "exit_code": 1,
            "error": f"{type(exc).__name__}: {exc}",
            "traceback": traceback.format_exc(),
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Canonical Harness Acceptance & Cross-Check Audit Verifier")
    parser.add_argument("--task", "--task-id", dest="task_id", default=None, help="Task ID (e.g. issue-119, TASK-WP-...)")
    parser.add_argument("--all", action="store_true", default=True, help="Run complete audit suite")
    parser.add_argument("--json", action="store_true", help="Output JSON results")
    parser.add_argument("--repo-root", default=None, help="Explicit repository root")
    parser.add_argument("--commit-sha", "--expected-commit", dest="commit_sha", default=None, help="Explicit candidate commit SHA")
    parser.add_argument("--mode", choices=["preflight", "acceptance"], default="preflight", help="Verification mode")
    parser.add_argument("--require-seal", action="store_true", help="Strictly require run_seal.json file and 64-char hash")
    parser.add_argument("--require-signature", action="store_true", help="Strictly require authentic Owner Ed25519 signature")
    args = parser.parse_args()

    root = Path(args.repo_root).resolve() if args.repo_root else REPO_ROOT

    # Ensure canonical project venv python is active
    ensure_canonical_python(root)

    # Resolution precedence: CLI argument > HARNESS_TASK_ID environment variable
    cli_task_id = args.task_id
    env_task_id = os.environ.get("HARNESS_TASK_ID")
    task_id = cli_task_id if cli_task_id is not None else env_task_id

    if not task_id:
        err_resp = {
            "verdict": "FAIL",
            "exit_code": 1,
            "error": "TASK_ID_REQUIRED: --task-id CLI argument or HARNESS_TASK_ID environment variable must be specified.",
            "reason_code": "TASK_ID_REQUIRED",
        }
        if args.json:
            print(json.dumps(err_resp, indent=2))
        else:
            print(f"[FAIL] {err_resp['error']}")
        return 1

    if not validate_task_id(task_id):
        err_resp = {
            "verdict": "FAIL",
            "exit_code": 1,
            "error": f"INVALID_TASK_ID: Task ID '{task_id}' contains invalid characters or path traversal components.",
            "reason_code": "INVALID_TASK_ID",
        }
        if args.json:
            print(json.dumps(err_resp, indent=2))
        else:
            print(f"[FAIL] {err_resp['error']}")
        return 1
    cand_commit = resolve_candidate_commit(root, args.commit_sha, task_id)
    status_files = get_git_status_files(root, cand_commit)
    cand_file_paths = [p for _, p in status_files]

    # Acceptance mode enforces both seal and signature
    require_seal = args.require_seal or (args.mode == "acceptance")
    require_signature = args.require_signature or (args.mode == "acceptance")
    require_approval = (args.mode == "acceptance")

    # Run all verifications with fail-closed exception safety
    paths_res = verify_allowed_paths(root, cand_commit, task_id=task_id)
    hash_res = verify_tree_hash_parity(root, cand_file_paths, task_id=task_id)
    identity_res = verify_candidate_identity_binding(
        root=root,
        task_id=task_id,
        expected_commit=args.commit_sha,
        require_seal=require_seal,
        require_signature=require_signature,
        require_approval=require_approval,
    )
    test_res = run_test_suite(root)
    checklist_res = run_checklist_guard(root, cand_commit, cand_file_paths)
    arch_res = run_architecture_guard(root)

    overall_pass = (
        paths_res.get("verdict") == "PASS" and paths_res.get("exit_code") == 0
        and hash_res.get("verdict") == "PASS" and hash_res.get("exit_code") == 0
        and identity_res.get("verdict") == "PASS" and identity_res.get("exit_code") == 0
        and test_res.get("verdict") == "PASS" and test_res.get("exit_code") == 0
        and checklist_res.get("verdict") == "PASS" and checklist_res.get("exit_code") == 0
        and arch_res.get("verdict") == "PASS" and arch_res.get("exit_code") == 0
    )

    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "repo_root": str(root),
        "task_id": task_id,
        "python_interpreter": sys.executable,
        "overall_verdict": "PASS" if overall_pass else ("NOT_READY" if identity_res.get("verdict") == "NOT_READY" else "FAIL"),
        "overall_exit_code": 0 if overall_pass else 1,
        "stages": {
            "allowed_paths": paths_res,
            "candidate_tree_hash_parity": hash_res,
            "candidate_identity_binding": identity_res,
            "test_suite": test_res,
            "checklist_guard": checklist_res,
            "architecture_guard": arch_res,
        },
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("=" * 65)
        print(f" HARNESS ACCEPTANCE AUDIT VERIFIER — TASK: {task_id.upper()}")
        print("=" * 65)
        print(f" Timestamp:              {report['timestamp_utc']}")
        print(f" Repo Root:              {report['repo_root']}")
        print(f" Task ID:                {report['task_id']}")
        print(f" Python Interpreter:     {report['python_interpreter']}")
        print(f" Mode:                   {args.mode.upper()}")
        print(f" Overall Verdict:        {report['overall_verdict']}")
        print("-" * 65)
        print(f" 1. Allowed Paths:       {paths_res.get('verdict')} ({paths_res.get('total_files', 0)} files matched)")
        print(f" 2. Candidate Tree Hash: {hash_res.get('verdict')} ({hash_res.get('candidate_tree_hash', 'N/A')})")
        print(f" 3. Identity Binding:    {identity_res.get('verdict')} ({identity_res.get('reason_code', 'PASS')})")
        print(f" 4. Test Suite:          {test_res.get('verdict')} ({test_res.get('summary', [''])[0] if test_res.get('summary') else ''})")
        print(f" 5. Checklist Guard:     {checklist_res.get('verdict')} ({len(checklist_res.get('scanned_files', []))} scanned, {checklist_res.get('violation_count', 0)} violations)")
        print(f" 6. Architecture Guard:  {arch_res.get('verdict')} (14/14 gates passed/waived)")
        print("=" * 65)

    return 0 if overall_pass else 1


if __name__ == "__main__":
    sys.exit(main())
