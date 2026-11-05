"""
tools/harness/verify_red_green.py

Baseline-Aware Red-Green Runner (GASD-P v2.3.1).
Proves that new/modified tests legitimately fail against baseline code (RED)
with authentic assertion failure (VALID_RED_EVIDENCE) and pass against candidate code (GREEN).
Rejects fake/tautological tests and infrastructure-induced red failures.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class RedGreenVerificationError(RuntimeError):
    """Raised when Red-Green verification encounters an unrecoverable error."""
    pass


class RedGreenVerifier:
    """
    Automated Red-Green Machine Gate.
    Verifies that a test exhibits authentic RED failure on baseline and GREEN pass on candidate.
    """

    INFRASTRUCTURE_ERROR_PATTERNS = [
        r"OperationalError",
        r"ConnectionRefusedError",
        r"psycopg2\.OperationalError",
        r"redis\.exceptions\.ConnectionError",
        r"CREDENTIAL_AUTHENTICATION_REQUIRED",
        r"password authentication failed",
        r"No such file or directory",
        r"ModuleNotFoundError",
        r"ImportError",
        r"SyntaxError",
        r"IndentationError",
    ]

    ASSERTION_ERROR_PATTERNS = [
        r"AssertionError",
        r"assert\s+",
        r"FAILED\s+.*::test_.*-\s*AssertionError",
        r"pytest\.fail",
    ]

    def __init__(
        self,
        test_target: str,
        baseline_ref: Optional[str] = None,
        candidate_ref: Optional[str] = None,
        run_dir: Optional[Path] = None,
        task_id: Optional[str] = None,
        repo_root: Optional[Path] = None,
    ):
        self.test_target = test_target
        self.baseline_ref = baseline_ref or "HEAD~1"
        self.candidate_ref = candidate_ref or "HEAD"
        self.run_dir = Path(run_dir) if run_dir else Path("reports")
        self.task_id = task_id or "unspecified_task"
        self.repo_root = Path(repo_root) if repo_root else Path.cwd()

    def classify_failure(self, output: str, exit_code: int) -> Tuple[str, str]:
        """
        Classify test failure output into Error Taxonomy:
        - VALID_RED_EVIDENCE: Authentic test assertion failure.
        - INFRASTRUCTURE_ERROR: Database, network, redis, or environment failure.
        - SYNTAX_OR_IMPORT_ERROR: Syntax, module not found, or packaging error.
        - UNCLASSIFIED_FAILURE: Other unknown runtime exception.
        """
        if exit_code == 0:
            return "NO_FAILURE", "Test passed unexpectedly"

        # Check for infrastructure/credential errors first (fail-closed)
        for pattern in self.INFRASTRUCTURE_ERROR_PATTERNS:
            if re.search(pattern, output, re.IGNORECASE):
                if any(x in pattern for x in ["SyntaxError", "IndentationError", "ImportError", "ModuleNotFoundError"]):
                    return "SYNTAX_OR_IMPORT_ERROR", f"Matched syntax/import error pattern: {pattern}"
                return "INFRASTRUCTURE_ERROR", f"Matched infrastructure error pattern: {pattern}"

        # Check for genuine assertion failures
        for pattern in self.ASSERTION_ERROR_PATTERNS:
            if re.search(pattern, output):
                return "VALID_RED_EVIDENCE", f"Matched assertion error pattern: {pattern}"

        return "UNCLASSIFIED_FAILURE", "Failure output did not match recognized assertion patterns"

    def run_command(self, cmd: List[str], cwd: Path) -> Tuple[int, str]:
        """Execute test command safely and capture output."""
        try:
            env = os.environ.copy()
            # Set PYTHONPATH to include harness/src and current dir
            python_path = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{cwd / 'harness' / 'src'}{os.pathsep}{cwd}{os.pathsep}{python_path}"
            res = subprocess.run(
                cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            combined_output = f"{res.stdout}\n{res.stderr}".strip()
            return res.returncode, combined_output
        except subprocess.TimeoutExpired:
            return 124, "COMMAND_TIMED_OUT: Test execution exceeded 120s limit"
        except Exception as err:
            return 1, f"SUBPROCESS_EXECUTION_ERROR: {err}"

    def run_baseline_in_worktree(self, baseline_ref: str, test_file_relative: str) -> Tuple[int, str]:
        """
        Create an ephemeral git worktree at baseline_ref, copy the new test file into it,
        and run pytest to observe pre-fix behavior.
        """
        worktree_dir = self.repo_root / ".worktrees" / f"rg-baseline-{os.getpid()}"
        worktree_dir.parent.mkdir(parents=True, exist_ok=True)

        try:
            # 1. Add ephemeral worktree
            add_res = subprocess.run(
                ["git", "worktree", "add", "--detach", str(worktree_dir), baseline_ref],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
            )
            if add_res.returncode != 0:
                raise RedGreenVerificationError(
                    f"GIT_WORKTREE_ADD_FAILED: {add_res.stderr.strip() or add_res.stdout.strip()}"
                )

            # 2. Copy target test file into baseline worktree
            src_test_file = self.repo_root / test_file_relative
            if not src_test_file.exists():
                raise RedGreenVerificationError(f"TEST_FILE_NOT_FOUND: {src_test_file}")

            dest_test_file = worktree_dir / test_file_relative
            dest_test_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_test_file, dest_test_file)

            # 3. Execute pytest in baseline worktree
            cmd = ["pytest", test_file_relative, "-v"]
            exit_code, output = self.run_command(cmd, cwd=worktree_dir)
            return exit_code, output

        finally:
            # 4. Teardown worktree cleanly
            if worktree_dir.exists():
                subprocess.run(
                    ["git", "worktree", "remove", "--force", str(worktree_dir)],
                    cwd=self.repo_root,
                    capture_output=True,
                )
                if worktree_dir.exists():
                    shutil.rmtree(worktree_dir, ignore_errors=True)

    def verify(
        self,
        baseline_override: Optional[Tuple[int, str]] = None,
        candidate_override: Optional[Tuple[int, str]] = None,
    ) -> Dict[str, Any]:
        """
        Execute full Red-Green Verification:
        1. Run test against baseline (or use baseline_override for testing).
        2. Classify baseline failure taxonomy (must be VALID_RED_EVIDENCE).
        3. Run test against candidate (or use candidate_override for testing).
        4. Validate candidate pass (exit_code == 0).
        5. Generate cryptographic red_green_receipt.json.
        """
        # Resolve test file from test target (e.g. tests/foo.py::test_bar -> tests/foo.py)
        test_file_relative = self.test_target.split("::")[0].strip()

        # Step 1: Baseline Execution (RED)
        if baseline_override is not None:
            baseline_exit, baseline_output = baseline_override
        else:
            baseline_exit, baseline_output = self.run_baseline_in_worktree(
                self.baseline_ref, test_file_relative
            )

        taxonomy, taxonomy_reason = self.classify_failure(baseline_output, baseline_exit)

        # Step 2: Evaluate RED Validity
        if baseline_exit == 0:
            red_valid = False
            verdict = "REJECTED_TAUTOLOGY"
            reason = "Test passed on baseline code before candidate changes (tautological / no-op test)"
        elif taxonomy != "VALID_RED_EVIDENCE":
            red_valid = False
            verdict = f"REJECTED_{taxonomy}"
            reason = f"Baseline test failed with invalid error taxonomy: {taxonomy} ({taxonomy_reason})"
        else:
            red_valid = True
            verdict = "PENDING_GREEN"
            reason = f"Authentic Red failure verified: {taxonomy_reason}"

        # Step 3: Candidate Execution (GREEN)
        if red_valid:
            if candidate_override is not None:
                candidate_exit, candidate_output = candidate_override
            else:
                cmd = ["pytest", self.test_target, "-v"]
                candidate_exit, candidate_output = self.run_command(cmd, cwd=self.repo_root)

            if candidate_exit != 0:
                verdict = "REJECTED_GREEN_FAILED"
                reason = f"Candidate test failed to pass (exit code {candidate_exit})"
            else:
                verdict = "PASS"
                reason = "Authentic Red-Green progression verified: Baseline failed with assertion error, Candidate passed with exit code 0"
        else:
            candidate_exit = None
            candidate_output = None

        receipt = {
            "receipt_type": "RED_GREEN_VERIFICATION",
            "task_id": self.task_id,
            "test_target": self.test_target,
            "baseline_ref": self.baseline_ref,
            "candidate_ref": self.candidate_ref,
            "verdict": verdict,
            "is_valid_progression": (verdict == "PASS"),
            "reason": reason,
            "baseline_result": {
                "exit_code": baseline_exit,
                "error_taxonomy": taxonomy,
                "taxonomy_reason": taxonomy_reason,
                "output_snippet": baseline_output[:2000] if baseline_output else "",
            },
            "candidate_result": {
                "exit_code": candidate_exit,
                "verdict": "PASS" if candidate_exit == 0 else "FAIL",
                "output_snippet": candidate_output[:2000] if candidate_output else "",
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        # Step 5: Save receipt
        self.run_dir.mkdir(parents=True, exist_ok=True)
        receipt_path = self.run_dir / "red_green_receipt.json"
        receipt_path.write_text(json.dumps(receipt, indent=2), encoding="utf-8")

        return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description="GASD-P Baseline-Aware Red-Green Runner")
    parser.add_argument("--test", required=True, help="Test target (e.g. tests/unit/test_foo.py or tests/foo.py::test_bar)")
    parser.add_argument("--baseline", default="HEAD~1", help="Baseline git ref (default: HEAD~1)")
    parser.add_argument("--candidate", default="HEAD", help="Candidate git ref (default: HEAD)")
    parser.add_argument("--run-dir", help="Run directory to output receipt (default: reports)")
    parser.add_argument("--task", default="unspecified_task", help="Task ID")
    parser.add_argument("--json", action="store_true", help="Output result as JSON")

    args = parser.parse_args()

    verifier = RedGreenVerifier(
        test_target=args.test,
        baseline_ref=args.baseline,
        candidate_ref=args.candidate,
        run_dir=Path(args.run_dir) if args.run_dir else None,
        task_id=args.task,
    )

    try:
        receipt = verifier.verify()
    except Exception as err:
        print(f"[RED_GREEN_ERROR] {err}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        print(f"============================================================")
        print(f" Red-Green Verification: {args.test}")
        print(f" Verdict:                {receipt['verdict']}")
        print(f" Valid Progression:      {receipt['is_valid_progression']}")
        print(f" Baseline Taxonomy:      {receipt['baseline_result']['error_taxonomy']}")
        print(f" Candidate Exit Code:    {receipt['candidate_result']['exit_code']}")
        print(f" Reason:                 {receipt['reason']}")
        print(f" Receipt Path:           {verifier.run_dir / 'red_green_receipt.json'}")
        print(f"============================================================")

    return 0 if receipt["is_valid_progression"] else 1


if __name__ == "__main__":
    sys.exit(main())
