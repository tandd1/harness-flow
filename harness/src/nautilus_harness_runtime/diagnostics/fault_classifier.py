"""
platform/nautilus_harness_runtime/diagnostics/fault_classifier.py
"""
import json
import logging
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("harness.runtime.diagnostics")


@dataclass(frozen=True)
class TestFailure:
    __test__ = False
    test_name: str
    file_path: str
    line_number: Optional[int]
    failure_reason: str
    diff_expected: Optional[str]
    diff_actual: Optional[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DiagnosticReport:
    task_id: str
    stage_name: str
    failure_category: str
    test_failures: List[TestFailure]
    raw_error_summary: str
    suggested_scope: List[str]
    clean_slate_eligible: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "stage_name": self.stage_name,
            "failure_category": self.failure_category,
            "test_failures": [f.to_dict() for f in self.test_failures],
            "raw_error_summary": self.raw_error_summary,
            "suggested_scope": list(self.suggested_scope),
            "clean_slate_eligible": self.clean_slate_eligible,
        }


class DeterministicFaultClassifier:
    """
    Classifies test failures, syntax errors, and runtime exceptions deterministically.
    """

    @classmethod
    def classify(
        cls,
        task_id: str,
        stage_name: str,
        stdout: str,
        stderr: str,
        allowed_paths: Optional[List[str]] = None,
        run_dir: Optional[Path] = None,
    ) -> DiagnosticReport:
        stdout_str = stdout or ""
        stderr_str = stderr or ""
        combined = f"{stdout_str}\n{stderr_str}"

        # 1. Parse Pytest Failures
        test_failures = cls._parse_pytest_failures(stdout_str, stderr_str)

        # 2. Identify Failure Category
        failure_category = cls._identify_category(combined, test_failures)

        # 3. Build suggested scope from failed tests
        failed_files = sorted(list({f.file_path for f in test_failures if f.file_path}))
        suggested_scope = failed_files

        # 4. Clean slate eligibility
        clean_slate_eligible = (
            failure_category in ("ASSERTION_FAILURE", "TYPE_ERROR", "SYNTAX_ERROR", "IMPORT_ERROR")
            or bool(test_failures)
        ) and failure_category != "TIMEOUT"

        # 5. Raw error summary
        raw_error_summary = cls._extract_raw_summary(stdout_str, stderr_str, test_failures)

        report = DiagnosticReport(
            task_id=task_id,
            stage_name=stage_name,
            failure_category=failure_category,
            test_failures=test_failures,
            raw_error_summary=raw_error_summary,
            suggested_scope=suggested_scope,
            clean_slate_eligible=clean_slate_eligible,
        )

        # 6. Save diagnostic report if run_dir provided
        if run_dir:
            try:
                rd = Path(run_dir)
                rd.mkdir(parents=True, exist_ok=True)
                report_path = rd / "diagnostic_report.json"
                report_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
                log.info("✓ Diagnostic report written to: %s", report_path)
            except Exception as ex:
                log.warning("Failed to write diagnostic_report.json: %s", ex)

        return report

    @classmethod
    def _parse_pytest_failures(cls, stdout: str, stderr: str) -> List[TestFailure]:
        combined = f"{stdout}\n{stderr}"
        failures: List[TestFailure] = []
        seen_keys = set()

        # Primary pattern: FAILED <path>::<test_name> - <reason>
        # e.g., FAILED tests/unit/test_foo.py::test_bar - AssertionError: assert 1 == 2
        summary_pattern = re.compile(
            r"^FAILED\s+([^:\s]+)::(\S+?)(?:\s+-\s+(.+))?$",
            re.MULTILINE,
        )

        for match in summary_pattern.finditer(combined):
            file_path = match.group(1).strip()
            test_name = match.group(2).strip()
            reason = match.group(3).strip() if match.group(3) else ""

            key = (file_path, test_name)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            diff_expected, diff_actual = cls._extract_diff(reason, combined, file_path, test_name)
            line_num = cls._extract_line_number(combined, file_path, test_name)

            if not reason:
                reason = "AssertionError" if diff_expected is not None else "Test failed"

            failures.append(
                TestFailure(
                    test_name=test_name,
                    file_path=file_path,
                    line_number=line_num,
                    failure_reason=reason,
                    diff_expected=diff_expected,
                    diff_actual=diff_actual,
                )
            )

        # Secondary fallback: if no summary line matched, inspect traceback blocks
        # e.g. E   AssertionError: assert 10 == 42
        if not failures:
            fallback_pattern = re.compile(
                r"E\s+AssertionError:\s+assert\s+(.+?)\s*==\s*(.+)",
                re.MULTILINE,
            )
            for m in fallback_pattern.finditer(combined):
                diff_actual = m.group(1).strip()
                diff_expected = m.group(2).strip()
                # Try finding file and line around this match
                file_match = re.search(r"([a-zA-Z0-9_\-\./\\]+\.py):(\d+)", combined)
                file_path = file_match.group(1) if file_match else "unknown"
                line_num = int(file_match.group(2)) if file_match else None

                name_match = re.search(r"(?:def\s+(test_\w+)|_{3,}\s*(test_\w+)\s*_{3,})", combined)
                test_name = (
                    name_match.group(1) or name_match.group(2)
                    if name_match
                    else "unknown_test"
                )

                failures.append(
                    TestFailure(
                        test_name=test_name,
                        file_path=file_path,
                        line_number=line_num,
                        failure_reason=f"AssertionError: assert {diff_actual} == {diff_expected}",
                        diff_expected=diff_expected,
                        diff_actual=diff_actual,
                    )
                )
                break

        return failures

    @classmethod
    def _extract_diff(
        cls, reason: str, combined: str, file_path: str, test_name: str
    ) -> tuple[Optional[str], Optional[str]]:
        # Check in reason first: "assert 10 == 42"
        m = re.search(r"assert\s+(.+?)\s*==\s*(.+)", reason)
        if m:
            return m.group(2).strip(), m.group(1).strip()

        # Otherwise look in traceback for this specific test
        # E   AssertionError: assert (.+) == (.+)
        tb_pattern = re.compile(r"E\s+AssertionError:\s+assert\s+(.+?)\s*==\s*(.+)")
        m_tb = tb_pattern.search(combined)
        if m_tb:
            return m_tb.group(2).strip(), m_tb.group(1).strip()

        return None, None

    @classmethod
    def _extract_line_number(cls, combined: str, file_path: str, test_name: str) -> Optional[int]:
        # Look for file_path:(\d+): in output
        fn_pattern = re.compile(rf"{re.escape(file_path)}:(\d+)")
        m = fn_pattern.search(combined)
        if m:
            return int(m.group(1))

        # Look for basename:(\d+)
        base = Path(file_path).name
        m_base = re.search(rf"{re.escape(base)}:(\d+)", combined)
        if m_base:
            return int(m_base.group(1))

        # Look for File "...", line (\d+)
        m_file = re.search(rf'File\s+"[^"]*{re.escape(base)}",\s+line\s+(\d+)', combined)
        if m_file:
            return int(m_file.group(1))

        return None

    @classmethod
    def _identify_category(cls, combined: str, test_failures: List[TestFailure]) -> str:
        text_lower = combined.lower()

        # 1. TIMEOUT
        if "timed out" in text_lower or "timeoutexpired" in text_lower or "timeout" in text_lower and "command execution timed out" in text_lower:
            return "TIMEOUT"

        # 2. SYNTAX_ERROR
        if "syntaxerror:" in text_lower or "syntaxerror" in combined:
            return "SYNTAX_ERROR"

        # 3. IMPORT_ERROR
        if "importerror:" in text_lower or "modulenotfounderror:" in text_lower:
            return "IMPORT_ERROR"

        # 4. Check test_failures reasons
        for f in test_failures:
            r_lower = f.failure_reason.lower()
            if "assertionerror" in r_lower or "assert " in r_lower:
                return "ASSERTION_FAILURE"
            if "typeerror" in r_lower:
                return "TYPE_ERROR"
            if "syntaxerror" in r_lower:
                return "SYNTAX_ERROR"
            if "importerror" in r_lower or "modulenotfounderror" in r_lower:
                return "IMPORT_ERROR"

        # 5. Fallback in combined text
        if "assertionerror:" in text_lower or "assertionerror" in text_lower:
            return "ASSERTION_FAILURE"
        if "typeerror:" in text_lower or "typeerror" in text_lower:
            return "TYPE_ERROR"

        if test_failures:
            return "ASSERTION_FAILURE"

        return "UNKNOWN_FAILURE"

    @classmethod
    def _extract_raw_summary(
        cls, stdout: str, stderr: str, test_failures: List[TestFailure]
    ) -> str:
        if test_failures:
            summaries = [f"{f.test_name}: {f.failure_reason}" for f in test_failures[:5]]
            return "; ".join(summaries)

        # Check stderr lines
        for line in (stderr or "").splitlines():
            line_s = line.strip()
            if line_s and any(
                err in line_s
                for err in [
                    "Error",
                    "Exception",
                    "SyntaxError",
                    "ImportError",
                    "TypeError",
                    "FAILED",
                ]
            ):
                return line_s[:200]

        # Check stdout lines
        for line in (stdout or "").splitlines():
            line_s = line.strip()
            if line_s and any(
                err in line_s
                for err in [
                    "Error",
                    "Exception",
                    "SyntaxError",
                    "ImportError",
                    "TypeError",
                    "FAILED",
                ]
            ):
                return line_s[:200]

        return (stderr.strip() or stdout.strip() or "Unknown error")[:200]
