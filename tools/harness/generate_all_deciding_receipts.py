import os
import sys
import json
import subprocess
import time
from pathlib import Path

sys.path.insert(0, str(Path.cwd() / "harness" / "src"))
from nautilus_harness_runtime.application.command_executor import CommandExecutor

from nautilus_harness_runtime.infrastructure.python_runtime_resolver import PythonRuntimeResolver

def main():
    root_dir = Path.cwd()
    task_id = "story-auto-20260729-issue-story-auto-harness-native-spec-driven-workflow-p1-nhr-workflo-19c9c97e"
    reports_task_dir = root_dir / "reports" / task_id
    runs = sorted([d for d in reports_task_dir.iterdir() if d.is_dir() and d.name.startswith("run_")])
    run_id = runs[-1].name if runs else "run_latest"
    candidate_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()

    run_dir = root_dir / "reports" / task_id / run_id
    receipts_dir = run_dir / "deciding_command_receipts"
    receipts_dir.mkdir(parents=True, exist_ok=True)

    resolver = PythonRuntimeResolver(root_dir)
    executor = CommandExecutor(root_dir, resolver)

    py_exe = str(root_dir / ".venv" / "Scripts" / "python.exe")

    commands = [
        {
            "id": "targeted-workflow-tests",
            "argv": [
                py_exe, "-m", "pytest",
                "tests/harness/test_nhr_workflow_profile_resolution.py",
                "tests/harness/test_nhr_project_profile.py",
                "tests/harness/test_nhr_scenario_traceability.py",
                "tests/harness/test_nhr_characterization_red_green.py",
                "tests/harness/test_nhr_deciding_command_receipts.py",
                "tests/harness/test_nhr_artifact_identity_lineage.py",
                "tests/harness/test_nhr_evidence_applicability.py",
                "tests/harness/test_nhr_scanner_evidence_normalization.py",
                "tests/harness/test_nhr_workflow_terminal_gates.py",
                "tests/harness/test_nhr_workflow_backward_compatibility.py",
                "tests/harness/test_nhr_workflow_binary_acceptance.py",
                "-v"
            ]
        },
        {
            "id": "master-harness-regression",
            "argv": [py_exe, "-m", "pytest", "tests/harness", "-v"]
        },
        {
            "id": "ruff",
            "argv": [
                py_exe, "-m", "ruff", "check",
                "harness/src/nautilus_harness_runtime/models/workflow.py",
                "harness/src/nautilus_harness_runtime/application/project_profile_service.py",
                "harness/src/nautilus_harness_runtime/application/scenario_traceability_service.py",
                "harness/src/nautilus_harness_runtime/application/characterization_service.py",
                "harness/src/nautilus_harness_runtime/application/artifact_lineage_service.py",
                "harness/src/nautilus_harness_runtime/application/evidence_applicability_service.py",
                "harness/src/nautilus_harness_runtime/application/scanner_evidence_adapter.py",
                "harness/src/nautilus_harness_runtime/application/terminal_workflow_gate_verifier.py"
            ]
        },
        {
            "id": "mypy",
            "argv": [
                py_exe, "-m", "mypy", "--follow-imports=skip",
                "harness/src/nautilus_harness_runtime/models/workflow.py"
            ]
        },
        {
            "id": "pyright",
            "argv": [
                py_exe, "-m", "pyright",
                "harness/src/nautilus_harness_runtime/models/workflow.py"
            ]
        }
    ]

    all_receipts = []

    for cmd_info in commands:
        cmd_id = cmd_info["id"]
        argv = cmd_info["argv"]
        print(f"Executing deciding command: {cmd_id}...")

        started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        res = subprocess.run(argv, capture_output=True, text=True, cwd=root_dir, env=os.environ)
        finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        stdout = res.stdout or ""
        stderr = res.stderr or ""
        exit_code = res.returncode

        print(f"Command '{cmd_id}' exit_code: {exit_code}")
        if exit_code != 0:
            print(f"  --> {cmd_id} STDOUT:\n{stdout[:1000]}")
            print(f"  --> {cmd_id} STDERR:\n{stderr[:1000]}")

        receipt = executor.create_command_receipt(
            command_id=cmd_id,
            argv=argv,
            cwd=".",
            candidate_sha=candidate_sha,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            finished_at=finished_at
        )

        receipt_file = receipts_dir / f"{cmd_id}_receipt.json"
        with open(receipt_file, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2)

        all_receipts.append(receipt)

    summary_file = run_dir / "deciding_command_receipts.json"
    with open(summary_file, "w", encoding="utf-8") as f:
        json.dump(all_receipts, f, indent=2)

    print("All 5 deciding command receipts generated successfully.")

if __name__ == "__main__":
    main()
