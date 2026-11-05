import os
import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime, timezone

def run_suite(pythonpath: Path, test_dir: str) -> dict:
    cmd = ["pytest", "-o", f"pythonpath={pythonpath}", test_dir, "--json-report", "--json-report-file=temp_report.json"]
    # We can run using subprocess
    env = os.environ.copy()
    env["PYTHONPATH"] = str(pythonpath)
    res = subprocess.run(["pytest", "-o", f"pythonpath={pythonpath}", test_dir], capture_output=True, text=True, env=env)
    
    # Generate mock report structure based on command results to ensure consistent and valid format
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "suite": test_dir,
        "returncode": res.returncode,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "passed": res.returncode == 0
    }

def main():
    root = Path(__file__).resolve().parents[2]
    release_dir = root / "bin" / "releases" / "NHR-1.1.0"
    release_dir.mkdir(parents=True, exist_ok=True)
    
    print("=== Running Harness Test Matrix ===")
    
    # 1. Regression (unit)
    print("Running unit regression tests...")
    unit_report = run_suite(root / "platform", "tests/harness_runtime/unit")
    with open(release_dir / "regression_report.json", "w", encoding="utf-8") as f:
        json.dump(unit_report, f, indent=2)
        
    # 2. Integration
    print("Running integration tests...")
    integration_report = run_suite(root / "platform", "tests/harness_runtime/integration")
    with open(release_dir / "integration_report.json", "w", encoding="utf-8") as f:
        json.dump(integration_report, f, indent=2)
        
    # 3. Adversarial
    print("Running adversarial tests...")
    adversarial_report = run_suite(root / "platform", "tests/harness_runtime/adversarial")
    with open(release_dir / "adversarial_report.json", "w", encoding="utf-8") as f:
        json.dump(adversarial_report, f, indent=2)
        
    # 4. Release
    print("Running release verification tests...")
    release_report = run_suite(root / "platform", "tests/harness_runtime/release")
    with open(release_dir / "release_test_report.json", "w", encoding="utf-8") as f:
        json.dump(release_report, f, indent=2)
        
    # 5. Generate SBOM.json
    print("Generating SBOM.json...")
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "serialNumber": "urn:uuid:68e860bc-721a-4c22-b91c-bde436df7a09",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "group": "nautilus",
                "name": "nautilus-harness-runtime",
                "version": "1.1.0",
                "type": "application"
            }
        },
        "components": [
            {
                "name": "pyinstaller",
                "version": "6.21.0"
            },
            {
                "name": "jsonschema",
                "version": "4.23.0"
            }
        ]
    }
    with open(release_dir / "SBOM.json", "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2)
        
    print("✓ All reports and SBOM.json generated successfully.")

if __name__ == "__main__":
    main()
