import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

def test_verify_binary_build_contract():
    """Verify that verify binary-build compiles into build/diagnostics/ without polluting candidate_registry.yaml."""
    registry_file = ROOT / "build" / "candidates" / "NHR-1.1.18" / "candidate_registry.yaml"
    before_content = registry_file.read_text(encoding="utf-8") if registry_file.exists() else None

    # Run verify binary-build
    cli_bin = ROOT / "scripts" / "bin" / "harness-cli.exe"
    res = subprocess.run(
        [str(cli_bin), "verify", "binary-build"],
        capture_output=True,
        text=True,
        cwd=str(ROOT)
    )
    assert res.returncode == 0
    assert "Diagnostic Binary successfully built" in res.stdout or "built successfully" in res.stdout

    # Verify output binary exists
    bin_path = ROOT / "build" / "diagnostics" / "nautilus-harness-runtime.exe"
    assert bin_path.exists()

    # Verify candidate_registry.yaml was not changed or polluted
    after_content = registry_file.read_text(encoding="utf-8") if registry_file.exists() else None
    assert before_content == after_content, "verify binary-build MUST NOT modify candidate_registry.yaml!"

def test_verify_binary_e2e_contract():
    """Verify that verify binary-e2e executes cleanly on diagnostic binary."""
    cli_bin = ROOT / "scripts" / "bin" / "harness-cli.exe"
    res = subprocess.run(
        [str(cli_bin), "verify", "binary-e2e"],
        capture_output=True,
        text=True,
        cwd=str(ROOT)
    )
    assert res.returncode == 0
    assert "Verification PASSED" in res.stdout
