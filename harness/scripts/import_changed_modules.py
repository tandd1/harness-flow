import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "harness" / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "harness" / "src"))

from nautilus_harness_runtime.errors import PolicyViolationError  # noqa: E402
from nautilus_harness_runtime.git_service import GitService, is_runtime_transient  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Import smoke test for changed Python modules")
    parser.add_argument("--base-commit", default="", help="Base commit SHA for candidate diff")
    parser.add_argument("--run-dir", default="", help="Run directory containing prepare_receipt.json")
    args, _ = parser.parse_known_args()

    root = ROOT

    # 1. Load allowlisted safe modules
    contract_path = root / "harness" / "config" / "import_smoke_contract.yaml"
    safe_modules = set()
    if contract_path.exists():
        try:
            with open(contract_path, "r", encoding="utf-8") as f:
                contract_data = yaml.safe_load(f) or {}
            mods = contract_data.get("static_quality", {}).get("import_smoke", {}).get("modules", [])
            for m in mods:
                if m.get("import_safe"):
                    safe_modules.add(m.get("name"))
        except (OSError, yaml.YAMLError, ValueError) as e:
            print(f"[ERROR] Failed to parse import smoke contract: {e}", file=sys.stderr)
            return 1

    # 2. Resolve modified python files (fail-closed on git failure)
    base_commit = args.base_commit.strip()
    if not base_commit and args.run_dir:
        prep_path = Path(args.run_dir) / "prepare_receipt.json"
        if prep_path.exists():
            try:
                prep_data = json.loads(prep_path.read_text(encoding="utf-8"))
                base_commit = str(prep_data.get("git_commit") or "").strip()
            except (OSError, json.JSONDecodeError) as e:
                print(f"[ERROR] Failed to read prepare_receipt.json: {e}", file=sys.stderr)
                return 1

    py_files = []
    gs = GitService(root)
    if base_commit:
        try:
            snap = gs.collect_candidate_diff(base_commit)
            py_files = [
                f for f in snap.changed_files
                if f.endswith(".py") and (root / f).exists()
            ]
        except PolicyViolationError as e:
            print(f"[ERROR] Candidate diff resolution failed: {e}", file=sys.stderr)
            return 1
    else:
        res = subprocess.run(["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True)
        if res.returncode != 0:
            print(f"[ERROR] git status failed: {res.stderr}", file=sys.stderr)
            return 1

        for line in res.stdout.splitlines():
            if len(line) > 3 and not line.startswith("!!"):
                filepath = line[3:].strip().replace("\\", "/")
                if is_runtime_transient(filepath):
                    continue
                if filepath.endswith(".py") and (root / filepath).exists():
                    py_files.append(filepath)

    if not py_files:
        print("✓ No modified python files to smoke test.")
        return 0

    success = True
    for f in py_files:
        if f.startswith("harness/src/"):
            rel_parts = Path(f).relative_to("harness/src").parts
            module_name = ".".join(rel_parts)[:-3]
        elif f.startswith("src/"):
            rel_parts = Path(f).relative_to("src").parts
            module_name = ".".join(rel_parts)[:-3]
        else:
            module_name = Path(f).stem

        if module_name not in safe_modules:
            print(f"Skipping dynamic import check for non-allowlisted module: {module_name} ({f})")
            continue

        print(f"Smoke testing import of: {module_name} ({f}) in isolated subprocess...")

        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["HTTP_PROXY"] = "http://127.0.0.1:9999"
        env["HTTPS_PROXY"] = "http://127.0.0.1:9999"

        cmd = [
            sys.executable,
            "-c",
            f"import sys; sys.path.insert(0, r'{root}/harness/src'); sys.path.insert(0, r'{root}/src'); import {module_name}",
        ]

        try:
            res_sub = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=5)
            if res_sub.returncode == 0:
                print(f"  ✓ Imported successfully as {module_name}")
            else:
                print(f"  ❌ Import failed for {module_name}: Return code {res_sub.returncode}")
                print(f"  Stderr:\n{res_sub.stderr}")
                success = False
        except subprocess.TimeoutExpired:
            print(f"  ❌ Import TIMEOUT for {module_name}")
            success = False
        except (OSError, subprocess.SubprocessError) as ex:
            print(f"  ❌ Subprocess run failed: {ex}")
            success = False

    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
