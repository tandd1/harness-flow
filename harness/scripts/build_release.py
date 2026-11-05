"""
Generic Release Build Engine

Accepts only a sealed release input file or input ID produced by prepare-input.
Resolves:
- release version
- source commit / tree hash
- recipe ID
- dependency/config hashes
- output candidate ID / build ID

No hardcoded version branches or version-specific scripts allowed.
"""
import sys
import os
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "harness" / "src"))

from nautilus_harness_runtime.application.release_workflow_service import ReleaseWorkflowService  # noqa: E402

def main():
    parser = argparse.ArgumentParser(description="Generic Release Candidate Builder")
    parser.add_argument("input_path", type=str, help="Path or ID of sealed release input JSON file")
    parser.add_argument("--builder-token", type=str, default=None, help="Builder authorization token")
    args = parser.parse_args()

    input_path = Path(args.input_path)
    if not input_path.exists():
        # Search in .harness-state/release_inputs for input_id or filename
        found = list((ROOT / ".harness-state" / "release_inputs").glob(f"*/input-{args.input_path}/release_input.json"))
        if found:
            input_path = found[0]
        else:
            print(f"❌ Sealed input file not found: {args.input_path}", file=sys.stderr)
            sys.exit(1)

    if args.builder_token:
        os.environ["HARNESS_RELEASE_BUILDER_TOKEN"] = args.builder_token

    service = ReleaseWorkflowService(ROOT)
    code = service.build_from_input(input_path)
    sys.exit(code)

if __name__ == "__main__":
    main()
