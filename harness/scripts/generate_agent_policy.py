#!/usr/bin/env python3
"""
harness/scripts/generate_agent_policy.py

Thin developer convenience CLI for agent policy synchronization.
Delegates all operations to the canonical runtime service:
nautilus_harness_runtime.application.agent_policy_service.AgentPolicyService.
"""

import sys
import argparse
from pathlib import Path

# Add harness/src to sys.path so the packaged runtime module can be imported
ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = ROOT / "harness" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from nautilus_harness_runtime.application.agent_policy_service import AgentPolicyService  # noqa: E402



def generate_policy_block(root: Path = None) -> bool:
    """Developer helper: synchronize redirect files."""
    if root is None:
        root = ROOT
    service = AgentPolicyService(root)
    return service.generate()


def verify_policy_block(root: Path = None) -> bool:
    """Developer helper: verify agent policy drift."""
    if root is None:
        root = ROOT
    service = AgentPolicyService(root)
    ok, errors = service.verify()
    if not ok:
        for err in errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return False
    print("✓ All agent policy files & redirects verified with zero drift.")
    return True


def main():
    parser = argparse.ArgumentParser(description="Synchronize and verify agent policy thin redirects.")
    parser.add_argument("--check", action="store_true", help="Check for drift without writing files.")
    args = parser.parse_args()

    root = ROOT
    if args.check:
        return 0 if verify_policy_block(root) else 1
    else:
        return 0 if generate_policy_block(root) else 1


if __name__ == "__main__":
    sys.exit(main())



