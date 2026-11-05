"""
tools/harness/ci_package_evidence.py
Packages all generated evidence receipts in reports/ into authoritative_evidence_index.json
with cryptographic SHA-256 digests for Tier-C acceptance reconciliation.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path


def main() -> int:
    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    index = {}
    for entry in sorted(reports_dir.glob("*.json")):
        if entry.name in ("authoritative_evidence_index.json", "acceptance_reconciliation_receipt.json"):
            continue
        content = entry.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        index[entry.name] = digest

    out_file = reports_dir / "authoritative_evidence_index.json"
    out_file.write_text(json.dumps(index, indent=2), encoding="utf-8")

    print(f"[PASS] Packaged {len(index)} authoritative evidence receipts into {out_file}:")
    for name, sha in index.items():
        print(f"       - {name}: {sha[:16]}...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
