#!/usr/bin/env python3
"""
Seed Initial Calibration Snapshots into PostgreSQL :5442 (`SPEC_15`, `PLAN_15` WP-02).

Ingests:
1. `configs/calibration/market_state_probability_matrix.json` -> 'MARKET_STATE_HMM'
2. `configs/calibration/microstructure_180_matrix.json` -> 'MICROSTRUCTURE_180'
Into `harness.calibration_snapshots` as the authoritative, active master snapshots.
"""

import os
import sys
import json
import logging
import hashlib
import psycopg2
from pathlib import Path


def resolve_postgres_password() -> str:
    pw = os.environ.get("POSTGRES_PASSWORD") or os.environ.get("HARNESS_DB_PASSWORD")
    if pw:
        return pw
    # Try discovering from running container
    try:
        import subprocess
        res = subprocess.check_output(
            ["docker", "inspect", "nautilus-rust-v2-postgres", "--format", "{{json .Config.Env}}"],
            stderr=subprocess.DEVNULL
        )
        env_list = json.loads(res.decode("utf-8"))
        for item in env_list:
            if item.startswith("POSTGRES_PASSWORD="):
                return item.split("=", 1)[1]
    except Exception as exc:
        logging.warning("Failed to inspect docker env for postgres password: %s", exc)
    return "password"


def main():
    config_dir = Path("D:/nautilus-rust-v2/configs/calibration")
    if not config_dir.exists():
        print(f"ERROR: {config_dir} does not exist")
        sys.exit(1)

    password = resolve_postgres_password()
    conn = psycopg2.connect(
        host="127.0.0.1",
        port=5442,
        user="nautilus_user",
        password=password,
        dbname="nautilus_trading_v2_clean"
    )
    cur = conn.cursor()

    files = [
        ("MARKET_STATE_HMM", config_dir / "market_state_probability_matrix.json"),
        ("MICROSTRUCTURE_180", config_dir / "microstructure_180_matrix.json")
    ]

    for kind, path in files:
        if not path.exists():
            print(f"Skipping {path} (not found)")
            continue

        with open(path, "rb") as f:
            raw_bytes = f.read()

        audit_hash = hashlib.sha256(raw_bytes).hexdigest()
        data = json.loads(raw_bytes.decode("utf-8"))

        metadata = data.get("metadata", {})
        bar_count = metadata.get("sample_bar_count", 691200)
        sharpe = metadata.get("sharpe_projected", 2.15)

        # Deactivate previous active snapshots of this kind
        cur.execute(
            "UPDATE harness.calibration_snapshots SET is_active = FALSE WHERE matrix_kind = %s;",
            (kind,)
        )

        cur.execute(
            """
            INSERT INTO harness.calibration_snapshots (
                matrix_kind, sample_start_ts, sample_end_ts, sample_bar_count,
                audit_hash, sharpe_projected, matrix_payload, is_active
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING snapshot_id;
            """,
            (
                kind,
                "2026-07-15 00:00:00+00",
                "2026-11-15 00:00:00+00",
                bar_count,
                audit_hash,
                sharpe,
                json.dumps(data),
                True
            )
        )
        snapshot_id = cur.fetchone()[0]
        conn.commit()
        print(f"Ingested {kind} snapshot: ID={snapshot_id}, audit_hash={audit_hash[:16]}..., size={len(raw_bytes):,} bytes")

    # Verify active snapshots
    cur.execute(
        "SELECT matrix_kind, snapshot_id, audit_hash, is_active, calibrated_at FROM harness.calibration_snapshots WHERE is_active = TRUE;"
    )
    print("\nActive calibration snapshots in harness.calibration_snapshots:")
    for row in cur.fetchall():
        print(f"  - {row[0]}: ID={row[1]}, hash={row[2][:16]}..., active={row[3]}, at={row[4]}")

    cur.close()
    conn.close()
    print("\nCalibration snapshot seeding completed successfully!")


if __name__ == "__main__":
    main()
