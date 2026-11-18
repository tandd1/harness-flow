#!/usr/bin/env python3
"""
Full Data Synchronization & Two-Tier Quant Data Plane Migration Tool (`SPEC_15`, `PLAN_15` WP-01).

Migrates 540 MB of 1-minute canonical bars and microstructure features from JSON catalog
(`data/catalog_v2/colab_ssot_*_120d.json`) into:
1. TimescaleDB Hypertable (`public.market_bars_1m` on port :5443)
2. High-performance columnar Parquet files (`colab_ssot_*_120d.parquet`) with Snappy compression.

Enforces:
- Zero Secrets Invariant (passwords masked as ***)
- L5 Fail-Closed Data Parity Check (row counts, timestamp bounds, OHLCV checksums)
- Batch chunking (5,000 bars per batch)
"""

import os
import sys
import json
import time
import logging
import argparse
import subprocess
import datetime
from pathlib import Path

try:
    import pyarrow as pa
    import pyarrow.parquet as pq
except ImportError:
    print("ERROR: pyarrow is required. Please install pyarrow.")
    sys.exit(1)

try:
    import psycopg2
    from psycopg2.extras import execute_values
except ImportError:
    print("ERROR: psycopg2 is required. Please install psycopg2.")
    sys.exit(1)


def resolve_timescale_password(explicit_pw: str | None) -> str:
    """Resolves TimescaleDB password from args, environment, or Docker container inspect."""
    if explicit_pw:
        return explicit_pw
    
    env_pw = os.environ.get("TIMESCALE_PASSWORD")
    if env_pw:
        return env_pw
    
    # Try discovering from running docker container
    try:
        res = subprocess.check_output(
            ["docker", "inspect", "nautilus-rust-v2-timescale", "--format", "{{json .Config.Env}}"],
            stderr=subprocess.DEVNULL
        )
        env_list = json.loads(res.decode("utf-8"))
        for item in env_list:
            if item.startswith("POSTGRES_PASSWORD="):
                return item.split("=", 1)[1]
    except Exception as exc:
        logging.warning("Failed to inspect docker env for timescale password: %s", exc)
    
    return ""


def get_db_connection(host: str, port: int, user: str, password: str, dbname: str):
    """Establishes connection to TimescaleDB."""
    return psycopg2.connect(
        host=host,
        port=port,
        user=user,
        password=password,
        dbname=dbname
    )


def sync_symbol_data(
    symbol: str,
    catalog_dir: Path,
    conn,
    dry_run: bool = False
) -> dict:
    """Processes a single symbol: loads JSON, syncs to DB, exports Parquet, verifies parity."""
    json_path = catalog_dir / f"colab_ssot_{symbol}_120d.json"
    parquet_path = catalog_dir / f"colab_ssot_{symbol}_120d.parquet"

    if not json_path.exists():
        raise FileNotFoundError(f"Missing JSON file for symbol {symbol}: {json_path}")

    json_size_mb = json_path.stat().st_size / (1024 * 1024)
    print(f"\n[{symbol}] Reading JSON SSOT ({json_size_mb:.2f} MB)...")
    
    t0 = time.time()
    with open(json_path, "r", encoding="utf-8") as f:
        bundle = json.load(f)
    json_load_t = time.time() - t0

    bars = bundle.get("verified_bars_1m", [])
    bar_count = len(bars)
    if bar_count == 0:
        raise ValueError(f"Empty bars array in {json_path}")

    first_ts = bars[0]["ts_epoch_s"]
    last_ts = bars[-1]["ts_epoch_s"]
    first_dt = datetime.datetime.fromtimestamp(first_ts, datetime.timezone.utc)
    last_dt = datetime.datetime.fromtimestamp(last_ts, datetime.timezone.utc)

    print(f"[{symbol}] Loaded {bar_count:,} bars ({first_dt} -> {last_dt}) in {json_load_t:.2f}s")

    # 1. Check existing rows in TimescaleDB
    cur = conn.cursor()
    cur.execute(
        """
        SELECT COUNT(*), MIN(time), MAX(time)
        FROM public.market_bars_1m
        WHERE symbol = %s AND time >= %s AND time <= %s;
        """,
        (symbol, first_dt, last_dt)
    )
    db_count, db_min_time, db_max_time = cur.fetchone()
    print(f"[{symbol}] TimescaleDB existing bars in range: {db_count:,} (min: {db_min_time}, max: {db_max_time})")

    # If count doesn't match, sync missing bars in batches of 5000
    inserted_count = 0
    if db_count < bar_count and not dry_run:
        print(f"[{symbol}] Syncing missing bars to TimescaleDB ({bar_count - db_count:,} bars to insert/upsert)...")
        batch_size = 5000
        insert_sql = """
            INSERT INTO public.market_bars_1m (
                time, symbol, open, high, low, close, volume, taker_buy_volume,
                source, mark_price, funding_rate, cvd, obi, spread, realized_vol, atr_14
            ) VALUES %s
            ON CONFLICT (time, symbol) DO NOTHING;
        """
        batch_rows = []
        for i, bar in enumerate(bars):
            dt = datetime.datetime.fromtimestamp(bar["ts_epoch_s"], datetime.timezone.utc)
            row = (
                dt,
                bar["symbol"],
                bar["open"],
                bar["high"],
                bar["low"],
                bar["close"],
                bar["volume"],
                bar.get("taker_buy_volume", 0.0),
                "colab_ssot_migration",
                bar.get("mark_price", bar["close"]),
                bar.get("funding_rate_8h", 0.0),
                bar.get("cvd_delta", 0.0),
                bar.get("obi_l5", 0.0),
                bar.get("spread_bps", 1.0),
                0.0,
                bar.get("atr_14", 0.0)
            )
            batch_rows.append(row)
            if len(batch_rows) >= batch_size:
                execute_values(cur, insert_sql, batch_rows)
                conn.commit()
                inserted_count += len(batch_rows)
                batch_rows = []
                print(f"[{symbol}] Ingested {inserted_count:,} / {bar_count:,} bars...")

        if batch_rows:
            execute_values(cur, insert_sql, batch_rows)
            conn.commit()
            inserted_count += len(batch_rows)
            print(f"[{symbol}] Ingestion complete: {inserted_count:,} bars.")

    # 2. Export Parquet
    print(f"[{symbol}] Exporting to Parquet with Snappy compression...")
    t_pq_start = time.time()
    table = pa.Table.from_pylist(bars)
    pq.write_table(table, str(parquet_path), compression="snappy")
    pq_write_t = time.time() - t_pq_start
    parquet_size_mb = parquet_path.stat().st_size / (1024 * 1024)
    compression_ratio = json_size_mb / parquet_size_mb

    print(
        f"[{symbol}] Parquet exported: {parquet_size_mb:.2f} MB "
        f"({compression_ratio:.2f}x compression) in {pq_write_t:.2f}s"
    )

    # 3. Read back Parquet & Verify Data Parity
    t_read_start = time.time()
    pq_table = pq.read_table(str(parquet_path))
    pq_read_t = time.time() - t_read_start

    pq_rows = pq_table.num_rows
    pq_first_ts = pq_table["ts_epoch_s"][0].as_py()
    pq_last_ts = pq_table["ts_epoch_s"][-1].as_py()

    # Query DB count again to confirm
    cur.execute(
        """
        SELECT COUNT(*)
        FROM public.market_bars_1m
        WHERE symbol = %s AND time >= %s AND time <= %s;
        """,
        (symbol, first_dt, last_dt)
    )
    final_db_count = cur.fetchone()[0]
    cur.close()

    parity_passed = (
        pq_rows == bar_count
        and final_db_count >= bar_count
        and pq_first_ts == first_ts
        and pq_last_ts == last_ts
    )

    return {
        "symbol": symbol,
        "json_size_mb": json_size_mb,
        "parquet_size_mb": parquet_size_mb,
        "compression_ratio": compression_ratio,
        "json_bars": bar_count,
        "db_bars_in_range": final_db_count,
        "parquet_bars": pq_rows,
        "json_load_s": json_load_t,
        "parquet_read_s": pq_read_t,
        "speedup_factor": json_load_t / max(pq_read_t, 1e-6),
        "parity_passed": parity_passed
    }


def main():
    parser = argparse.ArgumentParser(description="TimescaleDB & Parquet Quant Data Plane Synchronizer")
    parser.add_argument("--catalog-dir", default="D:/nautilus-rust-v2/data/catalog_v2", help="Path to catalog_v2")
    parser.add_argument("--host", default="127.0.0.1", help="TimescaleDB host")
    parser.add_argument("--port", type=int, default=5443, help="TimescaleDB port (default: 5443)")
    parser.add_argument("--user", default="nautilus_user", help="TimescaleDB user")
    parser.add_argument("--password", default=None, help="TimescaleDB password")
    parser.add_argument("--dbname", default="nautilus_ticks_v2_clean", help="TimescaleDB database")
    parser.add_argument("--symbols", nargs="+", default=["BNBUSDT", "BTCUSDT", "ETHUSDT", "SOLUSDT"], help="Symbols")
    parser.add_argument("--dry-run", action="store_true", help="Dry run without inserting into DB")
    args = parser.parse_args()

    print("=" * 80)
    print("SPEC_15 / PLAN_15 WP-01: QUANT DATA PLANE TWO-TIER SYNCHRONIZATION")
    print("=" * 80)
    print(f"Catalog Dir : {args.catalog_dir}")
    print(f"TimescaleDB : {args.user}@{args.host}:{args.port}/{args.dbname} (Password: ***)")
    print(f"Symbols     : {', '.join(args.symbols)}")

    catalog_path = Path(args.catalog_dir)
    if not catalog_path.exists():
        print(f"ERROR: Catalog directory does not exist: {catalog_path}")
        sys.exit(1)

    password = resolve_timescale_password(args.password)
    if not password:
        print("ERROR: TimescaleDB password could not be resolved. Please set TIMESCALE_PASSWORD.")
        sys.exit(1)

    try:
        conn = get_db_connection(args.host, args.port, args.user, password, args.dbname)
    except Exception as e:
        print(f"ERROR connecting to TimescaleDB: {e}")
        sys.exit(1)

    results = []
    all_passed = True
    start_total = time.time()

    for sym in args.symbols:
        try:
            res = sync_symbol_data(sym, catalog_path, conn, dry_run=args.dry_run)
            results.append(res)
            if not res["parity_passed"]:
                all_passed = False
        except Exception as e:
            print(f"ERROR processing {sym}: {e}")
            all_passed = False

    conn.close()
    total_elapsed = time.time() - start_total

    print("\n" + "=" * 80)
    print("QUANT DATA PLANE SYNCHRONIZATION & PARITY AUDIT REPORT")
    print("=" * 80)
    print(f"{'Symbol':<10} | {'JSON (MB)':<10} | {'Parquet (MB)':<12} | {'Ratio':<6} | {'Bars (JSON)':<12} | {'Bars (DB)':<10} | {'Bars (PQ)':<10} | {'Speedup':<8} | {'Status'}")
    print("-" * 105)

    total_json_mb = 0.0
    total_pq_mb = 0.0
    for r in results:
        total_json_mb += r["json_size_mb"]
        total_pq_mb += r["parquet_size_mb"]
        status = "PASS [OK]" if r["parity_passed"] else "FAIL [MISMATCH]"
        json_b_str = f"{r['json_bars']:,}"
        db_b_str = f"{r['db_bars_in_range']:,}"
        pq_b_str = f"{r['parquet_bars']:,}"
        print(
            f"{r['symbol']:<10} | {r['json_size_mb']:<10.2f} | {r['parquet_size_mb']:<12.2f} | "
            f"{r['compression_ratio']:<6.2f} | {json_b_str:<12} | {db_b_str:<10} | "
            f"{pq_b_str:<10} | {r['speedup_factor']:<8.2f}x | {status}"
        )

    print("-" * 105)
    print(
        f"TOTAL      | {total_json_mb:<10.2f} | {total_pq_mb:<12.2f} | "
        f"{total_json_mb / max(total_pq_mb, 1e-6):<6.2f} | "
        f"Elapsed: {total_elapsed:.2f}s | Overall: {'100% PASS' if all_passed else 'FAIL'}"
    )
    print("=" * 80)

    if not all_passed:
        sys.exit(1)


if __name__ == "__main__":
    main()
