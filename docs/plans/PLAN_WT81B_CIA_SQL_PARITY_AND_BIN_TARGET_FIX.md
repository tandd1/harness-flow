# PLAN_WT81B — CIA Pre-Commit SQL Hash Parity, `src/bin/*.rs` Test Target Dispatch, and Recursive `sql/**/*.sql` Discovery (`NRH-2.0.17`)

- **Linked Spec**: [SPEC_WT81B_CIA_SQL_PARITY_AND_BIN_TARGET_FIX.md](../specs/SPEC_WT81B_CIA_SQL_PARITY_AND_BIN_TARGET_FIX.md)
- **Worktree ID**: `WT-81B`
- **Target Branch**: `feat/wt81B-task`

## Impact Analysis
- **Blast Radius (`2` `.rs` files `<= 7`, `0` new deps, `0` `unsafe`, `0` breaking public signatures)**:
  1. `crates/nautilus-rust-harness/src/cia_gate.rs`:
     - Update `fn cd(r: &Path, wt: &str) -> Result<bool>` to parse dirty SQL paths via `git status --porcelain -z --untracked-files=all -- sql`, verify live FNV-1a64 hash parity (`compute_fnv1a64_hex`) for every entry in `verified_sql_schemas` (safe relative `sql/*.sql` regular file on disk), and require every changed/untracked `.sql` file in `sql/` to be present in `verified_sql_schemas` (falling back to empty dirty-SQL check when `verified_sql_schemas` is absent in legacy receipts).
     - Update `fn rt(r: &Path, rel: &str) -> Result<(Vec<String>, String)>` to resolve `bin/<stem>.rs` and `bin/<stem>/main.rs` to `cargo test -p <pkg> --bin <stem>` with prefix `"test "` before the `src/lib.rs` fallback, rejecting malformed/nested `bin/` paths fail-closed.
     - Add unit test `test_wt81b_cd_dirty_sql_hash_parity_and_rt_bin_targets`.
  2. `crates/nautilus-rust-harness/src/runtime_gates.rs`:
     - Add deterministic recursive `collect_sql_schema_files_sorted(base_root: &Path) -> Result<Vec<String>>` and wire it in `execute_dbtest_verification` for both `harness-flow` and non-`harness-flow` projects so every `sql/**/*.sql` migration hash is recorded into `verified_sql_schemas`.
     - Add unit test `test_wt81b_collect_sql_schema_files_sorted_recursive_and_fail_closed`.

## Execution Steps
1. Re-run `--prepare-wt WT-81B --risk-lane high_risk --no-db-test --force-contract` so `task_contract.json` binds to `SPEC_WT81B` / `PLAN_WT81B`, then run `--preflight-wt WT-81B`.
2. Implement `REQ-WT81B-01..04` in `cia_gate.rs` and `runtime_gates.rs` (zero edits to pre-existing tests).
3. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `--sync --verify`.
4. Update `docs/traces/TRACE_WT81B.md`, run CIA verify, commit, push, refresh Graphify, verify GHA CI + GHA 6-Shard Diff Mutation Offload 100% GREEN, run `--run-c3-review WT-81B`, commit C3 attestation, run full `--audit-quality WT-81B` and `--close-prepare WT-81B`, then await Owner `\vault\sign WT-81B` (do NOT build `NRH-2.0.17` until sealed, merged, and explicitly authorized).
