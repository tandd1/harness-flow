---
id: SPEC_WT81B_CIA_SQL_PARITY_AND_BIN_TARGET_FIX
module: nautilus_rust_harness
pillar: P1_GOVERNANCE_AND_ARCHITECTURE_SSOT
milestone: WT-81B
status: IN_PROGRESS
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/cia_gate.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - docs/specs/SPEC_WT81B_CIA_SQL_PARITY_AND_BIN_TARGET_FIX.md
  - docs/plans/PLAN_WT81B_CIA_SQL_PARITY_AND_BIN_TARGET_FIX.md
  - docs/traces/TRACE_WT81B.md
created_at: 2027-01-02
updated_at: 2027-01-02
commit_binding: 6010be1
---

# SPEC_WT81B — CIA Pre-Commit SQL Hash Parity, `src/bin/*.rs` Test Target Dispatch, and Recursive `sql/**/*.sql` Discovery (`NRH-2.0.17`)

Plan: [`PLAN_WT81B`](../plans/PLAN_WT81B_CIA_SQL_PARITY_AND_BIN_TARGET_FIX.md) | Base: `6010be1` (post `WT-81A`) | `2` `.rs` files (`<= 7`, `0` new deps, `0` `unsafe`, `0` SQL migrations, `0` breaking public signatures).

## Context
Empirical execution of `NRH-2.0.16` on `D:\nautilus-rust-v2` (`WT-73B`) uncovered 3 concrete defects that cause a 100% pre-commit deadlock whenever a worktree modifies `sql/` or impacts `src/bin/*.rs`:
1. **`[P0 Deadlock Catch-22]` (`cia_gate.rs::cd`)**: `pre-commit` (`git_worktree.rs:1463-1474`) requires `.harness/cia_machine_proof_<wt>.json` BEFORE `git commit`, while `--impact-check --verify` calls `cd()`, which rejects any non-empty `git status --porcelain -- sql`. Any WT touching `sql/` cannot generate the CIA proof before committing and cannot commit without the CIA proof.
2. **`[P0 Bug]` (`cia_gate.rs::rt`)**: `rt()` handles only `lib.rs` and `main.rs`, falling through to `cargo test -p <pkg> --lib bin::<stem>::` for `src/bin/<stem>.rs` in mixed lib+bin crates (`shared_historical_backfill_cli.rs`, `shared_sim2real_onboarding_worker.rs`), returning `0` tests and hard-failing `[CIA_VERIFY_TARGET_UNVERIFIED]`.
3. **`[P1 SSOT]` (`runtime_gates.rs::execute_dbtest_verification`)**: The non-`harness-flow` branch hardcodes only 3 `.sql` files (`01_nautilus_trading_live_schema.sql`, `02_runtime_control_live_schema.sql`, `01_nautilus_ticks_live_schema.sql`), omitting `00_*`, `03_*`, `04_*`, and other migrations from `verified_sql_schemas` and `combined_sql`.

## Requirements (EARS)
- **REQ-WT81B-01 (Fail-Closed Live SQL Hash Parity in `cia_gate.rs::cd`)**:
  - **WHEN** `cia_gate.rs::cd(r, wt)` validates `docs/reports/dbtest_canary_receipt_<wt>.json`:
    - **THE SYSTEM SHALL** preserve every existing fail-closed invariant (`receipt_type == "DBTEST_CANARY_RECEIPT"`, `wt_id == wt`, `verdict in {"PASS_BEHAVIORAL_SQL_VERIFIED", "PASS_LIVE_POSTGRES_SCHEMA_ONLY_CHECK"}`, `canary_leaked == false`, `zero_live_db_mutation == true`, `head_sha == HEAD`, `tree_digest == HEAD^{tree}`, `/proof/tree_digest == HEAD^{tree}`) and leave post-commit `lifecycle.rs` clean `tree_digest` enforcement untouched.
    - **THE SYSTEM SHALL** inspect dirty entries under `sql/` via `git status --porcelain -z --untracked-files=all -- sql` (NUL-delimited exact parsing, rejecting deleted `.sql` files fail-closed).
    - **WHEN** `verified_sql_schemas` is present in the receipt JSON: **THE SYSTEM SHALL** require it to be a non-empty JSON object; validate every key with `validate_safe_rel_path` (must begin with `sql/` and end with `.sql`, must be a regular non-symlink file on disk) and verify `compute_fnv1a64_hex(&fs::read(r.join(rel))?)` equals the recorded hash; AND verify every dirty `.sql` path reported by git status is present in `verified_sql_schemas`. Any mismatch, missing file, deleted `.sql`, empty map, or invalid key SHALL fail closed with `[CIA_VERIFY_DBTEST_INVALID]`.
    - **WHEN** `verified_sql_schemas` is absent (legacy receipt): **THE SYSTEM SHALL** fail closed with `[CIA_VERIFY_DBTEST_INVALID]` unless `sql/` has zero dirty entries.
- **REQ-WT81B-02 (Cargo Binary Target Resolution in `cia_gate.rs::rt`)**:
  - **WHEN** `cia_gate.rs::rt(r, rel)` resolves a crate source path under `crates/<crate>/src/`:
    - **THE SYSTEM SHALL** resolve `src/bin/<stem>.rs` and `src/bin/<stem>/main.rs` (before the `src/lib.rs` fallback) to `["test", "-p", pkg, "--bin", stem]` with stdout test prefix `"test "`, provided `<stem>` is a valid non-empty single-segment binary target name (`[A-Za-z0-9_-]+`, zero `/`).
    - **THE SYSTEM SHALL** reject malformed or nested `bin/` paths (e.g., `bin/.rs`, `bin/sub/helper.rs`, `bin//main.rs`) fail-closed with `[CIA_VERIFY_UNSUPPORTED_TARGET]` rather than falling through to `--lib bin::...::`.
- **REQ-WT81B-03 (Deterministic Recursive `sql/**/*.sql` Discovery in `runtime_gates.rs`)**:
  - **WHEN** `runtime_gates.rs::execute_dbtest_verification` builds `sql_files` and `verified_sql_schemas`:
    - **THE SYSTEM SHALL** recursively traverse `sql/` (`target_git_dir/sql`, or `main_root/sql` if absent in worktree) in deterministic sorted lexicographic order over normalized `/` relative paths (`sql/**/*.sql`), rejecting non-directory or symlinked `sql` roots and symlinked `.sql` entries fail-closed, for BOTH `harness-flow` and non-`harness-flow` repositories (`D:\nautilus-rust-v2`).
    - **THE SYSTEM SHALL** compute and record `compute_fnv1a64_hex(&bytes)` for every discovered `.sql` file into `verified_sql_schemas` (preserving canonical fallback defaults only when `sql/` yields zero files so missing schemas continue failing closed with `[DBTEST_FAIL]`).
- **REQ-WT81B-04 (Unit & Fault-Injection Coverage with Zero Pre-Existing Test Mutation)**:
  - **UBIQUITOUS**: Add focused unit tests in `cia_gate.rs` and `runtime_gates.rs` covering every positive, negative, and boundary case of `REQ-WT81B-01..03` without weakening or deleting any pre-existing test assertion.

## [STPA_FMEA_HAZARD_MATRIX]
| Capability | Hazard (UCA-1..UCA-4) | Ground-Truth Evidence (Measured on Disk `6010be1`) | Mitigation & 1:1 Fault-Injection Test |
| :--- | :--- | :--- | :--- |
| `SQL_SCHEMA` (`cia_gate.rs::cd`) | **UCA-1 (Not Provided)**: Empty `git status --porcelain -- sql` deadlocks pre-commit whenever `sql/` is modified before commit | Verified `cia_gate.rs:1286` requires `gt(r, &["status", "--porcelain", "--", "sql"])?.is_empty()` while `git_worktree.rs:1463-1474` requires CIA proof before commit | Verify live FNV-1a64 parity for all `verified_sql_schemas` + require every dirty `.sql` in `sql/` to exist and hash-match in `verified_sql_schemas`. Test: `test_wt81b_cd_dirty_sql_hash_parity_and_rt_bin_targets` |
| `SQL_SCHEMA` (`cia_gate.rs::cd`) | **UCA-2 (Incorrect)**: Tampered `.sql` after `--dbtest-verify`, untracked new `.sql` absent from receipt, deleted `.sql`, or path-traversal key passes `cd()` | Verified `gt()` trims leading spaces on porcelain lines (` M sql/...`), risking path truncation if parsed naively | Parse raw NUL-delimited `git status --porcelain -z --untracked-files=all -- sql`; validate every key via `validate_safe_rel_path` + `ef()` + `compute_fnv1a64_hex`. Test: `test_wt81b_cd_dirty_sql_hash_parity_and_rt_bin_targets` |
| `GIT_OR_AUTH_GATE` (`cia_gate.rs::rt`) | **UCA-3 (Wrong Timing / Dispatch)**: Mixed lib+bin crate `src/bin/<stem>.rs` dispatched to `--lib bin::<stem>::` returns `0` tests and blocks commit | Verified `D:\nautilus-rust-v2` has `src/bin/shared_historical_backfill_cli.rs` and `src/bin/shared_sim2real_onboarding_worker.rs` alongside `src/lib.rs` | Dispatch `bin/<stem>.rs` and `bin/<stem>/main.rs` to `--bin <stem>` before `src/lib.rs` fallback; reject invalid/nested `bin/` paths fail-closed. Test: `test_wt81b_cd_dirty_sql_hash_parity_and_rt_bin_targets` |
| `SQL_SCHEMA` (`runtime_gates.rs`) | **UCA-4 (Applied Partially)**: Hardcoded 3-file list in non-`harness-flow` branch omits `00_*`, `03_*`, `04_*` migrations from `verified_sql_schemas` | Verified `D:\nautilus-rust-v2\sql` contains `7` `.sql` files across `postgres_trading/` and `timescale_ticks/`, while `runtime_gates.rs:224-228` only reads `3` | Recursively scan and sort all `sql/**/*.sql` files fail-closed into `verified_sql_schemas` for all projects. Test: `test_wt81b_collect_sql_schema_files_sorted_recursive_and_fail_closed` |

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-authorized 3-bug fix (`NRH-2.0.17` prep) resolving `NRH-2.0.16` pre-commit deadlocks blocking `D:\nautilus-rust-v2` (`WT-73B`). | `RESOLVED` |
| 2. Units & Bounds | `2` `.rs` files (`<= 7`, `0` new deps, `0` `unsafe`, both files strictly `<= 2,500` prod LOC); FNV-1a64 16-char lowercase hex (`compute_fnv1a64_hex`). | `RESOLVED` |
| 3. Failure Behavior (IF) | Hash mismatch, missing/deleted `.sql`, empty/malformed `verified_sql_schemas`, path traversal key, malformed `src/bin/` path, or symlink/non-dir `sql/` -> fail-closed `Err` (`[CIA_VERIFY_DBTEST_INVALID]`, `[CIA_VERIFY_UNSUPPORTED_TARGET]`, `[DBTEST_FAIL]`). | `RESOLVED` |
| 4. Auth / Risk Boundary | `high_risk` lane (touches `cia_gate.rs` and `runtime_gates.rs`); requires full GHA CI + GHA Diff Mutation Offload + independent C3 Arbiter + Owner `\vault\sign WT-81B`; release packaging (`NRH-2.0.17`) remains strictly separate until Owner explicitly authorizes `--build-release-binary`. | `RESOLVED` |
| 5. Cross-Domain Impact | Unblocks `WT-73B..73D` SQL migrations and `src/bin/*.rs` CIA verification in `D:\nautilus-rust-v2` while preserving 100% backward compatibility with `D:\harness-flow`. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT81B-01**: `test_wt81b_cd_dirty_sql_hash_parity_and_rt_bin_targets` in `crates/nautilus-rust-harness/src/cia_gate.rs` verifies dirty-SQL hash-matched PASS, hash-mismatch/unlisted/deleted/traversal/empty-map FAIL-CLOSED, and `rt()` `--bin <stem>` dispatch for `src/bin/<stem>.rs` & `src/bin/<stem>/main.rs` (plus invalid `bin/` rejection).
- **AC-WT81B-02**: `test_wt81b_collect_sql_schema_files_sorted_recursive_and_fail_closed` in `crates/nautilus-rust-harness/src/runtime_gates.rs` verifies deterministic sorted recursive discovery across `sql/postgres_trading/` (`00..04`) and `sql/timescale_ticks/`, non-`.sql` exclusion, and fail-closed rejection on non-directory `sql` paths.
- **AC-BEHAVIOR-WT81B**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `--sync --verify` all exit `0`.
