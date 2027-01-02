# TRACE_WT81B — CIA Pre-Commit SQL Hash Parity, `src/bin/*.rs` Test Target Dispatch & Recursive `sql/**/*.sql` Discovery (`NRH-2.0.17`)

## [DECISIONS]
- **Fix #1 (`REQ-WT81B-01`, `cia_gate.rs::cd`)**: Replaced the Catch-22 empty `git status --porcelain -- sql` requirement with fail-closed live FNV-1a64 hash parity (`parse_porcelain_z_sql_paths` + `verify_sql_schema_hash_parity`) while preserving every existing receipt invariant (`receipt_type`, `wt_id`, `verdict`, `canary_leaked=false`, `zero_live_db_mutation=true`, `head_sha`, `tree_digest`, `/proof/tree_digest`) and leaving post-commit `lifecycle.rs` clean `tree_digest` enforcement untouched. Uses raw NUL-delimited `git status --porcelain -z --untracked-files=all -- sql` to avoid leading-space truncation, rejects deleted `.sql` entries and non-file/symlinked/traversal paths fail-closed (`[CIA_VERIFY_DBTEST_INVALID]`), and retains clean-`sql/` fallback for legacy receipts omitting `verified_sql_schemas`.
- **Fix #2 (`REQ-WT81B-02`, `cia_gate.rs::rt`)**: Added `is_valid_cargo_target_name` and `src/bin/<stem>.rs` + `src/bin/<stem>/main.rs` target resolution BEFORE the `src/lib.rs` fallback, dispatching mixed lib+bin crate binaries to `cargo test -p <pkg> --bin <stem>` with stdout prefix `"test "` and rejecting malformed/nested `bin/` paths fail-closed (`[CIA_VERIFY_UNSUPPORTED_TARGET]`).
- **Fix #3 (`REQ-WT81B-03`, `runtime_gates.rs::execute_dbtest_verification`)**: Added `collect_sql_schema_files_sorted` and `resolve_dbtest_sql_files` to recursively discover and lexicographically sort all `sql/**/*.sql` regular files (rejecting non-directory `sql` roots and symlinked entries fail-closed with `[DBTEST_FAIL]`) for both `harness-flow` and non-`harness-flow` repositories (`D:\nautilus-rust-v2`), recording every migration file's `compute_fnv1a64_hex` digest into `verified_sql_schemas`.

## [DEFECTS_AND_BUGS_FIXED]
- `NRH2016_P0_SQL_PRECOMMIT_DEADLOCK`: Resolved the pre-commit Catch-22 deadlock where `git_worktree.rs` required `.harness/cia_machine_proof_<wt>.json` before commit while `cia_gate.rs::cd()` refused any dirty `sql/` file.
- `NRH2016_P0_SRC_BIN_DISPATCH_ZERO_TESTS`: Resolved `cia_gate.rs::rt()` dispatching `src/bin/<stem>.rs` to `--lib bin::<stem>::` (`0 tests` -> `[CIA_VERIFY_TARGET_UNVERIFIED]`) in mixed lib+bin crates.
- `NRH2016_P1_HARDCODED_THREE_SQL_FILES`: Resolved `runtime_gates.rs::execute_dbtest_verification` omitting `00_*`, `03_*`, `04_*`, and nested `.sql` migrations in non-`harness-flow` repositories.
- `GHA_MUTATION_KILL_RATE_100PCT` (`run 53312168194`, `kill_rate=96.5%`, `safety_branch_missed=2`): Hardened `test_wt81b_cd_dirty_sql_hash_parity_and_rt_bin_targets` (on-disk hash-matched `sql/readme.txt` and `other.sql` to uniquely kill `|| -> &&` at `cia_gate.rs:1320`) and `test_wt81b_collect_sql_schema_files_sorted_recursive_and_fail_closed` (`Path::new("bad\0root")` non-`NotFound` error to kill `match guard -> true` at `runtime_gates.rs:182`), achieving 100% pass (`0` surviving mutants) on GHA run `53314253041`.
- `C3_R1_EXISTING_EMPTY_SQL_DIR_NO_MAIN_MASK` (`spec_and_scope_fidelity`): C3 Round #1 flagged that `resolve_dbtest_sql_files` fell back to `main_root` whenever `target_git_dir/sql` existed but contained zero `.sql` files. Updated `collect_sql_schema_files_sorted` to return `Result<Option<Vec<String>>>` (`None` only when `sql/` is absent) and `resolve_dbtest_sql_files` to return `(sql_base_root, sql_files)` so an existing-but-empty `target_git_dir/sql` never falls back to `main_root` (in either discovery or file reading) and fails closed with `[DBTEST_FAIL]`, verified with unit and worktree E2E tests.
- `C3_R2_LEGACY_RECEIPT_ANY_DIRTY_SQL_ENTRY` (`fail_closed_and_auth_boundary`): C3 Round #2 flagged that `verify_sql_schema_hash_parity` only checked `dirty_sql.is_empty()` for legacy receipts omitting `verified_sql_schemas`, which allowed non-`.sql` dirty entries under `sql/` (e.g., `sql/README.md`) to bypass legacy clean-`sql/` rejection. Updated `parse_porcelain_z_sql_paths` to return `(has_any_dirty, dirty_sql)` and `verify_sql_schema_hash_parity` to return `Ok(!has_any_dirty)` when `verified_sql_schemas` is absent, with unit tests covering clean legacy pass, dirty non-`.sql` legacy fail-closed (`[CIA_VERIFY_DBTEST_INVALID]`), dirty `.sql` legacy fail-closed, and modern receipt pass with dirty `sql/README.md`.
- `C3_R3_RENAME_COPY_ORIG_SQL_PATH_PARITY` (`fail_closed_and_auth_boundary`): C3 Round #3 flagged that `parse_porcelain_z_sql_paths` discarded the second NUL-delimited original path for rename/copy records, allowing a renamed-away `.sql` file (`git mv sql/old.sql sql/old.txt` or `sql/new.sql`) to bypass removal checks. Updated `parse_porcelain_z_sql_paths` to parse and normalize the original path, fail-closed (`[CIA_VERIFY_DBTEST_INVALID]`) whenever a rename (`x == b'R'`) removes a `.sql` source path, and include copied `.sql` source paths in `dirty_sql`, backed by parser and real `git mv` E2E `cd()` fault-injection tests.
- `C3_R4_ANCESTOR_SYMLINK_WALK_AND_NON_SQL_SYMLINK_SCOPE` (`fail_closed_and_auth_boundary`, `spec_and_scope_fidelity`): C3 Round #4 flagged (a) `verify_sql_schema_hash_parity` only checked `symlink_metadata` on the final SQL file rather than each ancestor component under `sql/`, and (b) `collect_sql_schema_files_sorted` rejected unrelated non-`.sql` file symlinks instead of rejecting only `.sql` symlinks and symlinked directories per `SPEC_WT81B`. Hardened `verify_sql_schema_hash_parity` to walk every path component with `symlink_metadata` rejecting any symlinked component, scoped `collect_sql_schema_files_sorted` to reject `.sql` symlinks and directory symlinks while skipping unrelated non-`.sql` file symlinks, and added Unix fault-injection tests for symlinked parent dir, symlinked dir, and non-`.sql` symlink skip.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Scope bounded strictly to `2` Rust source files (`cia_gate.rs`, `runtime_gates.rs`), `SPEC_WT81B`, `PLAN_WT81B`, `TRACE_WT81B.md`, and `task_contract.json`; zero new dependencies, zero `unsafe`, zero pre-existing test mutations.
- **Local Verification Suite**:
  - `cargo fmt --all -- --check`: PASS (`0` diffs).
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS (`0` warnings).
  - `cargo nextest run --workspace`: **311 passed, 0 failed, 0 skipped** (including `test_wt81b_cd_dirty_sql_hash_parity_and_rt_bin_targets` and `test_wt81b_collect_sql_schema_files_sorted_recursive_and_fail_closed`).
  - `--sync --verify`: PASS (`36` Rust files indexed, `893` public symbols, `258` Markdown links verified, `0` broken).
  - `--impact-check WT-81B`: `out_of_scope=0`, `3` `d=1` BREAKING targets (`lifecycle.rs`, `runtime_soak_gate.rs`, `semantic_gates.rs`) verified via `--impact-check --verify`.

## [FRICTION_TAGS]
- None recorded.

## [LESSON_CANDIDATES]
- Use `git status --porcelain -z` (NUL-delimited raw bytes) instead of `.trim()`-wrapped porcelain stdout so leading status spaces (` M path`) are never stripped during path extraction.
- Keep recursive SQL discovery and FNV-1a64 receipt verification symmetric across both `harness-flow` and downstream multi-directory repositories (`nautilus-rust-v2`).

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-81B
- Lifecycle: IN_PROGRESS
- SKIPPED: NONE (`REQ-WT81B-01..04` implemented in `cia_gate.rs` and `runtime_gates.rs`).
- UNCHECKED: Post-commit GHA Governance CI + GHA 6-Shard Diff Mutation Offload, independent C3 Arbiter review, `--audit-quality WT-81B`, `--close-prepare WT-81B`, Owner `\vault\sign WT-81B`, and `--complete-seal WT-81B`.
- RISKS: Symlink negative tests are gated with `#[cfg(unix)]` so they execute deterministically on Ubuntu GHA CI + 6-Shard Diff Mutation without Windows symlink privilege flakes; non-file (`dir.sql`) and non-dir (`sql` regular file) fail-closed branches run on both Windows and Linux.
