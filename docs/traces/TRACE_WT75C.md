# TRACE_WT75C — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **SSOT Single-Flow Subprocess I/O Architecture**: Created `crates/nautilus-rust-harness/src/process_io.rs` (`261` prod lines, `0` `unsafe`, `0` new external crates) as the single canonical file-captured subprocess runner (`TempDirCleanupGuard`, `StreamCapture`, `FileCaptureOptions`, `FileCapturedOutput`, `run_command_file_captured_with_tick`, `run_command_file_captured`).
- **Root-Cause Elimination of Windows Pipe EOF Hang**: Replaced all `Stdio::piped()` + dual reader thread + blocking `.join()` and `Command::output()` Cargo/Nextest/Mutants/Behavioral-AC call sites with per-run `scratch_tmp_dir` file redirection (`Stdio::from(File::create(...))`). Immediately after `cmd.spawn()` (both `Ok` and `Err`), the parent clears `cmd.stdout(Stdio::null()).stderr(Stdio::null())` so Windows file handles are never self-locked by the parent `Command`.
- **Scratch Directory Isolation**: `mutants_stdout.log` and `mutants_stderr.log` are written inside unique per-run `scratch_tmp_dir` (best-effort cleaned in `TempDirCleanupGuard::drop`), never inside `out_dir` (`.harness/mutants_out`), preventing `ERROR_DIR_NOT_EMPTY` when Pass-2 executes `fs::remove_dir_all(out_dir)?`.
- **SSOT Deduplication & T7 Compliance**: Deleted duplicated `IsolatedTargetCleanupGuard` (`mutation_freeze_gate.rs`) and `TempDirCleanupGuard` (`mutation_offload_gate.rs`) in favor of `crate::process_io::TempDirCleanupGuard`. Tightened `universal_gates.rs` to `2,498` prod lines (`#[cfg(test)]` at line `2499`, strictly `<= 2,500` after `cargo fmt`).
- **6 Call Sites Unified**: Migrated `mutation_freeze_gate.rs` (3 sites: `execute_cargo_mutants_once`, `verify_scoped_filter_covers_all_modules`, `run_single_acceptance_test_file`), `pg_store.rs` (`run_command_with_timeout`), `universal_gates.rs` (5 Cargo invocations), `learning_release.rs` (`cargo build --release`), and `runtime_soak_gate.rs` (`cargo build --bin`).
- **Tri-Repository & Parallel WT-75B Isolation**: Kept all edits strictly inside `D:\harness-flow\.worktrees\wt75C-task` (`feat/wt75C-task`), zero hunk overlap with parallel `WT-75B` (`pg_store.rs` L599–769/L2701, `learning_release.rs` L921–1007/L3836), zero edits to `D:\nautilus-rust-v2` or `bin/releases/**`.

## [DEFECTS_AND_BUGS_FIXED]
- **DEFECT-WT75C-01 (Windows Anonymous Pipe EOF Hang — TDD RED -> GREEN Proven)**:
  - *Root Cause*: `mutation_freeze_gate.rs::execute_cargo_mutants_once` and `pg_store.rs::run_command_with_timeout` used `Stdio::piped()` with two reader threads calling `read_to_end()` + blocking `.join()`. On Windows, any surviving grandchild process (`vctip.exe`, `mspdbsrv.exe`, `sccache.exe`, etc.) inheriting write pipe handles holds the pipe open after the child exits, deadlocking `.join()` indefinitely.
  - *TDD RED Proof*: Added `test_wt75c_run_command_with_timeout_grandchild_inherited_handles_do_not_hang` (spawning detached `ping.exe -n 8` via `ProcessStartInfo(UseShellExecute=false)`); pre-fix `cargo nextest` FAILED deterministically (`8.12s` hang waiting for grandchild EOF).
  - *TDD GREEN Proof*: After migrating all 6 callers onto `process_io`, `cargo nextest run --workspace --profile ci --no-fail-fast` passed `221/221` tests (`0` skipped, `0` leaks), including all 5 new `test_wt75c_*` tests (FM-1..FM-6).
- **DEFECT-WT75C-02 (Missing `outcomes.json` Diagnostics Preservation)**:
  - *Fix*: When `cargo-mutants` exits without writing `outcomes.json`, `execute_cargo_mutants_once` reads the bounded tail (`4096` bytes) of `mutants_stderr.log` from `scratch_tmp_dir` and surfaces it in `MUTATION_OUTCOMES_MISSING` findings, proven by `test_wt75c_execute_cargo_mutants_once_grandchild_and_missing_outcomes_tail`.
- **DEFECT-WT75C-03 (Nextest Detached Grandchild Process Leak in Test Harness)**:
  - *Fix*: Recorded detached grandchild PIDs to `grandchild.pid` in the 3 grandchild tests and terminated them **after** asserting `elapsed < 4s`, eliminating `LEAK` status under `cargo nextest`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Pre-Flight**: `harness-rust.cmd --prepare-wt WT-75C --risk-lane high_risk --no-db-test` + `codegraph sync .` + `graphify update .` -> `harness-rust.cmd --preflight-wt WT-75C` returned `✅ [PREFLIGHT_PASS]` (Spec Hash `a6c6570897ae7d0c`, `0` duplicate SSOT symbols).
- **Static & Doc Verification**:
  - `cargo fmt --all -- --check`: PASS (0 diffs).
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS (0 warnings).
  - `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace`: PASS (0 warnings).
  - `ast-grep scan -r .agents/ast_rules/no_silent_ok_unwrap_or_default.yml` on all 7 modified/created `.rs` files: PASS (`0` hits).
  - `T7` prod-line audit: `process_io.rs` (`261`), `pg_store.rs` (`2,350`), `mutation_freeze_gate.rs` (`2,450`), `universal_gates.rs` (`2,498`) — all strictly `<= 2,500`.
- **Test Verification**: `cargo nextest run --workspace --profile ci --no-fail-fast`: `221 tests run: 221 passed, 0 skipped` (`0` leaks).
- **Living Doct & Halt Gates**:
  - `cargo run -p nautilus-rust-harness -- --sync --verify --repo-root D:\harness-flow\.worktrees\wt75C-task` (Owner-approved Option 1 after Red Line #3 HALT): `31` Rust files indexed, `720` public symbols, `253` markdown links verified, `0` broken links -> `PASS`.
  - `harness-rust.cmd --verify-halt-gates --repo-root D:\harness-flow\.worktrees\wt75C-task`: `✅ [HALT_GATES_PASS]`.

## [FRICTION_TAGS]
- `FRICTION_NRH_VERSION_SKEW_WT75A_ATLAS`: Active installed `NRH-2.0.10` predated `WT-75A` (`115b81e`) on `main` and overwrote the 4-marker Atlas with pre-`WT-75A` trading dossier sitemap links, triggering Red Line #3 HALT (`7 x [BROKEN_FILE_LINK]`). Halted immediately, diagnosed root cause in `doct_scanner.rs:552`, and executed Owner-approved Option 1 (`git checkout -- docs/` + `cargo run -- --sync --verify` using `WT-75A+WT-75C` binary).
- `FRICTION_PREFLIGHT_GRAPH_STALE`: Initial `--preflight-wt WT-75C` rejected stale CodeGraph/Graphify commit (`ade09ca7` vs `8b988a1`); resolved via `codegraph sync .` and `graphify update .`.
- `FRICTION_T7_LINE_BUDGET_UNIVERSAL_GATES`: Adding `process_io` call-site wrappers pushed `universal_gates.rs` to `2,519` prod lines; resolved cleanly by extracting a local `push` helper closure inside `execute_local_rust_verification_suite`, bringing prod lines to `2,498 <= 2,500`.

## [LESSON_CANDIDATES]
- **LC-WT75C-01 (Windows File-Captured Subprocess I/O SSOT)**: Never use `Stdio::piped()` + blocking reader threads or `Command::output()` for Cargo/Nextest/Mutants/toolchain subprocesses on Windows because compiler helper grandchildren (`vctip.exe`, `mspdbsrv.exe`, `sccache.exe`) inherit write handles and block EOF forever. Route all long-running or toolchain subprocesses through `crate::process_io::run_command_file_captured*` with per-run `scratch_tmp_dir` file redirection and immediate parent handle clearing (`cmd.stdout(Stdio::null()).stderr(Stdio::null())` right after `spawn()`).
- **LC-WT75C-02 (Release NRH Immediately After Living-Doct Schema Changes)**: When a merged WT upgrades Living Doct/Atlas marker templates (such as `WT-75A`), any subsequent WT running an older `NRH-*` binary on `--sync --verify` will downgrade the Atlas and trip Red Line #3; cut a new `NRH` release or coordinate the sync binary version immediately after merging Living Doct schema migrations.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-75C
- Branch: feat/wt75C-task
- Risk Lane: high_risk
- Lifecycle: LOCAL_CI_AND_DOCT_VERIFIED_PENDING_AUDIT_C3_CLOSE_PREPARE
