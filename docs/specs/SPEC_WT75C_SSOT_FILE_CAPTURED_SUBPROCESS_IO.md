---
id: SPEC_WT75C_SSOT_FILE_CAPTURED_SUBPROCESS_IO
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-75C
status: READY_FOR_WT75C
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/process_io.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/mutation_offload_gate.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/runtime_soak_gate.rs
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/specs/SPEC_WT75C_SSOT_FILE_CAPTURED_SUBPROCESS_IO.md
  - docs/plans/PLAN_WT75C_SSOT_FILE_CAPTURED_SUBPROCESS_IO.md
created_at: 2026-12-27
updated_at: 2026-12-27
commit_binding: 8b988a1
---

# SPEC_WT75C — SSOT Single-Flow File-Backed Subprocess I/O Spine (Zero Windows Zombie-Pipe Hang)

- **1:1 Implementation Plan**: [`PLAN_WT75C_SSOT_FILE_CAPTURED_SUBPROCESS_IO.md`](../plans/PLAN_WT75C_SSOT_FILE_CAPTURED_SUBPROCESS_IO.md)
- **Baseline**: `D:\harness-flow` `main` (`8b988a1`, sealed `WT-75A`, active binary `NRH-2.0.10`; executing in parallel with `WT-75B` with zero hunk overlap).
- **Atomic Scope**: `8` Rust source files (`8 <= 10` governed `.rs`/`.toml` cap), `1` auto-synced Atlas (`00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`), `2` SPEC/PLAN docs (`12 <= 15` total files including `task_contract.json`), `0` new external crates, `0` `unsafe` blocks, `0` SQL DDL migrations, `0` `.agents/` edits, `0` `lifecycle.rs` edits, `0` pre-existing test assertion mutations, every `.rs` file strictly `<= 2,500` production lines (`T7`).

---

## 1. CodeGraph + Graphify Empirical Root Cause & Duplication Audit

Audited live on `D:\harness-flow` (`8b988a1`) via `codegraph explore` + `graphify query/explain` + workspace `rg`:

### 1.1 Confirmed Windows Zombie-Pipe Hang Class (6 Vulnerable Sites)
On Windows, `std::process::Command` spawns children via `CreateProcessW(..., bInheritHandles = TRUE)` with inheritable anonymous pipe write handles (`Stdio::piped()` and `.output()`). Any Cargo/MSVC grandchild that outlives its direct parent (`mspdbsrv.exe` resident ~10 min, `vctip.exe`, or auto-spawned `sccache.exe`) keeps the pipe write end open → `ReadFile` / `pipe.read_to_end()` never receives EOF (`ERROR_BROKEN_PIPE`) → parent blocks indefinitely even after `child.try_wait()` returns `Some(status)` or after `child.kill()` on timeout.

| # | Site (Verified Line) | Current Buggy Mechanism | Invokes `rustc`/`link.exe`/MSVC? | Blast Radius (CodeGraph / Graphify) |
| :-: | :--- | :--- | :-: | :--- |
| **1** | `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs:1651` `execute_cargo_mutants_once` | `Stdio::piped()` + 2 reader threads + blocking `.join()` (`stdout` buffer discarded!) | **YES** (Confirmed hang in `WT-70C`) | Degree `15`; `3` callers (`mutation_freeze_gate`, `mutation_offload_gate`); `0` covering tests |
| **2** | `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs:1533` `verify_scoped_filter_covers_all_modules` | `Command::new(nextest_program)...output()` (`cargo nextest list` compiles test bins!) | **YES** | Degree `6`; `3` callers (`mutation_freeze_gate`, `mutation_offload_gate`); `0` covering tests |
| **3** | `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs:229` `run_single_acceptance_test_file` | `build_cargo_test_command_for_file(...).output()` | **YES** | `2` callers (`mutation_freeze_gate`); `0` covering tests |
| **4** | `crates/nautilus-rust-harness/src/pg_store.rs:2229` `run_command_with_timeout` | `Stdio::piped()` + 2 reader threads + `.join()` (hangs **even after timeout `child.kill()`**!) | **YES** (Behavioral AC `cargo test`/`nextest`) | `3` callers (`pg_store`, `quality_audit`); `0` covering tests |
| **5** | `crates/nautilus-rust-harness/src/universal_gates.rs:781,1771,2300,2358,2413` (`cargo clippy`/`check`/`fmt`/`test`) | `.output()` | **YES** | `4` callers (`runtime_gates`, `quality_audit`, `universal_gates`) |
| **6** | `crates/nautilus-rust-harness/src/learning_release.rs:1730` & `runtime_soak_gate.rs:819` | `cargo build ... .output()` | **YES** | Release packaging + Staging R1 soak build |

### 1.2 Duplicated Code & Debt Eliminated (SSOT 1 Luồng)
1. **Duplicate RAII temp-dir cleanup guards**: `IsolatedTargetCleanupGuard` (`mutation_freeze_gate.rs:1839`) and `TempDirCleanupGuard` (`mutation_offload_gate.rs:180`) are deleted and unified into one canonical `process_io::TempDirCleanupGuard`.
2. **Duplicate dual-thread pipe-draining loops**: Removed from both `mutation_freeze_gate.rs` and `pg_store.rs`, freeing `T7 <= 2,500` headroom (`mutation_freeze_gate.rs: 2,477 -> ~2,425`).
3. **Single `#[allow(clippy::disallowed_methods)]` poll site**: Consolidates bounded `try_wait()` sleep loops into ONE canonical loop in `process_io.rs`; callers without timeout/tick use pure blocking `child.wait()` (0 polling, 0 sleep).

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT75C-01` — Single Canonical Subprocess I/O Spine (`crates/nautilus-rust-harness/src/process_io.rs`, `<= 180` prod lines, `0` `unsafe`)**:
   - Export `TempDirCleanupGuard` (`new(path, warn_tag)`, `path()`, non-fatal Windows `ERROR_DIR_NOT_EMPTY` warning on `Drop`).
   - Export `StreamCapture { Null, File }`, `FileCaptureOptions<'a>`, `FileCapturedOutput`.
   - Export 1 single canonical engine (`run_command_file_captured`) + `FileCaptureOptions::simple(stdout, stderr)` constructor with zero `RC-0A` / `DUAL_PATH_WRAPPER_DRIFT` parallel wrappers:
     - `timeout == Some(d)` with `d.is_zero()` fails closed (`Err([PROCESS_IO_INVALID_TIMEOUT])`).
     - Collision-free per-invocation filenames via `(pid, AtomicU64 NEXT_CAPTURE_SEQ, nanos)` (`proc_{pid}_{seq}_stdout.log` / `proc_{pid}_{seq}_stderr.log`).
     - Immediately after `cmd.spawn()` (both `Ok` and `Err`), execute `cmd.stdout(Stdio::null()).stderr(Stdio::null())` to drop parent `OwnedHandle` copies before waiting/cleanup.
     - Zero-sleep `child.wait()` fast path when `timeout.is_none() && poll_interval.is_zero()`; bounded `child.try_wait()` loop with `poll_interval.max(Duration::from_millis(10))` otherwise (killing and reaping child on timeout).
     - Fail-closed `fs::read(&path).with_context(...)?` after child exit; zero `.ok().unwrap_or_default()`.
   - Export `pub mod process_io;` in `crates/nautilus-rust-harness/src/lib.rs`.

2. **`REQ-WT75C-02` — SSOT 1-Flow Caller Migrations & Duplicate Deletion**:
   - `mutation_freeze_gate.rs`: migrate `execute_cargo_mutants_once` (`scratch_dir: Some(&scratch_tmp_dir)`, `stdout: Null`, `stderr: File`, `poll_interval: 200ms`, `on_tick` progress callback; keep post-exit progress flush & stderr tail on missing `outcomes.json`), `verify_scoped_filter_covers_all_modules` (`stdout: File`, `stderr: Null`), and `run_single_acceptance_test_file` (`stdout: File`, `stderr: File`). Delete `IsolatedTargetCleanupGuard`.
   - `mutation_offload_gate.rs`: delete duplicate `TempDirCleanupGuard` and import `crate::process_io::TempDirCleanupGuard`.
   - `pg_store.rs`: migrate `run_command_with_timeout` to `process_io::run_command_file_captured` (`timeout: Some(Duration::from_secs(timeout_secs.max(1)))`, `poll_interval: 25ms`, `|_| {}`); preserve exact `CommandTimeoutResult` contract (`timed_out => exit_code = -1`).
   - `universal_gates.rs` (strictly `<= 2,500` prod lines): migrate `cargo clippy --message-format=json` (L781), `cargo check --bin` (L1771), `cargo fmt` (L2300), `cargo clippy` (L2358), and `cargo test --workspace` (L2413) to `crate::process_io::run_command_file_captured`.
   - `learning_release.rs` (L1730) & `runtime_soak_gate.rs` (L819): migrate `cargo build ... .output()` to `crate::process_io::run_command_file_captured`.

---

## 3. 6-Mode Aerospace Hazard Matrix (`FM-1..FM-6`) & 5-Layer ICD (`L1..L5`)

| Code | Failure Mode | Mandatory Fail-Closed Behavior |
| :---: | :--- | :--- |
| **FM-1** | Missing | Spawn/dir errors return `Err` (parent handles released); missing `outcomes.json` emits `MUTATION_OUTCOMES_MISSING` (`Blocked`) with stderr tail. |
| **FM-2** | Empty / Corrupted | `Some(Duration::ZERO)` returns `Err([PROCESS_IO_INVALID_TIMEOUT])`; raw `Vec<u8>` read losslessly; capture read error returns `Err` (0 `.ok().unwrap_or_default()`). |
| **FM-3** | Identity Mismatch | `(pid, AtomicU64 seq, nanos)` guarantees disjoint temp dirs & filenames across concurrent runs. |
| **FM-4** | Tampered / Zombie Hang | Detached grandchild holding handles never blocks EOF; returns immediately on direct child exit or timeout `child.kill()`. |
| **FM-5** | Forged Provenance / Lock | Fixed internal log names strictly inside `scratch_tmp_dir` or isolated OS temp dir — never inside `out_dir`. |
| **FM-6** | Signature / Gate Bypass | Exit status, `timed_out => -1`, `outcomes.json` kill-rate/baseline/safety-branch checks, and Behavioral AC exit-code checks remain 100% invariant. |

- **L1 AST**: Single `process_io` module; 0 `RC-0A` parallel wrappers; all `.rs` files `<= 2,500` prod lines (`T7`).
- **L2 Process/Env**: Zero anonymous pipes on Cargo/Mutants/AC runners; parent `OwnedHandle`s dropped immediately post-spawn; same-drive `scratch_tmp_dir` and `sccache --start-server` preserved.
- **L3 DB/Units**: `0` SQL DDL changes; finite `Duration` bounds (`timeout > 0`, `poll_interval >= 10ms`).
- **L4 JSON/Wire**: Lossless byte parity for `outcomes.json`, `nextest list --message-format json`, `cargo clippy --message-format=json`, `mutation_progress_<wt>.json`.
- **L5 Fail-Closed**: `0` `unsafe`, `0` `.ok().unwrap_or_default()`, `0` `unwrap`/`expect`/`panic` in production code.

---

## 4. Acceptance Criteria & 4 Authoring Questions

- **`AC-WT75C-01`**: `process_io::tests` passes all `FM-1..FM-6` unit tests including live OS grandchild-inheritance non-blocking proof (`< 2.5s` while grandchild keeps handles open `>= 7s`), timeout-kill with grandchild, zero-timeout rejection, missing binary `Err`, concurrent unique-file isolation, `StreamCapture::Null`, and `TempDirCleanupGuard` behavior.
- **`AC-WT75C-02`**: All 6 Cargo/Nextest/Mutants/Behavioral-AC call sites route through `process_io`; `0` remaining `Stdio::piped()` + `read_to_end().join()` loops on Cargo/Mutants/AC runners; `0` duplicate cleanup guard structs; regression tests in `pg_store::tests` and `mutation_freeze_gate::tests` prove non-blocking grandchild return and `MUTATION_OUTCOMES_MISSING` stderr-tail capture.
- **`AC-WT75C-03`**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace`, `cargo nextest run --workspace --profile ci`, `--sync --verify`, `--verify-halt-gates`, `--audit-quality WT-75C` (`>= 85%` diff mutation kill, `0` safety-branch missed, `0` timeout saturation, `T7 <= 2,500`), C3 review (`APPROVED`), and 6-block `TRACE_WT75C.md` all PASS.

---

## 5. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Confirmed Windows zombie-pipe hang in `WT-70C` (`mutation_freeze_gate.rs:1651-1803`); unified via CodeGraph/Graphify across all 6 Cargo/Nextest/AC sites. | `RESOLVED` |
| **2. Units & Bounds** | `8 <= 10` `.rs` files (`12 <= 15` total); `0` new deps; `0` `unsafe`; `0` SQL DDL; every `.rs` file `<= 2,500` prod lines (`T7`). | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Spawn error, zero timeout, log read error, missing `outcomes.json`, or non-zero exit fail closed; Windows `ERROR_DIR_NOT_EMPTY` on temp dir drop warns non-fatally. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` Harness OS lane; requires C3 cross-model review + Owner `\vault\sign WT-75C`; `NRH` release packaging deferred to Owner authorization (`Red Line #1`). | `RESOLVED` |
| **5. Cross-Domain Impact** | Isolated inside `D:\harness-flow`; zero hunk overlap with parallel `WT-75B`; unblocks `WT-70C` in `D:\nautilus-rust-v2` upon release. | `RESOLVED` |
| **6. Sequencing & Scope** | Owner approved full 8-file SSOT 1-flow migration in `WT-75C`, executing in parallel with `WT-75B`. | `RESOLVED` |
