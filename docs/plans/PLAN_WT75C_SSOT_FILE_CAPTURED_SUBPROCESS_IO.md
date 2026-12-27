---
id: PLAN_WT75C_SSOT_FILE_CAPTURED_SUBPROCESS_IO
spec_id: SPEC_WT75C_SSOT_FILE_CAPTURED_SUBPROCESS_IO
module: nautilus_rust_harness
milestone: WT-75C
status: READY_FOR_WT75C
created_at: 2026-12-27
updated_at: 2026-12-27
---

# PLAN_WT75C — SSOT Single-Flow File-Backed Subprocess I/O Spine (Zero Windows Zombie-Pipe Hang)

- **1:1 Authoritative Specification**: [`SPEC_WT75C_SSOT_FILE_CAPTURED_SUBPROCESS_IO.md`](../specs/SPEC_WT75C_SSOT_FILE_CAPTURED_SUBPROCESS_IO.md)
- **Allowed Paths (`task_contract.json`)**: `task_contract.json`, `crates/nautilus-rust-harness/**`, `docs/**`
- **Target WT**: `WT-75C` (`feat/wt75C-task`, parallel with `WT-75B` — zero hunk overlap).

---

## 1. Work Packages (`WP-75C.1` .. `WP-75C.4`)

### `WP-75C.1` — Provision `WT-75C`, Pass Pre-Flight & Author RED Regression Proof
1. Write canonical 1:1 `SPEC_WT75C` and `PLAN_WT75C`, lock `task_contract.json` `allowed_paths`, and pass `--preflight-wt WT-75C`.
2. **RED Stage**: Add real-process grandchild-inheritance regression test against `pg_store::run_command_with_timeout` (child exits/times out while detached grandchild holds stdout/stderr handles `>= 7s`, asserting return `< 2.5s`) and prove RED failure before patching production code.

### `WP-75C.2` — Implement Single Canonical `process_io.rs` Engine (`REQ-WT75C-01`)
1. Create `crates/nautilus-rust-harness/src/process_io.rs` (`<= 180` prod lines, `0` `unsafe`, `0` new deps, full `@doct` header) with `TempDirCleanupGuard`, `StreamCapture`, `FileCaptureOptions`, `FileCapturedOutput`, `run_command_file_captured_with_tick`, and `run_command_file_captured`.
2. Register `pub mod process_io;` in `crates/nautilus-rust-harness/src/lib.rs`.
3. Add comprehensive `FM-1..FM-6` unit tests in `process_io::tests`.

### `WP-75C.3` — SSOT 1-Flow Caller Migrations & Duplicate Deletion (`REQ-WT75C-02`)
1. `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs` (`2,477 -> ~2,425` prod lines): migrate `execute_cargo_mutants_once`, `verify_scoped_filter_covers_all_modules`, and `run_single_acceptance_test_file`; delete `IsolatedTargetCleanupGuard`; add real-process grandchild & missing-outcomes regression tests.
2. `crates/nautilus-rust-harness/src/mutation_offload_gate.rs` (`2,178 -> ~2,170` prod lines): delete duplicate `TempDirCleanupGuard`; reuse `crate::process_io::TempDirCleanupGuard`.
3. `crates/nautilus-rust-harness/src/pg_store.rs` (`2,382 -> ~2,340` prod lines): migrate `run_command_with_timeout` to `process_io::run_command_file_captured_with_tick` (turns `WP-75C.1` RED test GREEN).
4. `crates/nautilus-rust-harness/src/universal_gates.rs` (strictly `<= 2,500` prod lines): migrate `cargo clippy`/`check`/`fmt`/`test` calls to `crate::process_io::run_command_file_captured`.
5. `crates/nautilus-rust-harness/src/learning_release.rs` (L1730) & `crates/nautilus-rust-harness/src/runtime_soak_gate.rs` (L819): migrate `cargo build ... .output()` calls to `crate::process_io::run_command_file_captured`.

### `WP-75C.4` — Full Local CI Parity, Mutation Audit, Living Atlas Sync, C3 Review & Close-Prepare
1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace`, `cargo nextest run --workspace --profile ci`, `--sync --verify`, `--verify-halt-gates`, and `--audit-quality WT-75C`.
2. Update 6-block `docs/traces/TRACE_WT75C.md`, run `--run-c3-review WT-75C` (`APPROVED`), and run `--close-prepare WT-75C` (`🛑 [AWAITING_OWNER_APPROVAL]`).

---

## Impact Analysis

- **Blast Radius**: `8` Rust files (`process_io.rs` new, `lib.rs`, `mutation_freeze_gate.rs`, `mutation_offload_gate.rs`, `pg_store.rs`, `universal_gates.rs`, `learning_release.rs`, `runtime_soak_gate.rs`), `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, and 1:1 SPEC/PLAN docs. Zero edits to `lifecycle.rs`, `harness-core-pure`, `sql/`, or `.agents/`.
- **Line Budget (`T7 <= 2,500`)**: `process_io.rs` (`~160`), `mutation_freeze_gate.rs` (`2,477 -> ~2,425`), `mutation_offload_gate.rs` (`2,178 -> ~2,170`), `pg_store.rs` (`2,382 -> ~2,340`), `universal_gates.rs` (`<= 2,500`).
- **Rollback Strategy**: Isolated branch `feat/wt75C-task`; zero schema or wire changes.

---

## 2. Acceptance Verification

```powershell
$env:CARGO_BUILD_JOBS='4'; $env:NEXTEST_TEST_THREADS='4'
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
$env:RUSTDOCFLAGS='-D warnings'; cargo doc --no-deps --workspace
cargo nextest run --workspace --profile ci --no-fail-fast
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root D:\harness-flow\.worktrees\wt75C-task
D:\harness-flow\harness-rust.cmd --verify-halt-gates --repo-root D:\harness-flow\.worktrees\wt75C-task
D:\harness-flow\harness-rust.cmd --audit-quality WT-75C --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --run-c3-review WT-75C --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --close-prepare WT-75C --repo-root D:\harness-flow
```
