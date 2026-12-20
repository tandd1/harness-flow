---
wt_id: WT-61A
risk_lane: high_risk
status: LOCKED_READY
target_files:
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - crates/nautilus-rust-harness/src/learning_loop_engine.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - .gitignore
  - docs/specs/SPEC_WT61A_CORE_DEBT_SWEEP_ZERO_TOKEN_PROGRESS_AND_GATE_HYGIENE.md
  - docs/plans/PLAN_WT61A_CORE_DEBT_SWEEP_ZERO_TOKEN_PROGRESS_AND_GATE_HYGIENE.md
  - docs/traces/TRACE_WT61A.md
---

# SPEC_WT61A — Core Debt Sweep (`#1..#8`), Zero-Token Mutation `%` Progress, C3 Anti-Truncation & Gate Hygiene

- **Plan**: [`PLAN_WT61A`](../plans/PLAN_WT61A_CORE_DEBT_SWEEP_ZERO_TOKEN_PROGRESS_AND_GATE_HYGIENE.md)
- **Follow-on WTs**: [`SPEC_WT61B`](./SPEC_WT61B_SUPPLY_CHAIN_COOLDOWN_TOOLS_TOML_AND_2PC_GOVERNANCE_SYNC.md) (Supply-Chain Cooldown, `harness/tools.toml`, `cargo-nextest 0.9.152`, 2PC `--sync-governance`), followed by `WT-62` (`crates/harness-core-pure` workspace sub-crate extraction to cut `cargo-mutants` compile time from ~25m to ~5m).
- **Prerequisites**: `WT-60A2` (`52850de`) & `NRH-1.5.15` active on `main`.
- **Budget**: `7` `.rs` governed files `<= 10` (`0` waivers, `0` new Cargo deps, `0` SQL DDL changes -> `--no-db-test`, `0` touches to `universal_gates.rs` currently at `2,494/2,500`, `lifecycle.rs <= 2,000`, `learning_loop_engine.rs <= 2,500`, target `GIT_DIFF <= 95 KB`).

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`)

### R1 — Zero-Token Mutation `%` Progress Display (`mutation_freeze_gate.rs`)
1. **Pure Progress Snapshot & Formatter**:
   - Define `MutationProgressSnapshot { wt_id, done, total, pct, caught, missed, timeout, unviable, elapsed_secs, eta_secs }` and pure helpers `read_mutants_out_progress(out_dir, wt_id, elapsed_secs)` and `format_mutation_progress_tty(&MutationProgressSnapshot)` (`L5_FAIL_CLOSED`: handle `total == 0` without division by zero, clamp `pct <= 100`, compute `eta_secs = None` when `done == 0` or `done >= total`).
   - Read total mutants from `out_dir/mutants.out/mutants.json` (array length) and completed counts from `caught.txt`, `missed.txt`, `timeout.txt`, `unviable.txt` (non-empty lines, `cargo-mutants 27.1.0` layout; fall back safely if files do not exist yet).
2. **Deadlock-Free `spawn()` + Dual Pipe Reader Threads + `1s` Poll Loop**:
   - Replace blocking `cmd.output()` in `execute_cargo_mutants_once` (`mutation_freeze_gate.rs`) with `cmd.spawn()` + two pipe reader threads draining `stdout` and `stderr` concurrently (matching `c3_evaluator.rs` Windows pipe deadlock guard) while retaining last-8-lines `stderr` capture on failure.
   - Poll child completion (`try_wait`) at `<= 1s` cadence:
     - **TTY mode (`std::io::stderr().is_terminal()`)**: Overwrite a single line in-place with `\r⏳ [MUTATION] {done}/{total} ({pct}%) | caught={c} missed={m} timeout={t} | {elapsed}s (ETA ~{eta}s)` and clear/newline cleanly on exit.
     - **Piped / Agent mode (`!std::io::stderr().is_terminal()`)**: Emit **0 progress bytes** to `stdout`/`stderr` (**0 extra LLM tokens**), and atomically write `<git-dir>/harness_state/mutation_progress_<wt_slug>.json` (`temp(pid+nanos) + sync_all + rename`) whenever `(done, total)` changes.

### R2 — Close Fail-Closed & Atomic IO Tech Debt (`#1..#3, #6..#8`) (`telemetry_soak_gate.rs`, `c3_evaluator.rs`, `learning_loop_engine.rs`)
1. **Atomic Receipt Helper (`telemetry_soak_gate.rs`, `c3_evaluator.rs`)**:
   - Fix `write_last_verify_receipt` (`telemetry_soak_gate.rs`) and `update_last_verify_receipt_c3_status` (`c3_evaluator.rs`) to fail-closed on `SystemTime::now().duration_since(UNIX_EPOCH)?` (zero `.unwrap_or(0)`) and write via unique temp file (`pid + nanos`) + `File::sync_all()` + `fs::rename`, cleaning up the temp file on write/sync/rename error.
2. **Fail-Closed Worktree Card Load (`learning_loop_engine.rs`)**:
   - Fix `handle_log_defect` (`learning_loop_engine.rs`) to propagate `store.load_cards()?` instead of swallowing errors with `.ok()...unwrap_or_else(...)`.
3. **PG `known_tech_debt` Resolution Helper**:
   - Normalize `file_path` in `persist_c3_known_debt_candidates` / `sync_known_tech_debt_sql` (`telemetry_soak_gate.rs`) by stripping trailing `:<line>` suffixes (`normalize_known_debt_file_path`) and normalizing `summary` whitespace/prefix so shifting line numbers across C3 rounds never create duplicate OPEN rows (`#6, #7, #8`).
   - Only persist C3 debt candidates to PG when the C3 verdict is `APPROVED` (`lifecycle.rs`), preventing `REJECTED_P0_P1` retry rounds from flooding `harness.known_tech_debt`.
   - Use canonical SQL upsert/dedup on `(project_id, file_path, category)` for `OPEN` rows so repeated sightings update `description`/`updated_at` in place rather than inserting duplicate rows.

### R3 — C3 Bundle Inline-Test Separation & Anti-Truncation (`c3_evaluator.rs`)
1. **Inline `#[cfg(test)]` Diff Hunk Split**:
   - In `build_clean_c3_context_bundle` (`c3_evaluator.rs`), when packaging `crates/*/src/*.rs` git diffs, split per-file diff hunks into production hunks (before the `#[cfg(test)]` boundary) and inline-test hunks (at/after `#[cfg(test)]`).
   - Assign production hunks to **Tier 0** (highest priority, never evicted by inline test volume) and inline `#[cfg(test)]` hunks to **Tier 1**.
   - When Tier 1 inline-test hunks exceed remaining budget, emit a deterministic compact summary listing the touched `fn test_*` signatures and omitted byte count instead of blind mid-line byte truncation.

### R4 — Gate Hygiene: `--close-prepare` Dirtying, `TRACE_<WT>.md` Lookup & Anchor Extractor Hardening (`lifecycle.rs`, `git_worktree.rs`, `learning_release.rs`, `learning_loop_engine.rs`, `.gitignore`)
1. **Worktree-First `TRACE_<WT>.md` Resolution (`lifecycle.rs`)**:
   - In `run_pre_sign_audit` and `run_complete_seal` (`lifecycle.rs`), pass the resolved worktree directory (`target_git_dir`) to `run_post_audit_learning_loop` / `sync_lessons_and_handover_from_trace` so invoking `--close-prepare <WT-ID>` with `--repo-root D:\harness-flow` always locates `<wt>/docs/traces/TRACE_<WT>.md` without `[TRACE_NOT_FOUND]` while still writing ledger/handover updates strictly to `config.repo.main_root`.
2. **Ephemeral Harness Receipt Parity (`.gitignore`, `git_worktree.rs`, `learning_release.rs`)**:
   - Synchronize `is_ephemeral_harness_receipt_path` (`git_worktree.rs`), `.gitignore`, and `sync_governance_to_all_projects` (`learning_release.rs`) to consistently recognize auto-generated ephemeral receipts (`docs/reports/ac_behavior_*.log`, `docs/reports/audit_findings_*.json`, `docs/reports/preflight_receipt_*.json`), eliminating manual `git checkout --` cleanup after `--close-prepare`.
3. **Anchor Extractor & Category Normalization Hardening (`learning_loop_engine.rs`)** *(Live `NRH-1.5.15` smoke-test finding)*:
   - Harden `extract_candidate_anchors_from_text` so bare file extensions (`.cmd`, `.rs`), glob patterns (`sql/*.sql`), and ALL_CAPS SQL/env/enum tokens (`GIT_DIFF`, `TIER_C_ADVISORY`) are never extracted as code/file anchors (eliminating false-positive `STALE_ANCHOR` deprecations on `HL-060`, `HL-062`, `HL-063`).
   - Strip surrounding `[...]` brackets when normalizing `category` in `sync_lessons_and_handover_from_trace` (emitting `HARNESS_OS` instead of `[HARNESS_OS]`).

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: Direct forensic audit of `WT-60A2` logs, live PostgreSQL `harness.known_tech_debt` (`#1..#8`), `cargo-mutants 27.1.0` runtime files, and live `NRH-1.5.15` `--sync-lessons` / `--prune-stale-lessons` smoke test (`RESOLVED`).
2. **Units & Bounds**: `7` governed `.rs` files `<= 10`; `0` touches to `universal_gates.rs`; `lifecycle.rs <= 2,000`; `learning_loop_engine.rs <= 2,500`; `0` bytes of mutation progress written to stdout/stderr when piped (`RESOLVED`).
3. **Failure Behavior (IF)**: `SystemTime` error, temp write/sync/rename failure, `store.load_cards()` error -> immediate `Err` fail-closed; `total == 0` -> `pct = 0, eta_secs = None`; corrupt `mutants.json` -> safe non-panicking fallback during live polling while final gate still relies on `outcomes.json` (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (`--no-db-test`, `0` SQL DDL changes); Owner explicitly approved atomic split (`WT-61A` + `WT-61B`), `cargo-nextest 0.9.152` in `WT-61B`, and `crates/harness-core-pure` in `WT-62` (`RESOLVED`).
5. **Cross-Domain Impact**: `mutation_progress_<wt_slug>.json` is stored under `<git-dir>/harness_state/` (outside Git working tree, zero worktree dirtiness); `.gitignore` & `is_ephemeral_harness_receipt_path` synced identically to `D:\harness-flow` and `D:\nautilus-rust-v2` (`RESOLVED`).

## 3. Acceptance Criteria
1. **AC-WT61A-01 (R1 Zero-Token Progress)**: Unit tests prove `read_mutants_out_progress` & `format_mutation_progress_tty` handle `total = 0`, `done > total`, and valid `mutants.out/` fixtures; piped-mode progress writer emits `0` stderr bytes and writes atomic valid JSON to `harness_state/mutation_progress_<wt_slug>.json` with zero leftover `.tmp` files.
2. **AC-WT61A-02 (R2 Fail-Closed & Atomic IO)**: Unit tests prove `write_last_verify_receipt` & `update_last_verify_receipt_c3_status` write atomically without leftover `.tmp` and reject invalid paths; `handle_log_defect` returns `Err` fail-closed when `load_cards()` fails; `normalize_known_debt_file_path` strips `:line` suffixes and deduplicates repeated C3 findings; `lifecycle.rs` persists C3 debt only on `APPROVED`.
3. **AC-WT61A-03 (R3 C3 Inline-Test Separation)**: Unit tests prove `build_clean_c3_context_bundle` keeps 100% of production hunks in Tier 0 when a large `.rs` file has a huge `#[cfg(test)]` diff, and emits `fn test_*` summary when Tier 1 inline tests exceed budget.
4. **AC-WT61A-04 (R4 Hygiene & Anchor Hardening)**: Unit/E2E tests prove `sync_lessons_and_handover_from_trace` finds `TRACE_<WT>.md` in the target worktree when invoked from `main_root`, `is_ephemeral_harness_receipt_path` recognizes `ac_behavior_*.log` / `audit_findings_*.json` / `preflight_receipt_*.json`, category strips `[HARNESS_OS]` -> `HARNESS_OS`, and `extract_candidate_anchors_from_text` rejects bare extensions (`.cmd`), globs (`sql/*.sql`), and ALL_CAPS tokens (`GIT_DIFF`, `TIER_C_ADVISORY`).
5. **AC-WT61A-05 (Full Factory Gates)**: `cargo fmt --check`, `clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc`, `cargo nextest --workspace --profile ci`, `--sync --verify`, `--audit-quality WT-61A` (`>= 85%` kill, `0` safety missed), C3 `APPROVED`, Remote CI GREEN, and `--close-prepare WT-61A` PASS.
