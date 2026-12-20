# PLAN_WT61A — Core Debt Sweep (`#1..#8`), Zero-Token Mutation `%` Progress, C3 Anti-Truncation & Gate Hygiene

- **Spec**: [`SPEC_WT61A`](../specs/SPEC_WT61A_CORE_DEBT_SWEEP_ZERO_TOKEN_PROGRESS_AND_GATE_HYGIENE.md)
- **Risk Lane**: `high_risk` (`--no-db-test`) | **Governed Files**: `7` `.rs` `<= 10` (`0` waivers, `0` new deps, `0` SQL DDL) | **Diff Target**: `<= 95 KB`.

## Impact Analysis

- **Blast Radius**:
  - `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`: Add pure `MutationProgressSnapshot`, `read_mutants_out_progress`, `format_mutation_progress_tty`, `write_mutation_progress_json_atomic`; upgrade `execute_cargo_mutants_once` from blocking `cmd.output()` to `spawn()` + dual pipe reader threads + `1s` poll loop (TTY `\r`, piped 0-byte stderr + atomic JSON in `<git-dir>/harness_state/`).
  - `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`: Harden `write_last_verify_receipt` (fail-closed `SystemTime` + `pid+nanos` + `sync_all` + cleanup), add `normalize_known_debt_file_path` (`:line` stripping) + canonical `OPEN` upsert in `sync_known_tech_debt_sql`.
  - `crates/nautilus-rust-harness/src/c3_evaluator.rs`: Harden `update_last_verify_receipt_c3_status` (fail-closed `SystemTime` + `pid+nanos` + `sync_all` + cleanup); split `crates/*/src/*.rs` diff hunks into Tier 0 production vs Tier 1 `#[cfg(test)]` with `fn test_*` summary on budget overflow.
  - `crates/nautilus-rust-harness/src/learning_loop_engine.rs`: Make `handle_log_defect` fail-closed on `store.load_cards()?`; harden `extract_candidate_anchors_from_text` against bare extensions/globs/ALL_CAPS tokens; strip `[...]` from parsed trace categories; allow explicit worktree trace directory in `sync_lessons_and_handover_from_trace` / `run_post_audit_learning_loop`.
  - `crates/nautilus-rust-harness/src/lifecycle.rs`: Pass resolved `target_git_dir` to `run_post_audit_learning_loop`; gate `persist_c3_known_debt_candidates` to `APPROVED` C3 verdicts only (`<= 2,000` prod lines).
  - `crates/nautilus-rust-harness/src/git_worktree.rs`, `learning_release.rs`, `.gitignore`: Unify ephemeral receipt paths (`ac_behavior_*.log`, `audit_findings_*.json`, `preflight_receipt_*.json`) across clean-worktree gate, `.gitignore`, and `--sync-governance`.
- **Line Budget (`T7 <= 2,500`)**: `universal_gates.rs` untouched (`2,494/2,500`); `lifecycle.rs <= 2,000` (currently `1,946`); `learning_loop_engine.rs <= 2,500` (currently `2,310`).
- **6-Mode Hazard Matrix (`FM-1..FM-6`)**:
  - `FM-1/FM-2` (Windows pipe deadlock / orphaned child): Dual pipe reader threads + `try_wait` loop + `kill`/`wait` cleanup.
  - `FM-3` (`total == 0` / corrupt `mutants.json` / `done > total`): Zero div-by-zero, clamped `pct`, non-panicking live poll.
  - `FM-4` (non-atomic receipt / clock skew): Fail-closed `SystemTime?`, unique `pid+nanos` temp + `sync_all` + unlink on error.
  - `FM-5` (C3 bundle cuts production hunks due to huge inline tests): Deterministic Tier 0 prod vs Tier 1 `#[cfg(test)]` split.
  - `FM-6` (duplicate `known_tech_debt` / false-positive stale prune / dirty `--close-prepare`): Canonical stripped `file_path`, APPROVED-only persist, strict anchor filter, unified ephemeral receipt patterns.
- **Rollback Strategy**: Pure Git revert of merge commit (`0` SQL DDL changes; `0` Cargo dependency changes).

## 1. 5-Layer ICD Checklist

- [x] **CHK-01 (Provision & Preflight)**: Run `--prepare-wt WT-61A --risk-lane high_risk --no-db-test`, move `SPEC_WT61A`/`PLAN_WT61A` into worktree, refresh CodeGraph/Graphify, pass `--preflight-wt WT-61A`.
- [x] **CHK-02 (`L4`/`L5` Zero-Token Mutation Progress & Atomic IO)**: Implement R1 (`mutation_freeze_gate.rs`) and R2 (`telemetry_soak_gate.rs`, `c3_evaluator.rs`, `learning_loop_engine.rs`).
- [x] **CHK-03 (`L2`/`L3` C3 Inline-Test Split & Gate Hygiene)**: Implement R3 (`c3_evaluator.rs`) and R4 (`lifecycle.rs`, `git_worktree.rs`, `learning_release.rs`, `learning_loop_engine.rs`, `.gitignore`).
- [x] **CHK-04 (Adversarial TDD & Targeted Pre-Mutants)**: Add boundary tests for AC-WT61A-01..04; run targeted `cargo mutants --re` pre-check on new pure helpers (`>= 90%` kill, `0` safety missed).
- [ ] **CHK-05 (Full Factory Verification & Closure)**: Pass `fmt`, `clippy -D warnings`, `rustdoc -D warnings`, `nextest --profile ci`, `--sync --verify`, `--audit-quality WT-61A`, C3 (`APPROVED`), and `--close-prepare WT-61A` -> halt at `🛑 [AWAITING_OWNER_APPROVAL]` for `\vault\sign WT-61A`.
