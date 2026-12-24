---
id: PLAN_WT72_SELF_IMPROVING_SHIFT_LEFT_HARNESS_AND_PER_FILE_MUTATION_CACHE
spec_id: SPEC_WT72_SELF_IMPROVING_SHIFT_LEFT_HARNESS_AND_PER_FILE_MUTATION_CACHE
module: nautilus_rust_harness
milestone: WT-72
status: READY_FOR_WT72
created_at: 2026-12-24
updated_at: 2026-12-24
---

# PLAN_WT72 — 2-Lane Self-Improving Shift-Left Harness, Declarative AST Engine, Per-File Mutation Cache & Upstream Fail-Closed Fixes (`NRH-2.0.9`)

- **1:1 Authoritative Specification**: [`SPEC_WT72_SELF_IMPROVING_SHIFT_LEFT_HARNESS_AND_PER_FILE_MUTATION_CACHE.md`](../specs/SPEC_WT72_SELF_IMPROVING_SHIFT_LEFT_HARNESS_AND_PER_FILE_MUTATION_CACHE.md)
- **Allowed Paths**: `task_contract.json`, `crates/harness-core-pure/**`, `crates/nautilus-rust-harness/**`, `configs/**`, `docs/**`

---

## 1. Work Packages (`WP-72.1` .. `WP-72.5`)

### `WP-72.1` — Pure Policy Graduation, AST YAML Validator, Per-File Mutation Planner & Temp Guard (`crates/harness-core-pure/src/policy_graduation.rs`, `lib.rs`)
1. Implement `UpgradeLane` (`HotPolicyNow`, `CompiledEngineNext`) and `classify_upgrade_lane(...) -> (UpgradeLane, String)` with deterministic fail-closed `remediation_hint` synthesis.
2. Implement pure-stdlib `AstRuleSpec` parser & validator for `configs/gates/ast_rules/*.yml` (`id`, `language`, `severity`, `message`, `remediation_hint`, `rule`, optional `must_match` / `must_not_match`), failing closed on malformed or incomplete manifests.
3. Implement `PerFileMutationEntry`, `split_unified_diff_by_file`, `select_reusable_per_file_entries` (with blob/hunk/env digest checks + `missed == 0` + `safety_branch_missed_count == 0` + `total_viable > 0` + conservative module-stem reference invalidation), and `merge_per_file_cached_and_fresh_eval`.
4. Implement `is_ephemeral_temp_project_root(normalized_path, temp_roots) -> bool`.
5. Export `pub mod policy_graduation;` in `crates/harness-core-pure/src/lib.rs`.

### `WP-72.2` — Declarative `ast-grep` Gate, `--promote-policy` + Tricorder Dry-Run & Per-File Cache I/O (`crates/nautilus-rust-harness/src/ast_policy_gate.rs`, `lib.rs`, `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml`)
1. Implement `ast_policy_gate.rs` with 8-tag `@doct` header:
   - `evaluate_ast_policy_rules(repo_root, findings)` & `verify_ast_rules_stage1(repo_root, modified_files)` executing `ast-grep` (fallback `sg`) on `configs/gates/ast_rules/*.yml` with `#[cfg(test)]` filtering and fail-closed error handling.
   - `handle_promote_policy_cli(repo, grad_id, dry_run)` running Tricorder positive/negative fixture tests and `< 2s` full-repo production dry-run before atomic promotion (auto-abort/rollback on any false positive).
   - Per-file mutation cache I/O helpers (`resolve_per_file_mutation_cache_path`, `compute_workspace_env_fingerprint_sha256`, `load_per_file_mutation_cache`, `save_per_file_mutation_cache`, `clear_per_file_mutation_cache`, `extract_per_file_outcomes_from_mutants_out`) so `mutation_freeze_gate.rs` remains strictly `<= 2,500` production lines.
2. Author initial verified PDI rule `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml`.
3. Export `pub mod ast_policy_gate;` in `crates/nautilus-rust-harness/src/lib.rs`.

### `WP-72.3` — Learning Graduation Wiring, Stage 1/2 AST & Shift-Left `TRACE` Footer (`learning_loop_engine.rs`, `telemetry_soak_gate.rs`, `quality_audit.rs`)
1. Add `upgrade_lane` and `remediation_hint` to `RuleGraduationCandidate` and wire `--promote-policy <GRAD-ID>` in `learning_loop_engine.rs` (keeping production lines `<= 2,500`).
2. Display `upgrade_lane` and `remediation_hint` in `format_rule_graduation_candidates_summary` (`telemetry_soak_gate.rs`).
3. Wire `ast_policy_gate::verify_ast_rules_stage1` into `verify_candidate_diff_and_halt_gates` and `ast_policy_gate::evaluate_ast_policy_rules` + Shift-Left `audit_trace_file` / `audit_trace_honesty` into `execute_quality_audit_detailed` (`quality_audit.rs`).

### `WP-72.4` — Per-File Incremental Mutation Cache & Upstream Fail-Closed Fixes (`mutation_freeze_gate.rs`, `learning_release.rs`)
1. Wire per-file incremental mutation cache planning, incremental diff patch execution (with live baseline), conservation-preserving merge, and dual-cache fail-closed clearing in `mutation_freeze_gate.rs` while keeping production lines strictly `<= 2,500`.
2. Fix `verify_merge_head_sealed_provenance` (`learning_release.rs`) to fail closed with `[MERGE_BLOCKED: MISSING_MERGE_HEAD]` when `MERGE_HEAD` is absent on `main`/`master`.
3. Guard `ensure_runtime_binary_auto_synced` (`learning_release.rs`) with `is_ephemeral_temp_project_root` so `%TEMP%` test roots never pollute `harness/config/rust_runtime_registry.json`.

### `WP-72.5` — Unit Tests, Verification Gates, C3 Review & Seal (Defer Release Packaging)
1. Add comprehensive unit tests covering `AC-WT72-01` .. `AC-WT72-07` without mutating pre-existing test assertions (`Red Line #2`).
2. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, `--sync --verify`, `--verify-halt-gates`, `--audit-quality WT-72`, commit code + synced Living Doct metadata, run `--run-c3-review WT-72`, commit attestation receipt, and run `--close-prepare WT-72`.
3. After Owner `\vault\sign WT-72` and `--complete-seal WT-72`, merge `WT-72` onto `D:\harness-flow` `main` and **STOP before `--build-release-binary`** until Owner confirms active `D:\nautilus-rust-v2` micro-WTs are closed.

---

## Impact Analysis

- **Blast Radius**: `9` Rust files (`2` new cohesive modules: `crates/harness-core-pure/src/policy_graduation.rs` and `crates/nautilus-rust-harness/src/ast_policy_gate.rs`; `7` localized edits across `lib.rs`, `learning_loop_engine.rs`, `telemetry_soak_gate.rs`, `quality_audit.rs`, `mutation_freeze_gate.rs`, `learning_release.rs`) + `1` declarative AST PDI rule (`configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml`) + `2` SPEC/PLAN docs (`12 <= 15` governed files). Zero SQL DDL migrations, zero new external crates, zero `.agents/` byte additions, zero mutations to pre-existing test assertions (`Red Line #2`).
- **Line Budget (`T7 <= 2,500` Production Lines / Module)**: All new pure logic is isolated in `crates/harness-core-pure/src/policy_graduation.rs` and new I/O logic in `crates/nautilus-rust-harness/src/ast_policy_gate.rs`; `learning_loop_engine.rs` (`2489` -> `<= 2498`), `mutation_freeze_gate.rs` (`2500` -> `<= 2495` via delegating cache helpers), `quality_audit.rs` (`<= 2450`), `learning_release.rs` (`<= 1960`), `telemetry_soak_gate.rs` (`<= 1480`).
- **Rollback Strategy**: Atomic git branch `feat/wt72-self-improving-shift-left-harness-and-per-file-mutation-cache` isolated from `NRH-2.0.8` active runtime in `harness/config/rust_runtime_registry.json`. Reverting the WT-72 merge commit or keeping `NRH-2.0.8` pinned restores prior runtime behavior with zero schema or downstream state drift.

---

## 3. Acceptance Verification

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --no-fail-fast
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --verify-halt-gates --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --audit-quality WT-72 --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --run-c3-review WT-72 --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --close-prepare WT-72 --repo-root D:\harness-flow
```
