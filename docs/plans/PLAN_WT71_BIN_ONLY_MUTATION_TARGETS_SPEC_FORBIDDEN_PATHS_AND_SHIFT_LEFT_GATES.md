---
id: PLAN_WT71_BIN_ONLY_MUTATION_TARGETS_SPEC_FORBIDDEN_PATHS_AND_SHIFT_LEFT_GATES
spec_id: SPEC_WT71_BIN_ONLY_MUTATION_TARGETS_SPEC_FORBIDDEN_PATHS_AND_SHIFT_LEFT_GATES
module: nautilus_rust_harness
milestone: WT-71
status: READY_FOR_WT71
created_at: 2026-12-23
updated_at: 2026-12-23
---

# PLAN_WT71 — Bin-Only Mutation Targets, SPEC-Aware `forbidden_paths`, and Shift-Left Gates (`NRH-2.0.8`)

- **1:1 Authoritative Specification**: [`SPEC_WT71_BIN_ONLY_MUTATION_TARGETS_SPEC_FORBIDDEN_PATHS_AND_SHIFT_LEFT_GATES.md`](../specs/SPEC_WT71_BIN_ONLY_MUTATION_TARGETS_SPEC_FORBIDDEN_PATHS_AND_SHIFT_LEFT_GATES.md)
- **Allowed Paths**: `task_contract.json`, `crates/harness-core-pure/**`, `crates/nautilus-rust-harness/**`, `configs/**`, `docs/**`

---

## 1. Work Packages (`WP-71.1` .. `WP-71.5`)

### `WP-71.1` — Dynamic Cargo Target Filter for Bin-Only & Mixed Crates (`mutation_policy.rs`, `mutation_freeze_gate.rs`)
1. Add `MutationCargoTargetFilter` (`LibOnly`, `BinsOnly`, `DefaultTargets`), `crate_manifest_has_lib_target`, and `select_mutation_cargo_target_filter` to `crates/harness-core-pure/src/mutation_policy.rs`.
2. Add `pub target_filter: MutationCargoTargetFilter` to `MutationInvocationOptions<'a>` in `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`, emit `options.target_filter.nextest_target_args()` in `build_cargo_mutants_invocation`, pass `target_filter` into `verify_scoped_filter_covers_all_modules`, and resolve `target_filter` from touched crates in `run_diff_mutation_gate_using_programs`.
3. Update `build_cargo_test_command_for_file` to pass `--bin <stem>` for `src/bin/<stem>.rs` targets.

### `WP-71.2` — SPEC-Aware Fail-Closed `forbidden_paths` (`pg_store.rs`)
1. Implement `resolve_contract_forbidden_paths(is_hf_project: bool, spec_targets: &[String]) -> Vec<String>` in `crates/nautilus-rust-harness/src/pg_store.rs`.
2. Keep `bin/releases/**` unconditionally protected for `harness-flow`; exempt `crates/nautilus-rust-node/src/bin/arch_doc_sync.rs` for project repos ONLY on exact normalized SPEC `target_files` match (rejecting wildcard bypasses).

### `WP-71.3` — Stage 1 (`<1s`) & Stage 2 (`0.1s`) Shift-Left Fail-Closed Gates (`harness_invariants.json`, `semantic_gates.rs`, `c3_evaluator.rs`)
1. Add `HARNESS-NO-SILENT-OK-UNWRAP-OR-DEFAULT` to `configs/gates/harness_invariants.json`.
2. Extend `SafetyUnwrapVisitor` in `crates/nautilus-rust-harness/src/semantic_gates.rs` to catch single-line and multi-line `.ok().unwrap_or_default()` in diff-touched production code (`AST_SILENT_OK_UNWRAP_OR_DEFAULT`).
3. Implement `verify_c3_preconditions_before_invocation` in `crates/nautilus-rust-harness/src/c3_evaluator.rs` and invoke it at the top of `execute_c3_adversarial_review` to block dirty worktrees and missing/corrupt/blocked/stale `audit_findings_<wt>.json` before any C3 LLM invocation.

### `WP-71.4` — Closed-Loop Shift-Left Metrics & Stage Routing (`telemetry_soak_gate.rs`, `learning_loop_engine.rs`)
1. Implement `ShiftLeftMetrics`, `defect_stage_rank`, `compute_shift_left_metrics`, and `recommend_shift_left_gate` in `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`, and render Shift-Left summary metrics in `format_rule_graduation_candidates_summary`.
2. Add `target_left_stage` to `RuleGraduationCandidate` and wire `recommend_shift_left_gate` + `compute_shift_left_metrics` into `analyze_rule_graduation_candidates` in `crates/nautilus-rust-harness/src/learning_loop_engine.rs` (keeping production lines strictly `<= 2,500`).

### `WP-71.5` — Unit Tests, Line-Ceiling Audit, C3 Review, & Closure Gate
1. Add unit tests verifying `AC-WT71-01` .. `AC-WT71-05` without mutating any pre-existing test assertions (`Red Line #2`).
2. Run `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, `--sync --verify`, `--verify-halt-gates`, `--audit-quality WT-71`, commit code + synced Living Doct metadata, run `--run-c3-review WT-71`, commit attestation receipt, and run `--close-prepare WT-71`.

---

## 2. Acceptance Verification

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --no-fail-fast
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --verify-halt-gates --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --audit-quality WT-71 --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --run-c3-review WT-71 --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --close-prepare WT-71 --repo-root D:\harness-flow
```
