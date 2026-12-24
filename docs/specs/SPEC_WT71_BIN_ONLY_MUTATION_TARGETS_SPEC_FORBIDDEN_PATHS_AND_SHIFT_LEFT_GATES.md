---
id: SPEC_WT71_BIN_ONLY_MUTATION_TARGETS_SPEC_FORBIDDEN_PATHS_AND_SHIFT_LEFT_GATES
module: nautilus_rust_harness
pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES, P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-71
status: READY_FOR_WT71
superseded_by: null
target_files:
  - crates/harness-core-pure/src/mutation_policy.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - configs/gates/harness_invariants.json
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - crates/nautilus-rust-harness/src/learning_loop_engine.rs
  - docs/specs/SPEC_WT71_BIN_ONLY_MUTATION_TARGETS_SPEC_FORBIDDEN_PATHS_AND_SHIFT_LEFT_GATES.md
  - docs/plans/PLAN_WT71_BIN_ONLY_MUTATION_TARGETS_SPEC_FORBIDDEN_PATHS_AND_SHIFT_LEFT_GATES.md
created_at: 2026-12-23
updated_at: 2026-12-23
commit_binding: 5ec68b4
---

# SPEC_WT71 — Bin-Only Mutation Targets, SPEC-Aware `forbidden_paths`, and Shift-Left Gates (`NRH-2.0.8`)

- **1:1 Implementation Plan**: [`PLAN_WT71_BIN_ONLY_MUTATION_TARGETS_SPEC_FORBIDDEN_PATHS_AND_SHIFT_LEFT_GATES.md`](../plans/PLAN_WT71_BIN_ONLY_MUTATION_TARGETS_SPEC_FORBIDDEN_PATHS_AND_SHIFT_LEFT_GATES.md)
- **Baseline**: `D:\harness-flow` `main` (`NRH-2.0.7`, commit `5ec68b4`), targeting patch release **`NRH-2.0.8`**.
- **Atomic Scope**: `7` Rust source files + `1` gate manifest (`configs/gates/harness_invariants.json`) + `2` SPEC/PLAN docs (`10 <= 10` governed files, `0` waivers, `0` new external crates, `0` pre-existing test assertion mutations, `0` schema migrations, `0` bytes added to `.agents/`).

---

## 1. Empirical Root Causes

1. **Bin-Only Crate Failure in `cargo-mutants` & `nextest`**: During `WT-70A` on `D:\nautilus-rust-v2`, modifying `crates/nautilus-rust-node/src/bin/arch_doc_sync.rs` (a bin-only crate with `[[bin]]` targets and no `[lib]` target) caused `--audit-quality` to fail because `mutation_freeze_gate.rs:941` (`build_cargo_mutants_invocation`) and `mutation_freeze_gate.rs:1588` (`verify_scoped_filter_covers_all_modules`) unconditionally pass `--lib` to `cargo nextest` (`error: no library targets found in package nautilus-rust-node`). Additionally, `build_cargo_test_command_for_file` (`mutation_freeze_gate.rs:226`) passed `--lib <stem>` even for `src/bin/<stem>.rs` targets.
2. **Unconditional `forbidden_paths` Conflict in `--prepare-wt`**: `pg_store.rs:1628-1632` hardcodes `forbidden_paths = ["crates/nautilus-rust-node/src/bin/arch_doc_sync.rs"]` for project repositories even when the WT's approved `SPEC` explicitly lists `crates/nautilus-rust-node/src/bin/arch_doc_sync.rs` in YAML `target_files`, causing an avoidable Red Line #1 conflict during `WT-70A`.
3. **Shift-Left Stage 1/2 Escapes & Unmeasured Leftward Shift (Approved Option A)**:
   - Silent `.ok().unwrap_or_default()` error swallowing in production code was previously caught late at C3 review instead of `<1s` Stage 1 (`harness_invariants.json` + AST scan in `semantic_gates.rs`).
   - Running `--run-c3-review` on a worktree with uncommitted Living Doct/code edits or a missing/stale/blocked `docs/reports/audit_findings_<wt>.json` wasted full cross-model C3 rounds only to hit `REVIEWER_ATTESTATION_STALE_HEAD` later.
   - `analyze_rule_graduation_candidates` lacked quantitative Shift-Left telemetry (`left_catch_ratio`, `mean_detection_stage`, `stage_counts`) and explicit `target_left_stage` routing (`STAGE_1_PRE_COMMIT` / `STAGE_2_LOCAL_AUDIT` / `STAGE_3_MUTATION_GATE`).

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT71-01` — Dynamic Cargo Target Filter for Bin-Only & Mixed Crates (`crates/harness-core-pure/src/mutation_policy.rs`, `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`)**:
   - Define `MutationCargoTargetFilter` (`LibOnly` default -> `&["--lib"]`, `BinsOnly` -> `&["--bins"]`, `DefaultTargets` -> `&[]`) in `harness_core_pure::mutation_policy`, along with pure helpers `crate_manifest_has_lib_target(cargo_toml: &str, src_lib_exists: bool) -> bool` and `select_mutation_cargo_target_filter(touched_crate_has_lib: &[bool], any_touched_bin_rs: bool) -> MutationCargoTargetFilter`:
     - When `touched_crate_has_lib` is empty -> `LibOnly`.
     - When NO touched crate has a `[lib]` target (`!any_has_lib`) -> `BinsOnly` (`--bins`).
     - When mixed lib + bin-only crates are touched, or any touched file is `src/main.rs` or `src/bin/*.rs` alongside a lib crate -> `DefaultTargets` (`&[]`, omitting `--lib` and `--bins` so Cargo never errors with `no library targets found` on bin-only crates).
     - Otherwise (all touched crates have `[lib]` and no bin entry files are touched) -> `LibOnly` (`--lib`, preserving legacy fast unit-test behavior).
   - Add `pub target_filter: MutationCargoTargetFilter` (with `#[default]` = `LibOnly`) to `MutationInvocationOptions<'a>` (`RC-0A`, zero breaking change to `build_cargo_mutants_invocation`), emit `options.target_filter.nextest_target_args()` in `build_cargo_mutants_invocation`, propagate `target_filter` to `verify_scoped_filter_covers_all_modules`, and resolve `target_filter` from `repo_root` + `touched_rs` in `run_diff_mutation_gate_using_programs`.
   - In `build_cargo_test_command_for_file`, pass `--bin <stem>` instead of `--lib <stem>` when `rel_path` matches `src/bin/<stem>.rs` or `*/src/bin/<stem>.rs`.

2. **`REQ-WT71-02` — SPEC-Aware Fail-Closed `forbidden_paths` Resolution (`crates/nautilus-rust-harness/src/pg_store.rs`)**:
   - Add `resolve_contract_forbidden_paths(is_hf_project: bool, spec_targets: &[String]) -> Vec<String>` and invoke it during `--prepare-wt` contract generation (`pg_store.rs:1628`).
   - For `harness-flow` (`is_hf_project == true`), ALWAYS return `vec!["bin/releases/**"]` (never exempt via SPEC).
   - For project repositories (`is_hf_project == false`), default to `vec!["crates/nautilus-rust-node/src/bin/arch_doc_sync.rs"]`, and exempt that path ONLY when an exact normalized path match (`crates/nautilus-rust-node/src/bin/arch_doc_sync.rs`, never via wildcard globs such as `crates/**`) is explicitly listed in `spec_targets`, emitting an explicit audit notice on stdout.

3. **`REQ-WT71-03` — Stage 1 (`<1s`) Fail-Closed Guard for Swallowed `.ok().unwrap_or_default()` (`configs/gates/harness_invariants.json`, `crates/nautilus-rust-harness/src/semantic_gates.rs`)**:
   - Add `HARNESS-NO-SILENT-OK-UNWRAP-OR-DEFAULT` (`scope: "production_only"`, `severity: "BLOCKED"`, `contains_all_tokens: [".ok().unwrap_or_default()"]`) to `configs/gates/harness_invariants.json`.
   - Extend `audit_ast_fail_open_on_safety_domain` (`semantic_gates.rs`) via `syn::visit` outside `#[cfg(test)]` to catch both single-line and multi-line `<expr>.ok().unwrap_or_default()` on diff-touched lines (`added_lines` / `untracked_rs`), emitting `FindingSeverity::Blocked` with `rule_id: "AST_SILENT_OK_UNWRAP_OR_DEFAULT"`.

4. **`REQ-WT71-04` — Stage 2 (`0.1s`) Fail-Closed `--run-c3-review` Pre-Check (`crates/nautilus-rust-harness/src/c3_evaluator.rs`)**:
   - Add `verify_c3_preconditions_before_invocation(wt_dir: &Path, wt_id: &str, head_tree_oid: &str) -> Result<()>` called at the start of `execute_c3_adversarial_review` BEFORE building the bundle or invoking any external C3 LLM provider:
     - Fail closed (`[C3_PRECHECK_DIRTY_WORKTREE]`) if `list_dirty_non_receipt_files(wt_dir)` is non-empty (catches uncommitted `.rs`, `.md`, or Living Doct metadata drift before C3 runs).
     - Fail closed (`[C3_PRECHECK_AUDIT_MISSING]` / `[C3_PRECHECK_AUDIT_CORRUPT]` / `[C3_PRECHECK_AUDIT_BLOCKED]` / `[C3_PRECHECK_AUDIT_STALE]`) if `docs/reports/audit_findings_<wt_slug>.json` is absent, malformed, missing required numeric/string fields (`blocked_count`, `unverified_count`, `verified_count`, non-empty `terminal_verdict`, non-empty `head_tree_oid`), has `blocked_count > 0` / `unverified_count > 0` / `verified_count == 0` / `terminal_verdict == "BLOCKED"`, has an unrecognized `terminal_verdict` outside `{"ACCEPTED", "ACCEPTED_WITH_DEFERRED_FINDINGS"}`, or has a `head_tree_oid` (`!= "NO_GIT_TREE"`) differing from current `HEAD^{tree}`.

5. **`REQ-WT71-05` — Closed-Loop Shift-Left Metrics & Target Left Stage Routing (`crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`, `crates/nautilus-rust-harness/src/learning_loop_engine.rs`)**:
   - Add `ShiftLeftMetrics` (`total_defects`, `left_caught_defects`, `unclassified_defects`, `left_catch_ratio`, `mean_detection_stage`, `stage_counts`), `defect_stage_rank(stage: &str) -> Option<u8>` (`Some(1..=7)` for canonical stages, `None` fail-closed for missing/unrecognized stages), `compute_shift_left_metrics(defects: &[DefectRegistryEntry]) -> ShiftLeftMetrics` (recording unrecognized/missing stages explicitly under `"UNCLASSIFIED"` and never crediting them as Stage 1–2 early catches), and `recommend_shift_left_gate(symptom: &str, root_cause: &str, bucket: Option<&str>) -> (&'static str, &'static str)` in `telemetry_soak_gate.rs`.
   - Add `#[serde(default)] pub target_left_stage: String` to `RuleGraduationCandidate`, wire `recommend_shift_left_gate` and `compute_shift_left_metrics` into `analyze_rule_graduation_candidates`, persist `shift_left_metrics` additively into `docs/reports/rule_graduation_candidates.json`, and display `Left-Catch` + `Mean Stage` in `format_rule_graduation_candidates_summary` when present.

---

## 3. Acceptance Criteria

- **`AC-WT71-01`**: Unit tests verify `crate_manifest_has_lib_target`, `select_mutation_cargo_target_filter` (`LibOnly` / `BinsOnly` / `DefaultTargets`), `build_cargo_mutants_invocation` emitting `--bins` vs `--lib` vs omitted target flag, `resolve_mutation_target_filter_for_repo` on synthetic bin-only / lib-only / mixed workspaces, and `build_cargo_test_command_for_file` emitting `--bin` for `src/bin/*.rs`.
- **`AC-WT71-02`**: Unit tests verify `resolve_contract_forbidden_paths` keeps `bin/releases/**` immutable for `harness-flow`, keeps `arch_doc_sync.rs` protected by default or when only broad globs (`crates/**`) appear in SPEC, and exempts `arch_doc_sync.rs` ONLY on exact normalized SPEC target match.
- **`AC-WT71-03`**: Unit tests verify `audit_ast_fail_open_on_safety_domain` emits `AST_SILENT_OK_UNWRAP_OR_DEFAULT` on both single-line and multi-line `.ok().unwrap_or_default()` in diff-touched production code (and ignores `#[cfg(test)]`), and `configs/gates/harness_invariants.json` passes workspace invariant checks with zero false positives.
- **`AC-WT71-04`**: Unit tests verify `verify_c3_preconditions_before_invocation` fails closed on dirty worktree, missing audit findings, blocked audit findings, and stale `head_tree_oid`, and passes on a clean worktree with a fresh passing `audit_findings_<wt>.json`.
- **`AC-WT71-05`**: Unit tests verify `compute_shift_left_metrics` (`left_catch_ratio`, `mean_detection_stage`, finite bounds), `recommend_shift_left_gate` stage/gate mapping, and `analyze_rule_graduation_candidates` persisting `target_left_stage` and `shift_left_metrics` into `rule_graduation_candidates.json`.
- **`AC-WT71-06`**: All pre-existing tests (`cargo nextest run --workspace`, including `T7` `<= 2,500` production lines per module), `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `--sync --verify`, `--verify-halt-gates`, `--audit-quality WT-71`, C3 adversarial review, and GitHub Actions CI all PASS.

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Direct Owner request to fix `mutation_freeze_gate.rs:940-942` (discovered live in `WT-70A` on `nautilus-rust-node`), fix `pg_store.rs:1628-1632` (`forbidden_paths` vs SPEC `target_files`), implement Approved Option A Shift-Left gates (`SL-01..SL-03`), and package **`NRH-2.0.8`**. | `RESOLVED` |
| **2. Units & Bounds** | Strictly `10 <= 10` governed files (`7` Rust files, `1` JSON gate manifest, `2` SPEC/PLAN docs); `0` bytes added to `.agents/`; `0` new external crates; `0` SQL DDL migrations; every Rust module stays strictly `<= 2,500` production lines (`T7`). | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | `DefaultTargets` (`&[]`) avoids Cargo `--lib` errors on mixed lib+bin crates; `resolve_contract_forbidden_paths` fails closed on wildcard globs and `bin/releases/**`; `verify_c3_preconditions_before_invocation` fails closed before invoking any external C3 LLM; `ShiftLeftMetrics` stays finite in `[0.0, 1.0]` / `[0.0, 7.0]`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` Harness lane (`crates/harness-core-pure/**`, `crates/nautilus-rust-harness/**`, `configs/gates/**`); requires independent cross-model C3 review + Owner `\vault\sign WT-71`; final `--build-release-binary` for `NRH-2.0.8` follows Red Line #1 Owner release packaging protocol. | `RESOLVED` |
| **5. Cross-Domain Impact** | Unblocks `WT-70A` (`nautilus-rust-node` bin-only crate) immediately upon `NRH-2.0.8` cutover and closes all Shift-Left Option A gaps across both `D:\harness-flow` and `D:\nautilus-rust-v2`. | `RESOLVED` |
