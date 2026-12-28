---
id: SPEC_WT76A_LEARNING_LOOP_AND_PRE_C3_SHIFT_LEFT_GUARDS
module: nautilus_rust_harness
pillar: P3_STRATEGY_AND_GATE_LOGIC
milestone: WT-76A
status: READY_FOR_WT76A
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/learning_loop_engine.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - docs/specs/SPEC_WT76A_LEARNING_LOOP_AND_PRE_C3_SHIFT_LEFT_GUARDS.md
  - docs/plans/PLAN_WT76A_LEARNING_LOOP_AND_PRE_C3_SHIFT_LEFT_GUARDS.md
  - docs/traces/TRACE_WT76A.md
created_at: 2026-12-28
updated_at: 2026-12-28
commit_binding: 5eded1c
---

# SPEC_WT76A: Learning Loop Defect Telemetry, Auto-Resolution on C3 Approval & Pre-C3 Shift-Left Guards

- **1:1 Implementation Plan**: [`PLAN_WT76A_LEARNING_LOOP_AND_PRE_C3_SHIFT_LEFT_GUARDS.md`](../plans/PLAN_WT76A_LEARNING_LOOP_AND_PRE_C3_SHIFT_LEFT_GUARDS.md)
- **Baseline**: `D:\harness-flow` `main` (`5eded1c`, post-merge `WT-75A + WT-75B + WT-75C`).
- **Atomic Scope**: `6` existing Rust files (`<= 10` cap), `0` new external crates, `0` `unsafe` blocks, `0` SQL DDL migrations, every `.rs` file strictly `<= 2,500` production lines (`T7`).

---

## 1. Machine-Measured Root Causes

1. **`Left-Catch = 0.0%` & `Mean Stage = 4.00/7.0`**: `quality_audit::sync_audit_defects_to_registry` writes `detected_stage: None` and `root_cause_bucket: None` on every locally-caught defect (`--audit-quality` / `--close-prepare`), and `learning_loop_engine::execute_log_defect_cli` leaves `detected_stage: None` when `--stage` is omitted. Because `compute_shift_left_metrics` fail-closed maps `None` to `"UNCLASSIFIED"`, `186` local catches are excluded from Stage 1–2 `left_caught_defects` while only `C3_ARBITER` (`44` defects, rank `4`) is classified.
2. **Open `PENDING_C3_REMEDIATION` leak**: `lifecycle.rs` logs `PENDING_C3_REMEDIATION` defects on C3 rejection, but on subsequent C3 `APPROVED` never closes those entries (`44/44` stuck in `defect_and_bug_registry.json` and PostgreSQL `harness.defect_registry`).
3. **Wasted C3 rounds on truncated production diffs**: `execute_c3_adversarial_review` only emits a warning when `build_clean_c3_context_bundle` clips a production diff under the `120 KB` ceiling and still invokes Codex/Claude, causing false `wiring_and_reachability` P1 rejections.
4. **Preventable C3 fail-open rejections**: Fail-open `.exists()` / `.is_file()` / `.is_dir()` on security/evidence artifact paths (`tombstone`, `receipt`, `transcript`, `contract`, `pin`, `vault`, etc.) and `.unwrap_or(0)` on `duration_since(UNIX_EPOCH)` escaped Stage 1–2 and were caught only at Stage 4 (`C3_ARBITER`).

---

## 2. Requirements (EARS Specification)

### REQ-WT76A-01: Deterministic Stage & Root-Cause Stamping in Local Defect Producers
- **WHEN** `quality_audit::sync_audit_defects_to_registry` records or re-opens a defect, **THE SYSTEM SHALL** compute a canonical `sql/06` `detected_stage` via `telemetry_soak_gate::classify_audit_defect_stage(is_close_prepare, rule_id)` and populate both `detected_stage` and `root_cause_bucket` via `telemetry_soak_gate::stamp_missing_defect_classification`:
  - `is_close_prepare == true` -> `"PRE_SEAL"`
  - `is_close_prepare == false` with ASCII-uppercase `rule_id` starting with `"MUTATION_"` -> `"MUTATION_GATE"`
  - `is_close_prepare == false` with ASCII-uppercase `rule_id` starting with `"AST_"`, `"ANTI_RESURRECTION_"`, `"HALT_"`, `"FORBIDDEN_"`, `"DUAL_PATH_"`, `"UNWIRED_"`, or `"FAIL_OPEN_"` -> `"PRE_COMMIT"`
  - all other `QualityAudit` rules -> `"LOCAL_AUDIT"`
- **WHEN** `learning_loop_engine` logs a defect via `--log-defect` without explicit `--stage` / `--bucket`, **THE SYSTEM SHALL** invoke `stamp_missing_defect_classification` so persisted JSON and PostgreSQL rows store canonical non-empty `detected_stage` and `root_cause_bucket` values, while preserving any explicitly supplied `--stage` / `--bucket` verbatim.
- **THE SYSTEM SHALL** keep `compute_shift_left_metrics` strictly fail-closed (`None` / unknown stage -> `"UNCLASSIFIED"`), without weakening any pre-existing unit test.

### REQ-WT76A-02: Auto-Close `PENDING_C3_REMEDIATION` on C3 Approval (`JSON` + `PostgreSQL`)
- **THE SYSTEM SHALL** provide canonical `pub fn resolve_c3_defects_on_approval(config: &HarnessRuntimeConfig, store: &StateStore, wt_id: &str, wt_dir: &Path, round: u32) -> Result<usize>` in `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`.
- **WHEN** `resolve_c3_defects_on_approval` runs, **THE SYSTEM SHALL**:
  1. Load `defect_and_bug_registry.json` fail-closed via `try_load_defect_registry(wt_dir)?`.
  2. Transition every entry where `e.wt_id == wt_id && e.fix_applied == "PENDING_C3_REMEDIATION"` to `e.fix_applied = format!("RESOLVED_ON_C3_APPROVED (C3 Round #{round} APPROVED for `{wt_id}`)")`, leaving other `wt_id`s and non-`PENDING_C3_REMEDIATION` entries untouched.
  3. Return `Ok(0)` without mutating disk or PostgreSQL when zero entries match.
  4. When `>= 1` entries match, save `defect_and_bug_registry.json` via `save_defect_registry(wt_dir, &entries)?`, and when `config.state_backend == StateBackend::Postgres`, execute `build_sync_defect_registry_sql` for each transitioned entry, failing closed with `[C3_DEFECT_RESOLVE_PG_SYNC_FAILED]` on any DB error.
- **WHEN** `--run-c3-review` completes with `c3_approved == true` and `opts.output_override.is_none()` in `lifecycle.rs`, **THE SYSTEM SHALL** invoke `resolve_c3_defects_on_approval` and print `✅ [C3_DEFECTS_RESOLVED]` when `resolved > 0`.

### REQ-WT76A-03: Pre-C3 Fail-Closed Production Diff Truncation Guard (`C3_BUNDLE_PROD_TRUNCATED`)
- **THE SYSTEM SHALL** add `pub truncated_prod_files: Vec<String>` to `CleanC3Bundle` in `crates/nautilus-rust-harness/src/c3_evaluator.rs`.
- **WHEN** `build_clean_c3_context_bundle` clips or skips any non-test production diff (`!is_inline_test`) due to the `120 KB` ceiling (or when the entire `GIT_DIFF` section cannot fit in `hard_cap`), **THE SYSTEM SHALL** record `format!("{rel} ({emitted}/{total}B)")` (or `"<GIT_DIFF_SECTION_OMITTED>"`) in `bundle.truncated_prod_files`. Inline `#[cfg(test)]` summarization (`is_inline_test == true`) and `docs/` omission summaries **SHALL NOT** populate `truncated_prod_files`.
- **THE SYSTEM SHALL** provide canonical `pub fn verify_c3_bundle_not_prod_truncated(bundle: &CleanC3Bundle, wt_id: &str) -> Result<()>` and `pub fn audit_c3_bundle_budget_precheck(repo_root: &Path, wt_id: &str, findings: &mut Vec<AuditFinding>) -> Result<()>` in `telemetry_soak_gate.rs`:
  1. `verify_c3_bundle_not_prod_truncated` returns `Err` containing `[C3_BUNDLE_PROD_TRUNCATED]` listing all offending files whenever `!bundle.truncated_prod_files.is_empty()`.
  2. `execute_c3_adversarial_review` invokes `verify_c3_bundle_not_prod_truncated(&bundle, wt_id)?` BEFORE spawning any C3 reviewer subprocess.
  3. `quality_audit.rs` Layer 3 invokes `audit_c3_bundle_budget_precheck(repo_root, wt_id, &mut findings)?`: checks `fs::metadata(repo_root.join(".git"))` (skipping cleanly ONLY on `io::ErrorKind::NotFound` for non-git unit test fixtures, emitting a `Blocked` finding on other metadata errors), builds `CleanC3Bundle`, and emits `Blocked` (`C3_BUNDLE_PROD_TRUNCATED`) when `!bundle.truncated_prod_files.is_empty()` or `Verified` (`C3_BUNDLE_BUDGET_OK`) otherwise.

### REQ-WT76A-04: Pre-C3 Diff-Scoped AST Fail-Open Guards (`AST_FAIL_OPEN_PATH_EXISTENCE` & Extended `AST_FAIL_OPEN_SAFETY`)
- **THE SYSTEM SHALL** extend `semantic_gates::audit_ast_fail_open_on_safety_domain` (diff-touched lines outside `#[cfg(test)]` only, zero legacy false positives):
  1. Expand `SAFETY_KEYWORDS` with `"duration_since"`, `"unix_epoch"`, `"tombstone"`, `"receipt"`, `"contract"`, `"transcript"`, `"pin"` so `.unwrap_or(0)` / `.unwrap_or(false)` / `.unwrap_or_default()` on clock, provenance, pin, or contract expressions emits `Blocked` `AST_FAIL_OPEN_SAFETY`.
  2. Detect 0-argument `.exists()`, `.is_file()`, or `.is_dir()` method calls on receivers containing any `SAFETY_ARTIFACT_PATH_KEYWORDS` (`"tombstone"`, `"receipt"`, `"transcript"`, `"attestation"`, `"contract"`, `"pin"`, `"vault"`, `"signature"`, `"seal"`, `"manifest"`) on diff-touched production lines, emitting `Blocked` `AST_FAIL_OPEN_PATH_EXISTENCE` directing explicit `fs::metadata(...)` matching only `ErrorKind::NotFound`.

---

## 3. Acceptance Criteria

- **AC-WT76A-01**: Unit tests prove `classify_audit_defect_stage`, `stamp_missing_defect_classification`, `sync_audit_defects_to_registry`, and `--log-defect` stamp `PRE_COMMIT`, `LOCAL_AUDIT`, `MUTATION_GATE`, and `PRE_SEAL` (yielding non-zero `left_catch_ratio`), while keeping `compute_shift_left_metrics` fail-closed on `None`.
- **AC-WT76A-02**: Unit tests prove `resolve_c3_defects_on_approval` transitions matching `wt_id` `PENDING_C3_REMEDIATION` entries to `RESOLVED_ON_C3_APPROVED`, leaves other WTs/statuses intact, returns `Ok(0)` as a no-op when none match, and fails closed on corrupt JSON or PG error.
- **AC-WT76A-03**: Unit tests prove `CleanC3Bundle.truncated_prod_files` populates on clipped/omitted production diffs, stays empty when only inline `#[cfg(test)]` is summarized, blocks in `verify_c3_bundle_not_prod_truncated` and `audit_c3_bundle_budget_precheck`, and fails closed on non-`NotFound` `.git` errors.
- **AC-WT76A-04**: Unit tests prove `audit_ast_fail_open_on_safety_domain` emits `AST_FAIL_OPEN_PATH_EXISTENCE` on diff-touched `tombstone_path.exists()` / `transcript_path.is_file()` and `AST_FAIL_OPEN_SAFETY` on `duration_since(UNIX_EPOCH).unwrap_or(0)` while ignoring `#[cfg(test)]` and non-safety paths.
- **AC-WT76A-05**: All production files stay `<= 2,500` production lines; `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, `--audit-quality WT-76A` (`ACCEPTED`, mutation kill rate `>= 85%`, `0` safety missed), `--dbtest-verify WT-76A`, and independent C3 Arbiter V2 `APPROVED`.

---

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Machine-measured on `main` (`5eded1c`): `186` `<NULL>` stage defects (`Left-Catch=0.0%`), `44/44` stuck `PENDING_C3_REMEDIATION`, and `WT-75B`/`WT-75C` C3 truncation + fail-open rounds. | `RESOLVED` |
| **2. Units & Bounds** | `6 <= 10` `.rs` files; `0` new deps; `0` `unsafe`; `0` SQL DDL migrations; every `.rs` file strictly `<= 2,500` prod lines (`T7`); C3 bundle `< 120 KB`. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Corrupt defect JSON, PG sync error, truncated production diff, or non-`NotFound` `.git` metadata error fail closed (`L5_FAIL_CLOSED`); non-git unit fixtures skip bundle precheck cleanly only on `ErrorKind::NotFound`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` Harness OS lane; requires independent C3 Arbiter V2 review, `--dbtest-verify WT-76A`, and Owner `\vault\sign WT-76A`. | `RESOLVED` |
| **5. Cross-Domain Impact** | Isolated inside `D:\harness-flow` (`crates/nautilus-rust-harness`); zero pre-existing test weakening; NRH release packaging deferred until after `WT-76A` merges cleanly to `main`. | `RESOLVED` |
| **6. Sequencing & Scope** | Owner explicitly approved opening `WT-76A` on post-merge `main` (`5eded1c`) before packaging one unified NRH release for `WT-75A + WT-75B + WT-75C + WT-76A`. | `RESOLVED` |
