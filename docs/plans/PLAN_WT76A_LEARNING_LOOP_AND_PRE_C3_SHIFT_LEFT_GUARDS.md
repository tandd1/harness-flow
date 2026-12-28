# PLAN_WT76A: Learning Loop Defect Telemetry, Auto-Resolution on C3 Approval & Pre-C3 Shift-Left Guards

- **Spec Reference**: [`SPEC_WT76A_LEARNING_LOOP_AND_PRE_C3_SHIFT_LEFT_GUARDS.md`](../specs/SPEC_WT76A_LEARNING_LOOP_AND_PRE_C3_SHIFT_LEFT_GUARDS.md)
- **Worktree**: `D:\harness-flow\.worktrees\wt76A-task` (`feat/wt76A-task`)
- **Target Footprint**: 6 existing Rust modules, `0` new crates, `0` new dependencies, every module strictly `<= 2,500` production lines, C3 Clean Context Bundle well under `120 KB`.

---

## Step 1: Pre-Flight & Shared Target Junction
1. Link `D:\harness-flow\.worktrees\wt76A-task\target` junction to `D:\harness-flow\target` if absent.
2. Run `D:\harness-flow\harness-rust.cmd --preflight-wt WT-76A --repo-root D:\harness-flow\.worktrees\wt76A-task` to lock `SPEC_WT76A` + `PLAN_WT76A` + `task_contract.json` hash.

## Step 2: Learning Loop Defect Classification & C3 Auto-Resolution (`REQ-WT76A-01`, `REQ-WT76A-02`)
1. `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`:
   - Add `pub fn classify_audit_defect_stage(is_close_prepare: bool, rule_id: &str) -> &'static str`.
   - Add `pub fn stamp_missing_defect_classification(entry: &mut DefectRegistryEntry)`.
   - Add `pub fn resolve_c3_defects_on_approval(config, store, wt_id, wt_dir, round) -> Result<usize>`.
2. `crates/nautilus-rust-harness/src/quality_audit.rs`:
   - Wire `classify_audit_defect_stage` + `stamp_missing_defect_classification` into `sync_audit_defects_to_registry` for new and re-opened defects.
3. `crates/nautilus-rust-harness/src/learning_loop_engine.rs` (maintain `<= 2,500` prod lines; net `<= 0` prod lines):
   - Call `stamp_missing_defect_classification(&mut entry)` in `execute_log_defect_cli` so missing `--stage`/`--bucket` are populated while explicit CLI flags remain intact.
4. `crates/nautilus-rust-harness/src/lifecycle.rs`:
   - Wire `resolve_c3_defects_on_approval` into `--run-c3-review` when `c3_approved && opts.output_override.is_none()`.

## Step 3: Pre-C3 Production Bundle Truncation Guard (`REQ-WT76A-03`)
1. `crates/nautilus-rust-harness/src/c3_evaluator.rs` (maintain `<= 2,500` prod lines; net `<= +8` prod lines):
   - Add `pub truncated_prod_files: Vec<String>` to `CleanC3Bundle` and populate it on clipped/skipped non-test diffs or omitted `GIT_DIFF` section.
   - Invoke `crate::telemetry_soak_gate::verify_c3_bundle_not_prod_truncated(&bundle, wt_id)?` in `execute_c3_adversarial_review` prior to spawning any C3 provider.
2. `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`:
   - Add `pub fn verify_c3_bundle_not_prod_truncated(bundle: &CleanC3Bundle, wt_id: &str) -> Result<()>`.
   - Add `pub fn audit_c3_bundle_budget_precheck(repo_root: &Path, wt_id: &str, findings: &mut Vec<AuditFinding>) -> Result<()>`.
3. `crates/nautilus-rust-harness/src/quality_audit.rs`:
   - Wire `audit_c3_bundle_budget_precheck(repo_root, wt_id, &mut findings)?` into Layer 3 `--audit-quality`.

## Step 4: Pre-C3 Diff-Scoped AST Fail-Open Guards (`REQ-WT76A-04`)
1. `crates/nautilus-rust-harness/src/semantic_gates.rs`:
   - Expand `SAFETY_KEYWORDS` in `audit_ast_fail_open_on_safety_domain` (`duration_since`, `unix_epoch`, `tombstone`, `receipt`, `contract`, `transcript`, `pin`).
   - Add `SAFETY_ARTIFACT_PATH_KEYWORDS` check in `SafetyUnwrapVisitor::visit_expr_method_call` emitting `AST_FAIL_OPEN_PATH_EXISTENCE` for diff-touched `.exists()` / `.is_file()` / `.is_dir()` calls outside `#[cfg(test)]`.

## Step 5: Adversarial Unit Tests, Mutation Hardening & Full Lifecycle Verification
1. Add targeted unit tests covering `AC-WT76A-01..04` and all safety-branch mutants (`>= 85%` kill rate, `0` safety missed).
2. Run `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`.
3. Sync Living Doct (`cargo run --bin nautilus-rust-harness -- --sync --verify` + `harness-rust.cmd --verify`), refresh Graphify & CodeGraph, fill `TRACE_WT76A.md`, commit cleanly.
4. Run `--audit-quality WT-76A`, `--dbtest-verify WT-76A`, `--run-c3-review WT-76A`, and `--close-prepare WT-76A` (`🛑 [AWAITING_OWNER_APPROVAL]`).
