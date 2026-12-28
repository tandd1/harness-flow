---
id: PLAN_WT76B_FLOAT_SSOT_ASSERTION_MACRO_GUARD_PARITY
spec_ref: docs/specs/SPEC_WT76B_FLOAT_SSOT_ASSERTION_MACRO_GUARD_PARITY.md
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-76B
status: READY_FOR_WT76B
superseded_by: null
target_files:
  - .agents/hooks/pre_tool_guard.ps1
  - crates/harness-core-pure/src/lib.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - docs/specs/SPEC_WT76B_FLOAT_SSOT_ASSERTION_MACRO_GUARD_PARITY.md
  - docs/plans/PLAN_WT76B_FLOAT_SSOT_ASSERTION_MACRO_GUARD_PARITY.md
  - docs/traces/TRACE_WT76B.md
created_at: 2026-12-28
updated_at: 2026-12-28
commit_binding: d1c691d
---

# PLAN_WT76B: Canonical Float SSOT Assertion Macro Parity Across Pre-Tool Hook, Red Line #2 Diff Gate & Doct Scanner

- **Spec Reference**: [`SPEC_WT76B_FLOAT_SSOT_ASSERTION_MACRO_GUARD_PARITY.md`](../specs/SPEC_WT76B_FLOAT_SSOT_ASSERTION_MACRO_GUARD_PARITY.md)
- **Worktree**: `D:\harness-flow\.worktrees\wt76B-float-ssot-assertion-macro-guard-parity` (`feat/wt76B-float-ssot-assertion-macro-guard-parity`, `high_risk`)
- **Target Footprint**: `4` existing code/script files (`<= 10` cap), `0` new external crates, `0` new dependencies, `<= 100` net LOC.

---

## Step 1: Prepare Worktree & Pre-Flight Gate
1. Run `D:\harness-flow\harness-rust.cmd --prepare-wt WT-76B --repo-root D:\harness-flow --risk-lane high_risk`.
2. Ensure Graphify freshness and run `D:\harness-flow\harness-rust.cmd --preflight-wt WT-76B --repo-root D:\harness-flow`.

## Step 2: Implement Canonical 7-Macro Recognizer & Parity (`REQ-WT76B-01..03`)
1. `crates/harness-core-pure/src/lib.rs`:
   - Add `pub const CANONICAL_TEST_ASSERTION_MACROS: [&str; 7]` and `pub fn line_contains_test_assertion_macro(line: &str) -> bool`.
   - Route `is_approved_ssot_version_bump_hunk` and `find_disallowed_test_assertion_mutations` through `line_contains_test_assertion_macro`.
   - Add unit tests verifying all 7 macros, fail-closed deletion detection, and approved `assert_eq!(` $\to$ `assert_f64_bits_eq!(` / `assert_f64_approx_eq!(` transitions.
2. `crates/nautilus-rust-harness/src/doct_scanner.rs`:
   - Route `verify_protecting_test` line counting through `harness_core_pure::halt_gate_rules::line_contains_test_assertion_macro`.
   - Add unit test covering `assert_f64_bits_eq!` / `assert_f64_approx_eq!` counting parity.
3. `.agents/hooks/pre_tool_guard.ps1`:
   - Update the Red Line #2 regex in both `edit` and `create` branches to `\b(?:assert(?:_eq|_ne|_f64_bits_eq|_f64_bits_ne|_f64_approx_eq)?|approx_eq)!\s*\(`.
4. `crates/nautilus-rust-harness/src/lifecycle.rs`:
   - Extend the `pre_tool_guard.ps1` end-to-end test to verify 1:1 `assert_eq!` $\to$ `assert_f64_bits_eq!` / `assert_f64_approx_eq!` returns `"allow"`, while deleting an `assert_f64_bits_eq!` assertion returns `"deny"` with `RED_LINE_2_TEST_ASSERTION_REMOVAL`.

## Step 3: Verification, Mutation Audit, C3 Review & Close-Prepare
1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `cargo run --bin nautilus-rust-harness -- --repo-root <wt> --sync --verify`.
2. Fill 6-section `docs/traces/TRACE_WT76B.md`, commit cleanly, and run `--audit-quality WT-76B`, `--run-c3-review WT-76B`, and `--close-prepare WT-76B`.
