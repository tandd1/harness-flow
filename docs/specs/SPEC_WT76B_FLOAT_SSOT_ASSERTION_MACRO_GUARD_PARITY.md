---
id: SPEC_WT76B_FLOAT_SSOT_ASSERTION_MACRO_GUARD_PARITY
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

# SPEC_WT76B: Canonical Float SSOT Assertion Macro Parity Across Pre-Tool Hook, Red Line #2 Diff Gate & Doct Scanner

- **1:1 Implementation Plan**: [`PLAN_WT76B_FLOAT_SSOT_ASSERTION_MACRO_GUARD_PARITY.md`](../plans/PLAN_WT76B_FLOAT_SSOT_ASSERTION_MACRO_GUARD_PARITY.md)
- **Baseline**: `D:\harness-flow` `main` (`d1c691d`, `NRH-2.0.11`).
- **Atomic Scope**: `4` code/script files (`<= 10` cap), `0` new external crates, `0` `unsafe` blocks, `0` SQL DDL migrations, every `.rs` file strictly `<= 2,500` production lines.

---

## 1. Machine-Measured Root Causes

1. **Pre-Tool Hook vs NautilusTrader-Style Float SSOT Assertion Macros (`pre_tool_guard.ps1`)**: During `nautilus-rust-v2` `WT-70E` (`clippy::float_cmp = "deny"` rollout across `117` test sites), migrating `assert_eq!(f64, expected)` to workspace SSOT macros (`assert_f64_bits_eq!`, `assert_f64_bits_ne!`, `assert_f64_approx_eq!`, or NautilusTrader `approx_eq!`) is falsely rejected by `.agents/hooks/pre_tool_guard.ps1` (`RED_LINE_2_TEST_ASSERTION_REMOVAL`) because the regex `\bassert(?:_eq|_ne)?!\s*\(` only counts standard Rust macros.
2. **Inconsistent Assertion Detection Across Rust Gates (`harness-core-pure` & `doct_scanner.rs`)**: Both `harness_core_pure::halt_gate_rules::{is_approved_ssot_version_bump_hunk, find_disallowed_test_assertion_mutations}` and `doct_scanner::verify_protecting_test` duplicate inline checks for `assert!(`, `assert_eq!(`, `assert_ne!(`. As a result, (a) future deletions of `assert_f64_bits_eq!` / `assert_f64_bits_ne!` / `assert_f64_approx_eq!` / `approx_eq!` assertions would escape Red Line #2 diff protection, and (b) `doct_scanner` would under-count `test_assertion_count` for Tier-3 Verified files using float SSOT macros.

---

## 2. Requirements (EARS Specification)

### REQ-WT76B-01: Single Canonical Test Assertion Macro Recognizer in `harness-core-pure`
- **THE SYSTEM SHALL** define `pub const CANONICAL_TEST_ASSERTION_MACROS: [&str; 7]` and `pub fn line_contains_test_assertion_macro(line: &str) -> bool` inside `harness_core_pure::halt_gate_rules` (`crates/harness-core-pure/src/lib.rs`) recognizing exactly the 7 canonical assertion macro call tokens:
  - `"assert!("`, `"assert_eq!("`, `"assert_ne!("`,
  - `"assert_f64_bits_eq!("`, `"assert_f64_bits_ne!("`, `"assert_f64_approx_eq!("`, `"approx_eq!("`.
- **THE SYSTEM SHALL** route `is_approved_ssot_version_bump_hunk` and `find_disallowed_test_assertion_mutations` in `crates/harness-core-pure/src/lib.rs` through `line_contains_test_assertion_macro` so that:
  1. Deleting any of the 7 assertion macro calls in `#[cfg(test)]` or `tests/*.rs` without an exact matching `approved_ssot_version_bumps` transition is rejected fail-closed (`L5_FAIL_CLOSED`).
  2. Approved `assert_eq!(` $\to$ `assert_f64_bits_eq!(` / `assert_f64_approx_eq!(` and `assert_ne!(` $\to$ `assert_f64_bits_ne!(` transitions declared in `approved_ssot_version_bumps` are accepted cleanly without weakening test invariance.

### REQ-WT76B-02: Doct Scanner Assertion Count Parity (`doct_scanner.rs`)
- **WHEN** `verify_protecting_test` (`crates/nautilus-rust-harness/src/doct_scanner.rs`) counts assertions in a `@q4_test` file, **THE SYSTEM SHALL** invoke `harness_core_pure::halt_gate_rules::line_contains_test_assertion_macro(t)` instead of duplicating inline `contains("assert!(")` checks, ensuring exact parity with Red Line #2.

### REQ-WT76B-03: Pre-Tool Hook Parity (`pre_tool_guard.ps1`) & End-to-End Regression Test (`lifecycle.rs`)
- **WHEN** `.agents/hooks/pre_tool_guard.ps1` evaluates Red Line #2 on `edit` or `create` actions targeting `tests/*.rs` or inline `#[cfg(test)]` blocks, **THE SYSTEM SHALL** count occurrences matching the exact canonical 7-macro regex `'\b(?:assert(?:_eq|_ne|_f64_bits_eq|_f64_bits_ne|_f64_approx_eq)?|approx_eq)!\s*\('`.
- **THE SYSTEM SHALL** preserve strict fail-closed denial (`RED_LINE_2_TEST_ASSERTION_REMOVAL`) whenever total canonical assertion count decreases (including deletion of `assert_f64_bits_eq!` / `assert_f64_approx_eq!` assertions) and verify both allow (1:1 migration `assert_eq!` $\to$ `assert_f64_bits_eq!` / `assert_f64_approx_eq!`) and deny (deletion of `assert_f64_bits_eq!`) paths via automated PowerShell hook tests in `crates/nautilus-rust-harness/src/lifecycle.rs`.

---

## 3. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner-authorized Option A during `nautilus-rust-v2` `WT-70E` (`2026-12-28`) after hitting conflict between `pre_tool_guard.ps1` assertion regex and `MAX_TASK_CONTRACT_BYTES = 5800`. | `RESOLVED` |
| **2. Units & Bounds** | `4 <= 10` code/script files; exact 7-macro closed allowlist; `0` relaxation of Red Line #2 assertion count invariant (`repl >= target`). | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Any unknown macro name or net drop in canonical assertion count fails closed with `RED_LINE_2_TEST_ASSERTION_REMOVAL`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | Strictly scoped to test assertion macro recognition; zero changes to path containment, zero-secrets, `--no-verify`, or `--release` guards. | `RESOLVED` |
| **5. Cross-Domain Impact** | Unblocks `WT-70E -> WT-70F -> WT-70G` across all 7 crates of `nautilus-rust-v2` using NautilusTrader-aligned `common-icd` float SSOT macros. | `RESOLVED` |

---

## 4. Acceptance Criteria

1. **AC-WT76B-01**: `harness_core_pure` unit tests verify `line_contains_test_assertion_macro`, fail-closed detection of deleted `assert_f64_bits_eq!`/`assert_f64_approx_eq!`/`approx_eq!` lines, and approved `assert_eq!(` $\to$ `assert_f64_bits_eq!(` / `assert_f64_approx_eq!(` bumps.
2. **AC-WT76B-02**: `doct_scanner::verify_protecting_test` counts all 7 canonical macros via `harness_core_pure::halt_gate_rules::line_contains_test_assertion_macro`.
3. **AC-WT76B-03**: `lifecycle.rs` PowerShell hook test verifies `pre_tool_guard.ps1` allows `assert_eq!` $\to$ `assert_f64_bits_eq!` / `assert_f64_approx_eq!` 1:1 replacement and denies deleting `assert_f64_bits_eq!` with `RED_LINE_2_TEST_ASSERTION_REMOVAL`.
4. **AC-WT76B-04**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, `harness-rust.cmd --sync --verify`, `--audit-quality WT-76B`, and `--run-c3-review WT-76B` PASS 100%.
