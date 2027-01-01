---
id: SPEC_WT80C_LINT2_DESTRUCTIVE_COMMAND_PROD_ONLY_SCOPE
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-80C
status: IN_PROGRESS
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - docs/specs/SPEC_WT80C_LINT2_DESTRUCTIVE_COMMAND_PROD_ONLY_SCOPE.md
  - docs/plans/PLAN_WT80C_LINT2_DESTRUCTIVE_COMMAND_PROD_ONLY_SCOPE.md
  - docs/traces/TRACE_WT80C.md
created_at: 2027-01-01
updated_at: 2027-01-01
commit_binding: cfa324a
---

# SPEC_WT80C — LINT-2 Production-Only Scope for `DESTRUCTIVE_COMMAND_VIOLATION`

Plan: [`PLAN_WT80C`](../plans/PLAN_WT80C_LINT2_DESTRUCTIVE_COMMAND_PROD_ONLY_SCOPE.md) | Base: `cfa324a` | `1` `.rs` file (`<= 7`, `0` new deps, `0` `unsafe`, `0` breaking public signatures).

## Requirements (EARS)
- **REQ-WT80C-01 (Production-Only Scope for `DESTRUCTIVE_COMMAND_VIOLATION`)**:
  - **WHEN** `audit_code_hygiene_and_safety_boundaries` in `crates/nautilus-rust-harness/src/quality_audit.rs` scans Rust source files for destructive DDL/cache command tokens (`DROP TABLE`, `DROP DATABASE`, `TRUNCATE TABLE`, `FLUSHALL`, `FLUSHDB`):
    - **THE SYSTEM SHALL** evaluate the destructive-command rule **ONLY** when `!is_test_file && prod_line_map.contains_key(&line_no)` (matching the exact canonical production-line boundary already used by `UNSLOP_NAKED_UNWRAP` in the same loop, via `crate::semantic_gates::extract_production_code_lines`).
  - **WHEN** a destructive command token appears inside a production code line of any non-test `.rs` file (case-insensitively):
    - **THE SYSTEM SHALL** remain strictly fail-closed (`L5_FAIL_CLOSED`) and emit `[DESTRUCTIVE_COMMAND_VIOLATION]` for every matching token (`DROP TABLE`, `DROP DATABASE`, `TRUNCATE TABLE`, `FLUSHALL`, `FLUSHDB`).
  - **WHEN** a destructive command token appears only inside an inline `#[cfg(test)]` module or under a `/tests/` integration test file:
    - **THE SYSTEM SHALL** exempt the test fixture from `[DESTRUCTIVE_COMMAND_VIOLATION]` so negative-boundary security tests do not require artificial string-concatenation workarounds.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-authorized standalone release slice (`2027-01-01`, Option 2) isolating `LINT-2` into `WT-80C` so `NRH-2.0.15` ships the root-cause production-only `DESTRUCTIVE_COMMAND_VIOLATION` boundary before sealing `WT-80B` (eliminating bootstrap workarounds in inline `#[cfg(test)]` fixtures). | `RESOLVED` |
| 2. Units & Bounds | `1 <= 7` Rust file (`crates/nautilus-rust-harness/src/quality_audit.rs`); `0` new deps; `0` breaking public signatures; `quality_audit.rs` production lines remain strictly below T7 ceiling (`<= 2500`). | `RESOLVED` |
| 3. Failure Behavior (IF) | Any production line in any non-`/tests/` `.rs` file containing `DROP TABLE`, `DROP DATABASE`, `TRUNCATE TABLE`, `FLUSHALL`, or `FLUSHDB` (any casing) MUST emit `[DESTRUCTIVE_COMMAND_VIOLATION]`. Other hygiene rules (`ANTI_CHEAT_VACUOUS_ASSERT`, `ANTI_CHEAT_UNEXPLAINED_IGNORE`, `ZERO_SECRETS_VIOLATION`, `UNSLOP_NAKED_UNWRAP`) remain 100% unchanged. | `RESOLVED` |
| 4. Auth / Risk Boundary | Zero weakening of production destructive-command blocking, zero weakening of `ZERO_SECRETS_VIOLATION` or anti-cheat gates, full C3 cross-model review + DAL-A Diff Mutation (`>= 85%`, `0` safety branches missed) + Owner Vault Ed25519 signoff required. | `RESOLVED` |
| 5. Cross-Domain Impact | Unblocks clean literal test fixtures in `WT-80B`, `WT-81A/B/C`, and downstream `D:\nautilus-rust-v2` upon packaging `NRH-2.0.15`; zero impact on SQL/config/telemetry schemas. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT80C-01**: Unit test `test_wt80c_lint2_destructive_command_prod_only_scope` in `crates/nautilus-rust-harness/src/quality_audit.rs` verifies: (a) inline `#[cfg(test)]` modules and `/tests/` integration test files containing all 5 destructive command tokens produce `0` `DESTRUCTIVE_COMMAND_VIOLATION` directives; (b) production code lines containing each of the 5 tokens (`DROP TABLE`, `DROP DATABASE`, `TRUNCATE TABLE`, `FLUSHALL`, `FLUSHDB`, including lowercase) emit `DESTRUCTIVE_COMMAND_VIOLATION`; (c) production-only guard kills both `!is_test_file` and `prod_line_map.contains_key(&line_no)` mutants.
- **AC-BEHAVIOR-WT80C**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `--sync --verify` all exit `0`.
