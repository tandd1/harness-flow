---
id: SPEC_WT80D_Q2_COUPLING_PATH_TRAVERSAL_TOKEN_SCOPE
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-80D
status: IN_PROGRESS
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/cia_boundary_adapters.rs
  - docs/specs/SPEC_WT80D_Q2_COUPLING_PATH_TRAVERSAL_TOKEN_SCOPE.md
  - docs/plans/PLAN_WT80D_Q2_COUPLING_PATH_TRAVERSAL_TOKEN_SCOPE.md
  - docs/traces/TRACE_WT80D.md
created_at: 2027-01-02
updated_at: 2027-01-02
commit_binding: a40a25b
---

# SPEC_WT80D — Path-Segment Scope for `@q2_coupling` Traversal Validation (`INVALID_DOCT_Q2_COUPLING`)

Plan: [`PLAN_WT80D`](../plans/PLAN_WT80D_Q2_COUPLING_PATH_TRAVERSAL_TOKEN_SCOPE.md) | Base: `a40a25b` | `1` `.rs` file (`<= 7`, `0` new deps, `0` `unsafe`, `0` breaking public signatures).

## Requirements (EARS)
- **REQ-WT80D-01 (Path-Segment Traversal Scope for `validate_doct_coupling_metadata`)**:
  - **WHEN** `validate_doct_coupling_metadata` in `crates/nautilus-rust-harness/src/cia_boundary_adapters.rs` validates the `@q2_coupling` Doct tag value:
    - **THE SYSTEM SHALL** reject any `@q2_coupling` value containing a backslash (`\`) with `[INVALID_DOCT_Q2_COUPLING]` (fail-closed against Windows backslash path separators).
    - **THE SYSTEM SHALL** reject any `@q2_coupling` value containing a parent-directory traversal path segment (`..`) — whether standalone (`..`), leading (`../secret.rs`), interior (`crates/../secret.rs`), or trailing (`configs/..`), including when bounded by delimiter punctuation (`(`, `)`, `,`, `;`, `:`, `=`, `<`, `>`, `|`, `[`, `]`, `` ` ``, `"`, `'`) — with `[INVALID_DOCT_Q2_COUPLING]`.
    - **THE SYSTEM SHALL** permit non-traversal range notation inside prose or identifier tokens (such as `module-a..module-e`, `shared_step00..shared_step06`, `P1..P6`) where `..` is embedded within a single identifier segment rather than a parent-directory (`..`) path component, while continuing to enforce all concrete governed path existence checks (`crates/`, `configs/`, `sql/`) via `extract_concrete_governed_paths` and `validate_safe_rel_path`.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-approved surgical root-cause fix (`2027-01-02`) discovered while running `NRH-2.0.15 --verify` on `D:\nautilus-rust-v2`: raw `q2_raw.contains("..")` falsely rejected legitimate range notation (`module-a..module-e` in `common-icd/src/lib.rs:6` and `shared_step00..shared_step06` in `module-b-strategy-core/src/lib.rs:6`). | `RESOLVED` |
| 2. Units & Bounds | `1 <= 7` Rust file (`crates/nautilus-rust-harness/src/cia_boundary_adapters.rs`); `0` new deps; `0` breaking public signatures; `cia_boundary_adapters.rs` production lines remain strictly below T7 ceiling (`<= 2500`). | `RESOLVED` |
| 3. Failure Behavior (IF) | Any `@q2_coupling` containing `\` or any `..` path segment (e.g., `..`, `../x`, `crates/../secret.rs`, `configs/..`, `Upstream:../x`, `Downstream(../x)`) MUST emit `[INVALID_DOCT_Q2_COUPLING]` (`L5_FAIL_CLOSED`). Missing/non-file concrete governed paths continue emitting `[BROKEN_DOCT_Q2_COUPLING]`. | `RESOLVED` |
| 4. Auth / Risk Boundary | Zero weakening of path-traversal blocking or Windows backslash prohibition; full C3 cross-model review + DAL-A Diff Mutation (`>= 85%`, `0` safety branches missed) + Owner Vault Ed25519 signoff required before packaging `NRH-2.0.16`. | `RESOLVED` |
| 5. Cross-Domain Impact | Eliminates `[INVALID_DOCT_Q2_COUPLING]` false positives across `D:\nautilus-rust-v2` and `D:\harness-flow` upon packaging `NRH-2.0.16` (together with `WT-80B`), unblocking `WT-73B..73D`; zero impact on SQL/config/telemetry schemas. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT80D-01**: Unit test `test_wt80d_q2_coupling_allows_range_notation_and_blocks_path_traversal` in `crates/nautilus-rust-harness/src/cia_boundary_adapters.rs` verifies: (a) prose/identifier range notation (`Upstream(module-a..module-e, P1..P6) -> Downstream(shared_step00..shared_step06)`) and valid existing governed file paths emit `0` directives; (b) every forbidden traversal/backslash shape (`crates/../secret.rs`, `Downstream(../secret.rs)`, `Upstream .. Downstream`, `Downstream(configs/..)`, `Upstream:../secret.rs`, `Downstream(D:\harness-flow\harness-rust.cmd)`) emits `[INVALID_DOCT_Q2_COUPLING]`; (c) every boolean operator and branch in `has_forbidden_q2_traversal_or_backslash` kills mutants cleanly.
- **AC-BEHAVIOR-WT80D**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `--sync --verify` all exit `0`.
