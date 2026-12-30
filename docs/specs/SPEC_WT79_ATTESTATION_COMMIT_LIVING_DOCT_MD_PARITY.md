---
id: SPEC_WT79_ATTESTATION_COMMIT_LIVING_DOCT_MD_PARITY
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-79
status: IN_PROGRESS
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - docs/specs/SPEC_WT79_ATTESTATION_COMMIT_LIVING_DOCT_MD_PARITY.md
  - docs/plans/PLAN_WT79_ATTESTATION_COMMIT_LIVING_DOCT_MD_PARITY.md
  - docs/traces/TRACE_WT79.md
created_at: 2026-12-30
updated_at: 2026-12-30
commit_binding: 8717610
---

# SPEC_WT79 — Attestation Commit Allowlist Parity for Pre-Commit Living Doct Markdown

Plan: [`PLAN_WT79`](../plans/PLAN_WT79_ATTESTATION_COMMIT_LIVING_DOCT_MD_PARITY.md) | Base: `8717610` | `1` `.rs` file (`0` new deps, `0` `unsafe`).

## Requirements (EARS)
- **REQ-WT79-01 (Pre-Commit Living Doct Markdown Parity in `is_permitted_attestation_commit_file`)**:
  - **WHEN** `is_permitted_attestation_commit_file(rel, expected_attestation_rel)` in `crates/nautilus-rust-harness/src/git_worktree.rs` evaluates a normalized repository-relative path committed alongside `expected_attestation_rel`:
    - **THE SYSTEM SHALL** return `true` for the 3 auto-generated Living Doct Markdown artifacts staged by downstream `.githooks/pre-commit`:
      - `"docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"`
      - `"docs/architecture/01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md"`
      - `"docs/architecture/03_MASTER_PORTING_AND_OPTIMIZATION_SSOT.md"`
      in addition to `expected_attestation_rel` and the 5 pre-existing Living Doct JSON/HTML artifacts (`living_atlas_status.json`, `migration_ssot_registry.json`, `migration_audit_summary.json`, `living_architecture_interactive.html`, `living_architecture_snapshot_prev.json`).
  - **WHEN** any hand-authored architecture doc (e.g. `docs/architecture/06_UI_FEATURE_MAP.md`), source file, contract, spec, or another worktree's attestation receipt is evaluated:
    - **THE SYSTEM SHALL** remain fail-closed and return `false`.
- **REQ-WT79-02 (End-to-End `verify_reviewer_head_binding` & Audit Reuse Compatibility)**:
  - **WHEN** a 1-commit attestation delta above `reviewed_head_sha` modifies `expected_attestation_rel` together with `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` (updated by `arch_doc_sync --sync --verify` in `.githooks/pre-commit`):
    - **THE SYSTEM SHALL** accept the commit in `verify_reviewer_head_binding` and exclude those permitted paths in `compute_non_attestation_audit_digest` so `--close-prepare` preserves valid audit reuse without false `[REVIEWER_ATTESTATION_STALE_HEAD]` rejections.
  - **WHEN** a 1-commit delta modifies `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` without modifying `expected_attestation_rel`:
    - **THE SYSTEM SHALL** reject the commit with `[REVIEWER_ATTESTATION_STALE_HEAD]`.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-authorized micro-hotfix resolving `NRH-2.0.12` Catch-22 between `.githooks/pre-commit` (`arch_doc_sync --sync`) and `verify_reviewer_head_binding` observed on `WT-71` (`7dbed2f` above `2f2b67a`). | `RESOLVED` |
| 2. Units & Bounds | `1` Rust file (`git_worktree.rs`); exact 8-file allowlist matching `.githooks/pre-commit` 1:1; `0` new deps; `0` public signature changes. | `RESOLVED` |
| 3. Failure Behavior (IF) | Non-allowlisted file or missing `expected_attestation_rel` in delta commit -> fail-closed `false` / `Err([REVIEWER_ATTESTATION_STALE_HEAD])`. | `RESOLVED` |
| 4. Auth / Risk Boundary | Preserves `commit_delta == 1`, `has_expected` check, HMAC-V2 receipt validation, and zero weakening of existing `test_wt64_r2_*` assertions. | `RESOLVED` |
| 5. Cross-Domain Impact | Unblocks downstream `WT-71`, `WT-70E`, and all subsequent `D:\nautilus-rust-v2` worktree attestation commits after `NRH-2.0.13` release. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT79-01**: New unit test `test_attestation_commit_allows_precommit_living_doct_markdown` verifies positive cases (3 auto-generated Living Doct `.md` files + live temp git repo commit with `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`) and negative cases (hand-authored `06_UI_FEATURE_MAP.md`, atlas-only commit missing receipt).
- **AC-BEHAVIOR-WT79**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `harness-rust.cmd --sync --verify` exit `0`.
