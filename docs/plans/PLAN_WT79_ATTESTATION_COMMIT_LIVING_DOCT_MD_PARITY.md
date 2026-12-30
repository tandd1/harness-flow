# PLAN_WT79 — Attestation Commit Allowlist Parity for Pre-Commit Living Doct Markdown

- **Linked Spec**: [SPEC_WT79_ATTESTATION_COMMIT_LIVING_DOCT_MD_PARITY.md](../specs/SPEC_WT79_ATTESTATION_COMMIT_LIVING_DOCT_MD_PARITY.md)
- **Worktree ID**: `WT-79`
- **Target Branch**: `feat/wt79-attestation-commit-living-doct-md-parity`

## Impact Analysis
- **Blast Radius (`1` Rust file `<= 7`, `0` new deps, `0` breaking public signatures)**:
  1. `crates/nautilus-rust-harness/src/git_worktree.rs`: Add the 3 pre-commit Living Doct Markdown files (`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, `docs/architecture/01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md`, `docs/architecture/03_MASTER_PORTING_AND_OPTIMIZATION_SSOT.md`) to `is_permitted_attestation_commit_file` and add additive unit test `test_attestation_commit_allows_precommit_living_doct_markdown` (`REQ-WT79-01`, `REQ-WT79-02`).

## Execution Steps
1. Provision `WT-79` via `D:\harness-flow\harness-rust.cmd --repo-root D:\harness-flow --prepare-wt WT-79 --risk-lane high_risk --no-db-test` and `--preflight-wt WT-79`.
2. Update `is_permitted_attestation_commit_file` and add `test_attestation_commit_allows_precommit_living_doct_markdown` inside `.worktrees/wt79-.../crates/nautilus-rust-harness/src/git_worktree.rs` (zero edits to existing tests).
3. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `--sync --verify`.
4. Write 6-section `docs/traces/TRACE_WT79.md`, commit, refresh Graphify/CodeGraph, run `--audit-quality WT-79 --pre-c3-fast` -> `--run-c3-review WT-79` -> commit receipt -> full `--audit-quality WT-79` -> `--close-prepare WT-79` -> Owner `\vault\sign WT-79` -> `--complete-seal WT-79` -> merge `main` -> Owner packages `NRH-2.0.13`.
