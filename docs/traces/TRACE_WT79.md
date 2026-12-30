# TRACE_WT79 — Attestation Commit Allowlist Parity for Pre-Commit Living Doct Markdown

## [DECISIONS]
- **REQ-WT79-01 (Pre-Commit Living Doct Markdown Parity)**: Updated `is_permitted_attestation_commit_file` in `crates/nautilus-rust-harness/src/git_worktree.rs` to permit the 3 auto-generated Living Doct Markdown artifacts staged by downstream `.githooks/pre-commit` (`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, `docs/architecture/01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md`, `docs/architecture/03_MASTER_PORTING_AND_OPTIMIZATION_SSOT.md`) alongside `expected_attestation_rel` and the 5 pre-existing Living Doct JSON/HTML artifacts, while keeping all hand-authored docs, source files, contracts, specs, and other worktrees' receipts fail-closed (`false`).
- **REQ-WT79-02 (Head Binding & Audit Reuse Parity)**: Added additive unit test `test_attestation_commit_allows_precommit_living_doct_markdown` verifying (1) all 3 Living Doct Markdown paths return `true` and hand-authored `docs/architecture/06_UI_FEATURE_MAP.md` returns `false`, (2) a live temp git commit containing `reviewer_attestation_wt71.json` + all 3 Living Doct Markdown files passes `verify_reviewer_head_binding` AND preserves an identical `compute_non_attestation_audit_digest` fingerprint for audit reuse, and (3) an atlas-only commit missing the expected receipt fails closed with `REVIEWER_ATTESTATION_STALE_HEAD`.

## [DEFECTS_AND_BUGS_FIXED]
- `NRH_2_0_12_PRECOMMIT_ATTESTATION_CATCH22`: Downstream `D:\nautilus-rust-v2\.githooks\pre-commit` runs `arch_doc_sync --sync --verify` and stages `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` (which embeds `Commit Binding (HEAD)`), causing every 1-commit attestation delta above `reviewed_head_sha` to fail `[REVIEWER_ATTESTATION_STALE_HEAD]` because `is_permitted_attestation_commit_file` only listed the 5 JSON/HTML Living Doct artifacts. Fixed with exact 1:1 parity against `.githooks/pre-commit`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Scope**: `1` Rust file (`crates/nautilus-rust-harness/src/git_worktree.rs`, `+94/-3` lines including additive unit test), `SPEC_WT79`, `PLAN_WT79`, `TRACE_WT79`; `0` new dependencies, `0` `unsafe`, `0` edits to pre-existing tests.
- **Verification**: `--preflight-wt WT-79` PASS (`bdf006c6ec483ae2`), `cargo fmt --all -- --check` PASS, `cargo clippy --workspace --all-targets -- -D warnings` PASS (`0` warnings), `cargo test --workspace` PASS (`24 + 225 + 1 + 15 + 1 = 266` passed, `0` failed), `harness-rust.cmd --sync --verify` PASS (`31` Rust files, `253` links, `0` broken links).

## [FRICTION_TAGS]
- `NONE`: Clean micro-hotfix inside `WT-79` `allowed_paths`.

## [LESSON_CANDIDATES]
- Keep `is_permitted_attestation_commit_file` in `git_worktree.rs` in strict 1:1 parity with every auto-staged Living Doct artifact in downstream `.githooks/pre-commit` whenever `arch_doc_sync --sync` writes dynamic `HEAD`-bound metadata into Markdown documents.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-79
- Lifecycle: READY_FOR_PRE_C3_AUDIT_AND_REVIEW
- SKIPPED: NONE (both `REQ-WT79-01` and `REQ-WT79-02` implemented with positive and negative live-git tests).
- UNCHECKED: `--audit-quality WT-79 --pre-c3-fast`, `--run-c3-review WT-79`, full `--audit-quality WT-79`, `--close-prepare WT-79`, Owner `\vault\sign WT-79`, `--complete-seal WT-79`, and Owner `NRH-2.0.13` release build.
- RISKS: Downstream `WT-71` and `WT-70E` attestation commits remain blocked until `WT-79` is sealed into `D:\harness-flow` `main` and packaged into `NRH-2.0.13` by Owner.
