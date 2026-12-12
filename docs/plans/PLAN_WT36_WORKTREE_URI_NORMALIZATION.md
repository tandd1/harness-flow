---
id: PLAN_WT36_WORKTREE_URI_NORMALIZATION
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-36
status: BACKFILLED_POST_MERGE
target_files:
  - task_contract.json
  - crates/nautilus-rust-harness/src/main.rs
  - docs/specs/SPEC_WT36_WORKTREE_URI_NORMALIZATION.md
  - docs/plans/PLAN_WT36_WORKTREE_URI_NORMALIZATION.md
  - docs/traces/TRACE_WT36.md
created_at: 2026-12-10
updated_at: 2026-12-12
---

# PLAN_WT36 — Normalize Worktree File URIs in `audit_context_and_skill_taxonomy`

- **Spec 1:1**: [`SPEC_WT36_WORKTREE_URI_NORMALIZATION.md`](../specs/SPEC_WT36_WORKTREE_URI_NORMALIZATION.md)

## 1. Execution Steps
1. Patch `audit_context_and_skill_taxonomy` in `crates/nautilus-rust-harness/src/main.rs` (`407e5c1`, `+2/-1` lines) to resolve `main_root` via `resolve_project_main_root(repo_root)` before building `file:///` URLs.
2. Merge `407e5c1` to `main` (`a9baab8`) and backfill `SPEC_WT36`, `PLAN_WT36`, and `TRACE_WT36` for DO-178C closure readiness.
3. Run `--audit-quality WT-36` and verify `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --workspace`.

## 2. Impact Analysis
- **Direct Scope**: `crates/nautilus-rust-harness/src/main.rs` (`+2/-1` lines in `407e5c1`) plus `docs/` backfill artifacts.
- **Downstream Impact**: Prevents `.worktrees/<wt_dir>` path leaks in `04_CONTEXT_ROUTING_AND_SKILL_TAXONOMY_SSOT.md`; sibling link generators (`archify_html_compiler.rs`, `verify_and_heal_markdown_links`) were addressed subsequently in `WT-37` and `WT-38`.
- **Risk**: `high_risk` per `task_contract.json` (`harness` binary source); requires independent C3 Arbiter attestation.
