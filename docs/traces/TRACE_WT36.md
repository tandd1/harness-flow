# TRACE_WT36 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- `D-01`: Normalized `repo_root` via `resolve_project_main_root(repo_root)` inside `audit_context_and_skill_taxonomy` in [`crates/nautilus-rust-harness/src/main.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs) (commit `407e5c1`, merged to `main` via `a9baab8`), ensuring generated `file:///` links in `04_CONTEXT_ROUTING_AND_SKILL_TAXONOMY_SSOT.md` point to canonical `main_root` rather than `.worktrees/<wt_dir>`.

## [DEFECTS_AND_BUGS_FIXED]
- `BUG-01`: `audit_context_and_skill_taxonomy` previously converted `repo_root` directly to a `file:///` URL prefix, leaking `.worktrees/` paths when run inside a worktree. Fixed in commit `407e5c1` (`+2 / -1` lines).

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Scope: Minimal 1-file surgical patch (`crates/nautilus-rust-harness/src/main.rs`).
- Post-merge release artifact packaged on `main` as `NRH-1.4.9`.
- Trace backfill recorded on `main` post-merge (`WT-36` branch `feat/wt36-task` at `407e5c1`, merge commit `a9baab8`).

## [FRICTION_TAGS]
- `TRACE_BACKFILL_POST_MERGE`: `TRACE_WT36.md` remained at its initialization stub on `main` after merge `a9baab8` and was backfilled on `main` prior to `WT-38`.

## [LESSON_CANDIDATES]
- `LC-01`: Always normalize worktree paths through `resolve_project_main_root` before constructing any persisted `file:///` documentation link.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-36 (`407e5c1` merged as `a9baab8`)
- SKIPPED: Historical per-turn token counts and exact pre-merge `cargo test` stdout from the original WT-36 session were not re-captured during post-merge backfill.
- UNCHECKED: Standalone `TRACE_WT36.md` audit at the time of `407e5c1`; `.worktrees/wt36-task` cleanup deferred until Owner signoff.
- RISKS: Worktree URI leaks in other link-generating functions (`archify_html_compiler.rs`, `verify_and_heal_markdown_links`) were only discovered and addressed subsequently in `WT-37` and `WT-38`.
