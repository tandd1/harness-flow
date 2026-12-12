# TRACE_WT36 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- `D-01`: Normalized `repo_root` via `resolve_project_main_root(repo_root)` inside `audit_context_and_skill_taxonomy` in [`crates/nautilus-rust-harness/src/main.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs) (commit `407e5c1`, `+2/-1` lines, merged to `main` via `a9baab8`), ensuring generated `file:///` links in `04_CONTEXT_ROUTING_AND_SKILL_TAXONOMY_SSOT.md` point to canonical `main_root` rather than `.worktrees/<wt_dir>`.
- `D-02`: Backfilled `SPEC_WT36_WORKTREE_URI_NORMALIZATION.md`, `PLAN_WT36_WORKTREE_URI_NORMALIZATION.md`, and `TRACE_WT36.md` in `.worktrees/wt36-task` for `--audit-quality WT-36` and `--close-prepare` readiness.

## [DEFECTS_AND_BUGS_FIXED]
- `[b6714685907433e6]` (`DISHONEST_TRACE_RECONCILIATION`): Initial post-merge backfill in `TRACE_WT36.md` claimed an empty defect registry while documenting the `WORKTREE_URI` fix under `## [DEFECTS_AND_BUGS_FIXED]`; reconciled with `docs/reports/defect_and_bug_registry.json`.
- `WORKTREE_URI` normalization fix (`407e5c1`, merged to `main` via `a9baab8`): Normalized `repo_root` via `resolve_project_main_root(repo_root)` inside `audit_context_and_skill_taxonomy` in `crates/nautilus-rust-harness/src/main.rs` (`+2/-1` lines) to stop `.worktrees/` URI leakage into `04_CONTEXT_ROUTING_AND_SKILL_TAXONOMY_SSOT.md`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Scope: Minimal 1-file surgical patch (`crates/nautilus-rust-harness/src/main.rs` in `407e5c1`) plus `SPEC`/`PLAN`/`TRACE` closure docs.
- Post-merge release artifact packaged on `main` as `NRH-1.4.9` (subsequently superseded by `NRH-1.4.12`).

## [FRICTION_TAGS]
- `TRACE_BACKFILL_POST_MERGE`: `SPEC_WT36`, `PLAN_WT36`, and `TRACE_WT36` were backfilled post-merge after `407e5c1` / `a9baab8` so `WT-36` passes `--audit-quality` and closes cleanly.

## [LESSON_CANDIDATES]
- `LC-01`: Always normalize worktree paths through `resolve_project_main_root` before constructing any persisted `file:///` documentation link.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-36 (`407e5c1` merged as `a9baab8`)
- SKIPPED: Historical per-turn token counts and exact pre-merge `cargo test` stdout from the original WT-36 session were not re-captured during post-merge backfill; `--close-prepare` is deferred to final consolidated batch.
- UNCHECKED: Standalone `TRACE_WT36.md` audit at the time of `407e5c1`; worktree removal deferred until Owner signoff and `--close-prepare` / `--complete-seal`.
- RISKS: Worktree URI leaks in other link-generating functions (`archify_html_compiler.rs`, `verify_and_heal_markdown_links`) were discovered and addressed subsequently in `WT-37` and `WT-38`.
