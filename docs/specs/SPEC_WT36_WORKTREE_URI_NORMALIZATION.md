---
id: SPEC_WT36_WORKTREE_URI_NORMALIZATION
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-36
status: BACKFILLED_POST_MERGE
created_at: 2026-12-10
updated_at: 2026-12-12
---

# SPEC_WT36 — Normalize Worktree File URIs in `audit_context_and_skill_taxonomy`

## 1. Problem Statement
When `nautilus-rust-harness` ran `--sync` inside a Git worktree (`.worktrees/<wt_dir>`), `audit_context_and_skill_taxonomy` in `crates/nautilus-rust-harness/src/main.rs` converted `repo_root` directly into a `file:///` URL prefix, leaking worktree-specific `.worktrees/<wt_dir>` paths into `docs/architecture/04_CONTEXT_ROUTING_AND_SKILL_TAXONOMY_SSOT.md`.

## 2. Requirements (`L5_FAIL_CLOSED`)
1. `audit_context_and_skill_taxonomy` MUST normalize `repo_root` via `resolve_project_main_root(repo_root)` before constructing the `file:///` link prefix for `04_CONTEXT_ROUTING_AND_SKILL_TAXONOMY_SSOT.md`.
2. Generated `file:///` URIs MUST point to canonical `main_root` (`D:/harness-flow/...`) even when invoked from `.worktrees/<wt_dir>`.
3. Scope MUST remain strictly bounded to `crates/nautilus-rust-harness/src/main.rs` without touching forbidden `arch_doc_sync.rs`.
