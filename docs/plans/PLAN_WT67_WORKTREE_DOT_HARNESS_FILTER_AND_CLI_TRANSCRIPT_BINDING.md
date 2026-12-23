---
id: PLAN_WT67_WORKTREE_DOT_HARNESS_FILTER_AND_CLI_TRANSCRIPT_BINDING
spec_ref: docs/specs/SPEC_WT67_WORKTREE_DOT_HARNESS_FILTER_AND_CLI_TRANSCRIPT_BINDING.md
module: nautilus_rust_harness
milestone: WT-67
status: READY_FOR_WT67
created_at: 2026-12-23
updated_at: 2026-12-23
---

# PLAN_WT67 — Implementation Checklist (`NRH-2.0.4`)

- **1:1 Specification**: [`SPEC_WT67_WORKTREE_DOT_HARNESS_FILTER_AND_CLI_TRANSCRIPT_BINDING.md`](../specs/SPEC_WT67_WORKTREE_DOT_HARNESS_FILTER_AND_CLI_TRANSCRIPT_BINDING.md)

## 1. Execution Checklist

- [ ] **Step 1 — Prepare Worktree (`WT-67`)**:
  - Commit `SPEC_WT67` + `PLAN_WT67` on `D:\harness-flow` `main`.
  - Run `D:\harness-flow\harness-rust.cmd --prepare-wt WT-67 --branch feat/wt67-dot-harness-filter-and-cli-transcript-binding` and `--preflight-wt WT-67`.
- [ ] **Step 2 — `R1` Untracked `.harness/` Filter (`crates/nautilus-rust-harness/src/git_worktree.rs`)**:
  - Wire `is_untracked_ephemeral_harness_artifact(path_part, is_untracked)` into `list_dirty_non_receipt_files` using raw porcelain prefix `l.starts_with("??")`.
  - Add unit test `test_wt67_list_dirty_filters_untracked_dot_harness_only`.
- [ ] **Step 3 — `R2` Antigravity CLI Conversation ID & Transcript Resolution (`telemetry_soak_gate.rs`, `learning_release.rs`)**:
  - Extend `resolve_active_conversation_id` to fall back to `ANTIGRAVITY_CONVERSATION_ID` and `ANTIGRAVITY_ROOT_CONVERSATION_ID` after `HARNESS_CONVERSATION_ID` and session files (preserving existing test invariance).
  - Extend `find_session_transcript` to search `ANTIGRAVITY_APP_DATA_DIR/brain` and `%USERPROFILE%/.gemini/antigravity/brain` alongside existing CLI paths.
  - Add unit tests covering env precedence and `ANTIGRAVITY_APP_DATA_DIR` transcript resolution.
- [ ] **Step 4 — Verification, Audit & Close-Prepare (`WT-67`)**:
  - Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --no-fail-fast`, `--sync --verify`, `--verify-lint-ssot`, `--verify-halt-gates`.
  - Write 6-block `docs/traces/TRACE_WT67.md`.
  - Commit, run `--run-c3-review WT-67`, `--audit-quality WT-67`, and `--close-prepare WT-67` (`🛑 [AWAITING_OWNER_APPROVAL]`).
- [ ] **Step 5 — Post-Sign Seal & Owner `NRH-2.0.4` Release**:
  - After Owner `\vault\sign WT-67`, run `--complete-seal WT-67`, merge to `main`, reconcile, and await Owner authorization to package `NRH-2.0.4`.
