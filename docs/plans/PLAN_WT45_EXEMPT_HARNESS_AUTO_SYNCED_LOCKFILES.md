# PLAN_WT45 — Exempt Harness Auto-Synced Lockfile & Handover Files (`NRH-1.5.4`)

1. Update `is_ephemeral_harness_receipt_path` in `crates/nautilus-rust-harness/src/git_worktree.rs` to exempt `.agents/harness_runtime_lock.json`, `docs/reports/rust_binary_release_manifest.json`, `docs/traces/ENGINEERING_LESSONS_LEDGER.md`, and `docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md`.
2. Add unit test coverage in `git_worktree.rs::test_git_worktree_guards_and_merge_resolution`.
3. Verify `cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace`, merge to `main`, and package `NRH-1.5.4`.
