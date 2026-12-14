---
id: PLAN_WT42_SQL_REF_PARSER_HARDENING
milestone: WT-42
status: APPROVED_FOR_EXECUTION
target_files:
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - docs/specs/SPEC_WT42_SQL_REF_PARSER_HARDENING.md
  - docs/plans/PLAN_WT42_SQL_REF_PARSER_HARDENING.md
  - docs/traces/TRACE_WT42.md
---

# PLAN_WT42 — Harden SQL Table Reference Parser & Package `NRH-1.5.1`

- [ ] Fix `extract_rust_sql_table_references` in `crates/nautilus-rust-harness/src/runtime_gates.rs` to enforce PostgreSQL identifier start `[a-z_]`, filter file extensions / Rust path prefixes, and guard lowercase prose.
- [ ] Add regression unit test `test_extract_rust_sql_table_references_ignores_floats_filenames_and_prose`.
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` in `D:\harness-flow\.worktrees\wt42-task`.
- [ ] Merge `WT-42` to `D:\harness-flow` `main` and package/promote `NRH-1.5.1` via `--build-release-binary --release-id NRH-1.5.1`.
- [ ] Resume `--dbtest-verify WT-67` on `D:\nautilus-rust-v2`.
