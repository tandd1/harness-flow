---
id: SPEC_WT42_SQL_REF_PARSER_HARDENING
milestone: WT-42
status: APPROVED_FOR_EXECUTION
target_files:
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - docs/specs/SPEC_WT42_SQL_REF_PARSER_HARDENING.md
  - docs/plans/PLAN_WT42_SQL_REF_PARSER_HARDENING.md
  - docs/traces/TRACE_WT42.md
---

# SPEC_WT42 — Harden SQL Table Reference Parser Against Numeric/Prose False Positives (`NRH-1.5.1`)

- **Worktree**: `WT-42` (`D:\harness-flow`)
- **Authorization**: Owner-approved 2026-12-14 (Option 1 during `nautilus-rust-v2` `WT-67` `--dbtest-verify` halt).
- **Root Cause**: `extract_rust_sql_table_references` in `crates/nautilus-rust-harness/src/runtime_gates.rs` allowed `schema` and `obj` tokens after `FROM ` / `JOIN ` / `UPDATE ` to begin with ASCII digits (`0..=9`) and matched lowercase English prose unconditionally, causing error strings like `"deviates from 1.0 by more than 1e-4"` to fail `--dbtest-verify` with `[DBTEST_SQL_TABLE_MISMATCH]` referencing `1.0`.
- **Requirements**:
  1. Enforce PostgreSQL lexical identifier start (`[a-z_]`) on both `schema` and `obj` tokens.
  2. Filter non-SQL file extensions (`json`, `yaml`, `rs`, `md`, `sql`, etc.) and Rust path roots (`self`, `super`, `crate`, `std`, `core`, `alloc`).
  3. Require lowercase SQL keywords to pair with explicit known SQL schemas (`public`, `dashboard`, `harness`, `test_fixtures`, `timescale`), while uppercase SQL keywords (`FROM `, `JOIN `, `UPDATE `, `INSERT INTO `, `DELETE FROM `) continue matching any valid qualified SQL identifier.
  4. Add regression unit test `test_extract_rust_sql_table_references_ignores_floats_filenames_and_prose` and package `NRH-1.5.1`.
