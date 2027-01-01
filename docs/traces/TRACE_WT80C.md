# TRACE_WT80C — LINT-2 Production-Only Scope for `DESTRUCTIVE_COMMAND_VIOLATION`

## [DECISIONS]
- **REQ-WT80C-01 (`quality_audit::audit_code_hygiene_and_safety_boundaries`)**: Scoped the `[DESTRUCTIVE_COMMAND_VIOLATION]` scanner (`DROP TABLE`, `DROP DATABASE`, `TRUNCATE TABLE`, `FLUSHALL`, `FLUSHDB`) strictly to production code lines (`!is_test_file && prod_line_map.contains_key(&line_no)`), reusing the canonical `extract_production_code_lines` map already computed in the same loop for `UNSLOP_NAKED_UNWRAP`.
- **Bootstrap Isolation (Owner Option 2)**: Isolated `LINT-2` into standalone `WT-80C` (`1` Rust file) so `NRH-2.0.15` ships the root-cause fix before sealing `WT-80B`, eliminating bootstrap workarounds for negative security test fixtures in `#[cfg(test)]` modules across `WT-80B`, `WT-81A/B/C`, and downstream `D:\nautilus-rust-v2`.

## [DEFECTS_AND_BUGS_FIXED]
- `NRH_2_0_14_LINT2_TEST_FIXTURE_FALSE_POSITIVE`: `audit_code_hygiene_and_safety_boundaries` previously scanned inline `#[cfg(test)]` modules and `/tests/` integration files for destructive DDL/cache command literals (`DROP TABLE`, `DROP DATABASE`, `TRUNCATE TABLE`, `FLUSHALL`, `FLUSHDB`), blocking legitimate negative security tests that verify the gate catches those tokens. Fixed at the root cause by gating the check with `!is_test_file && prod_line_map.contains_key(&line_no)` and covering all 5 tokens across production (upper/lower case), inline `#[cfg(test)]`, and `/tests/` scopes.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Scope**: `1` Rust file (`crates/nautilus-rust-harness/src/quality_audit.rs`), `SPEC_WT80C`, `PLAN_WT80C`, `TRACE_WT80C.md`; `0` new dependencies, `0` `unsafe`, `0` edits to existing tests, `0` breaking public signatures.
- **Verification**: Full `cargo fmt --all -- --check`, `--verify-halt-gates`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `--sync --verify`.

## [FRICTION_TAGS]
- `FRICTION-WT80C-01`: Under `NRH-2.0.14` (pre-`LINT-2`), inline `#[cfg(test)]` destructive-command fixtures triggered `DESTRUCTIVE_COMMAND_VIOLATION` during bootstrap of `WT-80B`; resolved cleanly by shipping `WT-80C` first into `NRH-2.0.15` per Owner Option 2.

## [LESSON_CANDIDATES]
- When adding a new production-only lint exemption (`LINT-2`) to the Harness itself, ship the tiny standalone lint-engine slice first so downstream worktrees and tests immediately exercise literal fixtures under the updated `NRH-*` release without bootstrap workarounds.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-80C
- Lifecycle: IN_PROGRESS
- SKIPPED: NONE (`REQ-WT80C-01` and `AC-WT80C-01` implemented with full unit + boundary coverage).
- UNCHECKED: Pre-C3 audit, C3 cross-model review, GHA diff mutation offload (`--audit-quality WT-80C`), `--close-prepare WT-80C`, Owner `\vault\sign WT-80C`, `--complete-seal WT-80C`, merge to `main`, and `NRH-2.0.15` release packaging.
- RISKS: Downstream `WT-80B` awaits `NRH-2.0.15` to drop all inline destructive-token bootstrap concatenation and finish sealing.
