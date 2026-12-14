---
id: PLAN_WT43_RATCHET_SEMANTIC_GATES_AND_RUNTIME_PROBE
milestone: WT-43
status: APPROVED_FOR_EXECUTION
target_files:
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - docs/specs/SPEC_WT43_RATCHET_SEMANTIC_GATES_AND_RUNTIME_PROBE.md
  - docs/plans/PLAN_WT43_RATCHET_SEMANTIC_GATES_AND_RUNTIME_PROBE.md
  - docs/traces/TRACE_WT43.md
---

# PLAN_WT43 — Ratchet Semantic Gates, Filter `#[cfg(test)]` Diff Deletions & Release `NRH-1.5.2`

- [x] Implement `#[cfg(test)]`-aware deleted-line filtering in `audit_surviving_sibling_literals` and SQL-context guard in `audit_silent_error_and_unbounded_queries` (`semantic_gates.rs`).
- [x] Ratchet `FAIL_OPEN_UNWRAP_OR` & `UNBOUNDED_QUERY_RISK` in `quality_audit.rs` against `added_lines` + `untracked_rs` (`Blocked` on WT diff, `Degraded` on untouched legacy lines).
- [x] Update `/api/health` legacy `git_sha == "unknown"` handling in `runtime_gates.rs`.
- [x] Add unit tests, run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace`.
- [ ] Merge `WT-43` to `D:\harness-flow` `main` and promote `NRH-1.5.2`.
