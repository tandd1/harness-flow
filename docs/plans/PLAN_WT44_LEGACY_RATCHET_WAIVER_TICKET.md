# PLAN_WT44 — Ratcheted Legacy Waiver Ticket for Quality Audit (`NRH-1.5.3`)

1. Update `crates/nautilus-rust-harness/src/quality_audit.rs` to set `waiver_ticket = Some("LEGACY_PREEXISTING_OUTSIDE_WT_DIFF".to_string())` on untouched legacy `FAIL_OPEN_UNWRAP_OR` and `UNBOUNDED_QUERY_RISK` findings ratcheted to `Degraded`.
2. Add `test_ratcheted_legacy_degraded_waiver_prevents_unverified_escalation` in `quality_audit.rs`.
3. Verify with `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` (`CARGO_TARGET_DIR=D:\harness-flow\target`).
4. Fast-forward merge to `D:\harness-flow` `main` and release `NRH-1.5.3`.
