# Harness Release Packaging & Continuity Reference

## NRH Release Packaging (Owner-Authorized Only on `D:\harness-flow`)
1. Ensure clean committed Git `HEAD` on `D:\harness-flow` with `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` green.
2. Only with explicit Owner authorization (`Red Line #1`), run `--build-release-binary --repo-root D:\harness-flow` to build and register `bin/releases/NRH-X.Y.Z/nautilus-rust-harness.exe` in `harness/config/rust_runtime_registry.json`.
3. Verify FNV-1a64 hashes (`binary_fnv1a64`, `source_code_fnv1a64`) and run post-cutover smoke verification (`harness-rust.cmd --verify --repo-root D:\nautilus-rust-v2` and `--repo-root D:\harness-flow`).

## Completion Gate Checklist
- `SPEC_WT<X>_*.md`, `PLAN_WT<X>_*.md`, and 6-block `TRACE_WT<X>.md` exist in `docs/{specs,plans,traces}/`.
- Every non-zero command result or deferred finding has an explicit disposition (fixed, backlog, or documented non-blocking rationale).
- Zero secrets or raw credentials in code, docs, logs, or receipts.
- Local read-only ledgers exported via `harness-rust.cmd --export-ledger` when needed; PostgreSQL `:5442` remains Master SSOT.
