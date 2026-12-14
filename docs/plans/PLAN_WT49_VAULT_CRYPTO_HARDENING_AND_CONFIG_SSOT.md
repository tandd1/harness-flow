# PLAN_WT49 — Vault Crypto Hardening & Config SSOT Unification

## 1. Execution Sequence
1. Provision isolated worktree `WT-49` (`feat/wt49-vault-crypto-hardening-and-config-ssot`) via `harness-rust.cmd --prepare-wt WT-49 --risk-lane high_risk` and pass `--preflight-wt WT-49`.
2. Update `config.rs` (`resolve_vault_root_dir`, `resolve_observability_port`, `detect_project_slug` + `RepoContext` integration + unit tests).
3. Harden `vault_crypto.rs` (RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, constant-time verify, v2 Encrypt-then-MAC envelope, remove unkeyed `tag_ct_only`, fail-closed `decode_hex_fixed_8_checked` & `resolve_owner_public_key_and_pin`, atomic PID/nanos `save_vault_store`, `--vault-migrate-v2`, remove hardcoded `D:\vault`, update `@q2_coupling`/`@q3_bounds`, add unit tests).
4. Unify hardcoded paths/ports in `pg_store.rs`, `universal_gates.rs`, `learning_release.rs`, `runtime_gates.rs`. (`.agents/hooks/post_tool_lint.ps1` deferred to `WT-50` to keep `WT-49` strictly within `crates/**` + `docs/**`.)
5. Run full verification: `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--sync --verify`, `--dbtest-verify WT-49`.
6. Record `docs/traces/TRACE_WT49.md` (6 DO-178C blocks + `SKIPPED`/`UNCHECKED`/`RISKS`), invoke independent C3 Arbiter (`Model: pro`), refresh Graphify, run `--audit-quality WT-49` & `--close-prepare WT-49`, await `\vault\sign WT-49`, then `--complete-seal WT-49` and merge cleanly into `main`.

## Impact Analysis
- **`crates/nautilus-rust-harness/src/vault_crypto.rs`** (`P5`, `L5_FAIL_CLOSED`): Upstream callers (`main.rs`, `lifecycle.rs`, `learning_release.rs`) invoke `handle_vault_cli_commands`, `resolve_owner_public_key_and_pin`, `verify_owner_signature_for_tree`, `resolve_or_create_owner_signature`, `compute_sha256_hex`, `compute_fnv1a64_hex`, `encode_hex`, `decode_hex`. All public signatures remain backward-compatible; existing `D:\vault\vault.enc` (`v1.0.0`) remains readable until explicit `--vault-migrate-v2`.
- **`crates/nautilus-rust-harness/src/config.rs`** (`P5`, `L2_CONTAINER_ENV`): Additive helpers (`resolve_vault_root_dir`, `resolve_observability_port`, `detect_project_slug`). `detect_project_id` keeps its exact `&'static str` signature so all 12 callers remain unaffected; `RepoContext::from_repo_root` adopts `detect_project_slug` while preserving `"harness-flow"` and `"nautilus-rust-v2"` identities.
- **`crates/nautilus-rust-harness/src/pg_store.rs`** (`P1`, `L3_DB_SCHEMA`): Restricts `default_worktree_cards()` fallback strictly to `project_id == "nautilus-rust-v2"`; zero impact on `harness-flow` or `nautilus-rust-v2`.
- **`crates/nautilus-rust-harness/src/universal_gates.rs`** (`P3`, `L2_CONTAINER_ENV`): Replaces hardcoded `D:/harness-flow/...` literals in runtime lock validation with `RepoContext::from_repo_root(...)` paths.
- **`crates/nautilus-rust-harness/src/learning_release.rs`** (`P6`, `L2_CONTAINER_ENV`): Replaces hardcoded `D:/harness-flow/.agents/hooks/...` paths in `sync_governance_to_all_projects` with `repo.harness_flow_root`, adds harness-flow auto-synced ledger/scorecard paths to `is_release_metadata_only_path`, and prevents Gate 3 Check 3b false-positive on 0-diff newly branched worktrees.
- **`crates/nautilus-rust-harness/src/runtime_gates.rs`** (`P6`, `L2_CONTAINER_ENV`, `L5_FAIL_CLOSED`): Replaces hardcoded `8089u16` with `config::resolve_observability_port()` and logs/propagates `rejected_signals` probe errors.

## 2. Allowed Mutation Scope
- `task_contract.json`
- `crates/**`
- `docs/**`
