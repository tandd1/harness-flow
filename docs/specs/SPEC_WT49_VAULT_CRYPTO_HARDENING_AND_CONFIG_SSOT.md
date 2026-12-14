---
wt_id: WT-49
risk_lane: high_risk
target_files:
  - crates/nautilus-rust-harness/src/vault_crypto.rs
  - crates/nautilus-rust-harness/src/config.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
---

# SPEC_WT49 — Vault Crypto Hardening & Config SSOT Unification (`P5` + `L2/L4`)

## 1. Objective & Governance Scope
- **Worktree ID**: `WT-49`
- **Branch**: `feat/wt49-vault-crypto-hardening-and-config-ssot`
- **Risk Lane**: `high_risk` (modifies `vault_crypto.rs`, `config.rs`, `pg_store.rs`, `universal_gates.rs`, `learning_release.rs`, `runtime_gates.rs`; requires independent C3 Arbiter attestation + Owner Ed25519 signoff).
- **Zero-Lockout Invariant**: Live production vault `D:\vault\vault.enc` (`93` keys, currently `harness-vault-v1.0.0`, no `.vault.key` present yet) MUST remain readable until Owner executes `--vault-migrate-v2`, and all pre-existing tests (`test_owner_vault_chacha20_pin_extraction`, `test_vault_encrypt_decrypt_roundtrip`) MUST remain 100% invariant.

## 2. Requirements (`R1..R2`)

### R1 — `P5` Cryptographic Hardening (`vault_crypto.rs`)
- **R1.1 (Pure-Rust RFC 2104 HMAC-SHA256 & RFC 5869 HKDF-SHA256)**: Implement `compute_hmac_sha256`, `hkdf_sha256_derive_32`, and `constant_time_eq` using existing `sha2::Sha256` (zero new dependencies).
- **R1.2 (Versioned v2 Encrypt-then-MAC Envelope)**: Add optional `crypto_version: Option<String>` to `VaultSecretEntry` (`"v2-chacha20-hmac-sha256"` for v2 entries, `None` for legacy v1 read-only compatibility). Derive independent `enc_key` and `mac_key` via HKDF-SHA256 from high-entropy secret material (`vault_root/.vault.key` or `HARNESS_VAULT_KEY`, `>= 16` bytes). Reject missing/weak v2 key material fail-closed (`[VAULT_MASTER_KEY_MISSING]`) with ZERO fallback to `USERNAME`/`USERPROFILE`. Authenticate `v2` ciphertext with 256-bit HMAC-SHA256 over `"v2-chacha20-hmac-sha256" || nonce || key_len || key || env_len || environment || ciphertext` verified in constant time.
- **R1.3 (Remove Unkeyed `tag_ct_only` & Reject Unknown Crypto Versions)**: Remove the legacy unkeyed `tag_ct_only` fallback in `decrypt_vault_entry` (require full `ciphertext || key || environment` tag for v1 read-only entries) and fail closed on any unrecognized `crypto_version`.
- **R1.4 (Atomic Zero-Lockout Migration Command `--vault-migrate-v2`)**: Implement `migrate_vault_to_v2(vault_path, vault_root)` and CLI flag `--vault-migrate-v2`: ensures high-entropy 32-byte key at `vault_root/.vault.key` (if `HARNESS_VAULT_KEY` not set), creates timestamped backup `vault.enc.v1.<epoch>.bak`, re-encrypts every secret into `harness-vault-v2.0.0` (`v2-chacha20-hmac-sha256`), verifies 100% round-trip decryption parity before atomic replacement.
- **R1.5 (Eliminate Error Swallowing, Temp Race & Hardcoded `D:\vault`)**:
  - Replace silent zero-padding `decode_hex_fixed_8` internal calls with fail-closed `decode_hex_fixed_8_checked(&str) -> Result<[u8; 8]>`.
  - Stop swallowing `read_vault_secret` errors inside `resolve_owner_public_key_and_pin` (propagate decryption/JSON corruption errors explicitly as `[VAULT_READ_ERROR]`).
  - Make `save_vault_store` atomic temp file unique per process & timestamp (`<name>.<pid>.<nanos>.tmp`) with cleanup on write error.
  - Replace all hardcoded `D:\vault` paths in `vault_crypto.rs` with `config::resolve_vault_root_dir()`.

### R2 — `L2_CONTAINER_ENV` Config & Hardcoded Path/Port SSOT Unification
- **R2.1 (`config.rs`)**: Export `resolve_vault_root_dir() -> PathBuf`, `resolve_observability_port() -> u16` (env `HARNESS_OBSERVABILITY_PORT`, default `8089`, validated via `parse_port_str`), and `detect_project_slug(repo_root: &Path) -> String` (`HARNESS_PROJECT_ID` -> `harness-flow` -> `nautilus-rust-v2` -> sanitized directory slug) used by `RepoContext::from_repo_root`.
- **R2.2 (`pg_store.rs`)**: Restrict `default_worktree_cards()` fallback strictly to `self.repo.project_id == "nautilus-rust-v2"` so third-party/unknown repos never inherit Nautilus WT-1..WT-6 defaults.
- **R2.3 (`universal_gates.rs`)**: Resolve `releases_dir()` and `runtime_registry_path()` via `RepoContext` instead of hardcoded `D:/harness-flow/...` paths.
- **R2.4 (`learning_release.rs`)**: Resolve `.agents/hooks/{pre_tool_guard,post_tool_lint}.ps1` in `sync_governance_to_all_projects` from `repo.harness_flow_root` instead of hardcoded `D:/harness-flow/...`; extend `is_release_metadata_only_path` with harness-flow auto-synced ledger/scorecard paths (`docs/traces/HARNESS_OS_LESSONS_LEDGER.md`, `docs/traces/HARNESS_INBOX_ESCALATIONS.md`, `docs/reports/harness_learning_scorecard.json`, `docs/reports/learning_loop_scorecard.json`); and fix Gate 3 Check 3b false-positive when a freshly branched 0-commit worktree sits on a merge commit whose diff above `sealed_head_sha` is metadata-only.
- **R2.5 (`runtime_gates.rs`)**: Replace hardcoded `8089u16` with `config::resolve_observability_port()` and surface `rejected_signals` probe errors instead of swallowing via `if let Ok(res)`.

## 3. Acceptance Criteria
1. `cargo fmt --all -- --check` exits 0.
2. `cargo clippy --workspace --all-targets -- -D warnings` exits 0.
3. `cargo test --workspace` passes 100% including all pre-existing tests (invariant) and new `WT-49` unit tests covering v2 HKDF/HMAC-SHA256, tamper/missing-key fail-closed behavior, atomic v1->v2 migration, corrupt-vault error propagation, and Config SSOT helpers.
4. `D:\harness-flow\harness-rust.cmd --sync --verify` exits 0 with 0 broken links and 8-tag `@doct` parity.
5. `D:\harness-flow\harness-rust.cmd --dbtest-verify WT-49` passes on live PostgreSQL `:5442`.
6. Independent C3 Arbiter (`Model: pro`) attests `APPROVED` / `APPROVED_WITH_DEFERRED_FINDINGS` on final HEAD.
