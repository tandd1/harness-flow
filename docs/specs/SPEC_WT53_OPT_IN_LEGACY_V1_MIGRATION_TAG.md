---
wt_id: WT-53
risk_lane: high_risk
target_files:
  - crates/nautilus-rust-harness/src/vault_crypto.rs
  - docs/specs/SPEC_WT53_OPT_IN_LEGACY_V1_MIGRATION_TAG.md
  - docs/plans/PLAN_WT53_OPT_IN_LEGACY_V1_MIGRATION_TAG.md
  - docs/traces/TRACE_WT53.md
---

# SPEC_WT53 — Opt-In Legacy v1 Ciphertext-Only Tag Support Strictly Scoped to `--vault-migrate-v2` (`L1/L5`)

## 1. Objective & Forensic Evidence
Executing `D:\harness-flow\harness-rust.cmd --vault-migrate-v2` under `NRH-1.5.9` safely failed closed during Step 1 (decrypt-first) before touching `D:\vault\vault.enc`:
- Error: `[VAULT_INTEGRITY_FAIL] Authentication tag mismatch for legacy v1 key AWS_ACCESS_KEY_ID (unkeyed ciphertext-only tags are rejected)`
- Prior to `WT-49` (`d294615`), legacy `harness-vault-v1.0.0` accepted `tag_ct_only = FNV-1a-64(ciphertext)` for early imported entries (`scope: nautilus_engine`, e.g. `AWS_ACCESS_KEY_ID`).
- Keeping normal runtime reads (`--vault-get`, `--vault-run`, `read_vault_secret`, `read_all_vault_secrets`) strictly fail-closed against unkeyed `tag_ct_only` is a core security invariant, while one-time migration needs an explicit Owner opt-in flag (`--allow-legacy-v1-ct-tag`) so all 93 existing entries can be upgraded cleanly to `v2-chacha20-hmac-sha256` (HKDF-SHA256 + 256-bit HMAC-SHA256).

## 2. Requirements (`R1..R3`)

### R1 — Strict Separation: Normal Reads Remain Fail-Closed (`L5_FAIL_CLOSED`)
- `read_vault_secret`, `read_vault_secret_with_root`, `read_all_vault_secrets`, `read_all_vault_secrets_with_root`, and default `migrate_vault_to_v2` MUST continue rejecting unkeyed ciphertext-only v1 tags (`allow_legacy_v1_ct_tag = false`).
- Zero relaxation of runtime authentication or v2 HMAC-SHA256 verification.

### R2 — Explicit One-Time Migration Flag (`--allow-legacy-v1-ct-tag`)
- Add `pub fn migrate_vault_to_v2_with_options(vault_path: &Path, vault_root: &Path, allow_legacy_v1_ct_tag: bool) -> Result<VaultMigrationReport>` and preserve `migrate_vault_to_v2` as a strict default wrapper (`allow_legacy_v1_ct_tag = false`).
- Add `pub legacy_ct_only_upgraded: usize` to `VaultMigrationReport`.
- When `allow_legacy_v1_ct_tag == true`, Step 1 of migration first attempts strict `decrypt_vault_entry`; only if strict v1 tag fails AND `entry.crypto_version.is_none()`, verifies `constant_time_eq(&provided_tag, &FNV1a64(ciphertext))` and decrypts with legacy v1 key, incrementing `legacy_ct_only_upgraded`. Invalid/corrupted tags still fail closed.
- Step 4 re-encrypts 100% of entries into `v2-chacha20-hmac-sha256`, and Step 5 verifies 100% read-back parity via strict `read_all_vault_secrets_with_root` (`allow_legacy_v1_ct_tag = false`), guaranteeing zero legacy tags survive migration.
- Wire `--allow-legacy-v1-ct-tag` exclusively inside `--vault-migrate-v2` CLI dispatch in `handle_vault_cli_commands`, reporting `legacy_ct_only_upgraded` count (never printing secret values).

### R3 — Anti-Vacuous Regression Test
- Add `test_wt53_opt_in_legacy_v1_ct_tag_migration_keeps_runtime_reads_fail_closed`:
  1. Constructs a v1 vault containing both a standard v1 entry (`key+env` tag) and a legacy `tag_ct_only` entry (`FNV-1a-64(ciphertext)`).
  2. Proves strict `read_vault_secret_with_root` and default `migrate_vault_to_v2` BOTH reject the legacy `tag_ct_only` entry (`[VAULT_INTEGRITY_FAIL]`).
  3. Proves a corrupted tag is STILL rejected even with `allow_legacy_v1_ct_tag = true`.
  4. Proves `migrate_vault_to_v2_with_options(..., true)` upgrades both entries (`migrated_count == 2`, `legacy_ct_only_upgraded == 1`), creates `.bak` and `.vault.key`, and afterwards strict `read_vault_secret_with_root` decrypts BOTH entries cleanly under `v2-chacha20-hmac-sha256`.

## 3. Acceptance Criteria
1. Normal runtime reads and default `--vault-migrate-v2` remain 100% fail-closed against `tag_ct_only`.
2. `--vault-migrate-v2 --allow-legacy-v1-ct-tag` upgrades legacy `tag_ct_only` entries to hardened `v2-chacha20-hmac-sha256` with strict post-migration read-back verification.
3. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (98/98 tests), `--sync --verify`, `--dbtest-verify WT-53`, Remote CI (3/3 Pure-Rust jobs), and Independent C3 Arbiter (`Model: pro`) all pass.
