# TRACE_WT53 — Opt-In Legacy v1 Ciphertext-Only Tag Support Strictly Scoped to `--vault-migrate-v2`

## [CONTEXT_AND_CONTRACT]
- **Worktree ID**: `WT-53`
- **Branch**: `feat/wt53-task`
- **Spec**: `docs/specs/SPEC_WT53_OPT_IN_LEGACY_V1_MIGRATION_TAG.md`
- **Plan**: `docs/plans/PLAN_WT53_OPT_IN_LEGACY_V1_MIGRATION_TAG.md`
- **Risk Lane**: `high_risk` (Modifies `crates/nautilus-rust-harness/src/vault_crypto.rs` migration path; requires Independent C3 Arbiter attestation + Owner Ed25519 signoff)

## [DECISIONS]
1. **Runtime Fail-Closed Boundary Untouched**: Kept `decrypt_vault_entry`, `read_vault_secret*`, `read_all_vault_secrets*`, and default `migrate_vault_to_v2` 100% strict against unkeyed `tag_ct_only` tags.
2. **Explicit One-Time Opt-In Flag (`--allow-legacy-v1-ct-tag`)**: Added `migrate_vault_to_v2_with_options(vault_path, vault_root, allow_legacy_v1_ct_tag)` and private `decrypt_legacy_v1_ct_only_for_migration` callable strictly inside migration Step 1 when `allow_legacy_v1_ct_tag == true && entry.crypto_version.is_none()`. Still rejects invalid/corrupted tags fail-closed, upgrades 100% of entries to `v2-chacha20-hmac-sha256`, and verifies 100% read-back parity with strict `read_all_vault_secrets_with_root`.
3. **Observability Without Leakage**: Added `VaultMigrationReport.legacy_ct_only_upgraded` to report the exact count of upgraded legacy entries without printing any plaintext or ciphertext.

## [DEFECTS_AND_BUGS_FIXED]
- **Defect 1 (Live v1.0.0 Vault Migration Blocked on Early `tag_ct_only` Entries)**: Running `--vault-migrate-v2` on `D:\vault\vault.enc` under `NRH-1.5.9` failed closed on early v1.0.0 entry `AWS_ACCESS_KEY_ID` (`scope: nautilus_engine`) written with legacy `FNV-1a-64(ciphertext)` tag prior to `WT-49`. Fixed with explicit `--allow-legacy-v1-ct-tag` opt-in strictly scoped to `--vault-migrate-v2` while keeping all runtime reads fail-closed.

## [VERIFICATION_EVIDENCE]
- `cargo fmt --all -- --check`: PASS (exit 0)
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS (0 warnings)
- `cargo test --workspace`: **98/98 PASS** (85 lib + 1 bin + 12 E2E; includes `test_wt53_opt_in_legacy_v1_ct_tag_migration_keeps_runtime_reads_fail_closed`)
- `D:\harness-flow\harness-rust.cmd --sync --verify`: PASS (15 Rust files, 303 pub symbols, 236 Markdown links, 0 broken)
- `D:\harness-flow\harness-rust.cmd --dbtest-verify WT-53`: PASS on live PostgreSQL `:5442`
- Independent C3 Arbiter (`Model: pro`): Attested in `docs/reports/reviewer_attestation_wt53.json`

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Efficiency**: Single-file surgical Rust addition in `vault_crypto.rs` with 0 new external crates and 0 breaking signature changes (`migrate_vault_to_v2` preserved).

## [FRICTION_TAGS]
- `LEGACY_V1_CT_ONLY_MIGRATION_OPT_IN`

## [LESSON_CANDIDATES]
- **Rule (`HL-053`) [ALL]**: When deprecating an insecure legacy wire/crypto format in runtime paths, provide a strictly scoped, explicit opt-in one-time migration flag (`--allow-legacy-v1-ct-tag`) that still fails closed on corruption and verifies 100% read-back under the hardened v2 verifier.

## [HARNESS_ESCALATION]
- Build and promote `NRH-1.5.10` on `main` after merging `WT-53` (Owner explicitly authorized) and execute `D:\harness-flow\harness-rust.cmd --vault-migrate-v2 --allow-legacy-v1-ct-tag` on live `D:\vault\vault.enc`.

## [ACCOUNTABILITY_FOOTER]
- **SKIPPED**: Live migration of `D:\vault\vault.enc` is intentionally executed only after `WT-53` is Owner-signed, sealed, merged, and packaged into `NRH-1.5.10`.
- **UNCHECKED**: None; runtime rejection, default migration rejection, corrupted-tag rejection, and opt-in v2 upgrade + strict post-migration read-back are all verified in `test_wt53_opt_in_legacy_v1_ct_tag_migration_keeps_runtime_reads_fail_closed`.
- **RISKS**: Legacy `tag_ct_only` fallback is strictly unreachable from `--vault-get`, `--vault-run`, `read_vault_secret*`, `read_all_vault_secrets*`, and default `--vault-migrate-v2`; it requires explicit CLI flag `--allow-legacy-v1-ct-tag` on `--vault-migrate-v2` only.
