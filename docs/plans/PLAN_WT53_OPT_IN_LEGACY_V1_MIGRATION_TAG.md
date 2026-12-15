# PLAN_WT53 — Opt-In Legacy v1 Ciphertext-Only Tag Support Strictly Scoped to `--vault-migrate-v2`

## 1. Execution Scope & Approved Mutation Boundary
- **Worktree**: `D:\harness-flow\.worktrees\wt53-task` (`feat/wt53-task`, `high_risk`)
- **Single Rust Target**: `crates/nautilus-rust-harness/src/vault_crypto.rs`
- **Docs**: `SPEC_WT53`, `PLAN_WT53`, `TRACE_WT53`
- **Dependencies**: 0 new external crates.

## 2. Blast Radius & Impact Analysis (`L1..L5`)
- `migrate_vault_to_v2(vault_path, vault_root)` retains its exact signature (delegating to `migrate_vault_to_v2_with_options(..., false)`), so 0 existing callers or tests break (`d=1` zero breaking change).
- `VaultMigrationReport` is constructed only inside `vault_crypto.rs`; adding `pub legacy_ct_only_upgraded: usize` has 0 external callers.
- `decrypt_vault_entry` gains a private `allow_legacy_v1_ct_tag: bool` parameter returning `(String, bool)` (or a dedicated private helper `decrypt_vault_entry_for_migration` called ONLY by `migrate_vault_to_v2_with_options`), keeping `decrypt_vault_entry` completely pure and impossible to weaken from any normal read path!

## 3. Implementation Plan
1. Add `pub legacy_ct_only_upgraded: usize` to `VaultMigrationReport`.
2. Keep `decrypt_vault_entry` strictly fail-closed (`tag_ct_only` rejected unconditionally). Add a private helper `decrypt_legacy_v1_ct_only_for_migration` invoked ONLY inside `migrate_vault_to_v2_with_options` when `allow_legacy_v1_ct_tag == true && entry.crypto_version.is_none()` and strict `decrypt_vault_entry` fails.
3. Implement `pub fn migrate_vault_to_v2_with_options(vault_path: &Path, vault_root: &Path, allow_legacy_v1_ct_tag: bool) -> Result<VaultMigrationReport>` and keep `migrate_vault_to_v2` delegating with `false`.
4. Wire `--allow-legacy-v1-ct-tag` exclusively in `handle_vault_cli_commands` for `--vault-migrate-v2`.
5. Add `test_wt53_opt_in_legacy_v1_ct_tag_migration_keeps_runtime_reads_fail_closed` in `vault_crypto.rs`.
6. Verify (`fmt`, `clippy`, `cargo test --workspace`, `--sync --verify`, `--dbtest-verify WT-53`, C3 Arbiter `pro`, Remote CI 3/3 GREEN), `--close-prepare WT-53`, Owner signs `\vault\sign WT-53`, seal & merge to `main`, package **`NRH-1.5.10`**, run `D:\harness-flow\harness-rust.cmd --vault-migrate-v2 --allow-legacy-v1-ct-tag`, and `git push origin main`.
