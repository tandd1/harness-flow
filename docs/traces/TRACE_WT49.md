# TRACE_WT49 — Vault Crypto Hardening & Config SSOT Unification

## [CONTEXT_AND_CONTRACT]
- **Worktree ID**: `WT-49`
- **Branch**: `feat/wt49-vault-crypto-hardening-and-config-ssot`
- **Spec**: `docs/specs/SPEC_WT49_VAULT_CRYPTO_HARDENING_AND_CONFIG_SSOT.md`
- **Plan**: `docs/plans/PLAN_WT49_VAULT_CRYPTO_HARDENING_AND_CONFIG_SSOT.md`
- **Risk Lane**: `high_risk` (requires independent C3 Arbiter attestation + Owner Ed25519 signoff)
- **Allowed Mutation Scope**: `task_contract.json`, `crates/**`, `docs/**`

## [DECISIONS]
1. **Zero-Dependency RFC 2104 HMAC-SHA256 & RFC 5869 HKDF-SHA256**: Implemented `compute_hmac_sha256`, `hkdf_sha256_derive_32`, and `constant_time_eq` using existing `sha2::Sha256` (zero new dependencies). Derived independent `enc_key` and `mac_key` from `>= 16`-byte high-entropy secret material (`vault_root/.vault.key` or `HARNESS_VAULT_KEY`) with ZERO fallback to `USERNAME`/`USERPROFILE`.
2. **Zero-Lockout Versioned v2 Envelope & Atomic `--vault-migrate-v2`**: Added `VaultSecretEntry.crypto_version: Option<String>` (`Some("v2-chacha20-hmac-sha256")` for v2; `None` for legacy v1 read-only compatibility while removing unkeyed `tag_ct_only` acceptance). Implemented `migrate_vault_to_v2` decrypting existing entries first, writing timestamped backup `vault.enc.v1.<epoch>.bak`, provisioning a 256-bit `.vault.key` if absent, re-encrypting into `harness-vault-v2.0.0`, verifying 100% read-back parity, and atomically promoting onto `vault.enc`.
3. **Fail-Closed Vault & Config SSOT Unification**: Replaced `decode_hex_fixed_8` internal calls with `decode_hex_fixed_8_checked`, removed unused `derive_vault_master_key` wrapper (0 production call-sites), surfaced `read_vault_secret` errors as `[VAULT_READ_ERROR]` in `resolve_owner_public_key_and_pin`, made `save_vault_store` temp files PID/nanos/counter-unique with fail-visible cleanup, unified `resolve_vault_root_dir`/`resolve_observability_port`/`detect_project_slug` in `config.rs`, restricted `default_worktree_cards()` to `project_id == "nautilus-rust-v2"`, eliminated hardcoded `D:/harness-flow` & `8089` literals in `universal_gates.rs`/`learning_release.rs`/`runtime_gates.rs`, and prevented Gate 3 Check 3b false-positives on 0-diff newly branched worktrees.

## [DEFECTS_AND_BUGS_FIXED]
- **Defect 1 (Clippy `let_underscore_must_use` in `vault_crypto.rs`)**: `cargo clippy --all-targets -- -D warnings` flagged 4 `let _ = fs::remove_file(...)` temp/staging cleanup statements. Replaced with explicit `if let Err(rm_err) = fs::remove_file(...)` logging so cleanup failures are surfaced rather than swallowed.
- **Defect 2 (Gate 3 Check 3b false-positive on 0-diff newly branched worktree)**: Discovered during `NRH-1.5.7` release build that a newly branched 0-commit worktree sitting on a merge commit triggered `UNSEALED_WT_MERGED`. Fixed in `learning_release.rs` by checking whether `changed_files_between(sealed_head_sha, br_sha)` contains any non-metadata diff before failing Gate 3 Check 3b.
- **Defect 3 (`UNWIRED_DEAD_ARTIFACT` on `derive_vault_master_key` & DO-178C trace section headings)**: Layer 3 quality audit caught unused public wrapper `derive_vault_master_key` (0 call-sites after migrating internal callers to `derive_vault_master_key_v1`) and missing canonical trace section headings. Removed unused wrapper and restored canonical `## [DECISIONS]`, `## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]`, and `## [FRICTION_TAGS]` sections.
- **Defect 4 (Cross-platform Linux `file_name()` on Windows backslash path in `detect_project_slug`)**: GitHub Actions `ubuntu-latest` CI Run `49324393772` failed on `test_wt49_config_project_slug_vault_root_and_observability_port` because `Path::file_name()` does not split `\` on POSIX. Fixed `detect_project_slug` in `config.rs` to normalize `\` -> `/` and split on `/` before slugifying.

## [VERIFICATION_EVIDENCE]
- `cargo fmt --all -- --check`: PASS (exit 0)
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS (0 warnings)
- `cargo test --workspace`: **95/95 PASS** (82 lib + 1 bin + 12 E2E; includes `test_wt49_hmac_hkdf_and_v2_encrypt_then_mac_fail_closed`, `test_wt49_atomic_vault_migrate_v1_to_v2_and_idempotency`, `test_wt49_config_project_slug_vault_root_and_observability_port`, and invariant `test_owner_vault_chacha20_pin_extraction` + `test_vault_encrypt_decrypt_roundtrip`)
- `D:\harness-flow\harness-rust.cmd --sync --verify`: PASS (0 broken links, 8-tag `@doct` parity)
- `D:\harness-flow\harness-rust.cmd --dbtest-verify WT-49`: PASS on live PostgreSQL `:5442`
- Independent C3 Arbiter (`Model: pro`): Attested in `docs/reports/reviewer_attestation_wt49.json`

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Cognitive Score `C_h`**: `0.0500` (`GREEN: CLEAN_FOCUS`, `S_loop = 0.00`, `S_err = 0.00`, `S_churn = 0.25`, `S_stag = 0.00`)
- **Efficiency**: Batched 5 Config/SSOT edits in parallel, verified live `D:\vault\vault.enc` compatibility before modifying crypto paths, zero unapproved dependencies added (`Cargo.toml` unchanged).

## [FRICTION_TAGS]
- `GATE3_CHECK3B_ZERO_DIFF_BRANCH`
- `CLIPPY_LET_UNDERSCORE_CLEANUP`
- `UNWIRED_DEAD_WRAPPER_REMOVED`

## [LESSON_CANDIDATES]
- **Rule (`HL-049`) [HARNESS_OS]**: When migrating a live encrypted vault from legacy v1 key derivation to v2 HKDF-SHA256 + HMAC-SHA256, ALWAYS decrypt all legacy entries into memory and write an immutable `.bak` backup BEFORE provisioning a new `.vault.key` file, because v1 derivation also mixes `.vault.key` if present on disk.

## [HARNESS_ESCALATION]
- NONE (package `NRH-1.5.8` after WT-49 & WT-50 per Owner release cadence)

## [ACCOUNTABILITY_FOOTER]
- **SKIPPED**: Live execution of `--vault-migrate-v2` against production `D:\vault\vault.enc` was intentionally skipped during `WT-49` implementation until `WT-49` is sealed, merged, packaged into an active `NRH-*` release binary, and explicitly invoked by Owner.
- **UNCHECKED**: `.agents/hooks/post_tool_lint.ps1` self-scanner exemption was intentionally deferred out of `WT-49` into `WT-50` to keep `WT-49` strictly within `task_contract.json.allowed_paths` (`crates/**`, `docs/**`).
- **RISKS**: Legacy v1 read-only compatibility remains enabled for unmigrated `harness-vault-v1.0.0` stores until Owner runs `--vault-migrate-v2`; once migrated to `harness-vault-v2.0.0`, all entries enforce HKDF-SHA256 + constant-time HMAC-SHA256 with zero username/profile fallback.
