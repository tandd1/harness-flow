# TRACE_WT59 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **Toolchain & Supply-Chain SSOT (`R1`)**: Created root `rust-toolchain.toml` (`1.88.0`, `rustfmt`, `clippy`, `minimal`), `.config/nextest.toml` (`[profile.default]` & `[profile.ci]`), `deny.toml` (`cargo-deny` v2 policy covering all `53` workspace/lock packages with `private = { ignore = true }`), added `publish = false` to `crates/nautilus-rust-harness/Cargo.toml`, added `".config"` to `doct_scanner.rs::ALLOWED_ROOT_DIRS` (`18` entries), and upgraded `.github/workflows/harness_flow_ci.yml` to `taiki-e/install-action@v2` (`tool: cargo-nextest@0.9.150`), `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, and `EmbarkStudios/cargo-deny-action@v2`.
- **C3 Required-Paths Manifest (`R2`)**: Updated `c3_evaluator.rs::build_clean_c3_context_bundle()` to inline `task_contract.json` into `already_inlined_rel` ONLY when `!contract_truncated`, emit a non-evictable `=== REQUIRED_PATHS_CHECKED (<N>) ===` section immediately after `ADVERSARIAL_PROMPT` (tagging `[INLINED_ABOVE]` vs `[IN_GIT_DIFF]`), and scope the trailing omission note strictly to `DOCS_PATHS_OMITTED_FROM_DIFF`; aligned `templates/c3_adversarial_prompt.md:84`.
- **Release Gate 3 Metadata Allowlist (`R3`)**: Added ONLY `"docs/reports/defect_and_bug_registry.json"` to `learning_release.rs::is_release_metadata_only_path()` while keeping `"task_contract.json"` and all code/SQL/config/CI/unlisted JSON strictly blocked (`L5_FAIL_CLOSED`).
- **Fast Cached Mutation Gate (`R4`, `RC-0A`)**: Implemented deterministic SHA-256 digest cache (`MutationGateCacheReceipt`, `compute_mutation_cache_key_sha256`, `try_load_verified_mutation_cache`) under `<git-dir>/harness_state/mutation_cache_<wt_slug>.json`, bounded parallel workers (`resolve_mutants_jobs`, `1..=8`, `[MUTATION_INVALID_JOBS]`), mathematically monotonic 4-segment leaf-module filter (`derive_scoped_nextest_filter` + non-empty `stdout` preflight + single automatic full `-- --lib` fallback on scoped failure), in-place `RC-0A` 5-arg upgrade of `build_cargo_mutants_invocation`, and `.env_remove("NEXTEST_PROFILE")` isolation for child `cargo mutants` / `cargo nextest` processes.

## [DEFECTS_AND_BUGS_FIXED]
- **Defect 1 (Outer `NEXTEST_PROFILE=ci` Leakage into Nested `cargo-mutants` Repos)**: Running `cargo nextest run --test lifecycle_e2e_test --profile ci` propagated `NEXTEST_PROFILE=ci` into child `cargo mutants` -> inner `cargo nextest` inside temporary fixture repositories lacking `.config/nextest.toml`, causing `[MUTATION_BASELINE_FAILED]`. Fixed at root cause in `mutation_freeze_gate.rs` (`execute_cargo_mutants_once` and `verify_scoped_filter_covers_all_modules`) via `.env_remove("NEXTEST_PROFILE")`. Verified `15/15` E2E tests pass under `--profile ci`.
- **Defect 2 (Windows `.cmd` Argument Quoting in E2E Mock Test)**: Adjusted `test_wt59_run_diff_mutation_gate_cache_hit_and_scoped_fallback_e2e` to match `-E` and `test(alpha::)` cleanly under Windows `.cmd` argument quoting (`-E "test(alpha::)"`).
- **Defect 3 (`cargo-deny` Job 2 Supply-Chain Advisories Caught in `Cargo.lock`)**: First live CI run of `EmbarkStudios/cargo-deny-action@v2` flagged 3 patchable CVEs in `serde_json 1.0.154` (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`) and 1 nightly-only AVX-512 advisory in `curve25519-dalek 4.1.3` (`RUSTSEC-2026-0620`, constrained to `^4` by `ed25519-dalek 2.2.0`). Per Owner-approved Phương án A: refreshed `task_contract.json` via `--prepare-wt WT-59 --force-contract`, patch-updated `serde_json 1.0.154 -> 1.0.157` (0 new crates), documented `RUSTSEC-2026-0620` ignore (stable 1.88.0 pinned via `rust-toolchain.toml`), and trimmed 4 unused license allowances for 0-warning `cargo-deny` pass.
- **Defect 4 (Mutation Boundary Kill for `c3_evaluator.rs:1273` `6 * 1024`)**: Expanded the small `task_contract.json` fixture in `test_wt59_required_paths_checked_manifest_and_contract_inlining` to `> 1,500` bytes (above `6 + 1024 = 1030`, below `6 * 1024 = 6144`) and added exact threshold/order-independence assertions in `mutation_freeze_gate.rs`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Governed file count: `8` (`.rs`/`.toml`) + `1` CI `.yml` + `1` prompt `.md` (`<= 10` advisory cap, `0` waivers, `0` new deps, `0` SQL DDL).
- `lifecycle.rs` (`2,499/2,500`) and `universal_gates.rs` (`2,494/2,500`) untouched.
- Local verification: `cargo fmt --all -- --check` PASS, `cargo clippy --workspace --all-targets -- -D warnings` PASS (0 warnings), `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace` PASS (0 warnings), `cargo nextest run --workspace --lib --bins --profile ci` **113/113 PASS**, `cargo nextest run --test lifecycle_e2e_test --profile ci` **15/15 PASS**.

## [FRICTION_TAGS]
- `FRICTION_ENV_PROPAGATION`: Outer `cargo nextest --profile ci` leaked `NEXTEST_PROFILE=ci` into nested `cargo-mutants` child process (`RESOLVED` via `.env_remove("NEXTEST_PROFILE")`).

## [LESSON_CANDIDATES]
- **Rule (`HL-055`) [HARNESS_OS]**: Always strip `NEXTEST_PROFILE` (`.env_remove("NEXTEST_PROFILE")`) before spawning nested `cargo nextest` or `cargo mutants` commands against external/temporary repositories that may not define the caller's custom nextest profile (e.g. `ci`).
- **Rule (`HL-056`) [HARNESS_OS]**: Never include inlined required files (`task_contract.json`, `<4 KB` SSOT configs) inside an `OMITTED_FROM_DIFF` note in C3 bundles; emit a non-evictable `=== REQUIRED_PATHS_CHECKED (<N>) ===` manifest before `GIT_DIFF` tagging `[INLINED_ABOVE]` vs `[IN_GIT_DIFF]`.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-59 (`feat/wt59-nautilus-engineering-and-fast-gates`)
- Lifecycle: IMPLEMENTED_LOCAL_VERIFIED (awaiting G-5 audit-quality, C3 Arbiter, Remote CI, and Owner Seal)
