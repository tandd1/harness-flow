# PLAN_WT60B — 3-Surface Error Sanitizer, Fast Fail-Closed Mutation Engine & Complete `.agents/` SSOT Hygiene

- **Spec**: [`SPEC_WT60B`](../specs/SPEC_WT60B_SKILL_SSOT_HYGIENE_AND_ERROR_SANITIZER.md)
- **Risk Lane**: `high_risk` (touches `main.rs`, `c3_evaluator.rs`, `pg_store.rs`, `error_sanitizer.rs`, `mutation_freeze_gate.rs`, `post_tool_lint.ps1`)
- **Governed Files**: `8` `.rs` + `3` `.json` + `2` `.toml` = **`13 <= 15` hard cap** (`ATOMIC_SCOPE_ADVISORY` non-blocking, **0 blocking violations, 0 mega-WT waivers**) | **New Deps**: `0` | **SQL DDL**: `0` (`--no-db-test`) | **`lifecycle.rs` & `universal_gates.rs`**: untouched.
- **Prerequisite**: `WT-59` & `WT-60A` (Stage 2a `learning_loop_engine.rs`) merged & sealed on `main`.

---

## Impact Analysis

- **Blast Radius**: Bounded strictly to `crates/nautilus-rust-harness` (`8` `.rs` files: new `error_sanitizer.rs`, `lib.rs`, `main.rs`, `c3_evaluator.rs`, `pg_store.rs`, `semantic_gates.rs`, `mutation_freeze_gate.rs`, new integration test `tests/skill_ssot_hygiene_test.rs`), mutation/nextest profiles (`.config/nextest.toml`, `.cargo/mutants.toml`), hook/skill SSOT (`.agents/`), and `docs/`. Zero edits to `lifecycle.rs`, `universal_gates.rs`, `sql/`, or `Cargo.lock`.
- **Rollback Plan**: Atomic branch rollback via `git revert <merge_sha>` (no SQL DDL, no binary/ABI change, no new Cargo deps); `MUTATION_CACHE_SCHEMA_VERSION` bump `"1.0.0" -> "1.1.0"` self-invalidates caches safely in both directions.
- **Line Budget (T7 <= 2,500 prod lines/file)**: `error_sanitizer.rs` (~160 prod), `main.rs` (~195 / `<= 400`), `c3_evaluator.rs` (~2,040), `pg_store.rs` (~2,290), `semantic_gates.rs` (~1,795), `mutation_freeze_gate.rs` (~1,790); total governed files `13 <= 15` hard cap (`0` waivers).

---

## 1. 5-Layer ICD Impact Analysis & Exact CodeGraph/Graphify Mapping

| Layer | Files / Symbols | Root-Cause Implementation & Lossless SSOT Proof |
| :---: | :--- | :--- |
| **L1 (AST & Code / Skills)** | `error_sanitizer.rs` (NEW, `TIER_3`), `lib.rs`, `main.rs`, `c3_evaluator.rs`, `pg_store.rs`, `semantic_gates.rs`, `mutation_freeze_gate.rs`, `18` `.agents/` files, `2` `docs/architecture/` guides | Pure-`std` `try_sanitize_agent_error` + `sanitize_agent_error` wired into ALL 3 real leak surfaces (`main.rs:66-103`, `c3_evaluator.rs:467-483,1881-1956`, `pg_store.rs:73-115,123-210,213-295,411-435`); register in `semantic_gates.rs::core_harness_files` (`L52-68`). In `mutation_freeze_gate.rs` (Graphify degree 19 on `run_diff_mutation_gate_using_programs`; CodeGraph 3 callers on `build_cargo_mutants_invocation`), update canonical signature (`RC-0A`), add `discover_mutant_files_from_list_json` (`cargo mutants --in-diff <patch> --list --json`) so 1-line `main.rs` imports do not break leaf-module filtering, and add `resolve_nextest_test_threads`. Purge all `18` drifted `.agents/` files + `2` architecture guides (strictly referencing live post-`WT-60A` CLI flags; marking Stage 2b flags `Planned (WT-60A2)`), keeping every `SKILL.md <= 150` lines. |
| **L2 (Hooks, Profiles & Env)** | `.agents/hooks/post_tool_lint.ps1`, `.config/nextest.toml`, `.cargo/mutants.toml` | Add `Sanitize-HookMessage` on BOTH `-AntigravityJson` (`overwriteResult <= 1,000` chars) AND CLI `Write-Warning`, removing legacy `arch_doc_sync.rs` check (`L237`). Upgrade `.config/nextest.toml` with `[profile.default] fail-fast = true`, `[profile.mutants]` (`fail-fast = true`, `slow-timeout = 45s`), and `[test-groups] subprocess-tests = { max-threads = 2 }` (`nautilus_trader` discipline). Add `.cargo/mutants.toml` (`cap_lints = true`, `timeout_multiplier = 3.0`, `minimum_test_timeout = 60`, Google Arid-Node `exclude_re` restricted to pure display/banner helpers — zero safety guards excluded). Both `.config/nextest.toml` and `.cargo/*` are automatically SHA-256 hashed by `compute_mutation_cache_key_sha256` (`L845, L863-866`). |
| **L3 (DB Schema)** | None | Zero `sql/` DDL or query semantic changes (`pg_store.rs` wraps error strings only -> `--prepare-wt WT-60B --risk-lane high_risk --no-db-test`). |
| **L4 (Wire & Contract Envelopes)** | `tests/skill_ssot_hygiene_test.rs`, `MutationGateCacheReceipt` (`1.1.0`), `outcomes.json`, `--list --json`, `.agents/catalog.json`, `.agents/governance_command_policy.yaml`, `2` `plugin.json` | Bump `MUTATION_CACHE_SCHEMA_VERSION` from `"1.0.0"` to `"1.1.0"` and hash `MAX_MUTATION_TIMEOUT_RATIO` in `compute_mutation_cache_key_sha256` so legacy false-green caches never replay. Lock `skill_ssot_hygiene_test.rs` to verify: `0` legacy drifts/`5432`/`5433` across `.agents/`, `100%` valid relative links, `SKILL.md <= 150` lines, `3` archive Context Hygiene guards, CI `cargo-nextest@0.9.150` == `NAUTILUS_PINNED_NEXTEST_VERSION`, and `.config/nextest.toml` / `.cargo/mutants.toml` integrity. |
| **L5 (`L5_FAIL_CLOSED`)** | `error_sanitizer.rs`, `mutation_freeze_gate.rs`, `post_tool_lint.ps1`, `skill_ssot_hygiene_test.rs` | `try_sanitize_agent_error(_, 0) -> Err`; UTF-8 safe truncation; PKCS#8 PEM + Telegram + DSN + HTML redaction unconditionally applied; `MUTATION_TIMEOUT_SATURATION` blocks whenever `timeout >= 3` and (`timeout / total_viable > 0.20` or `caught == 0`) and clears cache; anchored leading-line version check rejects `cargo-nextest < 0.9.150` (`MUTATION_TOOL_VERSION_DRIFT`); synthetic secret fixtures built dynamically (`concat!`/runtime assembly) to pass `ZERO_EXCLUSION_CREDENTIAL_SCAN` & `Test-ZeroSecrets`. |

---

## 2. Detailed Checklist (Root-Cause Code + Lossless Evidence + SSOT)

- [ ] **CHK-01 (`R1.1` Pure-`std` `TIER_3` Error Sanitizer)**:
  1. Create `crates/nautilus-rust-harness/src/error_sanitizer.rs` (`8` `@tag:` headers, `///` docs, `>= 45` exec lines, `DEFAULT_AGENT_ERROR_MAX_CHARS = 800`, `try_sanitize_agent_error -> Result`, `sanitize_agent_error`, full secret + PKCS#8 PEM + Telegram + HTML + UTF-8 safe cap).
  2. Export `pub mod error_sanitizer;` in `src/lib.rs` and register in `semantic_gates.rs::core_harness_files` (`L52-68`).
  3. Add dynamically constructed unit tests proving `AC-WT60B-01` (zero literal secret strings in source).
- [ ] **CHK-02 (`R1.2` Real 3-Surface Production Wiring)**:
  1. Wire `error_sanitizer` into `main.rs:66-103` (`run_cli` error formatting + 3 non-fatal `{err}` warnings; preserve `learning_loop_engine::evaluate_and_save_learning_scorecards` import from `WT-60A`).
  2. Wire `error_sanitizer` into `c3_evaluator.rs:467-483, 1881-1956` (external CLI `diag`, `parse_err`, `spawn_err`, `fallback_reasons`, `run_git_text` stderr).
  3. Wire `error_sanitizer` into `pg_store.rs:73-115, 123-210, 213-295, 411-435` (`docker_err`, `psql_err`, rollback/upsert stderr).
- [ ] **CHK-03 (`R1.3` Dual-Mode Hook Output Sanitizer)**:
  1. Add `Sanitize-HookMessage` in `.agents/hooks/post_tool_lint.ps1` covering BOTH `-AntigravityJson` (`overwriteResult <= 1,000` chars) AND CLI `Write-Warning`, and remove legacy `arch_doc_sync.rs` check (`L237`).
  2. Run PowerShell verification test with dynamically assembled synthetic DSN/API/PEM/Telegram secrets + 3,000-char payload (`AC-WT60B-02`).
- [ ] **CHK-04 (`R5` Fast Fail-Closed Mutation Engine, `.config/nextest.toml` & `.cargo/mutants.toml`)**:
  1. Update `.config/nextest.toml`: `[profile.default] fail-fast = true`, new `[profile.mutants]` (`fail-fast = true`, `slow-timeout = 45s`, `retries = 0`), and `[test-groups] subprocess-tests = { max-threads = 2 }`.
  2. Create `.cargo/mutants.toml`: `cap_lints = true`, `timeout_multiplier = 3.0`, `minimum_test_timeout = 60`, and Google Arid-Node `exclude_re` strictly limited to pure display/banner helpers (zero safety-guard exclusions).
  3. Update `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs` (preserving T7 `<= 2,500` prod lines & zero weakening of existing assertions):
     - Update canonical `build_cargo_mutants_invocation` (`RC-0A`) to emit `--timeout-multiplier 3.0 --minimum-test-timeout 60` and `-- --lib --fail-fast --test-threads <N>` (+ `--profile mutants` when `.config/nextest.toml` defines `[profile.mutants]`), updating in-file test call-sites cleanly.
     - Add `resolve_nextest_test_threads` (`(cpu / jobs).clamp(1, 4)`, fail-closed `[MUTATION_INVALID_TEST_THREADS]`).
     - Add `discover_mutant_files_from_list_json` (`cargo mutants --in-diff <patch> --list --json`, fail-closed fallback to `touched_rs`) before `derive_scoped_nextest_filter`, and keep `scoped_needs_full_fallback` intact.
     - Add `MAX_MUTATION_TIMEOUT_RATIO = 0.20`, `MIN_TIMEOUT_SATURATION_SAMPLES = 3`, `is_timeout_saturated`, `MutationOutcomeEvaluation::timeout_saturated`, and `MUTATION_TIMEOUT_SATURATION` blocking gate + cache invalidation; bump `MUTATION_CACHE_SCHEMA_VERSION = "1.1.0"` and hash `MAX_MUTATION_TIMEOUT_RATIO` in `compute_mutation_cache_key_sha256`.
     - Upgrade `check_mutation_tools_available` with anchored leading-line semver parser enforcing `>= NAUTILUS_PINNED_NEXTEST_VERSION` (`0.9.150`, fail-closed `MUTATION_TOOL_VERSION_DRIFT`).
  4. Add RED -> GREEN unit & E2E tests in `mutation_freeze_gate.rs` proving `AC-WT60B-04` (including updating `fake_cargo.cmd` in `test_wt59_run_diff_mutation_gate_cache_hit_and_scoped_fallback_e2e` to handle `--list --json` + verifying all pre-existing assertions remain intact).
- [ ] **CHK-05 (`R2` + `R3` + `R6` Complete 18-File `.agents/` + 2-Guide Lossless Drift Purge & Context Hygiene)**:
  1. Update all 7 `.agents/` skills & plugins README (incl. Projection Rule in `platform-test-audit/SKILL.md`, strictly live post-`WT-60A` flags in `learning-hsm8-bridge/SKILL.md` with Stage 2b marked `Planned (WT-60A2)`) + add Context Hygiene notices (`StartLine`/`EndLine <= 150`) for all 3 `> 20 KB` archives.
  2. Update all 4 machine manifests (`.agents/catalog.json`, `.agents/governance_command_policy.yaml`, `platform-engineering-pack/plugin.json`, `quant-research-pack/plugin.json`).
  3. Update all 7 active non-archive `references/*.md` files (fixing wrong DB ports `5432/5433 -> 5442/5443`, fixing 2 broken relative links in `architecture_and_refactoring.md:11-12`, and replacing legacy Python/`harness.cmd`/`qmd.cmd` references while keeping C3 bundle `<= 120 KB`).
  4. Update `docs/architecture/01_CROSS_PROJECT_ONBOARDING_AND_SYNC_GUIDE.md` & `02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md` (including concise `nautilus_engineering` adoption & reject boundary per `R6`).
  5. Record full Before -> After **Lossless Invariant Mapping Table** + `nautilus_engineering` Adoption Boundary (`WT-60B` vs deferred `WT-61` vs rejected) in 6-block `docs/traces/TRACE_WT60B.md`.
- [ ] **CHK-06 (`R4` Complete `.agents/` + Tool-Pin Automated Hygiene Suite)**:
  1. Create `crates/nautilus-rust-harness/tests/skill_ssot_hygiene_test.rs` enforcing zero legacy drift & zero `5432/5433` across `.agents/`, 100% invariant preservation, 100% valid relative links, all `SKILL.md <= 150` lines, 3 archive Context Hygiene guards, CI `cargo-nextest` pin == `NAUTILUS_PINNED_NEXTEST_VERSION`, and `.config/nextest.toml` / `.cargo/mutants.toml` validity (`AC-WT60B-03`).
- [ ] **CHK-07 (Full Governance Verification & Seal)**:
  1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, `cargo nextest run --workspace --profile ci`, `--sync --verify`, `--audit-rules-entropy`, Graphify + CodeGraph update, `--preflight-wt WT-60B`, `--audit-quality WT-60B` (`cargo-mutants >= 85%`, `0` safety missed, `0` timeout saturation — verifying the newly accelerated engine end-to-end!), `--run-c3-review WT-60B` (`APPROVED`, `0%` truncation), Remote CI GREEN, and `--close-prepare WT-60B` (`ACCEPTED`, `🛑 [AWAITING_OWNER_APPROVAL]`) (`AC-WT60B-05`).

---

## 3. Execution Checkpoints

- [ ] **CP-1**: After `WT-60A` seals & merges to `main`, run `--prepare-wt WT-60B --risk-lane high_risk --no-db-test` -> move `SPEC_WT60B`/`PLAN_WT60B` into worktree & clean `main` -> `--preflight-wt WT-60B` (`PASS`).
- [ ] **CP-2**: Execute `CHK-01`..`CHK-06` inside `.worktrees/wt60b-*/` strictly within `allowed_paths`, plus 6-block `TRACE_WT60B.md`.
- [ ] **CP-3**: Execute `CHK-07` local + Remote CI + C3 `APPROVED` -> Owner `\vault\sign WT-60B` -> `--complete-seal WT-60B` -> merge `--no-ff` -> `--reconcile-main` -> push `origin/main` -> Owner-approved release build (`NRH-1.5.14` / `NRH-2.0.0`) so all subsequent WTs (`WT-60A2`, `WT-61`, `WT-69..WT-72`) run on the fast, fail-closed mutation engine.
