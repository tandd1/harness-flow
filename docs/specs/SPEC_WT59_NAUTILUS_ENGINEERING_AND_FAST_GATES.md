---
wt_id: WT-59
risk_lane: high_risk
target_files:
  - Cargo.lock
  - rust-toolchain.toml
  - .config/nextest.toml
  - deny.toml
  - crates/nautilus-rust-harness/Cargo.toml
  - .github/workflows/harness_flow_ci.yml
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/templates/c3_adversarial_prompt.md
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/specs/SPEC_WT59_NAUTILUS_ENGINEERING_AND_FAST_GATES.md
  - docs/plans/PLAN_WT59_NAUTILUS_ENGINEERING_AND_FAST_GATES.md
  - docs/traces/TRACE_WT59.md
---

# SPEC_WT59 — `nautilus_engineering` Pure-Rust Standards, C3 Diff-Coverage Manifest, Release Gate 3 Parity & Fast Cached Mutation Gate

- **Plan**: [`PLAN_WT59`](../plans/PLAN_WT59_NAUTILUS_ENGINEERING_AND_FAST_GATES.md)
- **Roadmap (Phương án 1)**: `WT-58B` (`main`, sealed) -> **`WT-59` (Platform Hardening, `nautilus_engineering` & Fast Gates)** -> `WT-60` (Closed-Loop Factory Learning & Pruning Engine `learning_loop_engine.rs`) -> `WT-60B` (Error Sanitizer & Skill SSOT Hygiene) -> `NRH-2.0.0` (Owner-approved release) -> `D:\nautilus-rust-v2` (`WT-69 -> WT-70 -> WT-71 -> WT-72` Quant-Next).
- **Budget & Constraints**:
  - `8` governed code/config files (`.rs`/`.toml`: `rust-toolchain.toml`, `.config/nextest.toml`, `deny.toml`, `crates/nautilus-rust-harness/Cargo.toml`, `doct_scanner.rs`, `c3_evaluator.rs`, `learning_release.rs`, `mutation_freeze_gate.rs`) + `1` CI workflow (`.github/workflows/harness_flow_ci.yml`) + `1` prompt template (`c3_adversarial_prompt.md`): strictly `<= 10` advisory cap (`<= 15` hard cap), **0 waivers**.
  - **Zero edits** to `lifecycle.rs` (`2499/2500` T7 prod lines) and `universal_gates.rs` (`2494/2500` T7 prod lines).
  - **Zero new Cargo dependencies** (Owner-approved Phương án A patch-level `Cargo.lock` security update `serde_json 1.0.154 -> >=1.0.157` resolving `RUSTSEC-2026-0649/0650/0659`; 0 new crates added).
  - **Zero SQL DDL changes** (`sql/` untouched).
  - **RC-0A Single Canonical Signature Disclosure (Owner Review Required)**: `mutation_freeze_gate::build_cargo_mutants_invocation` is upgraded in-place from 3 args to 5 args (`patch_path, out_dir, has_nextest_profile, jobs, scoped_filter`) and its single existing test call-site (`test_wt58_build_cargo_mutants_invocation_lib_and_isolated_target`) is updated to pass `(..., 1, None)` while keeping 100% of existing assertions intact.

---

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`)

### R1 — Four Pure-Rust `nautechsystems/nautilus_engineering` Standards & CI Parity (`L1`, `L2`, `L5`)

1. **R1.1 (`rust-toolchain.toml`)**:
   - Create root `rust-toolchain.toml` pinning:
     - `channel = "1.88.0"` (exact 1:1 parity with `Cargo.toml` `[workspace.package].rust-version = "1.88.0"` and CI `dtolnay/rust-toolchain@master`),
     - `components = ["rustfmt", "clippy"]`,
     - `profile = "minimal"`.
2. **R1.2 (`.config/nextest.toml` + Living Doct `ALLOWED_ROOT_DIRS`)**:
   - Create `.config/nextest.toml` configuring deterministic `[profile.default]` and `[profile.ci]` (`retries = 0`, `fail-fast = false`, `test-threads = 4`, `slow-timeout = { period = "30s", terminate-after = 2 }`, `status-level = "pass"` / `"retry"`).
   - Update `crates/nautilus-rust-harness/src/doct_scanner.rs::ALLOWED_ROOT_DIRS` (`[&str; 17]` -> `[&str; 18]`) to include `".config"` so downstream trading repositories (`D:\nautilus-rust-v2`) adopting `.config/nextest.toml` pass Living Doct (`--verify`) without `[FORBIDDEN_ROOT_DIRECTORY]`.
   - Keep `doct_scanner.rs` production lines `<= 2,450 / 2,500`.
3. **R1.3 (`deny.toml` + Private Crate Flag)**:
   - Create root `deny.toml` (`cargo-deny` v2 schema) enforcing:
     - `[advisories]`: `yanked = "warn"`, `ignore` limited strictly to `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3` AVX-512 bug only affects nightly `rustc`; `harness-flow` pins stable `1.88.0` via `rust-toolchain.toml` and `ed25519-dalek 2.2.0` constrains `^4`); patch-update `serde_json` to `>= 1.0.157` in `Cargo.lock` to resolve `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, and `RUSTSEC-2026-0659` at root cause.
     - `[licenses]`: `private = { ignore = true }` and an exact zero-warning SPDX allowlist audited directly against all `53` workspace/lock packages (`52` external crates + `1` internal `Proprietary` crate): `["MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-3-Clause", "Unicode-3.0", "Unlicense"]`.
     - `[bans]`: `multiple-versions = "warn"`, `wildcards = "deny"`, `highlight = "all"`.
     - `[sources]`: `unknown-registry = "deny"`, `unknown-git = "deny"`, `allow-registry = ["https://github.com/rust-lang/crates.io-index"]`.
   - Add `publish = false` to `crates/nautilus-rust-harness/Cargo.toml` `[package]` so `cargo-deny` v2 recognizes the internal `license = "Proprietary"` crate as private without weakening external license checks.
4. **R1.4 (`.github/workflows/harness_flow_ci.yml` Full Upgrade)**:
   - **Job 1 (`rust-harness-build-clippy-test`)**:
     - Install pinned `cargo-nextest@0.9.150` via `taiki-e/install-action@v2` with `tool: cargo-nextest@0.9.150` (exact 1:1 parity with `mutation_freeze_gate::NAUTILUS_PINNED_NEXTEST_VERSION`; never use unpinned `@nextest`).
     - Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, and `cargo nextest run --workspace --lib --bins --profile ci`.
   - **Job 2 (`lint-and-aerospace-governance`)**:
     - Add `EmbarkStudios/cargo-deny-action@v2` (`command: check`) verifying `deny.toml` against `Cargo.lock`, alongside existing `--verify` and `--audit-rules-entropy`.
   - **Job 3 (`unit-test-canary`)**:
     - Install pinned `cargo-nextest@0.9.150` via `taiki-e/install-action@v2` (`tool: cargo-nextest@0.9.150`) and run `cargo nextest run --test lifecycle_e2e_test --profile ci`.

### R2 — `c3_evaluator.rs` Required-Paths Manifest & Inlined-SSOT Parity Fix (`L1`, `L4`, `L5`)

1. **Root Cause Fixed**: Previously, `build_clean_c3_context_bundle()` inlined `task_contract.json` (and untruncated `<4 KB` `SSOT_CONTEXT` files) into `fixed_sections`, excluded them from `GIT_DIFF`, and listed them under `--- INLINED_OR_DOCS_PATHS_OMITTED_FROM_DIFF ---`. External C3 reviewers (`codex`) then omitted `task_contract.json` from `paths_checked`, triggering false-positive `[C3_INCOMPLETE_DIFF_COVERAGE]` in `validate_reviewer_attestation_receipt_v2` Step 4.
2. **R2.1 (Explicit Non-Evictable `REQUIRED_PATHS_CHECKED` Section & Safe `task_contract.json` Inlining)**:
   - In `build_clean_c3_context_bundle()` (`crates/nautilus-rust-harness/src/c3_evaluator.rs`), only insert `"task_contract.json"` into `already_inlined_rel` when `!contract_truncated` (matching `SSOT_CONTEXT` truncation hygiene at `L1313` so contracts `> 6 KB`—e.g. after `WT-60` JIT lesson injection—remain visible in `GIT_DIFF`).
   - Insert a mandatory `fixed_sections` entry titled `REQUIRED_PATHS_CHECKED (<N>)` (formatted by `c3_evaluator.rs:1346` as `=== REQUIRED_PATHS_CHECKED (<N>) ===`, placed immediately after `ADVERSARIAL_PROMPT` and BEFORE `GIT_DIFF` so it can never be evicted by large diffs).
   - Emit every path in `required_diff_paths` (one per line) tagged with `[INLINED_ABOVE]` if present in `already_inlined_rel` (such as untruncated `task_contract.json` or untruncated `<4 KB` `SSOT_CONTEXT` files), or `[IN_GIT_DIFF]` otherwise.
3. **R2.2 (Strict Separation of Omitted Docs Note)**:
   - Scope the trailing omission summary strictly to pure `docs/` paths (`--- DOCS_PATHS_OMITTED_FROM_DIFF (<K>): ... ---`). NEVER place `task_contract.json` or any path in `required_diff_paths` inside an `OMITTED_FROM_DIFF` note.
4. **R2.3 (Single-SSOT Prompt Template Parity)**:
   - Update `crates/nautilus-rust-harness/templates/c3_adversarial_prompt.md` (`L84`, embedded via `include_str!`) so it explicitly instructs the C3 Arbiter that `paths_checked` MUST include 100% of every file listed under `=== REQUIRED_PATHS_CHECKED (<N>) ===` (including `[INLINED_ABOVE]` files such as `task_contract.json` and SSOT configs) as well as all `.rs`, `.sql`, `.json`, `.toml`, `.ps1`, `.yml`, `.yaml` files outside `docs/`.
5. **R2.4 (Zero Weakened Verification)**:
   - `validate_reviewer_attestation_receipt_v2` Step 4 MUST remain 100% fail-closed (`[C3_INCOMPLETE_DIFF_COVERAGE]` whenever any required path is missing from `receipt.paths_checked`).

### R3 — `learning_release.rs` Pre-Release Gate 3 Metadata Allowlist Parity (`L4`, `L5`)

1. **R3.1**: Extend `learning_release::is_release_metadata_only_path()` (`crates/nautilus-rust-harness/src/learning_release.rs:966-986`) to allow **ONLY** `"docs/reports/defect_and_bug_registry.json"` (auto-generated defect registry receipt emitted by `git_worktree.rs` / `telemetry_soak_gate.rs`) alongside existing auto-synced ledger/report metadata paths.
2. **R3.2 (`L5_FAIL_CLOSED` — `task_contract.json` Strictly Excluded)**: `"task_contract.json"` (tracked on `main` and outside `compute_harness_source_fnv1a64`), plus every `.rs`, `.sql`, `.toml`, `.ps1`, `.yml`, `.yaml`, `configs/**`, `.agents/rules/**`, `.agents/hooks/**`, and any unlisted `.json` file MUST strictly return `false` so unsealed contract/waiver or production code edits can NEVER bypass Pre-Release Gate 3 (`UNSEALED_OR_UNSIGNED_RELEASE_CODE`).

### R4 — `mutation_freeze_gate.rs` Deterministic Digest Cache, Parallel Workers & Fail-Closed Scoped Nextest Filter (`L1`, `L2`, `L4`, `L5`)

1. **R4.1 (Deterministic SHA-256 Digest Cache — `0s` on Doc/Attestation Re-Runs)**:
   - Define `pub const MUTATION_CACHE_SCHEMA_VERSION: &str = "1.0.0";` and `#[derive(Debug, Clone, Serialize, Deserialize)] #[serde(deny_unknown_fields)] pub struct MutationGateCacheReceipt` storing: `schema_version`, `wt_id`, `cache_key_sha256`, `touched_rs`, `baseline_ok`, `passed`, `total_viable`, `caught`, `timeout`, `missed`, `unviable`, `kill_rate`, `required_threshold`, `safety_branch_missed`, `recorded_at`.
   - Implement `pub fn compute_mutation_cache_key_sha256(repo_root: &Path, touched_rs: &[String], diff_patch: &str) -> Result<String>` hashing in deterministic lexicographical order:
     1. `MUTATION_CACHE_SCHEMA_VERSION`, `CORE_CRATE_MUTATION_THRESHOLD`, `STANDARD_CRATE_MUTATION_THRESHOLD`,
     2. Sorted `touched_rs` paths and exact `diff_patch` bytes,
     3. Exact bytes of root `Cargo.toml`, `Cargo.lock` (if present), `rust-toolchain.toml` (if present), `.config/nextest.toml` (if present), and any regular files under `.cargo/` (if present),
     4. Exact bytes and relative paths of every regular file under `crates/` (skipping any `target/` directories).
   - Store cache receipts strictly inside Git's private metadata directory `<git-dir>/harness_state/mutation_cache_<wt_slug>.json` (resolved via `git rev-parse --git-dir`, zero tracked/untracked files inside worktree).
   - Implement `try_load_verified_mutation_cache(...) -> Option<MutationGateCacheReceipt>` enforcing ALL 6 fail-closed invariants before allowing a cache hit:
     1. `HARNESS_MUTATION_NO_CACHE` is NOT `"1"` / `"true"`,
     2. JSON parses strictly (`deny_unknown_fields`),
     3. `schema_version == MUTATION_CACHE_SCHEMA_VERSION`,
     4. `cache_key_sha256 == expected_key_sha256`,
     5. `baseline_ok == true && passed == true && safety_branch_missed.is_empty()`,
     6. `kill_rate.is_finite() && (total_viable == 0 || kill_rate >= required_threshold)`.
   - On cache hit, emit `AuditFinding` with `severity: FindingSeverity::Verified`, `rule_id: "DIFF_MUTATION_GATE_CACHED_PASS"` citing the short digest and exact `kill_rate`/`caught`/`timeout`/`missed`/`unviable` metrics.
   - Persist the cache receipt ONLY after a fresh `cargo-mutants` run passes (`!blocked && eval.safety_branch_missed.is_empty()`). Any failure branch (`MUTATION_OUTCOMES_MISSING`, `parse_and_evaluate_mutants_outcomes` `Err`, `blocked == true`, or non-empty `safety_branch_missed`) MUST NEVER write a passing cache entry and MUST invalidate/remove any stale cache receipt for that WT.
   - **Zero Dead-Artifact Parity**: Every newly added `pub` struct/fn in `mutation_freeze_gate.rs` MUST be wired into the production execution path (`run_diff_mutation_gate_using_programs`); internal-only helpers stay private (`fn`) so `audit_unwired_new_pub_symbols` (`[UNWIRED_DEAD_ARTIFACT]`) stays 100% GREEN.
2. **R4.2 (Bounded Parallel Workers `-j <jobs>`)**:
   - Implement `pub fn resolve_mutants_jobs(env_override: Option<&str>, cpu_count: usize) -> Result<usize>`:
     - When `env_override` is `Some(raw)` (non-empty): parse strictly as `usize` in `1..=8`; fail closed (`Err([MUTATION_INVALID_JOBS])`) on `0`, `> 8`, or non-numeric input.
     - When `None` / empty: default to `(cpu_count / 2).clamp(2, 4)` when `cpu_count >= 4`, else `1`.
   - Pass `--jobs <jobs>` to `cargo mutants`.
3. **R4.3 (Mathematically Monotonic Fail-Closed Scoped Nextest Filter + Zero-False-Negative Fallback)**:
   - Implement `pub fn derive_scoped_nextest_filter(touched_rs: &[String], full_suite_override: bool) -> Option<String>`:
     - Returns `None` (runs full `-- --lib`) if `full_suite_override == true` (controlled by `HARNESS_MUTATION_FULL_SUITE=1`), `touched_rs` is empty, or ANY touched path is NOT an exact 4-segment leaf module `crates/<pkg>/src/<stem>.rs` (so nested `src/sub/x.rs`, `src/bin/*.rs`, `tests/*.rs`, or crate roots/shared cores `lib.rs`, `main.rs`, `mod.rs`, `domain.rs`, `config.rs` always fall back to `None`).
     - Otherwise extracts each leaf module stem (`test(<stem>::)` — passed unquoted as a direct `Command::arg`, never wrapped in literal single quotes `'...'`) in sorted deduplicated order, joined by `" | "`.
   - Before invoking `cargo-mutants` with a scoped filter, run a fast preflight `cargo nextest list --workspace --lib -E <expr>` (per stem) and require BOTH `output.status.success()` AND at least one non-empty listed test line on `stdout` (`cargo nextest list` exits `0` with empty stdout on 0 matches!); if any touched leaf module lists `0` tests or listing fails, fall back automatically to `None` (full `-- --lib`).
   - **Closed-Loop Auto-Fallback (Zero False-Positive AND Zero False-Negative Rubric Taint)**:
     - Because $T_{\text{scoped}} \subseteq T_{\text{full}}$, a PASS under $T_{\text{scoped}}$ is mathematically strictly stronger than a PASS under $T_{\text{full}}$ ($\text{kill\_rate}(T_{\text{scoped}}) \le \text{kill\_rate}(T_{\text{full}})$) -> accept & cache immediately (`0` false-positive passes possible).
     - If a scoped run (`scoped_filter.is_some()`) FAILS (e.g., a cross-module `#[cfg(test)]` suite in another module kills the mutant), automatically re-run ONCE with `scoped_filter = None` (full `-- --lib`) BEFORE emitting a `Blocked` finding or recording `mutation_gate: false` in `gate_history_<wt>.jsonl` -> eliminates false-negative `-20` rubric penalties while preserving 100% fail-closed soundness.
4. **R4.4 (`RC-0A` Canonical Invocation Signature)**:
   - Update `pub fn build_cargo_mutants_invocation(patch_path: &Path, out_dir: &Path, has_nextest_profile: bool, jobs: usize, scoped_filter: Option<&str>) -> (Vec<String>, PathBuf)` directly:
     - Always emit `--jobs <jobs.clamp(1, 8)>` before `--`.
     - When `scoped_filter` is `None`: tail remains `["--", "--lib"]`.
     - When `scoped_filter` is `Some(expr)`: tail is `["--", "--lib", "-E", expr]`.
   - Preserve `IsolatedTargetCleanupGuard` RAII cleanup, `60s` timeout, `>= 85%` core / `>= 75%` standard thresholds, and `0` safety-branch misses invariant.

---

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]

1. **Data Origin**: Verified directly against live `Cargo.toml`, `Cargo.lock` (`53` packages = `52` external + `1` internal via `cargo metadata`), `.github/workflows/harness_flow_ci.yml`, `doct_scanner.rs:33-51, 655-668`, `c3_evaluator.rs:485-589, 754-787, 1219-1451`, `templates/c3_adversarial_prompt.md`, `learning_release.rs:966-986`, `mutation_freeze_gate.rs:638-915, 995-1200`, empirical `cargo-mutants 27.1.0 --test-tool nextest -- --lib -E test(...)` probe, and measured local `cargo nextest` timings (`43.652s` full `--lib` vs `0.072s` module-scoped) (`RESOLVED`).
2. **Bounds & Units**: Rust toolchain `1.88.0` (`profile = "minimal"` for fast CI in `harness-flow`; `nautilus-rust-v2` keeps its own `profile = "default"`); `cargo-nextest` `0.9.150`; `HARNESS_MUTANTS_JOBS` in `1..=8` (default `2..=4` on `>= 4` cores); mutation timeout `60s`; core kill rate `>= 0.85`; standard `>= 0.75`; safety misses `== 0`; C3 bundle `<= 120 KB`; T7 prod ceilings `<= 2,500` lines/file (`lifecycle.rs` & `universal_gates.rs` untouched) (`RESOLVED`).
3. **Failure Behavior (IF)**: Invalid `HARNESS_MUTANTS_JOBS` -> `Err([MUTATION_INVALID_JOBS])`; corrupt/mismatched/failed mutation cache -> cache miss + invalidate stale cache (fresh `cargo-mutants` run); leaf module with `0` listed tests (empty `stdout` from `cargo nextest list`) or nested path -> fallback to full `-- --lib`; scoped run failure -> auto-fallback once to full `-- --lib` before blocking/recording `gate_history`; missing `paths_checked` in C3 -> `[C3_INCOMPLETE_DIFF_COVERAGE]`; `task_contract.json` or any unlisted non-metadata file above sealed commit -> `[PRE_RELEASE_GATE_3_FAILED: UNSEALED_OR_UNSIGNED_RELEASE_CODE]`; rustdoc/deny/nextest violation in CI -> workflow FAIL (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (modifies CI workflow, `c3_evaluator.rs`, `learning_release.rs`, `mutation_freeze_gate.rs`, `doct_scanner.rs`); zero weakened security checks (`task_contract.json` stays strictly blocked in Gate 3); cache stored strictly in `<git-dir>/harness_state/` (not tracked in repo); `publish = false` applies only to internal `nautilus-rust-harness` crate (`RESOLVED`).
5. **Cross-Domain Parity**: `rust-toolchain.toml` (`1.88.0`) matches `Cargo.toml` & CI; `NAUTILUS_PINNED_NEXTEST_VERSION` (`0.9.150`) matches CI `taiki-e/install-action@v2` (`tool: cargo-nextest@0.9.150`); `doct_scanner.rs::ALLOWED_ROOT_DIRS` includes `".config"` matching `.config/nextest.toml` across both `harness-flow` and `nautilus-rust-v2` (unblocked once `NRH-2.0.0` is packaged); `WT-60` (`learning_loop_engine.rs`), `WT-60B` (`error_sanitizer.rs` + skill drift purge), and `WT-72` (`WT-Quant-Next`) remain cleanly decoupled (`RESOLVED`).

---

## 3. Acceptance Criteria (Evidence-Backed)

1. **AC-WT59-01 (`nautilus_engineering` SSOT & CI)**:
   - `rust-toolchain.toml`, `.config/nextest.toml`, `deny.toml`, and `crates/nautilus-rust-harness/Cargo.toml` (`publish = false`) exist and parse cleanly.
   - Local verification passes: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, `cargo nextest run --workspace --lib --bins --profile ci`, and `cargo nextest run --test lifecycle_e2e_test --profile ci`.
   - Unit test in `doct_scanner.rs` proves `ALLOWED_ROOT_DIRS.contains(&".config")`.
   - Remote GitHub Actions CI passes all 3 jobs including pinned `cargo-nextest@0.9.150` (`taiki-e/install-action@v2`), `RUSTDOCFLAGS="-D warnings" cargo doc`, and `EmbarkStudios/cargo-deny-action@v2` (`deny.toml` check GREEN).
2. **AC-WT59-02 (`c3_evaluator.rs` Required-Paths Manifest Parity)**:
   - Unit test proves `build_clean_c3_context_bundle()` emits `=== REQUIRED_PATHS_CHECKED (<N>) ===` listing 100% of `bundle.required_diff_paths` (including untruncated `task_contract.json` and `<4 KB` inlined SSOT files tagged `[INLINED_ABOVE]`, while `> 6 KB` truncated `task_contract.json` stays `[IN_GIT_DIFF]`), NEVER places `task_contract.json` or required files in `OMITTED_FROM_DIFF`, and `EMBEDDED_C3_ADVERSARIAL_PROMPT` explicitly references `REQUIRED_PATHS_CHECKED`.
   - Live `--run-c3-review WT-59` runs cleanly with `0%` truncation and `APPROVED` verdict.
3. **AC-WT59-03 (`learning_release.rs` Gate 3 Metadata Parity)**:
   - Unit tests prove `is_release_metadata_only_path("docs/reports/defect_and_bug_registry.json") == true`, while `"task_contract.json"`, `.rs`, `.sql`, `.toml`, `.ps1`, `.yml`, `configs/**`, and unlisted `.json` files strictly return `false`.
4. **AC-WT59-04 (`mutation_freeze_gate.rs` Cache, Parallel Jobs & Monotonic Scoped Filter)**:
   - Unit tests prove:
     - `compute_mutation_cache_key_sha256` is deterministic and changes on a 1-byte mutation to any file in `crates/`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.config/nextest.toml`, or `diff_patch`;
     - `try_load_verified_mutation_cache` hits on valid passing receipt, and FAILS CLOSED (`None`) on key mismatch, `passed=false`, `baseline_ok=false`, non-empty `safety_branch_missed`, `kill_rate < required_threshold`, `NaN` kill rate, corrupt JSON, unknown field, or `no_cache=true`;
     - `resolve_mutants_jobs` defaults safely (`2..=4` on `>= 4` CPUs, `1` on `< 4`), accepts `1..=8`, and rejects `0`, `9`, `"abc"` with `[MUTATION_INVALID_JOBS]`;
     - `derive_scoped_nextest_filter` generates unquoted `test(a::) | test(b::)` strictly for 4-segment `crates/<pkg>/src/<stem>.rs` leaf modules and falls back to `None` (full `-- --lib`) for nested `src/sub/x.rs`, `src/bin/*.rs`, `lib.rs`, `main.rs`, `domain.rs`, `config.rs`, `mod.rs`, or `full_suite_override=true`;
     - `build_cargo_mutants_invocation` emits `--jobs <N>`, preserves `["--", "--lib"]` when unfiltered, and emits `["--", "--lib", "-E", "<expr>"]` when scoped;
     - Scoped preflight rejects empty stdout even when `exit=0`, and scoped failure auto-falls back to full `-- --lib` before blocking/invalidating cache.
5. **AC-WT59-05 (Full Governance Closure)**:
   - `--sync --verify`, `--audit-rules-entropy`, `--preflight-wt WT-59`, `cargo-mutants` (`>= 85%`, `0` safety missed), C3 `APPROVED`, Remote CI 3/3 GREEN, and `--close-prepare WT-59` (`ACCEPTED`, `🛑 [AWAITING_OWNER_APPROVAL]`) all pass with 0 violations and 0 waivers.
