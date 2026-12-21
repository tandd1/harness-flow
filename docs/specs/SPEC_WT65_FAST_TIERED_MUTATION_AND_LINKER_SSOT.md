---
id: SPEC_WT65_FAST_TIERED_MUTATION_AND_LINKER_SSOT
module: nautilus_rust_harness
pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES, P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES, P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: WT-65
status: READY_FOR_WT65
superseded_by: null
target_files:
  - harness/config/lint_ssot_baseline.toml
  - .cargo/config.toml
  - crates/harness-core-pure/src/mutation_policy.rs
  - crates/harness-core-pure/src/lib.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - docs/specs/SPEC_WT65_FAST_TIERED_MUTATION_AND_LINKER_SSOT.md
  - docs/plans/PLAN_WT65_FAST_TIERED_MUTATION_AND_LINKER_SSOT.md
created_at: 2026-12-21
updated_at: 2026-12-21
commit_binding: af254cd
---

# SPEC_WT65 — Single-Flow SSOT Fast Tiered Mutation Gate (Aerospace DAL + Google Arid-Node + Fail-Fast Pass-2) & Windows `rust-lld` Linker Parity (`NRH-2.0.2`)

- **1:1 Implementation Plan**: [`PLAN_WT65_FAST_TIERED_MUTATION_AND_LINKER_SSOT.md`](../plans/PLAN_WT65_FAST_TIERED_MUTATION_AND_LINKER_SSOT.md)
- **Baseline**: `D:\harness-flow` `main` (`af254cd`, after `WT-64` merge, packaged together into `NRH-2.0.2`).
- **Atomic Scope**: `4` Rust source files + `2` TOML config files (`6 <= 10` governed files, `0` waivers, `0` new external crates, `0` files exceeding `2,500` production lines).
- **Pre-Implementation Cross-Audit Status**: Audited against **CodeGraph** (`codegraph explore`), **Graphify** (`graphify-out/GRAPH_REPORT.md`), **6 Pillars**, **5 ICD Layers**, and **4 Authoring Questions** — all **9 pre-code gaps/bugs/duplications resolved** inside this revision.

---

## 1. Empirical Evidence & Pre-Code Cross-Audit Findings (All Resolved)

| Evidence / Audit Axis | Machine-Verified Fact | Locked Fix in `SPEC_WT65` |
| :--- | :--- | :--- |
| **Windows Linker (`L2_CONTAINER_ENV`)** | Host Rust `1.88.0` ships `rust-lld.exe` built-in. Verified empirically: `rustc -C linker=rust-lld` (`EXIT=0`) and `rustc -C linker=rust-lld -C target-feature=+crt-static` (`EXIT=0`, matching `D:\nautilus-rust-v2\.cargo\config.toml`). | Set `linker = "rust-lld"` via `lint_ssot_baseline.toml` + `merge_cargo_config_windows_linker` 2PC sync preserving `crt-static` and `x86-64-v3`. |
| **Single Parser SSOT (`L1_AST` / `DRY`)** | CodeGraph showed `lint_ssot::parse_lint_ssot_baseline` (`lib.rs:1596-1758`) strictly rejects unknown sections (`line 1752`) and parses single-line arrays (`line 1633`). Writing a second TOML parser in `mutation_policy.rs` would both crash `parse_lint_ssot_baseline` and duplicate parsing logic! | **1 single parser**: extend `parse_lint_ssot_baseline` in `lib.rs` to parse `[build_linker]` & `[mutation_policy]` (single-line TOML arrays) directly into `LintSsotBaseline`; zero duplicate TOML parser in `mutation_policy.rs`. |
| **Verbatim `cargo mutants --list` Format (`L1_AST`)** | Empirical `cargo mutants --list` emits `replace domain::<impl fmt::Display for TreeDigest>::fmt -> ...` (NO `fn ` keyword!). Naive `fn format_*` regexes would match 0 mutants! | Use empirically matched patterns: `::<impl .*Display for .*>::fmt`, `(?:^|::)format_.*_tty\b`, `(?:^|::)render_.*html\b`, `(?:^|::)print_.*banner\b` and test against verbatim `--list` lines. |
| **Pass-2 `--baseline skip` Fail-Closed Bug (`L5_FAIL_CLOSED`)** | CodeGraph showed `mutation_freeze_gate.rs:560` sets `pass2.baseline_ok = false` when `"Baseline"` is absent, and `line 1670` computes `pass1.baseline_ok && pass2.baseline_ok` -> would falsely trip `MUTATION_BASELINE_MISSING`! | Update `merge_targeted_fallback_counts` & `merge_scoped_and_targeted_fallback_eval` with explicit `pass1_baseline_ok` + `pass2_baseline_skipped`: `effective = pass2_baseline_ok || (pass2_baseline_skipped && pass1_baseline_ok)`. |
| **`--list` Exclusion Parity (`P6_RUNTIME`)** | `discover_mutant_files_from_list_json` (`line 1237`) ran `cargo mutants --list` without `--exclude`/`--exclude-re`, which could leave excluded HTML files in `mutant_files` and break scoped `-E` filtering. | Forward the exact `exclude_globs` & `exclude_regexes` into `discover_mutant_files_from_list_json`. |
| **Unified 5-Crate DAL-A SSOT (`RC-0A`)** | `mutation_freeze_gate.rs:49` hardcoded 3 `CORE_MUTATION_CRATES` (`module-b-strategy-core`, `module-e-risk-recon`, `nautilus-rust-harness`), omitting `common-icd` & `harness-core-pure`. | Unify all 5 DAL-A crates inside `lint_ssot_baseline.toml` (`dal_a_core_crates`) and derive DAL-A guards from that single SSOT. |
| **`timeout_saturated` Fail-Fast (`L5_FAIL_CLOSED`)** | If Pass #1 already suffered `timeout_saturated == true`, spawning Pass #2 wastes CPU on a doomed run. | `decide_pass2_fallback` returns `SkipTimeoutSaturated` immediately so `MUTATION_TIMEOUT_SATURATION` blocks without spawning Pass #2. |
| **Parameter Ceiling (`clippy::too_many_arguments <= 8`)** | `build_cargo_mutants_invocation` already has 8 args. | Pass a cohesive `MutationInvocationOptions<'a>` struct instead of adding 4 raw arguments. |
| **Line Ceiling (`test_t7 <= 2,500` prod) & Pre-Existing Tests** | `mutation_freeze_gate.rs = 2,377`, `lib.rs = 2,298`, `learning_release.rs = 1,863`; `test_wt62b` fixture loop (`learning_release.rs:2711`) copies root SSOT files into a temp repo. | Place pure policy/DAL/Pass-2/linker-merge logic in new `crates/harness-core-pure/src/mutation_policy.rs` (`~200` prod lines, 8 Doct tags); copy `.cargo/config.toml` into `test_wt62b` temp fixture (zero assertions weakened). |

---

## 2. Single-Flow SSOT Architecture (1 Luồng Duy Nhất — Zero Drift)

```text
harness/config/lint_ssot_baseline.toml  (Single Declarative SSOT, schema_version = "1.1.0")
  ├── [build_linker]     (windows_msvc_linker = "rust-lld")
  └── [mutation_policy]  (max_pass2_fallback_mutants = 30, dal_a_*, arid_exclude_*)
            │
            ▼  (Single Parser: lint_ssot::parse_lint_ssot_baseline in lib.rs)
LintSsotBaseline { ..., build_linker: BuildLinkerSsot, mutation_policy: MutationPolicySsot }
            │
            ▼  (Pure Zero-I/O Kernel: crates/harness-core-pure/src/mutation_policy.rs)
  ├── validate_mutation_policy()         [L5_FAIL_CLOSED: bounds + DAL-A non-excludable]
  ├── resolve_dal_arid_exclusions()      [FAIL-CLOSED: DAL-A crates/paths NEVER excluded]
  ├── decide_pass2_fallback()            [Fail-Fast cap + timeout_saturated + crate-scoped + skip_baseline]
  ├── derive_crate_scoped_nextest_filter()
  ├── merge_cargo_config_windows_linker() [Preserves crt-static, x86-64-v3, [build], [env]]
  └── cargo_config_has_windows_linker()  [Used by verify_repo_lint_ssot_contents]
            │
     ┌──────┴────────────────────────────────────────┐
     ▼                                               ▼
mutation_freeze_gate.rs                       learning_release.rs
  • Loads single LintSsotBaseline               • 2PC Governance Sync merges
  • Hashes baseline into mutation_cache           `linker = "rust-lld"` into
  • Resets stale progress JSON on start           downstream `.cargo/config.toml`
  • Passes exclusions to BOTH `--list` & run      & syncs `lint_ssot_baseline.toml`
  • Enforces Pass-2 Fail-Fast & `--baseline skip` • `--verify-lint-ssot --all-projects`
  • Opt-in `HARNESS_MUTANTS_COPY_TARGET`          enforces `LINT_SSOT_LINKER_DRIFT`
```

---

## 3. Requirements (`EARS`, `R1 .. R5`)

### R1 — Single Declarative SSOT & Windows `rust-lld` Linker Parity (`lint_ssot_baseline.toml`, `.cargo/config.toml`, `lib.rs`, `learning_release.rs`)
- **UBIQUITOUS**: Bump `harness/config/lint_ssot_baseline.toml` `schema_version` to `"1.1.0"` and add `[build_linker]` (`windows_msvc_linker = "rust-lld"`) and `[mutation_policy]` (single-line arrays parsed by `lint_ssot::parse_lint_ssot_baseline` — **zero duplicate TOML parser**). Backwards-compatible defaults apply only if parsing an older `1.0.0` fixture that omits `[build_linker]`/`[mutation_policy]`; on `1.1.0`, both sections are validated fail-closed via `validate_mutation_policy`.
- **UBIQUITOUS**: Configure `[target.x86_64-pc-windows-msvc]` `linker = "rust-lld"` in `D:\harness-flow\.cargo\config.toml`.
- **WHEN** `execute_sync_governance_2pc` syncs governed downstream projects (excluding `harness_flow_root`, `.worktrees/*`, and frozen `nautilus-v2`):
  - It **MUST** sync `harness/config/lint_ssot_baseline.toml` and update `.cargo/config.toml` via `mutation_policy::merge_cargo_config_windows_linker`, preserving every project-specific `rustflags` (`+crt-static`, `target-cpu=x86-64-v3`), `[build]`, Linux targets, and `[env]` verbatim.
- **WHEN** `verify_repo_lint_ssot_contents` audits a repository against a `baseline` requiring `windows_msvc_linker`:
  - It **MUST** inspect `inputs.cargo_config_toml` using `cargo_config_has_windows_linker` and emit `LINT_SSOT_LINKER_DRIFT` if `.cargo/config.toml` is missing or does not configure `linker = "rust-lld"` under `[target.x86_64-pc-windows-msvc]`.

### R2 — Pure Zero-I/O Aerospace DAL-A Protection & Google Arid-Node Exclusion Kernel (`crates/harness-core-pure/src/mutation_policy.rs`)
- **UBIQUITOUS**: `mutation_policy.rs` **MUST** contain zero I/O, zero duplicate TOML parsers, `#[serde(deny_unknown_fields)]` on config structs, and all 8 Living Doct tags (`Tier-3 Verified`).
- **WHEN** `resolve_dal_arid_exclusions(touched_rs, policy, full_override)` runs:
  - It **MUST** validate `policy` fail-closed: any `arid_exclude_file_globs` targeting any DAL-A crate (`module-b-strategy-core`, `module-e-risk-recon`, `common-icd`, `harness-core-pure`, `nautilus-rust-harness`) or any DAL-A protected path substring (`fail_closed`, `risk`, `vault`, `ed25519`, `guard`, `order`, `position`, `execution`, `mutation_freeze_gate`, `mutation_policy`, `git_worktree`), or matching a touched DAL-A file, **MUST** return `Err("[MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN] ...")`.
  - Any `arid_exclude_fn_regexes` matching safety keywords (`fail_closed`, `verify`, `validate`, `auth`, `sign`, `redact`, `guard`, `kill_switch`) **MUST** also return `Err("[MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN] ...")`.
  - When `full_override == true` (`HARNESS_MUTATION_FULL_SUITE=true`), it **MUST** return empty exclusions (full un-excluded scan).
  - Otherwise it **MUST** return deterministic sorted `(exclude_globs, exclude_regexes)` using empirically verified `cargo mutants --list` regex syntax (`::<impl .*Display for .*>::fmt`, `(?:^|::)format_.*_tty\b`, `(?:^|::)render_.*html\b`, `(?:^|::)print_.*banner\b`).

### R3 — Fail-Fast Pass-2 Budget, Timeout Guard, Crate-Scoped Fallback & `--baseline skip` (`mutation_policy.rs`, `lib.rs`, `mutation_freeze_gate.rs`)
- **WHEN** Pass #1 completes (`active_scoped.is_some()`):
  - `decide_pass2_fallback` **MUST** decide deterministically:
    1. If `pass1_passing`: `SkipAlreadyPassing`.
    2. If `pass1_timeout_saturated`: `SkipTimeoutSaturated` (halt immediately; report `MUTATION_TIMEOUT_SATURATION` without wasting CPU on Pass #2).
    3. If `pass1_baseline_ok && pass1_missed > policy.max_pass2_fallback_mutants` (`1..=100`, default `30`): `FailFastBudgetExceeded { missed, cap }` -> clear mutation cache and emit `Blocked` finding `MUTATION_PASS2_BUDGET_EXCEEDED` with top `15` missed locators and `.harness/mutants_out/missed.txt` path (no Pass #2 spawn!).
    4. If `pass1_baseline_ok && pass1_caught_plus_timeout > 0 && !pass1_missed_details.is_empty()` and targeted regex fits `DEFAULT_TARGETED_MUTANT_REGEX_MAX_CHARS`: `RunTargetedCrateScoped { target_re, crate_filter, skip_baseline: true }` where `crate_filter` is `package(<crate_1>) | package(<crate_2>)` derived purely from `touched_rs`.
    5. Otherwise: `RunUnfilteredFallback` (`skip_baseline = false`).
- **WHEN** `merge_targeted_fallback_counts` & `merge_scoped_and_targeted_fallback_eval` merge Pass #1 + Pass #2:
  - `effective_pass2_baseline = pass2_baseline_ok || (pass2_baseline_skipped && pass1_baseline_ok)`.
  - If `!effective_pass2_baseline`, fail-closed with `[MUTATION_TARGETED_FALLBACK_BASELINE_FAILED]`.
  - Merged `MutationOutcomeEvaluation.baseline_ok` **MUST** equal `pass1.baseline_ok && effective_pass2_baseline` (preventing false `MUTATION_BASELINE_MISSING` on `--baseline skip` while staying fail-closed!).

### R4 — `--list` Exclusion Parity, Stale Progress Reset, Cache-Key Policy Binding & Opt-In `--copy-target` (`mutation_freeze_gate.rs`)
- **WHEN** `discover_mutant_files_from_list_json` inspects the diff via `cargo mutants --list --json`:
  - It **MUST** pass the exact `exclude_globs` (`--exclude`) and `exclude_regexes` (`--exclude-re`) resolved in R2 so excluded UI/HTML files never poison Pass-1 scoped filter verification.
- **WHEN** `execute_cargo_mutants_once` starts a fresh `cargo-mutants` run:
  - It **MUST** immediately overwrite `<git-dir>/harness_state/mutation_progress_<wt>.json` with a zeroed snapshot (`done=0, total=0, pct=0, elapsed_secs=0, eta_secs=None`) using `0` stdout/stderr bytes in non-TTY mode.
- **WHEN** `compute_mutation_cache_key_sha256` computes the digest:
  - It **MUST** include `harness/config/lint_ssot_baseline.toml` bytes so any policy or linker baseline change invalidates stale cache receipts.
- **WHEN** `HARNESS_MUTANTS_COPY_TARGET` is read:
  - Default **MUST** be `false`; only explicit truthy values (`1`/`true`/`yes`/`on`) enable `--copy-target true`; invalid non-empty values fail-closed (`MUTATION_INVALID_COPY_TARGET`).
- **WHEN** `HARNESS_MUTANTS_SCCACHE` is evaluated for `cargo-mutants` child execution (`resolve_sccache_wrapper_mode` in `mutation_policy.rs`):
  - If unset/empty: auto-enable `RUSTC_WRAPPER=sccache` + `CARGO_INCREMENTAL=0` **ONLY** when `sccache` is discoverable on `PATH` (zero mandatory external dependency — seamless fallback when absent).
  - If explicitly false (`0`/`false`/`no`/`off`): disable `RUSTC_WRAPPER` even if `sccache` is installed.
  - If explicitly true (`1`/`true`/`yes`/`on`) while `sccache` is absent on `PATH`: fail-closed with `[MUTATION_SCCACHE_MISSING]`.
  - Any other invalid non-empty value **MUST** fail-closed with `[MUTATION_INVALID_SCCACHE]`.

### R5 — Zero Tech-Debt Structural Invariants & Empirical Verification Proof
- **UBIQUITOUS**: Every `.rs` file in `crates/harness-core-pure` and `crates/nautilus-rust-harness` **MUST** remain `<= 2,500` production lines (`test_t7`), `build_cargo_mutants_invocation` uses cohesive `MutationInvocationOptions<'a>` (no parameter bloat beyond `<= 8`), and `mutation_policy.rs` achieves `Tier-3 Verified` under `harness-rust.cmd --sync --verify`.
- **UBIQUITOUS**: `docs/traces/TRACE_WT65.md` **MUST** record empirical measured wall-clock seconds & seconds/mutant on `WT-65` vs `WT-64`'s `1344s / 92 mutants (14.6s/mutant)` baseline.

---

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]

| Axis | Locked Specification | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner approval (`2026-12-21`) of the 4-layer research blueprint + cross-audit via CodeGraph, Graphify, 6 Pillars, 5 ICD Layers, and 4 Authoring Questions. | `RESOLVED` |
| **2. Units & Bounds** | `max_pass2_fallback_mutants` in `1..=100` (default `30`); `6 <= 10` governed files; `0` new external crates; all `.rs` files `<= 2,500` prod lines; `0` stdout/stderr progress bytes in piped mode. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | DAL-A glob/regex conflict (`MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN`), invalid bounds (`MUTATION_POLICY_INVALID`), Pass-1 `missed > cap` (`MUTATION_PASS2_BUDGET_EXCEEDED`), Pass-1 `timeout_saturated` (`MUTATION_TIMEOUT_SATURATION`), `skip_baseline` without `pass1_baseline_ok` (`MUTATION_TARGETED_FALLBACK_BASELINE_FAILED`), invalid `HARNESS_MUTANTS_COPY_TARGET` (`MUTATION_INVALID_COPY_TARGET`), or missing/mismatched `rust-lld` (`LINT_SSOT_LINKER_DRIFT`) **MUST** fail-closed (`BLOCKED`). | `RESOLVED` |
| **4. Auth / Risk Boundary** | Zero weakening of `CORE_CRATE_MUTATION_THRESHOLD` (`0.85`), `STANDARD_CRATE_MUTATION_THRESHOLD` (`0.75`), `safety_branch_missed == 0`, Ed25519 signing, C3 attestation, or `nautilus-v2` frozen read-only boundary. | `RESOLVED` |
| **5. Cross-Domain Impact** | Scoped strictly to `D:\harness-flow`; once packaged as `NRH-2.0.2`, 2PC Governance Sync propagates `linker = "rust-lld"` + `lint_ssot_baseline.toml` into `D:\nautilus-rust-v2` while preserving `crt-static` and `x86-64-v3`, accelerating `WT-69` and all future WTs. | `RESOLVED` |

---

## 4. Acceptance Criteria
1. **AC-WT65-01 (`R1`)**: Unit tests prove `parse_lint_ssot_baseline` parses `v1.1.0` `[build_linker]` & `[mutation_policy]` in ONE parser, `merge_cargo_config_windows_linker` injects `linker = "rust-lld"` while preserving `crt-static` & `x86-64-v3`, and `--verify-lint-ssot` fails closed (`LINT_SSOT_LINKER_DRIFT`) when `linker = "rust-lld"` is missing.
2. **AC-WT65-02 (`R2`)**: Unit tests prove `resolve_dal_arid_exclusions` rejects any glob or regex touching DAL-A crates/paths or safety keywords (`MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN`), matches verbatim `cargo mutants --list` lines (`::<impl fmt::Display for TreeDigest>::fmt`), and returns empty exclusions when `full_override == true`.
3. **AC-WT65-03 (`R3`)**: Unit tests prove `decide_pass2_fallback` handles all 5 branches (`SkipAlreadyPassing`, `SkipTimeoutSaturated`, `FailFastBudgetExceeded` at exact boundary `cap` vs `cap + 1`, `RunTargetedCrateScoped { skip_baseline: true }`, `RunUnfilteredFallback`), and `merge_scoped_and_targeted_fallback_eval` preserves `baseline_ok = true` on `(pass1_baseline_ok=true, skip=true)` while rejecting `(pass1_baseline_ok=false, skip=true)`.
4. **AC-WT65-04 (`R4`)**: Unit tests prove `discover_mutant_files_from_list_json` forwards `--exclude`/`--exclude-re`, `reset_mutation_progress_snapshot` zeroes stale `mutation_progress_<wt>.json`, `compute_mutation_cache_key_sha256` changes when `lint_ssot_baseline.toml` changes, invalid `HARNESS_MUTANTS_COPY_TARGET` fails closed, and `resolve_sccache_wrapper_mode` handles all 5 states (`auto+present`, `auto+absent`, `explicit-off`, `explicit-on+absent -> MUTATION_SCCACHE_MISSING`, `invalid -> MUTATION_INVALID_SCCACHE`).
5. **AC-WT65-05 (`R5`)**: Full workspace `fmt`, `clippy --all-targets -D warnings`, `cargo doc -D warnings`, `cargo deny check`, `cargo nextest run --workspace` (including `test_t7` ceiling & `test_wt62b`), `--sync --verify`, `--verify-lint-ssot`, `--verify-halt-gates`, C3 Arbiter, `--close-prepare WT-65`, and Remote CI pass `100%`.
6. **AC-WT65-06 (`R5` Empirical Benchmark)**: `docs/traces/TRACE_WT65.md` records measured seconds/mutant & wall-clock runtime on `WT-65` compared against `WT-64` (`1344s / 92 mutants = 14.6s/mutant`).
