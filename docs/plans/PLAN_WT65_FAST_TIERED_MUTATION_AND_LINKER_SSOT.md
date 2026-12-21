---
id: PLAN_WT65_FAST_TIERED_MUTATION_AND_LINKER_SSOT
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

# PLAN_WT65 — Single-Flow SSOT Fast Tiered Mutation Gate & Windows `rust-lld` Linker Parity

- **1:1 Spec**: [`SPEC_WT65_FAST_TIERED_MUTATION_AND_LINKER_SSOT.md`](../specs/SPEC_WT65_FAST_TIERED_MUTATION_AND_LINKER_SSOT.md)
- **Worktree**: `D:\harness-flow\.worktrees\wt65-fast-tiered-mutation-and-linker-ssot` (`feat/wt65-fast-tiered-mutation-and-linker-ssot`, `high_risk`, `requires_db_test: false`).
- **Atomic Scope**: `4` `.rs` files + `2` `.toml` files (`6 <= 10` governed files, `0` waivers, `0` new external crates).
- **Line-Ceiling Guard (`test_t7 <= 2,500` prod lines)**:
  - `crates/harness-core-pure/src/mutation_policy.rs`: NEW module (`~180` prod lines, 0 duplicate TOML parser).
  - `crates/harness-core-pure/src/lib.rs`: currently `2,298` prod lines (`+55` net -> `~2,353 <= 2,500`).
  - `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`: currently `2,377` prod lines (`+65` net -> `~2,442 <= 2,500`).
  - `crates/nautilus-rust-harness/src/learning_release.rs`: currently `1,863` prod lines (`+25` net -> `~1,888 <= 2,500`).

---

## 1. Execution Checklist (Step-by-Step)

### Checkpoint 0: Provision & Pre-Flight
- [ ] After `WT-64` merges to `main`, commit `SPEC_WT65` + `PLAN_WT65` on `D:\harness-flow` `main`.
- [ ] Run `D:\harness-flow\harness-rust.cmd --prepare-wt WT-65` and confirm `task_contract.json` `allowed_paths` covers all 6 governed files + `docs/**`.
- [ ] Run `D:\harness-flow\harness-rust.cmd --preflight-wt WT-65 --repo-root $wt65` and verify `PASS` (`0` duplicate symbols).

### Checkpoint 1: Single SSOT Baseline & Root Linker Config (`R1`)
- [ ] (`harness/config/lint_ssot_baseline.toml`) Bump `schema_version = "1.1.0"` and append `[build_linker]` + `[mutation_policy]` using **single-line TOML arrays** (100% compatible with `lint_ssot::parse_lint_ssot_baseline` — zero duplicate parser!).
- [ ] (`.cargo/config.toml`) Add `[target.x86_64-pc-windows-msvc]` with `linker = "rust-lld"` while keeping `[env] RUST_BACKTRACE = "1"`.

### Checkpoint 2: Pure Zero-I/O Kernel & Single Parser Extension (`R1`, `R2`, `R3`)
- [ ] (`crates/harness-core-pure/src/mutation_policy.rs`) Create new Tier-3 module with all 8 Living Doct tags, `BuildLinkerSsot`, `MutationPolicySsot`, `ResolvedMutationExclusions`, `Pass2Decision`, `validate_mutation_policy`, `is_dal_a_protected_path`, `resolve_dal_arid_exclusions`, `derive_crate_scoped_nextest_filter`, `decide_pass2_fallback`, `resolve_sccache_wrapper_mode`, `merge_cargo_config_windows_linker`, and `cargo_config_has_windows_linker` (**zero duplicate TOML parser!**).
- [ ] (`crates/harness-core-pure/src/lib.rs`):
  - [ ] Export `pub mod mutation_policy;`.
  - [ ] Add `pub build_linker: Option<mutation_policy::BuildLinkerSsot>` and `pub mutation_policy: mutation_policy::MutationPolicySsot` to `lint_ssot::LintSsotBaseline`.
  - [ ] Extend `lint_ssot::parse_lint_ssot_baseline` to parse `[build_linker]` and `[mutation_policy]` using existing `parse_toml_quoted_string` / `parse_toml_string_array` / `parse_toml_usize`, calling `mutation_policy::validate_mutation_policy` fail-closed.
  - [ ] Add `pub cargo_config_toml: Option<String>` to `lint_ssot::RepoLintSsotInputs` and verify `cargo_config_has_windows_linker` inside `verify_repo_lint_ssot_contents` (`LINT_SSOT_LINKER_DRIFT` when `baseline.build_linker` is `Some`).
  - [ ] Update `mutation_planner::merge_targeted_fallback_counts` (canonical signature per `RC-0A`) with `pass1_baseline_ok: bool, pass2_baseline_skipped: bool`: `effective = pass2_baseline_ok || (pass2_baseline_skipped && pass1_baseline_ok)`.
- [ ] Add complete anti-vacuous unit test suite inside `mutation_policy.rs` + update `lib.rs` `RepoLintSsotInputs` struct literals.

### Checkpoint 3: Thin I/O Wiring in `mutation_freeze_gate.rs` & 2PC Governance Sync in `learning_release.rs` (`R1`, `R3`, `R4`)
- [ ] (`crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`):
  - [ ] Add `pub struct MutationInvocationOptions<'a>` (`exclude_globs`, `exclude_regexes`, `skip_baseline`, `copy_target`) with `Default` to keep `build_cargo_mutants_invocation` clean (`<= 8` args).
  - [ ] Include `"harness/config/lint_ssot_baseline.toml"` in `compute_mutation_cache_key_sha256` root file slice.
  - [ ] Add `parse_opt_in_copy_target_env(raw: Option<&str>) -> Result<bool>` (`default = false`, fail-closed `[MUTATION_INVALID_COPY_TARGET]`) and wire `resolve_sccache_wrapper_mode` in `execute_cargo_mutants_once` (setting `RUSTC_WRAPPER=sccache` + `CARGO_INCREMENTAL=0` only when enabled, with zero mandatory dependency).
  - [ ] Add `reset_mutation_progress_snapshot(progress_json_path: Option<&Path>, wt_id: &str)` called before spawning `cargo-mutants` in `execute_cargo_mutants_once`.
  - [ ] Forward `exclude_globs` & `exclude_regexes` into BOTH `discover_mutant_files_from_list_json` AND `build_cargo_mutants_invocation` (`--exclude`, `--exclude-re`, `--baseline skip`, `--copy-target true`).
  - [ ] Update `merge_scoped_and_targeted_fallback_eval(pass1, pass2, pass2_baseline_skipped)` so `baseline_ok: pass1.baseline_ok && (pass2.baseline_ok || pass2_baseline_skipped)` (fixing the `--baseline skip` false `MUTATION_BASELINE_MISSING` bug!).
  - [ ] In `run_diff_mutation_gate_using_programs`: load single `LintSsotBaseline` from `lint_ssot_baseline.toml` (falling back to `MutationPolicySsot::default()` ONLY if baseline file is absent on external standalone repos), call `resolve_dal_arid_exclusions`, and drive Pass #2 cleanly via `match decide_pass2_fallback(...)` (`SkipAlreadyPassing`, `SkipTimeoutSaturated`, `FailFastBudgetExceeded` -> `MUTATION_PASS2_BUDGET_EXCEEDED`, `RunTargetedCrateScoped`, `RunUnfilteredFallback`).
- [ ] (`crates/nautilus-rust-harness/src/learning_release.rs`):
  - [ ] In `execute_sync_governance_2pc`: add `"harness/config/lint_ssot_baseline.toml"` to `rel_cfg` and merge `.cargo/config.toml` via `mutation_policy::merge_cargo_config_windows_linker` (never touching `harness_flow_root`, `.worktrees/*`, or frozen `nautilus-v2`).
  - [ ] In `verify_lint_ssot_for_repo`: populate `cargo_config_toml: read_opt(".cargo/config.toml")?` in `RepoLintSsotInputs`.
  - [ ] In `test_wt62b` fixture copy loop (`line 2711`): add `".cargo/config.toml"` to the copied root SSOT files so pre-existing test stays 100% invariant with zero weakened assertions.

### Checkpoint 4: Verification, Benchmark Evidence, C3, Seal & `NRH-2.0.2` Release (`R5`)
- [ ] Run `cargo fmt --all -- --check`.
- [ ] Run `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] Run `$env:RUSTDOCFLAGS="-D warnings"; cargo doc --workspace --no-deps`.
- [ ] Run `cargo deny check`.
- [ ] Run `cargo nextest run --workspace --no-fail-fast` (verify `test_t7` prod line ceiling + all unit/E2E tests PASS).
- [ ] Run `D:\harness-flow\harness-rust.cmd --sync --verify --repo-root $wt65` (verify `mutation_policy.rs` is `Tier-3 Verified`).
- [ ] Run `D:\harness-flow\harness-rust.cmd --verify-lint-ssot --repo-root $wt65` and `--verify-halt-gates --repo-root $wt65`.
- [ ] Hard-rebuild `graphify-out` (`rmdir /s /q graphify-out; graphify update .; codegraph sync .`), populate 6-block `docs/traces/TRACE_WT65.md` (with empirical timing benchmark table vs `WT-64`), run C3 Arbiter (`agy-pro / gemini-4-neon-medium`), commit receipt, push, `--preflight-wt WT-65`, `--close-prepare WT-65`.
- [ ] Confirm Remote CI GREEN -> Owner `\vault\sign WT-65` -> `--complete-seal WT-65` -> merge `--no-ff` to `main` -> `--reconcile-main` -> push `origin/main` -> Owner packages **`NRH-2.0.2`** (combining `WT-64` + `WT-65`) -> resume `WT-69` on `D:\nautilus-rust-v2`!

---

## 2. Concrete Implementation Blueprints (Cross-Audited, Copy-Ready Code)

### 2.1 `harness/config/lint_ssot_baseline.toml` (Single-Line Arrays for Single Parser SSOT)
```toml
[meta]
schema_version = "1.1.0"

# ... existing sections unchanged ...

[build_linker]
windows_msvc_linker = "rust-lld"

[mutation_policy]
max_pass2_fallback_mutants = 30
dal_a_core_crates = ["module-b-strategy-core", "module-e-risk-recon", "common-icd", "harness-core-pure", "nautilus-rust-harness"]
dal_a_protected_path_substrings = ["fail_closed", "risk", "vault", "ed25519", "guard", "order", "position", "execution", "mutation_freeze_gate", "mutation_policy", "git_worktree"]
arid_exclude_file_globs = ["**/shared_dashboard_html.rs", "**/*_html.rs", "**/living_architecture_html*.rs"]
arid_exclude_fn_regexes = ["::<impl .*Display for .*>::fmt", "(?:^|::)format_.*_tty\\b", "(?:^|::)render_.*html\\b", "(?:^|::)print_.*banner\\b"]
```

### 2.2 `.cargo/config.toml`
```toml
# Official Central Harness OS Cross-Platform Cargo Configuration
[target.x86_64-pc-windows-msvc]
linker = "rust-lld"

[env]
RUST_BACKTRACE = "1"
```

### 2.3 `crates/harness-core-pure/src/mutation_policy.rs` (Pure Zero-I/O, Zero Duplicate Parser)
```rust
//! @module: HARNESS_CORE_PURE
//! @pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure zero-I/O Aerospace DAL-A exclusion guard, Google Arid-Node filter resolver, Anthropic Fail-Fast Pass-2 planner, and Windows rust-lld Cargo config merger
//! @q2_coupling: Upstream(harness-core-pure::lib, nautilus-rust-harness::{mutation_freeze_gate, learning_release}) -> Downstream(std, serde; zero filesystem/process/network I/O)
//! @q3_bounds: max_pass2_fallback_mutants in [1, 100]; DAL-A crates/paths/safety regex keywords strictly non-excludable; deterministic BTreeSet ordering; fail-closed on conflict
//! @q4_test: crates/harness-core-pure/src/mutation_policy.rs::test_wt65_mutation_policy_dal_arid_pass2_and_linker_invariants

use crate::mutation_planner::{
    DEFAULT_TARGETED_MUTANT_REGEX_MAX_CHARS, build_targeted_missed_mutants_regex,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Minimum allowed Pass-2 fallback mutant cap (`L5_FAIL_CLOSED`).
pub const MIN_PASS2_FALLBACK_MUTANTS: usize = 1;
/// Maximum allowed Pass-2 fallback mutant cap (`L5_FAIL_CLOSED`).
pub const MAX_PASS2_FALLBACK_MUTANTS_CEILING: usize = 100;
/// Default Pass-2 fallback mutant cap when omitted from a legacy `1.0.0` baseline.
pub const DEFAULT_MAX_PASS2_FALLBACK_MUTANTS: usize = 30;
/// Canonical built-in Windows Rust linker (`SPEC_WT65` R1).
pub const DEFAULT_WINDOWS_MSVC_LINKER: &str = "rust-lld";
/// Safety keywords that MUST NEVER appear inside `arid_exclude_fn_regexes` (`L5_FAIL_CLOSED`).
const FORBIDDEN_ARID_REGEX_SAFETY_TOKENS: [&str; 8] = [
    "fail_closed",
    "verify",
    "validate",
    "auth",
    "sign",
    "redact",
    "guard",
    "kill_switch",
];

/// Declarative linker SSOT parsed from `[build_linker]` in `lint_ssot_baseline.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildLinkerSsot {
    /// Expected `linker` under `[target.x86_64-pc-windows-msvc]` (e.g. `"rust-lld"`).
    pub windows_msvc_linker: String,
}

/// Declarative tiered mutation policy parsed from `[mutation_policy]` in `lint_ssot_baseline.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationPolicySsot {
    /// Fail-fast ceiling for Pass-1 missed mutants eligible for Pass-2 fallback (`1..=100`).
    pub max_pass2_fallback_mutants: usize,
    /// Core safety-critical crates that MUST NEVER be excluded (`DAL-A`).
    pub dal_a_core_crates: Vec<String>,
    /// Case-insensitive path substrings that MUST NEVER be excluded (`DAL-A`).
    pub dal_a_protected_path_substrings: Vec<String>,
    /// File globs eligible for `--exclude` on non-DAL-A UI/template files.
    pub arid_exclude_file_globs: Vec<String>,
    /// Regexes matched against verbatim `cargo mutants --list` lines for arid helpers.
    pub arid_exclude_fn_regexes: Vec<String>,
}

impl Default for MutationPolicySsot {
    fn default() -> Self {
        Self {
            max_pass2_fallback_mutants: DEFAULT_MAX_PASS2_FALLBACK_MUTANTS,
            dal_a_core_crates: vec![
                "module-b-strategy-core".into(),
                "module-e-risk-recon".into(),
                "common-icd".into(),
                "harness-core-pure".into(),
                "nautilus-rust-harness".into(),
            ],
            dal_a_protected_path_substrings: vec![
                "fail_closed".into(),
                "risk".into(),
                "vault".into(),
                "ed25519".into(),
                "guard".into(),
                "order".into(),
                "position".into(),
                "execution".into(),
                "mutation_freeze_gate".into(),
                "mutation_policy".into(),
                "git_worktree".into(),
            ],
            arid_exclude_file_globs: vec![
                "**/shared_dashboard_html.rs".into(),
                "**/*_html.rs".into(),
                "**/living_architecture_html*.rs".into(),
            ],
            arid_exclude_fn_regexes: vec![
                "::<impl .*Display for .*>::fmt".into(),
                "(?:^|::)format_.*_tty\\b".into(),
                "(?:^|::)render_.*html\\b".into(),
                "(?:^|::)print_.*banner\\b".into(),
            ],
        }
    }
}

/// Resolved exclusions passed to `cargo mutants` (`--list` & run) after DAL-A fail-closed verification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResolvedMutationExclusions {
    /// Deterministic `--exclude` file globs.
    pub exclude_globs: Vec<String>,
    /// Deterministic `--exclude-re` regexes.
    pub exclude_regexes: Vec<String>,
}

/// Deterministic decision after Pass #1 scoped mutation evaluation (`SPEC_WT65` R3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pass2Decision {
    /// Pass #1 already satisfied all thresholds and safety-branch invariants.
    SkipAlreadyPassing,
    /// Pass #1 suffered CPU timeout saturation; block immediately without spawning Pass #2.
    SkipTimeoutSaturated,
    /// Pass #1 failed with `missed > cap`; halt immediately and return missed list to author.
    FailFastBudgetExceeded {
        /// Number of Pass-1 missed mutants.
        missed: usize,
        /// Configured `max_pass2_fallback_mutants` ceiling.
        cap: usize,
    },
    /// Run targeted Pass #2 on only the missed locators, crate-scoped, skipping duplicate baseline.
    RunTargetedCrateScoped {
        /// `|`-joined `--re` regex matching only Pass-1 missed `file:line:` locators.
        target_re: String,
        /// Crate-scoped nextest filter (`package(a) | package(b)`), or `None` for non-crate paths.
        crate_filter: Option<String>,
        /// True when Pass #1 already proved `baseline_ok == true`.
        skip_baseline: bool,
    },
    /// Fallback to unfiltered full run (e.g. Pass #1 baseline failed or regex exceeded CLI cap).
    RunUnfilteredFallback,
}

/// Validates bounds and DAL-A non-excludability invariants on [`MutationPolicySsot`] (`L5_FAIL_CLOSED`).
pub fn validate_mutation_policy(policy: &MutationPolicySsot) -> Result<(), String> {
    if !(MIN_PASS2_FALLBACK_MUTANTS..=MAX_PASS2_FALLBACK_MUTANTS_CEILING)
        .contains(&policy.max_pass2_fallback_mutants)
    {
        return Err(format!(
            "[MUTATION_POLICY_INVALID] `max_pass2_fallback_mutants` ({}) must be in {MIN_PASS2_FALLBACK_MUTANTS}..={MAX_PASS2_FALLBACK_MUTANTS_CEILING}.",
            policy.max_pass2_fallback_mutants
        ));
    }
    for glob in &policy.arid_exclude_file_globs {
        let lower = glob.to_ascii_lowercase();
        for core_crate in &policy.dal_a_core_crates {
            if !core_crate.is_empty() && lower.contains(&core_crate.to_ascii_lowercase()) {
                return Err(format!(
                    "[MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN] Glob `{glob}` targets DAL-A crate `{core_crate}`."
                ));
            }
        }
        for sub in &policy.dal_a_protected_path_substrings {
            if !sub.is_empty() && lower.contains(&sub.to_ascii_lowercase()) {
                return Err(format!(
                    "[MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN] Glob `{glob}` matches protected DAL-A token `{sub}`."
                ));
            }
        }
    }
    for re in &policy.arid_exclude_fn_regexes {
        let lower = re.to_ascii_lowercase();
        for kw in FORBIDDEN_ARID_REGEX_SAFETY_TOKENS {
            if lower.contains(kw) {
                return Err(format!(
                    "[MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN] Regex `{re}` matches forbidden safety token `{kw}`."
                ));
            }
        }
    }
    Ok(())
}

/// Checks whether a repository-relative `.rs` path belongs to a DAL-A safety-critical scope.
pub fn is_dal_a_protected_path(rel_path: &str, policy: &MutationPolicySsot) -> bool {
    let norm = rel_path.trim().replace('\\', "/").to_ascii_lowercase();
    if let Some(c) = norm
        .strip_prefix("crates/")
        .and_then(|rest| rest.split('/').next())
        && policy
            .dal_a_core_crates
            .iter()
            .any(|core| core.eq_ignore_ascii_case(c))
    {
        return true;
    }
    policy
        .dal_a_protected_path_substrings
        .iter()
        .any(|sub| !sub.is_empty() && norm.contains(&sub.to_ascii_lowercase()))
}

/// Resolves deterministic `--exclude` globs and `--exclude-re` patterns, failing closed if any
/// exclusion glob could drop a touched DAL-A file (`SPEC_WT65` R2).
pub fn resolve_dal_arid_exclusions(
    touched_rs: &[String],
    policy: &MutationPolicySsot,
    full_override: bool,
) -> Result<ResolvedMutationExclusions, String> {
    validate_mutation_policy(policy)?;
    if full_override {
        return Ok(ResolvedMutationExclusions::default());
    }
    for rel in touched_rs {
        if is_dal_a_protected_path(rel, policy)
            && policy
                .arid_exclude_file_globs
                .iter()
                .any(|g| simple_suffix_glob_matches(g, rel))
        {
            return Err(format!(
                "[MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN] Touched DAL-A path `{rel}` matched an arid exclude glob."
            ));
        }
    }
    let exclude_globs: Vec<String> = policy
        .arid_exclude_file_globs
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let exclude_regexes: Vec<String> = policy
        .arid_exclude_fn_regexes
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(ResolvedMutationExclusions {
        exclude_globs,
        exclude_regexes,
    })
}

/// Derives a crate-scoped nextest filter expression (`package(a) | package(b)`) for Pass #2 fallback.
pub fn derive_crate_scoped_nextest_filter(touched_rs: &[String]) -> Option<String> {
    if touched_rs.is_empty() {
        return None;
    }
    let mut pkgs = BTreeSet::new();
    for raw in touched_rs {
        let norm = raw.trim().replace('\\', "/");
        let rest = norm.strip_prefix("crates/")?;
        let pkg = rest.split('/').next()?.trim();
        if pkg.is_empty()
            || !pkg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        pkgs.insert(format!("package({pkg})"));
    }
    (!pkgs.is_empty()).then(|| pkgs.into_iter().collect::<Vec<_>>().join(" | "))
}

/// Decides Pass-2 strategy from Pass-1 summary using Fail-Fast budget & timeout caps (`SPEC_WT65` R3).
#[allow(clippy::too_many_arguments)]
pub fn decide_pass2_fallback(
    pass1_passing: bool,
    pass1_timeout_saturated: bool,
    pass1_baseline_ok: bool,
    pass1_caught_plus_timeout: usize,
    pass1_missed: usize,
    pass1_missed_details: &[String],
    touched_rs: &[String],
    policy: &MutationPolicySsot,
) -> Pass2Decision {
    if pass1_passing {
        return Pass2Decision::SkipAlreadyPassing;
    }
    if pass1_timeout_saturated {
        return Pass2Decision::SkipTimeoutSaturated;
    }
    if pass1_baseline_ok && pass1_missed > policy.max_pass2_fallback_mutants {
        return Pass2Decision::FailFastBudgetExceeded {
            missed: pass1_missed,
            cap: policy.max_pass2_fallback_mutants,
        };
    }
    if pass1_baseline_ok
        && pass1_caught_plus_timeout > 0
        && !pass1_missed_details.is_empty()
        && let Some(target_re) = build_targeted_missed_mutants_regex(
            pass1_missed_details,
            DEFAULT_TARGETED_MUTANT_REGEX_MAX_CHARS,
        )
    {
        return Pass2Decision::RunTargetedCrateScoped {
            target_re,
            crate_filter: derive_crate_scoped_nextest_filter(touched_rs),
            skip_baseline: true,
        };
    }
    Pass2Decision::RunUnfilteredFallback
}

/// Idempotently merges `linker = "<windows_linker>"` under `[target.x86_64-pc-windows-msvc]`
/// while preserving all project-specific `rustflags`, `[build]`, Linux targets, and `[env]` (`SPEC_WT65` R1).
pub fn merge_cargo_config_windows_linker(
    existing_raw: Option<&str>,
    windows_linker: &str,
) -> Result<String, String> {
    let linker = windows_linker.trim();
    if linker.is_empty() || linker.chars().any(char::is_control) {
        return Err("[CARGO_CONFIG_INVALID_LINKER] Windows linker must be non-empty ASCII.".into());
    }
    let linker_line = format!("linker = \"{linker}\"");
    let Some(raw) = existing_raw else {
        return Ok(format!(
            "[target.x86_64-pc-windows-msvc]\n{linker_line}\n\n[env]\nRUST_BACKTRACE = \"1\"\n"
        ));
    };
    let normalized = raw.replace("\r\n", "\n");
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_win_section = false;
    let mut saw_win_section = false;
    let mut wrote_linker = false;

    for line in normalized.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_win_section && !wrote_linker {
                out_lines.push(linker_line.clone());
                wrote_linker = true;
            }
            in_win_section = trimmed == "[target.x86_64-pc-windows-msvc]";
            if in_win_section {
                saw_win_section = true;
            }
            out_lines.push(line.to_string());
            continue;
        }
        if in_win_section && trimmed.starts_with("linker") && trimmed.contains('=') {
            out_lines.push(linker_line.clone());
            wrote_linker = true;
            continue;
        }
        out_lines.push(line.to_string());
    }
    if in_win_section && !wrote_linker {
        out_lines.push(linker_line.clone());
    }
    if !saw_win_section {
        if !out_lines.is_empty() && !out_lines.last().is_some_and(|l| l.trim().is_empty()) {
            out_lines.push(String::new());
        }
        out_lines.push("[target.x86_64-pc-windows-msvc]".to_string());
        out_lines.push(linker_line);
    }
    let mut result = out_lines.join("\n");
    result.push('\n');
    Ok(result)
}

/// Checks whether `.cargo/config.toml` sets `linker = "<expected_linker>"` under `[target.x86_64-pc-windows-msvc]`.
pub fn cargo_config_has_windows_linker(raw: &str, expected_linker: &str) -> bool {
    let mut in_win_section = false;
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_win_section = trimmed == "[target.x86_64-pc-windows-msvc]";
            continue;
        }
        if in_win_section
            && let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == "linker"
        {
            let v_trim = v.trim();
            if v_trim.len() >= 2
                && v_trim.starts_with('"')
                && v_trim.ends_with('"')
                && &v_trim[1..v_trim.len() - 1] == expected_linker
            {
                return true;
            }
        }
    }
    false
}

fn simple_suffix_glob_matches(glob: &str, rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/").to_ascii_lowercase();
    let g = glob.trim().replace('\\', "/").to_ascii_lowercase();
    if let Some(suffix) = g.strip_prefix("**/") {
        if let Some(tail) = suffix.strip_prefix('*') {
            return norm.ends_with(tail);
        }
        return norm == suffix || norm.ends_with(&format!("/{suffix}"));
    }
    norm == g
}

/// Resolves whether `cargo-mutants` should wrap `rustc` with `sccache` (`CARGO_INCREMENTAL=0`) (`SPEC_WT65` R4).
///
/// Auto-enables when unset and `sccache` is on `PATH`; stays zero-dependency when absent; fails closed
/// if explicitly requested while missing (`MUTATION_SCCACHE_MISSING`) or given an invalid toggle value.
pub fn resolve_sccache_wrapper_mode(
    env_override: Option<&str>,
    sccache_available: bool,
) -> Result<bool, String> {
    let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(sccache_available);
    };
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => {
            if sccache_available {
                Ok(true)
            } else {
                Err("[MUTATION_SCCACHE_MISSING] `HARNESS_MUTANTS_SCCACHE` is enabled but `sccache` was not found on PATH.".into())
            }
        }
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!(
            "[MUTATION_INVALID_SCCACHE] `HARNESS_MUTANTS_SCCACHE` must be boolean (`true`/`false`), got `{other}`."
        )),
    }
}
```

### 2.4 Wiring in `crates/harness-core-pure/src/lib.rs` (Single Parser + Fail-Closed Skip-Baseline Merge)
1. Export `pub mod mutation_policy;`.
2. In `mutation_planner::merge_targeted_fallback_counts`:
   ```rust
   pub fn merge_targeted_fallback_counts(
       pass1_baseline_ok: bool,
       pass1_caught: usize,
       pass1_timeout: usize,
       pass1_missed: usize,
       pass1_unviable: usize,
       pass2_baseline_ok: bool,
       pass2_baseline_skipped: bool,
       pass2_caught: usize,
       pass2_timeout: usize,
       pass2_missed: usize,
       pass2_unviable: usize,
   ) -> Result<TargetedMergeSummary, String> {
       let effective_pass2_baseline =
           pass2_baseline_ok || (pass2_baseline_skipped && pass1_baseline_ok);
       if !effective_pass2_baseline {
           return Err(
               "[MUTATION_TARGETED_FALLBACK_BASELINE_FAILED] Pass-2 targeted baseline did not succeed."
                   .to_string(),
           );
       }
       // ... existing conservation checks unchanged ...
   ```
3. In `lint_ssot::parse_lint_ssot_baseline`: handle `"build_linker"` (`windows_msvc_linker`) and `"mutation_policy"` (`max_pass2_fallback_mutants`, `dal_a_core_crates`, `dal_a_protected_path_substrings`, `arid_exclude_file_globs`, `arid_exclude_fn_regexes`) using existing `parse_toml_quoted_string` / `parse_toml_usize` / `parse_toml_string_array`, then call `crate::mutation_policy::validate_mutation_policy(&mutation_policy)?`.
4. In `lint_ssot::RepoLintSsotInputs`: add `pub cargo_config_toml: Option<String>`.
5. In `lint_ssot::verify_repo_lint_ssot_contents`: when `let Some(ref linker) = baseline.build_linker`:
   ```rust
   let linker_ok = inputs.cargo_config_toml.as_deref().is_some_and(|raw| {
       crate::mutation_policy::cargo_config_has_windows_linker(raw, &linker.windows_msvc_linker)
   });
   if !linker_ok {
       violations.push(format!(
           "[LINT_SSOT_LINKER_DRIFT] `{repo_label}` .cargo/config.toml must set `[target.x86_64-pc-windows-msvc]` `linker = \"{}\"`.",
           linker.windows_msvc_linker
       ));
   }
   ```

### 2.5 Wiring in `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`
1. Cohesive options struct (keeps `build_cargo_mutants_invocation <= 8` params):
   ```rust
   /// Optional invocation controls for tiered exclusions, Pass-2 baseline skip, and opt-in copy-target (`SPEC_WT65`).
   #[derive(Debug, Clone, Default)]
   pub struct MutationInvocationOptions<'a> {
       pub exclude_globs: &'a [String],
       pub exclude_regexes: &'a [String],
       pub skip_baseline: bool,
       pub copy_target: bool,
   }
   ```
2. Forward `options.exclude_globs` & `options.exclude_regexes` to BOTH `discover_mutant_files_from_list_json` AND `build_cargo_mutants_invocation`.
3. In `merge_scoped_and_targeted_fallback_eval(pass1, pass2, pass2_baseline_skipped)`:
   ```rust
   let effective_pass2_baseline =
       pass2.baseline_ok || (pass2_baseline_skipped && pass1.baseline_ok);
   // ... pass into merge_targeted_fallback_counts ...
   baseline_ok: pass1.baseline_ok && effective_pass2_baseline,
   ```
4. Reset stale progress JSON right at start of `execute_cargo_mutants_once`:
   ```rust
   let reset_snap = compute_mutation_progress_snapshot(wt_id, 0, 0, 0, 0, 0, 0);
   let _reset = emit_mutation_progress_update(&reset_snap, false, &mut std::io::sink(), progress_json_path);
   ```
5. Include `"harness/config/lint_ssot_baseline.toml"` in `compute_mutation_cache_key_sha256` root file list.
6. Drive Pass #2 via `decide_pass2_fallback(...)`: on `FailFastBudgetExceeded { missed, cap }`, clear cache, push `Blocked` finding `MUTATION_PASS2_BUDGET_EXCEEDED` with top 15 missed locators + `.harness/mutants_out/missed.txt`, and return `Ok(())` immediately.

### 2.6 Wiring in `crates/nautilus-rust-harness/src/learning_release.rs`
1. In `execute_sync_governance_2pc` (`line 757`):
   - Add `"harness/config/lint_ssot_baseline.toml"` to `rel_cfg`.
   - Read `repo.harness_flow_root.join("harness/config/lint_ssot_baseline.toml")`, parse `BuildLinkerSsot`, and merge `proj_path.join(".cargo/config.toml")` using `merge_cargo_config_windows_linker` into `planned_writes`.
2. In `verify_lint_ssot_for_repo` (`line 867`): populate `cargo_config_toml: read_opt(".cargo/config.toml")?`.
3. In `test_wt62b` (`line 2711`): add `".cargo/config.toml"` to the copied root fixture list (zero weakened assertions).

---

## 3. Anti-Vacuous Unit Test Matrix (Kills Mutants on Pass #1)

| Test Case | Target Invariant | Exact Boundary / Mutant Killed |
| :--- | :--- | :--- |
| `test_wt65_single_parser_v110_and_policy_bounds` | `parse_lint_ssot_baseline` + `validate_mutation_policy` | Parses real `lint_ssot_baseline.toml` v1.1.0; tests `max_pass2_fallback_mutants` at `0` (err), `1` (ok), `100` (ok), `101` (err) — kills `<` vs `<=` and `>` vs `>=`. |
| `test_wt65_dal_a_glob_and_safety_regex_forbidden` | `resolve_dal_arid_exclusions` | Rejects globs touching any of 5 DAL-A crates (`nautilus-rust-harness`, `common-icd`, etc.), protected paths (`vault`, `guard`), AND regexes containing `redact`/`verify`/`fail_closed`; confirms verbatim `cargo mutants --list` line `::<impl fmt::Display for TreeDigest>::fmt` matches; confirms `full_override=true` yields empty exclusions. |
| `test_wt65_pass2_decisions_all_5_branches` | `decide_pass2_fallback` | Tests `SkipAlreadyPassing`, `SkipTimeoutSaturated`, `missed == cap` (`RunTargetedCrateScoped { skip_baseline: true }`) vs `missed == cap + 1` (`FailFastBudgetExceeded`), and `RunUnfilteredFallback` — kills `>` vs `>=`. |
| `test_wt65_merge_skip_baseline_fail_closed` | `merge_targeted_fallback_counts` & `merge_scoped_and_targeted_fallback_eval` | Tests `(pass1_ok=true, pass2_ok=false, skip=true) -> Ok(baseline_ok=true)` vs `(pass1_ok=false, pass2_ok=false, skip=true) -> Err` — kills `&&` vs `||` and prevents `MUTATION_BASELINE_MISSING`. |
| `test_wt65_crate_scoped_nextest_filter` | `derive_crate_scoped_nextest_filter` | Deduplicates sorted `package(a) | package(b)` and returns `None` on non-`crates/` or invalid chars. |
| `test_wt65_cargo_config_merger_preserves_crt_static` | `merge_cargo_config_windows_linker` + `cargo_config_has_windows_linker` | Feeds real `nautilus-rust-v2` `.cargo/config.toml`, asserts `linker = "rust-lld"` injected, `crt-static` + `x86-64-v3` + `[env]` preserved verbatim, and re-running is 100% idempotent. |
| `test_wt65_list_exclusions_progress_reset_and_cache` | `mutation_freeze_gate.rs` | Confirms `--exclude`/`--exclude-re`/`--baseline skip`/`--copy-target true` args, zeroing stale `43/208` progress JSON, cache invalidation on `lint_ssot_baseline.toml` edit, `MUTATION_INVALID_COPY_TARGET`, and all 5 `resolve_sccache_wrapper_mode` branches. |
| `test_wt65_2pc_sync_and_lint_ssot_linker_drift` | `learning_release.rs` | Confirms `verify_lint_ssot_for_repo` fails with `LINT_SSOT_LINKER_DRIFT` before 2PC sync, passes after 2PC sync, and preserves downstream `crt-static` rustflags (and `nautilus-v2` stays Zero-Touch). |

---

## 4. Optional Host Dev-Tooling Recommendation (Non-Blocking, Outside Harness SSOT)

To maximize local compile & refactor speed on Windows alongside `WT-65`'s built-in `rust-lld` + `rg` + `jq` + `codegraph` + `graphify` stack, the Owner may optionally install 3 lightweight Rust binaries (zero impact on CI or `harness-rust.cmd` portability):
```powershell
cargo binstall -y sccache fd-find ast-grep
```
- `sccache`: Automatically picked up by `WT-65` (`RUSTC_WRAPPER=sccache` + `CARGO_INCREMENTAL=0`) to share compiled crate caches across parallel `cargo-mutants` workers and worktrees.
- `fd`: Fast `.gitignore`-aware file finder.
- `ast-grep` (`sg`): Structural AST batch refactoring helper for upcoming multi-file lint migrations (e.g., `WT-70` on `D:\nautilus-rust-v2`).
