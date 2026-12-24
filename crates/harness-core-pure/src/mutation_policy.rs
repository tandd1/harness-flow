//! @module: HARNESS_CORE_PURE
//! @pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure zero-I/O Aerospace DAL-A exclusion guard, Google Arid-Node filter resolver, Anthropic Fail-Fast Pass-2 planner, sccache toggle resolver, and Windows rust-lld Cargo config merger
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
/// Unified 5-crate Aerospace DAL-A core safety list (`SPEC_WT65` R2, `RC-0A`).
pub const DEFAULT_DAL_A_CORE_CRATES: [&str; 5] = [
    "module-b-strategy-core",
    "module-e-risk-recon",
    "common-icd",
    "harness-core-pure",
    "nautilus-rust-harness",
];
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
            dal_a_core_crates: DEFAULT_DAL_A_CORE_CRATES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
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

/// Computes fail-closed effective Pass-2 baseline status (`SPEC_WT65` R3).
///
/// Permits `--baseline skip` (`pass2_baseline_skipped == true`) ONLY when Pass #1 already
/// proved a clean passing baseline (`pass1_baseline_ok == true`).
pub const fn effective_pass2_baseline_ok(
    pass1_baseline_ok: bool,
    pass2_baseline_ok: bool,
    pass2_baseline_skipped: bool,
) -> bool {
    pass2_baseline_ok || (pass2_baseline_skipped && pass1_baseline_ok)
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
    if windows_linker
        .chars()
        .any(|c| c.is_control() || c == '"' || c == '\\')
    {
        return Err("[CARGO_CONFIG_INVALID_LINKER] Windows linker must be non-empty ASCII.".into());
    }
    let linker = windows_linker.trim();
    if linker.is_empty() {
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
        if in_win_section
            && let Some((k, _)) = trimmed.split_once('=')
            && k.trim() == "linker"
        {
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
        if let Some((prefix, tail)) = suffix.split_once('*') {
            let file_name = norm.rsplit('/').next().unwrap_or(&norm);
            return file_name.starts_with(prefix) && file_name.ends_with(tail);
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
                Err(
                    "[MUTATION_SCCACHE_MISSING] `HARNESS_MUTANTS_SCCACHE` is enabled but `sccache` was not found on PATH."
                        .into(),
                )
            }
        }
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!(
            "[MUTATION_INVALID_SCCACHE] `HARNESS_MUTANTS_SCCACHE` must be boolean (`true`/`false`), got `{other}`."
        )),
    }
}

/// Parses opt-in `HARNESS_MUTANTS_COPY_TARGET` (`default = false`, fail-closed `[MUTATION_INVALID_COPY_TARGET]`, `SPEC_WT65` R4).
pub fn parse_opt_in_copy_target_env(raw: Option<&str>) -> Result<bool, String> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    match val.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!(
            "[MUTATION_INVALID_COPY_TARGET] `HARNESS_MUTANTS_COPY_TARGET` must be boolean (`true`/`false`), got `{other}`."
        )),
    }
}

/// Zero-token live progress snapshot for `cargo-mutants` runs (`SPEC_WT61A` R1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationProgressSnapshot {
    /// Active Worktree ID.
    pub wt_id: String,
    /// Number of mutants completed so far (`caught + missed + timeout + unviable`).
    pub done: usize,
    /// Total mutants planned in `mutants.json`.
    pub total: usize,
    /// Completion percentage clamped to `0..=100` (`0` when `total == 0`).
    pub pct: u8,
    /// Caught mutant count.
    pub caught: usize,
    /// Missed mutant count.
    pub missed: usize,
    /// Timeout mutant count.
    pub timeout: usize,
    /// Unviable mutant count.
    pub unviable: usize,
    /// Elapsed wall-clock seconds since spawn.
    pub elapsed_secs: u64,
    /// Estimated remaining seconds (`None` when `done == 0`, `done >= total`, or `elapsed_secs == 0`).
    pub eta_secs: Option<u64>,
}

/// Computes a bounded, div-by-zero-safe [`MutationProgressSnapshot`] (`SPEC_WT61A` R1.1, `L5_FAIL_CLOSED`).
pub fn compute_mutation_progress_snapshot(
    wt_id: &str,
    total: usize,
    caught: usize,
    missed: usize,
    timeout: usize,
    unviable: usize,
    elapsed_secs: u64,
) -> MutationProgressSnapshot {
    let done = caught
        .saturating_add(missed)
        .saturating_add(timeout)
        .saturating_add(unviable);
    let pct = if total == 0 {
        0
    } else {
        ((done.min(total).saturating_mul(100)) / total) as u8
    };
    let eta_secs = if done == 0 || done >= total || elapsed_secs == 0 {
        None
    } else {
        let remaining = (total - done) as u64;
        Some(remaining.saturating_mul(elapsed_secs) / (done as u64))
    };
    MutationProgressSnapshot {
        wt_id: wt_id.to_string(),
        done,
        total,
        pct,
        caught,
        missed,
        timeout,
        unviable,
        elapsed_secs,
        eta_secs,
    }
}

/// Formats a single in-place `\r` TTY progress frame with ANSI erase-to-EOL (`SPEC_WT61A` R1.2, `SPEC_WT61B` R1.3).
pub fn format_mutation_progress_tty(s: &MutationProgressSnapshot) -> String {
    let eta = match s.eta_secs {
        Some(secs) => format!(" (ETA ~{secs}s)"),
        None => String::new(),
    };
    format!(
        "\r⏳ [MUTATION] {}/{} ({}%) | caught={} missed={} timeout={} | {}s{}\x1b[K",
        s.done, s.total, s.pct, s.caught, s.missed, s.timeout, s.elapsed_secs, eta
    )
}

/// Returns whether a mutation progress update should be emitted for the current `(done, total)` pair.
pub fn should_emit_mutation_progress(
    is_tty: bool,
    last_seen: Option<(usize, usize)>,
    current: (usize, usize),
) -> bool {
    is_tty || last_seen != Some(current)
}

/// Deterministic Cargo/nextest target flag selection for `cargo-mutants` (`SPEC_WT71` R1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MutationCargoTargetFilter {
    /// Default fast library-only unit-test selection (`--lib`) when all touched crates have `[lib]`.
    #[default]
    LibOnly,
    /// Binary-only unit-test selection (`--bins`) when every touched crate lacks a `[lib]` target.
    BinsOnly,
    /// Unfiltered package default targets (`&[]`) when mixed lib + bin-only crates or bin entrypoints alongside libs are touched.
    DefaultTargets,
}

impl MutationCargoTargetFilter {
    /// Returns the extra target flags forwarded to `cargo nextest` (`run` and `list`).
    pub const fn nextest_target_args(self) -> &'static [&'static str] {
        match self {
            Self::LibOnly => &["--lib"],
            Self::BinsOnly => &["--bins"],
            Self::DefaultTargets => &[],
        }
    }
}

/// Returns `true` when a crate manifest declares `[lib]` or `src/lib.rs` exists on disk (`SPEC_WT71` R1).
pub fn crate_manifest_has_lib_target(cargo_toml: &str, src_lib_exists: bool) -> bool {
    if src_lib_exists {
        return true;
    }
    cargo_toml.lines().any(|line| {
        let code = line.split('#').next().unwrap_or_default().trim();
        code == "[lib]"
    })
}

/// Returns `true` when a repo-relative Rust source path is a binary entrypoint (`src/main.rs` or `src/bin/*.rs`).
pub fn is_rust_binary_entry_path(rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    norm == "src/main.rs"
        || norm.ends_with("/src/main.rs")
        || norm.starts_with("src/bin/")
        || norm.contains("/src/bin/")
}

/// Extracts sorted unique crate root paths (`crates/<name>` or `""` for root crate) from touched `.rs` paths.
pub fn extract_touched_crate_roots(touched_rs: &[String]) -> Vec<String> {
    let mut roots = BTreeSet::new();
    for raw in touched_rs {
        let norm = raw.trim().replace('\\', "/");
        let trimmed = norm.trim_start_matches("./");
        if let Some(rest) = trimmed.strip_prefix("crates/")
            && let Some((crate_dir, _)) = rest.split_once('/')
            && !crate_dir.is_empty()
        {
            roots.insert(format!("crates/{crate_dir}"));
        } else if trimmed.starts_with("src/") {
            roots.insert(String::new());
        }
    }
    roots.into_iter().collect()
}

/// Selects deterministic Cargo/nextest target flags from touched crates' `[lib]` presence and bin entrypoints (`SPEC_WT71` R1).
pub fn select_mutation_cargo_target_filter(
    touched_crate_has_lib: &[bool],
    any_touched_bin_rs: bool,
) -> MutationCargoTargetFilter {
    if touched_crate_has_lib.is_empty() {
        return MutationCargoTargetFilter::LibOnly;
    }
    let any_has_lib = touched_crate_has_lib.iter().any(|&has_lib| has_lib);
    let any_bin_only = touched_crate_has_lib.iter().any(|&has_lib| !has_lib);
    if !any_has_lib {
        MutationCargoTargetFilter::BinsOnly
    } else if any_bin_only || any_touched_bin_rs {
        MutationCargoTargetFilter::DefaultTargets
    } else {
        MutationCargoTargetFilter::LibOnly
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wt65_mutation_policy_dal_arid_pass2_and_linker_invariants() {
        // 1. Policy bounds: 0 (err), 1 (ok), 100 (ok), 101 (err)
        let mut pol = MutationPolicySsot::default();
        assert!(validate_mutation_policy(&pol).is_ok());
        pol.max_pass2_fallback_mutants = 0;
        assert!(
            validate_mutation_policy(&pol)
                .unwrap_err()
                .contains("MUTATION_POLICY_INVALID")
        );
        pol.max_pass2_fallback_mutants = 1;
        assert!(validate_mutation_policy(&pol).is_ok());
        pol.max_pass2_fallback_mutants = 100;
        assert!(validate_mutation_policy(&pol).is_ok());
        pol.max_pass2_fallback_mutants = 101;
        assert!(
            validate_mutation_policy(&pol)
                .unwrap_err()
                .contains("MUTATION_POLICY_INVALID")
        );

        // 2. DAL-A exclusion forbidden for core crates, protected paths, safety regexes, and touched DAL-A files
        let mut bad_crate = MutationPolicySsot::default();
        bad_crate
            .arid_exclude_file_globs
            .push("crates/common-icd/**".into());
        assert!(
            validate_mutation_policy(&bad_crate)
                .unwrap_err()
                .contains("MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN")
        );

        let mut bad_sub = MutationPolicySsot::default();
        bad_sub
            .arid_exclude_file_globs
            .push("**/vault_ui.rs".into());
        assert!(
            validate_mutation_policy(&bad_sub)
                .unwrap_err()
                .contains("MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN")
        );

        for forbidden_kw in ["fail_closed", "verify", "redact", "guard", "kill_switch"] {
            let mut bad_re = MutationPolicySsot::default();
            bad_re
                .arid_exclude_fn_regexes
                .push(format!("(?:^|::){forbidden_kw}_helper"));
            assert!(
                validate_mutation_policy(&bad_re)
                    .unwrap_err()
                    .contains("MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN"),
                "expected forbidden safety regex `{forbidden_kw}` to fail closed"
            );
        }

        let default_pol = MutationPolicySsot::default();
        assert!(is_dal_a_protected_path(
            "crates/common-icd/src/types.rs",
            &default_pol
        ));
        assert!(is_dal_a_protected_path(
            "crates/harness-core-pure/src/mutation_policy.rs",
            &default_pol
        ));
        assert!(is_dal_a_protected_path(
            "crates/ui-dash/src/risk_panel.rs",
            &default_pol
        ));
        assert!(!is_dal_a_protected_path(
            "crates/ui-dash/src/shared_dashboard_html.rs",
            &default_pol
        ));

        // Touched DAL-A file matching an arid glob MUST fail closed
        let touched_dal_html = vec!["crates/nautilus-rust-harness/src/report_html.rs".to_string()];
        assert!(
            resolve_dal_arid_exclusions(&touched_dal_html, &default_pol, false)
                .unwrap_err()
                .contains("MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN")
        );
        // Glob with prefix*tail (`**/living_architecture_html*.rs`) also caught on DAL-A crate
        let touched_dal_prefix =
            vec!["crates/nautilus-rust-harness/src/living_architecture_html_v2.rs".to_string()];
        assert!(
            resolve_dal_arid_exclusions(&touched_dal_prefix, &default_pol, false)
                .unwrap_err()
                .contains("MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN")
        );
        // Full override clears exclusions cleanly
        let full_res = resolve_dal_arid_exclusions(&touched_dal_html, &default_pol, true)
            .expect("full override");
        assert!(full_res.exclude_globs.is_empty());
        assert!(full_res.exclude_regexes.is_empty());

        // Non-DAL-A touched file resolves deterministic sorted exclusions (skipping blank items)
        let mut pol_with_blanks = MutationPolicySsot::default();
        pol_with_blanks.dal_a_core_crates.push(String::new());
        pol_with_blanks
            .dal_a_protected_path_substrings
            .push(String::new());
        pol_with_blanks.arid_exclude_file_globs.push("  ".into());
        pol_with_blanks.arid_exclude_fn_regexes.push("  ".into());
        assert!(!is_dal_a_protected_path(
            "crates/ui-dash/src/shared_dashboard_html.rs",
            &pol_with_blanks
        ));
        let non_dal_touched = vec!["crates/demo-ui/src/widget.rs".to_string()];
        let resolved = resolve_dal_arid_exclusions(&non_dal_touched, &pol_with_blanks, false)
            .expect("resolved");
        assert_eq!(resolved.exclude_globs.len(), 3);
        assert_eq!(resolved.exclude_regexes.len(), 4);
        assert!(
            resolved
                .exclude_regexes
                .iter()
                .any(|r| r == "::<impl .*Display for .*>::fmt")
        );
        // Exact non-wildcard glob check via simple_suffix_glob_matches
        let exact_pol = MutationPolicySsot {
            arid_exclude_file_globs: vec!["crates/demo/src/banner.rs".into()],
            ..MutationPolicySsot::default()
        };
        assert!(validate_mutation_policy(&exact_pol).is_ok());
        assert!(simple_suffix_glob_matches(
            "crates/demo/src/banner.rs",
            "crates/demo/src/banner.rs"
        ));
        assert!(!simple_suffix_glob_matches(
            "crates/demo/src/banner.rs",
            "crates/demo/src/other.rs"
        ));
        assert!(simple_suffix_glob_matches(
            "**/shared_dashboard_html.rs",
            "shared_dashboard_html.rs"
        ));
        assert!(simple_suffix_glob_matches(
            "**/shared_dashboard_html.rs",
            "crates/ui/src/shared_dashboard_html.rs"
        ));

        // 3. Crate-scoped nextest filter derivation
        assert_eq!(derive_crate_scoped_nextest_filter(&[]), None);
        assert_eq!(
            derive_crate_scoped_nextest_filter(&[
                "crates/b-crate/src/x.rs".into(),
                "crates/a_crate/src/y.rs".into(),
                "crates/a_crate/src/z.rs".into(),
            ]),
            Some("package(a_crate) | package(b-crate)".to_string())
        );
        assert_eq!(
            derive_crate_scoped_nextest_filter(&["scripts/helper.rs".into()]),
            None
        );
        assert_eq!(
            derive_crate_scoped_nextest_filter(&["crates/bad!pkg/src/x.rs".into()]),
            None
        );

        // 4. decide_pass2_fallback all 5 branches + exact boundary cap vs cap+1
        let details = vec!["crates/demo/src/a.rs:10: replace `f` -> `true`".to_string()];
        let touched = vec!["crates/demo/src/a.rs".to_string()];
        assert_eq!(
            decide_pass2_fallback(true, false, true, 10, 0, &[], &touched, &default_pol),
            Pass2Decision::SkipAlreadyPassing
        );
        assert_eq!(
            decide_pass2_fallback(false, true, true, 1, 5, &details, &touched, &default_pol),
            Pass2Decision::SkipTimeoutSaturated
        );
        assert_eq!(
            decide_pass2_fallback(false, false, true, 10, 31, &details, &touched, &default_pol),
            Pass2Decision::FailFastBudgetExceeded {
                missed: 31,
                cap: 30
            }
        );
        assert_eq!(
            decide_pass2_fallback(false, false, true, 10, 30, &details, &touched, &default_pol),
            Pass2Decision::RunTargetedCrateScoped {
                target_re: r"crates/demo/src/a\.rs:10:".to_string(),
                crate_filter: Some("package(demo)".to_string()),
                skip_baseline: true,
            }
        );
        // Pass-1 baseline false -> unfiltered fallback (NOT fail-fast budget)
        assert_eq!(
            decide_pass2_fallback(
                false,
                false,
                false,
                10,
                40,
                &details,
                &touched,
                &default_pol
            ),
            Pass2Decision::RunUnfilteredFallback
        );
        // Zero caught+timeout -> unfiltered fallback
        assert_eq!(
            decide_pass2_fallback(false, false, true, 0, 1, &details, &touched, &default_pol),
            Pass2Decision::RunUnfilteredFallback
        );

        // 5. effective_pass2_baseline_ok 8-case truth table
        assert!(effective_pass2_baseline_ok(true, true, false));
        assert!(effective_pass2_baseline_ok(false, true, false));
        assert!(effective_pass2_baseline_ok(true, false, true));
        assert!(!effective_pass2_baseline_ok(false, false, true));
        assert!(!effective_pass2_baseline_ok(true, false, false));
        assert!(!effective_pass2_baseline_ok(false, false, false));

        // 6. merge_cargo_config_windows_linker preserves crt-static & x86-64-v3 + idempotent
        let trading_cfg = concat!(
            "[target.x86_64-pc-windows-msvc]\n",
            "rustflags = [\"-C\", \"target-feature=+crt-static\"]\n\n",
            "[target.x86_64-unknown-linux-gnu]\n",
            "rustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n\n",
            "[env]\n",
            "RUST_BACKTRACE = \"1\"\n",
        );
        assert!(!cargo_config_has_windows_linker(trading_cfg, "rust-lld"));
        let merged = merge_cargo_config_windows_linker(Some(trading_cfg), "rust-lld")
            .expect("merge windows linker");
        assert!(cargo_config_has_windows_linker(&merged, "rust-lld"));
        assert!(merged.contains("target-feature=+crt-static"));
        assert!(merged.contains("target-cpu=x86-64-v3"));
        assert!(merged.contains("RUST_BACKTRACE = \"1\""));
        let merged_again =
            merge_cargo_config_windows_linker(Some(&merged), "rust-lld").expect("idempotent");
        assert_eq!(merged, merged_again);

        // Replacing an old linker value in-place
        let old_linker = "[target.x86_64-pc-windows-msvc]\nlinker = \"link.exe\"\n";
        let replaced =
            merge_cargo_config_windows_linker(Some(old_linker), "rust-lld").expect("replace");
        assert!(cargo_config_has_windows_linker(&replaced, "rust-lld"));
        assert!(!replaced.contains("link.exe"));

        // Appending missing Windows section + fresh file creation + invalid linker rejection
        let env_only = "[env]\nRUST_BACKTRACE = \"1\"\n";
        let appended =
            merge_cargo_config_windows_linker(Some(env_only), "rust-lld").expect("append");
        assert!(cargo_config_has_windows_linker(&appended, "rust-lld"));
        assert!(appended.contains("RUST_BACKTRACE = \"1\""));

        let fresh = merge_cargo_config_windows_linker(None, "rust-lld").expect("fresh");
        assert!(cargo_config_has_windows_linker(&fresh, "rust-lld"));
        assert!(merge_cargo_config_windows_linker(None, "   ").is_err());
        assert!(merge_cargo_config_windows_linker(None, "rust-lld\n").is_err());
        assert!(!cargo_config_has_windows_linker(
            "[target.x86_64-unknown-linux-gnu]\nlinker = \"rust-lld\"\n",
            "rust-lld"
        ));

        // 7. resolve_sccache_wrapper_mode all 5 states
        assert_eq!(resolve_sccache_wrapper_mode(None, true), Ok(true));
        assert_eq!(resolve_sccache_wrapper_mode(None, false), Ok(false));
        assert_eq!(resolve_sccache_wrapper_mode(Some("  "), true), Ok(true));
        assert_eq!(resolve_sccache_wrapper_mode(Some("false"), true), Ok(false));
        assert_eq!(resolve_sccache_wrapper_mode(Some("0"), true), Ok(false));
        assert_eq!(resolve_sccache_wrapper_mode(Some("true"), true), Ok(true));
        assert_eq!(resolve_sccache_wrapper_mode(Some("1"), true), Ok(true));
        assert!(
            resolve_sccache_wrapper_mode(Some("true"), false)
                .unwrap_err()
                .contains("MUTATION_SCCACHE_MISSING")
        );
        assert!(
            resolve_sccache_wrapper_mode(Some("turbo"), true)
                .unwrap_err()
                .contains("MUTATION_INVALID_SCCACHE")
        );

        // 8. parse_opt_in_copy_target_env & MutationProgressSnapshot boundary checks (kills Pass-1 mutants)
        assert_eq!(parse_opt_in_copy_target_env(None), Ok(false));
        assert_eq!(parse_opt_in_copy_target_env(Some(" ")), Ok(false));
        assert_eq!(parse_opt_in_copy_target_env(Some("true")), Ok(true));
        assert_eq!(parse_opt_in_copy_target_env(Some("false")), Ok(false));
        assert!(
            parse_opt_in_copy_target_env(Some("bad"))
                .unwrap_err()
                .contains("MUTATION_INVALID_COPY_TARGET")
        );
        let z = compute_mutation_progress_snapshot("WT-65", 0, 0, 0, 0, 0, 10);
        assert_eq!((z.done, z.pct, z.eta_secs), (0, 0, None));
        let mid = compute_mutation_progress_snapshot("WT-65", 10, 2, 1, 1, 0, 20);
        assert_eq!((mid.done, mid.pct, mid.eta_secs), (4, 40, Some(30)));
        assert_eq!(
            format_mutation_progress_tty(&mid),
            "\r⏳ [MUTATION] 4/10 (40%) | caught=2 missed=1 timeout=1 | 20s (ETA ~30s)\x1b[K"
        );
        let fin = compute_mutation_progress_snapshot("WT-65", 10, 10, 0, 0, 0, 20);
        assert_eq!((fin.done, fin.pct, fin.eta_secs), (10, 100, None));
        assert!(!format_mutation_progress_tty(&fin).contains("ETA"));
        let zero_t = compute_mutation_progress_snapshot("WT-65", 10, 4, 0, 0, 0, 0);
        assert_eq!(zero_t.eta_secs, None);
        assert!(should_emit_mutation_progress(true, Some((1, 2)), (1, 2)));
        assert!(!should_emit_mutation_progress(false, Some((1, 2)), (1, 2)));
        assert!(should_emit_mutation_progress(false, Some((1, 2)), (2, 2)));
    }

    #[test]
    fn test_wt66_merge_cargo_config_rejects_quote_and_backslash() {
        for unsafe_linker in ["rust\"lld", "rust\\lld", "rust-lld\r"] {
            let err = merge_cargo_config_windows_linker(None, unsafe_linker)
                .expect_err("quote/backslash/control linker must fail closed");
            assert!(err.contains("CARGO_CONFIG_INVALID_LINKER"));
        }
    }

    #[test]
    fn test_wt71_bin_only_and_mixed_mutation_target_filter() {
        assert_eq!(
            MutationCargoTargetFilter::default(),
            MutationCargoTargetFilter::LibOnly
        );
        assert_eq!(
            MutationCargoTargetFilter::LibOnly.nextest_target_args(),
            &["--lib"]
        );
        assert_eq!(
            MutationCargoTargetFilter::BinsOnly.nextest_target_args(),
            &["--bins"]
        );
        assert!(
            MutationCargoTargetFilter::DefaultTargets
                .nextest_target_args()
                .is_empty()
        );

        let bin_only_toml = "[package]\nname = \"nautilus-rust-node\"\n# [lib]\n[[bin]]\nname = \"arch_doc_sync\"\n";
        assert!(!crate_manifest_has_lib_target(bin_only_toml, false));
        assert!(crate_manifest_has_lib_target(bin_only_toml, true));
        assert!(crate_manifest_has_lib_target(
            "[package]\n[lib]\npath = \"src/custom.rs\"\n",
            false
        ));

        assert!(is_rust_binary_entry_path(
            "crates/nautilus-rust-node/src/bin/arch_doc_sync.rs"
        ));
        assert!(is_rust_binary_entry_path(
            "crates/nautilus-rust-node/src/main.rs"
        ));
        assert!(is_rust_binary_entry_path("src/main.rs"));
        assert!(is_rust_binary_entry_path("src/bin/tool.rs"));
        assert!(!is_rust_binary_entry_path("crates/common-icd/src/lib.rs"));

        let roots = extract_touched_crate_roots(&[
            "crates/nautilus-rust-node/src/bin/arch_doc_sync.rs".into(),
            "crates/module-a/src/feed.rs".into(),
            "src/main.rs".into(),
        ]);
        assert_eq!(
            roots,
            vec![
                "".to_string(),
                "crates/module-a".to_string(),
                "crates/nautilus-rust-node".to_string()
            ]
        );

        assert_eq!(
            select_mutation_cargo_target_filter(&[], false),
            MutationCargoTargetFilter::LibOnly
        );
        assert_eq!(
            select_mutation_cargo_target_filter(&[true], false),
            MutationCargoTargetFilter::LibOnly
        );
        assert_eq!(
            select_mutation_cargo_target_filter(&[false], true),
            MutationCargoTargetFilter::BinsOnly
        );
        assert_eq!(
            select_mutation_cargo_target_filter(&[false, false], false),
            MutationCargoTargetFilter::BinsOnly
        );
        assert_eq!(
            select_mutation_cargo_target_filter(&[true, false], true),
            MutationCargoTargetFilter::DefaultTargets
        );
        assert_eq!(
            select_mutation_cargo_target_filter(&[true], true),
            MutationCargoTargetFilter::DefaultTargets
        );
    }
}
