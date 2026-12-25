//! @module: HARNESS_CORE_PURE
//! @pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure zero-I/O 2-lane policy graduation classifier, declarative AST YAML manifest validator, per-file incremental mutation cache planner, and ephemeral temp-root guard
//! @q2_coupling: Upstream(nautilus-rust-harness: ast_policy_gate.rs, learning_loop_engine.rs, telemetry_soak_gate.rs, mutation_freeze_gate.rs, learning_release.rs) -> Downstream(std, serde, serde_json; zero filesystem/process/network I/O)
//! @q3_bounds: Zero I/O, zero external YAML crates; strict fail-closed validation on empty rule fields, zero-viable or missed per-file cache entries, and module-stem coupling invalidation
//! @q4_test: crates/harness-core-pure/src/policy_graduation.rs::test_wt72_policy_graduation_and_per_file_cache_invariants

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// DO-178C PDI-vs-EOC upgrade lane for recurring defect graduation (`REQ-WT72-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UpgradeLane {
    /// Declarative policy/config/AST rule applied immediately without rebuilding `NRH-*.exe`.
    #[serde(rename = "HOT_POLICY_NOW")]
    HotPolicyNow,
    /// Rust engine, CLI, schema, or mutation runner change requiring next `NRH` binary release.
    #[serde(rename = "COMPILED_ENGINE_NEXT")]
    CompiledEngineNext,
}

impl UpgradeLane {
    /// Returns the canonical serialized wire identifier (`HOT_POLICY_NOW` or `COMPILED_ENGINE_NEXT`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HotPolicyNow => "HOT_POLICY_NOW",
            Self::CompiledEngineNext => "COMPILED_ENGINE_NEXT",
        }
    }

    /// Parses a canonical upgrade lane string (`L5_FAIL_CLOSED`: returns `None` on unknown values).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "HOT_POLICY_NOW" => Some(Self::HotPolicyNow),
            "COMPILED_ENGINE_NEXT" => Some(Self::CompiledEngineNext),
            _ => None,
        }
    }
}

fn is_hot_policy_gate_type(gate: &str) -> bool {
    gate.starts_with("harness_invariants.json::")
        || gate.starts_with("ast_rules::")
        || gate.starts_with("config_policy::")
        || gate.starts_with("regex_policy::")
        || matches!(gate, "config_policy" | "regex_policy" | "ast_rule")
}

/// Classifies a recurring defect candidate into `HOT_POLICY_NOW` (PDI) vs `COMPILED_ENGINE_NEXT` (EOC)
/// and synthesizes an actionable fail-closed remediation hint (`REQ-WT72-01`).
pub fn classify_upgrade_lane(
    recommended_gate_type: &str,
    target_left_stage: &str,
    symptom: &str,
    root_cause: &str,
) -> (UpgradeLane, String) {
    let gate = recommended_gate_type.trim();
    let stage = target_left_stage.trim();
    let combined = format!("{symptom} {root_cause}").to_ascii_lowercase();

    if is_hot_policy_gate_type(gate) {
        let hint = if gate == "harness_invariants.json::required_call_edges" {
            "Promote a `required_call_edges` PDI entry via `--promote-policy <GRAD-ID>` so Stage 1 verifies the canonical helper is wired into production execution.".to_string()
        } else if combined.contains("unwrap") || combined.contains("fallback") {
            "Promote a declarative AST/config/regex PDI rule (`--promote-policy <GRAD-ID>`) and replace silent fallback/unwrap with explicit fail-closed `Result` propagation (`?`).".to_string()
        } else if combined.contains("hardcod") {
            "Promote a forbidden-pattern PDI rule (`--promote-policy <GRAD-ID>`) and load the value from verified SSOT config/env instead of hardcoding literals.".to_string()
        } else {
            "Promote a declarative PDI rule via `--promote-policy <GRAD-ID>` (Tricorder dry-run gated) to block this anti-pattern at Stage 1 without rebuilding NRH.".to_string()
        };
        return (UpgradeLane::HotPolicyNow, hint);
    }

    let hint = match (gate, stage) {
        ("mutation_policy_or_test_fixture", _) | (_, "STAGE_3_MUTATION_GATE") => {
            "Add targeted local unit tests covering safety guard branches and schedule any `cargo-mutants` runner policy enhancements in the next `NRH` binary release (`COMPILED_ENGINE_NEXT`).".to_string()
        }
        ("cli_precheck_fail_closed", _) => {
            "Wire an explicit fail-closed CLI pre-check in `nautilus-rust-harness` (Stage 1/2) in the next `NRH` binary release (`COMPILED_ENGINE_NEXT`).".to_string()
        }
        _ => {
            "Implement a deterministic compiled check in `nautilus-rust-harness` (e.g., `quality_audit.rs` or `semantic_gates.rs`) in the next `NRH` binary release (`COMPILED_ENGINE_NEXT`).".to_string()
        }
    };
    (UpgradeLane::CompiledEngineNext, hint)
}

/// Validated declarative `ast-grep` rule manifest (`configs/gates/ast_rules/*.yml`, `REQ-WT72-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstRuleSpec {
    /// Stable rule identifier (e.g. `no-silent-ok-unwrap-or-default`).
    pub id: String,
    /// Target `ast-grep` language (e.g. `Rust`).
    pub language: String,
    /// Severity (`error` or `warning`).
    pub severity: String,
    /// Diagnostic violation message.
    pub message: String,
    /// Actionable remediation hint (from `metadata.remediation_hint` or `note`).
    pub remediation_hint: String,
    /// Raw non-empty `rule:` YAML block.
    pub rule_block: String,
    /// Optional positive fixture snippets that MUST match.
    pub must_match: Vec<String>,
    /// Optional negative fixture snippets that MUST NOT match.
    pub must_not_match: Vec<String>,
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        let inner = &trimmed[1..trimmed.len() - 1];
        if trimmed.starts_with('"') {
            return inner
                .replace("\\\"", "\"")
                .replace("\\n", "\n")
                .replace("\\\\", "\\");
        }
        return inner.replace("''", "'");
    }
    trimmed.to_string()
}

fn is_valid_rule_yaml_line(trimmed: &str) -> bool {
    if let Some(item) = trimmed.strip_prefix("- ") {
        return !item.trim().is_empty();
    }
    if let Some((k, _)) = trimmed.split_once(':') {
        let key = k.trim();
        return !key.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    }
    false
}

/// Pure-std fail-closed parser & validator for `configs/gates/ast_rules/*.yml` (`REQ-WT72-02`).
pub fn parse_ast_rule_yaml(raw: &str) -> Result<AstRuleSpec, String> {
    let mut id = String::new();
    let mut language = String::new();
    let mut severity = String::new();
    let mut message = String::new();
    let mut note = String::new();
    let mut remediation_hint = String::new();
    let mut rule_lines: Vec<String> = Vec::new();
    let mut must_match: Vec<String> = Vec::new();
    let mut must_not_match: Vec<String> = Vec::new();
    let mut seen_top_keys: BTreeSet<String> = BTreeSet::new();
    let mut seen_meta_keys: BTreeSet<String> = BTreeSet::new();

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Top,
        Metadata,
        Rule,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum MetaList {
        None,
        MustMatch,
        MustNotMatch,
    }

    let mut section = Section::Top;
    let mut meta_list = MetaList::None;

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len().saturating_sub(line.trim_start().len());
        if line.as_bytes()[..indent].contains(&b'\t') {
            return Err(format!(
                "[AST_RULE_YAML_INVALID] Tab indentation is forbidden in YAML line `{trimmed}`."
            ));
        }
        if indent == 0 {
            meta_list = MetaList::None;
            let Some((key, val)) = trimmed.split_once(':') else {
                return Err(format!(
                    "[AST_RULE_YAML_INVALID] Malformed top-level YAML line `{trimmed}`."
                ));
            };
            let k = key.trim();
            let v = unquote_yaml_scalar(val);
            if !seen_top_keys.insert(k.to_string()) {
                return Err(format!(
                    "[AST_RULE_YAML_INVALID] Duplicate top-level key `{k}`."
                ));
            }
            match k {
                "id" => {
                    section = Section::Top;
                    id = v;
                }
                "language" => {
                    section = Section::Top;
                    language = v;
                }
                "severity" => {
                    section = Section::Top;
                    severity = v;
                }
                "message" => {
                    section = Section::Top;
                    message = v;
                }
                "note" => {
                    section = Section::Top;
                    note = v;
                }
                "remediation_hint" => {
                    section = Section::Top;
                    remediation_hint = v;
                }
                "metadata" => {
                    if !v.is_empty() {
                        return Err(format!(
                            "[AST_RULE_YAML_INVALID] `metadata` must be a block mapping, found `{v}`."
                        ));
                    }
                    section = Section::Metadata;
                }
                "rule" => {
                    section = Section::Rule;
                    if !v.is_empty() {
                        if !is_valid_rule_yaml_line(&v) {
                            return Err(format!(
                                "[AST_RULE_YAML_INVALID] Malformed inline `rule` expression `{v}`."
                            ));
                        }
                        rule_lines.push(v);
                    }
                }
                _ => {
                    return Err(format!(
                        "[AST_RULE_YAML_INVALID] Unrecognized top-level key `{k}`."
                    ));
                }
            }
            continue;
        }

        if indent < 2 {
            return Err(format!(
                "[AST_RULE_YAML_INVALID] Invalid indentation ({indent}) for line `{trimmed}`."
            ));
        }

        match section {
            Section::Rule => {
                if !is_valid_rule_yaml_line(trimmed) {
                    return Err(format!(
                        "[AST_RULE_YAML_INVALID] Malformed `rule` YAML line `{trimmed}`."
                    ));
                }
                rule_lines.push(trimmed.to_string());
            }
            Section::Metadata => {
                if trimmed.starts_with('-') {
                    let Some(item) = trimmed.strip_prefix("- ") else {
                        return Err(format!(
                            "[AST_RULE_YAML_INVALID] Malformed metadata list item `{trimmed}`."
                        ));
                    };
                    let parsed = unquote_yaml_scalar(item);
                    if parsed.is_empty() {
                        return Err(
                            "[AST_RULE_YAML_INVALID] Empty metadata list item is forbidden."
                                .to_string(),
                        );
                    }
                    match meta_list {
                        MetaList::MustMatch => must_match.push(parsed),
                        MetaList::MustNotMatch => must_not_match.push(parsed),
                        MetaList::None => {
                            return Err(format!(
                                "[AST_RULE_YAML_INVALID] Unexpected list item `{trimmed}` outside `must_match`/`must_not_match`."
                            ));
                        }
                    }
                } else if let Some((k, val)) = trimmed.split_once(':') {
                    let key = k.trim();
                    let v = unquote_yaml_scalar(val);
                    if !seen_meta_keys.insert(key.to_string()) {
                        return Err(format!(
                            "[AST_RULE_YAML_INVALID] Duplicate metadata key `{key}`."
                        ));
                    }
                    match key {
                        "remediation_hint" => {
                            meta_list = MetaList::None;
                            if v.is_empty() {
                                return Err(
                                    "[AST_RULE_YAML_INVALID] `metadata.remediation_hint` must be non-empty."
                                        .to_string(),
                                );
                            }
                            remediation_hint = v;
                        }
                        "must_match" => {
                            if v == "[]" {
                                meta_list = MetaList::None;
                            } else {
                                meta_list = MetaList::MustMatch;
                                if !v.is_empty() {
                                    must_match.push(v);
                                }
                            }
                        }
                        "must_not_match" => {
                            if v == "[]" {
                                meta_list = MetaList::None;
                            } else {
                                meta_list = MetaList::MustNotMatch;
                                if !v.is_empty() {
                                    must_not_match.push(v);
                                }
                            }
                        }
                        _ => {
                            return Err(format!(
                                "[AST_RULE_YAML_INVALID] Unrecognized metadata key `{key}`."
                            ));
                        }
                    }
                } else {
                    return Err(format!(
                        "[AST_RULE_YAML_INVALID] Malformed metadata line `{trimmed}`."
                    ));
                }
            }
            Section::Top => {
                return Err(format!(
                    "[AST_RULE_YAML_INVALID] Unexpected indented line `{trimmed}` outside `metadata`/`rule`."
                ));
            }
        }
    }

    if remediation_hint.trim().is_empty() && !note.trim().is_empty() {
        remediation_hint = note;
    }

    if id.trim().is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "[AST_RULE_YAML_INVALID] Missing or invalid `id` (`{id}`); expected non-empty ASCII alphanumeric/`-`/`_`."
        ));
    }
    if !matches!(
        language.trim(),
        "Rust" | "rust" | "Sql" | "sql" | "Toml" | "toml"
    ) {
        return Err(format!(
            "[AST_RULE_YAML_INVALID] Unsupported or missing `language` (`{language}`) in rule `{id}`."
        ));
    }
    let sev_lower = severity.trim().to_ascii_lowercase();
    if !matches!(sev_lower.as_str(), "error" | "warning") {
        return Err(format!(
            "[AST_RULE_YAML_INVALID] Invalid `severity` (`{severity}`) in rule `{id}`; expected `error` or `warning`."
        ));
    }
    if message.trim().is_empty() {
        return Err(format!(
            "[AST_RULE_YAML_INVALID] Missing required `message` in rule `{id}`."
        ));
    }
    if remediation_hint.trim().is_empty() {
        return Err(format!(
            "[AST_RULE_YAML_INVALID] Missing required `remediation_hint` (or `note`) in rule `{id}`."
        ));
    }
    let rule_block = rule_lines.join("\n");
    if rule_block.trim().is_empty() {
        return Err(format!(
            "[AST_RULE_YAML_INVALID] Missing required non-empty `rule:` block in rule `{id}`."
        ));
    }

    Ok(AstRuleSpec {
        id,
        language,
        severity: sev_lower,
        message,
        remediation_hint,
        rule_block,
        must_match,
        must_not_match,
    })
}

/// Schema version for per-file incremental mutation cache (`REQ-WT72-04`).
pub const PER_FILE_MUTATION_CACHE_SCHEMA_VERSION: &str = "per_file_mutation_cache_v1";

/// Verified per-file mutation test result bound to blob, diff-hunk, and workspace env digests (`REQ-WT72-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerFileMutationEntry {
    /// Normalized repo-relative path (e.g. `crates/nautilus-rust-harness/src/c3_evaluator.rs`).
    pub relative_path: String,
    /// SHA-256 hex digest of the entire current file bytes.
    pub file_blob_sha256: String,
    /// SHA-256 hex digest of this file's unified diff section.
    pub diff_hunk_sha256: String,
    /// SHA-256 hex digest of workspace manifests, lockfile, toolchain, nextest/cargo config, and `tests/**`.
    pub workspace_env_sha256: String,
    /// Total viable mutants evaluated in this file (`caught + timeout + missed`).
    pub total_viable: usize,
    /// Caught mutants in this file.
    pub caught: usize,
    /// Timed-out mutants in this file.
    pub timeout: usize,
    /// Missed mutants in this file (MUST be `0` to be eligible for incremental reuse).
    pub missed: usize,
    /// Unviable mutants in this file.
    pub unviable: usize,
    /// Missed safety-branch mutants in this file (MUST be `0` to be eligible for incremental reuse).
    pub safety_branch_missed_count: usize,
}

/// Persisted per-file mutation cache container stored under `.harness/mutation_per_file_cache_<wt>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerFileMutationCache {
    /// Must equal [`PER_FILE_MUTATION_CACHE_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Worktree ID (e.g. `WT-72`).
    pub wt_id: String,
    /// Map of normalized relative path -> verified per-file entry.
    pub entries: BTreeMap<String, PerFileMutationEntry>,
}

/// Splits a git unified diff (`diff --git a/<path> b/<path>`) into per-file sections (`REQ-WT72-04`).
pub fn split_unified_diff_by_file(diff_patch: &str) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    let mut current_path: Option<String> = None;
    let mut current_buf = String::new();

    for line in diff_patch.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(prev) = current_path.take()
                && !current_buf.is_empty()
            {
                map.entry(prev).or_default().push_str(&current_buf);
                current_buf.clear();
            }
            if let Some((_, b_part)) = rest.trim_end().split_once(" b/") {
                current_path = Some(b_part.trim().replace('\\', "/"));
            }
        }
        if current_path.is_some() {
            current_buf.push_str(line);
        }
    }
    if let Some(prev) = current_path
        && !current_buf.is_empty()
    {
        map.entry(prev).or_default().push_str(&current_buf);
    }
    map
}

/// Extracts a normalized Rust module stem from a relative path (e.g. `crates/a/src/foo.rs` -> `foo`).
pub fn rust_module_stem(rel_path: &str) -> Option<String> {
    let norm = rel_path.trim().replace('\\', "/");
    let file_name = norm.rsplit('/').next()?;
    let stem = file_name.strip_suffix(".rs")?;
    if stem.is_empty() {
        return None;
    }
    Some(stem.to_string())
}

fn is_shared_crate_root_module(rel_path: &str) -> bool {
    matches!(
        rust_module_stem(rel_path).as_deref(),
        Some("lib" | "mod" | "config" | "domain")
    )
}

fn contains_identifier_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric() && bytes[abs - 1] != b'_';
        let right_idx = abs + nlen;
        let right_ok = right_idx >= bytes.len()
            || !bytes[right_idx].is_ascii_alphanumeric() && bytes[right_idx] != b'_';
        if left_ok && right_ok {
            return true;
        }
        start = abs + nlen;
    }
    false
}

/// Fail-closed partition of `touched_rs` into `(reusable_cached_entries, files_to_mutate)` (`REQ-WT72-04`).
///
/// Reuses a cached entry `F` ONLY WHEN:
/// 1. `F.file_blob_sha256`, `F.diff_hunk_sha256`, and `F.workspace_env_sha256` match verbatim;
/// 2. `F.total_viable > 0`, `F.missed == 0`, `F.safety_branch_missed_count == 0`, and
///    `F.caught + F.timeout + F.missed == F.total_viable`;
/// 3. No shared crate-root module (`lib.rs`, `mod.rs`, `config.rs`, `domain.rs`) changed; AND
/// 4. Conservative module-stem dependency check confirms `F`'s source text does not reference
///    any changed file's module stem (iterated to fixed point).
pub fn select_reusable_per_file_entries(
    touched_rs: &[String],
    cached: &BTreeMap<String, PerFileMutationEntry>,
    current_blob_hashes: &BTreeMap<String, String>,
    current_hunk_hashes: &BTreeMap<String, String>,
    current_sources: &BTreeMap<String, String>,
    current_workspace_env_sha256: &str,
) -> (Vec<PerFileMutationEntry>, Vec<String>) {
    let mut norm_touched: Vec<String> = touched_rs
        .iter()
        .map(|p| p.trim().replace('\\', "/"))
        .filter(|p| !p.is_empty())
        .collect();
    norm_touched.sort();
    norm_touched.dedup();

    if current_workspace_env_sha256.trim().is_empty() {
        return (Vec::new(), norm_touched);
    }

    let mut initially_reusable: BTreeMap<String, PerFileMutationEntry> = BTreeMap::new();
    let mut changed_set: BTreeSet<String> = BTreeSet::new();

    for path in &norm_touched {
        let valid_hit = cached.get(path).filter(|entry| {
            let blob_ok = current_blob_hashes
                .get(path)
                .is_some_and(|h| !h.is_empty() && h == &entry.file_blob_sha256);
            let hunk_ok = current_hunk_hashes
                .get(path)
                .is_some_and(|h| !h.is_empty() && h == &entry.diff_hunk_sha256);
            let env_ok = entry.workspace_env_sha256 == current_workspace_env_sha256;
            let counts_ok = entry.total_viable > 0
                && entry.missed == 0
                && entry.safety_branch_missed_count == 0
                && entry
                    .caught
                    .saturating_add(entry.timeout)
                    .saturating_add(entry.missed)
                    == entry.total_viable;
            blob_ok && hunk_ok && env_ok && counts_ok
        });
        if let Some(entry) = valid_hit {
            initially_reusable.insert(path.clone(), entry.clone());
        } else {
            changed_set.insert(path.clone());
        }
    }

    // Shared crate root change conservatively invalidates all cached entries (fail-closed).
    if changed_set.iter().any(|p| is_shared_crate_root_module(p)) {
        return (Vec::new(), norm_touched);
    }

    // Fixed-point conservative module-stem invalidation: if candidate F references any changed stem,
    // move F into changed_set and propagate.
    loop {
        let changed_stems: Vec<String> = changed_set
            .iter()
            .filter_map(|p| rust_module_stem(p))
            .collect();
        let mut newly_invalidated: Vec<String> = Vec::new();
        for path in initially_reusable.keys() {
            let Some(src) = current_sources.get(path) else {
                newly_invalidated.push(path.clone());
                continue;
            };
            if changed_stems
                .iter()
                .any(|stem| contains_identifier_token(src, stem))
            {
                newly_invalidated.push(path.clone());
            }
        }
        if newly_invalidated.is_empty() {
            break;
        }
        for path in newly_invalidated {
            initially_reusable.remove(&path);
            changed_set.insert(path);
        }
    }

    let reusable: Vec<PerFileMutationEntry> = initially_reusable.into_values().collect();
    let files_to_mutate: Vec<String> = changed_set.into_iter().collect();
    (reusable, files_to_mutate)
}

/// Conservation-preserving aggregate mutation counts merged from cached + freshly mutated files (`REQ-WT72-04`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MergedMutationTotals {
    /// Total viable mutants (`caught + timeout + missed`).
    pub total_viable: usize,
    /// Total caught mutants.
    pub caught: usize,
    /// Total timed-out mutants.
    pub timeout: usize,
    /// Total missed mutants.
    pub missed: usize,
    /// Total unviable mutants.
    pub unviable: usize,
    /// Recomputed kill rate `(caught + timeout) / total_viable` (or `1.0` if `total_viable == 0`).
    pub kill_rate: f64,
}

/// Merges verified cached per-file counts with fresh `cargo-mutants` counts preserving exact conservation (`REQ-WT72-04`).
pub fn merge_per_file_cached_and_fresh_eval(
    reusable: &[PerFileMutationEntry],
    fresh_caught: usize,
    fresh_timeout: usize,
    fresh_missed: usize,
    fresh_unviable: usize,
) -> MergedMutationTotals {
    let mut caught = fresh_caught;
    let mut timeout = fresh_timeout;
    let mut missed = fresh_missed;
    let mut unviable = fresh_unviable;
    for entry in reusable {
        caught = caught.saturating_add(entry.caught);
        timeout = timeout.saturating_add(entry.timeout);
        missed = missed.saturating_add(entry.missed);
        unviable = unviable.saturating_add(entry.unviable);
    }
    let total_viable = caught.saturating_add(timeout).saturating_add(missed);
    let kill_rate = if total_viable == 0 {
        1.0
    } else {
        caught.saturating_add(timeout) as f64 / total_viable as f64
    };
    MergedMutationTotals {
        total_viable,
        caught,
        timeout,
        missed,
        unviable,
        kill_rate,
    }
}

/// Returns `true` when `normalized_path` resides inside an OS temp or ephemeral test directory (`REQ-WT72-07`).
pub fn is_ephemeral_temp_project_root(normalized_path: &str, temp_roots: &[String]) -> bool {
    let norm = normalized_path
        .trim()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if norm.is_empty() {
        return true;
    }
    if norm.contains("/appdata/local/temp/")
        || norm.ends_with("/appdata/local/temp")
        || norm.contains("/.harness_mutants_tmp/")
        || norm.starts_with("/tmp/")
        || norm == "/tmp"
        || norm.starts_with("/var/tmp/")
        || norm == "/var/tmp"
        || norm.starts_with("/private/tmp/")
        || norm.starts_with("/private/var/folders/")
    {
        return true;
    }
    for root in temp_roots {
        let tr = root
            .trim()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        if tr.is_empty() {
            continue;
        }
        if norm == tr || norm.starts_with(&format!("{tr}/")) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(path: &str, blob: &str, hunk: &str, env: &str) -> PerFileMutationEntry {
        PerFileMutationEntry {
            relative_path: path.to_string(),
            file_blob_sha256: blob.to_string(),
            diff_hunk_sha256: hunk.to_string(),
            workspace_env_sha256: env.to_string(),
            total_viable: 4,
            caught: 4,
            timeout: 0,
            missed: 0,
            unviable: 1,
            safety_branch_missed_count: 0,
        }
    }

    #[test]
    fn test_wt72_policy_graduation_and_per_file_cache_invariants() {
        // 1. UpgradeLane wire parse & classify_upgrade_lane
        assert_eq!(UpgradeLane::HotPolicyNow.as_str(), "HOT_POLICY_NOW");
        assert_eq!(
            UpgradeLane::CompiledEngineNext.as_str(),
            "COMPILED_ENGINE_NEXT"
        );
        assert_eq!(
            UpgradeLane::parse("HOT_POLICY_NOW"),
            Some(UpgradeLane::HotPolicyNow)
        );
        assert_eq!(
            UpgradeLane::parse("COMPILED_ENGINE_NEXT"),
            Some(UpgradeLane::CompiledEngineNext)
        );
        assert_eq!(UpgradeLane::parse("UNKNOWN"), None);
        assert_eq!(
            serde_json::to_string(&UpgradeLane::HotPolicyNow).expect("serialize HotPolicyNow"),
            "\"HOT_POLICY_NOW\""
        );
        assert_eq!(
            serde_json::to_string(&UpgradeLane::CompiledEngineNext)
                .expect("serialize CompiledEngineNext"),
            "\"COMPILED_ENGINE_NEXT\""
        );
        assert_eq!(
            serde_json::from_str::<UpgradeLane>("\"HOT_POLICY_NOW\"")
                .expect("deserialize HOT_POLICY_NOW"),
            UpgradeLane::HotPolicyNow
        );
        assert_eq!(
            serde_json::from_str::<UpgradeLane>("\"COMPILED_ENGINE_NEXT\"")
                .expect("deserialize COMPILED_ENGINE_NEXT"),
            UpgradeLane::CompiledEngineNext
        );
        assert!(serde_json::from_str::<UpgradeLane>("\"HotPolicyNow\"").is_err());

        let (lane_hot_unwrap, hint_unwrap) = classify_upgrade_lane(
            "harness_invariants.json::forbidden_patterns",
            "STAGE_1_PRE_COMMIT",
            "silent unwrap",
            "swallowed error",
        );
        assert_eq!(lane_hot_unwrap, UpgradeLane::HotPolicyNow);
        assert!(hint_unwrap.contains("--promote-policy"));
        assert!(hint_unwrap.contains("Result"));

        let (lane_hot_fallback, hint_fallback) = classify_upgrade_lane(
            "ast_rules::no_silent_fallback",
            "STAGE_1_PRE_COMMIT",
            "silent fallback",
            "zeroed default",
        );
        assert_eq!(lane_hot_fallback, UpgradeLane::HotPolicyNow);
        assert!(hint_fallback.contains("Result"));

        let (lane_hot_hardcoded, hint_hardcoded) = classify_upgrade_lane(
            "ast_rules::no_hardcoded_dsn",
            "STAGE_1_PRE_COMMIT",
            "hardcoded dsn",
            "literal credential",
        );
        assert_eq!(lane_hot_hardcoded, UpgradeLane::HotPolicyNow);
        assert!(hint_hardcoded.contains("SSOT config/env"));

        let (lane_hot_edge, hint_edge) = classify_upgrade_lane(
            "harness_invariants.json::required_call_edges",
            "STAGE_1_PRE_COMMIT",
            "unwired guard",
            "helper unused",
        );
        assert_eq!(lane_hot_edge, UpgradeLane::HotPolicyNow);
        assert!(hint_edge.contains("required_call_edges"));

        let (lane_hot_generic, hint_generic) = classify_upgrade_lane(
            "harness_invariants.json::forbidden_patterns",
            "STAGE_1_PRE_COMMIT",
            "legacy python tool",
            "banned command",
        );
        assert_eq!(lane_hot_generic, UpgradeLane::HotPolicyNow);
        assert!(hint_generic.contains("Stage 1"));

        for hot_gate in [
            "config_policy::allowlist",
            "regex_policy::forbidden_literal",
            "config_policy",
            "regex_policy",
            "ast_rule",
        ] {
            let (lane, hint) = classify_upgrade_lane(
                hot_gate,
                "STAGE_1_PRE_COMMIT",
                "declarative pattern",
                "policy rule",
            );
            assert_eq!(
                lane,
                UpgradeLane::HotPolicyNow,
                "Expected `{hot_gate}` to classify as HOT_POLICY_NOW"
            );
            assert!(hint.contains("--promote-policy"));
        }
        assert_eq!(
            classify_upgrade_lane(
                "unknown_custom_gate",
                "STAGE_2_LOCAL_AUDIT",
                "engine defect",
                "needs binary"
            )
            .0,
            UpgradeLane::CompiledEngineNext
        );

        let (lane_mut, hint_mut) = classify_upgrade_lane(
            "mutation_policy_or_test_fixture",
            "STAGE_2_LOCAL_AUDIT",
            "missed safety branch",
            "weak test",
        );
        assert_eq!(lane_mut, UpgradeLane::CompiledEngineNext);
        assert!(hint_mut.contains("unit tests"));
        assert!(hint_mut.contains("COMPILED_ENGINE_NEXT"));

        let (lane_mut_stage, hint_mut_stage) = classify_upgrade_lane(
            "custom_gate",
            "STAGE_3_MUTATION_GATE",
            "missed mutant",
            "low kill rate",
        );
        assert_eq!(lane_mut_stage, UpgradeLane::CompiledEngineNext);
        assert!(hint_mut_stage.contains("unit tests"));

        let (lane_cli, hint_cli) = classify_upgrade_lane(
            "cli_precheck_fail_closed",
            "STAGE_2_LOCAL_AUDIT",
            "stale head",
            "dirty tree",
        );
        assert_eq!(lane_cli, UpgradeLane::CompiledEngineNext);
        assert!(hint_cli.contains("CLI pre-check"));

        let (lane_sem, hint_sem) = classify_upgrade_lane(
            "semantic_gates_or_structural_test",
            "STAGE_2_LOCAL_AUDIT",
            "accountability footer missing",
            "late gate",
        );
        assert_eq!(lane_sem, UpgradeLane::CompiledEngineNext);
        assert!(hint_sem.contains("nautilus-rust-harness"));

        // 2. Pure YAML AST rule parser (valid + fail-closed errors)
        let valid_yaml = r#"
id: no-silent-ok-unwrap-or-default
language: Rust
severity: error
message: Forbidden silent .ok().unwrap_or_default()
metadata:
  remediation_hint: "Use explicit `?` propagation instead of `.ok().unwrap_or_default()`."
  must_match:
    - "fn bad(x: Result<i32, ()>) -> i32 { x.ok().unwrap_or_default() }"
  must_not_match:
    - "fn good(x: Result<i32, ()>) -> Result<i32, ()> { x }"
rule:
  pattern: $EXPR.ok().unwrap_or_default()
"#;
        let spec = parse_ast_rule_yaml(valid_yaml).expect("valid AST rule YAML");
        assert_eq!(spec.id, "no-silent-ok-unwrap-or-default");
        assert_eq!(spec.language, "Rust");
        assert_eq!(spec.severity, "error");
        assert!(spec.remediation_hint.contains("explicit"));
        assert_eq!(spec.must_match.len(), 1);
        assert_eq!(spec.must_not_match.len(), 1);
        assert!(spec.rule_block.contains("$EXPR.ok().unwrap_or_default()"));

        // Fallback from `note:` when metadata.remediation_hint is omitted
        let note_yaml = "id: rule_2\nlanguage: Rust\nseverity: warning\nmessage: msg\nnote: 'fix it'\nrule:\n  pattern: foo()\n";
        let spec2 = parse_ast_rule_yaml(note_yaml).expect("note fallback valid");
        assert_eq!(spec2.remediation_hint, "fix it");
        assert_eq!(spec2.severity, "warning");
        assert_eq!(spec2.rule_block, "pattern: foo()");

        // Top-level remediation_hint, inline rule, empty [] lists, explicit metadata hint beats note, unquote edge cases
        let top_hint_yaml = "id: rule_3\nlanguage: Rust\nseverity: error\nmessage: \"msg\"\nremediation_hint: \"top-level hint\"\nnote: \"fallback note\"\nmetadata:\n  must_match: []\n  must_not_match: []\nrule: pattern: bar()\n";
        let spec3 = parse_ast_rule_yaml(top_hint_yaml).expect("top-level hint valid");
        assert_eq!(spec3.remediation_hint, "top-level hint");
        assert!(spec3.must_match.is_empty());
        assert!(spec3.must_not_match.is_empty());
        assert_eq!(spec3.rule_block, "pattern: bar()");

        let inline_lists_yaml = "id: rule_4\nlanguage: Rust\nseverity: error\nmessage: m\nnote: \"n\"\nmetadata:\n  remediation_hint: \"explicit\"\n  must_match: \"fn p() {}\"\n  must_not_match: \"fn n() {}\"\nrule:\n  pattern: baz()\n";
        let spec4 = parse_ast_rule_yaml(inline_lists_yaml).expect("inline lists valid");
        assert_eq!(spec4.remediation_hint, "explicit");
        assert_eq!(spec4.must_match, vec!["fn p() {}"]);
        assert_eq!(spec4.must_not_match, vec!["fn n() {}"]);

        // unquote_yaml_scalar boundary cases (mismatched quotes stay literal)
        assert_eq!(unquote_yaml_scalar("\"abc"), "\"abc");
        assert_eq!(unquote_yaml_scalar("abc\""), "abc\"");
        assert_eq!(unquote_yaml_scalar("'abc"), "'abc");
        assert_eq!(unquote_yaml_scalar("abc'"), "abc'");
        assert_eq!(unquote_yaml_scalar("\"a\\\"b\""), "a\"b");
        assert_eq!(unquote_yaml_scalar("'it''s'"), "it's");

        // contains_identifier_token exact boundary & multi-occurrence advance tests
        assert!(contains_identifier_token("alpha", "alpha"));
        assert!(contains_identifier_token("alpha()", "alpha"));
        assert!(contains_identifier_token("::alpha", "alpha"));
        assert!(!contains_identifier_token("xalpha", "alpha"));
        assert!(!contains_identifier_token("_alpha", "alpha"));
        assert!(!contains_identifier_token("alphax", "alpha"));
        assert!(!contains_identifier_token("alpha_", "alpha"));
        assert!(contains_identifier_token("alpha_x + alpha", "alpha"));
        assert!(contains_identifier_token("xalpha + alpha", "alpha"));
        assert!(!contains_identifier_token("alpha", ""));

        // Fail-closed malformed cases
        assert!(parse_ast_rule_yaml("broken line without colon").is_err());
        assert!(parse_ast_rule_yaml("id: bad id!\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Python\nseverity: error\nmessage: m\nnote: n\nrule:\n  pattern: x\n").is_err());
        assert!(
            parse_ast_rule_yaml(
                "id: ok\nlanguage: Rust\nseverity: info\nmessage: m\nnote: n\nrule:\n  pattern: x\n"
            )
            .is_err()
        );
        assert!(
            parse_ast_rule_yaml(
                "id: ok\nlanguage: Rust\nseverity: error\nmessage: \nnote: n\nrule:\n  pattern: x\n"
            )
            .is_err()
        );
        assert!(
            parse_ast_rule_yaml(
                "id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nrule:\n  pattern: x\n"
            )
            .is_err()
        );
        assert!(
            parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\n")
                .is_err()
        );
        // Strict YAML subset fail-closed checks (unknown keys, duplicates, bad indent/tabs, malformed metadata/rule lines)
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nunknown_top: x\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nid: dup\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\n  stray_indent: x\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nrule:\n\tpattern: x\n").is_err());
        assert!(
            parse_ast_rule_yaml(
                "id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nrule:\n pattern: x\n"
            )
            .is_err()
        );
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nmetadata: inline_bad\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nmetadata:\n  broken_meta_no_colon\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nmetadata:\n  unknown_meta: x\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nmetadata:\n  remediation_hint: \"a\"\n  remediation_hint: \"b\"\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nmetadata:\n  remediation_hint: \"\"\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nmetadata:\n  - stray_item\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nmetadata:\n  must_match:\n    -missing_space\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nmetadata:\n  must_match:\n    - \"\"\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nmetadata:\n  must_match: []\n    - \"late_item\"\nrule:\n  pattern: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nrule:\n  not a valid yaml line\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nrule: malformed inline\n").is_err());
        assert!(
            parse_ast_rule_yaml(
                "id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nrule:\n  - \n"
            )
            .is_err()
        );
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nrule:\n  bad!key: x\n").is_err());
        assert!(parse_ast_rule_yaml("id: ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nrule:\n  : missing_key\n").is_err());
        // Valid sequence item inside rule block (e.g. `any:` / `- pattern: ...`) succeeds
        let seq_rule = parse_ast_rule_yaml("id: seq_ok\nlanguage: Rust\nseverity: error\nmessage: m\nnote: n\nrule:\n  any:\n    - pattern: foo()\n").expect("valid sequence rule");
        assert!(seq_rule.rule_block.contains("- pattern: foo()"));

        // 3. split_unified_diff_by_file
        let diff = "diff --git a/crates/a/src/alpha.rs b/crates/a/src/alpha.rs\n--- a/crates/a/src/alpha.rs\n+++ b/crates/a/src/alpha.rs\n@@ -1 +1 @@\n-a\n+b\ndiff --git a/crates/a/src/beta.rs b/crates/a/src/beta.rs\n--- a/crates/a/src/beta.rs\n+++ b/crates/a/src/beta.rs\n@@ -1 +1 @@\n-c\n+d\n";
        let split = split_unified_diff_by_file(diff);
        assert_eq!(split.len(), 2);
        assert!(split["crates/a/src/alpha.rs"].contains("+b"));
        assert!(split["crates/a/src/beta.rs"].contains("+d"));

        // 4. select_reusable_per_file_entries: decoupled reuse vs coupled invalidation vs fail-closed
        let p_a = "crates/a/src/alpha.rs".to_string();
        let p_b = "crates/a/src/beta.rs".to_string();
        let p_c = "crates/a/src/gamma.rs".to_string();
        let mut cached = BTreeMap::new();
        cached.insert(p_a.clone(), sample_entry(&p_a, "ba", "ha", "env1"));
        cached.insert(p_b.clone(), sample_entry(&p_b, "bb", "hb", "env1"));
        cached.insert(p_c.clone(), sample_entry(&p_c, "bc", "hc", "env1"));

        let mut blobs = BTreeMap::new();
        blobs.insert(p_a.clone(), "ba_CHANGED".to_string());
        blobs.insert(p_b.clone(), "bb".to_string());
        blobs.insert(p_c.clone(), "bc".to_string());

        let mut hunks = BTreeMap::new();
        hunks.insert(p_a.clone(), "ha_CHANGED".to_string());
        hunks.insert(p_b.clone(), "hb".to_string());
        hunks.insert(p_c.clone(), "hc".to_string());

        let mut sources = BTreeMap::new();
        sources.insert(p_a.clone(), "pub fn a() {}".to_string());
        sources.insert(p_b.clone(), "pub fn b() { let _ = 1; }".to_string());
        sources.insert(
            p_c.clone(),
            "use crate::alpha; pub fn c() { alpha::a(); }".to_string(),
        );

        let (reusable, to_mutate) = select_reusable_per_file_entries(
            &[p_a.clone(), p_b.clone(), p_c.clone()],
            &cached,
            &blobs,
            &hunks,
            &sources,
            "env1",
        );
        // beta is decoupled -> reusable; alpha changed directly; gamma references `alpha` -> conservatively invalidated!
        assert_eq!(reusable.len(), 1);
        assert_eq!(reusable[0].relative_path, p_b);
        assert_eq!(to_mutate, vec![p_a, p_c]);

        // Env mismatch invalidates all
        let (reusable_env, to_mutate_env) = select_reusable_per_file_entries(
            &[p_b.clone()],
            &cached,
            &blobs,
            &hunks,
            &sources,
            "env2",
        );
        assert!(reusable_env.is_empty());
        assert_eq!(to_mutate_env, vec![p_b.clone()]);

        // Shared crate root change (lib.rs) invalidates all
        let p_lib = "crates/a/src/lib.rs".to_string();
        blobs.insert(p_lib.clone(), "blib".to_string());
        hunks.insert(p_lib.clone(), "hlib".to_string());
        sources.insert(p_lib.clone(), "pub mod beta;".to_string());
        let (reusable_root, to_mutate_root) = select_reusable_per_file_entries(
            &[p_b.clone(), p_lib.clone()],
            &cached,
            &blobs,
            &hunks,
            &sources,
            "env1",
        );
        assert!(reusable_root.is_empty());
        assert_eq!(to_mutate_root, vec![p_b.clone(), p_lib]);

        // Missed > 0 or total_viable == 0 or empty blob/hunk hashes never reused
        let mut bad_cache = BTreeMap::new();
        let mut bad_e = sample_entry(&p_b, "bb", "hb", "env1");
        bad_e.missed = 1;
        bad_e.total_viable = 5;
        bad_cache.insert(p_b.clone(), bad_e);
        let (r_bad, _) = select_reusable_per_file_entries(
            &[p_b.clone()],
            &bad_cache,
            &blobs,
            &hunks,
            &sources,
            "env1",
        );
        assert!(r_bad.is_empty());

        let mut zero_viable_cache = BTreeMap::new();
        let mut zero_e = sample_entry(&p_b, "bb", "hb", "env1");
        zero_e.total_viable = 0;
        zero_e.caught = 0;
        zero_viable_cache.insert(p_b.clone(), zero_e);
        let (r_zero, _) = select_reusable_per_file_entries(
            &[p_b.clone()],
            &zero_viable_cache,
            &blobs,
            &hunks,
            &sources,
            "env1",
        );
        assert!(r_zero.is_empty());

        let mut empty_blob_cache = BTreeMap::new();
        empty_blob_cache.insert(p_b.clone(), sample_entry(&p_b, "", "hb", "env1"));
        let mut empty_blobs = blobs.clone();
        empty_blobs.insert(p_b.clone(), String::new());
        let (r_empty_blob, _) = select_reusable_per_file_entries(
            &[p_b.clone()],
            &empty_blob_cache,
            &empty_blobs,
            &hunks,
            &sources,
            "env1",
        );
        assert!(r_empty_blob.is_empty());

        let mut empty_hunk_cache = BTreeMap::new();
        empty_hunk_cache.insert(p_b.clone(), sample_entry(&p_b, "bb", "", "env1"));
        let mut empty_hunks = hunks.clone();
        empty_hunks.insert(p_b.clone(), String::new());
        let (r_empty_hunk, _) = select_reusable_per_file_entries(
            &[p_b],
            &empty_hunk_cache,
            &blobs,
            &empty_hunks,
            &sources,
            "env1",
        );
        assert!(r_empty_hunk.is_empty());

        // 5. merge_per_file_cached_and_fresh_eval
        let merged = merge_per_file_cached_and_fresh_eval(&reusable, 5, 1, 0, 2);
        assert_eq!(merged.total_viable, 10);
        assert_eq!(merged.caught, 9);
        assert_eq!(merged.timeout, 1);
        assert_eq!(merged.missed, 0);
        assert_eq!(merged.unviable, 3);
        assert!((merged.kill_rate - 1.0).abs() < 1e-9);

        let merged_zero = merge_per_file_cached_and_fresh_eval(&[], 0, 0, 0, 0);
        assert_eq!(merged_zero.total_viable, 0);
        assert!((merged_zero.kill_rate - 1.0).abs() < 1e-9);

        // 6. is_ephemeral_temp_project_root (all OS temp prefixes & exact root forms)
        let temp_roots = vec!["C:/CustomTemp/runner".to_string()];
        assert!(is_ephemeral_temp_project_root(
            "C:/Users/daodu/AppData/Local/Temp/wt70a_unsealed_merge_probe_1",
            &temp_roots
        ));
        assert!(is_ephemeral_temp_project_root(
            "C:/Users/daodu/AppData/Local/Temp",
            &temp_roots
        ));
        assert!(is_ephemeral_temp_project_root(
            "D:/.harness_mutants_tmp/wt72_run",
            &temp_roots
        ));
        assert!(is_ephemeral_temp_project_root(
            "/tmp/probe_123",
            &temp_roots
        ));
        assert!(is_ephemeral_temp_project_root("/tmp", &temp_roots));
        assert!(is_ephemeral_temp_project_root(
            "/var/tmp/probe",
            &temp_roots
        ));
        assert!(is_ephemeral_temp_project_root("/var/tmp", &temp_roots));
        assert!(is_ephemeral_temp_project_root(
            "/private/tmp/probe",
            &temp_roots
        ));
        assert!(is_ephemeral_temp_project_root(
            "/private/var/folders/xx/yy",
            &temp_roots
        ));
        assert!(is_ephemeral_temp_project_root(
            "C:\\CustomTemp\\runner\\sub",
            &temp_roots
        ));
        assert!(is_ephemeral_temp_project_root("   ", &temp_roots));
        assert!(!is_ephemeral_temp_project_root(
            "D:/nautilus-rust-v2",
            &temp_roots
        ));
        assert!(!is_ephemeral_temp_project_root(
            "D:/harness-flow",
            &temp_roots
        ));
    }
}
