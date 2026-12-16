//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Semantic anti-regression gate module owning brace-depth cfg(test) tracking, high-risk zone classification, fail-open unwrap_or scanning, silent-error/unbounded-SQL SSOT, global SSOT symbol uniqueness, and surviving sibling literal detection
//! @q2_coupling: Upstream(quality_audit.rs, runtime_gates.rs, doct_scanner.rs, lifecycle.rs) -> Downstream(universal_gates::{AuditFinding, FindingSeverity, HarnessInvariantManifest}, runtime_gates::strip_rust_string_literals_line)
//! @q3_bounds: Zero new dependencies; strictly fail-closed on unwaived duplicates/fail-open safety paths/surviving sibling literals; module ceiling <= 2,500 prod lines
//! @q4_test: crates/nautilus-rust-harness/src/semantic_gates.rs::test_semantic_gates_core_invariants

use crate::doct_scanner::RustFileDoctRecord;
use crate::runtime_gates::strip_rust_string_literals_line;
use crate::universal_gates::{
    AuditFinding, FindingSeverity, HarnessInvariantManifest, resolve_git_branch_base,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Normalizes a raw `risk_lane` CLI or contract string into `"standard"` or `"high_risk"` (`L5_FAIL_CLOSED`).
pub fn normalize_risk_lane(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "standard" => Ok("standard"),
        "high" | "high_risk" => Ok("high_risk"),
        other => Err(format!(
            "[INVALID_RISK_LANE] Unsupported risk_lane `{other}` (expected `standard` or `high_risk`)."
        )),
    }
}

/// Returns `true` when a repository-relative path touches a high-risk safety, SQL, ICD, or Harness engine zone.
pub fn is_high_risk_path(rel_path: &str) -> bool {
    let p = rel_path.trim().trim_start_matches("./").replace('\\', "/");
    if p.is_empty() {
        return false;
    }
    if p == "Cargo.toml"
        || p.starts_with("sql/")
        || p.starts_with("crates/common-icd/")
        || p.starts_with("crates/module-e-risk-recon/")
        || p.starts_with("crates/nautilus-rust-node/")
        || p.starts_with("configs/symbols/")
        || p.starts_with("configs/gates/")
    {
        return true;
    }
    let core_harness_files = [
        "crates/nautilus-rust-harness/src/c3_evaluator.rs",
        "crates/nautilus-rust-harness/src/domain.rs",
        "crates/nautilus-rust-harness/src/pg_store.rs",
        "crates/nautilus-rust-harness/src/lifecycle.rs",
        "crates/nautilus-rust-harness/src/vault_crypto.rs",
        "crates/nautilus-rust-harness/src/quality_audit.rs",
        "crates/nautilus-rust-harness/src/doct_scanner.rs",
        "crates/nautilus-rust-harness/src/universal_gates.rs",
        "crates/nautilus-rust-harness/src/semantic_gates.rs",
        "crates/nautilus-rust-harness/src/runtime_gates.rs",
        "crates/nautilus-rust-harness/src/learning_release.rs",
        "crates/nautilus-rust-harness/src/git_worktree.rs",
    ];
    core_harness_files.iter().any(|c| p == *c)
}

/// Returns `true` if any path in `paths` falls in a high-risk zone (`is_high_risk_path`).
pub fn any_high_risk_path<'a, I>(paths: I) -> bool
where
    I: IntoIterator<Item = &'a str>,
{
    paths.into_iter().any(is_high_risk_path)
}

/// Collects live modified/committed file paths between branch base and `HEAD` plus working tree changes.
pub fn collect_live_diff_paths(repo_root: &Path) -> Vec<String> {
    let mut out = BTreeSet::new();
    let base = resolve_git_branch_base(repo_root).unwrap_or_else(|| "main".to_string());
    let range = format!("{base}...HEAD");
    if let Ok(res) = Command::new("git")
        .args([
            "-C",
            repo_root.to_str().unwrap_or("."),
            "diff",
            "--name-only",
            &range,
        ])
        .output()
        && res.status.success()
    {
        for line in String::from_utf8_lossy(&res.stdout).lines() {
            let trimmed = line.trim().replace('\\', "/");
            if !trimmed.is_empty() {
                out.insert(trimmed);
            }
        }
    }
    if let Ok(res) = Command::new("git")
        .args([
            "-C",
            repo_root.to_str().unwrap_or("."),
            "status",
            "--porcelain",
        ])
        .output()
        && res.status.success()
    {
        for line in String::from_utf8_lossy(&res.stdout).lines() {
            if line.len() >= 4 {
                let raw = line[3..].trim();
                let path = raw.rsplit(" -> ").next().unwrap_or(raw).replace('\\', "/");
                if !path.is_empty() {
                    out.insert(path);
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Extracts `(1-based line_no, raw_line, stripped_code_only)` strictly for non-`#[cfg(test)]` production lines.
/// Uses brace-depth tracking on `#[cfg(test)]` items so mid-file test helpers never blind subsequent production code.
pub fn extract_production_code_lines(content: &str) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    let mut in_multiline_str = false;
    let mut pending_cfg_test = false;
    let mut in_cfg_test_block = false;
    let mut cfg_test_brace_depth: i32 = 0;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        let code_only = strip_rust_string_literals_line(trimmed, &mut in_multiline_str);
        let code_trimmed = code_only.trim();

        if !in_cfg_test_block && !in_multiline_str && trimmed.starts_with("#[cfg(test)]") {
            pending_cfg_test = true;
            // Handle single-line `#[cfg(test)] fn foo() { ... }` or `#[cfg(test)] use bar;`
            let after_attr = code_trimmed
                .strip_prefix("#[cfg(test)]")
                .map(str::trim)
                .unwrap_or("");
            if !after_attr.is_empty() {
                let opens = after_attr.chars().filter(|&c| c == '{').count() as i32;
                let closes = after_attr.chars().filter(|&c| c == '}').count() as i32;
                if opens > 0 {
                    cfg_test_brace_depth = opens - closes;
                    pending_cfg_test = false;
                    if cfg_test_brace_depth > 0 {
                        in_cfg_test_block = true;
                    }
                } else if after_attr.ends_with(';') {
                    pending_cfg_test = false;
                }
            }
            continue;
        }

        if pending_cfg_test {
            if code_trimmed.is_empty() || code_trimmed.starts_with("#[") {
                continue;
            }
            let opens = code_trimmed.chars().filter(|&c| c == '{').count() as i32;
            let closes = code_trimmed.chars().filter(|&c| c == '}').count() as i32;
            if opens > 0 {
                cfg_test_brace_depth = opens - closes;
                pending_cfg_test = false;
                if cfg_test_brace_depth > 0 {
                    in_cfg_test_block = true;
                }
            } else if code_trimmed.ends_with(';') {
                pending_cfg_test = false;
            }
            continue;
        }

        if in_cfg_test_block {
            let opens = code_trimmed.chars().filter(|&c| c == '{').count() as i32;
            let closes = code_trimmed.chars().filter(|&c| c == '}').count() as i32;
            cfg_test_brace_depth += opens - closes;
            if cfg_test_brace_depth <= 0 {
                in_cfg_test_block = false;
                cfg_test_brace_depth = 0;
            }
            continue;
        }

        out.push((line_no, raw_line.to_string(), code_only));
    }

    out
}

/// Recursively collects `.rs` files under `dir`.
fn collect_rs_files_rec(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "target" || name == ".git" || name == ".worktrees" {
                continue;
            }
            collect_rs_files_rec(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Single SSOT scanner for silent async/DB/FS error swallowing and unbounded queries on high-volume tables (`R3.1` & `R3.5`).
pub fn audit_silent_error_and_unbounded_queries(crates_dir: &Path) -> (Vec<String>, Vec<String>) {
    let mut unbounded = Vec::new();
    let mut silent_errors = Vec::new();
    let mut rs_files = Vec::new();
    collect_rs_files_rec(crates_dir, &mut rs_files);
    rs_files.sort();

    let pat_let_discard = concat!("let _", " = ");
    let pat_if_let_ok = concat!("if let ", "Ok(");
    let pat_delete_from = concat!("DELETE", " FROM");
    let sensitive_sinks = [
        "batch_execute_async",
        concat!("Command", "::"),
        "pool.execute",
        "exec_sql",
        "upsert_card",
        "fs::write",
        "fs::remove_file",
        "tokio::spawn",
        "reqwest",
        ".flush(",
    ];
    let high_vol_tables = [
        "rejected_signals",
        "market_bars_1m",
        "market_ticks",
        "utif_trade_snapshot",
        "positioning_snapshots",
    ];

    for entry in rs_files {
        let path_str = entry.to_string_lossy().replace('\\', "/");
        if path_str.contains("/tests/") || path_str.contains("mock") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&entry) else {
            continue;
        };
        let prod_lines = extract_production_code_lines(&content);
        let raw_lines: Vec<&str> = content.lines().collect();

        for (line_no, raw_line, code_only) in &prod_lines {
            let trimmed = raw_line.trim();
            if (code_only.contains(pat_let_discard)
                && sensitive_sinks.iter().any(|s| code_only.contains(s)))
                || (code_only.contains(pat_if_let_ok) && code_only.contains("connect_async"))
            {
                silent_errors.push(format!("{path_str}:{line_no}: {trimmed}"));
            }

            if trimmed.starts_with("//") {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let hits_high_vol = high_vol_tables.iter().any(|tbl| {
                trimmed.contains(&format!("FROM public.{tbl}"))
                    || trimmed.contains(&format!("FROM {tbl}"))
                    || lower.contains(&format!("from public.{tbl}"))
            });
            if hits_high_vol && !lower.contains("count(*)") {
                let idx = line_no.saturating_sub(1);
                let start = idx.saturating_sub(4);
                let end = (idx + 8).min(raw_lines.len());
                let stmt_window = raw_lines[start..end].join(" ");
                let win_upper = stmt_window.to_ascii_uppercase();
                let is_sql_select = win_upper.contains("SELECT ");
                let is_delete_or_count =
                    win_upper.contains(pat_delete_from) || win_upper.contains("COUNT(*)");
                let has_limit = win_upper.contains("LIMIT");
                let has_where = win_upper.contains("WHERE");
                if is_sql_select && !is_delete_or_count && (!has_limit || !has_where) {
                    unbounded.push(format!("{path_str}:{line_no}: {trimmed}"));
                }
            }
        }
    }
    (unbounded, silent_errors)
}

/// Scans production Rust files for fail-open `.unwrap_or(...)` usage on safety/auth/kill-switch/SQL row parsers (`R3.4`).
pub fn audit_fail_open_unwrap_or(repo_root: &Path, findings: &mut Vec<AuditFinding>) {
    let crates_dir = repo_root.join("crates");
    if !crates_dir.exists() {
        return;
    }
    let mut rs_files = Vec::new();
    collect_rs_files_rec(&crates_dir, &mut rs_files);
    rs_files.sort();

    let safety_idents = [
        "kill_switch",
        "validate_operator_unlock_token",
        "reconcil",
        "live_stage",
        "emergency_halt",
    ];
    let sql_parse_idents = ["try_get", "row.get", ".parse::<f64>()"];
    let pat_unwrap_false = concat!(".unwrap", "_or(false)");
    let pat_unwrap_true = concat!(".unwrap", "_or(true)");
    let pat_unwrap_default = concat!(".unwrap", "_or_default()");
    let pat_unwrap_zero = concat!(".unwrap", "_or(0.0)");
    let pat_unwrap_90005 = concat!(".unwrap", "_or(\"90005");

    for entry in rs_files {
        let rel = entry
            .strip_prefix(repo_root)
            .unwrap_or(&entry)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/") || rel.contains("mock") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&entry) else {
            continue;
        };
        let prod_lines = extract_production_code_lines(&content);
        for (idx, (line_no, raw_line, code_only)) in prod_lines.iter().enumerate() {
            let trimmed = raw_line.trim();
            if code_only.trim().is_empty() {
                continue;
            }
            // Inspect a 2-line context window (prev + current) to catch chained multiline `.unwrap_or(...)`
            let prev_code = if idx > 0 {
                prod_lines[idx - 1].2.as_str()
            } else {
                ""
            };
            let window_code = format!("{prev_code} {code_only}");
            let window_lower = window_code.to_ascii_lowercase();

            let has_safety_unwrap = (code_only.contains(pat_unwrap_false)
                || code_only.contains(pat_unwrap_true)
                || code_only.contains(pat_unwrap_default))
                && safety_idents.iter().any(|id| window_lower.contains(id));

            let has_sql_unwrap = (code_only.contains(pat_unwrap_zero)
                || raw_line.contains(pat_unwrap_90005))
                && sql_parse_idents.iter().any(|id| window_lower.contains(id));

            if has_safety_unwrap || has_sql_unwrap {
                findings.push(AuditFinding {
                    severity: FindingSeverity::Blocked,
                    rule_id: "FAIL_OPEN_UNWRAP_OR".to_string(),
                    location: format!("{rel}:{line_no}"),
                    message: format!(
                        "[FAIL_OPEN_UNWRAP_OR] Production safety/SQL expression uses fail-open default fallback: `{trimmed}`. Propagate Result::Err explicitly (`L5_FAIL_CLOSED`)."
                    ),
                    waiver_ticket: None,
                });
            }
        }
    }
}

/// Audits global SSOT symbol uniqueness across all production files in `crates/*/src/` (`R5.3`).
pub fn audit_global_ssot_symbol_uniqueness(
    records: &[RustFileDoctRecord],
    manifest_opt: Option<&HarnessInvariantManifest>,
) -> Vec<AuditFinding> {
    let mut allowlist: BTreeSet<String> = [
        "main", "new", "default", "validate", "from", "try_from", "into", "fmt", "tests",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    if let Some(m) = manifest_opt {
        for item in &m.duplicate_symbol_allowlist {
            let t = item.trim();
            if !t.is_empty() {
                allowlist.insert(t.to_string());
            }
        }
    }

    let mut symbol_locations: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for rec in records {
        let rel = rec.rel_path.replace('\\', "/");
        if !rel.starts_with("crates/")
            || !rel.contains("/src/")
            || rel.contains("/tests/")
            || rel.ends_with("/bin/arch_doc_sync.rs")
        {
            continue;
        }
        for sym in &rec.symbols {
            if sym.is_associated_item {
                continue;
            }
            if !matches!(
                sym.kind.as_str(),
                "struct" | "enum" | "trait" | "type" | "fn"
            ) {
                continue;
            }
            if allowlist.contains(&sym.name) {
                continue;
            }
            symbol_locations
                .entry((sym.kind.clone(), sym.name.clone()))
                .or_default()
                .insert(rel.clone());
        }
    }

    let mut findings = Vec::new();
    for ((kind, name), files) in symbol_locations {
        if files.len() > 1 {
            let file_list: Vec<String> = files.into_iter().collect();
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "DUPLICATE_SSOT_SYMBOL".to_string(),
                location: file_list.join(", "),
                message: format!(
                    "[DUPLICATE_SSOT_SYMBOL] Top-level `pub {kind} {name}` is defined in {} production files ({}). Consolidate to a single SSOT owner or add an explicit allowlist entry.",
                    file_list.len(),
                    file_list.join(" | ")
                ),
                waiver_ticket: None,
            });
        }
    }
    findings
}

/// Extracts quoted ASCII domain/mode/config string literals (`[A-Za-z0-9_:/.-]{8,}`) from a source line.
fn extract_domain_string_literals(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    break;
                }
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                let candidate = &line[start..i];
                if is_candidate_domain_literal(candidate) {
                    out.push(candidate.to_string());
                }
            }
        }
        i += 1;
    }
    out
}

fn is_candidate_domain_literal(s: &str) -> bool {
    if s.len() < 8 || s.len() > 96 {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'/' | b'.' | b'-'))
    {
        return false;
    }
    // Must contain at least one separator typical of domain tokens, paths, or config keys
    if !s.bytes().any(|b| matches!(b, b'_' | b':' | b'-')) {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    let boilerplate_prefixes = [
        "http://",
        "https://",
        "file://",
        "application/",
        "text/",
        "content-",
        "authorization",
        "localhost",
        "127.0.0.1",
        "crates/",
        "docs/",
        "configs/",
        "sql/",
        "target/",
        ".worktrees/",
        "audit_",
        "block",
        "verify",
    ];
    if boilerplate_prefixes.iter().any(|p| lower.starts_with(p)) {
        return false;
    }
    // Skip pure CLI flags or format tokens
    if s.starts_with("--") || s.contains("{}") {
        return false;
    }
    true
}

/// Detects retired domain/mode/config string literals removed in diff that still survive in sibling production files (`R6.1`).
pub fn audit_surviving_sibling_literals(
    repo_root: &Path,
    contract_opt: Option<&serde_json::Value>,
    manifest_opt: Option<&HarnessInvariantManifest>,
    findings: &mut Vec<AuditFinding>,
) {
    let base = resolve_git_branch_base(repo_root).unwrap_or_else(|| "main".to_string());
    let mut diff_text = String::new();
    for args in [
        vec!["diff", "-U0", &format!("{base}...HEAD"), "--", "crates/"],
        vec!["diff", "-U0", "HEAD", "--", "crates/"],
    ] {
        if let Ok(out) = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(&args)
            .output()
            && out.status.success()
        {
            diff_text.push_str(&String::from_utf8_lossy(&out.stdout));
            diff_text.push('\n');
        }
    }
    if diff_text.trim().is_empty() {
        return;
    }

    let mut removed_lits = BTreeSet::new();
    let mut added_lits = BTreeSet::new();
    let mut current_is_prod = false;
    let mut current_base_prod_lines: Option<BTreeSet<usize>> = None;
    let mut old_line_cursor = 0usize;

    let load_base_prod_lines = |rel_path: &str| -> Option<BTreeSet<usize>> {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["show", &format!("{base}:{rel_path}")])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let content = String::from_utf8_lossy(&out.stdout);
        Some(
            extract_production_code_lines(&content)
                .into_iter()
                .map(|(ln, _, _)| ln)
                .collect(),
        )
    };

    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            let p = rest.trim().replace('\\', "/");
            current_is_prod = p.starts_with("crates/")
                && p.contains("/src/")
                && p.ends_with(".rs")
                && !p.contains("/tests/");
            current_base_prod_lines = if current_is_prod {
                load_base_prod_lines(&p)
            } else {
                None
            };
            old_line_cursor = 0;
            continue;
        }
        if !current_is_prod || line.starts_with("---") || line.starts_with("+++") {
            continue;
        }
        if let Some(hunk_rest) = line.strip_prefix("@@ -") {
            let old_part = hunk_rest.split_whitespace().next().unwrap_or("");
            let old_start_str = old_part.split(',').next().unwrap_or("0");
            old_line_cursor = old_start_str.parse::<usize>().unwrap_or(0);
            continue;
        }
        if let Some(removed) = line.strip_prefix('-') {
            let is_prod_deletion = current_base_prod_lines
                .as_ref()
                .map(|set| set.contains(&old_line_cursor))
                .unwrap_or(true);
            if is_prod_deletion {
                for lit in extract_domain_string_literals(removed) {
                    removed_lits.insert(lit);
                }
            }
            old_line_cursor = old_line_cursor.saturating_add(1);
        } else if let Some(added) = line.strip_prefix('+') {
            for lit in extract_domain_string_literals(added) {
                added_lits.insert(lit);
            }
        }
    }

    let mut waivers = BTreeSet::new();
    if let Some(tc) = contract_opt
        && let Some(arr) = tc.get("sibling_literal_waivers").and_then(|v| v.as_array())
    {
        for w in arr {
            if let Some(s) = w.as_str() {
                waivers.insert(s.trim().to_string());
            }
        }
    }
    if let Some(m) = manifest_opt {
        for s in &m.sibling_literal_ignore {
            waivers.insert(s.trim().to_string());
        }
    }

    let retired: Vec<String> = removed_lits
        .into_iter()
        .filter(|lit| !added_lits.contains(lit) && !waivers.contains(lit))
        .collect();
    if retired.is_empty() {
        return;
    }

    let crates_dir = repo_root.join("crates");
    let mut rs_files = Vec::new();
    collect_rs_files_rec(&crates_dir, &mut rs_files);
    rs_files.sort();

    for entry in rs_files {
        let rel = entry
            .strip_prefix(repo_root)
            .unwrap_or(&entry)
            .to_string_lossy()
            .replace('\\', "/");
        if !rel.contains("/src/") || rel.contains("/tests/") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&entry) else {
            continue;
        };
        let prod_lines = extract_production_code_lines(&content);
        for (line_no, raw_line, _) in prod_lines {
            let trimmed = raw_line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for lit in &retired {
                let quoted = format!("\"{lit}\"");
                if raw_line.contains(&quoted) {
                    findings.push(AuditFinding {
                        severity: FindingSeverity::Blocked,
                        rule_id: "PARTIAL_SITE_FIX_SURVIVING_OCCURRENCE".to_string(),
                        location: format!("{rel}:{line_no}"),
                        message: format!(
                            "[PARTIAL_SITE_FIX_SURVIVING_OCCURRENCE] Retired literal `{lit}` was removed in diff but survives in sibling production file `{rel}:{line_no}`. Update all sibling sites or add explicit waiver in `task_contract.json::sibling_literal_waivers`."
                        ),
                        waiver_ticket: None,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doct_scanner::SymbolMetadata;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nrh_semantic_gates_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        let _created = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn test_semantic_gates_core_invariants() {
        // 1. Risk lane normalization & high-risk path detection
        assert_eq!(normalize_risk_lane("standard"), Ok("standard"));
        assert_eq!(normalize_risk_lane("high"), Ok("high_risk"));
        assert_eq!(normalize_risk_lane("HIGH_RISK"), Ok("high_risk"));
        assert!(normalize_risk_lane("custom_unknown").is_err());
        assert!(is_high_risk_path("sql/02_harness_master_schema.sql"));
        assert!(is_high_risk_path("crates/common-icd/src/lib.rs"));
        assert!(is_high_risk_path(
            "crates/nautilus-rust-harness/src/pg_store.rs"
        ));
        assert!(!is_high_risk_path("docs/traces/TRACE_WT41.md"));

        // 2. Brace-depth #[cfg(test)] tracking must NOT blind production code below mid-file helper
        let src = r#"
/// Top production helper.
fn top_prod() -> bool { true }

#[cfg(test)]
fn mid_file_helper() {
    let x = Some(1);
    let _ = x;
}

/// Bottom production helper.
fn bottom_prod() -> bool {
    let kill_switch_active = Some(true).unwrap_or(false);
    kill_switch_active
}

#[cfg(test)]
mod tests {
    #[test]
    fn inside_tests() {
        let kill_switch_active = Some(true).unwrap_or(false);
        assert!(!kill_switch_active);
    }
}
"#;
        let prod = extract_production_code_lines(src);
        assert!(prod.iter().any(|(_, l, _)| l.contains("fn top_prod")));
        assert!(
            !prod
                .iter()
                .any(|(_, l, _)| l.contains("fn mid_file_helper"))
        );
        assert!(prod.iter().any(|(_, l, _)| l.contains("fn bottom_prod")));
        assert!(!prod.iter().any(|(_, l, _)| l.contains("fn inside_tests")));

        // 3. Fail-open unwrap_or scanner detects bottom_prod but ignores #[cfg(test)] mod tests
        let root = temp_dir("unwrap_or");
        let crate_src = root.join("crates").join("demo").join("src");
        assert!(fs::create_dir_all(&crate_src).is_ok());
        assert!(fs::write(crate_src.join("lib.rs"), src).is_ok());
        let mut findings = Vec::new();
        audit_fail_open_unwrap_or(&root, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "FAIL_OPEN_UNWRAP_OR");
        let _removed = fs::remove_dir_all(&root);

        // 4. Global SSOT symbol uniqueness flags duplicate top-level struct, skips associated items
        let mk_rec = |path: &str, sym_name: &str, assoc: bool| RustFileDoctRecord {
            rel_path: path.to_string(),
            taxonomy_scope: "SHARED".to_string(),
            total_lines: 10,
            executable_code_lines: 5,
            safety_guard_count: 1,
            stub_violation_count: 0,
            protecting_test_target: String::new(),
            test_assertion_count: 2,
            maturity_tier: "TIER_3_PRODUCTION_VERIFIED".to_string(),
            legacy_origins_evidence: Vec::new(),
            tags: BTreeMap::new(),
            symbols: vec![SymbolMetadata {
                kind: "struct".to_string(),
                name: sym_name.to_string(),
                line: 1,
                doc_summary: "doc".to_string(),
                is_associated_item: assoc,
            }],
            unit_tests: Vec::new(),
        };
        let dup_findings = audit_global_ssot_symbol_uniqueness(
            &[
                mk_rec("crates/a/src/foo.rs", "RegimeGearSpec", false),
                mk_rec("crates/b/src/bar.rs", "RegimeGearSpec", false),
                mk_rec("crates/a/src/foo.rs", "HelperMethod", true),
                mk_rec("crates/b/src/bar.rs", "HelperMethod", true),
            ],
            None,
        );
        assert_eq!(dup_findings.len(), 1);
        assert_eq!(dup_findings[0].rule_id, "DUPLICATE_SSOT_SYMBOL");
    }

    #[test]
    fn test_wt43_cfg_test_deletions_ignored_and_unbounded_query_skips_prose() {
        // 1. Prose error message containing "from utif_trade_snapshot" is not an unbounded SELECT query
        let root = temp_dir("prose_unbounded");
        let crate_src = root.join("crates").join("demo").join("src");
        assert!(fs::create_dir_all(&crate_src).is_ok());
        let src = r#"
pub fn parse_id() -> Result<i64, String> {
    Err("L5_FAIL_CLOSED: failed to parse RETURNING id from utif_trade_snapshot upsert output".to_string())
}
pub fn real_unbounded() -> &'static str {
    "SELECT * FROM public.market_bars_1m ORDER BY time DESC"
}
"#;
        assert!(fs::write(crate_src.join("lib.rs"), src).is_ok());
        let (unbounded, _) = audit_silent_error_and_unbounded_queries(&root.join("crates"));
        assert_eq!(
            unbounded.len(),
            1,
            "Only real SELECT without WHERE/LIMIT should trigger: {unbounded:?}"
        );
        assert!(unbounded[0].contains("market_bars_1m"));
        let _removed = fs::remove_dir_all(&root);

        // 2. Deleting a #[cfg(test)] helper containing domain literals does NOT trigger PARTIAL_SITE_FIX
        let repo = temp_dir("cfg_test_sibling");
        let src_dir = repo.join("crates").join("demo").join("src");
        assert!(fs::create_dir_all(&src_dir).is_ok());
        let before = r#"
pub fn live_handler() -> &'static str {
    "config_snapshot_hash"
}

#[cfg(test)]
pub fn duplicate_test_helper() -> &'static str {
    "config_snapshot_hash"
}
"#;
        let after = r#"
pub fn live_handler() -> &'static str {
    "config_snapshot_hash"
}
"#;
        assert!(fs::write(src_dir.join("lib.rs"), before).is_ok());
        let git_ok = |args: &[&str]| {
            Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        assert!(git_ok(&["init", "-b", "main"]));
        assert!(git_ok(&["config", "user.email", "test@harness.local"]));
        assert!(git_ok(&["config", "user.name", "Harness Test"]));
        assert!(git_ok(&["add", "."]));
        assert!(git_ok(&["commit", "-m", "init"]));
        assert!(git_ok(&["checkout", "-b", "feat/wt-test"]));
        assert!(fs::write(src_dir.join("lib.rs"), after).is_ok());
        assert!(git_ok(&["add", "."]));
        assert!(git_ok(&["commit", "-m", "dedup test helper"]));

        let mut findings = Vec::new();
        audit_surviving_sibling_literals(&repo, None, None, &mut findings);
        assert!(
            findings.is_empty(),
            "Deleting #[cfg(test)] duplicate must not trigger PARTIAL_SITE_FIX: {findings:?}"
        );
        let _removed2 = fs::remove_dir_all(&repo);
    }

    #[test]
    fn test_wt47_release_and_git_modules_classified_high_risk() {
        assert!(is_high_risk_path(
            "crates/nautilus-rust-harness/src/learning_release.rs"
        ));
        assert!(is_high_risk_path(
            "crates/nautilus-rust-harness/src/git_worktree.rs"
        ));
    }
}
