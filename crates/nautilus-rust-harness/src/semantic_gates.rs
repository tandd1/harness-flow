//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Semantic anti-regression gate module owning brace-depth cfg(test) tracking, high-risk zone classification, fail-open unwrap_or scanning, silent-error/unbounded-SQL SSOT, global SSOT symbol uniqueness, and surviving sibling literal detection
//! @q2_coupling: Upstream(quality_audit.rs, runtime_gates.rs, doct_scanner.rs, lifecycle.rs) -> Downstream(universal_gates::{AuditFinding, FindingSeverity, HarnessInvariantManifest}, runtime_gates::strip_rust_string_literals_line)
//! @q3_bounds: Declared `syn` (2.x) AST parser; strictly fail-closed on AST parse errors, unwaived duplicates, wrapper drift, fail-open safety paths, missing deny_unknown_fields, and diff credentials; module ceiling <= 2,500 prod lines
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
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprCall, ExprLit, ExprMethodCall, ItemEnum, ItemFn, ItemImpl, ItemMod,
    ItemStruct, Lit, Pat, Visibility,
};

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
        "crates/nautilus-rust-harness/src/error_sanitizer.rs",
        "crates/nautilus-rust-harness/src/pg_store.rs",
        "crates/nautilus-rust-harness/src/lifecycle.rs",
        "crates/nautilus-rust-harness/src/mutation_freeze_gate.rs",
        "crates/nautilus-rust-harness/src/vault_crypto.rs",
        "crates/nautilus-rust-harness/src/quality_audit.rs",
        "crates/nautilus-rust-harness/src/doct_scanner.rs",
        "crates/nautilus-rust-harness/src/universal_gates.rs",
        "crates/nautilus-rust-harness/src/semantic_gates.rs",
        "crates/nautilus-rust-harness/src/supply_chain_gate.rs",
        "crates/nautilus-rust-harness/src/runtime_gates.rs",
        "crates/nautilus-rust-harness/src/learning_loop_engine.rs",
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
            "-uall",
        ])
        .output()
        && res.status.success()
    {
        for line in String::from_utf8_lossy(&res.stdout).lines() {
            if line.len() >= 4 {
                let raw = line[3..].trim();
                let path = raw
                    .rsplit(" -> ")
                    .next()
                    .unwrap_or(raw)
                    .trim_matches('"')
                    .replace('\\', "/");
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
        if path_str.contains("/tests/") {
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
        if rel.contains("/tests/") {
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

fn has_cfg_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut found = false;
        let _parsed = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("test") {
                found = true;
            }
            Ok(())
        });
        found
    })
}

fn has_derive_deserialize(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("derive") {
            return false;
        }
        let mut found = false;
        let _parsed = attr.parse_nested_meta(|meta| {
            if meta
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "Deserialize")
            {
                found = true;
            }
            Ok(())
        });
        found
    })
}

fn has_serde_deny_unknown_fields(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("serde") {
            return false;
        }
        let mut found = false;
        let _parsed = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("deny_unknown_fields") {
                found = true;
            }
            Ok(())
        });
        found
    })
}

fn parse_rust_ast_fail_closed(
    rel_path: &str,
    content: &str,
    findings: &mut Vec<AuditFinding>,
) -> Option<syn::File> {
    match syn::parse_file(content) {
        Ok(ast) => Some(ast),
        Err(err) => {
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "AST_SYN_PARSE_ERROR".to_string(),
                location: rel_path.to_string(),
                message: format!(
                    "[AST_SYN_PARSE_ERROR] Failed to parse Rust AST for `{rel_path}` (fail-closed): {err}"
                ),
                waiver_ticket: None,
            });
            None
        }
    }
}

fn find_touched_line_matching<F>(
    rel_path: &str,
    content: &str,
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    predicate: F,
) -> Option<usize>
where
    F: Fn(usize, &str, &[&str]) -> bool,
{
    let lines: Vec<&str> = content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let ln = idx + 1;
        if predicate(idx, line, &lines) && is_line_touched(rel_path, ln, added_lines, untracked_rs)
        {
            return Some(ln);
        }
    }
    None
}

fn collect_diff_touched_rs(
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut touched = BTreeSet::new();
    for p in added_lines.keys() {
        if p.ends_with(".rs") {
            touched.insert(p.replace('\\', "/"));
        }
    }
    for p in untracked_rs {
        if p.ends_with(".rs") {
            touched.insert(p.replace('\\', "/"));
        }
    }
    touched
}

fn is_line_touched(
    rel_path: &str,
    line_no: usize,
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
) -> bool {
    if added_lines.is_empty() && untracked_rs.is_empty() {
        return true;
    }
    if untracked_rs.contains(rel_path) {
        return true;
    }
    added_lines
        .get(rel_path)
        .is_some_and(|set| set.contains(&line_no))
}

fn collect_expr_idents(expr: &Expr, out: &mut Vec<String>) {
    struct IdentVisitor<'a>(&'a mut Vec<String>);
    impl<'ast> Visit<'ast> for IdentVisitor<'_> {
        fn visit_ident(&mut self, i: &'ast syn::Ident) {
            self.0.push(i.to_string());
        }
    }
    let mut v = IdentVisitor(out);
    v.visit_expr(expr);
}

#[allow(clippy::wildcard_enum_match_arm)]
fn is_bare_context_literal(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(ExprLit { lit, .. }) => matches!(
            lit,
            Lit::Str(_) | Lit::Bool(_) | Lit::Int(_) | Lit::Float(_)
        ),
        Expr::Unary(un) => is_bare_context_literal(&un.expr),
        _ => false,
    }
}

/// AST Scanner #1 (`RC-0A`): Blocks additive `pub fn <base>_with_<suffix>` / `<base>_v2` wrappers
/// when `<base>` still exists with `>= 1` production caller and no `deprecation_waiver`.
pub fn audit_no_parallel_wrapper_overload(
    repo_root: &Path,
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    contract_opt: Option<&serde_json::Value>,
    findings: &mut Vec<AuditFinding>,
) {
    let crates_dir = repo_root.join("crates");
    if !crates_dir.exists() {
        return;
    }
    let mut waivers = BTreeSet::new();
    if let Some(tc) = contract_opt {
        for key in ["deprecation_waivers", "deprecation_waiver"] {
            if let Some(arr) = tc.get(key).and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        waivers.insert(s.trim().to_string());
                    } else if let Some(sym) = item.get("symbol").and_then(|v| v.as_str()) {
                        let has_deadline = item
                            .get("deadline")
                            .and_then(|v| v.as_str())
                            .is_some_and(|d| !d.trim().is_empty());
                        if has_deadline {
                            waivers.insert(sym.trim().to_string());
                        }
                    }
                }
            }
        }
    }

    let mut rs_files = Vec::new();
    collect_rs_files_rec(&crates_dir, &mut rs_files);
    rs_files.sort();
    let touched_rs = collect_diff_touched_rs(added_lines, untracked_rs);

    let mut all_pub_fns = BTreeSet::new();
    let mut all_prod_calls: BTreeMap<String, usize> = BTreeMap::new();
    let mut candidate_wrappers: Vec<(String, String, String, usize)> = Vec::new();

    struct WrapperVisitor<'a> {
        rel: &'a str,
        content: &'a str,
        is_touched_file: bool,
        added_lines: &'a BTreeMap<String, BTreeSet<usize>>,
        untracked_rs: &'a BTreeSet<String>,
        all_pub_fns: &'a mut BTreeSet<String>,
        all_prod_calls: &'a mut BTreeMap<String, usize>,
        candidate_wrappers: &'a mut Vec<(String, String, String, usize)>,
    }

    impl<'ast> Visit<'ast> for WrapperVisitor<'_> {
        fn visit_item_mod(&mut self, i: &'ast ItemMod) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_mod(self, i);
            }
        }
        fn visit_item_impl(&mut self, i: &'ast ItemImpl) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_impl(self, i);
            }
        }
        fn visit_item_fn(&mut self, i: &'ast ItemFn) {
            if has_cfg_test_attr(&i.attrs) {
                return;
            }
            if matches!(i.vis, Visibility::Public(_)) {
                let name = i.sig.ident.to_string();
                self.all_pub_fns.insert(name.clone());
                if self.is_touched_file {
                    let base_opt = name
                        .strip_suffix("_v2")
                        .or_else(|| name.split_once("_with_").map(|(b, _)| b))
                        .map(str::to_string);
                    if let Some(base) = base_opt
                        && base.len() >= 3
                    {
                        let needle = format!("fn {name}");
                        if let Some(ln) = find_touched_line_matching(
                            self.rel,
                            self.content,
                            self.added_lines,
                            self.untracked_rs,
                            |_, line, _| line.contains(&needle),
                        ) {
                            self.candidate_wrappers
                                .push((name, base, self.rel.to_string(), ln));
                        }
                    }
                }
            }
            visit::visit_item_fn(self, i);
        }
        fn visit_expr_call(&mut self, i: &'ast ExprCall) {
            if let Expr::Path(ep) = &*i.func
                && let Some(seg) = ep.path.segments.last()
            {
                *self
                    .all_prod_calls
                    .entry(seg.ident.to_string())
                    .or_insert(0) += 1;
            }
            visit::visit_expr_call(self, i);
        }
        #[allow(clippy::wildcard_enum_match_arm)]
        fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
            *self.all_prod_calls.entry(i.method.to_string()).or_insert(0) += 1;
            visit::visit_expr_method_call(self, i);
        }
    }

    for path in rs_files {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let is_touched_file = touched_rs.is_empty() || touched_rs.contains(&rel);
        let Some(ast) = parse_rust_ast_fail_closed(&rel, &content, findings) else {
            continue;
        };
        let mut visitor = WrapperVisitor {
            rel: &rel,
            content: &content,
            is_touched_file,
            added_lines,
            untracked_rs,
            all_pub_fns: &mut all_pub_fns,
            all_prod_calls: &mut all_prod_calls,
            candidate_wrappers: &mut candidate_wrappers,
        };
        visitor.visit_file(&ast);
    }

    for (wrapper, base, rel, line_no) in candidate_wrappers {
        if waivers.contains(&base) || waivers.contains(&wrapper) {
            continue;
        }
        let base_calls = all_prod_calls.get(&base).copied().unwrap_or(0);
        if all_pub_fns.contains(&base) && base_calls >= 1 {
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "DUAL_PATH_WRAPPER_DRIFT".to_string(),
                location: format!("{rel}:{line_no}"),
                message: format!(
                    "[DUAL_PATH_WRAPPER_DRIFT] Added parallel wrapper `pub fn {wrapper}` while legacy `pub fn {base}` still has {base_calls} production caller(s) and no `deprecation_waiver` with deadline."
                ),
                waiver_ticket: None,
            });
        }
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_closing_paren_offset(s: &str) -> Option<usize> {
    let mut depth = 1usize;
    for (idx, ch) in s.char_indices() {
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

/// Finds exact 1-based `(start_line, end_line)` spans for every bare-literal call site to `callee`
/// in `content`, supporting turbofish (`callee::<T>(...)`), whitespace before `(`, and multi-line calls (`SPEC_WT64` R3).
fn find_bare_literal_call_line_ranges(content: &str, callee: &str) -> Vec<(usize, usize)> {
    let stripped = content
        .lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let bytes = stripped.as_bytes();
    let mut ranges = Vec::new();
    for (pos, _) in stripped.match_indices(callee) {
        let prev_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let next_pos = pos + callee.len();
        let next_ok = next_pos == bytes.len() || !is_ident_byte(bytes[next_pos]);
        if !prev_ok || !next_ok || stripped[..pos].trim_end().ends_with("fn") {
            continue;
        }
        let Some((prefix, rest)) = stripped[next_pos..].split_once('(') else {
            continue;
        };
        let p = prefix.trim();
        let prefix_ok = p.is_empty() || (p.starts_with("::<") && p.ends_with('>'));
        if !prefix_ok {
            continue;
        }
        let Some(close_idx) = find_closing_paren_offset(rest) else {
            continue;
        };
        let synth = format!("__p({})", &rest[..close_idx]);
        if let Ok(parsed) = syn::parse_str::<ExprCall>(&synth)
            && parsed.args.iter().any(is_bare_context_literal)
        {
            let start_ln = stripped[..pos].bytes().filter(|&b| b == b'\n').count() + 1;
            let end_ln = start_ln + rest[..close_idx].bytes().filter(|&b| b == b'\n').count();
            ranges.push((start_ln, end_ln));
        }
    }
    ranges
}

/// AST Scanner #2 (`RC-0D`): Blocks `>= 3` production call sites passing bare literals to DB/risk/order choke points.
pub fn audit_scattered_literal_call_sites(
    repo_root: &Path,
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    findings: &mut Vec<AuditFinding>,
) {
    let crates_dir = repo_root.join("crates");
    if !crates_dir.exists() {
        return;
    }
    let mut rs_files = Vec::new();
    collect_rs_files_rec(&crates_dir, &mut rs_files);
    rs_files.sort();
    let full_repo_scan = added_lines.is_empty() && untracked_rs.is_empty();

    let mut sites_by_callee: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut touched_callees: BTreeSet<String> = BTreeSet::new();

    struct ScatteredVisitor<'a> {
        rel: &'a str,
        sites_by_callee: &'a mut BTreeMap<String, Vec<String>>,
        file_callees: &'a mut BTreeSet<String>,
    }
    fn is_choke_callee(name: &str) -> bool {
        name.starts_with("persist_")
            || (name.starts_with("evaluate_") && name.contains("gate"))
            || (name.starts_with("submit_") && name.contains("order"))
    }
    impl<'ast> Visit<'ast> for ScatteredVisitor<'_> {
        fn visit_item_mod(&mut self, i: &'ast ItemMod) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_mod(self, i);
            }
        }
        fn visit_item_impl(&mut self, i: &'ast ItemImpl) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_impl(self, i);
            }
        }
        fn visit_item_fn(&mut self, i: &'ast ItemFn) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_fn(self, i);
            }
        }
        fn visit_expr_call(&mut self, i: &'ast ExprCall) {
            if let Expr::Path(ep) = &*i.func
                && let Some(seg) = ep.path.segments.last()
            {
                let callee = seg.ident.to_string();
                if is_choke_callee(&callee) && i.args.iter().any(is_bare_context_literal) {
                    self.file_callees.insert(callee.clone());
                    self.sites_by_callee
                        .entry(callee)
                        .or_default()
                        .push(self.rel.to_string());
                }
            }
            visit::visit_expr_call(self, i);
        }
        #[allow(clippy::wildcard_enum_match_arm)]
        fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
            let callee = i.method.to_string();
            if is_choke_callee(&callee) && i.args.iter().any(is_bare_context_literal) {
                self.file_callees.insert(callee.clone());
                self.sites_by_callee
                    .entry(callee)
                    .or_default()
                    .push(self.rel.to_string());
            }
            visit::visit_expr_method_call(self, i);
        }
    }

    for path in rs_files {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&content) else {
            continue;
        };
        let mut file_callees = BTreeSet::new();
        let mut visitor = ScatteredVisitor {
            rel: &rel,
            sites_by_callee: &mut sites_by_callee,
            file_callees: &mut file_callees,
        };
        visitor.visit_file(&ast);

        if !full_repo_scan && !file_callees.is_empty() {
            if untracked_rs.contains(&rel) {
                touched_callees.extend(file_callees);
            } else if let Some(added_set) = added_lines.get(&rel) {
                for callee in file_callees {
                    let ranges = find_bare_literal_call_line_ranges(&content, &callee);
                    if ranges.into_iter().any(|(start_ln, end_ln)| {
                        (start_ln..=end_ln).any(|ln| added_set.contains(&ln))
                    }) {
                        touched_callees.insert(callee);
                    }
                }
            }
        }
    }

    for (callee, locs) in sites_by_callee {
        let touches_diff = full_repo_scan || touched_callees.contains(&callee);
        if locs.len() >= 3 && touches_diff {
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "SCATTERED_LITERAL_CALL_SITES".to_string(),
                location: locs[0].clone(),
                message: format!(
                    "[SCATTERED_LITERAL_CALL_SITES] `{callee}` has {} production call sites passing bare literals across ({}). Consolidate through a single ExecutionContext/Newtype choke point (`RC-0D`).",
                    locs.len(),
                    locs.join(", ")
                ),
                waiver_ticket: None,
            });
        }
    }
}

fn build_compact_prod_buffer(content: &str) -> (String, Vec<usize>) {
    let mut compact = String::new();
    let mut line_of_byte: Vec<usize> = Vec::new();
    let mut in_block = false;
    for (line_no, _, code_only) in extract_production_code_lines(content) {
        let mut iter = code_only.bytes().peekable();
        while let Some(b) = iter.next() {
            if in_block {
                if b == b'*' && iter.peek() == Some(&b'/') {
                    in_block = false;
                    iter.next();
                }
            } else if b == b'/' && iter.peek() == Some(&b'/') {
                break;
            } else if b == b'/' && iter.peek() == Some(&b'*') {
                in_block = true;
                iter.next();
            } else if b.is_ascii_graphic() {
                compact.push(char::from(b));
                line_of_byte.push(line_no);
            }
        }
    }
    (compact, line_of_byte)
}

fn find_compact_needles_in_order(
    compact: &str,
    line_of_byte: &[usize],
    needles: &[&str],
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut skip_until = 0usize;
    for i in 0..compact.len() {
        if i < skip_until {
            continue;
        }
        if let Some(rest) = compact.get(i..) {
            if let Some(matched) = needles.iter().find(|n| rest.starts_with(*n)) {
                let end = i.saturating_add(matched.len()).saturating_sub(1);
                if let (Some(&start_ln), Some(&end_ln)) =
                    (line_of_byte.get(i), line_of_byte.get(end))
                {
                    spans.push((start_ln, end_ln));
                }
                skip_until = i.saturating_add(matched.len());
            }
        }
    }
    spans
}

/// AST Scanner #3: Uses `syn::visit` outside `#[cfg(test)]` to catch fail-open `.unwrap_or(...)` / `.unwrap_or_default()` on safety domains.
pub fn audit_ast_fail_open_on_safety_domain(
    repo_root: &Path,
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    findings: &mut Vec<AuditFinding>,
) {
    let crates_dir = repo_root.join("crates");
    if !crates_dir.exists() {
        return;
    }
    let mut rs_files = Vec::new();
    collect_rs_files_rec(&crates_dir, &mut rs_files);
    rs_files.sort();
    let touched_rs = collect_diff_touched_rs(added_lines, untracked_rs);

    const SAFETY_KEYWORDS: [&str; 26] = [
        "kill_switch",
        "recon",
        "auth",
        "unlock",
        "gate",
        "policy",
        "risk",
        "validate",
        "parse_cost",
        "verify",
        "duration_since",
        "unix_epoch",
        "tombstone",
        "receipt",
        "contract",
        "transcript",
        "pin",
        "run_git",
        "git_diff",
        "git_status",
        "attestation",
        "precheck",
        "worktree",
        "diff_chunk",
        "porcelain",
        "staged",
    ];
    const SAFETY_ARTIFACT_PATH_KEYWORDS: [&str; 10] = [
        "tombstone",
        "receipt",
        "transcript",
        "attestation",
        "contract",
        "pin",
        "vault",
        "signature",
        "seal",
        "manifest",
    ];

    struct SafetyUnwrapVisitor<'a> {
        rel: &'a str,
        content: &'a str,
        added_lines: &'a BTreeMap<String, BTreeSet<usize>>,
        untracked_rs: &'a BTreeSet<String>,
        silent_ok_spans: Vec<(usize, usize)>,
        seen_silent_ok_lines: BTreeSet<usize>,
        subprocess_ok_spans: Vec<(usize, usize)>,
        subprocess_ok_cursor: usize,
        findings: &'a mut Vec<AuditFinding>,
    }

    fn expr_contains_command_new(expr: &Expr) -> bool {
        struct CommandNewFinder(bool);
        impl<'ast> Visit<'ast> for CommandNewFinder {
            fn visit_expr_call(&mut self, i: &'ast ExprCall) {
                if !self.0
                    && let Expr::Path(ep) = &*i.func
                {
                    let segs: Vec<String> = ep
                        .path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect();
                    if segs.len() >= 2
                        && segs[segs.len() - 2] == "Command"
                        && segs[segs.len() - 1] == "new"
                    {
                        self.0 = true;
                        return;
                    }
                }
                if !self.0 {
                    visit::visit_expr_call(self, i);
                }
            }
        }
        let mut finder = CommandNewFinder(false);
        finder.visit_expr(expr);
        finder.0
    }

    impl<'ast> Visit<'ast> for SafetyUnwrapVisitor<'_> {
        fn visit_item_mod(&mut self, i: &'ast ItemMod) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_mod(self, i);
            }
        }
        fn visit_item_impl(&mut self, i: &'ast ItemImpl) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_impl(self, i);
            }
        }
        fn visit_item_fn(&mut self, i: &'ast ItemFn) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_fn(self, i);
            }
        }
        fn visit_item_macro(&mut self, i: &'ast syn::ItemMacro) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_macro(self, i);
            }
        }
        fn visit_macro(&mut self, m: &'ast syn::Macro) {
            let (compact_tok, line_tok) = build_compact_prod_buffer(&m.tokens.to_string());
            self.subprocess_ok_cursor += find_compact_needles_in_order(
                &compact_tok,
                &line_tok,
                &[".output().ok(", ".status().ok("],
            )
            .len();
            visit::visit_macro(self, m);
        }
        #[allow(clippy::wildcard_enum_match_arm)]
        fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
            for attr in &i.attrs {
                visit::visit_attribute(self, attr);
            }
            visit::visit_expr(self, &i.receiver);

            let method = i.method.to_string();
            if matches!(
                method.as_str(),
                "unwrap_or_default" | "unwrap_or" | "unwrap_or_else"
            ) && let Expr::MethodCall(inner) = &*i.receiver
                && inner.method == "ok"
                && inner.args.is_empty()
                && let Some(&(ok_ln, unwrap_ln)) = self.silent_ok_spans.iter().find(|&&(s, e)| {
                    !self.seen_silent_ok_lines.contains(&e)
                        && (s..=e).any(|ln| {
                            is_line_touched(self.rel, ln, self.added_lines, self.untracked_rs)
                        })
                })
            {
                self.seen_silent_ok_lines.insert(unwrap_ln);
                let report_ln =
                    if is_line_touched(self.rel, unwrap_ln, self.added_lines, self.untracked_rs) {
                        unwrap_ln
                    } else {
                        ok_ln
                    };
                self.findings.push(AuditFinding {
                    severity: FindingSeverity::Blocked,
                    rule_id: "AST_SILENT_OK_UNWRAP_OR_DEFAULT".to_string(),
                    location: format!("{}:{report_ln}", self.rel),
                    message: format!(
                        "[AST_SILENT_OK_UNWRAP_OR_DEFAULT] Production expression chains `.ok()` into `.{method}(...)` outside `#[cfg(test)]`, silently swallowing Result::Err. Propagate errors explicitly (`L5_FAIL_CLOSED`)."
                    ),
                    waiver_ticket: None,
                });
            }
            if method == "ok"
                && i.args.is_empty()
                && let Expr::MethodCall(inner) = &*i.receiver
                && matches!(inner.method.to_string().as_str(), "output" | "status")
                && inner.args.is_empty()
            {
                let span = self
                    .subprocess_ok_spans
                    .get(self.subprocess_ok_cursor)
                    .copied();
                self.subprocess_ok_cursor += 1;
                if expr_contains_command_new(&inner.receiver)
                    && let Some((call_ln, ok_ln)) = span
                    && (call_ln..=ok_ln).any(|ln| {
                        is_line_touched(self.rel, ln, self.added_lines, self.untracked_rs)
                    })
                {
                    let report_ln =
                        if is_line_touched(self.rel, ok_ln, self.added_lines, self.untracked_rs) {
                            ok_ln
                        } else {
                            call_ln
                        };
                    self.findings.push(AuditFinding {
                        severity: FindingSeverity::Blocked,
                        rule_id: "AST_FAIL_OPEN_SUBPROCESS".to_string(),
                        location: format!("{}:{report_ln}", self.rel),
                        message: format!(
                            "[AST_FAIL_OPEN_SUBPROCESS] Production `Command::new(...)` chains `.{}().ok()` outside `#[cfg(test)]`, silently discarding subprocess/git spawn failure. Propagate `Result::Err` explicitly (`L5_FAIL_CLOSED`).",
                            inner.method
                        ),
                        waiver_ticket: None,
                    });
                }
            }
            let is_fail_open_method =
                if matches!(method.as_str(), "unwrap_or_default" | "unwrap_or_else") {
                    true
                } else if method == "unwrap_or" {
                    i.args.first().is_some_and(|arg| match arg {
                        Expr::Lit(ExprLit {
                            lit: Lit::Bool(_), ..
                        }) => true,
                        Expr::Lit(ExprLit {
                            lit: Lit::Float(f), ..
                        }) => f.base10_parse::<f64>().is_ok_and(|v| v.abs() < 1e-12),
                        Expr::Lit(ExprLit {
                            lit: Lit::Int(n), ..
                        }) => n.base10_parse::<i64>().is_ok_and(|v| v == 0),
                        _ => false,
                    })
                } else {
                    false
                };

            if is_fail_open_method {
                let mut idents = Vec::new();
                collect_expr_idents(&i.receiver, &mut idents);
                let matched_ident = idents.iter().find(|id| {
                    let lower = id.to_ascii_lowercase();
                    SAFETY_KEYWORDS.iter().any(|kw| lower.contains(kw))
                });
                if let Some(ident) = matched_ident {
                    let method_pat = format!(".{method}(");
                    if let Some(ln) = find_touched_line_matching(
                        self.rel,
                        self.content,
                        self.added_lines,
                        self.untracked_rs,
                        |idx, line, lines| {
                            if !line.contains(&method_pat) {
                                return false;
                            }
                            let start = idx.saturating_sub(2);
                            lines[start..=idx]
                                .iter()
                                .any(|w| w.contains(ident.as_str()))
                        },
                    ) {
                        self.findings.push(AuditFinding {
                            severity: FindingSeverity::Blocked,
                            rule_id: "AST_FAIL_OPEN_SAFETY".to_string(),
                            location: format!("{}:{ln}", self.rel),
                            message: format!(
                                "[AST_FAIL_OPEN_SAFETY] Safety-domain expression `{ident}` uses `.{method}(...)` outside `#[cfg(test)]`. Propagate `Err(...)` explicitly (`L5_FAIL_CLOSED`)."
                            ),
                            waiver_ticket: None,
                        });
                    }
                }
            }
            if matches!(method.as_str(), "exists" | "is_file" | "is_dir") && i.args.is_empty() {
                let mut idents = Vec::new();
                collect_expr_idents(&i.receiver, &mut idents);
                if let Some(ident) = idents.iter().find(|id| {
                    let lower = id.to_ascii_lowercase();
                    SAFETY_ARTIFACT_PATH_KEYWORDS
                        .iter()
                        .any(|kw| lower.contains(kw))
                }) {
                    let method_pat = format!(".{method}()");
                    if let Some(ln) = find_touched_line_matching(
                        self.rel,
                        self.content,
                        self.added_lines,
                        self.untracked_rs,
                        |idx, line, lines| {
                            if !line.contains(&method_pat) {
                                return false;
                            }
                            let start = idx.saturating_sub(2);
                            lines[start..=idx]
                                .iter()
                                .any(|w| w.contains(ident.as_str()))
                        },
                    ) {
                        self.findings.push(AuditFinding {
                            severity: FindingSeverity::Blocked,
                            rule_id: "AST_FAIL_OPEN_PATH_EXISTENCE".to_string(),
                            location: format!("{}:{ln}", self.rel),
                            message: format!(
                                "[AST_FAIL_OPEN_PATH_EXISTENCE] Fail-open path check `{ident}.{method}()` swallows permission/I/O errors outside `#[cfg(test)]`. Use `fs::metadata(...)` matching only `ErrorKind::NotFound` explicitly (`L5_FAIL_CLOSED`)."
                            ),
                            waiver_ticket: None,
                        });
                    }
                }
            }
            if let Some(turbofish) = &i.turbofish {
                visit::visit_angle_bracketed_generic_arguments(self, turbofish);
            }
            for arg in &i.args {
                visit::visit_expr(self, arg);
            }
        }
    }

    for path in rs_files {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/") {
            continue;
        }
        if !touched_rs.is_empty() && !touched_rs.contains(&rel) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&content) else {
            continue;
        };
        let (compact_prod, line_of_byte) = build_compact_prod_buffer(&content);
        let mut visitor = SafetyUnwrapVisitor {
            rel: &rel,
            content: &content,
            added_lines,
            untracked_rs,
            silent_ok_spans: find_compact_needles_in_order(
                &compact_prod,
                &line_of_byte,
                &[
                    ".ok().unwrap_or_default(",
                    ".ok().unwrap_or(",
                    ".ok().unwrap_or_else(",
                ],
            ),
            seen_silent_ok_lines: BTreeSet::new(),
            subprocess_ok_spans: find_compact_needles_in_order(
                &compact_prod,
                &line_of_byte,
                &[".output().ok(", ".status().ok("],
            ),
            subprocess_ok_cursor: 0,
            findings,
        };
        visitor.visit_file(&ast);
    }
}

/// AST Scanner #4: Enforces `#[serde(deny_unknown_fields)]` on new/modified `Deserialize` configuration structs.
pub fn audit_config_structs_deny_unknown_fields(
    repo_root: &Path,
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    findings: &mut Vec<AuditFinding>,
) {
    let crates_dir = repo_root.join("crates");
    if !crates_dir.exists() {
        return;
    }
    let mut rs_files = Vec::new();
    collect_rs_files_rec(&crates_dir, &mut rs_files);
    rs_files.sort();
    let touched_rs = collect_diff_touched_rs(added_lines, untracked_rs);

    struct ConfigStructVisitor<'a> {
        rel: &'a str,
        content: &'a str,
        added_lines: &'a BTreeMap<String, BTreeSet<usize>>,
        untracked_rs: &'a BTreeSet<String>,
        findings: &'a mut Vec<AuditFinding>,
    }
    fn is_config_struct_name(name: &str) -> bool {
        name.ends_with("Config")
            || name.ends_with("Params")
            || name.contains("Governance")
            || name.ends_with("Limits")
            || name.ends_with("Contract")
    }
    impl<'ast> Visit<'ast> for ConfigStructVisitor<'_> {
        fn visit_item_mod(&mut self, i: &'ast ItemMod) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_mod(self, i);
            }
        }
        fn visit_item_struct(&mut self, i: &'ast ItemStruct) {
            if has_cfg_test_attr(&i.attrs) {
                return;
            }
            let name = i.ident.to_string();
            if is_config_struct_name(&name)
                && has_derive_deserialize(&i.attrs)
                && !has_serde_deny_unknown_fields(&i.attrs)
            {
                let needle = format!("struct {name}");
                if let Some(ln) = find_touched_line_matching(
                    self.rel,
                    self.content,
                    self.added_lines,
                    self.untracked_rs,
                    |_, line, _| line.contains(&needle),
                ) {
                    self.findings.push(AuditFinding {
                        severity: FindingSeverity::Blocked,
                        rule_id: "CONFIG_MISSING_DENY_UNKNOWN_FIELDS".to_string(),
                        location: format!("{}:{ln}", self.rel),
                        message: format!(
                            "[CONFIG_MISSING_DENY_UNKNOWN_FIELDS] `Deserialize` config struct `{name}` is missing `#[serde(deny_unknown_fields)]` (`L4_JSON_WIRE`)."
                        ),
                        waiver_ticket: None,
                    });
                }
            }
        }
    }

    for path in rs_files {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/") {
            continue;
        }
        if !touched_rs.is_empty() && !touched_rs.contains(&rel) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&content) else {
            continue;
        };
        let mut visitor = ConfigStructVisitor {
            rel: &rel,
            content: &content,
            added_lines,
            untracked_rs,
            findings,
        };
        visitor.visit_file(&ast);
    }
}

fn contains_hardcoded_credential_pattern(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let dsn_pg = concat!("post", "gres://");
    let dsn_pg_long = concat!("post", "gresql://");
    let pw_nautilus = concat!("nautilus_", "password");
    let pw_kv = concat!("pass", "word=");
    let timescale = concat!("time", "scale");

    if (lower.contains(dsn_pg) || lower.contains(dsn_pg_long))
        && lower.contains('@')
        && !lower.contains("***")
        && !lower.contains("${")
    {
        return true;
    }
    if lower.contains(pw_nautilus) && !lower.contains("***") && !lower.contains("${") {
        return true;
    }
    if lower.contains(pw_kv) {
        if let Some((_, after)) = lower.split_once(pw_kv) {
            let val = after.split_whitespace().next().unwrap_or("");
            if !val.is_empty()
                && !val.starts_with("***")
                && !val.starts_with("${")
                && !val.starts_with("<")
            {
                return true;
            }
        }
    }
    if lower.contains(timescale) && lower.contains(concat!("pass", "word")) && lower.contains('@') {
        return true;
    }
    false
}

/// AST Scanner #5 (`RC-65-02`): Scans 100% of diff files — INCLUDING `tests/` and `#[cfg(test)]` — for hardcoded credentials/DSNs.
pub fn audit_zero_exclusion_credentials_in_diff(
    repo_root: &Path,
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    findings: &mut Vec<AuditFinding>,
) {
    let crates_dir = repo_root.join("crates");
    if !crates_dir.exists() {
        return;
    }
    let mut rs_files = Vec::new();
    collect_rs_files_rec(&crates_dir, &mut rs_files);
    rs_files.sort();
    let touched_rs = collect_diff_touched_rs(added_lines, untracked_rs);

    struct CredLiteralVisitor<'a> {
        rel: &'a str,
        content: &'a str,
        added_lines: &'a BTreeMap<String, BTreeSet<usize>>,
        untracked_rs: &'a BTreeSet<String>,
        findings: &'a mut Vec<AuditFinding>,
    }
    impl<'ast> Visit<'ast> for CredLiteralVisitor<'_> {
        fn visit_lit_str(&mut self, i: &'ast syn::LitStr) {
            let val = i.value();
            if contains_hardcoded_credential_pattern(&val) {
                if let Some(ln) = find_touched_line_matching(
                    self.rel,
                    self.content,
                    self.added_lines,
                    self.untracked_rs,
                    |_, line, _| line.contains(&val),
                ) {
                    self.findings.push(AuditFinding {
                        severity: FindingSeverity::Blocked,
                        rule_id: "ZERO_EXCLUSION_CREDENTIAL_SCAN".to_string(),
                        location: format!("{}:{ln}", self.rel),
                        message: format!(
                            "[ZERO_EXCLUSION_CREDENTIAL_SCAN] Hardcoded DSN/password literal detected in `{}:{ln}` (zero test exclusions enforced per RC-65-02).",
                            self.rel
                        ),
                        waiver_ticket: None,
                    });
                }
            }
        }
    }

    for path in rs_files {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.ends_with("/semantic_gates.rs") {
            continue;
        }
        if !touched_rs.is_empty() && !touched_rs.contains(&rel) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let Some(ast) = parse_rust_ast_fail_closed(&rel, &content, findings) else {
            continue;
        };
        let before_count = findings.len();
        let mut visitor = CredLiteralVisitor {
            rel: &rel,
            content: &content,
            added_lines,
            untracked_rs,
            findings,
        };
        visitor.visit_file(&ast);
        // Also inspect raw touched lines to catch macro token streams (`format!`, `vec!`, `println!`)
        if findings.len() == before_count {
            for (idx, line) in content.lines().enumerate() {
                let ln = idx + 1;
                if is_line_touched(&rel, ln, added_lines, untracked_rs)
                    && contains_hardcoded_credential_pattern(line)
                {
                    findings.push(AuditFinding {
                        severity: FindingSeverity::Blocked,
                        rule_id: "ZERO_EXCLUSION_CREDENTIAL_SCAN".to_string(),
                        location: format!("{rel}:{ln}"),
                        message: format!(
                            "[ZERO_EXCLUSION_CREDENTIAL_SCAN] Hardcoded DSN/password pattern detected in `{rel}:{ln}` (zero test exclusions enforced per RC-65-02)."
                        ),
                        waiver_ticket: None,
                    });
                }
            }
        }
    }
}

/// AST Scanner #6: Checks production reachability for newly added `pub(crate) fn` and `enum` variants.
pub fn audit_unwired_enum_and_pub_crate_symbols(
    repo_root: &Path,
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    findings: &mut Vec<AuditFinding>,
) {
    let crates_dir = repo_root.join("crates");
    if !crates_dir.exists() {
        return;
    }
    let mut rs_files = Vec::new();
    collect_rs_files_rec(&crates_dir, &mut rs_files);
    rs_files.sort();
    let touched_rs = collect_diff_touched_rs(added_lines, untracked_rs);

    let mut new_pub_crate_fns: Vec<(String, String, usize)> = Vec::new();
    let mut new_enum_variants: Vec<(String, String, String, usize)> = Vec::new();
    let mut prod_ident_refs: BTreeSet<String> = BTreeSet::new();
    let mut prod_pat_refs: BTreeSet<String> = BTreeSet::new();

    struct ReachabilityVisitor<'a> {
        rel: &'a str,
        content: &'a str,
        is_touched_file: bool,
        added_lines: &'a BTreeMap<String, BTreeSet<usize>>,
        untracked_rs: &'a BTreeSet<String>,
        new_pub_crate_fns: &'a mut Vec<(String, String, usize)>,
        new_enum_variants: &'a mut Vec<(String, String, String, usize)>,
        prod_ident_refs: &'a mut BTreeSet<String>,
        prod_pat_refs: &'a mut BTreeSet<String>,
    }

    impl<'ast> Visit<'ast> for ReachabilityVisitor<'_> {
        fn visit_item_mod(&mut self, i: &'ast ItemMod) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_mod(self, i);
            }
        }
        fn visit_item_impl(&mut self, i: &'ast ItemImpl) {
            if !has_cfg_test_attr(&i.attrs) {
                visit::visit_item_impl(self, i);
            }
        }
        fn visit_item_fn(&mut self, i: &'ast ItemFn) {
            if has_cfg_test_attr(&i.attrs) {
                return;
            }
            if self.is_touched_file
                && let Visibility::Restricted(res) = &i.vis
                && res.path.is_ident("crate")
            {
                let name = i.sig.ident.to_string();
                let needle = format!("fn {name}");
                if let Some(ln) = find_touched_line_matching(
                    self.rel,
                    self.content,
                    self.added_lines,
                    self.untracked_rs,
                    |_, line, _| line.contains(&needle),
                ) {
                    self.new_pub_crate_fns
                        .push((name, self.rel.to_string(), ln));
                }
            }
            visit::visit_item_fn(self, i);
        }
        fn visit_item_enum(&mut self, i: &'ast ItemEnum) {
            if has_cfg_test_attr(&i.attrs) {
                return;
            }
            if self.is_touched_file {
                let enum_name = i.ident.to_string();
                let enum_header = format!("enum {enum_name}");
                let enum_start_idx = self
                    .content
                    .lines()
                    .position(|l| l.contains(&enum_header))
                    .unwrap_or(0);
                for v in &i.variants {
                    let v_name = v.ident.to_string();
                    if let Some(ln) = find_touched_line_matching(
                        self.rel,
                        self.content,
                        self.added_lines,
                        self.untracked_rs,
                        |idx, line, _| {
                            idx >= enum_start_idx && line.trim_start().starts_with(&v_name)
                        },
                    ) {
                        self.new_enum_variants.push((
                            enum_name.clone(),
                            v_name,
                            self.rel.to_string(),
                            ln,
                        ));
                    }
                }
            }
        }
        fn visit_expr_path(&mut self, i: &'ast syn::ExprPath) {
            if let Some(last) = i.path.segments.last() {
                self.prod_ident_refs.insert(last.ident.to_string());
            }
            visit::visit_expr_path(self, i);
        }
        #[allow(clippy::wildcard_enum_match_arm)]
        fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
            self.prod_ident_refs.insert(i.method.to_string());
            visit::visit_expr_method_call(self, i);
        }
        #[allow(clippy::wildcard_enum_match_arm)]
        fn visit_pat(&mut self, i: &'ast Pat) {
            match i {
                Pat::Path(pp) => {
                    if let Some(last) = pp.path.segments.last() {
                        self.prod_pat_refs.insert(last.ident.to_string());
                    }
                }
                Pat::TupleStruct(pt) => {
                    if let Some(last) = pt.path.segments.last() {
                        self.prod_pat_refs.insert(last.ident.to_string());
                    }
                }
                Pat::Struct(ps) => {
                    if let Some(last) = ps.path.segments.last() {
                        self.prod_pat_refs.insert(last.ident.to_string());
                    }
                }
                Pat::Ident(pi) => {
                    let ident = pi.ident.to_string();
                    if ident.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                        self.prod_pat_refs.insert(ident);
                    }
                }
                _ => {}
            }
            visit::visit_pat(self, i);
        }
    }

    for path in rs_files {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let is_touched_file = touched_rs.is_empty() || touched_rs.contains(&rel);
        let Ok(ast) = syn::parse_file(&content) else {
            continue;
        };
        let mut visitor = ReachabilityVisitor {
            rel: &rel,
            content: &content,
            is_touched_file,
            added_lines,
            untracked_rs,
            new_pub_crate_fns: &mut new_pub_crate_fns,
            new_enum_variants: &mut new_enum_variants,
            prod_ident_refs: &mut prod_ident_refs,
            prod_pat_refs: &mut prod_pat_refs,
        };
        visitor.visit_file(&ast);
    }

    for (fn_name, rel, line_no) in new_pub_crate_fns {
        if !prod_ident_refs.contains(&fn_name) {
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "UNWIRED_DEAD_ARTIFACT".to_string(),
                location: format!("{rel}:{line_no}"),
                message: format!(
                    "[UNWIRED_DEAD_ARTIFACT] Newly added `pub(crate) fn {fn_name}` has 0 production call/reference sites."
                ),
                waiver_ticket: None,
            });
        }
    }

    for (enum_name, variant, rel, line_no) in new_enum_variants {
        if !prod_pat_refs.contains(&variant) && !prod_ident_refs.contains(&variant) {
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "UNWIRED_DEAD_ARTIFACT".to_string(),
                location: format!("{rel}:{line_no}"),
                message: format!(
                    "[UNWIRED_DEAD_ARTIFACT] Newly added enum variant `{enum_name}::{variant}` has 0 production match/reference handlers."
                ),
                waiver_ticket: None,
            });
        }
    }
}

/// Runs all 6 `syn` AST semantic scanners (`WT-56` R3) in fail-closed order.
pub fn audit_syn_ast_semantic_gates(
    repo_root: &Path,
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    contract_opt: Option<&serde_json::Value>,
    findings: &mut Vec<AuditFinding>,
) {
    audit_no_parallel_wrapper_overload(
        repo_root,
        added_lines,
        untracked_rs,
        contract_opt,
        findings,
    );
    audit_scattered_literal_call_sites(repo_root, added_lines, untracked_rs, findings);
    audit_ast_fail_open_on_safety_domain(repo_root, added_lines, untracked_rs, findings);
    audit_config_structs_deny_unknown_fields(repo_root, added_lines, untracked_rs, findings);
    audit_zero_exclusion_credentials_in_diff(repo_root, added_lines, untracked_rs, findings);
    audit_unwired_enum_and_pub_crate_symbols(repo_root, added_lines, untracked_rs, findings);
}

/// Validates the Ambiguity-Zero EARS `## [ASSUMPTIONS_AND_OPEN_QUESTIONS]` section of a SPEC (`WT-54` R2).
/// Requires all 5 ambiguity axes (`Origin`, `Units/Bounds`, `Failure Behavior`, `Auth/Risk Boundary`, `Cross-Domain Impact`)
/// and zero unresolved `TBD` / `UNKNOWN` / `OPEN_QUESTION` markers.
pub fn audit_spec_ambiguity_zero_ears(spec_text: &str) -> Vec<String> {
    let mut errs = Vec::new();
    let lines: Vec<&str> = spec_text.lines().collect();
    let section_start = lines.iter().position(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("##")
            && trimmed
                .to_ascii_uppercase()
                .contains("[ASSUMPTIONS_AND_OPEN_QUESTIONS]")
    });
    let Some(start_idx) = section_start else {
        errs.push(
            "[UNRESOLVED_SPEC_AMBIGUITY] SPEC missing mandatory `## [ASSUMPTIONS_AND_OPEN_QUESTIONS]` section with 5 ambiguity-lock axes."
                .to_string(),
        );
        return errs;
    };

    let mut section_lines: Vec<(usize, &str)> = Vec::new();
    for (offset, line) in lines.iter().enumerate().skip(start_idx + 1) {
        let trimmed = line.trim();
        if trimmed.starts_with("## ") || trimmed.starts_with("# ") {
            break;
        }
        section_lines.push((offset + 1, *line));
    }

    let section_lower = section_lines
        .iter()
        .map(|(_, l)| l.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join("\n");

    let required_axes: [(&str, &[&str]); 5] = [
        ("Origin", &["origin"]),
        ("Units & Bounds", &["units", "bounds"]),
        ("Failure Behavior (IF)", &["failure behavior", "(if)"]),
        ("Auth / Risk Boundary", &["auth", "risk boundary"]),
        (
            "Cross-Domain Impact",
            &["cross-domain impact", "cross-domain"],
        ),
    ];
    for (axis_label, needles) in required_axes {
        let present = needles.iter().any(|n| section_lower.contains(n));
        if !present {
            errs.push(format!(
                "[UNRESOLVED_SPEC_AMBIGUITY] Section `[ASSUMPTIONS_AND_OPEN_QUESTIONS]` missing required axis `{axis_label}`."
            ));
        }
    }

    let is_token_boundary = |b: u8| !(b.is_ascii_alphanumeric() || b == b'_');
    let contains_whole_word = |haystack: &str, needle: &str| -> bool {
        let h = haystack.as_bytes();
        let n = needle.as_bytes();
        if n.is_empty() || h.len() < n.len() {
            return false;
        }
        let mut i = 0usize;
        while i + n.len() <= h.len() {
            if &h[i..i + n.len()] == n {
                let left_ok = i == 0 || is_token_boundary(h[i - 1]);
                let right_ok = i + n.len() == h.len() || is_token_boundary(h[i + n.len()]);
                if left_ok && right_ok {
                    return true;
                }
            }
            i += 1;
        }
        false
    };

    for (line_no, raw_line) in &section_lines {
        let upper = raw_line.to_ascii_uppercase();
        if upper.contains("RESOLVED") {
            continue;
        }
        for marker in ["TBD", "UNKNOWN", "OPEN_QUESTION"] {
            if contains_whole_word(&upper, marker) {
                errs.push(format!(
                    "[UNRESOLVED_SPEC_AMBIGUITY] Line {line_no} in `[ASSUMPTIONS_AND_OPEN_QUESTIONS]` still contains unresolved `{marker}` without `RESOLVED` status."
                ));
                break;
            }
        }
    }

    errs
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
        assert!(is_high_risk_path(
            "crates/nautilus-rust-harness/src/mutation_freeze_gate.rs"
        ));
        assert!(is_high_risk_path(
            "crates/nautilus-rust-harness/src/learning_loop_engine.rs"
        ));
        // EARS ambiguity boundary & whole-word checks (kills moved-function mutants)
        assert!(
            !audit_spec_ambiguity_zero_ears("[ASSUMPTIONS_AND_OPEN_QUESTIONS]\nOrigin").is_empty()
        );
        let ok_ears = "## [ASSUMPTIONS_AND_OPEN_QUESTIONS]\nOrigin: a\nUnits & Bounds: b\nFailure Behavior (IF): c\nAuth / Risk Boundary: d\nCross-Domain Impact: FOO_TBD\nab\n# Next\nTBD\n";
        assert!(audit_spec_ambiguity_zero_ears(ok_ears).is_empty());
        let start_tbd = "## [ASSUMPTIONS_AND_OPEN_QUESTIONS]\nOrigin\nUnits & Bounds\nTBD\nFailure Behavior (IF)\nAuth / Risk Boundary\nCross-Domain Impact\n";
        let errs_start = audit_spec_ambiguity_zero_ears(start_tbd);
        assert!(
            errs_start
                .iter()
                .any(|e| e.contains("Line 4") && e.contains("TBD"))
        );
        let end_tbd = "## [ASSUMPTIONS_AND_OPEN_QUESTIONS]\nOrigin\nUnits & Bounds\nFailure Behavior (IF)\nAuth / Risk Boundary\nCross-Domain Impact: x TBD\n";
        assert!(
            audit_spec_ambiguity_zero_ears(end_tbd)
                .iter()
                .any(|e| e.contains("Line 6"))
        );
    }

    #[test]
    fn test_wt56_syn_ast_semantic_scanners_all_six_rules() {
        let root = temp_dir("wt56_syn_ast");
        let src_dir = root.join("crates/demo/src");
        let tests_dir = root.join("crates/demo/tests");
        assert!(fs::create_dir_all(&src_dir).is_ok());
        assert!(fs::create_dir_all(&tests_dir).is_ok());

        let dsn_prefix = concat!("post", "gres://");
        let kw_pub = "pub";
        let prod_code = format!(
            "\
use serde::Deserialize;

{kw_pub} fn execute_order() -> bool {{ true }}
{kw_pub} fn execute_order_v2() -> bool {{ true }}

{kw_pub} fn caller_legacy() -> bool {{ execute_order() }}

{kw_pub} fn persist_trade(mode: &str) -> usize {{ mode.len() }}
{kw_pub} fn site_a() -> usize {{ persist_trade(\"live_production\") }}
{kw_pub} fn site_b() -> usize {{ persist_trade(\"live_production\") }}
{kw_pub} fn site_c() -> usize {{ persist_trade(\"live_production\") }}

{kw_pub} fn check_safety(opt: Option<bool>) -> bool {{
    let is_redis_kill_switch_tripped = || opt;
    is_redis_kill_switch_tripped().unwrap_or(false)
}}

#[derive(Deserialize)]
{kw_pub} struct RiskLimits {{
    {kw_pub} max_leverage: f64,
}}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
{kw_pub} struct CleanLimits {{
    {kw_pub} max_leverage: f64,
}}

{kw_pub}(crate) fn unwired_internal_helper() -> i32 {{ 7 }}

{kw_pub} enum GateAction {{
    Active,
    DeadVariant,
}}

{kw_pub} fn handle_action(a: GateAction) -> u8 {{
    match a {{
        GateAction::Active => 1,
        _ => 0,
    }}
}}

#[cfg(test)]
mod tests {{
    #[test]
    fn test_with_secret() {{
        let _ignored_safety = Some(true).unwrap_or(false);
        let _dsn = \"{dsn_prefix}user:secret@127.0.0.1:5443/db\";
    }}
}}
"
        );
        assert!(fs::write(src_dir.join("lib.rs"), prod_code).is_ok());
        let integ_code = format!(
            "#[test]\nfn test_integ_cred() {{\n    let _pw = \"{}\";\n}}\n",
            concat!("nautilus_", "password=abc")
        );
        assert!(fs::write(tests_dir.join("integ_test.rs"), integ_code).is_ok());

        let empty_added = BTreeMap::new();
        let empty_untracked = BTreeSet::new();
        let mut findings = Vec::new();
        audit_syn_ast_semantic_gates(&root, &empty_added, &empty_untracked, None, &mut findings);

        let rule_ids: BTreeSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(
            rule_ids.contains("DUAL_PATH_WRAPPER_DRIFT"),
            "Expected DUAL_PATH_WRAPPER_DRIFT, got {rule_ids:?}"
        );
        assert!(
            rule_ids.contains("SCATTERED_LITERAL_CALL_SITES"),
            "Expected SCATTERED_LITERAL_CALL_SITES, got {rule_ids:?}"
        );
        assert!(
            rule_ids.contains("AST_FAIL_OPEN_SAFETY"),
            "Expected AST_FAIL_OPEN_SAFETY, got {rule_ids:?}"
        );
        assert!(
            rule_ids.contains("CONFIG_MISSING_DENY_UNKNOWN_FIELDS"),
            "Expected CONFIG_MISSING_DENY_UNKNOWN_FIELDS, got {rule_ids:?}"
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.rule_id == "CONFIG_MISSING_DENY_UNKNOWN_FIELDS"
                    && f.message.contains("CleanLimits")),
            "CleanLimits has deny_unknown_fields and must not be flagged"
        );
        let cred_hits: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "ZERO_EXCLUSION_CREDENTIAL_SCAN")
            .collect();
        assert_eq!(
            cred_hits.len(),
            2,
            "Expected credential hits in both #[cfg(test)] and tests/: {cred_hits:?}"
        );
        let unwired_hits: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "UNWIRED_DEAD_ARTIFACT")
            .collect();
        assert!(
            unwired_hits
                .iter()
                .any(|f| f.message.contains("unwired_internal_helper")),
            "Expected unwired pub(crate) fn hit: {unwired_hits:?}"
        );
        assert!(
            unwired_hits
                .iter()
                .any(|f| f.message.contains("DeadVariant")),
            "Expected unwired enum variant hit: {unwired_hits:?}"
        );

        // Deprecation waiver with deadline suppresses DUAL_PATH_WRAPPER_DRIFT
        let waiver_contract = serde_json::json!({
            "deprecation_waiver": [{"symbol": "execute_order", "deadline": "2027-01-01"}]
        });
        let mut waived_findings = Vec::new();
        audit_no_parallel_wrapper_overload(
            &root,
            &empty_added,
            &empty_untracked,
            Some(&waiver_contract),
            &mut waived_findings,
        );
        assert!(
            waived_findings.is_empty(),
            "Waived deprecation must pass: {waived_findings:?}"
        );

        // Malformed Rust syntax fails closed with AST_SYN_PARSE_ERROR
        assert!(fs::write(src_dir.join("broken.rs"), "pub fn broken( { {").is_ok());
        let mut parse_findings = Vec::new();
        audit_no_parallel_wrapper_overload(
            &root,
            &empty_added,
            &empty_untracked,
            None,
            &mut parse_findings,
        );
        assert!(
            parse_findings
                .iter()
                .any(|f| f.rule_id == "AST_SYN_PARSE_ERROR"),
            "Malformed Rust must fail closed: {parse_findings:?}"
        );

        let _removed = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wt56_c3_p1_regressions_diff_scoped_safety_and_zero_self_block() {
        // P1-WT56-02 regression: existing file defines `is_redis_kill_switch_tripped` on untouched line 1,
        // diff adds `.unwrap_or(false)` on line 6 -> MUST still emit AST_FAIL_OPEN_SAFETY.
        let root = temp_dir("wt56_p1_02");
        let src_dir = root.join("crates/demo/src");
        assert!(fs::create_dir_all(&src_dir).is_ok());
        let kw_pub = "pub";
        let src = format!(
            "\
{kw_pub} fn is_redis_kill_switch_tripped() -> Option<bool> {{ Some(true) }}
{kw_pub} fn safe_caller() -> Option<bool> {{
    is_redis_kill_switch_tripped()
}}
{kw_pub} fn new_buggy_caller() -> bool {{
    is_redis_kill_switch_tripped().unwrap_or(false)
}}
"
        );
        assert!(fs::write(src_dir.join("lib.rs"), src).is_ok());
        let mut added = BTreeMap::new();
        let mut line_set = BTreeSet::new();
        line_set.insert(6usize);
        added.insert("crates/demo/src/lib.rs".to_string(), line_set);
        let untracked = BTreeSet::new();
        let mut findings = Vec::new();
        audit_ast_fail_open_on_safety_domain(&root, &added, &untracked, &mut findings);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "AST_FAIL_OPEN_SAFETY"
                    && f.location == "crates/demo/src/lib.rs:6"),
            "Diff-scoped AST_FAIL_OPEN_SAFETY must catch line 6 even when ident exists on untouched line 1: {findings:?}"
        );
        let _removed = fs::remove_dir_all(&root);

        // P1-WT56-01 regression: running all 6 syn AST gates against WT-56's own workspace crates
        // with populated added_lines on mutation_freeze_gate.rs must produce 0 DUAL_PATH_WRAPPER_DRIFT.
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let mut self_added = BTreeMap::new();
        let all_lines: BTreeSet<usize> = (1..=1200).collect();
        self_added.insert(
            "crates/nautilus-rust-harness/src/mutation_freeze_gate.rs".to_string(),
            all_lines,
        );
        let mut self_findings = Vec::new();
        audit_syn_ast_semantic_gates(
            workspace_root,
            &self_added,
            &BTreeSet::new(),
            None,
            &mut self_findings,
        );
        assert!(
            !self_findings
                .iter()
                .any(|f| f.rule_id == "DUAL_PATH_WRAPPER_DRIFT"),
            "WT-56 must not self-block on DUAL_PATH_WRAPPER_DRIFT: {self_findings:?}"
        );
    }

    #[test]
    fn test_wt64_r3_scattered_literal_call_sites_is_diff_line_scoped() {
        let root = temp_dir("wt64_r3_scattered");
        let src_dir = root.join("crates/demo/src");
        assert!(fs::create_dir_all(&src_dir).is_ok());
        let src = "\
fn evaluate_entry_gates<T>(_s: T) {}
fn legacy_one() { evaluate_entry_gates(\"live_production\"); }
fn legacy_two() { evaluate_entry_gates(\"live_production\"); }
fn legacy_three() { evaluate_entry_gates(\"live_production\"); }
fn clean_param_caller(mode: &str) { evaluate_entry_gates(mode); }
fn turbo_caller() { evaluate_entry_gates::<&str>(\"paper\"); }
fn multiline_caller() {
    evaluate_entry_gates(
        \"shadow\"
    );
}
";
        assert!(fs::write(src_dir.join("lib.rs"), src).is_ok());

        // 1. Diff adds clean parameterized call (line 5) in file with untouched legacy bare literals -> MUST NOT block
        let mut clean_added = BTreeMap::new();
        clean_added.insert(
            "crates/demo/src/lib.rs".to_string(),
            BTreeSet::from([5usize]),
        );
        let mut findings_clean = Vec::new();
        audit_scattered_literal_call_sites(
            &root,
            &clean_added,
            &BTreeSet::new(),
            &mut findings_clean,
        );
        assert!(
            findings_clean.is_empty(),
            "adding non-literal call must not trigger SCATTERED_LITERAL_CALL_SITES: {findings_clean:?}"
        );

        // 2. Diff adds turbofish bare-literal call on line 6 -> MUST block
        let mut turbo_added = BTreeMap::new();
        turbo_added.insert(
            "crates/demo/src/lib.rs".to_string(),
            BTreeSet::from([6usize]),
        );
        let mut findings_turbo = Vec::new();
        audit_scattered_literal_call_sites(
            &root,
            &turbo_added,
            &BTreeSet::new(),
            &mut findings_turbo,
        );
        assert!(
            findings_turbo
                .iter()
                .any(|f| f.rule_id == "SCATTERED_LITERAL_CALL_SITES"),
            "turbofish bare-literal call on diff line must block: {findings_turbo:?}"
        );

        // 3. Diff touches ONLY the literal argument line (line 9) of a multi-line call -> MUST block
        let mut multi_added = BTreeMap::new();
        multi_added.insert(
            "crates/demo/src/lib.rs".to_string(),
            BTreeSet::from([9usize]),
        );
        let mut findings_multi = Vec::new();
        audit_scattered_literal_call_sites(
            &root,
            &multi_added,
            &BTreeSet::new(),
            &mut findings_multi,
        );
        assert!(
            findings_multi
                .iter()
                .any(|f| f.rule_id == "SCATTERED_LITERAL_CALL_SITES"),
            "multi-line bare-literal argument line on diff must block: {findings_multi:?}"
        );

        // 4. Whole-repo scan (empty added_lines & untracked_rs) -> MUST still detect
        let mut findings_full = Vec::new();
        audit_scattered_literal_call_sites(
            &root,
            &BTreeMap::new(),
            &BTreeSet::new(),
            &mut findings_full,
        );
        assert!(
            findings_full
                .iter()
                .any(|f| f.rule_id == "SCATTERED_LITERAL_CALL_SITES"),
            "whole-repo scan must still detect scattered literal call sites: {findings_full:?}"
        );

        // 5. Direct helper edge cases: nested parens, comments, ident boundary, fn def skipped
        let probe = "fn evaluate_entry_gates(x: &str) {}\n// evaluate_entry_gates(\"comment\")\nlet _ = other_evaluate_entry_gates(\"nope\");\nevaluate_entry_gates(wrap(\"lit\"));\n";
        assert!(find_bare_literal_call_line_ranges(probe, "evaluate_entry_gates").is_empty());
        let nested = "evaluate_entry_gates((1 + 2), \"lit\");\n";
        assert_eq!(
            find_bare_literal_call_line_ranges(nested, "evaluate_entry_gates"),
            vec![(1, 1)]
        );

        let _removed = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wt71_ast_silent_ok_unwrap_or_default_single_and_multiline() {
        let root =
            std::env::temp_dir().join(format!("wt71_ast_silent_ok_unwrap_{}", std::process::id()));
        let _removed = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/demo/src")).expect("mkdir");
        let src = "\
fn bad_single(p: &std::path::Path) -> String {
    std::fs::read_to_string(p).ok().unwrap_or_default()
}
fn bad_multi(p: &std::path::Path) -> String {
    std::fs::read_to_string(p)
        .ok()
        .unwrap_or_default()
}
#[cfg(test)]
mod tests {
    #[test]
    fn ok_in_tests() {
        let _ = std::fs::read_to_string(\"x\").ok().unwrap_or_default();
    }
}
";
        fs::write(root.join("crates/demo/src/lib.rs"), src).expect("write");

        let mut added = BTreeMap::new();
        added.insert(
            "crates/demo/src/lib.rs".to_string(),
            BTreeSet::from([2usize, 7usize, 13usize]),
        );
        let mut findings = Vec::new();
        audit_ast_fail_open_on_safety_domain(&root, &added, &BTreeSet::new(), &mut findings);
        let hits: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "AST_SILENT_OK_UNWRAP_OR_DEFAULT")
            .collect();
        assert_eq!(
            hits.len(),
            2,
            "Expected 2 production hits (single+multi), got {hits:?}"
        );
        assert!(hits.iter().any(|f| f.location.ends_with(":2")));
        assert!(hits.iter().any(|f| f.location.ends_with(":7")));
        assert!(!hits.iter().any(|f| f.location.ends_with(":13")));

        let _removed = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wt71_ast_silent_ok_unwrap_or_default_long_multiline_chain() {
        let root = std::env::temp_dir().join(format!(
            "wt71_ast_silent_ok_long_multi_{}",
            std::process::id()
        ));
        let _removed = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/demo/src")).expect("mkdir");
        let src = "\
fn bad_long_line_comments(p: &std::path::Path) -> String {
    std::fs::read_to_string(p)
        .ok()
        // intervening comment 1
        // intervening comment 2
        // intervening comment 3

        .unwrap_or_default()
}
fn bad_long_block_comment(p: &std::path::Path) -> String {
    std::fs::read_to_string(p)
        .ok()
        /* block comment line 1
         * block comment line 2
         * block comment line 3 */
        .unwrap_or_default()
}
";
        fs::write(root.join("crates/demo/src/lib.rs"), src).expect("write");

        // Touch only `.unwrap_or_default()` on fn #1 (line 8) and only `.ok()` on fn #2 (line 12)
        let mut added = BTreeMap::new();
        added.insert(
            "crates/demo/src/lib.rs".to_string(),
            BTreeSet::from([8usize, 12usize]),
        );
        let mut findings = Vec::new();
        audit_ast_fail_open_on_safety_domain(&root, &added, &BTreeSet::new(), &mut findings);
        let hits: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "AST_SILENT_OK_UNWRAP_OR_DEFAULT")
            .collect();
        assert_eq!(
            hits.len(),
            2,
            "Expected both long multi-line chains (>3 intervening lines) to be caught, got {hits:?}"
        );
        assert!(hits.iter().any(|f| f.location.ends_with(":8")));
        assert!(hits.iter().any(|f| f.location.ends_with(":12")));

        let _removed = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wt76a_ast_fail_open_path_existence_and_clock_fallback() {
        let root = std::env::temp_dir().join(format!(
            "harness_wt76a_ast_path_clock_{}",
            std::process::id()
        ));
        let _pre = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/demo/src")).expect("mkdir");
        let src = r#"use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn bad_checks(tombstone_path: &Path, transcript_path: &Path, vault_dir: &Path, normal_dir: &Path) -> u128 {
    let _a = tombstone_path.exists();
    let _b = transcript_path.is_file();
    let _c = vault_dir.is_dir();
    let _ok = normal_dir.exists();
    let _ok2 = tombstone_path.display();
    let _ok3 = vault_dir.exists(1);
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    #[test]
    fn allowed_in_test() {
        let tombstone_path = Path::new("x");
        let _ = tombstone_path.exists();
    }
}
"#;
        fs::write(root.join("crates/demo/src/lib.rs"), src).expect("write");

        let mut added = BTreeMap::new();
        added.insert(
            "crates/demo/src/lib.rs".to_string(),
            BTreeSet::from([5usize, 6, 7, 8, 9, 10, 11, 20]),
        );
        let mut findings = Vec::new();
        audit_ast_fail_open_on_safety_domain(&root, &added, &BTreeSet::new(), &mut findings);

        let path_hits: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "AST_FAIL_OPEN_PATH_EXISTENCE")
            .collect();
        assert_eq!(
            path_hits.len(),
            3,
            "Expected 3 AST_FAIL_OPEN_PATH_EXISTENCE hits (lines 5,6,7), got {path_hits:?}"
        );
        assert!(path_hits.iter().any(|f| f.location.ends_with(":5")));
        assert!(path_hits.iter().any(|f| f.location.ends_with(":6")));
        assert!(path_hits.iter().any(|f| f.location.ends_with(":7")));
        assert!(
            !path_hits.iter().any(|f| {
                f.location.ends_with(":8")
                    || f.location.ends_with(":9")
                    || f.location.ends_with(":10")
                    || f.location.ends_with(":20")
            }),
            "Non-safety path (line 8), non-existence method (line 9), argful exists (line 10), and #[cfg(test)] (line 20) must not trigger"
        );

        let clock_hits: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "AST_FAIL_OPEN_SAFETY")
            .collect();
        assert!(
            clock_hits.iter().any(|f| f.location.ends_with(":11")),
            "Expected AST_FAIL_OPEN_SAFETY on duration_since(UNIX_EPOCH).unwrap_or(0) (line 11), got {clock_hits:?}"
        );

        let _removed = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wt78b_no_mock_bypass_and_widened_fail_open_subprocess_scanner() {
        let root = std::env::temp_dir().join(format!(
            "harness_wt78b_sem_gates_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _pre = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/demo/src")).expect("mkdir");

        // File intentionally contains `mock` in its name to verify REQ-WT78B-04 removes mock prod bypass
        let src = r#"use std::process::Command;

fn run_git_diff_chunk(x: Result<String, ()>, y: Result<i32, ()>) -> String {
    let _a = x.ok().unwrap_or("fallback".to_string());
    let _b = y.ok().unwrap_or_else(|| 0);
    let _c = run_git_status().unwrap_or_else(|_| String::new());
    let _d = Command::new("git").arg("status").output().ok();
    let _e = std::process::Command::new("git").arg("diff").status().ok();
    let _f = Command::new("git").arg("rev-parse").output();
    String::new()
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    #[test]
    fn ok_in_test() {
        let _ = Command::new("git").arg("status").output().ok();
        let _ = Ok::<i32, ()>(1).ok().unwrap_or(0);
    }
}
"#;
        let rel = "crates/demo/src/mock_git_helper.rs";
        fs::write(root.join(rel), src).expect("write");

        let mut added = BTreeMap::new();
        added.insert(
            rel.to_string(),
            BTreeSet::from([4usize, 5, 6, 7, 8, 9, 18, 19]),
        );
        let mut findings = Vec::new();
        audit_ast_fail_open_on_safety_domain(&root, &added, &BTreeSet::new(), &mut findings);

        let silent_hits: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "AST_SILENT_OK_UNWRAP_OR_DEFAULT")
            .collect();
        assert!(
            silent_hits.iter().any(|f| f.location.ends_with(":4"))
                && silent_hits.iter().any(|f| f.location.ends_with(":5")),
            "Expected .ok().unwrap_or(...) (L4) and .ok().unwrap_or_else(...) (L5), got {silent_hits:?}"
        );
        assert!(
            !silent_hits.iter().any(|f| f.location.ends_with(":19")),
            "#[cfg(test)] must remain excluded: {silent_hits:?}"
        );

        let safety_hits: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "AST_FAIL_OPEN_SAFETY")
            .collect();
        assert!(
            safety_hits.iter().any(|f| f.location.ends_with(":6")),
            "Expected widened SAFETY_KEYWORDS + unwrap_or_else hit on L6, got {safety_hits:?}"
        );

        let sub_hits: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "AST_FAIL_OPEN_SUBPROCESS")
            .collect();
        assert_eq!(
            sub_hits.len(),
            2,
            "Expected 2 AST_FAIL_OPEN_SUBPROCESS hits (L7 output().ok(), L8 status().ok()), got {sub_hits:?}"
        );
        assert!(sub_hits.iter().any(|f| f.location.ends_with(":7")));
        assert!(sub_hits.iter().any(|f| f.location.ends_with(":8")));
        assert!(
            !sub_hits
                .iter()
                .any(|f| f.location.ends_with(":9") || f.location.ends_with(":18")),
            "Proper Result propagation (L9) and #[cfg(test)] (L18) must not trigger"
        );

        let _removed = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wt78b_subprocess_fail_open_multiline_whitespace_and_long_chain_variants() {
        let root = std::env::temp_dir().join(format!(
            "harness_wt78b_sem_multiline_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _pre = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/demo/src")).expect("mkdir");

        let src = r#"use std::process::Command;

struct Dummy;
impl Dummy {
    fn output(&self) -> Result<(), ()> { Ok(()) }
}

fn run_multiline_and_long_chains() {
    let _safe_non_cmd = Dummy.output().ok();
    let _multiline_output = Command::new("git")
        .arg("status")
        .output()
        // inline comment between .output() and .ok()
        .ok();
    let _spaced_status = Command :: new ("git")
        .args(["diff", "--stat"]) /* block comment */
        .status ( ) /* between status and ok */
        .ok ( );
    let _long_chain = Command::new("git")
        .env("A_LONG_ENV_KEY_01", "val1")
        .env("A_LONG_ENV_KEY_02", "val2")
        .env("A_LONG_ENV_KEY_03", "val3")
        .env("A_LONG_ENV_KEY_04", "val4")
        .env("A_LONG_ENV_KEY_05", "val5")
        .env("A_LONG_ENV_KEY_06", "val6")
        .env("A_LONG_ENV_KEY_07", "val7")
        .env("A_LONG_ENV_KEY_08", "val8")
        .env("A_LONG_ENV_KEY_09", "val9")
        .env("A_LONG_ENV_KEY_10", "val10")
        .env("A_LONG_ENV_KEY_11", "val11")
        .env("A_LONG_ENV_KEY_12", "val12")
        .output()
        .ok();
}
"#;
        let rel = "crates/demo/src/multiline_cmd.rs";
        fs::write(root.join(rel), src).expect("write");

        let mut added = BTreeMap::new();
        added.insert(rel.to_string(), BTreeSet::from([9usize, 14, 18, 33]));
        let mut findings = Vec::new();
        audit_ast_fail_open_on_safety_domain(&root, &added, &BTreeSet::new(), &mut findings);

        let sub_hits: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "AST_FAIL_OPEN_SUBPROCESS")
            .collect();
        assert_eq!(
            sub_hits.len(),
            3,
            "Expected 3 multiline/whitespace/long-chain AST_FAIL_OPEN_SUBPROCESS hits (L14, L18, L33), got {sub_hits:?}"
        );
        assert!(sub_hits.iter().any(|f| f.location.ends_with(":14")));
        assert!(sub_hits.iter().any(|f| f.location.ends_with(":18")));
        assert!(sub_hits.iter().any(|f| f.location.ends_with(":33")));
        assert!(
            !sub_hits.iter().any(|f| f.location.ends_with(":9")),
            "Non-Command Dummy.output().ok() (L9) must not trigger AST_FAIL_OPEN_SUBPROCESS: {sub_hits:?}"
        );

        let _removed = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wt78b_fail_open_statement_prefix_and_ast_branch_kills() {
        let (c_empty, l_empty) = build_compact_prod_buffer("");
        assert!(find_compact_needles_in_order(&c_empty, &l_empty, &[".output().ok("]).is_empty());
        let (c_ord, l_ord) = build_compact_prod_buffer("a.status().ok();\nb.output().ok();\n");
        assert_eq!(
            find_compact_needles_in_order(&c_ord, &l_ord, &[".output().ok(", ".status().ok("]),
            vec![(1, 1), (2, 2)]
        );

        let root = std::env::temp_dir().join(format!("nrh_wt78b_sem_kills_{}", std::process::id()));
        let _cleanup = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/demo/src")).expect("mkdir");
        let src = r#"fn f(risk_gate: Option<f64>) {
    let _ = other.output().ok();
    let _ = Other::new("git").output().ok();
    let _ = Command::other("git").output().ok();
    let _ = wrapper(Command::new("git")).output().ok();
    let _ = Command::new("git")
        .output()
        .ok();
    let untouched_after = 1;
    let _ = risk_gate.unwrap_or(0.0);
    let _ = risk_gate.unwrap_or(1e-12);
    let _ = risk_gate.unwrap_or(-1.0);
    let _ = vec![other.output().ok()];
    let _ = Command::new("git").env("A", { let v = "val"; v }).arg("{").output().ok();
    let _ = Command::new("git").env("B", { let _ = Command::new("sub").status().ok(); "v" }).output().ok();
}
"#;
        let rel = "crates/demo/src/branch_kills.rs";
        fs::write(root.join(rel), src).expect("write");
        let mut added = BTreeMap::new();
        added.insert(
            rel.to_string(),
            BTreeSet::from([2usize, 3, 4, 5, 9, 10, 11, 12, 13, 14, 15]),
        );
        let mut findings = Vec::new();
        audit_ast_fail_open_on_safety_domain(&root, &added, &BTreeSet::new(), &mut findings);
        let sub: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "AST_FAIL_OPEN_SUBPROCESS")
            .collect();
        assert_eq!(
            sub.len(),
            4,
            "expected L5, L14 block-chain, and L15 inner+outer: {sub:?}"
        );
        assert!(sub.iter().any(|f| f.location.ends_with(":5")));
        assert!(sub.iter().any(|f| f.location.ends_with(":14")));
        assert_eq!(
            sub.iter().filter(|f| f.location.ends_with(":15")).count(),
            2
        );
        assert!(!sub.iter().any(|f| f.location.ends_with(":2")));
        assert!(!sub.iter().any(|f| f.location.ends_with(":3")));
        assert!(!sub.iter().any(|f| f.location.ends_with(":4")));
        assert!(!sub.iter().any(|f| f.location.ends_with(":9")));
        assert!(!sub.iter().any(|f| f.location.ends_with(":13")));
        let fo: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "AST_FAIL_OPEN_SAFETY")
            .collect();
        assert_eq!(fo.len(), 1, "only 0.0 at L10 (not 1e-12 or -1.0): {fo:?}");
        assert!(fo[0].location.ends_with(":10"));
        let _cleanup = fs::remove_dir_all(&root);
    }
}
