//! @module: NAUTILUS_RUST_NODE
//! @pillar: P1_GOVERNANCE_AND_ARCHITECTURE_SSOT
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Universal Aerospace CIA Boundaries 3-6 adapters (Config Schema, :8089 HTTP/UI & Telegram, Wire/WAL/Redis :6389, and Doct @pillar/@icd_layers/@q2_coupling SSOT validation)
//! @q2_coupling: Upstream(cia_gate.rs, architecture_db_sync.rs, doct_scanner.rs) -> Downstream(harness_core_pure::architecture_ssot, architecture_db_sync::probe_path_kind, syn, serde_json)
//! @q3_bounds: Zero SQL migrations; zero unsafe; fail-closed on non-dir configs, malformed JSON, parse error, or invalid @pillar/@icd_layers/dangling @q2_coupling path
//! @q4_test: crates/nautilus-rust-harness/src/cia_boundary_adapters.rs::test_wt79b_boundaries_3_to_6_invariants

use crate::architecture_db_sync::{PathProbeKind, probe_path_kind};
use anyhow::{Context, Result, anyhow, bail};
use harness_core_pure::architecture_ssot::{
    ArchitectureEdge, ArchitectureNode, EdgeKind, NodeKind, NodeStatus, StorageEngine,
    compute_ssot_fnv1a64_hex, validate_project_id, validate_safe_rel_path,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use syn::visit::Visit;

const CONFIG_EXTS: &[&str] = &["json", "yaml", "yml", "toml"];
const UI_EXTS: &[&str] = &["js", "mjs", "html"];
const UI_SKIP_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "graphify-out",
    "docs",
    "data",
    "bin",
    "configs",
    "sql",
];
const ICD_LAYERS: &[&str] = &[
    "L1_AST",
    "L2_CONTAINER_ENV",
    "L2_SUBPROCESS_CLI",
    "L2_HOT_RELOAD",
    "L3_DB_SCHEMA",
    "L4_JSON_WIRE",
    "L5_FAIL_CLOSED",
];
const WIRE_SUFFIXES: &[&str] = &[
    "Contract", "Dto", "Receipt", "Record", "Envelope", "Snapshot", "Report", "Manifest", "State",
    "Card", "Event", "Payload",
];

fn is_valid_pillar(raw: &str) -> bool {
    let b = raw.trim().as_bytes();
    b.len() >= 4
        && b[0] == b'P'
        && (b'1'..=b'6').contains(&b[1])
        && b[2] == b'_'
        && b[3..]
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

fn is_safe_token(raw: &str, extra: &[u8]) -> bool {
    !raw.is_empty()
        && raw.len() <= 160
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

fn has_forbidden_q2_traversal_or_backslash(raw: &str) -> bool {
    if raw.contains('\\') {
        return true;
    }
    raw.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | ';' | ':' | '=' | '<' | '>' | '|' | '(' | ')' | '[' | ']' | '`' | '"' | '\''
            )
    })
    .any(|tok| tok.split('/').any(|seg| seg == ".."))
}

fn extract_concrete_governed_paths(raw: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for tok in raw.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '`' | '"' | '\'')
    }) {
        let t = tok.trim_matches(|c: char| matches!(c, ':' | '.' | '|'));
        if !(t.starts_with("crates/") || t.starts_with("configs/") || t.starts_with("sql/")) {
            continue;
        }
        if t.contains("..") || t.contains("::") || t.bytes().any(|b| b"*{}<>$".contains(&b)) {
            continue;
        }
        if let Some(last) = t.rsplit('/').next()
            && last.contains('.')
            && !last.ends_with('.')
        {
            out.insert(t.to_string());
        }
    }
    out.into_iter().collect()
}

/// Validates `@pillar`, `@icd_layers`, and concrete `@q2_coupling` paths fail-closed (`REQ-WT79B-05`).
pub fn validate_doct_coupling_metadata(
    repo_root: &Path,
    rel_path: &str,
    tags: &BTreeMap<String, String>,
    directives: &mut Vec<String>,
) {
    if let Some(pillar) = tags.get("@pillar")
        && !is_valid_pillar(pillar)
    {
        directives.push(format!(
            "[INVALID_DOCT_PILLAR] File `{rel_path}`: `@pillar` `{pillar}` must match `P1_..P6_<UPPER_SNAKE>`."
        ));
    }

    if let Some(layers_raw) = tags.get("@icd_layers") {
        let toks: Vec<&str> = layers_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let bad: Vec<&str> = toks
            .iter()
            .copied()
            .filter(|t| !ICD_LAYERS.contains(t))
            .collect();
        if toks.is_empty() || !bad.is_empty() {
            directives.push(format!(
                "[INVALID_DOCT_ICD_LAYERS] File `{rel_path}`: `@icd_layers` `{layers_raw}` has empty or unknown token(s) `{}`.",
                bad.join(", ")
            ));
        }
    }

    if let Some(q2_raw) = tags.get("@q2_coupling") {
        if q2_raw.trim().is_empty() {
            directives.push(format!(
                "[INVALID_DOCT_Q2_COUPLING] File `{rel_path}`: `@q2_coupling` cannot be empty."
            ));
            return;
        }
        if has_forbidden_q2_traversal_or_backslash(q2_raw) {
            directives.push(format!(
                "[INVALID_DOCT_Q2_COUPLING] File `{rel_path}`: `@q2_coupling` contains forbidden path traversal or backslash."
            ));
            return;
        }
        for p in extract_concrete_governed_paths(q2_raw) {
            let safe_p = match validate_safe_rel_path(&p) {
                Ok(v) => v,
                Err(err) => {
                    directives.push(format!(
                        "[INVALID_DOCT_Q2_COUPLING] File `{rel_path}`: unsafe `@q2_coupling` path `{p}` ({err})."
                    ));
                    continue;
                }
            };
            let full = repo_root.join(&safe_p);
            match probe_path_kind(&full, "DOCT_Q2_STAT_FAILED") {
                Ok(PathProbeKind::File) => {}
                Ok(PathProbeKind::Missing) => directives.push(format!(
                    "[BROKEN_DOCT_Q2_COUPLING] File `{rel_path}`: `@q2_coupling` references missing path `{safe_p}`."
                )),
                Ok(PathProbeKind::Dir | PathProbeKind::Other) => directives.push(format!(
                    "[BROKEN_DOCT_Q2_COUPLING] File `{rel_path}`: `@q2_coupling` path `{safe_p}` is not a regular file."
                )),
                Err(err) => directives.push(format!(
                    "[BROKEN_DOCT_Q2_COUPLING] File `{rel_path}`: failed probing `{safe_p}` ({err})."
                )),
            }
        }
    }
}

fn collect_config_files(repo_root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let base = repo_root.join("configs");
    match probe_path_kind(&base, "CIA_CONFIG_STAT_FAILED")? {
        PathProbeKind::Missing => return Ok(Vec::new()),
        PathProbeKind::Dir => {}
        PathProbeKind::File | PathProbeKind::Other => {
            bail!("[CIA_CONFIG_ROOT_NOT_DIR] `configs` is not dir")
        }
    }
    let (mut stk, mut out) = (vec![base], Vec::new());
    while let Some(dir) = stk.pop() {
        for ent in fs::read_dir(&dir)
            .with_context(|| format!("[CIA_CONFIG_READ_DIR_FAILED] `{}`", dir.display()))?
        {
            let ent = ent?;
            let (p, ft) = (ent.path(), ent.file_type()?);
            if ft.is_symlink() {
                bail!("[CIA_CONFIG_SYMLINK_FORBIDDEN] `{}`", p.display());
            }
            if ft.is_dir() {
                stk.push(p);
            } else if ft.is_file()
                && let Some(ext) = p.extension().and_then(|e| e.to_str())
                && CONFIG_EXTS.contains(&ext.to_ascii_lowercase().as_str())
            {
                let rel_raw = p
                    .strip_prefix(repo_root)
                    .map_err(|_| anyhow!("[CIA_CONFIG_PATH_OUTSIDE_REPO]"))?
                    .to_string_lossy()
                    .replace('\\', "/");
                let rel = validate_safe_rel_path(&rel_raw).map_err(|e| anyhow!("{e}"))?;
                out.push((rel, p));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn collect_ui_script_files(repo_root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let (mut stk, mut out) = (vec![repo_root.to_path_buf()], Vec::new());
    while let Some(dir) = stk.pop() {
        for ent in fs::read_dir(&dir)
            .with_context(|| format!("[CIA_UI_READ_DIR_FAILED] `{}`", dir.display()))?
        {
            let ent = ent?;
            let (p, ft) = (ent.path(), ent.file_type()?);
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.starts_with('.') || UI_SKIP_DIRS.contains(&name) {
                continue;
            }
            if ft.is_symlink() {
                bail!("[CIA_UI_SYMLINK_FORBIDDEN] `{}`", p.display());
            }
            if ft.is_dir() {
                stk.push(p);
            } else if ft.is_file()
                && let Some(ext) = p.extension().and_then(|e| e.to_str())
                && UI_EXTS.contains(&ext.to_ascii_lowercase().as_str())
            {
                let rel_raw = p
                    .strip_prefix(repo_root)
                    .map_err(|_| anyhow!("[CIA_UI_PATH_OUTSIDE_REPO]"))?
                    .to_string_lossy()
                    .replace('\\', "/");
                let rel = validate_safe_rel_path(&rel_raw).map_err(|e| anyhow!("{e}"))?;
                out.push((rel, p));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn mk_node(
    pid: &str,
    key: String,
    kind: NodeKind,
    eng: StorageEngine,
    src: String,
    hash: String,
    sha: &str,
) -> Result<ArchitectureNode> {
    if key.len() > 255 {
        bail!("[CIA_NODE_KEY_TOO_LONG] `{key}`");
    }
    let n = ArchitectureNode {
        project_id: pid.into(),
        node_key: key,
        node_kind: kind,
        storage_engine: eng,
        pillar: None,
        source_path: src,
        status: NodeStatus::Active,
        introduced_wt: None,
        retired_wt: None,
        superseded_by_key: None,
        archive_reason: None,
        source_hash: hash,
        last_commit_sha: sha.into(),
        metadata: BTreeMap::new(),
    };
    n.validate().map_err(|e| anyhow!("{e}"))?;
    Ok(n)
}

fn mk_edge(
    pid: &str,
    from: &str,
    to: &str,
    kind: EdgeKind,
    ev: &str,
    sha: &str,
) -> ArchitectureEdge {
    ArchitectureEdge {
        project_id: pid.into(),
        from_node_key: from.into(),
        to_node_key: to.into(),
        edge_kind: kind,
        evidence_path: ev.into(),
        last_commit_sha: sha.into(),
        is_active: true,
    }
}

fn is_cfg_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && a.meta
                .require_list()
                .ok()
                .is_some_and(|l| l.tokens.to_string().contains("test"))
    })
}

fn has_serde_wire_derives(attrs: &[syn::Attribute]) -> bool {
    let (mut ser, mut de) = (false, false);
    for a in attrs {
        if a.path().is_ident("derive")
            && let Ok(l) = a.meta.require_list()
        {
            let s = l.tokens.to_string();
            if s.contains("Serialize") {
                ser = true;
            }
            if s.contains("Deserialize") {
                de = true;
            }
        }
    }
    ser && de
}

#[derive(Default)]
struct BoundaryAstVis {
    lits: Vec<String>,
    wire_defs: BTreeSet<String>,
    wal_defs: BTreeSet<String>,
    idents: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for BoundaryAstVis {
    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        if !is_cfg_test_attr(&i.attrs) {
            syn::visit::visit_item_mod(self, i);
        }
    }
    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        if !is_cfg_test_attr(&i.attrs) {
            syn::visit::visit_item_fn(self, i);
        }
    }
    fn visit_item_struct(&mut self, i: &'ast syn::ItemStruct) {
        if is_cfg_test_attr(&i.attrs) {
            return;
        }
        if matches!(i.vis, syn::Visibility::Public(_)) && has_serde_wire_derives(&i.attrs) {
            let name = i.ident.to_string();
            if name.contains("Wal") {
                self.wal_defs.insert(name);
            } else if WIRE_SUFFIXES.iter().any(|s| name.ends_with(s)) {
                self.wire_defs.insert(name);
            }
        }
        syn::visit::visit_item_struct(self, i);
    }
    fn visit_item_enum(&mut self, i: &'ast syn::ItemEnum) {
        if is_cfg_test_attr(&i.attrs) {
            return;
        }
        if matches!(i.vis, syn::Visibility::Public(_)) && has_serde_wire_derives(&i.attrs) {
            let name = i.ident.to_string();
            if name.contains("Wal") {
                self.wal_defs.insert(name);
            } else if WIRE_SUFFIXES.iter().any(|s| name.ends_with(s)) {
                self.wire_defs.insert(name);
            }
        }
        syn::visit::visit_item_enum(self, i);
    }
    fn visit_expr_lit(&mut self, i: &'ast syn::ExprLit) {
        if let syn::Lit::Str(s) = &i.lit {
            self.lits.push(s.value());
        }
    }
    fn visit_ident(&mut self, i: &'ast syn::Ident) {
        self.idents.insert(i.to_string());
    }
    fn visit_macro(&mut self, i: &'ast syn::Macro) {
        type Punc = syn::punctuated::Punctuated<syn::Expr, syn::Token![,]>;
        if let Ok(a) = i.parse_body_with(Punc::parse_terminated) {
            a.iter().for_each(|e| self.visit_expr(e));
        }
        syn::visit::visit_macro(self, i);
    }
}

fn normalize_api_route_with_verb(raw: &str) -> Option<(String, bool)> {
    let s = raw.trim();
    let (rest, has_verb) = if let Some(r) = s
        .strip_prefix("GET ")
        .or_else(|| s.strip_prefix("POST "))
        .or_else(|| s.strip_prefix("PUT "))
        .or_else(|| s.strip_prefix("DELETE "))
    {
        (r.trim(), true)
    } else {
        (s, false)
    };
    if !rest.starts_with("/api/") {
        return None;
    }
    let path = rest
        .split(['?', '#', ' ', '"', '\'', '`', ')'])
        .next()?
        .trim_end_matches('/');
    if path.len() <= 5 || !is_safe_token(path, b"/_-") {
        return None;
    }
    Some((path.to_string(), has_verb))
}

fn normalize_api_route(raw: &str) -> Option<String> {
    normalize_api_route_with_verb(raw).map(|(p, _)| p)
}

fn extract_fetch_api_routes(lit: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = lit.as_bytes();
    let mut idx = 0;
    while let Some(pos) = lit[idx..].find("fetch") {
        let start = idx + pos;
        let abs = start + 5;
        let boundary_ok = start == 0 || {
            let prev = bytes[start - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_')
        };
        let tail = lit[abs..].trim_start();
        if boundary_ok && let Some(after_paren) = tail.strip_prefix('(') {
            let arg = after_paren.trim_start();
            if let Some(q) = arg.as_bytes().first().copied()
                && matches!(q, b'\'' | b'"' | b'`')
            {
                let inner = &arg[1..];
                if let Some(end) = inner.find(q as char)
                    && let Some(route) = normalize_api_route(&inner[..end])
                {
                    out.push(route);
                }
            }
        }
        idx = abs;
    }
    out
}

fn extract_redis_ops(lit: &str) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    let toks: Vec<&str> = lit.split_whitespace().collect();
    for i in 0..toks.len() {
        let cmd = toks[i].to_ascii_uppercase();
        let (is_prod, chan_opt) = match cmd.as_str() {
            "XADD" | "PUBLISH" => (true, toks.get(i + 1).copied()),
            "SUBSCRIBE" => (false, toks.get(i + 1).copied()),
            "XREAD" => {
                let s_idx = toks[i + 1..]
                    .iter()
                    .position(|t| t.eq_ignore_ascii_case("STREAMS"));
                (false, s_idx.and_then(|o| toks.get(i + 2 + o).copied()))
            }
            _ => continue,
        };
        if let Some(raw) = chan_opt {
            let clean = raw.trim_matches(|c: char| matches!(c, '\'' | '"' | ',' | ';' | ')'));
            if is_safe_token(clean, b"_.:-") {
                out.push((is_prod, clean.to_string()));
            }
        }
    }
    out
}

fn extract_q2_header_line(src: &str) -> Option<String> {
    src.lines()
        .take(20)
        .find_map(|l| l.trim().strip_prefix("//! @q2_coupling:"))
        .map(|s| s.trim().to_string())
}

/// Enriches architecture graph with Universal CIA Boundaries 3–6 (`REQ-WT79B-02..06`).
pub fn enrich_architecture_graph_with_boundaries_3_to_6(
    root: &Path,
    pid: &str,
    sha: &str,
    nm: &mut BTreeMap<String, ArchitectureNode>,
    es: &mut BTreeSet<ArchitectureEdge>,
) -> Result<()> {
    let proj = validate_project_id(pid).map_err(|e| anyhow!("{e}"))?;
    if sha.trim().is_empty() || sha.len() > 64 {
        bail!("[CIA_BOUNDARY_INVALID_SHA]");
    }

    // Boundary 3: Discover & validate configs/** (fail-closed on malformed JSON or empty files).
    let cfg_files = collect_config_files(root)?;
    let mut cfg_by_rel: BTreeMap<String, String> = BTreeMap::new();
    let mut basename_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (rel, full) in &cfg_files {
        let bytes = fs::read(full)
            .with_context(|| format!("[CIA_CONFIG_READ_FAILED] `{}`", full.display()))?;
        let text = String::from_utf8(bytes.clone())
            .with_context(|| format!("[CIA_CONFIG_INVALID_UTF8] `{rel}`"))?;
        if text.trim().is_empty() {
            bail!("[CIA_CONFIG_EMPTY_FILE] `{rel}`");
        }
        if rel.to_ascii_lowercase().ends_with(".json") {
            let _: serde_json::Value = serde_json::from_str(&text)
                .with_context(|| format!("[CIA_CONFIG_INVALID_JSON] `{rel}`"))?;
        }
        let key = format!("cfg:{rel}");
        let node = mk_node(
            &proj,
            key.clone(),
            NodeKind::ConfigFile,
            StorageEngine::None,
            rel.clone(),
            compute_ssot_fnv1a64_hex(&bytes),
            sha,
        )?;
        nm.entry(key.clone()).or_insert(node);
        cfg_by_rel.insert(rel.clone(), key);
        if let Some(bn) = Path::new(rel).file_name().and_then(|s| s.to_str()) {
            *basename_counts.entry(bn.to_string()).or_insert(0) += 1;
        }
    }
    let unique_cfg_bn: BTreeMap<String, String> = cfg_by_rel
        .iter()
        .filter_map(|(rel, key)| {
            let bn = Path::new(rel).file_name()?.to_str()?;
            (basename_counts.get(bn).copied() == Some(1)).then(|| (bn.to_string(), key.clone()))
        })
        .collect();

    // Collect active Rust modules from nm and parse non-test AST once per file.
    let mut rust_mods: Vec<(String, String, String, BoundaryAstVis)> = Vec::new();
    let mut path_to_key: BTreeMap<String, String> = BTreeMap::new();
    let mut stem_to_path: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for n in nm.values() {
        if n.status == NodeStatus::Active {
            path_to_key.insert(n.source_path.clone(), n.node_key.clone());
            if n.node_kind == NodeKind::RustModule {
                let full = root.join(&n.source_path);
                match probe_path_kind(&full, "CIA_BOUNDARY_RUST_STAT_FAILED")? {
                    PathProbeKind::File => {}
                    PathProbeKind::Missing | PathProbeKind::Dir | PathProbeKind::Other => {
                        bail!("[CIA_BOUNDARY_RUST_MISSING] `{}`", n.source_path)
                    }
                }
                let src = fs::read_to_string(&full).with_context(|| {
                    format!("[CIA_BOUNDARY_RUST_READ_FAILED] `{}`", n.source_path)
                })?;
                let parsed = syn::parse_file(&src).with_context(|| {
                    format!("[CIA_BOUNDARY_SYN_PARSE_FAILED] `{}`", n.source_path)
                })?;
                let mut vis = BoundaryAstVis::default();
                vis.visit_file(&parsed);
                if let Some(stem) = Path::new(&n.source_path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    && !matches!(stem, "lib" | "main")
                {
                    stem_to_path
                        .entry(format!("{stem}.rs"))
                        .or_default()
                        .push(n.source_path.clone());
                }
                rust_mods.push((n.node_key.clone(), n.source_path.clone(), src, vis));
            }
        }
    }

    // Track Boundary 4 (HTTP /api/* & Telegram) and Boundary 5 (Redis, WAL, Wire DTOs).
    let mut api_decl: BTreeMap<String, (String, String, bool)> = BTreeMap::new();
    let mut api_fetch: Vec<(String, String, String)> = Vec::new();
    let mut tg_users: Vec<(String, String)> = Vec::new();
    let mut tg_owner: Option<String> = cfg_by_rel
        .contains_key("configs/telemetry/telegram_routing.json")
        .then(|| "configs/telemetry/telegram_routing.json".to_string());
    let mut redis_prod: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut redis_cons: Vec<(String, String, String)> = Vec::new();
    let mut wire_owner: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut wal_owner: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();

    for (rk, rel, src, vis) in &rust_mods {
        // Boundary 3: Config references in Rust string literals.
        for lit in &vis.lits {
            for (crel, ckey) in &cfg_by_rel {
                if lit.contains(crel.as_str()) {
                    es.insert(mk_edge(&proj, rk, ckey, EdgeKind::Configures, rel, sha));
                }
            }
            for (bn, ckey) in &unique_cfg_bn {
                if lit == bn || lit.ends_with(&format!("/{bn}")) {
                    es.insert(mk_edge(&proj, rk, ckey, EdgeKind::Configures, rel, sha));
                }
            }
            // Boundary 4: HTTP /api/* route declarations & JS fetch consumers.
            for r in extract_fetch_api_routes(lit) {
                api_fetch.push((rk.clone(), rel.clone(), r));
            }
            if let Some((route, has_verb)) = normalize_api_route_with_verb(lit) {
                match api_decl.get(&route) {
                    Some((_, _, true)) => {}
                    Some((_, _, false)) if has_verb => {
                        api_decl.insert(route, (rk.clone(), rel.clone(), true));
                    }
                    Some(_) => {}
                    None => {
                        api_decl.insert(route, (rk.clone(), rel.clone(), has_verb));
                    }
                }
            }
            // Boundary 4: Telegram surface.
            if lit.contains("sendMessage")
                || lit.contains("api.telegram.org")
                || lit.contains("telegram_routing.json")
            {
                if tg_owner.is_none() && rel.contains("telegram") {
                    tg_owner = Some(rel.clone());
                }
                tg_users.push((rk.clone(), rel.clone()));
            }
            // Boundary 5: Redis commands.
            for (is_prod, chan) in extract_redis_ops(lit) {
                if is_prod {
                    redis_prod
                        .entry(chan)
                        .or_insert_with(|| (rk.clone(), rel.clone()));
                } else {
                    redis_cons.push((rk.clone(), rel.clone(), chan));
                }
            }
        }
        for w in &vis.wire_defs {
            wire_owner
                .entry(w.clone())
                .or_default()
                .push((rk.clone(), rel.clone()));
        }
        for w in &vis.wal_defs {
            wal_owner
                .entry(w.clone())
                .or_default()
                .push((rk.clone(), rel.clone()));
        }

        // Boundary 6: @q2_coupling -> doct:<target_path> edges.
        if let Some(q2) = extract_q2_header_line(src) {
            let mut cited_paths = BTreeSet::new();
            for p in extract_concrete_governed_paths(&q2) {
                if path_to_key.contains_key(&p) && p != *rel {
                    cited_paths.insert(p);
                }
            }
            for tok in q2.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.') {
                if tok.ends_with(".rs")
                    && let Some(paths) = stem_to_path.get(tok)
                    && paths.len() == 1
                    && paths[0] != *rel
                {
                    cited_paths.insert(paths[0].clone());
                }
            }
            for target_rel in cited_paths {
                let dk = format!("doct:{target_rel}");
                let node = mk_node(
                    &proj,
                    dk.clone(),
                    NodeKind::SpecDoc,
                    StorageEngine::None,
                    target_rel,
                    compute_ssot_fnv1a64_hex(dk.as_bytes()),
                    sha,
                )?;
                nm.entry(dk.clone()).or_insert(node);
                es.insert(mk_edge(&proj, rk, &dk, EdgeKind::Calls, rel, sha));
            }
        }
    }

    // Boundary 4: discover standalone JS/HTML UI fetch consumers outside ignored dirs.
    for (rel, full) in collect_ui_script_files(root)? {
        let src =
            fs::read_to_string(&full).with_context(|| format!("[CIA_UI_READ_FAILED] `{rel}`"))?;
        let routes = extract_fetch_api_routes(&src);
        if routes.is_empty() {
            continue;
        }
        let uk = format!("ui:{rel}");
        let node = mk_node(
            &proj,
            uk.clone(),
            NodeKind::WorkflowFlow,
            StorageEngine::None,
            rel.clone(),
            compute_ssot_fnv1a64_hex(src.as_bytes()),
            sha,
        )?;
        nm.entry(uk.clone()).or_insert(node);
        for r in routes {
            api_fetch.push((uk.clone(), rel.clone(), r));
        }
    }

    // Materialize Boundary 4 HTTP :8089 nodes & edges.
    for (cons_k, cons_rel, route) in api_fetch {
        if let Some((decl_k, decl_rel, _)) = api_decl.get(&route)
            && *decl_k != cons_k
        {
            let ak = format!("api8089:{route}");
            let node = mk_node(
                &proj,
                ak.clone(),
                NodeKind::WorkflowFlow,
                StorageEngine::None,
                decl_rel.clone(),
                compute_ssot_fnv1a64_hex(ak.as_bytes()),
                sha,
            )?;
            nm.entry(ak.clone()).or_insert(node);
            es.insert(mk_edge(&proj, decl_k, &ak, EdgeKind::Calls, decl_rel, sha));
            es.insert(mk_edge(
                &proj,
                &cons_k,
                &ak,
                EdgeKind::Calls,
                &cons_rel,
                sha,
            ));
        }
    }

    // Materialize Boundary 4 Telegram node & edges.
    if let Some(owner_rel) = tg_owner.or_else(|| tg_users.first().map(|(_, r)| r.clone())) {
        let mut linked = false;
        let tk = "tg:telegram_routing".to_string();
        for (uk, urel) in tg_users {
            if urel != owner_rel {
                linked = true;
                es.insert(mk_edge(&proj, &uk, &tk, EdgeKind::Calls, &urel, sha));
            }
        }
        if linked {
            let node = mk_node(
                &proj,
                tk.clone(),
                NodeKind::WorkflowFlow,
                StorageEngine::None,
                owner_rel,
                compute_ssot_fnv1a64_hex(tk.as_bytes()),
                sha,
            )?;
            nm.entry(tk).or_insert(node);
        }
    }

    // Materialize Boundary 5 Redis :6389 nodes & edges.
    for (cons_k, cons_rel, chan) in redis_cons {
        if let Some((prod_k, prod_rel)) = redis_prod.get(&chan)
            && *prod_k != cons_k
        {
            let rdk = format!("redis:{chan}");
            let node = mk_node(
                &proj,
                rdk.clone(),
                NodeKind::WorkflowFlow,
                StorageEngine::Redis6389,
                prod_rel.clone(),
                compute_ssot_fnv1a64_hex(rdk.as_bytes()),
                sha,
            )?;
            nm.entry(rdk.clone()).or_insert(node);
            es.insert(mk_edge(
                &proj,
                &cons_k,
                &rdk,
                EdgeKind::Calls,
                &cons_rel,
                sha,
            ));
        }
    }

    // Materialize Boundary 5 Wire DTO & WAL nodes & edges (unique definers referenced cross-module).
    for (prefix, owners) in [("wire", &wire_owner), ("wal", &wal_owner)] {
        for (name, defs) in owners {
            if defs.len() != 1 {
                continue;
            }
            let (def_k, def_rel) = &defs[0];
            let wk = format!("{prefix}:{name}");
            let mut linked = false;
            for (rk, rel, _, vis) in &rust_mods {
                if rk != def_k && vis.idents.contains(name) {
                    linked = true;
                    es.insert(mk_edge(&proj, rk, &wk, EdgeKind::Calls, rel, sha));
                }
            }
            if linked {
                let node = mk_node(
                    &proj,
                    wk.clone(),
                    NodeKind::WorkflowFlow,
                    StorageEngine::None,
                    def_rel.clone(),
                    compute_ssot_fnv1a64_hex(wk.as_bytes()),
                    sha,
                )?;
                nm.entry(wk).or_insert(node);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_core_pure::cia_engine::{CiaBoundary, CiaSeverity, compute_cia_report};

    fn tmpd(tag: &str) -> Result<PathBuf> {
        let p = std::env::temp_dir().join(format!(
            "nrh_wt79b_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir_all(&p)?;
        Ok(p)
    }

    fn wr(p: &Path, s: &str) -> Result<()> {
        if let Some(d) = p.parent() {
            fs::create_dir_all(d)?;
        }
        fs::write(p, s)?;
        Ok(())
    }

    fn rmod(pid: &str, rel: &str, sha: &str) -> ArchitectureNode {
        mk_node(
            pid,
            format!("rust:{rel}"),
            NodeKind::RustModule,
            StorageEngine::None,
            rel.into(),
            compute_ssot_fnv1a64_hex(rel.as_bytes()),
            sha,
        )
        .expect("rmod")
    }

    #[test]
    fn test_wt79b_boundaries_3_to_6_invariants() -> Result<()> {
        let tmp = tmpd("b36")?;
        let pid = "harness-flow";
        let sha_owned = "a".repeat(64);
        let sha = sha_owned.as_str();
        let kw = "pub";

        // Boundary 3: valid JSON + YAML configs
        wr(
            &tmp.join("configs/gates/harness_invariants.json"),
            r#"{"schema":"1.0"}"#,
        )?;
        wr(
            &tmp.join("configs/telemetry/telegram_routing.json"),
            r#"{"routes":[]}"#,
        )?;
        wr(&tmp.join("configs/universe/costs.yaml"), "fee_bps: 4\n")?;

        // Boundary 3..6 Rust modules (a_ui sorts before z_http to test HTTP verb precedence)
        let m_ui = "crates/a/src/a_ui.rs";
        let m_http = "crates/a/src/z_http.rs";
        let m_tg = "crates/a/src/tg_send.rs";
        let m_prod = "crates/a/src/bus_prod.rs";
        let m_cons = "crates/a/src/bus_cons.rs";
        wr(
            &tmp.join(m_http),
            &format!(
                "//! @q2_coupling: Self({m_http}) -> Downstream(configs/gates/harness_invariants.json, crates/a/src/missing.rs)\n\
                 use serde::{{Deserialize, Serialize}};\n\
                 #[allow(test_attr)]\n\
                 #[derive(Serialize, Deserialize)]\n\
                 {kw} struct DigestDto {{ {kw} ok: bool }}\n\
                 #[derive(Serialize)]\n\
                 {kw} struct HalfSerdeDto {{ {kw} x: u8 }}\n\
                 #[derive(Serialize, Deserialize)]\n\
                 struct PrivDto {{ {kw} x: u8 }}\n\
                 mod sub {{ {kw} fn routes() {{ let _ = format!(\"{{}}\", \"GET /api/digest\"); let _ = \"configs/gates/harness_invariants.json\"; let _ = \"costs.yaml\"; }} }}\n\
                 #[cfg(test)] mod tests {{ #[derive(Serialize, Deserialize)] {kw} struct FakeWalRecord; {kw} fn x() {{ let _ = \"GET /api/fake\"; }} }}\n"
            ),
        )?;
        wr(
            &tmp.join(m_ui),
            &format!(
                "//! @q2_coupling: Upstream(z_http.rs) -> Downstream(bus_prod.rs)\n\
                 {kw} fn html() {{ let _ = \"/api/digest\"; let _ = \"other.yaml\"; let _ = \"fetch('/api/digest?k=1')\"; let _ = vec![DigestDto {{ ok: true }}]; let _ = (HalfSerdeDto {{ x: 1 }}, PrivDto {{ x: 1 }}); }}\n"
            ),
        )?;
        wr(
            &tmp.join(m_tg),
            &format!(
                "{kw} fn notify() {{ let _ = \"https://api.telegram.org/bot/sendMessage\"; let _ = \"telegram_routing.json\"; }}\n"
            ),
        )?;
        wr(
            &tmp.join(m_prod),
            &format!(
                "#[derive(Serialize, Deserialize)]\n\
                 {kw} struct Gate03WalRecord {{ {kw} id: u64 }}\n\
                 #[derive(Serialize, Deserialize)]\n\
                 {kw} enum OrderEvent {{ Filled }}\n\
                 #[derive(Serialize, Deserialize)]\n\
                 enum PrivEvent {{ Hidden }}\n\
                 {kw} fn pub_ev() {{ let _ = \"PUBLISH ticks:btc\"; let _ = \"XADD stream:ord *\"; }}\n\
                 #[cfg(test)] fn hidden_fn() {{ let _ = \"PUBLISH hidden:ch\"; }}\n"
            ),
        )?;
        wr(
            &tmp.join(m_cons),
            &format!(
                "{kw} fn sub_ev(_r: Gate03WalRecord, _e: OrderEvent, _p: PrivEvent) {{ let _ = \"SUBSCRIBE ticks:btc\"; let _ = \"SUBSCRIBE hidden:ch\"; let _ = \"XREAD STREAMS stream:ord 0\"; }}\n"
            ),
        )?;

        wr(
            &tmp.join("web/sub/app.js"),
            "async function load() { return fetch(`/api/digest?k=1`); }\n",
        )?;
        wr(&tmp.join("web/sub/util.js"), "export const v = 1;\n")?;
        wr(&tmp.join("web/sub/notes.txt"), "fetch('/api/digest')\n")?;
        wr(
            &tmp.join("crates/a/ui/panel.html"),
            "<script>fetch('/api/digest');</script>\n",
        )?;
        wr(&tmp.join(".hidden/bad.js"), "fetch('/api/digest');\n")?;
        wr(&tmp.join("target/gen.js"), "fetch('/api/digest');\n")?;

        let mut nm = BTreeMap::new();
        for m in [m_http, m_ui, m_tg, m_prod, m_cons] {
            let n = rmod(pid, m, sha);
            nm.insert(n.node_key.clone(), n);
        }
        let mut es = BTreeSet::new();
        enrich_architecture_graph_with_boundaries_3_to_6(&tmp, pid, sha, &mut nm, &mut es)?;

        let nodes: Vec<_> = nm.values().cloned().collect();
        let edges: Vec<_> = es.iter().cloned().collect();

        // Boundary 3: editing harness_invariants.json impacts http_srv.rs as ConfigSchema
        let rep_cfg = compute_cia_report(
            pid,
            Some("WT-79B"),
            &["configs/gates/harness_invariants.json".into()],
            &[],
            &nodes,
            &edges,
            &BTreeSet::new(),
        )
        .map_err(|e| anyhow!("{e}"))?;
        assert!(
            rep_cfg
                .items
                .iter()
                .any(|i| { i.target_path == m_http && i.boundary == CiaBoundary::ConfigSchema })
        );

        // Boundary 4a: editing http_srv.rs impacts ui_tab.rs via api8089:/api/digest (Breaking)
        let rep_api = compute_cia_report(
            pid,
            Some("WT-79B"),
            &[m_http.into()],
            &[],
            &nodes,
            &edges,
            &BTreeSet::new(),
        )
        .map_err(|e| anyhow!("{e}"))?;
        assert!(rep_api.items.iter().any(|i| {
            i.target_path == m_ui
                && i.boundary == CiaBoundary::ApiUi8089
                && i.severity == CiaSeverity::Breaking
        }));
        assert!(es.iter().any(|e| {
            e.from_node_key == format!("rust:{m_http}")
                && e.to_node_key == "api8089:/api/digest"
                && e.edge_kind == EdgeKind::Calls
        }));
        assert!(nm.contains_key("ui:web/sub/app.js"));
        assert!(nm.contains_key("ui:crates/a/ui/panel.html"));
        assert!(!nm.contains_key("ui:web/sub/util.js"));
        assert!(!nm.contains_key("ui:web/sub/notes.txt"));
        assert!(!nm.contains_key("ui:.hidden/bad.js"));
        assert!(!nm.contains_key("ui:target/gen.js"));
        assert!(es.iter().any(|e| {
            e.from_node_key == "ui:web/sub/app.js"
                && e.to_node_key == "api8089:/api/digest"
                && e.edge_kind == EdgeKind::Calls
        }));
        assert!(rep_api.items.iter().any(|i| {
            i.target_path == "web/sub/app.js"
                && i.boundary == CiaBoundary::ApiUi8089
                && i.severity == CiaSeverity::Breaking
        }));
        assert!(rep_api.items.iter().any(|i| {
            i.target_path == "crates/a/ui/panel.html"
                && i.boundary == CiaBoundary::ApiUi8089
                && i.severity == CiaSeverity::Breaking
        }));

        // Boundary 4b: editing telegram_routing.json impacts tg_send.rs as ApiUi8089 (Breaking)
        let rep_tg = compute_cia_report(
            pid,
            Some("WT-79B"),
            &["configs/telemetry/telegram_routing.json".into()],
            &[],
            &nodes,
            &edges,
            &BTreeSet::new(),
        )
        .map_err(|e| anyhow!("{e}"))?;
        assert!(rep_tg.items.iter().any(|i| {
            i.target_path == m_tg
                && i.boundary == CiaBoundary::ApiUi8089
                && i.severity == CiaSeverity::Breaking
        }));

        // Boundary 5: editing bus_prod.rs impacts bus_cons.rs via Redis & WAL as WireContract (Breaking)
        let rep_wire = compute_cia_report(
            pid,
            Some("WT-79B"),
            &[m_prod.into()],
            &[],
            &nodes,
            &edges,
            &BTreeSet::new(),
        )
        .map_err(|e| anyhow!("{e}"))?;
        assert!(rep_wire.items.iter().any(|i| {
            i.target_path == m_cons
                && i.boundary == CiaBoundary::WireContract
                && i.severity == CiaSeverity::Breaking
        }));
        assert!(nm.contains_key("redis:ticks:btc"));
        assert!(nm.contains_key("redis:stream:ord"));
        assert!(!nm.contains_key("redis:hidden:ch"));
        assert!(nm.contains_key("wal:Gate03WalRecord"));
        assert!(nm.contains_key("wire:DigestDto"));
        assert!(nm.contains_key("wire:OrderEvent"));
        assert!(!nm.contains_key("wire:PrivEvent"));
        assert!(!nm.contains_key("wire:HalfSerdeDto"));
        assert!(!nm.contains_key("wire:PrivDto"));
        assert!(!nm.contains_key("wal:FakeWalRecord"));
        assert!(!nm.contains_key("api8089:/api/fake"));
        assert!(!es.iter().any(|e| {
            e.from_node_key == format!("rust:{m_http}") && e.to_node_key == "wire:DigestDto"
        }));
        assert!(!es.iter().any(|e| {
            e.from_node_key == format!("rust:{m_tg}") && e.to_node_key == "wire:DigestDto"
        }));
        assert!(es.iter().any(|e| {
            e.from_node_key == format!("rust:{m_http}")
                && e.to_node_key == "cfg:configs/universe/costs.yaml"
                && e.edge_kind == EdgeKind::Configures
        }));
        assert!(!es.iter().any(|e| {
            e.from_node_key == format!("rust:{m_ui}")
                && e.to_node_key == "cfg:configs/universe/costs.yaml"
        }));

        // Boundary 6: doct edges present (no self-edge, no missing-target edge) and validator checks
        assert!(nm.contains_key(&format!("doct:{m_prod}")));
        assert!(nm.contains_key("doct:configs/gates/harness_invariants.json"));
        assert!(es.iter().any(|e| {
            e.from_node_key == format!("rust:{m_ui}") && e.to_node_key == format!("doct:{m_http}")
        }));
        assert!(!es.iter().any(|e| {
            e.from_node_key == format!("rust:{m_http}") && e.to_node_key == format!("doct:{m_http}")
        }));
        assert!(!nm.contains_key("doct:crates/a/src/missing.rs"));
        let mut dirs = Vec::new();
        let mut ok_tags = BTreeMap::new();
        ok_tags.insert(
            "@pillar".into(),
            "P1_GOVERNANCE_AND_ARCHITECTURE_SSOT".into(),
        );
        ok_tags.insert(
            "@icd_layers".into(),
            "L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED".into(),
        );
        ok_tags.insert(
            "@q2_coupling".into(),
            format!("Upstream({m_http}) -> Downstream(configs/gates/harness_invariants.json, docs/reports/*)"),
        );
        validate_doct_coupling_metadata(&tmp, m_ui, &ok_tags, &mut dirs);
        assert!(dirs.is_empty(), "unexpected directives: {dirs:?}");

        let mut bad_tags = BTreeMap::new();
        bad_tags.insert("@pillar".into(), "P9_UNKNOWN".into());
        bad_tags.insert("@icd_layers".into(), "L1_AST, L9_FAKE".into());
        bad_tags.insert(
            "@q2_coupling".into(),
            "Downstream(configs/gates/does_not_exist.json)".into(),
        );
        validate_doct_coupling_metadata(&tmp, m_ui, &bad_tags, &mut dirs);
        assert!(dirs.iter().any(|d| d.contains("[INVALID_DOCT_PILLAR]")));
        assert!(dirs.iter().any(|d| d.contains("[INVALID_DOCT_ICD_LAYERS]")));
        assert!(dirs.iter().any(|d| d.contains("[BROKEN_DOCT_Q2_COUPLING]")));

        let mut empty_tags = BTreeMap::new();
        empty_tags.insert("@pillar".into(), "P1_".into());
        empty_tags.insert("@icd_layers".into(), " , ".into());
        empty_tags.insert("@q2_coupling".into(), "   ".into());
        let mut dirs2 = Vec::new();
        validate_doct_coupling_metadata(&tmp, m_ui, &empty_tags, &mut dirs2);
        assert_eq!(dirs2.len(), 3);

        // Fail-closed negative cases: malformed JSON, empty config, non-dir configs, bad SHA
        let sha65 = "a".repeat(65);
        assert!(
            enrich_architecture_graph_with_boundaries_3_to_6(&tmp, pid, " ", &mut nm, &mut es)
                .is_err()
        );
        assert!(
            enrich_architecture_graph_with_boundaries_3_to_6(&tmp, pid, &sha65, &mut nm, &mut es)
                .is_err()
        );
        assert!(
            mk_node(
                pid,
                "k".repeat(255),
                NodeKind::ConfigFile,
                StorageEngine::None,
                "configs/a.json".into(),
                "0123456789abcdef".into(),
                sha
            )
            .is_ok()
        );
        assert!(
            mk_node(
                pid,
                "k".repeat(256),
                NodeKind::ConfigFile,
                StorageEngine::None,
                "configs/a.json".into(),
                "0123456789abcdef".into(),
                sha
            )
            .is_err()
        );
        // Telegram fallback owner without telegram_routing.json (api.telegram.org + telegram_routing.json)
        let tmptg = tmpd("tgfb")?;
        let m_tb = "crates/a/src/telegram_bot.rs";
        let m_al = "crates/a/src/alerter.rs";
        wr(
            &tmptg.join(m_tb),
            &format!("{kw} fn b() {{ let _ = \"https://api.telegram.org/bot\"; }}\n"),
        )?;
        wr(
            &tmptg.join(m_al),
            &format!("{kw} fn a() {{ let _ = \"telegram_routing.json\"; }}\n"),
        )?;
        let mut nmtg = BTreeMap::from([
            (format!("rust:{m_tb}"), rmod(pid, m_tb, sha)),
            (format!("rust:{m_al}"), rmod(pid, m_al, sha)),
        ]);
        let mut estg = BTreeSet::new();
        enrich_architecture_graph_with_boundaries_3_to_6(&tmptg, pid, sha, &mut nmtg, &mut estg)?;
        assert_eq!(
            nmtg.get("tg:telegram_routing")
                .map(|n| n.source_path.as_str()),
            Some(m_tb)
        );
        assert!(estg.iter().any(|e| {
            e.from_node_key == format!("rust:{m_al}") && e.to_node_key == "tg:telegram_routing"
        }));
        if let Err(e) = fs::remove_dir_all(&tmptg) {
            eprintln!("tmp cleanup ignored: {e}");
        }
        fs::create_dir_all(tmp.join("configs/v1.dir"))?;
        let mut dirs3 = Vec::new();
        validate_doct_coupling_metadata(
            &tmp,
            m_ui,
            &BTreeMap::from([("@q2_coupling".into(), "Downstream(configs/v1.dir)".into())]),
            &mut dirs3,
        );
        assert!(dirs3.iter().any(|d| d.contains("not a regular file")));
        fs::remove_dir_all(tmp.join("configs/v1.dir"))?;
        let mut dirs4 = Vec::new();
        validate_doct_coupling_metadata(
            &tmp,
            m_ui,
            &BTreeMap::from([(
                "@q2_coupling".into(),
                "Downstream(crates/../secret.rs)".into(),
            )]),
            &mut dirs4,
        );
        assert!(
            dirs4
                .iter()
                .any(|d| d.contains("[INVALID_DOCT_Q2_COUPLING]"))
        );
        wr(&tmp.join("configs/gates/bad.json"), "{broken")?;
        assert!(
            enrich_architecture_graph_with_boundaries_3_to_6(&tmp, pid, sha, &mut nm, &mut es)
                .is_err()
        );
        fs::remove_file(tmp.join("configs/gates/bad.json"))?;
        wr(&tmp.join("configs/gates/empty.yaml"), "   \n")?;
        assert!(
            enrich_architecture_graph_with_boundaries_3_to_6(&tmp, pid, sha, &mut nm, &mut es)
                .is_err()
        );

        let tmp2 = tmpd("nondir")?;
        wr(&tmp2.join("configs"), "not a dir")?;
        let (mut nm2, mut es2) = (BTreeMap::new(), BTreeSet::new());
        assert!(
            enrich_architecture_graph_with_boundaries_3_to_6(&tmp2, pid, sha, &mut nm2, &mut es2)
                .is_err()
        );
        // Invalid Rust syntax and missing Rust file must fail closed
        let tmp3 = tmpd("badsyn")?;
        wr(
            &tmp3.join("crates/a/src/bad.rs"),
            &format!("{kw} fn ( broken {{"),
        )?;
        let mut nm3 = BTreeMap::from([(
            "rust:crates/a/src/bad.rs".into(),
            rmod(pid, "crates/a/src/bad.rs", sha),
        )]);
        assert!(
            enrich_architecture_graph_with_boundaries_3_to_6(&tmp3, pid, sha, &mut nm3, &mut es2)
                .is_err()
        );
        let mut nm4 = BTreeMap::from([(
            "rust:crates/a/src/missing.rs".into(),
            rmod(pid, "crates/a/src/missing.rs", sha),
        )]);
        assert!(
            enrich_architecture_graph_with_boundaries_3_to_6(&tmp3, pid, sha, &mut nm4, &mut es2)
                .is_err()
        );
        // Config diff invalidates compute_live_cia_diff_fingerprint
        let tmpg = tmpd("cfgfp")?;
        wr(&tmpg.join("configs/gates/a.json"), r#"{"v":1}"#)?;
        for a in [
            &["init", "-q"][..],
            &["config", "user.email", "t@e.local"][..],
            &["config", "user.name", "t"][..],
            &["add", "."][..],
            &["commit", "-q", "-m", "init"][..],
        ] {
            let st = std::process::Command::new("git")
                .current_dir(&tmpg)
                .args(a)
                .status()?;
            assert!(st.success());
        }
        let fp1 = crate::cia_gate::compute_live_cia_diff_fingerprint(&tmpg)?;
        wr(&tmpg.join("configs/gates/a.json"), r#"{"v":2}"#)?;
        let fp2 = crate::cia_gate::compute_live_cia_diff_fingerprint(&tmpg)?;
        assert_ne!(fp1, fp2);

        for d in [&tmp, &tmp2, &tmp3, &tmpg] {
            if let Err(e) = fs::remove_dir_all(d) {
                eprintln!("tmp cleanup ignored: {e}");
            }
        }
        Ok(())
    }

    #[test]
    fn test_wt79b_helper_mutation_boundaries() {
        assert!(is_valid_pillar("P1_A") && is_valid_pillar("P6_X_9"));
        assert!(
            !is_valid_pillar("P0_A")
                && !is_valid_pillar("P7_A")
                && !is_valid_pillar("X1_A")
                && !is_valid_pillar("P1-A")
                && !is_valid_pillar("P1_a")
                && !is_valid_pillar("P1_")
        );
        let s160 = "a".repeat(160);
        let s161 = "a".repeat(161);
        assert!(
            is_safe_token("a-1_b", b"_-")
                && is_safe_token(&s160, b"")
                && !is_safe_token(&s161, b"")
                && !is_safe_token("", b"_-")
                && !is_safe_token("a b", b"_-")
        );
        assert_eq!(
            normalize_api_route("POST /api/halt?x=1").as_deref(),
            Some("/api/halt")
        );
        assert_eq!(
            normalize_api_route("PUT /api/cfg").as_deref(),
            Some("/api/cfg")
        );
        assert_eq!(
            normalize_api_route("DELETE /api/job/1").as_deref(),
            Some("/api/job/1")
        );
        assert_eq!(
            normalize_api_route("GET /api/digest/").as_deref(),
            Some("/api/digest")
        );
        assert!(normalize_api_route("/api/").is_none() && normalize_api_route("/health").is_none());
        assert_eq!(
            extract_fetch_api_routes(
                r#"window.fetch("/api/a") + prefetch("/api/no") + _fetch("/api/no2") + fetch(`/api/b?x=1`) + fetch ('/api/c')"#
            ),
            vec!["/api/a", "/api/b", "/api/c"]
        );
        assert_eq!(
            extract_redis_ops("PUBLISH ch.1 msg"),
            vec![(true, "ch.1".into())]
        );
        assert_eq!(
            extract_redis_ops("XREAD COUNT 1 STREAMS st:1 0"),
            vec![(false, "st:1".into())]
        );
        assert_eq!(
            extract_concrete_governed_paths(
                "Downstream(crates/a/src/b.rs, configs/gates/*.json, sql/08.sql, crates/a/src/{x}.rs, crates/a/src/<x>.rs, crates/a/src/$x.rs, crates/../x.rs, crates/a/src/b.rs::fn)"
            ),
            vec!["crates/a/src/b.rs".to_string(), "sql/08.sql".to_string()]
        );
    }

    #[test]
    fn test_wt80d_q2_coupling_allows_range_notation_and_blocks_path_traversal() -> Result<()> {
        let tmp = tmpd("wt80d_q2")?;
        let governed_file = "crates/a/src/b.rs";
        wr(&tmp.join(governed_file), "pub fn ok() {}\n")?;

        // Direct helper boundary assertions (kills boolean/branch mutants on every operator)
        assert!(!has_forbidden_q2_traversal_or_backslash(
            "Upstream(module-a..module-e, P1..P6) -> Downstream(shared_step00..shared_step06, D:/harness-flow/harness-rust.cmd)"
        ));
        assert!(has_forbidden_q2_traversal_or_backslash(
            r"Downstream(D:\harness-flow\harness-rust.cmd)"
        ));
        assert!(has_forbidden_q2_traversal_or_backslash(
            "Upstream .. Downstream"
        ));
        assert!(has_forbidden_q2_traversal_or_backslash(
            "Downstream(../secret.rs)"
        ));
        assert!(has_forbidden_q2_traversal_or_backslash(
            "Downstream(crates/../secret.rs)"
        ));
        assert!(has_forbidden_q2_traversal_or_backslash(
            "Downstream(configs/..)"
        ));
        assert!(has_forbidden_q2_traversal_or_backslash(
            "Upstream:../secret.rs"
        ));

        // End-to-end validate_doct_coupling_metadata: range notation + existing governed path -> 0 directives
        let mut ok_dirs = Vec::new();
        validate_doct_coupling_metadata(
            &tmp,
            governed_file,
            &BTreeMap::from([(
                "@q2_coupling".into(),
                format!(
                    "Upstream(module-a..module-e, nautilus-rust-node) -> Downstream(shared_step00..shared_step06, {governed_file}, D:/harness-flow/harness-rust.cmd)"
                ),
            )]),
            &mut ok_dirs,
        );
        assert!(
            ok_dirs.is_empty(),
            "range notation and valid POSIX paths must pass, got: {ok_dirs:?}"
        );

        // End-to-end validate_doct_coupling_metadata: every traversal & backslash shape -> [INVALID_DOCT_Q2_COUPLING]
        for bad_q2 in [
            "Downstream(crates/../secret.rs)",
            "Downstream(../secret.rs)",
            "Downstream(configs/..)",
            "Upstream .. Downstream",
            "Upstream:../secret.rs",
            r"Downstream(D:\harness-flow\harness-rust.cmd)",
        ] {
            let mut bad_dirs = Vec::new();
            validate_doct_coupling_metadata(
                &tmp,
                governed_file,
                &BTreeMap::from([("@q2_coupling".into(), bad_q2.into())]),
                &mut bad_dirs,
            );
            assert!(
                bad_dirs
                    .iter()
                    .any(|d| d.contains("[INVALID_DOCT_Q2_COUPLING]")),
                "expected [INVALID_DOCT_Q2_COUPLING] for `{bad_q2}`, got: {bad_dirs:?}"
            );
        }

        if let Err(e) = fs::remove_dir_all(&tmp) {
            eprintln!("tmp cleanup ignored: {e}");
        }
        Ok(())
    }
}
