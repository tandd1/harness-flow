//! @module: NAUTILUS_RUST_NODE
//! @pillar: P1_GOVERNANCE_AND_ARCHITECTURE_SSOT
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Universal Aerospace CIA Gate: sqlparser DDL, syn Rust AST, pg_depend, --impact-check, Gates A & B
//! @q2_coupling: Upstream(lifecycle.rs, git_worktree.rs, architecture_db_sync.rs) -> Downstream(cia_engine, sqlparser, syn, pg_store)
//! @q3_bounds: Fail-closed on invalid DDL/Graphify/hashes, out-of-scope BREAKING (Gate A), and unverified BREAKING (Gate B)
//! @q4_test: crates/nautilus-rust-harness/src/cia_gate.rs::test_wt79a_cia_gate_sqlparser_syn_gates_and_rc3_yaml

use crate::architecture_db_sync::{PathProbeKind, probe_path_kind, read_head_commit_info};
use crate::config::{
    HarnessRuntimeConfig, PgConnectionConfig, get_arg_value, resolve_vault_root_dir,
};
use crate::pg_store::PgExecutor;
use crate::vault_crypto::{
    compute_sha256_hex, sign_c3_attestation_payload, verify_c3_attestation_payload,
};
use anyhow::{Context, Result, anyhow, bail};
use harness_core_pure::architecture_ssot::{
    ArchitectureEdge, ArchitectureNode, EdgeKind, NodeKind, NodeStatus, StorageEngine,
    compute_ssot_fnv1a64_hex, validate_project_id, validate_safe_rel_path,
};
use harness_core_pure::cia_engine::{
    ArchitectureColumn, CiaBoundary, CiaReport, CiaSeverity, CiaStatus, compute_cia_report,
    compute_cia_report_hash, parse_graphify_rust_call_edges, render_vcrm_table,
};
use serde::{Deserialize, Serialize};
use sqlparser::ast::{
    AlterColumnOperation as ACO, AlterTableOperation as ATO, ColumnOption as CO, ObjectName,
    ObjectType, Query, SetExpr, Statement as Stmt, TableConstraint as TC, TableFactor,
    TableWithJoins,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use syn::visit::Visit;

/// Parsed SQL DDL nodes, columns, and schema edges (`REQ-WT79A-03`).
#[derive(Debug, Clone, Default)]
pub struct SqlAstSchemaExtract {
    /// Active table/view/matview nodes.
    pub nodes: Vec<ArchitectureNode>,
    /// Extracted columns for `harness.architecture_columns`.
    pub columns: Vec<ArchitectureColumn>,
    /// Extracted `ForeignKey` / `DependsOnView` edges.
    pub edges: Vec<ArchitectureEdge>,
}

struct NodeCtx<'a> {
    proj: &'a str,
    rel: &'a str,
    hash: &'a str,
    sha: &'a str,
    eng: StorageEngine,
    pfx: &'static str,
}

impl<'a> NodeCtx<'a> {
    fn key(&self, n: &ObjectName) -> String {
        format!("{}:{}", self.pfx, norm_name(n))
    }
    fn node(&self, key: &str, kind: NodeKind, pillar: Option<&str>) -> ArchitectureNode {
        ArchitectureNode {
            project_id: self.proj.into(),
            node_key: key.into(),
            node_kind: kind,
            storage_engine: self.eng,
            pillar: pillar.map(str::to_string),
            source_path: self.rel.into(),
            status: NodeStatus::Active,
            introduced_wt: None,
            retired_wt: None,
            superseded_by_key: None,
            archive_reason: None,
            source_hash: self.hash.into(),
            last_commit_sha: self.sha.into(),
            metadata: BTreeMap::new(),
        }
    }
    fn edge(&self, from: &str, to: &str, kind: EdgeKind) -> ArchitectureEdge {
        mk_edge(self.proj, from, to, kind, self.rel, self.sha)
    }
    fn col(
        &self,
        t: &str,
        n: &str,
        dt: String,
        null: bool,
        ord: u32,
    ) -> Result<ArchitectureColumn> {
        let c = ArchitectureColumn {
            project_id: self.proj.into(),
            table_node_key: t.into(),
            column_name: n.into(),
            data_type: dt,
            is_nullable: null,
            ordinal_position: ord,
            source_path: self.rel.into(),
            last_commit_sha: self.sha.into(),
            is_active: true,
        };
        c.validate().map_err(|e| anyhow!("{e}"))?;
        Ok(c)
    }
}

fn mk_edge(p: &str, f: &str, t: &str, k: EdgeKind, ev: &str, sha: &str) -> ArchitectureEdge {
    ArchitectureEdge {
        project_id: p.into(),
        from_node_key: f.into(),
        to_node_key: t.into(),
        edge_kind: k,
        evidence_path: ev.into(),
        last_commit_sha: sha.into(),
        is_active: true,
    }
}

fn lo(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

fn rel_of(root: &Path, p: &Path, tag: &str) -> Result<String> {
    Ok(p.strip_prefix(root)
        .map_err(|_| anyhow!("[{tag}] `{}`", p.display()))?
        .to_string_lossy()
        .replace('\\', "/"))
}

fn probe_opt_file(p: &Path, stat_tag: &str, nonfile_tag: &str) -> Result<bool> {
    match probe_path_kind(p, stat_tag)? {
        PathProbeKind::File => Ok(true),
        PathProbeKind::Missing => Ok(false),
        PathProbeKind::Dir | PathProbeKind::Other => bail!("[{nonfile_tag}] `{}`", p.display()),
    }
}

fn report_json_path(repo_root: &Path, wt_id: &str) -> Result<PathBuf> {
    Ok(repo_root.join(format!(
        "docs/reports/cia_checklist_{}.json",
        wt_slug(wt_id)?
    )))
}

fn detect_eng(rel: &str, sql: &str) -> StorageEngine {
    let (p, s) = (rel.to_ascii_lowercase(), sql.to_ascii_lowercase());
    if p.contains("timescale") || s.contains("create_hypertable") || s.contains("timescaledb") {
        StorageEngine::Timescale5443
    } else {
        StorageEngine::Postgres5442
    }
}

fn norm_name(name: &ObjectName) -> String {
    let ps: Vec<String> = name
        .0
        .iter()
        .map(|p| p.to_string().trim_matches(['"', '`']).to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if ps.len() == 1 {
        format!("public.{}", ps[0])
    } else {
        ps.join(".")
    }
}

fn dollar_tag(s: &str) -> Option<(String, bool)> {
    let i = s.find('$')?;
    let j = s[i + 1..].find('$')?;
    let t = &s[i..=i + 1 + j];
    Some((t.into(), !s[i + 2 + j..].contains(t)))
}

const SKIP_DDL: &[&str] = &[
    "CREATE FUNCTION ",
    "CREATE OR REPLACE FUNCTION ",
    "CREATE SEQUENCE ",
    "ALTER SEQUENCE ",
    "CREATE TRIGGER ",
    "CREATE OR REPLACE TRIGGER ",
    "CREATE INDEX ",
    "CREATE UNIQUE INDEX ",
    "COMMENT ON ",
    "ALTER MATERIALIZED VIEW ",
];

fn strip_pg_do_blocks(sql_raw: &str) -> String {
    let (mut out, mut in_d, mut in_s, mut tag) = (
        String::with_capacity(sql_raw.len()),
        false,
        false,
        String::new(),
    );
    for line in sql_raw.split_inclusive('\n') {
        let t = line.trim();
        if t.starts_with('\\') && !in_d {
            out.push('\n');
            continue;
        }
        if !in_d && !in_s {
            let u = t.to_ascii_uppercase();
            if u.starts_with("DO ")
                && let Some((dt, open)) = dollar_tag(t)
            {
                (tag, in_d) = (dt, open);
                out.push('\n');
            } else if SKIP_DDL.iter().any(|p| u.starts_with(p))
                || (u.starts_with("ALTER TABLE ")
                    && (u.contains("ADD GENERATED ") || u.contains(" SET (")))
            {
                if let Some((dt, open)) = dollar_tag(t) {
                    (tag, in_d) = (dt, open);
                } else if !t.ends_with(';') {
                    in_s = true;
                }
                out.push('\n');
            } else if u.starts_with("WITH NO DATA;") || u.starts_with("WITH DATA;") {
                out.push_str(";\n");
            } else if u.starts_with("WITH (TIMESCALEDB.CONTINUOUS) AS") {
                out.push_str("AS\n");
            } else if u.starts_with("CREATE MATERIALIZED VIEW IF NOT EXISTS ") && t.len() >= 39 {
                out.push_str("CREATE MATERIALIZED VIEW ");
                out.push_str(&t[39..]);
                out.push('\n');
            } else {
                out.push_str(line);
            }
        } else if in_s {
            if let Some((dt, open)) = dollar_tag(t) {
                (in_s, tag, in_d) = (false, dt, open);
            } else if t.ends_with(';') {
                in_s = false;
            }
            out.push('\n');
        } else {
            if !tag.is_empty() && t.contains(&tag) {
                (in_d, tag) = (false, String::new());
            }
            out.push('\n');
        }
    }
    out
}

fn tables_factor(f: &TableFactor, out: &mut BTreeSet<String>) {
    if let TableFactor::Table { name, .. } = f {
        out.insert(norm_name(name));
    } else if let TableFactor::Derived { subquery, .. } = f {
        tables_query(subquery, out);
    } else if let TableFactor::NestedJoin {
        table_with_joins, ..
    } = f
    {
        tables_twj(table_with_joins, out);
    }
}

fn tables_twj(twj: &TableWithJoins, out: &mut BTreeSet<String>) {
    tables_factor(&twj.relation, out);
    twj.joins
        .iter()
        .for_each(|j| tables_factor(&j.relation, out));
}

fn tables_set(e: &SetExpr, out: &mut BTreeSet<String>) {
    if let SetExpr::Select(s) = e {
        s.from.iter().for_each(|t| tables_twj(t, out));
    } else if let SetExpr::Query(q) = e {
        tables_query(q, out);
    } else if let SetExpr::SetOperation { left, right, .. } = e {
        tables_set(left, out);
        tables_set(right, out);
    }
}

fn tables_query(q: &Query, out: &mut BTreeSet<String>) {
    if let Some(w) = &q.with {
        w.cte_tables
            .iter()
            .for_each(|c| tables_query(&c.query, out));
    }
    tables_set(&q.body, out);
}

fn next_ord(ords: &mut BTreeMap<String, u32>, key: &str) -> u32 {
    let o = ords.get(key).copied().unwrap_or(0).saturating_add(1);
    ords.insert(key.into(), o);
    o
}

/// Parses and reconciles ordered PostgreSQL DDL files via `sqlparser` against optional baseline SSOT columns (`REQ-WT79A-03`).
pub fn parse_sql_schema_with_sqlparser(
    project_id: &str,
    sql_files: &[(String, String)],
    commit_sha: &str,
    baseline_columns: &[ArchitectureColumn],
) -> Result<SqlAstSchemaExtract> {
    let (proj, sha) = (
        validate_project_id(project_id).map_err(|e| anyhow!("{e}"))?,
        commit_sha.trim(),
    );
    if sha.is_empty() {
        bail!("[CIA_SQL_EMPTY_COMMIT]");
    }
    let (mut nodes, mut cols, mut ords, mut edges) = (
        BTreeMap::<String, ArchitectureNode>::new(),
        BTreeMap::<(String, String), ArchitectureColumn>::new(),
        BTreeMap::<String, u32>::new(),
        BTreeSet::<ArchitectureEdge>::new(),
    );
    for bc in baseline_columns {
        bc.validate().map_err(|e| anyhow!("{e}"))?;
        if bc.project_id != proj {
            bail!("[CIA_COL_SQL_PROJECT_MISMATCH] `{}`!={proj}", bc.project_id);
        }
        let m = ords.entry(bc.table_node_key.clone()).or_insert(0);
        *m = (*m).max(bc.ordinal_position);
        cols.insert(
            (bc.table_node_key.clone(), bc.column_name.clone()),
            bc.clone(),
        );
    }
    let mut ordered = Vec::with_capacity(sql_files.len());
    for (rp, raw) in sql_files {
        ordered.push((
            validate_safe_rel_path(rp).map_err(|e| anyhow!("{e}"))?,
            raw.as_str(),
        ));
    }
    ordered.sort_by(|a, b| a.0.cmp(&b.0));
    let p3 = Some("P3_PERSISTENCE_AND_STATE_STORAGE");

    for (rel, sql_raw) in ordered {
        let eng = detect_eng(&rel, sql_raw);
        let hash = compute_ssot_fnv1a64_hex(sql_raw.as_bytes());
        let ctx = NodeCtx {
            proj: &proj,
            rel: &rel,
            hash: &hash,
            sha,
            eng,
            pfx: eng.key_prefix(),
        };
        let stmts = Parser::parse_sql(&PostgreSqlDialect {}, &strip_pg_do_blocks(sql_raw))
            .with_context(|| format!("[CIA_SQLPARSER_INVALID_DDL] `{rel}`"))?;
        for stmt in stmts {
            if let Stmt::CreateTable(ct) = stmt {
                let k = ctx.key(&ct.name);
                let ex = ct.if_not_exists && cols.keys().any(|(t, _)| t == &k);
                nodes
                    .entry(k.clone())
                    .or_insert_with(|| ctx.node(&k, NodeKind::DbTable, p3));
                if !ex {
                    cols.retain(|(t, _), _| t != &k);
                    ords.insert(k.clone(), 0);
                }
                for c in &ct.columns {
                    let (cn, mut null) = (lo(&c.name.value), true);
                    for o in &c.options {
                        if matches!(
                            o.option,
                            CO::NotNull
                                | CO::Unique {
                                    is_primary: true,
                                    ..
                                }
                        ) {
                            null = false;
                        } else if let CO::ForeignKey { foreign_table, .. } = &o.option {
                            edges.insert(ctx.edge(
                                &k,
                                &ctx.key(foreign_table),
                                EdgeKind::ForeignKey,
                            ));
                        }
                    }
                    if !(ex && cols.contains_key(&(k.clone(), cn.clone()))) {
                        let o = next_ord(&mut ords, &k);
                        let dt = c.data_type.to_string();
                        cols.insert((k.clone(), cn.clone()), ctx.col(&k, &cn, dt, null, o)?);
                    }
                }
                for c in &ct.constraints {
                    if let TC::ForeignKey { foreign_table, .. } = c {
                        edges.insert(ctx.edge(&k, &ctx.key(foreign_table), EdgeKind::ForeignKey));
                    }
                }
            } else if let Stmt::AlterTable {
                name, operations, ..
            } = stmt
            {
                let k = ctx.key(&name);
                let known = nodes.contains_key(&k) || cols.keys().any(|(t, _)| t == &k);
                for op in operations {
                    if let ATO::AddColumn {
                        column_def: d,
                        if_not_exists,
                        ..
                    } = op
                    {
                        if !known {
                            bail!("[CIA_SQL_ALTER_UNKNOWN_TABLE] `{rel}`:`{k}`");
                        }
                        let cn = lo(&d.name.value);
                        let null = !d.options.iter().any(|o| matches!(o.option, CO::NotNull));
                        if let Some(c) = cols.get_mut(&(k.clone(), cn.clone())) {
                            if !if_not_exists {
                                (c.data_type, c.is_nullable) = (d.data_type.to_string(), null);
                            }
                            (c.is_active, c.source_path, c.last_commit_sha) =
                                (true, rel.clone(), sha.into());
                        } else {
                            let o = next_ord(&mut ords, &k);
                            let dt = d.data_type.to_string();
                            cols.insert((k.clone(), cn.clone()), ctx.col(&k, &cn, dt, null, o)?);
                        }
                    } else if let ATO::DropColumn {
                        column_name,
                        if_exists,
                        ..
                    } = op
                    {
                        let cn = lo(&column_name.value);
                        if let Some(c) = cols.get_mut(&(k.clone(), cn.clone())) {
                            (c.is_active, c.source_path, c.last_commit_sha) =
                                (false, rel.clone(), sha.into());
                        } else if !if_exists {
                            bail!("[CIA_SQL_ALTER_UNKNOWN_COLUMN] `{rel}`:`{k}.{cn}`");
                        }
                    } else if let ATO::AlterColumn {
                        column_name, op, ..
                    } = op
                    {
                        let cn = lo(&column_name.value);
                        let Some(c) = cols.get_mut(&(k.clone(), cn.clone())) else {
                            bail!("[CIA_SQL_ALTER_UNKNOWN_COLUMN] `{rel}`:`{k}.{cn}`");
                        };
                        if matches!(op, ACO::SetNotNull) {
                            c.is_nullable = false;
                        } else if matches!(op, ACO::DropNotNull) {
                            c.is_nullable = true;
                        } else if let ACO::SetDataType { data_type, .. } = op {
                            c.data_type = data_type.to_string();
                        }
                        (c.source_path, c.last_commit_sha) = (rel.clone(), sha.into());
                    } else if let ATO::AddConstraint(TC::ForeignKey { foreign_table, .. }) = op {
                        edges.insert(ctx.edge(&k, &ctx.key(&foreign_table), EdgeKind::ForeignKey));
                    }
                }
            } else if let Stmt::CreateView {
                name,
                materialized,
                query,
                ..
            } = stmt
            {
                let kind = if materialized {
                    NodeKind::DbMatview
                } else {
                    NodeKind::DbView
                };
                let vk = ctx.key(&name);
                nodes.insert(vk.clone(), ctx.node(&vk, kind, p3));
                let mut refs = BTreeSet::new();
                tables_query(&query, &mut refs);
                for to in refs
                    .into_iter()
                    .map(|r| format!("{}:{r}", ctx.pfx))
                    .filter(|t| t != &vk)
                {
                    edges.insert(ctx.edge(&vk, &to, EdgeKind::DependsOnView));
                }
            } else if let Stmt::Drop {
                object_type, names, ..
            } = stmt
                && matches!(object_type, ObjectType::Table | ObjectType::View)
            {
                let dk = if matches!(object_type, ObjectType::Table) {
                    NodeKind::DbTable
                } else {
                    NodeKind::DbView
                };
                for k in names.iter().map(|n| ctx.key(n)) {
                    let node = nodes
                        .entry(k.clone())
                        .or_insert_with(|| ctx.node(&k, dk, p3));
                    (node.source_path, node.source_hash, node.last_commit_sha) =
                        (rel.clone(), hash.clone(), sha.into());
                    for ((t, _), c) in cols.iter_mut() {
                        if t == &k {
                            (c.is_active, c.source_path, c.last_commit_sha) =
                                (false, rel.clone(), sha.into());
                        }
                    }
                }
            }
        }
    }
    Ok(SqlAstSchemaExtract {
        nodes: nodes.into_values().collect(),
        columns: cols.into_values().collect(),
        edges: edges.into_iter().collect(),
    })
}

struct RustIcdSqlVisitor {
    crate_mods: BTreeSet<String>,
    sql_literals: Vec<String>,
}

impl<'ast> Visit<'ast> for RustIcdSqlVisitor {
    fn visit_use_tree(&mut self, tree: &'ast syn::UseTree) {
        if let syn::UseTree::Path(p) = tree
            && p.ident == "crate"
        {
            let mut add = |u: &syn::UseTree| {
                if let syn::UseTree::Path(s) = u {
                    self.crate_mods.insert(s.ident.to_string());
                } else if let syn::UseTree::Name(n) = u {
                    self.crate_mods.insert(n.ident.to_string());
                }
            };
            if let syn::UseTree::Group(g) = &*p.tree {
                for i in &g.items {
                    add(i);
                }
            } else {
                add(&p.tree);
            }
        }
        syn::visit::visit_use_tree(self, tree);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if let Ok(args) = mac.parse_body_with(
            syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated,
        ) {
            for e in &args {
                self.visit_expr(e);
            }
        }
        syn::visit::visit_macro(self, mac);
    }

    fn visit_lit_str(&mut self, lit: &'ast syn::LitStr) {
        let v = lit.value();
        let u = v.to_ascii_uppercase();
        if ["FROM ", "JOIN ", "INTO ", "UPDATE ", "DELETE "]
            .iter()
            .any(|k| u.contains(k))
        {
            self.sql_literals.push(v);
        }
    }
}

/// Parses Rust AST with `syn` to extract `Calls` and `ReadsDb`/`WritesDb` edges (`REQ-WT79A-02`).
pub fn extract_rust_sql_and_icd_edges(
    project_id: &str,
    rel_path: &str,
    rust_src: &str,
    commit_sha: &str,
    known_rust_nodes_by_stem: &BTreeMap<String, String>,
    known_tables_by_ident: &BTreeMap<String, String>,
) -> Result<Vec<ArchitectureEdge>> {
    let proj = validate_project_id(project_id).map_err(|e| anyhow!("{e}"))?;
    let rel = validate_safe_rel_path(rel_path).map_err(|e| anyhow!("{e}"))?;
    let parsed = syn::parse_file(rust_src)
        .with_context(|| format!("[CIA_SYN_PARSE_FAILED] Invalid Rust AST `{rel}`"))?;
    let mut v = RustIcdSqlVisitor {
        crate_mods: BTreeSet::new(),
        sql_literals: Vec::new(),
    };
    v.visit_file(&parsed);
    let from = format!("rust:{rel}");
    let mut edges = BTreeSet::new();
    for m in v.crate_mods {
        if let Some(to) = known_rust_nodes_by_stem.get(&m)
            && to != &from
        {
            edges.insert(mk_edge(&proj, &from, to, EdgeKind::Calls, &rel, commit_sha));
        }
    }
    for lit in &v.sql_literals {
        let toks: Vec<&str> = lit
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .filter(|s| !s.is_empty())
            .collect();
        for (i, w) in toks.windows(2).enumerate() {
            let kw = w[0].to_ascii_uppercase();
            let prev_del = i > 0 && toks[i - 1].eq_ignore_ascii_case("DELETE");
            let kind = match kw.as_str() {
                "FROM" if prev_del => EdgeKind::WritesDb,
                "FROM" | "JOIN" => EdgeKind::ReadsDb,
                "INTO" | "UPDATE" => EdgeKind::WritesDb,
                _ => continue,
            };
            let tgt = if w[1].eq_ignore_ascii_case("ONLY") {
                toks.get(i + 2).copied()
            } else {
                Some(w[1])
            };
            if let Some(to) = tgt.and_then(|t| known_tables_by_ident.get(&t.to_ascii_lowercase())) {
                edges.insert(mk_edge(&proj, &from, to, kind, &rel, commit_sha));
            }
        }
    }
    Ok(edges.into_iter().collect())
}

/// Parses `view_fqn|dep_fqn` lines from `pg_depend` into `DependsOnView` edges (fail-closed).
pub fn parse_pg_depend_rows(
    project_id: &str,
    commit_sha: &str,
    raw: &str,
) -> Result<Vec<ArchitectureEdge>> {
    let proj = validate_project_id(project_id).map_err(|e| anyhow!("{e}"))?;
    let mut out = Vec::new();
    for t in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Some((v, d)) = t.split_once('|').map(|(a, b)| (a.trim(), b.trim())) else {
            bail!("[CIA_PG_DEPEND_MALFORMED_ROW] `{t}`");
        };
        if v.is_empty() || d.is_empty() || d.contains('|') {
            bail!("[CIA_PG_DEPEND_MALFORMED_ROW] `{t}`");
        }
        if v != d {
            out.push(mk_edge(
                &proj,
                &format!("pg5442:{}", v.to_ascii_lowercase()),
                &format!("pg5442:{}", d.to_ascii_lowercase()),
                EdgeKind::DependsOnView,
                "pg5442:pg_depend",
                commit_sha,
            ));
        }
    }
    Ok(out)
}

/// Loads existing active `harness.architecture_columns` from PG for cross-migration ALTER reconciliation.
pub fn load_existing_architecture_columns_from_pg(
    pg_cfg: &PgConnectionConfig,
    project_id: &str,
) -> Result<Vec<ArchitectureColumn>> {
    let proj = validate_project_id(project_id).map_err(|e| anyhow!("{e}"))?;
    let exec = PgExecutor::new(pg_cfg.clone());
    let exists = exec
        .exec_sql("SELECT COALESCE(to_regclass('harness.architecture_columns')::text, '');")
        .context("[CIA_PG_COLS_PROBE_FAILED] architecture_columns table check failed")?;
    if exists.trim().is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT COALESCE(json_agg(json_build_object(\
         'project_id',project_id,'table_node_key',table_node_key,'column_name',column_name,\
         'data_type',data_type,'is_nullable',is_nullable,'ordinal_position',ordinal_position,\
         'source_path',source_path,'last_commit_sha',last_commit_sha,'is_active',is_active\
         ) ORDER BY table_node_key,ordinal_position),'[]'::json)::text \
         FROM harness.architecture_columns WHERE project_id={} AND is_active=TRUE;",
        sq(&proj)
    );
    let raw = exec.exec_sql(&sql).context("[CIA_PG_COLS_LOAD_FAILED]")?;
    let t = raw.trim();
    if t.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<ArchitectureColumn>>(t).context("[CIA_PG_COLS_JSON_MALFORMED]")
}

/// Queries live PG `pg_depend` for view-to-table `DependsOnView` edges (`REQ-WT79A-03`).
pub fn query_live_pg_depend_edges(
    pg_cfg: &PgConnectionConfig,
    project_id: &str,
    commit_sha: &str,
) -> Result<Vec<ArchitectureEdge>> {
    let proj = validate_project_id(project_id).map_err(|e| anyhow!("{e}"))?;
    let sql = "SELECT DISTINCT vns.nspname||'.'||vc.relname||'|'||dns.nspname||'.'||dc.relname \
        FROM pg_depend d JOIN pg_rewrite rw ON rw.oid=d.objid JOIN pg_class vc ON vc.oid=rw.ev_class \
        JOIN pg_namespace vns ON vns.oid=vc.relnamespace JOIN pg_class dc ON dc.oid=d.refobjid \
        JOIN pg_namespace dns ON dns.oid=dc.relnamespace \
        WHERE vc.relkind IN ('v','m') AND dc.relkind IN ('r','p','v','m') AND vc.oid<>dc.oid \
        AND vns.nspname NOT IN ('pg_catalog','information_schema') \
        AND dns.nspname NOT IN ('pg_catalog','information_schema') ORDER BY 1;";
    let raw = PgExecutor::new(pg_cfg.clone())
        .exec_sql(sql)
        .context("[CIA_PG_DEPEND_QUERY_FAILED]")?;
    parse_pg_depend_rows(&proj, commit_sha, &raw)
}

fn sq(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

fn ensure_file(p: &Path, stat_tag: &str, bad_tag: &str) -> Result<()> {
    if probe_path_kind(p, stat_tag)? != PathProbeKind::File {
        bail!("[{bad_tag}] `{}`", p.display());
    }
    Ok(())
}

fn ensure_git_repo(repo_root: &Path) -> Result<()> {
    if !matches!(
        probe_path_kind(&repo_root.join(".git"), "CIA_GIT_STAT_FAILED")?,
        PathProbeKind::Dir | PathProbeKind::File
    ) {
        bail!("[CIA_GIT_METADATA_MISSING] `{}`", repo_root.display());
    }
    Ok(())
}

fn run_git(repo_root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(args)
        .output()
        .context("[CIA_GIT_DIFF_FAILED]")?;
    if !out.status.success() {
        bail!(
            "[CIA_GIT_DIFF_FAILED] {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

/// Builds inner SQL statements for idempotent `harness.architecture_columns` sync (`REQ-WT79A-03`).
pub fn build_architecture_columns_upsert_statements(
    project_id: &str,
    columns: &[ArchitectureColumn],
) -> Result<String> {
    let proj = validate_project_id(project_id).map_err(|e| anyhow!("{e}"))?;
    if columns.is_empty() {
        bail!("[CIA_COL_SQL_EMPTY_SNAPSHOT] `{proj}`");
    }
    let (pq, mut seen) = (sq(&proj), BTreeSet::new());
    let mut out =
        format!("UPDATE harness.architecture_columns SET is_active=FALSE WHERE project_id={pq};\n");
    for c in columns {
        c.validate().map_err(|e| anyhow!("{e}"))?;
        if c.project_id != proj {
            bail!("[CIA_COL_SQL_PROJECT_MISMATCH] `{}`!={proj}", c.project_id);
        }
        if !seen.insert((c.table_node_key.as_str(), c.column_name.as_str())) {
            bail!(
                "[CIA_COL_SQL_DUPLICATE] `{}.{}`",
                c.table_node_key,
                c.column_name
            );
        }
        let b = |x: bool| if x { "TRUE" } else { "FALSE" };
        out.push_str(&format!(
            "INSERT INTO harness.architecture_columns (project_id,table_node_key,column_name,data_type,is_nullable,ordinal_position,source_path,last_commit_sha,is_active,updated_at) \
             VALUES ({pq},{},{},{},{},{},{},{},{},NOW()) \
             ON CONFLICT (project_id,table_node_key,column_name) DO UPDATE SET data_type=EXCLUDED.data_type,is_nullable=EXCLUDED.is_nullable,ordinal_position=EXCLUDED.ordinal_position,source_path=EXCLUDED.source_path,last_commit_sha=EXCLUDED.last_commit_sha,is_active=EXCLUDED.is_active,updated_at=NOW();\n",
            sq(&c.table_node_key), sq(&c.column_name), sq(&c.data_type), b(c.is_nullable),
            c.ordinal_position, sq(&c.source_path), sq(&c.last_commit_sha), b(c.is_active),
        ));
    }
    Ok(out)
}

/// Enriches architecture graph with Boundary 1 (`graphify`+`syn`) & Boundary 2 (`sqlparser`+`syn`) edges.
pub fn enrich_architecture_graph_with_cia_edges(
    repo_root: &Path,
    project_id: &str,
    commit_sha: &str,
    nodes_by_key: &mut BTreeMap<String, ArchitectureNode>,
    edges_set: &mut BTreeSet<ArchitectureEdge>,
    sql_files: &[PathBuf],
) -> Result<Vec<ArchitectureColumn>> {
    let mut loaded_sql = Vec::with_capacity(sql_files.len());
    for sp in sql_files {
        ensure_file(sp, "CIA_SQL_STAT_FAILED", "CIA_SQL_SOURCE_INVALID")?;
        let rel = rel_of(repo_root, sp, "CIA_SQL_PATH_OUTSIDE_REPO")?;
        loaded_sql.push((rel, fs::read_to_string(sp)?));
    }
    let ext = parse_sql_schema_with_sqlparser(project_id, &loaded_sql, commit_sha, &[])?;
    for n in ext.nodes {
        nodes_by_key.entry(n.node_key.clone()).or_insert(n);
    }
    edges_set.extend(ext.edges);
    let (mut tbls, mut mods) = (BTreeMap::new(), BTreeMap::new());
    for n in nodes_by_key
        .values()
        .filter(|n| n.status == NodeStatus::Active)
    {
        if matches!(
            n.node_kind,
            NodeKind::DbTable | NodeKind::DbView | NodeKind::DbMatview
        ) {
            if let Some((_, fqn)) = n.node_key.split_once(':') {
                tbls.insert(fqn.to_ascii_lowercase(), n.node_key.clone());
                if let Some((_, s)) = fqn.split_once('.') {
                    tbls.entry(s.to_ascii_lowercase())
                        .or_insert_with(|| n.node_key.clone());
                }
            }
        } else if n.node_kind == NodeKind::RustModule
            && let Some(s) = Path::new(&n.source_path)
                .file_stem()
                .and_then(|s| s.to_str())
            && s != "lib"
            && s != "main"
        {
            mods.insert(s.into(), n.node_key.clone());
        }
    }
    let gp = repo_root.join("graphify-out/graph.json");
    if probe_opt_file(&gp, "CIA_GRAPHIFY_STAT_FAILED", "CIA_GRAPHIFY_NON_FILE")? {
        let ge = parse_graphify_rust_call_edges(project_id, &fs::read_to_string(&gp)?, commit_sha)
            .map_err(|e| anyhow!("{e}"))?;
        let is_act = |k: &str| {
            nodes_by_key.get(k).is_some_and(|n| {
                n.node_kind == NodeKind::RustModule && n.status == NodeStatus::Active
            })
        };
        edges_set.extend(
            ge.into_iter()
                .filter(|e| is_act(&e.from_node_key) && is_act(&e.to_node_key)),
        );
    }
    let rpaths: Vec<String> = nodes_by_key
        .values()
        .filter(|n| n.node_kind == NodeKind::RustModule && n.status == NodeStatus::Active)
        .map(|n| n.source_path.clone())
        .collect();
    for rel in rpaths {
        let full = repo_root.join(&rel);
        ensure_file(&full, "CIA_RUST_STAT_FAILED", "CIA_RUST_SOURCE_INVALID")?;
        edges_set.extend(extract_rust_sql_and_icd_edges(
            project_id,
            &rel,
            &fs::read_to_string(&full)?,
            commit_sha,
            &mods,
            &tbls,
        )?);
    }
    Ok(ext.columns)
}

fn collect_ext(root: &Path, sub: &str, ext: &str) -> Result<Vec<PathBuf>> {
    let base = root.join(sub);
    match probe_path_kind(&base, "CIA_SCAN_DIR_STAT_FAILED")? {
        PathProbeKind::Dir => {}
        PathProbeKind::Missing => bail!("[CIA_SCAN_ROOT_MISSING] `{}`", base.display()),
        PathProbeKind::File | PathProbeKind::Other => {
            bail!("[CIA_SCAN_ROOT_NOT_DIR] `{}`", base.display())
        }
    }
    let (mut stack, mut out) = (vec![base], Vec::new());
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir)? {
            let e = e?;
            let (p, ft) = (e.path(), e.file_type()?);
            if ft.is_dir()
                && !matches!(
                    e.file_name().to_str(),
                    Some("target" | ".git" | ".worktrees")
                )
            {
                stack.push(p);
            } else if ft.is_file()
                && p.extension().and_then(|x| x.to_str()) == Some(ext)
                && !p.to_string_lossy().replace('\\', "/").contains("/tests/")
            {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn wt_slug(wt_id: &str) -> Result<String> {
    let t = wt_id.trim();
    let Some(s) = t.strip_prefix("WT-") else {
        bail!("[CIA_INVALID_WT_ID] `{t}`");
    };
    if s.is_empty() || s.len() > 24 || !s.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("[CIA_INVALID_WT_ID] `{t}`");
    }
    Ok(format!("wt{}", s.to_ascii_lowercase()))
}

fn compute_live_cia_report(
    repo_root: &Path,
    project_id: &str,
    wt_id: Option<&str>,
    touched_paths: &[String],
    allowed_paths: &[String],
    verified_targets: &BTreeSet<String>,
) -> Result<CiaReport> {
    ensure_git_repo(repo_root)?;
    let sha = read_head_commit_info(repo_root)?.0;
    let (mut nodes_map, mut edges_set) = (BTreeMap::new(), BTreeSet::new());
    for rf in collect_ext(repo_root, "crates", "rs")? {
        let rel = rel_of(repo_root, &rf, "CIA_RUST_PATH_OUTSIDE_REPO")?;
        let (key, h) = (
            format!("rust:{rel}"),
            compute_ssot_fnv1a64_hex(&fs::read(&rf)?),
        );
        let ctx = NodeCtx {
            proj: project_id,
            rel: &rel,
            hash: &h,
            sha: &sha,
            eng: StorageEngine::None,
            pfx: "rust",
        };
        nodes_map.insert(key.clone(), ctx.node(&key, NodeKind::RustModule, None));
    }
    let sqls = collect_ext(repo_root, "sql", "sql")?;
    let _ = enrich_architecture_graph_with_cia_edges(
        repo_root,
        project_id,
        &sha,
        &mut nodes_map,
        &mut edges_set,
        &sqls,
    )?;
    let (nodes, edges): (Vec<_>, Vec<_>) = (
        nodes_map.into_values().collect(),
        edges_set.into_iter().collect(),
    );
    compute_cia_report(
        project_id,
        wt_id,
        touched_paths,
        allowed_paths,
        &nodes,
        &edges,
        verified_targets,
    )
    .map_err(|e| anyhow!("{e}"))
}

/// Runs Aerospace CIA across Boundaries 1–2 and optionally writes `docs/reports/cia_checklist_<wt>.json`.
pub fn run_cia_impact_check(
    repo_root: &Path,
    project_id: &str,
    wt_id: Option<&str>,
    touched_paths: &[String],
    allowed_paths: &[String],
    verified_targets: &BTreeSet<String>,
) -> Result<CiaReport> {
    let slug = wt_id.map(wt_slug).transpose()?;
    let report = compute_live_cia_report(
        repo_root,
        project_id,
        wt_id,
        touched_paths,
        allowed_paths,
        verified_targets,
    )?;
    if let Some(s) = slug {
        let dir = repo_root.join("docs/reports");
        fs::create_dir_all(&dir)?;
        fs::write(
            dir.join(format!("cia_checklist_{s}.json")),
            serde_json::to_string_pretty(&report)?,
        )?;
    }
    Ok(report)
}

/// Trusted machine verification evidence for Gate B (`REQ-WT79A-04`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CiaGateMachineEvidence {
    /// Workspace tests passed for current tree.
    pub workspace_tests_passed: bool,
    /// `--dbtest-verify` matches current tree.
    pub dbtest_passed: bool,
    /// Explicitly verified targets bound in HMAC proof.
    pub verified_targets: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CiaMachineProofReceipt {
    wt_id: String,
    live_diff_sha256: String,
    workspace_tests_passed: bool,
    dbtest_passed: bool,
    #[serde(default)]
    verified_targets: Vec<String>,
    harness_hmac_sha256: String,
}

fn resolve_cia_git_base(repo_root: &Path) -> Result<String> {
    ensure_git_repo(repo_root)?;
    if let Some(oid) = crate::universal_gates::resolve_git_branch_base(repo_root) {
        return Ok(oid);
    }
    for r in ["main", "master", "origin/main", "origin/master"] {
        if let Ok(out) = run_git(repo_root, &["merge-base", r, "HEAD"]) {
            let oid = String::from_utf8_lossy(&out).trim().to_string();
            if !oid.is_empty() {
                return Ok(oid);
            }
        }
    }
    bail!("[CIA_GIT_DIFF_FAILED] merge-base unresolved")
}

fn collect_git_changed_paths_since_base(repo_root: &Path) -> Result<BTreeSet<String>> {
    let base = resolve_cia_git_base(repo_root)?;
    let out = run_git(repo_root, &["diff", "--name-only", &base])?;
    Ok(String::from_utf8_lossy(&out)
        .lines()
        .map(|l| {
            let n = l.trim().replace('\\', "/");
            n.strip_prefix("./").unwrap_or(&n).to_string()
        })
        .filter(|s| !s.is_empty())
        .collect())
}

/// Computes a deterministic SHA-256 fingerprint of live `crates/` & `sql/` diffs for HMAC proof binding.
pub fn compute_live_cia_diff_fingerprint(repo_root: &Path) -> Result<String> {
    let base = resolve_cia_git_base(repo_root)?;
    let mut buf = Vec::new();
    for args in [
        &["diff", base.as_str(), "--", "crates/", "sql/"][..],
        &["diff", "--cached", "--", "crates/", "sql/"][..],
        &["status", "--porcelain", "--", "crates/", "sql/"][..],
    ] {
        buf.extend_from_slice(&run_git(repo_root, args)?);
        buf.push(0);
    }
    Ok(compute_sha256_hex(&buf))
}

fn cia_proof_bytes(wt_id: &str, fp: &str, ev: &CiaGateMachineEvidence) -> Result<Vec<u8>> {
    serde_json::to_vec(&(
        "CIA_MACHINE_PROOF_V1",
        wt_id,
        fp,
        ev.workspace_tests_passed,
        ev.dbtest_passed,
        &ev.verified_targets,
    ))
    .context("[CIA_PROOF_SERIALIZE_FAILED]")
}

/// Writes a Vault-HMAC-SHA256-authenticated machine proof bound to the current `crates/`+`sql/` diff.
pub fn write_signed_cia_machine_proof(
    repo_root: &Path,
    wt_id: &str,
    evidence: &CiaGateMachineEvidence,
    vault_root: &Path,
) -> Result<PathBuf> {
    let (slug, fp) = (
        wt_slug(wt_id)?,
        compute_live_cia_diff_fingerprint(repo_root)?,
    );
    let sig = sign_c3_attestation_payload(&cia_proof_bytes(wt_id, &fp, evidence)?, vault_root)
        .context("[CIA_PROOF_SIGN_FAILED]")?;
    let rec = CiaMachineProofReceipt {
        wt_id: wt_id.into(),
        live_diff_sha256: fp,
        workspace_tests_passed: evidence.workspace_tests_passed,
        dbtest_passed: evidence.dbtest_passed,
        verified_targets: evidence.verified_targets.iter().cloned().collect(),
        harness_hmac_sha256: sig,
    };
    let dir = repo_root.join(".harness");
    fs::create_dir_all(&dir)?;
    let p = dir.join(format!("cia_machine_proof_{slug}.json"));
    fs::write(&p, serde_json::to_string_pretty(&rec)?)?;
    Ok(p)
}

/// Loads and cryptographically verifies `.harness/cia_machine_proof_<wt>.json` against live diff + Vault HMAC.
pub fn load_verified_cia_machine_evidence(
    repo_root: &Path,
    wt_id: &str,
    vault_root: &Path,
) -> Result<CiaGateMachineEvidence> {
    let p = repo_root.join(format!(
        ".harness/cia_machine_proof_{}.json",
        wt_slug(wt_id)?
    ));
    if !probe_opt_file(&p, "CIA_PROOF_STAT_FAILED", "CIA_PROOF_NON_FILE")? {
        return Ok(CiaGateMachineEvidence::default());
    }
    let rec: CiaMachineProofReceipt = serde_json::from_str(&fs::read_to_string(&p)?)
        .with_context(|| format!("[CIA_PROOF_MALFORMED] `{}`", p.display()))?;
    if rec.wt_id != wt_id {
        bail!("[CIA_PROOF_WT_MISMATCH] `{}`!={wt_id}", rec.wt_id);
    }
    let ev = CiaGateMachineEvidence {
        workspace_tests_passed: rec.workspace_tests_passed,
        dbtest_passed: rec.dbtest_passed,
        verified_targets: rec.verified_targets.into_iter().collect(),
    };
    let raw = cia_proof_bytes(&rec.wt_id, &rec.live_diff_sha256, &ev)?;
    if !verify_c3_attestation_payload(&raw, &rec.harness_hmac_sha256, vault_root)
        .context("[CIA_PROOF_HMAC_VERIFY_FAILED]")?
    {
        bail!("[CIA_PROOF_HMAC_INVALID] `{}`", p.display());
    }
    if rec.live_diff_sha256 != compute_live_cia_diff_fingerprint(repo_root)? {
        return Ok(CiaGateMachineEvidence::default());
    }
    Ok(ev)
}

/// Gate A (`--preflight-wt`): halts if any `BREAKING` downstream target falls outside `allowed_paths`.
pub fn evaluate_preflight_cia_gate_a(
    repo_root: &Path,
    project_id: &str,
    wt_id: &str,
    target_files: &[String],
    allowed_paths: &[String],
) -> Result<Option<String>> {
    if allowed_paths.is_empty() {
        return Ok(Some(
            "[CIA_ALLOWED_PATHS_EMPTY] `allowed_paths` empty.".into(),
        ));
    }
    let rep = run_cia_impact_check(
        repo_root,
        project_id,
        Some(wt_id),
        target_files,
        allowed_paths,
        &BTreeSet::new(),
    )?;
    Ok((!rep.out_of_scope_breaking.is_empty()).then(|| {
        format!(
            "[CIA_SCOPE_INCOMPLETE] {} BREAKING outside allowed_paths: {}",
            rep.out_of_scope_breaking.len(),
            rep.out_of_scope_breaking.join(", ")
        )
    }))
}

/// Gate B (`Stage 1` & `--close-prepare`): blocks missing, tampered, or unverified `BREAKING` CIA checklists.
pub fn evaluate_stage1_cia_gate_b(
    repo_root: &Path,
    wt_id: &str,
    evidence: &CiaGateMachineEvidence,
) -> Result<Option<String>> {
    let p = report_json_path(repo_root, wt_id)?;
    if !probe_opt_file(&p, "CIA_CHECKLIST_STAT_FAILED", "CIA_CHECKLIST_NON_FILE")? {
        return Ok(Some(format!(
            "[CIA_CHECKLIST_MISSING] `{}` missing for `{wt_id}`; run `--preflight-wt {wt_id}`.",
            p.display()
        )));
    }
    let rep: CiaReport = serde_json::from_str(&fs::read_to_string(&p)?)
        .with_context(|| format!("[CIA_CHECKLIST_MALFORMED] `{}`", p.display()))?;
    let exp = compute_cia_report_hash(
        &rep.project_id,
        rep.wt_id.as_deref(),
        &rep.touched_paths,
        &rep.items,
    )
    .map_err(|e| anyhow!("[CIA_CHECKLIST_HASH_ERROR] {e}"))?;
    if rep.report_hash != exp {
        return Ok(Some(format!("[CIA_CHECKLIST_TAMPERED] `{}`", p.display())));
    }
    if rep.wt_id.as_deref() != Some(wt_id) {
        return Ok(Some(format!(
            "[CIA_CHECKLIST_WT_MISMATCH] `{:?}`!={wt_id}",
            rep.wt_id
        )));
    }
    let live_changed = collect_git_changed_paths_since_base(repo_root)?;
    let mut seeds: BTreeSet<String> = rep.touched_paths.iter().cloned().collect();
    for ch in &live_changed {
        let ok = (ch.starts_with("crates/") && ch.ends_with(".rs"))
            || (ch.starts_with("sql/") && ch.ends_with(".sql"));
        if ok && !ch.contains("/tests/") {
            seeds.insert(ch.clone());
        }
    }
    let seed_vec: Vec<String> = seeds.into_iter().collect();
    let live_rep = compute_live_cia_report(
        repo_root,
        &rep.project_id,
        Some(wt_id),
        &seed_vec,
        &[],
        &BTreeSet::new(),
    )?;
    let claimed: BTreeSet<&str> = rep
        .items
        .iter()
        .filter(|i| matches!(i.status, CiaStatus::Verified | CiaStatus::Waived))
        .map(|i| i.impacted_target.as_str())
        .collect();
    let mut unresolved = Vec::new();
    for item in live_rep
        .items
        .iter()
        .filter(|i| i.severity == CiaSeverity::Breaking)
    {
        let is_db = matches!(
            item.boundary,
            CiaBoundary::DbColumn | CiaBoundary::DbView | CiaBoundary::DbQuery
        );
        let ev_ok = evidence.workspace_tests_passed && (!is_db || evidence.dbtest_passed);
        let item_verified = evidence.verified_targets.contains(&item.impacted_target)
            || evidence.verified_targets.contains(&item.target_path);
        let co_modified = live_changed.contains(&item.target_path);
        if !(ev_ok && (co_modified || item_verified)) {
            let tag = if claimed.contains(item.impacted_target.as_str()) {
                "(UNVERIFIED_CLAIM)"
            } else {
                ""
            };
            unresolved.push(format!("{}:{}{tag}", item.cid, item.impacted_target));
        }
    }
    Ok((!unresolved.is_empty()).then(|| {
        format!(
            "[CIA_CHECKLIST_UNRESOLVED] {} BREAKING unverified: {}",
            unresolved.len(),
            unresolved.join(", ")
        )
    }))
}

/// Fast-CLI handler for `--impact-check [--wt-id <WT>] [--paths a,b] [--verify --verify-targets t1,t2] [--json]`.
pub fn try_handle_cia_cli(config: &HarnessRuntimeConfig, args: &[String]) -> Result<bool> {
    if !args.iter().any(|a| a == "--impact-check") {
        return Ok(false);
    }
    let wt_id = get_arg_value(args, "--wt-id");
    let touched: Vec<String> = get_arg_value(args, "--paths")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if touched.is_empty() {
        bail!("[CIA_IMPACT_EMPTY_PATHS] Supply `--paths <rel1,rel2>`.");
    }
    let rep = run_cia_impact_check(
        &config.repo.repo_root,
        &config.repo.project_id,
        wt_id.as_deref(),
        &touched,
        &[],
        &BTreeSet::new(),
    )?;
    if args.iter().any(|a| a == "--verify") {
        let wt = wt_id
            .as_deref()
            .ok_or_else(|| anyhow!("[CIA_VERIFY_MISSING_WT_ID] `--verify` requires `--wt-id`."))?;
        let vt: BTreeSet<String> = get_arg_value(args, "--verify-targets")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if vt.is_empty() {
            bail!("[CIA_VERIFY_MISSING_TARGETS] `--verify` requires `--verify-targets <t1,t2>`.");
        }
        let st = Command::new("cargo")
            .current_dir(&config.repo.repo_root)
            .args(["test", "--workspace"])
            .status()
            .context("[CIA_VERIFY_CARGO_FAILED]")?;
        if !st.success() {
            bail!("[CIA_VERIFY_TEST_FAILED] `cargo test --workspace` failed.");
        }
        let ev = CiaGateMachineEvidence {
            workspace_tests_passed: true,
            dbtest_passed: false,
            verified_targets: vt,
        };
        let proof_path = write_signed_cia_machine_proof(
            &config.repo.repo_root,
            wt,
            &ev,
            &resolve_vault_root_dir(),
        )?;
        eprintln!("🔐 [CIA_MACHINE_PROOF] {}", proof_path.display());
    }
    if args.iter().any(|a| a == "--json") {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        print!("{}", render_vcrm_table(&rep));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    #[rustfmt::skip]
    fn test_wt79a_cia_gate_sqlparser_syn_gates_and_rc3_yaml() -> Result<()> {
        let ev0 = CiaGateMachineEvidence::default();
        let ddl = "CREATE TABLE harness.alpha (id BIGINT PRIMARY KEY, name VARCHAR(64) NOT NULL);\n\
            CREATE TABLE harness.beta (id BIGINT PRIMARY KEY, alpha_id BIGINT REFERENCES harness.alpha(id));\n\
            ALTER TABLE harness.beta ADD COLUMN note TEXT;\n\
            ALTER TABLE harness.beta ALTER COLUMN note SET NOT NULL;\n\
            ALTER TABLE harness.beta DROP COLUMN note;\n\
            ALTER TABLE harness.beta SET (autovacuum_vacuum_scale_factor = 0.02);\n\
            CREATE MATERIALIZED VIEW harness.mv_beta AS SELECT id FROM harness.beta\n\
            WITH NO DATA;\n\
            CREATE VIEW harness.v_beta AS SELECT b.id, a.name FROM harness.beta b JOIN harness.alpha a ON a.id = b.alpha_id;";
        let ts_ddl = "CREATE TABLE public.bars_1m (symbol TEXT NOT NULL);\n\
            CREATE MATERIALIZED VIEW IF NOT EXISTS public.cagg_15m\n\
            WITH (timescaledb.continuous) AS\n\
            SELECT symbol FROM public.bars_1m;";
        let ts = parse_sql_schema_with_sqlparser("nautilus-rust-v2", &[("sql/timescale_ticks/t.sql".into(), ts_ddl.into())], "8432517", &[])?;
        assert!(ts.nodes.iter().any(|n| n.node_key == "ts5443:public.cagg_15m" && n.node_kind == NodeKind::DbMatview));
        assert!(ts.edges.iter().any(|e| e.edge_kind == EdgeKind::DependsOnView && e.to_node_key == "ts5443:public.bars_1m"));

        let ext = parse_sql_schema_with_sqlparser("harness-flow", &[("sql/t.sql".into(), ddl.into())], "8432517", &[])?;
        assert!(ext.nodes.iter().any(|n| n.node_key == "pg5442:harness.alpha" && n.node_kind == NodeKind::DbTable));
        assert!(ext.nodes.iter().any(|n| n.node_key == "pg5442:harness.v_beta" && n.node_kind == NodeKind::DbView));
        assert!(ext.columns.iter().any(|c| c.column_name == "name" && !c.is_nullable));
        assert!(ext.columns.iter().any(|c| c.column_name == "note" && !c.is_active));
        assert!(ext.edges.iter().any(|e| e.edge_kind == EdgeKind::ForeignKey && e.to_node_key == "pg5442:harness.alpha"));
        assert!(ext.edges.iter().any(|e| e.edge_kind == EdgeKind::DependsOnView && e.from_node_key == "pg5442:harness.v_beta"));
        assert!(parse_sql_schema_with_sqlparser("harness-flow", &[("sql/bad.sql".into(), "CREATE TABL ???;".into())], "8432517", &[]).is_err());
        assert!(parse_sql_schema_with_sqlparser("harness-flow", &[("sql/a.sql".into(), ddl.into())], "  ", &[]).is_err());

        // Reconcile all real sql/*.sql migrations across files (CREATE + cross-file ALTER)
        let sql_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sql");
        let mut real_sql = Vec::new();
        for e in fs::read_dir(&sql_dir)? {
            let p = e?.path();
            if p.extension().and_then(|s| s.to_str()) == Some("sql") {
                let n = p.file_name().and_then(|s| s.to_str()).unwrap_or("x.sql");
                real_sql.push((format!("sql/{n}"), fs::read_to_string(&p)?));
            }
        }
        assert!(real_sql.len() >= 8);
        let full = parse_sql_schema_with_sqlparser("harness-flow", &real_sql, "8432517", &[])?;
        assert!(full.nodes.iter().any(|n| n.node_key == "pg5442:harness.architecture_columns"));
        assert!(full.columns.iter().any(|c| c.table_node_key == "pg5442:harness.lessons_learned" && c.column_name == "lesson_id" && c.data_type.to_ascii_uppercase().contains("64")));
        assert!(full.columns.iter().any(|c| c.table_node_key == "pg5442:harness.architecture_columns" && c.column_name == "ordinal_position"));

        // ALTER-only reconciliation against baseline + unknown table/column fail-closed
        let base = parse_sql_schema_with_sqlparser("harness-flow", &[("sql/01_b.sql".into(), "CREATE TABLE harness.t_rec (id BIGINT PRIMARY KEY, tag VARCHAR(16));".into())], "8432517", &[])?;
        let alt = parse_sql_schema_with_sqlparser("harness-flow", &[("sql/02_a.sql".into(), "ALTER TABLE harness.t_rec ALTER COLUMN tag TYPE VARCHAR(64), ADD COLUMN extra TEXT NOT NULL;".into())], "8432517", &base.columns)?;
        assert_eq!(alt.columns.len(), 3);
        assert!(alt.columns.iter().any(|c| c.column_name == "id" && c.ordinal_position == 1));
        assert!(alt.columns.iter().any(|c| c.column_name == "tag" && c.data_type.to_ascii_uppercase().contains("64")));
        assert!(alt.columns.iter().any(|c| c.column_name == "extra" && !c.is_nullable && c.ordinal_position == 3));
        assert!(parse_sql_schema_with_sqlparser("harness-flow", &[("sql/b.sql".into(), "ALTER TABLE harness.nope ADD COLUMN x INT;".into())], "8432517", &[]).unwrap_err().to_string().contains("[CIA_SQL_ALTER_UNKNOWN_TABLE]"));
        assert!(parse_sql_schema_with_sqlparser("harness-flow", &[("sql/c.sql".into(), "ALTER TABLE harness.t_rec ALTER COLUMN ghost SET NOT NULL;".into())], "8432517", &base.columns).unwrap_err().to_string().contains("[CIA_SQL_ALTER_UNKNOWN_COLUMN]"));

        // pg_depend parser (valid + self-loop skipped + malformed fail-closed)
        let dep = parse_pg_depend_rows("harness-flow", "8432517", "harness.v_a|harness.tbl_a\nharness.s|harness.s\n")?;
        assert_eq!(dep.len(), 1);
        assert_eq!(dep[0].edge_kind, EdgeKind::DependsOnView);
        assert!(parse_pg_depend_rows("harness-flow", "8432517", "bad_line\n").unwrap_err().to_string().contains("[CIA_PG_DEPEND_MALFORMED_ROW]"));

        // Column upsert SQL valid + empty/duplicate/project-mismatch fail-closed
        assert!(build_architecture_columns_upsert_statements("harness-flow", &full.columns)?.contains("INSERT INTO harness.architecture_columns"));
        assert!(build_architecture_columns_upsert_statements("harness-flow", &[]).unwrap_err().to_string().contains("[CIA_COL_SQL_EMPTY_SNAPSHOT]"));
        assert!(build_architecture_columns_upsert_statements("harness-flow", &[base.columns[0].clone(), base.columns[0].clone()]).unwrap_err().to_string().contains("[CIA_COL_SQL_DUPLICATE]"));
        let mut bad_c = base.columns[0].clone(); bad_c.project_id = "other-proj".into();
        assert!(build_architecture_columns_upsert_statements("harness-flow", &[bad_c]).is_err());

        // syn Rust ICD + SQL literal extractor (incl. DELETE FROM / DELETE FROM ONLY -> WritesDb)
        let rust_src = "use crate::pg_store::StateStore;\nfn run() { let _q0 = \"FROM harness.alpha\"; let _q1 = format!(\"SELECT id FROM harness.alpha WHERE id = {}\", 1); let _q2 = \"INSERT INTO harness.beta VALUES (1, 2)\"; let _q3 = \"DELETE FROM harness.gamma WHERE id = 1\"; let _q4 = \"DELETE FROM ONLY harness.delta\"; }";
        let kr = BTreeMap::from([("pg_store".into(), "rust:crates/nautilus-rust-harness/src/pg_store.rs".into())]);
        let kt = BTreeMap::from([("harness.alpha".into(), "pg5442:harness.alpha".into()), ("harness.beta".into(), "pg5442:harness.beta".into()), ("harness.gamma".into(), "pg5442:harness.gamma".into()), ("harness.delta".into(), "pg5442:harness.delta".into())]);
        let se = extract_rust_sql_and_icd_edges("harness-flow", "crates/nautilus-rust-harness/src/demo.rs", rust_src, "8432517", &kr, &kt)?;
        assert!(se.iter().any(|e| e.edge_kind == EdgeKind::Calls));
        assert!(se.iter().any(|e| e.edge_kind == EdgeKind::ReadsDb && e.to_node_key == "pg5442:harness.alpha"));
        assert!(!se.iter().any(|e| e.edge_kind == EdgeKind::WritesDb && e.to_node_key == "pg5442:harness.alpha"));
        assert!(se.iter().any(|e| e.edge_kind == EdgeKind::WritesDb && e.to_node_key == "pg5442:harness.beta"));
        assert!(se.iter().any(|e| e.edge_kind == EdgeKind::WritesDb && e.to_node_key == "pg5442:harness.gamma") && !se.iter().any(|e| e.edge_kind == EdgeKind::ReadsDb && e.to_node_key == "pg5442:harness.gamma"));
        assert!(se.iter().any(|e| e.edge_kind == EdgeKind::WritesDb && e.to_node_key == "pg5442:harness.delta") && !se.iter().any(|e| e.edge_kind == EdgeKind::ReadsDb && e.to_node_key == "pg5442:harness.delta"));

        // Gate A & Gate B E2E: missing .git/roots/checklist, anti-forgery, HMAC proof, co-mod
        let ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt79a_cia_gate_{}_{ns}", std::process::id()));
        fs::create_dir_all(tmp.join("sql"))?; fs::create_dir_all(tmp.join("crates/demo/src"))?;
        fs::write(tmp.join("sql/schema.sql"), ddl)?; fs::write(tmp.join("crates/demo/src/reader.rs"), rust_src)?;
        assert!(run_cia_impact_check(&tmp, "harness-flow", Some("WT-79A"), &["sql/schema.sql".into()], &["sql/**".into()], &BTreeSet::new()).unwrap_err().to_string().contains("[CIA_GIT_METADATA_MISSING]"));
        let git = |a: &[&str]| -> Result<()> { assert!(Command::new("git").current_dir(&tmp).args(a).status()?.success()); Ok(()) };
        for a in [&["init", "-b", "main"][..], &["config", "user.email", "t@e.com"], &["config", "user.name", "T"], &["add", "."], &["commit", "-m", "init"], &["checkout", "-b", "feat/wt79a-test"]] { git(a)?; }
        let bad_r = std::env::temp_dir().join(format!("wt79a_br_{}_{ns}", std::process::id()));
        fs::create_dir_all(&bad_r)?;
        assert!(collect_ext(&bad_r, "crates", "rs").unwrap_err().to_string().contains("[CIA_SCAN_ROOT_MISSING]"));
        fs::write(bad_r.join("sql"), "x")?;
        assert!(
            collect_ext(&bad_r, "sql", "sql")
                .unwrap_err()
                .to_string()
                .contains("[CIA_SCAN_ROOT_NOT_DIR]")
        );
        if let Err(e) = fs::remove_dir_all(&bad_r) {
            eprintln!("{e}");
        }

        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79A", &ev0)?.as_deref().is_some_and(|m| m.contains("[CIA_CHECKLIST_MISSING]")));
        assert!(evaluate_preflight_cia_gate_a(&tmp, "harness-flow", "WT-79A", &["sql/schema.sql".into()], &[])?.as_deref().is_some_and(|m| m.contains("[CIA_ALLOWED_PATHS_EMPTY]")));
        assert!(evaluate_preflight_cia_gate_a(&tmp, "harness-flow", "WT-79A", &["sql/schema.sql".into()], &["sql/**".into()])?.as_deref().is_some_and(|m| m.contains("[CIA_SCOPE_INCOMPLETE]")));
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79A", &ev0)?.as_deref().is_some_and(|m| m.contains("[CIA_CHECKLIST_UNRESOLVED]")));

        let chk = tmp.join("docs/reports/cia_checklist_wt79a.json");
        let mut rep: CiaReport = serde_json::from_str(&fs::read_to_string(&chk)?)?;
        rep.report_hash = "deadbeef".into();
        fs::write(&chk, serde_json::to_string_pretty(&rep)?)?;
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79A", &ev0)?.as_deref().is_some_and(|m| m.contains("[CIA_CHECKLIST_TAMPERED]")));

        // Anti-forgery: caller editing OPEN -> VERIFIED + recomputing report_hash MUST STILL BLOCK
        for i in &mut rep.items { i.status = CiaStatus::Verified; }
        rep.unresolved_blocking.clear();
        rep.report_hash = compute_cia_report_hash(&rep.project_id, rep.wt_id.as_deref(), &rep.touched_paths, &rep.items).map_err(|e| anyhow!("{e}"))?;
        fs::write(&chk, serde_json::to_string_pretty(&rep)?)?;
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79A", &ev0)?.as_deref().is_some_and(|m| m.contains("[CIA_CHECKLIST_UNRESOLVED]") && m.contains("UNVERIFIED_CLAIM")));

        // Adversarial C3 check: generic workspace+DB pass WITHOUT item-specific verified_targets MUST BLOCK
        let ev_blanket = CiaGateMachineEvidence { workspace_tests_passed: true, dbtest_passed: true, verified_targets: BTreeSet::new() };
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79A", &ev_blanket)?.as_deref().is_some_and(|m| m.contains("[CIA_CHECKLIST_UNRESOLVED]")));

        // DB boundary requires BOTH workspace_tests_passed + dbtest_passed + item-specific target
        let mut vt_set = BTreeSet::new(); vt_set.insert("rust:crates/demo/src/reader.rs".to_string());
        let ev_partial = CiaGateMachineEvidence { workspace_tests_passed: true, dbtest_passed: false, verified_targets: vt_set.clone() };
        let ev_full = CiaGateMachineEvidence { workspace_tests_passed: true, dbtest_passed: true, verified_targets: vt_set };
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79A", &ev_partial)?.as_deref().is_some_and(|m| m.contains("[CIA_CHECKLIST_UNRESOLVED]")));
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79A", &ev_full)?.is_none());

        // Vault-HMAC machine proof: valid on matching diff, preserves verified_targets, invalidated on edit, rejected on tamper
        let vt = tmp.join(".test_vault"); fs::create_dir_all(&vt)?; fs::write(vt.join(".vault.key"), "0123456789abcdef0123456789abcdef")?;
        let pf = write_signed_cia_machine_proof(&tmp, "WT-79A", &ev_full, &vt)?;
        let loaded = load_verified_cia_machine_evidence(&tmp, "WT-79A", &vt)?;
        assert!(loaded.workspace_tests_passed && loaded.dbtest_passed && loaded.verified_targets.contains("rust:crates/demo/src/reader.rs"));
        let tampered_targets = fs::read_to_string(&pf)?.replace("rust:crates/demo/src/reader.rs", "rust:crates/demo/src/other.rs");
        fs::write(&pf, tampered_targets)?;
        assert!(load_verified_cia_machine_evidence(&tmp, "WT-79A", &vt).unwrap_err().to_string().contains("[CIA_PROOF_HMAC_INVALID]"));
        let pf = write_signed_cia_machine_proof(&tmp, "WT-79A", &ev_full, &vt)?;
        fs::write(tmp.join("crates/demo/src/reader.rs"), format!("{rust_src}\n// co-mod\n"))?;
        let stale = load_verified_cia_machine_evidence(&tmp, "WT-79A", &vt)?;
        assert!(!stale.workspace_tests_passed && !stale.dbtest_passed && stale.verified_targets.is_empty());
        let orig_sig = serde_json::from_str::<CiaMachineProofReceipt>(&fs::read_to_string(&pf)?)?.harness_hmac_sha256;
        fs::write(&pf, fs::read_to_string(&pf)?.replace(&orig_sig, &"0".repeat(64)))?;
        assert!(load_verified_cia_machine_evidence(&tmp, "WT-79A", &vt).unwrap_err().to_string().contains("[CIA_PROOF_HMAC_INVALID]"));
        // Co-modified target STILL requires passing machine evidence (ev0 blocks; ev_blanket passes)
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79A", &ev0)?.as_deref().is_some_and(|m| m.contains("[CIA_CHECKLIST_UNRESOLVED]")));
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79A", &ev_blanket)?.is_none());

        // DROP + VIEW/TABLE MUST keep active tombstone nodes/edges so Gate A & Gate B catch breaking drops
        fs::write(tmp.join("crates/demo/src/reader.rs"), rust_src)?;
        fs::write(tmp.join("crates/demo/src/view_reader.rs"), "fn v() { let _q = \"SELECT id FROM harness.v_beta\"; }\n")?;
        run_git(&tmp, &["add", "crates/demo/src/reader.rs", "crates/demo/src/view_reader.rs"])?;
        run_git(&tmp, &["commit", "-m", "add view reader"])?;
        let drop_ddl = format!("{0} VIEW harness.v_beta;\n{0} TABLE harness.alpha;\n", "DROP");
        fs::write(tmp.join("sql/z_drop.sql"), &drop_ddl)?;
        let drop_ext = parse_sql_schema_with_sqlparser("harness-flow", &[("sql/schema.sql".into(), ddl.into()), ("sql/z_drop.sql".into(), drop_ddl)], "8432517", &[])?;
        assert!(drop_ext.nodes.iter().any(|n| n.node_key == "pg5442:harness.alpha" && n.node_kind == NodeKind::DbTable && n.source_path == "sql/z_drop.sql"));
        assert!(drop_ext.nodes.iter().any(|n| n.node_key == "pg5442:harness.v_beta" && n.node_kind == NodeKind::DbView && n.source_path == "sql/z_drop.sql"));
        assert!(drop_ext.columns.iter().filter(|c| c.table_node_key == "pg5442:harness.alpha").all(|c| !c.is_active));
        assert!(drop_ext.columns.iter().any(|c| c.table_node_key == "pg5442:harness.beta" && c.is_active));
        assert!(evaluate_preflight_cia_gate_a(&tmp, "harness-flow", "WT-79D", &["sql/z_drop.sql".into()], &["sql/**".into()])?.as_deref().is_some_and(|m| m.contains("[CIA_SCOPE_INCOMPLETE]") && m.contains("crates/demo/src/reader.rs") && m.contains("crates/demo/src/view_reader.rs")));
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79D", &ev_blanket)?.as_deref().is_some_and(|m| m.contains("[CIA_CHECKLIST_UNRESOLVED]")));
        let ev_drop = CiaGateMachineEvidence { workspace_tests_passed: true, dbtest_passed: true, verified_targets: BTreeSet::from(["rust:crates/demo/src/reader.rs".into(), "rust:crates/demo/src/view_reader.rs".into(), "pg5442:harness.beta".into()]) };
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79D", &ev_drop)?.is_none());

        assert!(evaluate_stage1_cia_gate_b(&tmp, "../evil", &ev0).is_err());
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-", &ev0).is_err());
        fs::create_dir_all(tmp.join("docs/reports/cia_checklist_wt99.json"))?;
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-99", &ev0).unwrap_err().to_string().contains("[CIA_CHECKLIST_NON_FILE]"));

        // RC-3: GHA mutate-shard timeout-minutes <= 20
        let wf = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/harness_flow_mutation_offload.yml"))?;
        let (mut in_ms, mut tm) = (false, None::<u32>);
        for l in wf.lines() {
            if l.starts_with("  mutate-shard:") { in_ms = true; continue; }
            if in_ms && l.starts_with("  ") && !l.starts_with("    ") { break; }
            if in_ms && let Some(v) = l.trim().strip_prefix("timeout-minutes:") { tm = v.trim().parse().ok(); break; }
        }
        assert!(tm.is_some_and(|t| t > 0 && t <= 20));
        if let Err(e) = fs::remove_dir_all(&tmp) { eprintln!("{e}"); }
        Ok(())
    }

    #[test]
    #[rustfmt::skip]
    fn test_wt79a_cia_gate_private_helpers_boundaries() -> Result<()> {
        assert_eq!(detect_eng("sql/timescale_ticks/a.sql", "CREATE TABLE t (id INT);"), StorageEngine::Timescale5443);
        assert_eq!(detect_eng("sql/p.sql", "SELECT create_hypertable('t','ts');"), StorageEngine::Timescale5443);
        assert_eq!(detect_eng("sql/p.sql", "-- timescaledb"), StorageEngine::Timescale5443);
        assert_eq!(detect_eng("sql/p.sql", "CREATE TABLE t (id INT);"), StorageEngine::Postgres5442);
        assert_eq!(dollar_tag("DO $$ BEGIN"), Some(("$$".into(), true)));
        assert_eq!(dollar_tag("DO $tag$ x $tag$;"), Some(("$tag$".into(), false)));
        assert_eq!(dollar_tag("DO $tag$ BEGIN"), Some(("$tag$".into(), true)));
        assert_eq!(sq("a'b"), "'a''b'");
        assert!(ensure_file(Path::new("nonexistent_wt79a.sql"), "T1", "T2").is_err());
        assert!(wt_slug("WT-").is_err());
        assert_eq!(wt_slug(&format!("WT-{}", "A".repeat(24)))?, format!("wt{}", "a".repeat(24)));
        assert!(wt_slug(&format!("WT-{}", "A".repeat(25))).is_err());
        assert!(wt_slug("WT-79_A").is_err());
        let tmp = std::env::temp_dir().join(format!("wt79a_p_{}_{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()));
        fs::create_dir_all(tmp.join("crates/d/src"))?; fs::create_dir_all(tmp.join("crates/d/tests"))?; fs::create_dir_all(tmp.join("sql"))?;
        fs::write(tmp.join("crates/d/src/a.rs"), "pub fn a() {}\n")?; fs::write(tmp.join("crates/d/src/n.txt"), "x\n")?; fs::write(tmp.join("crates/d/tests/t.rs"), "fn t() {}\n")?;
        assert!(ensure_file(&tmp.join("crates/d/src"), "T1", "T2").is_err());
        let rs = collect_ext(&tmp, "crates", "rs")?;
        assert_eq!(rs.len(), 1);
        assert!(rs[0].to_string_lossy().ends_with("a.rs"));
        assert!(parse_pg_depend_rows("harness-flow", "a", "|p.t").is_err() && parse_pg_depend_rows("harness-flow", "a", "p.v|").is_err() && parse_pg_depend_rows("harness-flow", "a", "p.v|a|b").is_err());
        assert_eq!(parse_pg_depend_rows("harness-flow", "a", "p.v|p.v\np.v|p.t")?.len(), 1);
        let pg = PgConnectionConfig::from_env();
        assert!(load_existing_architecture_columns_from_pg(&pg, "BAD/ID").is_err() && query_live_pg_depend_edges(&pg, "BAD/ID", "a").is_err());
        let col = |n: &str, t: &str, nu: bool, o: u32| ArchitectureColumn { project_id: "harness-flow".into(), table_node_key: "pg5442:h.t".into(), column_name: n.into(), data_type: t.into(), is_nullable: nu, ordinal_position: o, source_path: "sql/0.sql".into(), last_commit_sha: "a".into(), is_active: true };
        let bc = vec![col("id", "INT", false, 1), col("k", "TEXT", true, 2)];
        let kr = parse_sql_schema_with_sqlparser("harness-flow", &[("sql/1.sql".into(), "CREATE TABLE IF NOT EXISTS h.t (id TEXT, x BIGINT); ALTER TABLE h.t ADD COLUMN IF NOT EXISTS id TEXT NOT NULL; ALTER TABLE h.t DROP COLUMN IF EXISTS z;".into())], "a", &bc)?;
        assert!(kr.columns.iter().any(|c| c.column_name == "k") && kr.columns.iter().any(|c| c.column_name == "id" && c.data_type == "INT"));
        let ov = parse_sql_schema_with_sqlparser("harness-flow", &[("sql/1.sql".into(), "CREATE TABLE h.t (id BIGINT); ALTER TABLE h.t ADD COLUMN id TEXT NOT NULL;".into())], "a", &bc)?;
        assert!(!ov.columns.iter().any(|c| c.column_name == "k") && ov.columns.iter().any(|c| c.column_name == "id" && c.data_type == "TEXT" && !c.is_nullable));
        assert!(parse_sql_schema_with_sqlparser("harness-flow", &[("sql/2.sql".into(), "ALTER TABLE h.t DROP COLUMN z;".into())], "a", &bc).is_err());
        fs::write(tmp.join("crates/d/src/b.rs"), "use crate::a;\npub fn b() {}\n")?;
        for g in [&["init"][..], &["config", "user.email", "t@t"], &["config", "user.name", "t"], &["add", "."], &["commit", "-m", "i"]] { assert!(Command::new("git").current_dir(&tmp).args(g).status()?.success()); }
        let mut cfg = HarnessRuntimeConfig::for_repo_root(tmp.clone()); cfg.repo.project_id = "harness-flow".into();
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(!try_handle_cia_cli(&cfg, &a(&["--x"]))?);
        assert!(try_handle_cia_cli(&cfg, &a(&["--impact-check", "--paths", "crates/d/src/a.rs"]))?);
        assert!(try_handle_cia_cli(&cfg, &a(&["--impact-check", "--paths", " , "])).is_err());
        assert!(try_handle_cia_cli(&cfg, &a(&["--impact-check", "--wt-id", "WT-79A", "--paths", "crates/d/src/a.rs", "--verify", "--verify-targets", " , "])).is_err());
        fs::write(tmp.join("Cargo.toml"), "[bad\n")?;
        assert!(try_handle_cia_cli(&cfg, &a(&["--impact-check", "--wt-id", "WT-79A", "--paths", "crates/d/src/a.rs", "--verify", "--verify-targets", "rust:crates/d/src/b.rs"])).unwrap_err().to_string().contains("[CIA_VERIFY_TEST_FAILED]"));
        if let Err(e) = fs::remove_dir_all(&tmp) { eprintln!("{e}"); }
        Ok(())
    }
}
