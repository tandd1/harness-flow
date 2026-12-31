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

/// Parsed SQL DDL extract (`REQ-WT79A-03`).
#[derive(Debug, Clone, Default)]
pub struct SqlAstSchemaExtract {
    /// Table/view/matview nodes.
    pub nodes: Vec<ArchitectureNode>,
    /// Extracted `architecture_columns`.
    pub columns: Vec<ArchitectureColumn>,
    /// `ForeignKey`/`DependsOnView` edges.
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

fn vpid(p: &str) -> Result<String> {
    validate_project_id(p).map_err(|e| anyhow!("{e}"))
}

fn vpath(p: &str) -> Result<String> {
    validate_safe_rel_path(p).map_err(|e| anyhow!("{e}"))
}

fn rel_of(r: &Path, p: &Path, tag: &str) -> Result<String> {
    let s = p
        .strip_prefix(r)
        .map_err(|_| anyhow!("[{tag}] `{}`", p.display()))?;
    Ok(s.to_string_lossy().replace('\\', "/"))
}

fn opt_file(p: &Path, st: &str, nf: &str) -> Result<bool> {
    match probe_path_kind(p, st)? {
        PathProbeKind::File => Ok(true),
        PathProbeKind::Missing => Ok(false),
        PathProbeKind::Dir | PathProbeKind::Other => bail!("[{nf}] `{}`", p.display()),
    }
}

fn rep_path(r: &Path, wt: &str) -> Result<PathBuf> {
    Ok(r.join(format!("docs/reports/cia_checklist_{}.json", wt_slug(wt)?)))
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
];

fn mv_drop_tail(t: &str) -> Option<&str> {
    let mut it = t.split_whitespace();
    if it.next()?.eq_ignore_ascii_case("DROP")
        && it.next()?.eq_ignore_ascii_case("MATERIALIZED")
        && it.next()?.eq_ignore_ascii_case("VIEW")
    {
        return Some(t[t.to_ascii_uppercase().find("VIEW")? + 4..].trim_start());
    }
    None
}

fn strip_do(sql_raw: &str) -> Vec<(bool, String)> {
    let (mut chunks, mut out, mut mv) = (Vec::new(), String::new(), String::new());
    let (mut in_d, mut in_s, mut in_mv, mut tag) = (false, false, false, String::new());
    for line in sql_raw.split_inclusive('\n') {
        let t = line.trim();
        if t.starts_with('\\') && !in_d {
            out.push('\n');
            continue;
        }
        if in_mv {
            mv.push_str(line);
            if t.ends_with(';') {
                chunks.push((true, std::mem::take(&mut mv)));
                in_mv = false;
            }
            out.push('\n');
        } else if !in_d && !in_s {
            let u = t.to_ascii_uppercase();
            if let Some(tail) = mv_drop_tail(t) {
                if !out.trim().is_empty() {
                    chunks.push((false, std::mem::take(&mut out)));
                }
                if let Some((h, r)) = tail.split_once(';') {
                    chunks.push((true, format!("DROP VIEW {h};")));
                    if !r.trim().is_empty() {
                        out.push_str(&format!("{r}\n"));
                    }
                } else {
                    (mv, in_mv) = (format!("DROP VIEW {tail}\n"), true);
                }
            } else if u.starts_with("DO ")
                && let Some((dt, open)) = dollar_tag(t)
            {
                (tag, in_d) = (dt, open);
            } else if SKIP_DDL.iter().any(|p| u.starts_with(p))
                || (u.starts_with("ALTER TABLE ")
                    && (u.contains("ADD GENERATED ") || u.contains(" SET (")))
            {
                if let Some((dt, open)) = dollar_tag(t) {
                    (tag, in_d) = (dt, open);
                } else if !t.ends_with(';') {
                    in_s = true;
                }
            } else if u.starts_with("WITH NO DATA;") || u.starts_with("WITH DATA;") {
                out.push_str(";\n");
            } else if u.starts_with("WITH (TIMESCALEDB.CONTINUOUS) AS") {
                out.push_str("AS\n");
            } else if u.starts_with("CREATE MATERIALIZED VIEW IF NOT EXISTS ") && t.len() >= 39 {
                out.push_str(&format!("CREATE MATERIALIZED VIEW {}\n", &t[39..]));
            } else {
                out.push_str(line);
            }
        } else if in_s {
            if let Some((dt, open)) = dollar_tag(t) {
                (in_s, tag, in_d) = (false, dt, open);
            } else if t.ends_with(';') {
                in_s = false;
            }
        } else if !tag.is_empty() && t.contains(&tag) {
            (in_d, tag) = (false, String::new());
        }
    }
    if in_mv && !mv.trim().is_empty() {
        chunks.push((true, mv));
    }
    if !out.trim().is_empty() {
        chunks.push((false, out));
    }
    chunks
}

fn tf(f: &TableFactor, out: &mut BTreeSet<String>) {
    if let TableFactor::Table { name, .. } = f {
        out.insert(norm_name(name));
    } else if let TableFactor::Derived { subquery, .. } = f {
        tq(subquery, out);
    } else if let TableFactor::NestedJoin {
        table_with_joins, ..
    } = f
    {
        twj(table_with_joins, out);
    }
}

fn twj(j: &TableWithJoins, out: &mut BTreeSet<String>) {
    tf(&j.relation, out);
    j.joins.iter().for_each(|x| tf(&x.relation, out));
}

fn ts(e: &SetExpr, out: &mut BTreeSet<String>) {
    if let SetExpr::Select(s) = e {
        s.from.iter().for_each(|t| twj(t, out));
    } else if let SetExpr::Query(q) = e {
        tq(q, out);
    } else if let SetExpr::SetOperation { left, right, .. } = e {
        ts(left, out);
        ts(right, out);
    }
}

fn tq(q: &Query, out: &mut BTreeSet<String>) {
    if let Some(w) = &q.with {
        w.cte_tables.iter().for_each(|c| tq(&c.query, out));
    }
    ts(&q.body, out);
}

const P3: Option<&str> = Some("P3_PERSISTENCE_AND_STATE_STORAGE");

#[derive(Default)]
struct SqlAcc {
    nodes: BTreeMap<String, ArchitectureNode>,
    cols: BTreeMap<(String, String), ArchitectureColumn>,
    ords: BTreeMap<String, u32>,
    edges: BTreeSet<ArchitectureEdge>,
}

impl SqlAcc {
    fn ord(&mut self, k: &str) -> u32 {
        let o = self.ords.get(k).copied().unwrap_or(0).saturating_add(1);
        self.ords.insert(k.into(), o);
        o
    }

    fn col_opts(
        &mut self,
        ctx: &NodeCtx<'_>,
        k: &str,
        opts: &[sqlparser::ast::ColumnOptionDef],
    ) -> bool {
        let mut null = true;
        for o in opts {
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
                self.edges
                    .insert(ctx.edge(k, &ctx.key(foreign_table), EdgeKind::ForeignKey));
            }
        }
        null
    }

    fn create_tbl(&mut self, ctx: &NodeCtx<'_>, ct: sqlparser::ast::CreateTable) -> Result<()> {
        let k = ctx.key(&ct.name);
        let ex = ct.if_not_exists && self.cols.iter().any(|((t, _), c)| t == &k && c.is_active);
        let n = self
            .nodes
            .entry(k.clone())
            .or_insert_with(|| ctx.node(&k, NodeKind::DbTable, P3));
        (n.status, n.retired_wt, n.archive_reason) = (NodeStatus::Active, None, None);
        if !ex {
            self.cols.retain(|(t, _), _| t != &k);
            self.ords.insert(k.clone(), 0);
        }
        for c in &ct.columns {
            let (cn, null) = (lo(&c.name.value), self.col_opts(ctx, &k, &c.options));
            if !(ex && self.cols.contains_key(&(k.clone(), cn.clone()))) {
                let o = self.ord(&k);
                let col = ctx.col(&k, &cn, c.data_type.to_string(), null, o)?;
                self.cols.insert((k.clone(), cn), col);
            }
        }
        for c in &ct.constraints {
            self.apply_constraint(ctx, &k, c)?;
        }
        Ok(())
    }

    fn apply_constraint(&mut self, ctx: &NodeCtx<'_>, k: &str, c: &TC) -> Result<()> {
        if let TC::ForeignKey { foreign_table, .. } = c {
            self.edges
                .insert(ctx.edge(k, &ctx.key(foreign_table), EdgeKind::ForeignKey));
        } else if let TC::PrimaryKey { columns, .. } = c {
            for ident in columns {
                let cn = lo(&ident.value);
                let Some(col) = self.cols.get_mut(&(k.into(), cn.clone())) else {
                    bail!("[CIA_SQL_UNKNOWN_PK_COLUMN] `{}`:`{k}.{cn}`", ctx.rel);
                };
                col.is_nullable = false;
            }
        } else if let TC::Unique { columns, .. } = c {
            for ident in columns {
                let cn = lo(&ident.value);
                if !self.cols.contains_key(&(k.into(), cn.clone())) {
                    bail!("[CIA_SQL_UNKNOWN_UNIQUE_COLUMN] `{}`:`{k}.{cn}`", ctx.rel);
                }
            }
        } else if !matches!(c, TC::Check { .. }) {
            bail!("[CIA_SQL_UNSUPPORTED_CONSTRAINT] `{}`:`{k}` {c}", ctx.rel);
        }
        Ok(())
    }

    fn alter_op(&mut self, ctx: &NodeCtx<'_>, k: &str, known: bool, op: ATO) -> Result<()> {
        if let ATO::AddColumn {
            column_def: d,
            if_not_exists,
            ..
        } = op
        {
            if !known {
                bail!("[CIA_SQL_ALTER_UNKNOWN_TABLE] `{}`:`{k}`", ctx.rel);
            }
            let (cn, null) = (lo(&d.name.value), self.col_opts(ctx, k, &d.options));
            if let Some(c) = self.cols.get_mut(&(k.into(), cn.clone())) {
                if !if_not_exists {
                    (c.data_type, c.is_nullable) = (d.data_type.to_string(), null);
                }
                (c.is_active, c.source_path, c.last_commit_sha) =
                    (true, ctx.rel.into(), ctx.sha.into());
            } else {
                let o = self.ord(k);
                let col = ctx.col(k, &cn, d.data_type.to_string(), null, o)?;
                self.cols.insert((k.into(), cn), col);
            }
        } else if let ATO::DropColumn {
            column_name,
            if_exists,
            ..
        } = op
        {
            let cn = lo(&column_name.value);
            if let Some(c) = self.cols.get_mut(&(k.into(), cn.clone())) {
                (c.is_active, c.source_path, c.last_commit_sha) =
                    (false, ctx.rel.into(), ctx.sha.into());
            } else if !if_exists {
                bail!("[CIA_SQL_ALTER_UNKNOWN_COLUMN] `{}`:`{k}.{cn}`", ctx.rel);
            }
        } else if let ATO::AlterColumn {
            column_name, op, ..
        } = op
        {
            let cn = lo(&column_name.value);
            let Some(c) = self.cols.get_mut(&(k.into(), cn.clone())) else {
                bail!("[CIA_SQL_ALTER_UNKNOWN_COLUMN] `{}`:`{k}.{cn}`", ctx.rel);
            };
            if matches!(op, ACO::SetNotNull) {
                c.is_nullable = false;
            } else if matches!(op, ACO::DropNotNull) {
                c.is_nullable = true;
            } else if let ACO::SetDataType { data_type, .. } = op {
                c.data_type = data_type.to_string();
            } else if !matches!(op, ACO::SetDefault { .. } | ACO::DropDefault) {
                bail!(
                    "[CIA_SQL_UNSUPPORTED_ALTER_COLUMN] `{}`:`{k}.{cn}` {op}",
                    ctx.rel
                );
            }
            (c.source_path, c.last_commit_sha) = (ctx.rel.into(), ctx.sha.into());
        } else if let ATO::AddConstraint(tc) = op {
            if !known {
                bail!("[CIA_SQL_ALTER_UNKNOWN_TABLE] `{}`:`{k}`", ctx.rel);
            }
            self.apply_constraint(ctx, k, &tc)?;
        } else {
            bail!("[CIA_SQL_UNSUPPORTED_ALTER_OP] `{}`:`{k}` {op}", ctx.rel);
        }
        Ok(())
    }

    fn drop_objs(&mut self, ctx: &NodeCtx<'_>, dk: NodeKind, names: &[ObjectName]) {
        for k in names.iter().map(|n| ctx.key(n)) {
            let n = self
                .nodes
                .entry(k.clone())
                .or_insert_with(|| ctx.node(&k, dk, P3));
            n.status = NodeStatus::Dropped;
            n.retired_wt = Some("DDL_DROP".into());
            n.archive_reason = Some(format!("Drop {}", ctx.rel));
            (n.source_path, n.source_hash, n.last_commit_sha) =
                (ctx.rel.into(), ctx.hash.into(), ctx.sha.into());
            for ((t, _), c) in self.cols.iter_mut() {
                if t == &k {
                    (c.is_active, c.source_path, c.last_commit_sha) =
                        (false, ctx.rel.into(), ctx.sha.into());
                }
            }
        }
    }
    fn apply_stmt(&mut self, ctx: &NodeCtx<'_>, is_mv: bool, stmt: Stmt) -> Result<()> {
        if is_mv {
            if let Stmt::Drop {
                object_type: ObjectType::View,
                names,
                ..
            } = stmt
            {
                self.drop_objs(ctx, NodeKind::DbMatview, &names);
                return Ok(());
            }
            bail!("[CIA_SQL_UNSUPPORTED_DROP] `{}` {stmt}", ctx.rel);
        }
        if let Stmt::CreateTable(ct) = stmt {
            self.create_tbl(ctx, ct)?;
        } else if let Stmt::AlterTable {
            name, operations, ..
        } = stmt
        {
            let k = ctx.key(&name);
            let known = self.nodes.contains_key(&k) || self.cols.keys().any(|(t, _)| t == &k);
            for op in operations {
                self.alter_op(ctx, &k, known, op)?;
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
            self.nodes.insert(vk.clone(), ctx.node(&vk, kind, P3));
            let mut refs = BTreeSet::new();
            tq(&query, &mut refs);
            for to in refs
                .into_iter()
                .map(|r| format!("{}:{r}", ctx.pfx))
                .filter(|t| t != &vk)
            {
                self.edges
                    .insert(ctx.edge(&vk, &to, EdgeKind::DependsOnView));
            }
        } else if let Stmt::AlterView { name, .. } = stmt {
            bail!(
                "[CIA_SQL_UNSUPPORTED_ALTER_VIEW] `{}`:`{}`",
                ctx.rel,
                ctx.key(&name)
            );
        } else if let Stmt::Drop {
            object_type, names, ..
        } = stmt
        {
            if matches!(object_type, ObjectType::Table) {
                self.drop_objs(ctx, NodeKind::DbTable, &names);
            } else if matches!(object_type, ObjectType::View) {
                self.drop_objs(ctx, NodeKind::DbView, &names);
            } else if !matches!(
                object_type,
                ObjectType::Index | ObjectType::Sequence | ObjectType::Type | ObjectType::Role
            ) {
                bail!("[CIA_SQL_UNSUPPORTED_DROP] `{}` {object_type}", ctx.rel);
            }
        }
        Ok(())
    }
}

/// Parses and reconciles ordered PostgreSQL DDL files via `sqlparser` against optional baseline SSOT columns (`REQ-WT79A-03`).
pub fn parse_sql_schema_with_sqlparser(
    pid: &str,
    sqls: &[(String, String)],
    sha: &str,
    base: &[ArchitectureColumn],
) -> Result<SqlAstSchemaExtract> {
    let (proj, sha, mut acc) = (vpid(pid)?, sha.trim(), SqlAcc::default());
    if sha.is_empty() {
        bail!("[CIA_SQL_EMPTY_COMMIT]");
    }
    for bc in base {
        bc.validate().map_err(|e| anyhow!("{e}"))?;
        if bc.project_id != proj {
            bail!("[CIA_COL_SQL_PROJECT_MISMATCH] `{}`!={proj}", bc.project_id);
        }
        let m = acc.ords.entry(bc.table_node_key.clone()).or_insert(0);
        *m = (*m).max(bc.ordinal_position);
        acc.cols.insert(
            (bc.table_node_key.clone(), bc.column_name.clone()),
            bc.clone(),
        );
    }
    let mut ordered = Vec::with_capacity(sqls.len());
    for (rp, raw) in sqls {
        ordered.push((vpath(rp)?, raw.as_str()));
    }
    ordered.sort_by(|a, b| a.0.cmp(&b.0));

    for (rel, sql_raw) in ordered {
        let (eng, hash) = (
            detect_eng(&rel, sql_raw),
            compute_ssot_fnv1a64_hex(sql_raw.as_bytes()),
        );
        let ctx = NodeCtx {
            proj: &proj,
            rel: &rel,
            hash: &hash,
            sha,
            eng,
            pfx: eng.key_prefix(),
        };
        for (is_mv, chunk) in strip_do(sql_raw) {
            let stmts = Parser::parse_sql(&PostgreSqlDialect {}, &chunk)
                .with_context(|| format!("[CIA_SQLPARSER_INVALID_DDL] `{rel}`"))?;
            for stmt in stmts {
                acc.apply_stmt(&ctx, is_mv, stmt)?;
            }
        }
    }
    Ok(SqlAstSchemaExtract {
        nodes: acc.nodes.into_values().collect(),
        columns: acc.cols.into_values().collect(),
        edges: acc.edges.into_iter().collect(),
    })
}

#[derive(Default)]
struct RustIcdSqlVisitor {
    mods: BTreeSet<String>,
    sqls: Vec<String>,
}

impl<'ast> Visit<'ast> for RustIcdSqlVisitor {
    fn visit_use_tree(&mut self, tree: &'ast syn::UseTree) {
        use syn::UseTree as UT;
        if let UT::Path(p) = tree
            && p.ident == "crate"
        {
            let mut add = |u: &UT| match u {
                UT::Path(s) => {
                    self.mods.insert(s.ident.to_string());
                }
                UT::Name(n) => {
                    self.mods.insert(n.ident.to_string());
                }
                UT::Rename(_) | UT::Glob(_) | UT::Group(_) => {}
            };
            if let UT::Group(g) = &*p.tree {
                g.items.iter().for_each(&mut add);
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
            args.iter().for_each(|e| self.visit_expr(e));
        }
        syn::visit::visit_macro(self, mac);
    }

    fn visit_lit_str(&mut self, lit: &'ast syn::LitStr) {
        let (v, u) = (lit.value(), lit.value().to_ascii_uppercase());
        if ["FROM ", "JOIN ", "INTO ", "UPDATE ", "DELETE "]
            .iter()
            .any(|k| u.contains(k))
        {
            self.sqls.push(v);
        }
    }
}

/// Parses Rust AST with `syn` to extract `Calls` and `ReadsDb`/`WritesDb` edges (`REQ-WT79A-02`).
pub fn extract_rust_sql_and_icd_edges(
    pid: &str,
    rel_path: &str,
    rust_src: &str,
    sha: &str,
    mods: &BTreeMap<String, String>,
    tbls: &BTreeMap<String, String>,
) -> Result<Vec<ArchitectureEdge>> {
    let (proj, rel) = (vpid(pid)?, vpath(rel_path)?);
    let ast =
        syn::parse_file(rust_src).with_context(|| format!("[CIA_SYN_PARSE_FAILED] `{rel}`"))?;
    let mut v = RustIcdSqlVisitor::default();
    v.visit_file(&ast);
    let (from, mut out) = (format!("rust:{rel}"), BTreeSet::new());
    for m in v.mods {
        if let Some(to) = mods.get(&m)
            && to != &from
        {
            out.insert(mk_edge(&proj, &from, to, EdgeKind::Calls, &rel, sha));
        }
    }
    for lit in &v.sqls {
        let tks: Vec<_> = lit
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .filter(|s| !s.is_empty())
            .collect();
        for (i, w) in tks.windows(2).enumerate() {
            let del = i > 0 && tks[i - 1].eq_ignore_ascii_case("DELETE");
            let k = match w[0].to_ascii_uppercase().as_str() {
                "FROM" if del => EdgeKind::WritesDb,
                "FROM" | "JOIN" => EdgeKind::ReadsDb,
                "INTO" | "UPDATE" => EdgeKind::WritesDb,
                _ => continue,
            };
            let tgt = if w[1].eq_ignore_ascii_case("ONLY") {
                tks.get(i + 2).copied()
            } else {
                Some(w[1])
            };
            if let Some(to) = tgt.and_then(|t| tbls.get(&t.to_ascii_lowercase())) {
                out.insert(mk_edge(&proj, &from, to, k, &rel, sha));
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// Parses `view_fqn|dep_fqn` lines from `pg_depend` into `DependsOnView` edges.
pub fn parse_pg_depend_rows(pid: &str, sha: &str, raw: &str) -> Result<Vec<ArchitectureEdge>> {
    let (proj, mut out) = (vpid(pid)?, Vec::new());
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
                &format!("pg5442:{}", lo(v)),
                &format!("pg5442:{}", lo(d)),
                EdgeKind::DependsOnView,
                "pg5442:pg_depend",
                sha,
            ));
        }
    }
    Ok(out)
}

/// Loads active `harness.architecture_columns` from PG.
pub fn load_existing_architecture_columns_from_pg(
    pg: &PgConnectionConfig,
    pid: &str,
) -> Result<Vec<ArchitectureColumn>> {
    let (proj, ex) = (vpid(pid)?, PgExecutor::new(pg.clone()));
    if ex
        .exec_sql("SELECT COALESCE(to_regclass('harness.architecture_columns')::text,'');")
        .context("[CIA_PG_COLS_PROBE_FAILED]")?
        .trim()
        .is_empty()
    {
        return Ok(Vec::new());
    }
    let q = format!(
        "SELECT COALESCE(json_agg(json_build_object('project_id',project_id,'table_node_key',table_node_key,'column_name',column_name,'data_type',data_type,'is_nullable',is_nullable,'ordinal_position',ordinal_position,'source_path',source_path,'last_commit_sha',last_commit_sha,'is_active',is_active) ORDER BY table_node_key,ordinal_position),'[]'::json)::text FROM harness.architecture_columns WHERE project_id={} AND is_active=TRUE;",
        sq(&proj)
    );
    let r = ex.exec_sql(&q).context("[CIA_PG_COLS_LOAD_FAILED]")?;
    if r.trim().is_empty() {
        Ok(Vec::new())
    } else {
        serde_json::from_str(r.trim()).context("[CIA_PG_COLS_JSON_MALFORMED]")
    }
}

/// Queries PG `pg_depend` for `DependsOnView` edges (`REQ-WT79A-03`).
pub fn query_live_pg_depend_edges(
    pg: &PgConnectionConfig,
    pid: &str,
    sha: &str,
) -> Result<Vec<ArchitectureEdge>> {
    let p = vpid(pid)?;
    let q = "SELECT DISTINCT vns.nspname||'.'||vc.relname||'|'||dns.nspname||'.'||dc.relname FROM pg_depend d JOIN pg_rewrite rw ON rw.oid=d.objid JOIN pg_class vc ON vc.oid=rw.ev_class JOIN pg_namespace vns ON vns.oid=vc.relnamespace JOIN pg_class dc ON dc.oid=d.refobjid JOIN pg_namespace dns ON dns.oid=dc.relnamespace WHERE vc.relkind IN ('v','m') AND dc.relkind IN ('r','p','v','m') AND vc.oid<>dc.oid AND vns.nspname NOT IN ('pg_catalog','information_schema') AND dns.nspname NOT IN ('pg_catalog','information_schema') ORDER BY 1;";
    parse_pg_depend_rows(
        &p,
        sha,
        &PgExecutor::new(pg.clone())
            .exec_sql(q)
            .context("[CIA_PG_DEPEND_QUERY_FAILED]")?,
    )
}

fn sq(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

fn ensure_file(p: &Path, st: &str, bad: &str) -> Result<()> {
    if probe_path_kind(p, st)? != PathProbeKind::File {
        bail!("[{bad}] `{}`", p.display());
    }
    Ok(())
}

fn ensure_git_repo(root: &Path) -> Result<()> {
    if !matches!(
        probe_path_kind(&root.join(".git"), "CIA_GIT_STAT_FAILED")?,
        PathProbeKind::Dir | PathProbeKind::File
    ) {
        bail!("[CIA_GIT_METADATA_MISSING] `{}`", root.display());
    }
    Ok(())
}

fn run_git(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let o = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .context("[CIA_GIT_DIFF_FAILED]")?;
    if !o.status.success() {
        bail!(
            "[CIA_GIT_DIFF_FAILED] {}",
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
    Ok(o.stdout)
}

fn git_trim(root: &Path, args: &[&str]) -> Result<String> {
    Ok(String::from_utf8_lossy(&run_git(root, args)?).trim().into())
}

fn is_db_b(b: CiaBoundary) -> bool {
    matches!(
        b,
        CiaBoundary::DbColumn | CiaBoundary::DbView | CiaBoundary::DbQuery
    )
}

fn split_csv(args: &[String], flag: &str) -> Vec<String> {
    get_arg_value(args, flag)
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().into())
        .filter(|s: &String| !s.is_empty())
        .collect()
}

/// Builds inner SQL statements for `harness.architecture_columns` sync (`REQ-WT79A-03`).
pub fn build_architecture_columns_upsert_statements(
    pid: &str,
    cols: &[ArchitectureColumn],
) -> Result<String> {
    let proj = vpid(pid)?;
    if cols.is_empty() {
        bail!("[CIA_COL_SQL_EMPTY_SNAPSHOT] `{proj}`");
    }
    let (pq, mut seen) = (sq(&proj), BTreeSet::new());
    let mut out =
        format!("UPDATE harness.architecture_columns SET is_active=FALSE WHERE project_id={pq};\n");
    for c in cols {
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
        let (nl, ac) = (
            if c.is_nullable { "TRUE" } else { "FALSE" },
            if c.is_active { "TRUE" } else { "FALSE" },
        );
        out.push_str(&format!(
            "INSERT INTO harness.architecture_columns (project_id,table_node_key,column_name,data_type,is_nullable,ordinal_position,source_path,last_commit_sha,is_active,updated_at) VALUES ({pq},{},{},{},{nl},{},{},{},{ac},NOW()) ON CONFLICT (project_id,table_node_key,column_name) DO UPDATE SET data_type=EXCLUDED.data_type,is_nullable=EXCLUDED.is_nullable,ordinal_position=EXCLUDED.ordinal_position,source_path=EXCLUDED.source_path,last_commit_sha=EXCLUDED.last_commit_sha,is_active=EXCLUDED.is_active,updated_at=NOW();\n",
            sq(&c.table_node_key), sq(&c.column_name), sq(&c.data_type), c.ordinal_position, sq(&c.source_path), sq(&c.last_commit_sha),
        ));
    }
    Ok(out)
}

/// Enriches architecture graph with Boundary 1 (`graphify`+`syn`) & Boundary 2 (`sqlparser`+`syn`) edges.
pub fn enrich_architecture_graph_with_cia_edges(
    root: &Path,
    pid: &str,
    sha: &str,
    nmap: &mut BTreeMap<String, ArchitectureNode>,
    eset: &mut BTreeSet<ArchitectureEdge>,
    sqls: &[PathBuf],
) -> Result<Vec<ArchitectureColumn>> {
    let mut loaded = Vec::with_capacity(sqls.len());
    for sp in sqls {
        ensure_file(sp, "CIA_SQL_STAT_FAILED", "CIA_SQL_SOURCE_INVALID")?;
        loaded.push((
            rel_of(root, sp, "CIA_SQL_PATH_OUTSIDE_REPO")?,
            fs::read_to_string(sp)?,
        ));
    }
    let ext = parse_sql_schema_with_sqlparser(pid, &loaded, sha, &[])?;
    for n in ext.nodes {
        let drop_over = n.status == NodeStatus::Dropped
            && nmap
                .get(&n.node_key)
                .is_none_or(|e| e.status == NodeStatus::Active);
        if drop_over {
            nmap.insert(n.node_key.clone(), n);
        } else {
            nmap.entry(n.node_key.clone()).or_insert(n);
        }
    }
    eset.extend(ext.edges);
    let (mut tbls, mut mods, mut act_r) = (BTreeMap::new(), BTreeMap::new(), BTreeSet::new());
    for n in nmap.values() {
        let is_db = matches!(
            n.node_kind,
            NodeKind::DbTable | NodeKind::DbView | NodeKind::DbMatview
        );
        if is_db {
            if let Some((_, fqn)) = n.node_key.split_once(':') {
                tbls.insert(fqn.to_ascii_lowercase(), n.node_key.clone());
                if let Some((_, s)) = fqn.split_once('.') {
                    tbls.entry(s.to_ascii_lowercase())
                        .or_insert_with(|| n.node_key.clone());
                }
            }
        } else if n.status == NodeStatus::Active && n.node_kind == NodeKind::RustModule {
            act_r.insert(n.node_key.clone());
            if let Some(s) = Path::new(&n.source_path)
                .file_stem()
                .and_then(|s| s.to_str())
                && s != "lib"
                && s != "main"
            {
                mods.insert(s.into(), n.node_key.clone());
            }
        }
    }
    let gp = root.join("graphify-out/graph.json");
    if opt_file(&gp, "CIA_GRAPHIFY_STAT_FAILED", "CIA_GRAPHIFY_NON_FILE")? {
        let g = parse_graphify_rust_call_edges(pid, &fs::read_to_string(&gp)?, sha, &act_r)
            .map_err(|e| anyhow!("{e}"))?;
        eset.extend(g);
    }
    let rpaths: Vec<_> = nmap
        .values()
        .filter(|n| n.node_kind == NodeKind::RustModule && n.status == NodeStatus::Active)
        .map(|n| n.source_path.clone())
        .collect();
    for rel in rpaths {
        let full = root.join(&rel);
        ensure_file(&full, "CIA_RUST_STAT_FAILED", "CIA_RUST_SOURCE_INVALID")?;
        let src = fs::read_to_string(&full)?;
        eset.extend(extract_rust_sql_and_icd_edges(
            pid, &rel, &src, sha, &mods, &tbls,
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
    let (mut stk, mut out) = (vec![base], Vec::new());
    while let Some(dir) = stk.pop() {
        for e in fs::read_dir(&dir)? {
            let e = e?;
            let (p, ft) = (e.path(), e.file_type()?);
            if ft.is_dir()
                && !matches!(
                    e.file_name().to_str(),
                    Some("target" | ".git" | ".worktrees")
                )
            {
                stk.push(p);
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

fn live_rep(
    root: &Path,
    pid: &str,
    wt: Option<&str>,
    touched: &[String],
    allow: &[String],
    vt: &BTreeSet<String>,
) -> Result<CiaReport> {
    ensure_git_repo(root)?;
    let (sha, mut nmap, mut eset) = (
        read_head_commit_info(root)?.0,
        BTreeMap::new(),
        BTreeSet::new(),
    );
    for rf in collect_ext(root, "crates", "rs")? {
        let rel = rel_of(root, &rf, "CIA_RUST_PATH_OUTSIDE_REPO")?;
        let (k, h) = (
            format!("rust:{rel}"),
            compute_ssot_fnv1a64_hex(&fs::read(&rf)?),
        );
        let c = NodeCtx {
            proj: pid,
            rel: &rel,
            hash: &h,
            sha: &sha,
            eng: StorageEngine::None,
            pfx: "rust",
        };
        nmap.insert(k.clone(), c.node(&k, NodeKind::RustModule, None));
    }
    let sqls = collect_ext(root, "sql", "sql")?;
    let _ = enrich_architecture_graph_with_cia_edges(root, pid, &sha, &mut nmap, &mut eset, &sqls)?;
    let (ns, es): (Vec<_>, Vec<_>) = (nmap.into_values().collect(), eset.into_iter().collect());
    compute_cia_report(pid, wt, touched, allow, &ns, &es, vt).map_err(|e| anyhow!("{e}"))
}

/// Runs Aerospace CIA across Boundaries 1–2 and optionally writes `docs/reports/cia_checklist_<wt>.json`.
pub fn run_cia_impact_check(
    root: &Path,
    pid: &str,
    wt: Option<&str>,
    touched: &[String],
    allow: &[String],
    vt: &BTreeSet<String>,
) -> Result<CiaReport> {
    let rp = wt.map(|w| rep_path(root, w)).transpose()?;
    let rep = live_rep(root, pid, wt, touched, allow, vt)?;
    if let Some(p) = rp {
        if let Some(d) = p.parent() {
            fs::create_dir_all(d)?;
        }
        fs::write(&p, serde_json::to_string_pretty(&rep)?)?;
    }
    Ok(rep)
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

fn git_base(root: &Path) -> Result<String> {
    ensure_git_repo(root)?;
    if let Some(oid) = crate::universal_gates::resolve_git_branch_base(root) {
        return Ok(oid);
    }
    for r in ["main", "master", "origin/main", "origin/master"] {
        if let Ok(oid) = git_trim(root, &["merge-base", r, "HEAD"])
            && !oid.is_empty()
        {
            return Ok(oid);
        }
    }
    bail!("[CIA_GIT_DIFF_FAILED] merge-base unresolved")
}

fn git_changed(root: &Path) -> Result<BTreeSet<String>> {
    let out = run_git(root, &["diff", "--name-only", &git_base(root)?])?;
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
pub fn compute_live_cia_diff_fingerprint(root: &Path) -> Result<String> {
    let (base, mut buf) = (git_base(root)?, Vec::new());
    for args in [
        &["diff", base.as_str(), "--", "crates/", "sql/"][..],
        &["diff", "--cached", "--", "crates/", "sql/"][..],
        &["status", "--porcelain", "--", "crates/", "sql/"][..],
    ] {
        buf.extend_from_slice(&run_git(root, args)?);
        buf.push(0);
    }
    Ok(compute_sha256_hex(&buf))
}

fn proof_bytes(wt: &str, fp: &str, ev: &CiaGateMachineEvidence) -> Result<Vec<u8>> {
    serde_json::to_vec(&(
        "CIA_MACHINE_PROOF_V1",
        wt,
        fp,
        ev.workspace_tests_passed,
        ev.dbtest_passed,
        &ev.verified_targets,
    ))
    .context("[CIA_PROOF_SERIALIZE_FAILED]")
}

/// Writes a Vault-HMAC-SHA256-authenticated machine proof bound to the current `crates/`+`sql/` diff.
pub fn write_signed_cia_machine_proof(
    root: &Path,
    wt: &str,
    ev: &CiaGateMachineEvidence,
    vault: &Path,
) -> Result<PathBuf> {
    let (slug, fp) = (wt_slug(wt)?, compute_live_cia_diff_fingerprint(root)?);
    let sig = sign_c3_attestation_payload(&proof_bytes(wt, &fp, ev)?, vault)
        .context("[CIA_PROOF_SIGN_FAILED]")?;
    let rec = CiaMachineProofReceipt {
        wt_id: wt.into(),
        live_diff_sha256: fp,
        workspace_tests_passed: ev.workspace_tests_passed,
        dbtest_passed: ev.dbtest_passed,
        verified_targets: ev.verified_targets.iter().cloned().collect(),
        harness_hmac_sha256: sig,
    };
    let dir = root.join(".harness");
    fs::create_dir_all(&dir)?;
    let p = dir.join(format!("cia_machine_proof_{slug}.json"));
    fs::write(&p, serde_json::to_string_pretty(&rec)?)?;
    Ok(p)
}

/// Loads and cryptographically verifies `.harness/cia_machine_proof_<wt>.json` against live diff + Vault HMAC.
pub fn load_verified_cia_machine_evidence(
    root: &Path,
    wt: &str,
    vault: &Path,
) -> Result<CiaGateMachineEvidence> {
    let p = root.join(format!(".harness/cia_machine_proof_{}.json", wt_slug(wt)?));
    if !opt_file(&p, "CIA_PROOF_STAT_FAILED", "CIA_PROOF_NON_FILE")? {
        return Ok(CiaGateMachineEvidence::default());
    }
    let rec: CiaMachineProofReceipt = serde_json::from_str(&fs::read_to_string(&p)?)
        .with_context(|| format!("[CIA_PROOF_MALFORMED] `{}`", p.display()))?;
    if rec.wt_id != wt {
        bail!("[CIA_PROOF_WT_MISMATCH] `{}`!={wt}", rec.wt_id);
    }
    let ev = CiaGateMachineEvidence {
        workspace_tests_passed: rec.workspace_tests_passed,
        dbtest_passed: rec.dbtest_passed,
        verified_targets: rec.verified_targets.into_iter().collect(),
    };
    if !verify_c3_attestation_payload(
        &proof_bytes(&rec.wt_id, &rec.live_diff_sha256, &ev)?,
        &rec.harness_hmac_sha256,
        vault,
    )
    .context("[CIA_PROOF_HMAC_VERIFY_FAILED]")?
    {
        bail!("[CIA_PROOF_HMAC_INVALID] `{}`", p.display());
    }
    if rec.live_diff_sha256 != compute_live_cia_diff_fingerprint(root)? {
        return Ok(CiaGateMachineEvidence::default());
    }
    Ok(ev)
}

/// Gate A (`--preflight-wt`): halts if any `BREAKING` downstream target falls outside `allowed_paths`.
pub fn evaluate_preflight_cia_gate_a(
    root: &Path,
    pid: &str,
    wt: &str,
    targets: &[String],
    allow: &[String],
) -> Result<Option<String>> {
    if allow.is_empty() {
        return Ok(Some("[CIA_ALLOWED_PATHS_EMPTY] empty.".into()));
    }
    let r = run_cia_impact_check(root, pid, Some(wt), targets, allow, &BTreeSet::new())?;
    let o = &r.out_of_scope_breaking;
    Ok((!o.is_empty()).then(|| format!("[CIA_SCOPE_INCOMPLETE] {}: {}", o.len(), o.join(", "))))
}

/// Gate B (`Stage 1` & `--close-prepare`): blocks missing, tampered, or unverified `BREAKING` CIA checklists.
pub fn evaluate_stage1_cia_gate_b(
    root: &Path,
    wt: &str,
    ev: &CiaGateMachineEvidence,
) -> Result<Option<String>> {
    let p = rep_path(root, wt)?;
    if !opt_file(&p, "CIA_CHECKLIST_STAT_FAILED", "CIA_CHECKLIST_NON_FILE")? {
        return Ok(Some(format!("[CIA_CHECKLIST_MISSING] `{}`", p.display())));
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
    if rep.wt_id.as_deref() != Some(wt) {
        return Ok(Some(format!(
            "[CIA_CHECKLIST_WT_MISMATCH] `{:?}`!={wt}",
            rep.wt_id
        )));
    }
    let chg = git_changed(root)?;
    let mut seeds: BTreeSet<_> = rep.touched_paths.iter().cloned().collect();
    for ch in &chg {
        let is_src = (ch.starts_with("crates/") && ch.ends_with(".rs"))
            || (ch.starts_with("sql/") && ch.ends_with(".sql"));
        if is_src && !ch.contains("/tests/") {
            seeds.insert(ch.clone());
        }
    }
    let sv: Vec<_> = seeds.into_iter().collect();
    let live = live_rep(root, &rep.project_id, Some(wt), &sv, &[], &BTreeSet::new())?;
    let cl: BTreeSet<_> = rep
        .items
        .iter()
        .filter(|i| matches!(i.status, CiaStatus::Verified | CiaStatus::Waived))
        .map(|i| i.impacted_target.as_str())
        .collect();
    let mut un = Vec::new();
    for it in live
        .items
        .iter()
        .filter(|i| i.severity == CiaSeverity::Breaking)
    {
        let ok = ev.workspace_tests_passed && (!is_db_b(it.boundary) || ev.dbtest_passed);
        let iv = ev.verified_targets.contains(&it.impacted_target)
            || ev.verified_targets.contains(&it.target_path);
        if !(ok && (chg.contains(&it.target_path) || iv)) {
            let tg = if cl.contains(it.impacted_target.as_str()) {
                "(UNVERIFIED_CLAIM)"
            } else {
                ""
            };
            un.push(format!("{}:{}{tg}", it.cid, it.impacted_target));
        }
    }
    Ok((!un.is_empty())
        .then(|| format!("[CIA_CHECKLIST_UNRESOLVED] {}: {}", un.len(), un.join(", "))))
}

fn verify_fresh_dbtest_canary_receipt(root: &Path, wt: &str) -> Result<bool> {
    let p = root.join(format!(
        "docs/reports/dbtest_canary_receipt_{}.json",
        wt_slug(wt)?
    ));
    if !opt_file(&p, "CIA_DBTEST_STAT_FAILED", "CIA_DBTEST_NON_FILE")? {
        return Ok(false);
    }
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&p)?)
        .with_context(|| format!("[CIA_VERIFY_DBTEST_INVALID] `{}`", p.display()))?;
    let (hd, tr) = (
        git_trim(root, &["rev-parse", "HEAD"])?,
        git_trim(root, &["rev-parse", "HEAD^{tree}"])?,
    );
    let dirty = !git_trim(root, &["status", "--porcelain", "--", "sql"])?.is_empty();
    let (gs, gb) = (
        |k: &str| v.get(k).and_then(|x| x.as_str()),
        |k: &str| v.get(k).and_then(|x| x.as_bool()),
    );
    let ok = gs("receipt_type") == Some("DBTEST_CANARY_RECEIPT")
        && gs("wt_id") == Some(wt)
        && matches!(
            gs("verdict"),
            Some("PASS_BEHAVIORAL_SQL_VERIFIED" | "PASS_LIVE_POSTGRES_SCHEMA_ONLY_CHECK")
        )
        && gb("canary_leaked") == Some(false)
        && gb("zero_live_db_mutation") == Some(true)
        && gs("head_sha") == Some(hd.as_str())
        && gs("tree_digest") == Some(tr.as_str())
        && v.pointer("/proof/tree_digest").and_then(|x| x.as_str()) == Some(tr.as_str())
        && !dirty;
    if !ok {
        bail!("[CIA_VERIFY_DBTEST_INVALID] `{}`", p.display());
    }
    Ok(true)
}

/// Fast-CLI handler for `--impact-check [--wt-id <WT>] [--paths a,b] [--verify --verify-targets t1,t2] [--json]`.
pub fn try_handle_cia_cli(cfg: &HarnessRuntimeConfig, args: &[String]) -> Result<bool> {
    if !args.iter().any(|a| a == "--impact-check") {
        return Ok(false);
    }
    let (root, wt_id, touched) = (
        &cfg.repo.repo_root,
        get_arg_value(args, "--wt-id"),
        split_csv(args, "--paths"),
    );
    if touched.is_empty() {
        bail!("[CIA_IMPACT_EMPTY_PATHS] Supply `--paths`.");
    }
    let rep = run_cia_impact_check(
        root,
        &cfg.repo.project_id,
        wt_id.as_deref(),
        &touched,
        &[],
        &BTreeSet::new(),
    )?;
    if args.iter().any(|a| a == "--verify") {
        let wt = wt_id
            .as_deref()
            .ok_or_else(|| anyhow!("[CIA_VERIFY_MISSING_WT_ID]"))?;
        let vt: BTreeSet<String> = split_csv(args, "--verify-targets").into_iter().collect();
        if vt.is_empty() {
            bail!("[CIA_VERIFY_MISSING_TARGETS]");
        }
        let needs_db = rep
            .items
            .iter()
            .any(|i| i.severity == CiaSeverity::Breaking && is_db_b(i.boundary));
        let dbtest_passed = verify_fresh_dbtest_canary_receipt(root, wt)?;
        if needs_db && !dbtest_passed {
            bail!("[CIA_VERIFY_DBTEST_REQUIRED] Run `--dbtest-verify {wt}`.");
        }
        let st = Command::new("cargo")
            .current_dir(root)
            .args(["test", "--workspace"])
            .status()
            .context("[CIA_VERIFY_CARGO_FAILED]")?;
        if !st.success() {
            bail!("[CIA_VERIFY_TEST_FAILED]");
        }
        let ev = CiaGateMachineEvidence {
            workspace_tests_passed: true,
            dbtest_passed,
            verified_targets: vt,
        };
        let pf = write_signed_cia_machine_proof(root, wt, &ev, &resolve_vault_root_dir())?;
        eprintln!("🔐 [CIA_MACHINE_PROOF] {}", pf.display());
    }
    if args.iter().any(|a| a == "--json") {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        print!("{}", render_vcrm_table(&rep));
    }
    Ok(true)
}

#[cfg(test)]
#[rustfmt::skip]
mod tests {
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};
use ArchitectureColumn as Col;
use CiaGateMachineEvidence as Ev;
use EdgeKind::{Calls as Cls, DependsOnView as DOV, ForeignKey as FK, ReadsDb as RDb, WritesDb as WDb};
use NodeKind::{DbMatview as DM, DbTable as DT, DbView as DV};
use NodeStatus::{Active as Act, Dropped as Drp};
use StorageEngine::{Postgres5442 as PgE, Timescale5443 as TsE};
fn eh<T: std::fmt::Debug>(r: Result<T>, k: &str) -> bool { r.unwrap_err().to_string().contains(k) }
fn oh(r: Result<Option<String>>, k: &str) -> bool { r.ok().flatten().is_some_and(|m| m.contains(k)) }
fn mke(w: bool, d: bool, v: BTreeSet<String>) -> Ev { Ev { workspace_tests_passed: w, dbtest_passed: d, verified_targets: v } }
fn psc(p: &str, s: &[(&str, &str)], sh: &str, b: &[Col]) -> Result<SqlAstSchemaExtract> { parse_sql_schema_with_sqlparser(p, &s.iter().map(|(x, y)| ((*x).into(), (*y).into())).collect::<Vec<_>>(), sh, b) }
fn p0(pid: &str, p: &str, s: &str) -> Result<SqlAstSchemaExtract> { psc(pid, &[(p, s)], "a", &[]) }
fn he(xs: &[ArchitectureEdge], k: EdgeKind, to: &str) -> bool { xs.iter().any(|e| e.edge_kind == k && e.to_node_key == to) }
fn hn(xs: &[ArchitectureNode], k: &str, kd: NodeKind) -> bool { xs.iter().any(|n| n.node_key == k && n.node_kind == kd) }
fn nst(xs: &[ArchitectureNode], k: &str, kd: NodeKind, s: NodeStatus) -> bool { xs.iter().any(|n| n.node_key == k && n.node_kind == kd && n.status == s) }
fn ndrp(xs: &[ArchitectureNode], k: &str, kd: NodeKind, p: &str) -> bool { xs.iter().any(|n| n.node_key == k && n.node_kind == kd && n.status == Drp && n.retired_wt.as_deref() == Some("DDL_DROP") && n.validate().is_ok() && n.source_path == p) }
fn hc(xs: &[Col], n: &str, nu: bool) -> bool { xs.iter().any(|c| c.column_name == n && c.is_nullable == nu) }
fn hasc(xs: &[Col], f: impl Fn(&Col) -> bool) -> bool { xs.iter().any(f) }
fn bs(xs: &[&str]) -> BTreeSet<String> { xs.iter().map(|s| (*s).into()).collect() }
fn cfg_of(p: &Path) -> HarnessRuntimeConfig { let mut c = HarnessRuntimeConfig::for_repo_root(p.into()); c.repo.project_id = "harness-flow".into(); c }
fn wr(p: &Path, s: &str) -> Result<()> { Ok(fs::write(p, s)?) }
fn rd(p: &Path) -> Result<String> { Ok(fs::read_to_string(p)?) }
fn rm(p: &Path) { if let Err(e) = fs::remove_dir_all(p) { eprintln!("{e}"); } }
fn tmpd(t: &str) -> Result<PathBuf> { Ok(std::env::temp_dir().join(format!("w79a_{t}_{}_{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()))) }
fn gi(d: &Path, br: Option<&str>) -> Result<bool> {
for a in [&["init", "-b", "main"][..], &["config", "user.email", "t@e"], &["config", "user.name", "T"], &["add", "."], &["commit", "-m", "i"]] { if !Command::new("git").current_dir(d).args(a).status()?.success() { return Ok(false); } }
Ok(if let Some(b) = br { Command::new("git").current_dir(d).args(["checkout", "-b", b]).status()?.success() } else { true })
}

#[test]
fn test_wt79a_cia_gate_sqlparser_syn_gates_and_rc3_yaml() -> Result<()> {
let (hf, sh, wt_a, ev0, mf) = ("harness-flow", "8432517", "WT-79A", Ev::default(), Path::new(env!("CARGO_MANIFEST_DIR")));
let ps = |s: &[(&str, &str)], b: &[Col]| psc(hf, s, sh, b);
let ddl = "CREATE TABLE h.a(id BIGINT PRIMARY KEY,n VARCHAR(64) NOT NULL);CREATE TABLE h.b(id BIGINT PRIMARY KEY,aid BIGINT REFERENCES h.a(id));ALTER TABLE h.b ADD COLUMN x TEXT;ALTER TABLE h.b ALTER COLUMN x SET NOT NULL;ALTER TABLE h.b DROP COLUMN x;\nALTER TABLE h.b SET (fillfactor=80);\nCREATE MATERIALIZED VIEW h.mb AS SELECT id FROM h.b\nWITH NO DATA;\nCREATE VIEW h.vb AS SELECT b.id,a.n FROM h.b b JOIN h.a a ON a.id=b.aid;";
let ts = p0("nautilus-rust-v2", "sql/timescale/t.sql", "CREATE TABLE public.b1(s TEXT NOT NULL);\nCREATE MATERIALIZED VIEW IF NOT EXISTS public.c1\nWITH (timescaledb.continuous) AS\nSELECT s FROM public.b1;")?;
assert!(hn(&ts.nodes, "ts5443:public.c1", DM)); assert!(he(&ts.edges, DOV, "ts5443:public.b1"));
let ext = ps(&[("sql/t.sql", ddl)], &[])?;
let (pa, pb, pg_k, pd, pv) = ("pg5442:h.a", "pg5442:h.b", "pg5442:h.g", "pg5442:h.d", "pg5442:h.vb");
assert!(hn(&ext.nodes, pa, DT)); assert!(hn(&ext.nodes, pv, DV)); assert!(hc(&ext.columns, "n", false));
assert!(hasc(&ext.columns, |c| c.column_name == "x" && !c.is_active));
assert!(he(&ext.edges, FK, pa)); assert!(ext.edges.iter().any(|e| e.edge_kind == DOV && e.from_node_key == pv));
assert!(ps(&[("sql/bad.sql", "CREATE TABL ???;")], &[]).is_err()); assert!(psc(hf, &[("sql/a.sql", ddl)], " ", &[]).is_err());
let mut rsql = Vec::new();
for e in fs::read_dir(mf.join("../../sql"))? {
let p = e?.path();
if p.extension().and_then(|s| s.to_str()) == Some("sql") { rsql.push((format!("sql/{}", p.file_name().and_then(|s| s.to_str()).unwrap_or("x.sql")), rd(&p)?)); }
}
assert!(rsql.len() >= 8);
let full = parse_sql_schema_with_sqlparser(hf, &rsql, sh, &[])?;
let ac_k = "pg5442:harness.architecture_columns";
assert!(full.nodes.iter().any(|n| n.node_key == ac_k));
assert!(hasc(&full.columns, |c| c.table_node_key == "pg5442:harness.lessons_learned" && c.column_name == "lesson_id" && c.data_type.to_ascii_uppercase().contains("64")));
assert!(hasc(&full.columns, |c| c.table_node_key == ac_k && c.column_name == "ordinal_position"));
let base = ps(&[("sql/1.sql", "CREATE TABLE h.r(id BIGINT PRIMARY KEY,t VARCHAR(16));")], &[])?;
let alt = ps(&[("sql/2.sql", "ALTER TABLE h.r ALTER COLUMN t TYPE VARCHAR(64),ADD COLUMN e TEXT NOT NULL;")], &base.columns)?;
assert_eq!(alt.columns.len(), 3);
assert!(hasc(&alt.columns, |c| c.column_name == "id" && c.ordinal_position == 1));
assert!(hasc(&alt.columns, |c| c.column_name == "t" && c.data_type.to_ascii_uppercase().contains("64")));
assert!(hasc(&alt.columns, |c| c.column_name == "e" && !c.is_nullable && c.ordinal_position == 3));
assert!(eh(ps(&[("sql/b.sql", "ALTER TABLE h.no ADD COLUMN x INT;")], &[]), "[CIA_SQL_ALTER_UNKNOWN_TABLE]"));
assert!(eh(ps(&[("sql/c.sql", "ALTER TABLE h.r ALTER COLUMN g SET NOT NULL;")], &base.columns), "[CIA_SQL_ALTER_UNKNOWN_COLUMN]"));
let dep = parse_pg_depend_rows(hf, sh, "h.va|h.ta\nh.s|h.s\n")?;
assert_eq!(dep.len(), 1); assert_eq!(dep[0].edge_kind, DOV);
assert!(eh(parse_pg_depend_rows(hf, sh, "bad\n"), "[CIA_PG_DEPEND_MALFORMED_ROW]"));
let bc = |c: &[Col]| build_architecture_columns_upsert_statements(hf, c);
assert!(bc(&full.columns)?.contains("INSERT INTO harness.architecture_columns"));
assert!(eh(bc(&[]), "[CIA_COL_SQL_EMPTY_SNAPSHOT]"));
assert!(eh(bc(&[base.columns[0].clone(), base.columns[0].clone()]), "[CIA_COL_SQL_DUPLICATE]"));
let mut bad_c = base.columns[0].clone(); bad_c.project_id = "other".into(); assert!(bc(&[bad_c]).is_err());
let rsrc = "use crate::pg_store::S;fn f(){let _=\"FROM h.a\";let _=format!(\"SELECT id FROM h.a WHERE id={}\",1);let _=\"INSERT INTO h.b VALUES(1,2)\";let _=\"DELETE FROM h.g WHERE id=1\";let _=\"DELETE FROM ONLY h.d\";}";
let kr = BTreeMap::from([("pg_store".into(), "rust:crates/a/src/pg_store.rs".into())]);
let kt = BTreeMap::from([("h.a".into(), pa.into()), ("h.b".into(), pb.into()), ("h.g".into(), pg_k.into()), ("h.d".into(), pd.into())]);
let se = extract_rust_sql_and_icd_edges(hf, "crates/a/src/d.rs", rsrc, sh, &kr, &kt)?;
assert!(se.iter().any(|e| e.edge_kind == Cls)); assert!(he(&se, RDb, pa)); assert!(!he(&se, WDb, pa));
assert!(he(&se, WDb, pb)); assert!(he(&se, WDb, pg_k) && !he(&se, RDb, pg_k)); assert!(he(&se, WDb, pd) && !he(&se, RDb, pd));
let (tmp, dm, sch, unres) = (tmpd("c")?, "crates/d/src", "sql/s.sql", "[CIA_CHECKLIST_UNRESOLVED]");
let (cd, rdr, vrdr) = (tmp.join(dm), "rust:crates/d/src/r.rs", "rust:crates/d/src/v.rs");
let r_p = cd.join("r.rs");
fs::create_dir_all(tmp.join("sql"))?; fs::create_dir_all(&cd)?; wr(&tmp.join(sch), ddl)?; wr(&r_p, rsrc)?;
assert!(eh(run_cia_impact_check(&tmp, hf, Some(wt_a), &[sch.into()], &["sql/**".into()], &BTreeSet::new()), "[CIA_GIT_METADATA_MISSING]"));
assert!(gi(&tmp, Some("feat/t"))?);
let br = tmpd("b")?; fs::create_dir_all(&br)?;
assert!(eh(collect_ext(&br, "crates", "rs"), "[CIA_SCAN_ROOT_MISSING]"));
wr(&br.join("sql"), "x")?; assert!(eh(collect_ext(&br, "sql", "sql"), "[CIA_SCAN_ROOT_NOT_DIR]")); rm(&br);
let gb = |wt: &str, e: &Ev| evaluate_stage1_cia_gate_b(&tmp, wt, e);
let ga = |wt: &str, t: &[String], a: &[String]| evaluate_preflight_cia_gate_a(&tmp, hf, wt, t, a);
assert!(oh(gb(wt_a, &ev0), "[CIA_CHECKLIST_MISSING]")); assert!(oh(ga(wt_a, &[sch.into()], &[]), "[CIA_ALLOWED_PATHS_EMPTY]"));
assert!(oh(ga(wt_a, &[sch.into()], &["sql/**".into()]), "[CIA_SCOPE_INCOMPLETE]")); assert!(oh(gb(wt_a, &ev0), unres));
let chk = tmp.join("docs/reports/cia_checklist_wt79a.json");
let mut rep: CiaReport = serde_json::from_str(&rd(&chk)?)?;
rep.report_hash = "deadbeef".into(); wr(&chk, &serde_json::to_string(&rep)?)?;
assert!(oh(gb(wt_a, &ev0), "[CIA_CHECKLIST_TAMPERED]"));
for i in &mut rep.items { i.status = CiaStatus::Verified; }
rep.unresolved_blocking.clear();
rep.report_hash = compute_cia_report_hash(&rep.project_id, rep.wt_id.as_deref(), &rep.touched_paths, &rep.items).map_err(|e| anyhow!("{e}"))?;
wr(&chk, &serde_json::to_string(&rep)?)?;
assert!(gb(wt_a, &ev0)?.as_deref().is_some_and(|m| m.contains(unres) && m.contains("UNVERIFIED_CLAIM")));
let ev_b = mke(true, true, BTreeSet::new()); assert!(oh(gb(wt_a, &ev_b), unres));
let (ev_p, ev_f) = (mke(true, false, bs(&[rdr])), mke(true, true, bs(&[rdr])));
assert!(oh(gb(wt_a, &ev_p), unres)); assert!(gb(wt_a, &ev_f)?.is_none());
let vt = tmp.join(".tv"); fs::create_dir_all(&vt)?; wr(&vt.join(".vault.key"), "0123456789abcdef0123456789abcdef")?;
let wp = || write_signed_cia_machine_proof(&tmp, wt_a, &ev_f, &vt);
let lm = || load_verified_cia_machine_evidence(&tmp, wt_a, &vt);
let (pf, ld, hm) = (wp()?, lm()?, "[CIA_PROOF_HMAC_INVALID]");
assert!(ld.workspace_tests_passed && ld.dbtest_passed && ld.verified_targets.contains(rdr));
wr(&pf, &rd(&pf)?.replace(rdr, "rust:crates/d/src/o.rs"))?; assert!(eh(lm(), hm));
let pf = wp()?; wr(&r_p, &format!("{rsrc}\n//m\n"))?; let st = lm()?;
assert!(!st.workspace_tests_passed && !st.dbtest_passed && st.verified_targets.is_empty());
let sig = serde_json::from_str::<CiaMachineProofReceipt>(&rd(&pf)?)?.harness_hmac_sha256;
wr(&pf, &rd(&pf)?.replace(&sig, &"0".repeat(64)))?;
assert!(eh(lm(), hm)); assert!(oh(gb(wt_a, &ev0), unres)); assert!(gb(wt_a, &ev_b)?.is_none());
wr(&r_p, rsrc)?; wr(&cd.join("v.rs"), "fn v(){let _=\"SELECT id FROM h.vb\";}\n")?;
run_git(&tmp, &["add", dm])?; run_git(&tmp, &["commit", "-m", "vr"])?;
let (zd, dddl) = ("sql/z.sql", format!("{0} VIEW h.vb;{0} TABLE h.a;", "DROP"));
wr(&tmp.join(zd), &dddl)?; let de = ps(&[(sch, ddl), (zd, &dddl)], &[])?;
assert!(ndrp(&de.nodes, pa, DT, zd)); assert!(ndrp(&de.nodes, pv, DV, zd)); assert!(nst(&de.nodes, pb, DT, Act));
assert!(!hasc(&de.columns, |c| c.table_node_key == pa && c.is_active));
assert!(hasc(&de.columns, |c| c.table_node_key == pb && c.is_active));
assert!(ga("WT-79D", &[zd.into()], &["sql/**".into()])?.as_deref().is_some_and(|m| m.contains("[CIA_SCOPE_INCOMPLETE]") && m.contains("r.rs") && m.contains("v.rs")));
assert!(oh(gb("WT-79D", &ev_b), unres)); assert!(gb("WT-79D", &mke(true, true, bs(&[rdr, vrdr, pb])))?.is_none());
let (ccfg, vd) = (cfg_of(&tmp), || verify_fresh_dbtest_canary_receipt(&tmp, wt_a));
let ca = |v: &[&str]| v.iter().map(|s| (*s).into()).collect::<Vec<_>>();
assert!(!vd()?);
assert!(eh(try_handle_cia_cli(&ccfg, &ca(&["--impact-check", "--wt-id", wt_a, "--paths", sch, "--verify", "--verify-targets", rdr])), "[CIA_VERIFY_DBTEST_REQUIRED]"));
run_git(&tmp, &["add", zd])?; run_git(&tmp, &["commit", "-m", "d"])?;
let (hd, tr) = (git_trim(&tmp, &["rev-parse", "HEAD"])?, git_trim(&tmp, &["rev-parse", "HEAD^{tree}"])?);
let dbp = tmp.join("docs/reports/dbtest_canary_receipt_wt79a.json");
let mk_db = |v: &str, l: bool, z: bool, t: &str| serde_json::json!({"receipt_type":"DBTEST_CANARY_RECEIPT","wt_id":wt_a,"verdict":v,"canary_leaked":l,"zero_live_db_mutation":z,"head_sha":hd,"tree_digest":t,"proof":{"tree_digest":t}}).to_string();
let (ok_vd, di) = ("PASS_LIVE_POSTGRES_SCHEMA_ONLY_CHECK", "[CIA_VERIFY_DBTEST_INVALID]");
wr(&dbp, &mk_db(ok_vd, false, true, &tr))?; assert!(vd()?);
wr(&dbp, &mk_db("SCHEMA_ONLY_CHECK", false, true, &tr))?; assert!(eh(vd(), di));
wr(&dbp, &mk_db(ok_vd, true, true, &tr))?; assert!(vd().is_err());
wr(&dbp, &mk_db(ok_vd, false, true, "deadbeef"))?; assert!(vd().is_err());
wr(&dbp, &mk_db(ok_vd, false, true, &tr))?; wr(&tmp.join(zd), "\n")?; assert!(eh(vd(), di));
assert!(gb("../evil", &ev0).is_err()); assert!(gb("WT-", &ev0).is_err());
fs::create_dir_all(tmp.join("docs/reports/cia_checklist_wt99.json"))?;
assert!(eh(gb("WT-99", &ev0), "[CIA_CHECKLIST_NON_FILE]"));
let wf = rd(&mf.join("../../.github/workflows/harness_flow_mutation_offload.yml"))?;
let (mut m, mut tm) = (false, None::<u32>);
for l in wf.lines() {
if l.starts_with("  mutate-shard:") { m = true; continue; }
if m && l.starts_with("  ") && !l.starts_with("    ") { break; }
if m && let Some(v) = l.trim().strip_prefix("timeout-minutes:") { tm = v.trim().parse().ok(); break; }
}
assert!(tm.is_some_and(|t| t > 0 && t <= 20)); rm(&tmp); Ok(())
}

#[test]
fn test_wt79a_cia_gate_private_helpers_boundaries() -> Result<()> {
let (hf, de, dt, ppd) = ("harness-flow", detect_eng, dollar_tag, parse_pg_depend_rows);
let p1 = |p: &str, s: &str| p0(hf, p, s);
let e1 = |s: &str, k: &str| eh(p1("sql/e.sql", s), k);
assert_eq!(de("sql/timescale_ticks/a.sql", "CREATE TABLE t(id INT);"), TsE);
assert_eq!(de("sql/p.sql", "SELECT create_hypertable('t','ts');"), TsE);
assert_eq!(de("sql/p.sql", "-- timescaledb"), TsE); assert_eq!(de("sql/p.sql", "CREATE TABLE t(id INT);"), PgE);
assert_eq!(dt("DO $$ BEGIN"), Some(("$$".into(), true)));
assert_eq!(dt("DO $t$ x $t$;"), Some(("$t$".into(), false))); assert_eq!(dt("DO $t$ BEGIN"), Some(("$t$".into(), true)));
assert_eq!(sq("a'b"), "'a''b'"); assert!(ensure_file(Path::new("no_wt79a.sql"), "T1", "T2").is_err());
assert!(wt_slug("WT-").is_err()); assert!(wt_slug("WT-79_A").is_err());
assert_eq!(wt_slug(&format!("WT-{}", "A".repeat(24)))?, format!("wt{}", "a".repeat(24)));
assert!(wt_slug(&format!("WT-{}", "A".repeat(25))).is_err());
let tmp = tmpd("p")?;
fs::create_dir_all(tmp.join("crates/d/src"))?; fs::create_dir_all(tmp.join("crates/d/tests"))?; fs::create_dir_all(tmp.join("sql"))?;
wr(&tmp.join("crates/d/src/a.rs"), "pub fn a(){}\n")?; wr(&tmp.join("crates/d/src/n.txt"), "x\n")?; wr(&tmp.join("crates/d/tests/t.rs"), "fn t(){}\n")?;
assert!(ensure_file(&tmp.join("crates/d/src"), "T1", "T2").is_err());
let rs = collect_ext(&tmp, "crates", "rs")?; assert_eq!(rs.len(), 1); assert!(rs[0].to_string_lossy().ends_with("a.rs"));
assert!(ppd(hf, "a", "|p.t").is_err() && ppd(hf, "a", "p.v|").is_err() && ppd(hf, "a", "p.v|a|b").is_err());
assert_eq!(ppd(hf, "a", "p.v|p.v\np.v|p.t")?.len(), 1);
let pg = PgConnectionConfig::from_env();
assert!(load_existing_architecture_columns_from_pg(&pg, "BAD/ID").is_err() && query_live_pg_depend_edges(&pg, "BAD/ID", "a").is_err());
let col = |tb: &str, n: &str, t: &str, nu: bool, o: u32| Col { project_id: hf.into(), table_node_key: tb.into(), column_name: n.into(), data_type: t.into(), is_nullable: nu, ordinal_position: o, source_path: "sql/0.sql".into(), last_commit_sha: "a".into(), is_active: true };
let bc = vec![col("pg5442:h.t", "id", "INT", false, 1), col("pg5442:h.t", "k", "TEXT", true, 2)];
let ps = |p: &str, s: &str| psc(hf, &[(p, s)], "a", &bc);
let kr = ps("sql/1.sql", "CREATE TABLE IF NOT EXISTS h.t(id TEXT,x BIGINT);ALTER TABLE h.t ADD COLUMN IF NOT EXISTS id TEXT NOT NULL;ALTER TABLE h.t DROP COLUMN IF EXISTS z;")?;
assert!(hasc(&kr.columns, |c| c.column_name == "k") && hasc(&kr.columns, |c| c.column_name == "id" && c.data_type == "INT"));
let ov = ps("sql/1.sql", "CREATE TABLE h.t(id BIGINT);ALTER TABLE h.t ADD COLUMN id TEXT NOT NULL;")?;
assert!(!hasc(&ov.columns, |c| c.column_name == "k") && hasc(&ov.columns, |c| c.column_name == "id" && c.data_type == "TEXT" && !c.is_nullable));
assert!(ps("sql/2.sql", "ALTER TABLE h.t DROP COLUMN z;").is_err());
let pk = p1("sql/pk.sql", "CREATE TABLE h.p(id INT,tn TEXT,nt TEXT,PRIMARY KEY(id,tn),UNIQUE(nt),CONSTRAINT ck CHECK(id>0));ALTER TABLE h.p ADD COLUMN eid INT PRIMARY KEY;ALTER TABLE h.p ALTER COLUMN nt SET DEFAULT 'x';")?;
assert!(hc(&pk.columns, "id", false)); assert!(hc(&pk.columns, "tn", false)); assert!(hc(&pk.columns, "nt", true)); assert!(hc(&pk.columns, "eid", false));
let apk = p1("sql/apk.sql", "CREATE TABLE h.q(id INT,code TEXT);ALTER TABLE h.q ADD CONSTRAINT qp PRIMARY KEY(id);")?;
assert!(hc(&apk.columns, "id", false));
assert!(e1("CREATE TABLE h.e1(id INT,PRIMARY KEY(g));", "[CIA_SQL_UNKNOWN_PK_COLUMN]"));
assert!(e1("CREATE TABLE h.e2(id INT,UNIQUE(g));", "[CIA_SQL_UNKNOWN_UNIQUE_COLUMN]"));
let e3 = NodeCtx { proj: hf, rel: "sql/e3.sql", hash: "0", sha: "a", eng: PgE, pfx: "pg5442" };
assert!(eh(SqlAcc::default().apply_constraint(&e3, "pg5442:h.e3", &TC::Index { display_as_key: false, name: None, index_type: None, columns: vec![] }), "[CIA_SQL_UNSUPPORTED_CONSTRAINT]"));
assert!(e1("CREATE TABLE h.e4(id INT);ALTER TABLE h.e4 RENAME COLUMN id TO i2;", "[CIA_SQL_UNSUPPORTED_ALTER_OP]"));
assert!(e1("ALTER TABLE h.g ADD CONSTRAINT gp PRIMARY KEY(id);", "[CIA_SQL_ALTER_UNKNOWN_TABLE]"));
assert!(e1("CREATE TABLE h.e6(id INT);ALTER TABLE h.e6 ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY;", "[CIA_SQL_UNSUPPORTED_ALTER_COLUMN]"));
let (m1, m2) = ("pg5442:h.mv1", "pg5442:h.mv2");
let mvd = psc(hf, &[("sql/mv.sql", "DROP MATERIALIZED VIEW IF EXISTS h.mv1 CASCADE;\nDROP MATERIALIZED VIEW IF EXISTS h.mv2;\nCREATE MATERIALIZED VIEW h.mv2 AS SELECT 1;")], "a", &[col(m1, "id", "INT", false, 1)])?;
assert!(nst(&mvd.nodes, m1, DM, Drp)); assert!(hasc(&mvd.columns, |c| c.table_node_key == m1 && !c.is_active)); assert!(nst(&mvd.nodes, m2, DM, Act));
assert!(e1("ALTER MATERIALIZED VIEW h.mv1 SET (fillfactor=80);", "[CIA_SQLPARSER_INVALID_DDL]"));
assert!(e1("DROP SCHEMA h CASCADE;", "[CIA_SQL_UNSUPPORTED_DROP]")); assert!(p1("sql/e9.sql", "ALTER VIEW h.v1 AS SELECT 1;").is_err());
wr(&tmp.join("crates/d/src/b.rs"), "use crate::a;\npub fn b(){}\n")?; assert!(gi(&tmp, None)?);
let (cfg, ic, ap, wi, vr, vt_f) = (cfg_of(&tmp), "--impact-check", "crates/d/src/a.rs", "--wt-id", "--verify", "--verify-targets");
let cli = |v: &[&str]| try_handle_cia_cli(&cfg, &v.iter().map(|s| (*s).into()).collect::<Vec<_>>());
assert!(!cli(&["--x"])?); assert!(cli(&[ic, "--paths", ap])?); assert!(cli(&[ic, "--paths", " , "]).is_err());
assert!(cli(&[ic, wi, "WT-79A", "--paths", ap, vr, vt_f, " , "]).is_err());
wr(&tmp.join("Cargo.toml"), "[bad\n")?;
assert!(eh(cli(&[ic, wi, "WT-79A", "--paths", ap, vr, vt_f, "rust:crates/d/src/b.rs"]), "[CIA_VERIFY_TEST_FAILED]"));
rm(&tmp); Ok(())
}
}
