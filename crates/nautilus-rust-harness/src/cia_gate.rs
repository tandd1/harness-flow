//! @module: NAUTILUS_RUST_NODE
//! @pillar: P1_GOVERNANCE_AND_ARCHITECTURE_SSOT
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: CIA Gate: sqlparser DDL, syn Rust AST, pg_depend, --impact-check, Gates A & B
//! @q2_coupling: Upstream(lifecycle, git_worktree, architecture_db_sync) -> Downstream(cia_engine, sqlparser, syn, pg_store)
//! @q3_bounds: Fail-closed on invalid DDL/Graphify/hashes, out-of-scope BREAKING (Gate A), unverified BREAKING (Gate B)
//! @q4_test: crates/nautilus-rust-harness/src/cia_gate.rs::test_wt79a_cia_gate_sqlparser_syn_gates_and_rc3_yaml

use crate::{
    architecture_db_sync::{PathProbeKind as PK, probe_path_kind, read_head_commit_info},
    config::{HarnessRuntimeConfig, PgConnectionConfig, get_arg_value, resolve_vault_root_dir},
    pg_store::PgExecutor,
    vault_crypto::{
        compute_sha256_hex, sign_c3_attestation_payload, verify_c3_attestation_payload,
    },
};
use anyhow::{Context, Result, anyhow, bail};
use harness_core_pure::{
    architecture_ssot::{
        ArchitectureEdge as AE, ArchitectureNode as AN, EdgeKind as EK, NodeKind as NK,
        NodeStatus as NS, StorageEngine as SE, compute_ssot_fnv1a64_hex, validate_project_id,
        validate_safe_rel_path,
    },
    cia_engine::{
        ArchitectureColumn as AC, CiaBoundary as CB, CiaReport, CiaSeverity as CSv,
        CiaStatus as CSt, compute_cia_report, compute_cia_report_hash,
        parse_graphify_rust_call_edges, render_vcrm_table,
    },
};
use serde::{Deserialize, Serialize};
use sqlparser::{
    ast::{
        AlterColumnOperation as ACO, AlterTableOperation as ATO, ColumnOption as CO,
        ColumnOptionDef as COD, CreateTable as CT, ObjectName as ON, ObjectType as OT, Query,
        SetExpr, Statement as S, TableConstraint as TC, TableFactor as TF,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use syn::visit::Visit;

/// Parsed SQL DDL extract.
#[derive(Debug, Clone, Default)]
pub struct SqlAstSchemaExtract {
    /// Table/view/matview nodes.
    pub nodes: Vec<AN>,
    /// Extracted columns.
    pub columns: Vec<AC>,
    /// FK/view edges.
    pub edges: Vec<AE>,
}

struct NodeCtx<'a> {
    p: &'a str,
    r: &'a str,
    h: &'a str,
    s: &'a str,
    e: SE,
    x: &'static str,
}

impl<'a> NodeCtx<'a> {
    fn key(&self, n: &ON) -> String {
        format!("{}:{}", self.x, norm_name(n))
    }
    fn node(&self, k: &str, kd: NK, pil: Option<&str>) -> AN {
        AN {
            project_id: self.p.into(),
            node_key: k.into(),
            node_kind: kd,
            storage_engine: self.e,
            pillar: pil.map(str::to_string),
            source_path: self.r.into(),
            status: NS::Active,
            introduced_wt: None,
            retired_wt: None,
            superseded_by_key: None,
            archive_reason: None,
            source_hash: self.h.into(),
            last_commit_sha: self.s.into(),
            metadata: BTreeMap::new(),
        }
    }
    fn edge(&self, f: &str, t: &str, k: EK) -> AE {
        mk_edge(self.p, f, t, k, self.r, self.s)
    }
    fn col(&self, t: &str, n: &str, dt: String, nu: bool, o: u32) -> Result<AC> {
        let c = AC {
            project_id: self.p.into(),
            table_node_key: t.into(),
            column_name: n.into(),
            data_type: dt,
            is_nullable: nu,
            ordinal_position: o,
            source_path: self.r.into(),
            last_commit_sha: self.s.into(),
            is_active: true,
        };
        c.validate().map_err(|e| anyhow!("{e}"))?;
        Ok(c)
    }
}

fn mk_edge(p: &str, f: &str, t: &str, k: EK, ev: &str, s: &str) -> AE {
    AE {
        project_id: p.into(),
        from_node_key: f.into(),
        to_node_key: t.into(),
        edge_kind: k,
        evidence_path: ev.into(),
        last_commit_sha: s.into(),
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
fn sq(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}
fn is_db_b(b: CB) -> bool {
    matches!(b, CB::DbColumn | CB::DbView | CB::DbQuery)
}
fn rel_of(r: &Path, p: &Path, tg: &str) -> Result<String> {
    let s = p.strip_prefix(r).map_err(|_| anyhow!("[{tg}]"))?;
    Ok(s.to_string_lossy().replace('\\', "/"))
}
fn opt_file(p: &Path, st: &str, nf: &str) -> Result<bool> {
    match probe_path_kind(p, st)? {
        PK::File => Ok(true),
        PK::Missing => Ok(false),
        PK::Dir | PK::Other => bail!("[{nf}]"),
    }
}
fn ensure_file(p: &Path, st: &str, bad: &str) -> Result<()> {
    if probe_path_kind(p, st)? != PK::File {
        bail!("[{bad}]");
    }
    Ok(())
}
fn ensure_git(r: &Path) -> Result<()> {
    let k = probe_path_kind(&r.join(".git"), "CIA_GIT_STAT_FAILED")?;
    if !matches!(k, PK::Dir | PK::File) {
        bail!("[CIA_GIT_METADATA_MISSING]");
    }
    Ok(())
}
fn detect_eng(rel: &str, sql: &str) -> SE {
    let (p, s) = (rel.to_ascii_lowercase(), sql.to_ascii_lowercase());
    if p.contains("timescale") || s.contains("create_hypertable") || s.contains("timescaledb") {
        SE::Timescale5443
    } else {
        SE::Postgres5442
    }
}
fn norm_name(n: &ON) -> String {
    let ps: Vec<_> =
        n.0.iter()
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

fn strip_do(raw: &str) -> Vec<(bool, String)> {
    let (mut ch, mut out, mut mv, mut tag) =
        (Vec::new(), String::new(), String::new(), String::new());
    let (mut d, mut s, mut m) = (false, false, false);
    let push = |v: &mut Vec<(bool, String)>, k: bool, b: &mut String| {
        if !b.trim().is_empty() {
            v.push((k, std::mem::take(b)));
        }
    };
    for l in raw.split_inclusive('\n') {
        let t = l.trim();
        if t.starts_with('\\') && !d {
            continue;
        }
        if m {
            mv.push_str(l);
            if t.ends_with(';') {
                push(&mut ch, true, &mut mv);
                m = false;
            }
            continue;
        }
        if d {
            if !tag.is_empty() && t.contains(&tag) {
                (d, tag) = (false, String::new());
            }
            continue;
        }
        if s {
            if let Some((dt, op)) = dollar_tag(t) {
                (s, tag, d) = (false, dt, op);
            } else if t.ends_with(';') {
                s = false;
            }
            continue;
        }
        let u = t.to_ascii_uppercase();
        let w: Vec<_> = u.split_whitespace().take(3).collect();
        if w == ["DROP", "MATERIALIZED", "VIEW"]
            && let Some(pos) = u.find("VIEW")
        {
            let tl = t[pos + 4..].trim_start();
            push(&mut ch, false, &mut out);
            if let Some((h, r)) = tl.split_once(';') {
                ch.push((true, format!("DROP VIEW {h};")));
                out.push_str(r);
                out.push('\n');
            } else {
                (mv, m) = (format!("DROP VIEW {tl}\n"), true);
            }
            continue;
        }
        let sk = SKIP_DDL.iter().any(|p| u.starts_with(p))
            || (u.starts_with("ALTER TABLE ")
                && (u.contains("ADD GENERATED ") || u.contains(" SET (")));
        if u.starts_with("DO ") || sk {
            if let Some((dt, op)) = dollar_tag(t) {
                (tag, d) = (dt, op);
            } else if sk && !t.ends_with(';') {
                s = true;
            }
        } else if u.starts_with("WITH NO DATA;") || u.starts_with("WITH DATA;") {
            out.push_str(";\n");
        } else if u.starts_with("WITH (TIMESCALEDB.CONTINUOUS) AS") {
            out.push_str("AS\n");
        } else if u.starts_with("CREATE MATERIALIZED VIEW IF NOT EXISTS ") && t.len() >= 39 {
            out.push_str(&format!("CREATE MATERIALIZED VIEW {}\n", &t[39..]));
        } else {
            out.push_str(l);
        }
    }
    if m {
        push(&mut ch, true, &mut mv);
    }
    push(&mut ch, false, &mut out);
    ch
}

fn tf(f: &TF, o: &mut BTreeSet<String>) {
    if let TF::Table { name, .. } = f {
        o.insert(norm_name(name));
    } else if let TF::Derived { subquery, .. } = f {
        tq(subquery, o);
    } else if let TF::NestedJoin {
        table_with_joins: j,
        ..
    } = f
    {
        tf(&j.relation, o);
        j.joins.iter().for_each(|x| tf(&x.relation, o));
    }
}
fn ts(e: &SetExpr, o: &mut BTreeSet<String>) {
    if let SetExpr::Select(s) = e {
        for j in &s.from {
            tf(&j.relation, o);
            j.joins.iter().for_each(|x| tf(&x.relation, o));
        }
    } else if let SetExpr::Query(q) = e {
        tq(q, o);
    } else if let SetExpr::SetOperation { left, right, .. } = e {
        ts(left, o);
        ts(right, o);
    }
}
fn tq(q: &Query, o: &mut BTreeSet<String>) {
    if let Some(w) = &q.with {
        w.cte_tables.iter().for_each(|c| tq(&c.query, o));
    }
    ts(&q.body, o);
}

const P3: Option<&str> = Some("P3_PERSISTENCE_AND_STATE_STORAGE");

#[derive(Default)]
struct SqlAcc {
    nodes: BTreeMap<String, AN>,
    cols: BTreeMap<(String, String), AC>,
    ords: BTreeMap<String, u32>,
    edges: BTreeSet<AE>,
}

fn touch_col(c: &mut AC, ctx: &NodeCtx<'_>, act: Option<bool>) {
    if let Some(a) = act {
        c.is_active = a;
    }
    (c.source_path, c.last_commit_sha) = (ctx.r.into(), ctx.s.into());
}

impl SqlAcc {
    fn ord(&mut self, k: &str) -> u32 {
        let o = self.ords.entry(k.into()).or_insert(0);
        *o = o.saturating_add(1);
        *o
    }
    fn put_meta(&mut self, k: &str, m: String) {
        if let Some(n) = self.nodes.get_mut(k) {
            n.metadata.insert(m, "1".into());
        }
    }
    fn col_opts(&mut self, c: &NodeCtx<'_>, k: &str, cn: &str, os: &[COD]) -> Result<bool> {
        let mut nu = true;
        for o in os {
            if matches!(
                o.option,
                CO::NotNull
                    | CO::Unique {
                        is_primary: true,
                        ..
                    }
            ) {
                nu = false;
            } else if matches!(o.option, CO::Unique { .. }) {
                self.put_meta(k, format!("unique:{cn}"));
            } else if matches!(o.option, CO::Check(_)) {
                self.put_meta(k, format!("check:{cn}"));
            } else if let CO::ForeignKey { foreign_table, .. } = &o.option {
                self.edges
                    .insert(c.edge(k, &c.key(foreign_table), EK::ForeignKey));
            } else if !matches!(o.option, CO::Null | CO::Default(_) | CO::Generated { .. }) {
                bail!("[CIA_SQL_UNSUPPORTED_COLUMN_OPTION]");
            }
        }
        Ok(nu)
    }
    fn create_tbl(&mut self, ctx: &NodeCtx<'_>, ct: CT) -> Result<()> {
        let k = ctx.key(&ct.name);
        let ex = ct.if_not_exists && self.cols.iter().any(|((t, _), c)| t == &k && c.is_active);
        let n = self
            .nodes
            .entry(k.clone())
            .or_insert_with(|| ctx.node(&k, NK::DbTable, P3));
        (n.status, n.retired_wt, n.archive_reason) = (NS::Active, None, None);
        if !ex {
            self.cols.retain(|(t, _), _| t != &k);
            self.ords.insert(k.clone(), 0);
        }
        for c in &ct.columns {
            let cn = lo(&c.name.value);
            let nu = self.col_opts(ctx, &k, &cn, &c.options)?;
            let key = (k.clone(), cn.clone());
            if !(ex && self.cols.contains_key(&key)) {
                let o = self.ord(&k);
                self.cols
                    .insert(key, ctx.col(&k, &cn, c.data_type.to_string(), nu, o)?);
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
                .insert(ctx.edge(k, &ctx.key(foreign_table), EK::ForeignKey));
        } else if let TC::PrimaryKey { columns, .. } = c {
            for id in columns {
                let Some(col) = self.cols.get_mut(&(k.into(), lo(&id.value))) else {
                    bail!("[CIA_SQL_UNKNOWN_PK_COLUMN]");
                };
                col.is_nullable = false;
            }
        } else if let TC::Unique { columns, .. } = c {
            for id in columns {
                let cn = lo(&id.value);
                if !self.cols.contains_key(&(k.into(), cn.clone())) {
                    bail!("[CIA_SQL_UNKNOWN_UNIQUE_COLUMN]");
                }
                self.put_meta(k, format!("unique:{cn}"));
            }
        } else if matches!(c, TC::Check { .. }) {
            self.put_meta(k, "check:table".into());
        } else {
            bail!("[CIA_SQL_UNSUPPORTED_CONSTRAINT]");
        }
        Ok(())
    }
    fn alter_op(&mut self, ctx: &NodeCtx<'_>, k: &str, kn: bool, op: ATO) -> Result<()> {
        if let ATO::AddColumn {
            column_def: d,
            if_not_exists: ine,
            ..
        } = op
        {
            if !kn {
                bail!("[CIA_SQL_ALTER_UNKNOWN_TABLE]");
            }
            let cn = lo(&d.name.value);
            let nu = self.col_opts(ctx, k, &cn, &d.options)?;
            let key = (k.into(), cn.clone());
            if let Some(c) = self.cols.get_mut(&key) {
                if !ine {
                    (c.data_type, c.is_nullable) = (d.data_type.to_string(), nu);
                }
                touch_col(c, ctx, Some(true));
            } else {
                let o = self.ord(k);
                self.cols
                    .insert(key, ctx.col(k, &cn, d.data_type.to_string(), nu, o)?);
            }
            return Ok(());
        }
        if let ATO::DropColumn {
            column_name,
            if_exists,
            ..
        } = op
        {
            if let Some(c) = self.cols.get_mut(&(k.into(), lo(&column_name.value))) {
                touch_col(c, ctx, Some(false));
            } else if !if_exists {
                bail!("[CIA_SQL_ALTER_UNKNOWN_COLUMN]");
            }
            return Ok(());
        }
        if let ATO::AlterColumn {
            column_name, op, ..
        } = op
        {
            let Some(c) = self.cols.get_mut(&(k.into(), lo(&column_name.value))) else {
                bail!("[CIA_SQL_ALTER_UNKNOWN_COLUMN]");
            };
            if matches!(op, ACO::SetNotNull) {
                c.is_nullable = false;
            } else if matches!(op, ACO::DropNotNull) {
                c.is_nullable = true;
            } else if let ACO::SetDataType { data_type, .. } = op {
                c.data_type = data_type.to_string();
            } else if !matches!(op, ACO::SetDefault { .. } | ACO::DropDefault) {
                bail!("[CIA_SQL_UNSUPPORTED_ALTER_COLUMN]");
            }
            touch_col(c, ctx, None);
            return Ok(());
        }
        if let ATO::AddConstraint(tc) = op {
            if !kn {
                bail!("[CIA_SQL_ALTER_UNKNOWN_TABLE]");
            }
            return self.apply_constraint(ctx, k, &tc);
        }
        bail!("[CIA_SQL_UNSUPPORTED_ALTER_OP]")
    }
    fn drop_objs(&mut self, ctx: &NodeCtx<'_>, dk: NK, names: &[ON]) {
        for k in names.iter().map(|n| ctx.key(n)) {
            let n = self
                .nodes
                .entry(k.clone())
                .or_insert_with(|| ctx.node(&k, dk, P3));
            (n.status, n.retired_wt, n.archive_reason) = (
                NS::Dropped,
                Some("DDL_DROP".into()),
                Some(format!("Drop {}", ctx.r)),
            );
            (n.source_path, n.source_hash, n.last_commit_sha) =
                (ctx.r.into(), ctx.h.into(), ctx.s.into());
            for ((t, _), c) in &mut self.cols {
                if t == &k {
                    touch_col(c, ctx, Some(false));
                }
            }
        }
    }
    fn apply_stmt(&mut self, ctx: &NodeCtx<'_>, is_mv: bool, st: S) -> Result<()> {
        if is_mv {
            let S::Drop {
                object_type: OT::View,
                names,
                ..
            } = st
            else {
                bail!("[CIA_SQL_UNSUPPORTED_DROP]");
            };
            self.drop_objs(ctx, NK::DbMatview, &names);
            return Ok(());
        }
        if let S::CreateTable(ct) = st {
            return self.create_tbl(ctx, ct);
        }
        if let S::AlterTable {
            name, operations, ..
        } = st
        {
            let k = ctx.key(&name);
            let kn = self.nodes.contains_key(&k) || self.cols.keys().any(|(t, _)| t == &k);
            for op in operations {
                self.alter_op(ctx, &k, kn, op)?;
            }
            return Ok(());
        }
        if let S::CreateView {
            name,
            materialized: m,
            query,
            ..
        } = st
        {
            let (vk, mut rf) = (ctx.key(&name), BTreeSet::new());
            let kd = if m { NK::DbMatview } else { NK::DbView };
            self.nodes.insert(vk.clone(), ctx.node(&vk, kd, P3));
            tq(&query, &mut rf);
            for r in rf {
                let to = format!("{}:{r}", ctx.x);
                if to != vk {
                    self.edges.insert(ctx.edge(&vk, &to, EK::DependsOnView));
                }
            }
            return Ok(());
        }
        if let S::AlterView { .. } = st {
            bail!("[CIA_SQL_UNSUPPORTED_ALTER_VIEW]");
        }
        if let S::Drop {
            object_type: ot,
            names,
            ..
        } = st
        {
            match ot {
                OT::Table => self.drop_objs(ctx, NK::DbTable, &names),
                OT::View => self.drop_objs(ctx, NK::DbView, &names),
                OT::Index | OT::Sequence | OT::Type | OT::Role => {}
                OT::Schema | OT::Database | OT::Stage => bail!("[CIA_SQL_UNSUPPORTED_DROP]"),
            }
            return Ok(());
        }
        if !is_ign_stmt(&st) {
            bail!("[CIA_SQL_UNSUPPORTED_STATEMENT]");
        }
        Ok(())
    }
}

/// Parses PG DDL files via `sqlparser` against baseline SSOT columns.
pub fn parse_sql_schema_with_sqlparser(
    pid: &str,
    sqls: &[(String, String)],
    sha: &str,
    base: &[AC],
) -> Result<SqlAstSchemaExtract> {
    let (proj, sha, mut acc) = (vpid(pid)?, sha.trim(), SqlAcc::default());
    if sha.is_empty() {
        bail!("[CIA_SQL_EMPTY_COMMIT]");
    }
    for bc in base {
        bc.validate().map_err(|e| anyhow!("{e}"))?;
        if bc.project_id != proj {
            bail!("[CIA_COL_SQL_PROJECT_MISMATCH]");
        }
        let m = acc.ords.entry(bc.table_node_key.clone()).or_insert(0);
        *m = (*m).max(bc.ordinal_position);
        acc.cols.insert(
            (bc.table_node_key.clone(), bc.column_name.clone()),
            bc.clone(),
        );
    }
    let mut ord: Vec<_> = sqls
        .iter()
        .map(|(p, r)| Ok((vpath(p)?, r.as_str())))
        .collect::<Result<_>>()?;
    ord.sort_by(|a, b| a.0.cmp(&b.0));
    for (r, raw) in ord {
        let (e, h) = (
            detect_eng(&r, raw),
            compute_ssot_fnv1a64_hex(raw.as_bytes()),
        );
        let ctx = NodeCtx {
            p: &proj,
            r: &r,
            h: &h,
            s: sha,
            e,
            x: e.key_prefix(),
        };
        for (mv, ck) in strip_do(raw) {
            let stmts = Parser::parse_sql(&PostgreSqlDialect {}, &ck)
                .context("[CIA_SQLPARSER_INVALID_DDL]")?;
            for st in stmts {
                acc.apply_stmt(&ctx, mv, st)?;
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
struct RustVis {
    mods: BTreeSet<String>,
    sqls: Vec<String>,
}

impl<'ast> Visit<'ast> for RustVis {
    fn visit_use_tree(&mut self, t: &'ast syn::UseTree) {
        use syn::UseTree as U;
        if let U::Path(p) = t
            && p.ident == "crate"
        {
            let mut add = |u: &U| match u {
                U::Path(s) => {
                    self.mods.insert(s.ident.to_string());
                }
                U::Name(n) => {
                    self.mods.insert(n.ident.to_string());
                }
                U::Rename(_) | U::Glob(_) | U::Group(_) => {}
            };
            if let U::Group(g) = &*p.tree {
                g.items.iter().for_each(&mut add);
            } else {
                add(&p.tree);
            }
        }
        syn::visit::visit_use_tree(self, t);
    }
    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        type Punc = syn::punctuated::Punctuated<syn::Expr, syn::Token![,]>;
        if let Ok(a) = m.parse_body_with(Punc::parse_terminated) {
            a.iter().for_each(|e| self.visit_expr(e));
        }
        syn::visit::visit_macro(self, m);
    }
    fn visit_lit_str(&mut self, l: &'ast syn::LitStr) {
        let (v, u) = (l.value(), l.value().to_ascii_uppercase());
        if ["FROM ", "JOIN ", "INTO ", "UPDATE ", "DELETE "]
            .iter()
            .any(|k| u.contains(k))
        {
            self.sqls.push(v);
        }
    }
}

/// Parses Rust AST via `syn` for `Calls` and `ReadsDb`/`WritesDb` edges.
pub fn extract_rust_sql_and_icd_edges(
    pid: &str,
    rel_path: &str,
    rust_src: &str,
    sha: &str,
    mods: &BTreeMap<String, String>,
    tbls: &BTreeMap<String, String>,
) -> Result<Vec<AE>> {
    let (proj, rel) = (vpid(pid)?, vpath(rel_path)?);
    let ast = syn::parse_file(rust_src).context("[CIA_SYN_PARSE_FAILED]")?;
    let mut v = RustVis::default();
    v.visit_file(&ast);
    let (from, mut out) = (format!("rust:{rel}"), BTreeSet::new());
    for m in v.mods {
        if let Some(to) = mods.get(&m)
            && to != &from
        {
            out.insert(mk_edge(&proj, &from, to, EK::Calls, &rel, sha));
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
                "FROM" if del => EK::WritesDb,
                "FROM" | "JOIN" => EK::ReadsDb,
                "INTO" | "UPDATE" => EK::WritesDb,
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
pub fn parse_pg_depend_rows(pid: &str, sha: &str, raw: &str) -> Result<Vec<AE>> {
    let (proj, mut out) = (vpid(pid)?, Vec::new());
    for t in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Some((v, d)) = t.split_once('|').map(|(a, b)| (a.trim(), b.trim())) else {
            bail!("[CIA_PG_DEPEND_MALFORMED_ROW]");
        };
        if v.is_empty() || d.is_empty() || d.contains('|') {
            bail!("[CIA_PG_DEPEND_MALFORMED_ROW]");
        }
        if v != d {
            let (fk, tk) = (format!("pg5442:{}", lo(v)), format!("pg5442:{}", lo(d)));
            out.push(mk_edge(
                &proj,
                &fk,
                &tk,
                EK::DependsOnView,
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
) -> Result<Vec<AC>> {
    let (proj, ex) = (vpid(pid)?, PgExecutor::new(pg.clone()));
    let pr = ex.exec_sql("SELECT COALESCE(to_regclass('harness.architecture_columns')::text,'');");
    if pr.context("[CIA_PG_COLS_PROBE_FAILED]")?.trim().is_empty() {
        return Ok(Vec::new());
    }
    let q = format!(
        "SELECT COALESCE(json_agg(t),'[]'::json)::text FROM (SELECT project_id,table_node_key,column_name,data_type,is_nullable,ordinal_position,source_path,last_commit_sha,is_active FROM harness.architecture_columns WHERE project_id={} AND is_active=TRUE ORDER BY table_node_key,ordinal_position) t;",
        sq(&proj)
    );
    let r = ex.exec_sql(&q).context("[CIA_PG_COLS_LOAD_FAILED]")?;
    let t = r.trim();
    if t.is_empty() {
        Ok(Vec::new())
    } else {
        serde_json::from_str(t).context("[CIA_PG_COLS_JSON_MALFORMED]")
    }
}

/// Queries PG `pg_depend` for `DependsOnView` edges.
pub fn query_live_pg_depend_edges(
    pg: &PgConnectionConfig,
    pid: &str,
    sha: &str,
) -> Result<Vec<AE>> {
    let p = vpid(pid)?;
    let q = "SELECT DISTINCT vns.nspname||'.'||vc.relname||'|'||dns.nspname||'.'||dc.relname FROM pg_depend d JOIN pg_rewrite rw ON rw.oid=d.objid JOIN pg_class vc ON vc.oid=rw.ev_class JOIN pg_namespace vns ON vns.oid=vc.relnamespace JOIN pg_class dc ON dc.oid=d.refobjid JOIN pg_namespace dns ON dns.oid=dc.relnamespace WHERE vc.relkind IN ('v','m') AND dc.relkind IN ('r','p','v','m') AND vc.oid<>dc.oid AND vns.nspname NOT IN ('pg_catalog','information_schema') AND dns.nspname NOT IN ('pg_catalog','information_schema') ORDER BY 1;";
    let out = PgExecutor::new(pg.clone())
        .exec_sql(q)
        .context("[CIA_PG_DEPEND_QUERY_FAILED]")?;
    parse_pg_depend_rows(&p, sha, &out)
}

fn run_git(r: &Path, a: &[&str]) -> Result<Vec<u8>> {
    let o = Command::new("git")
        .current_dir(r)
        .args(a)
        .output()
        .context("[CIA_GIT_DIFF_FAILED]")?;
    if !o.status.success() {
        bail!("[CIA_GIT_DIFF_FAILED]");
    }
    Ok(o.stdout)
}
fn git_trim(r: &Path, a: &[&str]) -> Result<String> {
    Ok(String::from_utf8_lossy(&run_git(r, a)?).trim().into())
}
fn split_csv(a: &[String], fl: &str) -> Vec<String> {
    get_arg_value(a, fl)
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().into())
        .filter(|s: &String| !s.is_empty())
        .collect()
}

/// Builds `harness.architecture_columns` upsert SQL.
pub fn build_architecture_columns_upsert_statements(pid: &str, cols: &[AC]) -> Result<String> {
    let proj = vpid(pid)?;
    if cols.is_empty() {
        bail!("[CIA_COL_SQL_EMPTY_SNAPSHOT]");
    }
    let (pq, mut seen, b) = (
        sq(&proj),
        BTreeSet::new(),
        |v| if v { "TRUE" } else { "FALSE" },
    );
    let mut out =
        format!("UPDATE harness.architecture_columns SET is_active=FALSE WHERE project_id={pq};\n");
    for c in cols {
        c.validate().map_err(|e| anyhow!("{e}"))?;
        if c.project_id != proj {
            bail!("[CIA_COL_SQL_PROJECT_MISMATCH]");
        }
        if !seen.insert((c.table_node_key.as_str(), c.column_name.as_str())) {
            bail!("[CIA_COL_SQL_DUPLICATE]");
        }
        out.push_str(&format!(
            "INSERT INTO harness.architecture_columns (project_id,table_node_key,column_name,data_type,is_nullable,ordinal_position,source_path,last_commit_sha,is_active,updated_at) VALUES ({pq},{},{},{},{},{},{},{},{},NOW()) ON CONFLICT (project_id,table_node_key,column_name) DO UPDATE SET data_type=EXCLUDED.data_type,is_nullable=EXCLUDED.is_nullable,ordinal_position=EXCLUDED.ordinal_position,source_path=EXCLUDED.source_path,last_commit_sha=EXCLUDED.last_commit_sha,is_active=EXCLUDED.is_active,updated_at=NOW();\n",
            sq(&c.table_node_key), sq(&c.column_name), sq(&c.data_type), b(c.is_nullable), c.ordinal_position, sq(&c.source_path), sq(&c.last_commit_sha), b(c.is_active),
        ));
    }
    Ok(out)
}

/// Enriches architecture graph with Boundary 1 & 2 edges.
pub fn enrich_architecture_graph_with_cia_edges(
    root: &Path,
    pid: &str,
    sha: &str,
    nmap: &mut BTreeMap<String, AN>,
    eset: &mut BTreeSet<AE>,
    sqls: &[PathBuf],
) -> Result<Vec<AC>> {
    let mut ld = Vec::with_capacity(sqls.len());
    for sp in sqls {
        ensure_file(sp, "CIA_SQL_STAT_FAILED", "CIA_SQL_SOURCE_INVALID")?;
        ld.push((
            rel_of(root, sp, "CIA_SQL_PATH_OUTSIDE_REPO")?,
            fs::read_to_string(sp)?,
        ));
    }
    let ext = parse_sql_schema_with_sqlparser(pid, &ld, sha, &[])?;
    for n in ext.nodes {
        let drp = n.status == NS::Dropped;
        if drp && nmap.get(&n.node_key).is_none_or(|e| e.status == NS::Active) {
            nmap.insert(n.node_key.clone(), n);
        } else {
            nmap.entry(n.node_key.clone()).or_insert(n);
        }
    }
    eset.extend(ext.edges);
    let (mut tbls, mut mods, mut act_r) = (BTreeMap::new(), BTreeMap::new(), BTreeSet::new());
    let mut rps = Vec::new();
    for n in nmap.values() {
        let k = &n.node_key;
        if matches!(n.node_kind, NK::DbTable | NK::DbView | NK::DbMatview) {
            if let Some((_, f)) = k.split_once(':') {
                tbls.insert(f.to_ascii_lowercase(), k.clone());
                if let Some((_, s)) = f.split_once('.') {
                    tbls.entry(s.to_ascii_lowercase())
                        .or_insert_with(|| k.clone());
                }
            }
        } else if n.status == NS::Active && n.node_kind == NK::RustModule {
            act_r.insert(k.clone());
            rps.push(n.source_path.clone());
            let st = Path::new(&n.source_path)
                .file_stem()
                .and_then(|s| s.to_str());
            if let Some(s) = st
                && s != "lib"
                && s != "main"
            {
                mods.insert(s.into(), k.clone());
            }
        }
    }
    let gp = root.join("graphify-out/graph.json");
    if opt_file(&gp, "CIA_GRAPHIFY_STAT_FAILED", "CIA_GRAPHIFY_NON_FILE")? {
        let ge = parse_graphify_rust_call_edges(pid, &fs::read_to_string(&gp)?, sha, &act_r);
        eset.extend(ge.map_err(|e| anyhow!("{e}"))?);
    }
    for rel in rps {
        let full = root.join(&rel);
        ensure_file(&full, "CIA_RUST_STAT_FAILED", "CIA_RUST_SOURCE_INVALID")?;
        let src = fs::read_to_string(&full)?;
        eset.extend(extract_rust_sql_and_icd_edges(
            pid, &rel, &src, sha, &mods, &tbls,
        )?);
    }
    Ok(ext.columns)
}

fn collect_ext(r: &Path, sub: &str, ext: &str) -> Result<Vec<PathBuf>> {
    let base = r.join(sub);
    match probe_path_kind(&base, "CIA_SCAN_DIR_STAT_FAILED")? {
        PK::Dir => {}
        PK::Missing => bail!("[CIA_SCAN_ROOT_MISSING]"),
        PK::File | PK::Other => bail!("[CIA_SCAN_ROOT_NOT_DIR]"),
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

fn wt_slug(wt: &str) -> Result<String> {
    let t = wt.trim();
    let Some(s) = t.strip_prefix("WT-") else {
        bail!("[CIA_INVALID_WT_ID]");
    };
    if s.is_empty() || s.len() > 24 || !s.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("[CIA_INVALID_WT_ID]");
    }
    Ok(format!("wt{}", s.to_ascii_lowercase()))
}

fn live_rep(
    r: &Path,
    pid: &str,
    wt: Option<&str>,
    td: &[String],
    al: &[String],
    vt: &BTreeSet<String>,
) -> Result<CiaReport> {
    ensure_git(r)?;
    let (sha, mut nmap, mut eset) = (
        read_head_commit_info(r)?.0,
        BTreeMap::new(),
        BTreeSet::new(),
    );
    for rf in collect_ext(r, "crates", "rs")? {
        let rel = rel_of(r, &rf, "CIA_RUST_PATH_OUTSIDE_REPO")?;
        let (k, h) = (
            format!("rust:{rel}"),
            compute_ssot_fnv1a64_hex(&fs::read(&rf)?),
        );
        let c = NodeCtx {
            p: pid,
            r: &rel,
            h: &h,
            s: &sha,
            e: SE::None,
            x: "rust",
        };
        nmap.insert(k.clone(), c.node(&k, NK::RustModule, None));
    }
    let sqs = collect_ext(r, "sql", "sql")?;
    let _ = enrich_architecture_graph_with_cia_edges(r, pid, &sha, &mut nmap, &mut eset, &sqs)?;
    let (ns, es): (Vec<_>, Vec<_>) = (nmap.into_values().collect(), eset.into_iter().collect());
    compute_cia_report(pid, wt, td, al, &ns, &es, vt).map_err(|e| anyhow!("{e}"))
}

/// Runs CIA Boundaries 1–2 and writes checklist when `wt` is set.
pub fn run_cia_impact_check(
    root: &Path,
    pid: &str,
    wt: Option<&str>,
    touched: &[String],
    allow: &[String],
    vt: &BTreeSet<String>,
) -> Result<CiaReport> {
    let sl = wt.map(wt_slug).transpose()?;
    let rep = live_rep(root, pid, wt, touched, allow, vt)?;
    if let Some(s) = sl {
        let p = root.join(format!("docs/reports/cia_checklist_{s}.json"));
        if let Some(d) = p.parent() {
            fs::create_dir_all(d)?;
        }
        fs::write(&p, serde_json::to_string_pretty(&rep)?)?;
    }
    Ok(rep)
}

/// Trusted machine verification evidence for Gate B.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CiaGateMachineEvidence {
    /// Workspace tests passed.
    pub workspace_tests_passed: bool,
    /// `--dbtest-verify` passed.
    pub dbtest_passed: bool,
    /// Verified targets bound in HMAC proof.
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

fn git_base(r: &Path) -> Result<String> {
    ensure_git(r)?;
    if let Some(o) = crate::universal_gates::resolve_git_branch_base(r) {
        return Ok(o);
    }
    for b in ["main", "master", "origin/main", "origin/master"] {
        if let Ok(o) = git_trim(r, &["merge-base", b, "HEAD"])
            && !o.is_empty()
        {
            return Ok(o);
        }
    }
    bail!("[CIA_GIT_DIFF_FAILED]")
}

/// SHA-256 fingerprint of live `crates/` and `sql/` diffs.
pub fn compute_live_cia_diff_fingerprint(root: &Path) -> Result<String> {
    let (b, mut buf) = (git_base(root)?, Vec::new());
    for a in [
        &["diff", b.as_str(), "--", "crates/", "sql/"][..],
        &["diff", "--cached", "--", "crates/", "sql/"][..],
        &["status", "--porcelain", "--", "crates/", "sql/"][..],
    ] {
        buf.extend_from_slice(&run_git(root, a)?);
        buf.push(0);
    }
    Ok(compute_sha256_hex(&buf))
}

fn proof_bytes(wt: &str, fp: &str, ev: &CiaGateMachineEvidence) -> Result<Vec<u8>> {
    let t = (
        "CIA_MACHINE_PROOF_V1",
        wt,
        fp,
        ev.workspace_tests_passed,
        ev.dbtest_passed,
        &ev.verified_targets,
    );
    serde_json::to_vec(&t).context("[CIA_PROOF_SERIALIZE_FAILED]")
}

/// Writes Vault-HMAC proof bound to live diff.
pub fn write_signed_cia_machine_proof(
    root: &Path,
    wt: &str,
    ev: &CiaGateMachineEvidence,
    vault: &Path,
) -> Result<PathBuf> {
    let (sl, fp) = (wt_slug(wt)?, compute_live_cia_diff_fingerprint(root)?);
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
    let d = root.join(".harness");
    fs::create_dir_all(&d)?;
    let p = d.join(format!("cia_machine_proof_{sl}.json"));
    fs::write(&p, serde_json::to_string_pretty(&rec)?)?;
    Ok(p)
}

/// Loads and verifies `.harness/cia_machine_proof_<wt>.json`.
pub fn load_verified_cia_machine_evidence(
    root: &Path,
    wt: &str,
    vault: &Path,
) -> Result<CiaGateMachineEvidence> {
    let p = root.join(format!(".harness/cia_machine_proof_{}.json", wt_slug(wt)?));
    if !opt_file(&p, "CIA_PROOF_STAT_FAILED", "CIA_PROOF_NON_FILE")? {
        return Ok(CiaGateMachineEvidence::default());
    }
    let rec: CiaMachineProofReceipt =
        serde_json::from_str(&fs::read_to_string(&p)?).context("[CIA_PROOF_MALFORMED]")?;
    if rec.wt_id != wt {
        bail!("[CIA_PROOF_WT_MISMATCH]");
    }
    let ev = CiaGateMachineEvidence {
        workspace_tests_passed: rec.workspace_tests_passed,
        dbtest_passed: rec.dbtest_passed,
        verified_targets: rec.verified_targets.into_iter().collect(),
    };
    let pb = proof_bytes(&rec.wt_id, &rec.live_diff_sha256, &ev)?;
    if !verify_c3_attestation_payload(&pb, &rec.harness_hmac_sha256, vault)
        .context("[CIA_PROOF_HMAC_VERIFY_FAILED]")?
    {
        bail!("[CIA_PROOF_HMAC_INVALID]");
    }
    if rec.live_diff_sha256 != compute_live_cia_diff_fingerprint(root)? {
        return Ok(CiaGateMachineEvidence::default());
    }
    Ok(ev)
}

/// Gate A: halts on out-of-scope `BREAKING` targets.
pub fn evaluate_preflight_cia_gate_a(
    root: &Path,
    pid: &str,
    wt: &str,
    targets: &[String],
    allow: &[String],
) -> Result<Option<String>> {
    if allow.is_empty() {
        return Ok(Some("[CIA_ALLOWED_PATHS_EMPTY]".into()));
    }
    let r = run_cia_impact_check(root, pid, Some(wt), targets, allow, &BTreeSet::new())?;
    let o = &r.out_of_scope_breaking;
    Ok((!o.is_empty()).then(|| format!("[CIA_SCOPE_INCOMPLETE] {}: {}", o.len(), o.join(", "))))
}

/// Gate B: blocks missing/tampered/unverified `BREAKING` checklists.
pub fn evaluate_stage1_cia_gate_b(
    root: &Path,
    wt: &str,
    ev: &CiaGateMachineEvidence,
) -> Result<Option<String>> {
    let p = root.join(format!("docs/reports/cia_checklist_{}.json", wt_slug(wt)?));
    if !opt_file(&p, "CIA_CHECKLIST_STAT_FAILED", "CIA_CHECKLIST_NON_FILE")? {
        return Ok(Some("[CIA_CHECKLIST_MISSING]".into()));
    }
    let r: CiaReport =
        serde_json::from_str(&fs::read_to_string(&p)?).context("[CIA_CHECKLIST_MALFORMED]")?;
    let h = compute_cia_report_hash(
        &r.project_id,
        r.wt_id.as_deref(),
        &r.touched_paths,
        &r.items,
    );
    if r.report_hash != h.map_err(|e| anyhow!("[CIA_CHECKLIST_HASH_ERROR] {e}"))? {
        return Ok(Some("[CIA_CHECKLIST_TAMPERED]".into()));
    }
    if r.wt_id.as_deref() != Some(wt) {
        return Ok(Some("[CIA_CHECKLIST_WT_MISMATCH]".into()));
    }
    let mut sd: BTreeSet<_> = r.touched_paths.iter().cloned().collect();
    let diff = run_git(root, &["diff", "--name-only", &git_base(root)?])?;
    for l in String::from_utf8_lossy(&diff).lines() {
        let n = l.trim().replace('\\', "/");
        let ch = n.strip_prefix("./").unwrap_or(&n);
        let pr = (ch.starts_with("crates/") && ch.ends_with(".rs"))
            || (ch.starts_with("sql/") && ch.ends_with(".sql"));
        if !ch.is_empty() && !ch.contains("/tests/") && pr {
            sd.insert(ch.into());
        }
    }
    let sv: Vec<_> = sd.into_iter().collect();
    let live = live_rep(root, &r.project_id, Some(wt), &sv, &[], &BTreeSet::new())?;
    let cl: BTreeSet<_> = r
        .items
        .iter()
        .filter(|i| matches!(i.status, CSt::Verified | CSt::Waived))
        .map(|i| i.impacted_target.as_str())
        .collect();
    let mut un = Vec::new();
    for it in live.items.iter().filter(|i| i.severity == CSv::Breaking) {
        let ok = ev.workspace_tests_passed && (!is_db_b(it.boundary) || ev.dbtest_passed);
        let vt = &ev.verified_targets;
        if !(ok && (vt.contains(&it.impacted_target) || vt.contains(&it.target_path))) {
            let tg = if cl.contains(it.impacted_target.as_str()) {
                "(UNVERIFIED_CLAIM)"
            } else {
                ""
            };
            un.push(format!("{}:{}{tg}", it.cid, it.impacted_target));
        }
    }
    Ok((!un.is_empty()).then(|| format!("[CIA_CHECKLIST_UNRESOLVED] {}", un.join(", "))))
}

fn verify_fresh_dbtest_canary_receipt(r: &Path, wt: &str) -> Result<bool> {
    let p = r.join(format!(
        "docs/reports/dbtest_canary_receipt_{}.json",
        wt_slug(wt)?
    ));
    if !opt_file(&p, "CIA_DBTEST_STAT_FAILED", "CIA_DBTEST_NON_FILE")? {
        return Ok(false);
    }
    let v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&p)?).context("[CIA_VERIFY_DBTEST_INVALID]")?;
    let (hd, tr) = (
        git_trim(r, &["rev-parse", "HEAD"])?,
        git_trim(r, &["rev-parse", "HEAD^{tree}"])?,
    );
    let gs = |k: &str| v.get(k).and_then(|x| x.as_str());
    let gb = |k: &str| v.get(k).and_then(|x| x.as_bool());
    let vd = matches!(
        gs("verdict"),
        Some("PASS_BEHAVIORAL_SQL_VERIFIED" | "PASS_LIVE_POSTGRES_SCHEMA_ONLY_CHECK")
    );
    let ok = gs("receipt_type") == Some("DBTEST_CANARY_RECEIPT")
        && gs("wt_id") == Some(wt)
        && vd
        && gb("canary_leaked") == Some(false)
        && gb("zero_live_db_mutation") == Some(true)
        && gs("head_sha") == Some(hd.as_str())
        && gs("tree_digest") == Some(tr.as_str())
        && v.pointer("/proof/tree_digest").and_then(|x| x.as_str()) == Some(tr.as_str())
        && git_trim(r, &["status", "--porcelain", "--", "sql"])?.is_empty();
    if !ok {
        bail!("[CIA_VERIFY_DBTEST_INVALID]");
    }
    Ok(true)
}

fn is_ign_stmt(s: &S) -> bool {
    use S::*;
    matches!(
        s,
        SetVariable { .. }
            | Query(_)
            | Insert(_)
            | Update { .. }
            | Delete(_)
            | Call(_)
            | StartTransaction { .. }
            | Commit { .. }
            | Rollback { .. }
            | CreateSchema { .. }
            | CreateExtension { .. }
            | CreateType { .. }
            | CreateIndex(_)
            | CreateSequence { .. }
            | CreateFunction(_)
            | CreateTrigger { .. }
            | DropTrigger { .. }
            | DropFunction { .. }
            | Comment { .. }
            | Grant { .. }
            | Revoke { .. }
    )
}

fn count_passed_cargo_tests(out: &str, pfx: &str) -> usize {
    out.lines()
        .map(str::trim)
        .filter(|l| l.starts_with(pfx) && l.ends_with(" ... ok"))
        .count()
}

fn rust_target_test_args(r: &Path, rel: &str) -> Result<(Vec<String>, String)> {
    let sp = rel
        .strip_prefix("crates/")
        .and_then(|x| x.split_once("/src/"));
    let Some((cd, src)) = sp else {
        bail!("[CIA_VERIFY_UNSUPPORTED_TARGET]");
    };
    if !src.ends_with(".rs") || rel.contains("/tests/") {
        bail!("[CIA_VERIFY_UNSUPPORTED_TARGET]");
    }
    let cdir = r.join("crates").join(cd);
    let tp = cdir.join("Cargo.toml");
    ensure_file(&tp, "CIA_PKG_STAT_FAILED", "CIA_VERIFY_INVALID_PACKAGE")?;
    let (mut ip, mut pkg) = (false, None::<String>);
    for l in fs::read_to_string(&tp)?.lines().map(str::trim) {
        if l.starts_with('[') {
            ip = l == "[package]";
        } else if ip
            && let Some(v) = l
                .strip_prefix("name")
                .and_then(|s| s.trim_start().strip_prefix('='))
        {
            let n = v.trim().trim_matches(['"', '\'']);
            if !n.is_empty()
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                pkg = Some(n.into());
            }
            break;
        }
    }
    let pkg = pkg.ok_or_else(|| anyhow!("[CIA_VERIFY_INVALID_PACKAGE]"))?;
    let mut a = vec!["test".into(), "-p".into(), pkg.clone()];
    if src == "lib.rs" {
        a.push("--lib".into());
        return Ok((a, "test ".into()));
    }
    if src == "main.rs" {
        a.extend(["--bin".into(), pkg]);
        return Ok((a, "test ".into()));
    }
    let m = src
        .strip_suffix("/mod.rs")
        .or_else(|| src.strip_suffix(".rs"))
        .unwrap_or(src);
    let m = m.replace('/', "::");
    if cdir.join("src/lib.rs").is_file() {
        a.extend(["--lib".into(), format!("{m}::")]);
    } else {
        a.extend(["--bin".into(), pkg, format!("{m}::")]);
    }
    Ok((a, format!("test {m}::")))
}

fn run_cargo_test_checked<T: AsRef<str>>(r: &Path, a: &[T], pfx: &str, tg: &str) -> Result<()> {
    let args: Vec<&str> = a.iter().map(AsRef::as_ref).collect();
    let o = Command::new("cargo")
        .current_dir(r)
        .args(&args)
        .output()
        .context("[CIA_VERIFY_CARGO_FAILED]")?;
    if !o.status.success()
        || count_passed_cargo_tests(&String::from_utf8_lossy(&o.stdout), pfx) == 0
    {
        bail!("[{tg}]");
    }
    Ok(())
}

fn verify_cia_targets_machine(
    r: &Path,
    rep: &CiaReport,
    req: &BTreeSet<String>,
    db: bool,
) -> Result<BTreeSet<String>> {
    let mut ms = Vec::new();
    for t in req {
        let mut hit = false;
        for it in &rep.items {
            if it.impacted_target == *t || it.target_path == *t {
                hit = true;
                ms.push(it);
            }
        }
        if !hit {
            bail!("[CIA_VERIFY_UNKNOWN_TARGET]");
        }
    }
    if ms.is_empty() {
        bail!("[CIA_VERIFY_MISSING_TARGETS]");
    }
    if !db
        && ms
            .iter()
            .any(|i| is_db_b(i.boundary) || i.target_path.starts_with("sql/"))
    {
        bail!("[CIA_VERIFY_DBTEST_REQUIRED]");
    }
    run_cargo_test_checked(
        r,
        &["test", "--workspace"],
        "test ",
        "CIA_VERIFY_TEST_FAILED",
    )?;
    let mut ver = BTreeSet::new();
    for it in ms {
        if ver.contains(&it.impacted_target) {
            continue;
        }
        let tp = &it.target_path;
        if !tp.starts_with("sql/") {
            let (a, pfx) = rust_target_test_args(r, tp)?;
            run_cargo_test_checked(r, &a, &pfx, "CIA_VERIFY_TARGET_UNVERIFIED")?;
        }
        ver.insert(it.impacted_target.clone());
    }
    Ok(ver)
}

/// CLI handler for `--impact-check`.
pub fn try_handle_cia_cli(cfg: &HarnessRuntimeConfig, args: &[String]) -> Result<bool> {
    if !args.iter().any(|a| a == "--impact-check") {
        return Ok(false);
    }
    let (r, wi, td) = (
        &cfg.repo.repo_root,
        get_arg_value(args, "--wt-id"),
        split_csv(args, "--paths"),
    );
    if td.is_empty() {
        bail!("[CIA_IMPACT_EMPTY_PATHS]");
    }
    let rep = run_cia_impact_check(
        r,
        &cfg.repo.project_id,
        wi.as_deref(),
        &td,
        &[],
        &BTreeSet::new(),
    )?;
    if args.iter().any(|a| a == "--verify") {
        let wt = wi
            .as_deref()
            .ok_or_else(|| anyhow!("[CIA_VERIFY_MISSING_WT_ID]"))?;
        let req: BTreeSet<_> = split_csv(args, "--verify-targets").into_iter().collect();
        if req.is_empty() {
            bail!("[CIA_VERIFY_MISSING_TARGETS]");
        }
        let db = verify_fresh_dbtest_canary_receipt(r, wt)?;
        if !db
            && rep
                .items
                .iter()
                .any(|i| i.severity == CSv::Breaking && is_db_b(i.boundary))
        {
            bail!("[CIA_VERIFY_DBTEST_REQUIRED]");
        }
        let vt = verify_cia_targets_machine(r, &rep, &req, db)?;
        let ev = CiaGateMachineEvidence {
            workspace_tests_passed: true,
            dbtest_passed: db,
            verified_targets: vt,
        };
        let pf = write_signed_cia_machine_proof(r, wt, &ev, &resolve_vault_root_dir())?;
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
use std::time::{SystemTime,UNIX_EPOCH};
use CiaGateMachineEvidence as Ev;
use EK::{Calls as Cls,DependsOnView as DOV,ForeignKey as FK,ReadsDb as RDb,WritesDb as WDb};
use NK::{DbMatview as DM,DbTable as DT,DbView as DV};
use NS::{Active as Act,Dropped as Drp};
use SE::{Postgres5442 as PgE,Timescale5443 as TsE};
fn eh<T:std::fmt::Debug>(r:Result<T>,k:&str)->bool{r.unwrap_err().to_string().contains(k)}
fn oh(r:Result<Option<String>>,k:&str)->bool{r.ok().flatten().is_some_and(|m|m.contains(k))}
fn mke(w:bool,d:bool,v:BTreeSet<String>)->Ev{Ev{workspace_tests_passed:w,dbtest_passed:d,verified_targets:v}}
fn psc(p:&str,s:&[(&str,&str)],sh:&str,b:&[AC])->Result<SqlAstSchemaExtract>{parse_sql_schema_with_sqlparser(p,&s.iter().map(|(x,y)|((*x).into(),(*y).into())).collect::<Vec<_>>(),sh,b)}
fn p0(pid:&str,p:&str,s:&str)->Result<SqlAstSchemaExtract>{psc(pid,&[(p,s)],"a",&[])}
fn he(xs:&[AE],k:EK,to:&str)->bool{xs.iter().any(|e|e.edge_kind==k&&e.to_node_key==to)}
fn hn(xs:&[AN],k:&str,kd:NK)->bool{xs.iter().any(|n|n.node_key==k&&n.node_kind==kd)}
fn nst(xs:&[AN],k:&str,kd:NK,s:NS)->bool{xs.iter().any(|n|n.node_key==k&&n.node_kind==kd&&n.status==s)}
fn ndrp(xs:&[AN],k:&str,kd:NK,p:&str)->bool{xs.iter().any(|n|n.node_key==k&&n.node_kind==kd&&n.status==Drp&&n.retired_wt.as_deref()==Some("DDL_DROP")&&n.validate().is_ok()&&n.source_path==p)}
fn hc(xs:&[AC],n:&str,nu:bool)->bool{xs.iter().any(|c|c.column_name==n&&c.is_nullable==nu)}
fn hasc(xs:&[AC],f:impl Fn(&AC)->bool)->bool{xs.iter().any(f)}
fn bs(xs:&[&str])->BTreeSet<String>{xs.iter().map(|s|(*s).into()).collect()}
fn vs(xs:&[&str])->Vec<String>{xs.iter().map(|s|(*s).into()).collect()}
fn cfg_of(p:&Path)->HarnessRuntimeConfig{let mut c=HarnessRuntimeConfig::for_repo_root(p.into());c.repo.project_id="harness-flow".into();c}
fn wr(p:&Path,s:&str)->Result<()>{Ok(fs::write(p,s)?)}
fn rd(p:&Path)->Result<String>{Ok(fs::read_to_string(p)?)}
fn rm(p:&Path){if let Err(e)=fs::remove_dir_all(p){eprintln!("{e}");}}
fn tmpd(t:&str)->Result<PathBuf>{Ok(std::env::temp_dir().join(format!("w79a_{t}_{}_{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos())))}
fn gi(d:&Path,br:Option<&str>)->Result<bool>{
for a in [&["init","-b","main"][..],&["config","user.email","t@e"],&["config","user.name","T"],&["add","."],&["commit","-m","i"]]{if !Command::new("git").current_dir(d).args(a).status()?.success(){return Ok(false);}}
Ok(if let Some(b)=br{Command::new("git").current_dir(d).args(["checkout","-b",b]).status()?.success()}else{true})
}
#[test]
fn test_wt79a_cia_gate_sqlparser_syn_gates_and_rc3_yaml()->Result<()>{
let(hf,sh,w,ev0,mf,ct,at)=("harness-flow","8432517","WT-79A",Ev::default(),Path::new(env!("CARGO_MANIFEST_DIR")),"CREATE TABLE ","ALTER TABLE ");
let ps=|s:&[(&str,&str)],b:&[AC]|psc(hf,s,sh,b);
let ddl=format!("{ct}h.a(id BIGINT PRIMARY KEY,n VARCHAR(64) NOT NULL);{ct}h.b(id BIGINT PRIMARY KEY,aid BIGINT REFERENCES h.a(id));{at}h.b ADD COLUMN x TEXT;{at}h.b ALTER COLUMN x SET NOT NULL;{at}h.b DROP COLUMN x;\n{at}h.b SET (fillfactor=80);\nCREATE MATERIALIZED VIEW h.mb AS SELECT id FROM h.b\nWITH NO DATA;\nCREATE VIEW h.vb AS SELECT b.id,a.n FROM h.b b JOIN h.a a ON a.id=b.aid;");
let ts=p0("nautilus-rust-v2","sql/timescale/t.sql","CREATE TABLE public.b1(s TEXT NOT NULL);\nCREATE MATERIALIZED VIEW IF NOT EXISTS public.c1\nWITH (timescaledb.continuous) AS\nSELECT s FROM public.b1;")?;
assert!(hn(&ts.nodes,"ts5443:public.c1",DM));assert!(he(&ts.edges,DOV,"ts5443:public.b1"));
let(ext,pa,pb,pgk,pd,pv)=(ps(&[("sql/t.sql",&ddl)],&[])?,"pg5442:h.a","pg5442:h.b","pg5442:h.g","pg5442:h.d","pg5442:h.vb");
assert!(hn(&ext.nodes,pa,DT));assert!(hn(&ext.nodes,pv,DV));assert!(hc(&ext.columns,"n",false));
assert!(hasc(&ext.columns,|c|c.column_name=="x"&&!c.is_active));
assert!(he(&ext.edges,FK,pa));assert!(ext.edges.iter().any(|e|e.edge_kind==DOV&&e.from_node_key==pv));
assert!(ps(&[("sql/bad.sql","CREATE TABL ???;")],&[]).is_err());assert!(psc(hf,&[("sql/a.sql",&ddl)]," ",&[]).is_err());
let mut rsql=Vec::new();
for e in fs::read_dir(mf.join("../../sql"))?{let p=e?.path();if p.extension().and_then(|s|s.to_str())==Some("sql"){rsql.push((format!("sql/{}",p.file_name().and_then(|s|s.to_str()).unwrap_or("x.sql")),rd(&p)?));}}
assert!(rsql.len()>=8);
let(full,ack)=(parse_sql_schema_with_sqlparser(hf,&rsql,sh,&[])?,"pg5442:harness.architecture_columns");
assert!(full.nodes.iter().any(|n|n.node_key==ack));
assert!(hasc(&full.columns,|c|c.table_node_key=="pg5442:harness.lessons_learned"&&c.column_name=="lesson_id"&&c.data_type.to_ascii_uppercase().contains("64")));
assert!(hasc(&full.columns,|c|c.table_node_key==ack&&c.column_name=="ordinal_position"));
let base=ps(&[("sql/1.sql",&format!("{ct}h.r(id BIGINT PRIMARY KEY,t VARCHAR(16));"))],&[])?;
let alt=ps(&[("sql/2.sql",&format!("{at}h.r ALTER COLUMN t TYPE VARCHAR(64),ADD COLUMN e TEXT NOT NULL;"))],&base.columns)?;
assert_eq!(alt.columns.len(),3);assert!(hasc(&alt.columns,|c|c.column_name=="id"&&c.ordinal_position==1));
assert!(hasc(&alt.columns,|c|c.column_name=="t"&&c.data_type.to_ascii_uppercase().contains("64")));
assert!(hasc(&alt.columns,|c|c.column_name=="e"&&!c.is_nullable&&c.ordinal_position==3));
assert!(eh(ps(&[("sql/b.sql",&format!("{at}h.no ADD COLUMN x INT;"))],&[]),"UNKNOWN_TABLE]"));
assert!(eh(ps(&[("sql/c.sql",&format!("{at}h.r ALTER COLUMN g SET NOT NULL;"))],&base.columns),"UNKNOWN_COLUMN]"));
let dep=parse_pg_depend_rows(hf,sh,"h.va|h.ta\nh.s|h.s\n")?;
assert_eq!(dep.len(),1);assert_eq!(dep[0].edge_kind,DOV);assert!(eh(parse_pg_depend_rows(hf,sh,"bad\n"),"MALFORMED_ROW]"));
let bc=|c:&[AC]|build_architecture_columns_upsert_statements(hf,c);
assert!(bc(&full.columns)?.contains("INSERT INTO harness.architecture_columns"));
assert!(eh(bc(&[]),"EMPTY_SNAPSHOT]"));assert!(eh(bc(&[base.columns[0].clone(),base.columns[0].clone()]),"DUPLICATE]"));
let mut badc=base.columns[0].clone();badc.project_id="other".into();assert!(bc(&[badc]).is_err());
let rsrc="use crate::pg_store::S;fn f(){let _=\"FROM h.a\";let _=format!(\"SELECT id FROM h.a WHERE id={}\",1);let _=\"INSERT INTO h.b VALUES(1,2)\";let _=\"DELETE FROM h.g WHERE id=1\";let _=\"DELETE FROM ONLY h.d\";}";
let kr=BTreeMap::from([("pg_store".into(),"rust:crates/a/src/pg_store.rs".into())]);
let kt=BTreeMap::from([("h.a".into(),pa.into()),("h.b".into(),pb.into()),("h.g".into(),pgk.into()),("h.d".into(),pd.into())]);
let se=extract_rust_sql_and_icd_edges(hf,"crates/a/src/d.rs",rsrc,sh,&kr,&kt)?;
assert!(se.iter().any(|e|e.edge_kind==Cls));assert!(he(&se,RDb,pa));assert!(!he(&se,WDb,pa));
assert!(he(&se,WDb,pb));assert!(he(&se,WDb,pgk)&&!he(&se,RDb,pgk));assert!(he(&se,WDb,pd)&&!he(&se,RDb,pd));
let(tmp,dm,sch,ur)=(tmpd("c")?,"crates/d/src","sql/s.sql","UNRESOLVED]");
let(cd,rdr,vrdr)=(tmp.join(dm),"rust:crates/d/src/r.rs","rust:crates/d/src/v.rs");
let rp=cd.join("r.rs");
fs::create_dir_all(tmp.join("sql"))?;fs::create_dir_all(&cd)?;wr(&tmp.join(sch),&ddl)?;wr(&rp,rsrc)?;
assert!(eh(run_cia_impact_check(&tmp,hf,Some(w),&[sch.into()],&["sql/**".into()],&BTreeSet::new()),"METADATA_MISSING]"));
assert!(gi(&tmp,Some("feat/t"))?);
let br=tmpd("b")?;fs::create_dir_all(&br)?;assert!(eh(collect_ext(&br,"crates","rs"),"ROOT_MISSING]"));
wr(&br.join("sql"),"x")?;assert!(eh(collect_ext(&br,"sql","sql"),"NOT_DIR]"));rm(&br);
let(gb,ga)=(|x:&str,e:&Ev|evaluate_stage1_cia_gate_b(&tmp,x,e),|x:&str,t:&[String],a:&[String]|evaluate_preflight_cia_gate_a(&tmp,hf,x,t,a));
assert!(oh(gb(w,&ev0),"MISSING]"));assert!(oh(ga(w,&[sch.into()],&[]),"EMPTY]"));
assert!(oh(ga(w,&[sch.into()],&["sql/**".into()]),"INCOMPLETE]"));assert!(oh(gb(w,&ev0),ur));
let chk=tmp.join("docs/reports/cia_checklist_wt79a.json");
let mut rep:CiaReport=serde_json::from_str(&rd(&chk)?)?;
rep.report_hash="deadbeef".into();wr(&chk,&serde_json::to_string(&rep)?)?;assert!(oh(gb(w,&ev0),"TAMPERED]"));
for i in &mut rep.items{i.status=CSt::Verified;}
rep.unresolved_blocking.clear();
rep.report_hash=compute_cia_report_hash(&rep.project_id,rep.wt_id.as_deref(),&rep.touched_paths,&rep.items).map_err(|e|anyhow!("{e}"))?;
wr(&chk,&serde_json::to_string(&rep)?)?;
assert!(gb(w,&ev0)?.as_deref().is_some_and(|m|m.contains(ur)&&m.contains("UNVERIFIED_CLAIM")));
let(evb,evp,evf)=(mke(true,true,BTreeSet::new()),mke(true,false,bs(&[rdr])),mke(true,true,bs(&[rdr])));
assert!(oh(gb(w,&evb),ur));assert!(oh(gb(w,&evp),ur));assert!(gb(w,&evf)?.is_none());
let vt=tmp.join(".tv");fs::create_dir_all(&vt)?;wr(&vt.join(".vault.key"),"0123456789abcdef0123456789abcdef")?;
let(wp,lm)=(||write_signed_cia_machine_proof(&tmp,w,&evf,&vt),||load_verified_cia_machine_evidence(&tmp,w,&vt));
let(pf,ld,hm)=(wp()?,lm()?,"HMAC_INVALID]");
assert!(ld.workspace_tests_passed&&ld.dbtest_passed&&ld.verified_targets.contains(rdr));
wr(&pf,&rd(&pf)?.replace(rdr,"rust:crates/d/src/o.rs"))?;assert!(eh(lm(),hm));
let pf=wp()?;wr(&rp,&format!("{rsrc}\n//m\n"))?;let st=lm()?;
assert!(!st.workspace_tests_passed&&!st.dbtest_passed&&st.verified_targets.is_empty());
let sig=serde_json::from_str::<CiaMachineProofReceipt>(&rd(&pf)?)?.harness_hmac_sha256;
wr(&pf,&rd(&pf)?.replace(&sig,&"0".repeat(64)))?;
assert!(eh(lm(),hm));assert!(oh(gb(w,&ev0),ur));assert!(oh(gb(w,&evb),ur));assert!(gb(w,&evf)?.is_none());
wr(&rp,rsrc)?;wr(&cd.join("v.rs"),"fn v(){let _=\"SELECT id FROM h.vb\";}\n")?;
wr(&cd.join("c.rs"),"use crate::r;\nfn c(){}\n")?;
run_git(&tmp,&["add",dm])?;run_git(&tmp,&["commit","-m","vr"])?;
let(zd,dddl)=("sql/z.sql",format!("{0} VIEW h.vb;{0} TABLE h.a;","DROP"));
wr(&tmp.join(zd),&dddl)?;let de=ps(&[(sch,&ddl),(zd,&dddl)],&[])?;
assert!(ndrp(&de.nodes,pa,DT,zd));assert!(ndrp(&de.nodes,pv,DV,zd));assert!(nst(&de.nodes,pb,DT,Act));
assert!(!hasc(&de.columns,|c|c.table_node_key==pa&&c.is_active));assert!(hasc(&de.columns,|c|c.table_node_key==pb&&c.is_active));
assert!(ga("WT-79D",&[zd.into()],&["sql/**".into()])?.as_deref().is_some_and(|m|m.contains("INCOMPLETE]")&&m.contains("r.rs")&&m.contains("v.rs")));
assert!(oh(gb("WT-79D",&evb),ur));assert!(gb("WT-79D",&mke(true,true,bs(&[rdr,vrdr,pb])))?.is_none());
let(ccfg,vd)=(cfg_of(&tmp),||verify_fresh_dbtest_canary_receipt(&tmp,w));
assert!(!vd()?);
assert!(eh(try_handle_cia_cli(&ccfg,&vs(&["--impact-check","--wt-id",w,"--paths",sch,"--verify","--verify-targets","rust:crates/d/src/c.rs"])),"DBTEST_REQUIRED]"));
run_git(&tmp,&["add",zd])?;run_git(&tmp,&["commit","-m","d"])?;
let(hd,tr)=(git_trim(&tmp,&["rev-parse","HEAD"])?,git_trim(&tmp,&["rev-parse","HEAD^{tree}"])?);
let dbp=tmp.join("docs/reports/dbtest_canary_receipt_wt79a.json");
let mkdb=|v:&str,l:bool,z:bool,t:&str|serde_json::json!({"receipt_type":"DBTEST_CANARY_RECEIPT","wt_id":w,"verdict":v,"canary_leaked":l,"zero_live_db_mutation":z,"head_sha":hd,"tree_digest":t,"proof":{"tree_digest":t}}).to_string();
let(okv,di)=("PASS_LIVE_POSTGRES_SCHEMA_ONLY_CHECK","DBTEST_INVALID]");
wr(&dbp,&mkdb(okv,false,true,&tr))?;assert!(vd()?);
assert!(eh(try_handle_cia_cli(&ccfg,&vs(&["--impact-check","--wt-id",w,"--paths",sch,"--verify","--verify-targets",rdr])),"TEST_FAILED]"));
wr(&dbp,&mkdb("SCHEMA_ONLY_CHECK",false,true,&tr))?;assert!(eh(vd(),di));
wr(&dbp,&mkdb(okv,true,true,&tr))?;assert!(vd().is_err());wr(&dbp,&mkdb(okv,false,true,"deadbeef"))?;assert!(vd().is_err());
wr(&dbp,&mkdb(okv,false,true,&tr))?;wr(&tmp.join(zd),"\n")?;assert!(eh(vd(),di));
assert!(gb("../evil",&ev0).is_err());assert!(gb("WT-",&ev0).is_err());
fs::create_dir_all(tmp.join("docs/reports/cia_checklist_wt99.json"))?;assert!(eh(gb("WT-99",&ev0),"NON_FILE]"));
let wf=rd(&mf.join("../../.github/workflows/harness_flow_mutation_offload.yml"))?;
let(mut m,mut tm)=(false,None::<u32>);
for l in wf.lines(){
if l.starts_with("  mutate-shard:"){m=true;continue;}
if m&&l.starts_with("  ")&&!l.starts_with("    "){break;}
if m&&let Some(v)=l.trim().strip_prefix("timeout-minutes:"){tm=v.trim().parse().ok();break;}
}
assert!(tm.is_some_and(|t|t>0&&t<=20));rm(&tmp);Ok(())
}
#[test]
fn test_wt79a_cia_gate_private_helpers_boundaries()->Result<()>{
let(hf,de,dt,ppd,ct,at)=("harness-flow",detect_eng,dollar_tag,parse_pg_depend_rows,"CREATE TABLE ","ALTER TABLE ");
let(p1,e1)=(|p:&str,s:&str|p0(hf,p,s),|s:&str,k:&str|eh(p0(hf,"sql/e.sql",s),k));
assert_eq!(de("sql/timescale_ticks/a.sql","CREATE TABLE t(id INT);"),TsE);
assert_eq!(de("sql/p.sql","SELECT create_hypertable('t','ts');"),TsE);
assert_eq!(de("sql/p.sql","-- timescaledb"),TsE);assert_eq!(de("sql/p.sql","CREATE TABLE t(id INT);"),PgE);
assert_eq!(dt("DO $$ BEGIN"),Some(("$$".into(),true)));
assert_eq!(dt("DO $t$ x $t$;"),Some(("$t$".into(),false)));assert_eq!(dt("DO $t$ BEGIN"),Some(("$t$".into(),true)));
assert_eq!(sq("a'b"),"'a''b'");assert!(ensure_file(Path::new("no_wt79a.sql"),"T1","T2").is_err());
assert!(wt_slug("WT-").is_err());assert!(wt_slug("WT-79_A").is_err());
assert_eq!(wt_slug(&format!("WT-{}","A".repeat(24)))?,format!("wt{}","a".repeat(24)));
assert!(wt_slug(&format!("WT-{}","A".repeat(25))).is_err());
let tmp=tmpd("p")?;let ds=tmp.join("crates/d/src");
fs::create_dir_all(&ds)?;fs::create_dir_all(tmp.join("crates/d/tests"))?;fs::create_dir_all(tmp.join("sql"))?;
wr(&ds.join("a.rs"),"pub fn a(){}\n")?;wr(&ds.join("n.txt"),"x\n")?;wr(&tmp.join("crates/d/tests/t.rs"),"fn t(){}\n")?;
assert!(ensure_file(&ds,"T1","T2").is_err());
let rs=collect_ext(&tmp,"crates","rs")?;assert_eq!(rs.len(),1);assert!(rs[0].to_string_lossy().ends_with("a.rs"));
assert!(ppd(hf,"a","|p.t").is_err()&&ppd(hf,"a","p.v|").is_err()&&ppd(hf,"a","p.v|a|b").is_err());
assert_eq!(ppd(hf,"a","p.v|p.v\np.v|p.t")?.len(),1);
let pg=PgConnectionConfig::from_env();
assert!(load_existing_architecture_columns_from_pg(&pg,"BAD/ID").is_err()&&query_live_pg_depend_edges(&pg,"BAD/ID","a").is_err());
let col=|tb:&str,n:&str,t:&str,nu:bool,o:u32|AC{project_id:hf.into(),table_node_key:tb.into(),column_name:n.into(),data_type:t.into(),is_nullable:nu,ordinal_position:o,source_path:"sql/0.sql".into(),last_commit_sha:"a".into(),is_active:true};
let bc=vec![col("pg5442:h.t","id","INT",false,1),col("pg5442:h.t","k","TEXT",true,2)];
let ps=|p:&str,s:&str|psc(hf,&[(p,s)],"a",&bc);
let kr=ps("sql/1.sql",&format!("{ct}IF NOT EXISTS h.t(id TEXT,x BIGINT);{at}h.t ADD COLUMN IF NOT EXISTS id TEXT NOT NULL;{at}h.t DROP COLUMN IF EXISTS z;"))?;
assert!(hasc(&kr.columns,|c|c.column_name=="k")&&hasc(&kr.columns,|c|c.column_name=="id"&&c.data_type=="INT"));
let ov=ps("sql/1.sql",&format!("{ct}h.t(id BIGINT);{at}h.t ADD COLUMN id TEXT NOT NULL;"))?;
assert!(!hasc(&ov.columns,|c|c.column_name=="k")&&hasc(&ov.columns,|c|c.column_name=="id"&&c.data_type=="TEXT"&&!c.is_nullable));
assert!(ps("sql/2.sql",&format!("{at}h.t DROP COLUMN z;")).is_err());
let pk=p1("sql/pk.sql",&format!("{ct}h.p(id INT,tn TEXT,nt TEXT,cu TEXT UNIQUE,cc INT CHECK(cc>0),PRIMARY KEY(id,tn),UNIQUE(nt),CONSTRAINT ck CHECK(id>0));{at}h.p ADD COLUMN eid INT PRIMARY KEY;{at}h.p ALTER COLUMN nt SET DEFAULT 'x';"))?;
assert!(hc(&pk.columns,"id",false));assert!(hc(&pk.columns,"tn",false));assert!(hc(&pk.columns,"nt",true));assert!(hc(&pk.columns,"eid",false));assert!(hc(&pk.columns,"cu",true));
let pm=&pk.nodes[0].metadata;
assert_eq!(pm.get("unique:cu").map(String::as_str),Some("1"));assert_eq!(pm.get("check:cc").map(String::as_str),Some("1"));
assert_eq!(pm.get("unique:nt").map(String::as_str),Some("1"));assert_eq!(pm.get("check:table").map(String::as_str),Some("1"));
assert!(!pm.contains_key("unique:eid"));
let apk=p1("sql/apk.sql",&format!("{ct}h.q(id INT,code TEXT);{at}h.q ADD CONSTRAINT qp PRIMARY KEY(id);"))?;
assert!(hc(&apk.columns,"id",false));
assert!(e1(&format!("{ct}h.e1(id INT,PRIMARY KEY(g));"),"UNKNOWN_PK_COLUMN]"));
assert!(e1(&format!("{ct}h.e2(id INT,UNIQUE(g));"),"UNKNOWN_UNIQUE_COLUMN]"));
let e3=NodeCtx{p:hf,r:"sql/e3.sql",h:"0",s:"a",e:PgE,x:"pg5442"};
assert!(eh(SqlAcc::default().apply_constraint(&e3,"pg5442:h.e3",&TC::Index{display_as_key:false,name:None,index_type:None,columns:vec![]}),"UNSUPPORTED_CONSTRAINT]"));
assert!(eh(SqlAcc::default().col_opts(&e3,"pg5442:h.e3","x",&[COD{name:None,option:CO::Comment("c".into())}]),"UNSUPPORTED_COLUMN_OPTION]"));
assert!(e1(&format!("{ct}h.e4(id INT);{at}h.e4 RENAME COLUMN id TO i2;"),"UNSUPPORTED_ALTER_OP]"));
assert!(e1(&format!("{at}h.g ADD CONSTRAINT gp PRIMARY KEY(id);"),"UNKNOWN_TABLE]"));
assert!(e1(&format!("{ct}h.e6(id INT);{at}h.e6 ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY;"),"UNSUPPORTED_ALTER_COLUMN]"));
let(m1,m2)=("pg5442:h.mv1","pg5442:h.mv2");
let mvd=psc(hf,&[("sql/mv.sql","DROP MATERIALIZED VIEW IF EXISTS h.mv1 CASCADE;\nDROP MATERIALIZED VIEW IF EXISTS h.mv2;\nCREATE MATERIALIZED VIEW h.mv2 AS SELECT 1;")],"a",&[col(m1,"id","INT",false,1)])?;
assert!(nst(&mvd.nodes,m1,DM,Drp));assert!(hasc(&mvd.columns,|c|c.table_node_key==m1&&!c.is_active));assert!(nst(&mvd.nodes,m2,DM,Act));
assert!(e1("ALTER MATERIALIZED VIEW h.mv1 SET (fillfactor=80);","INVALID_DDL]"));
assert!(e1("DROP SCHEMA h CASCADE;","UNSUPPORTED_DROP]"));assert!(e1("ANALYZE h.a;","UNSUPPORTED_STATEMENT]"));assert!(p1("sql/e9.sql","ALTER VIEW h.v1 AS SELECT 1;").is_err());
wr(&ds.join("b.rs"),"use crate::a;\npub fn b(){}\n")?;assert!(gi(&tmp,None)?);
let(cfg,ic,ap,bt)=(cfg_of(&tmp),"--impact-check","crates/d/src/a.rs","rust:crates/d/src/b.rs");
let cli=|v:&[&str]|try_handle_cia_cli(&cfg,&vs(v));
let cv=|t:&str|cli(&[ic,"--wt-id","WT-79A","--paths",ap,"--verify","--verify-targets",t]);
assert!(!cli(&["--x"])?);assert!(cli(&[ic,"--paths",ap])?);assert!(cli(&[ic,"--paths"," , "]).is_err());
assert!(cv(" , ").is_err());assert!(eh(cv("rust:crates/d/src/no.rs"),"UNKNOWN_TARGET]"));
assert_eq!(count_passed_cargo_tests("test b::t1 ... ok\ntest foo_b::t2 ... ok\ntest b::t3 ... ignored\ntest b::t4 ... FAILED\n","test b::"),1);
wr(&tmp.join("Cargo.toml"),"[bad\n")?;assert!(eh(cv(bt),"TEST_FAILED]"));
wr(&tmp.join("Cargo.toml"),"[workspace]\nmembers=[\"crates/d\"]\nresolver=\"2\"\n")?;
wr(&tmp.join("crates/d/Cargo.toml"),"[package]\nname=\"w79a_m\"\nversion=\"0.1.0\"\nedition=\"2021\"\n")?;
wr(&ds.join("lib.rs"),"pub mod a;pub mod b;\n#[test] fn l(){}\n")?;
let rt=|s:&str|rust_target_test_args(&tmp,s);
assert_eq!(rt("crates/d/src/b.rs")?,(vs(&["test","-p","w79a_m","--lib","b::"]),"test b::".into()));
assert_eq!(rt("crates/d/src/lib.rs")?,(vs(&["test","-p","w79a_m","--lib"]),"test ".into()));
assert_eq!(rt("crates/d/src/main.rs")?,(vs(&["test","-p","w79a_m","--bin","w79a_m"]),"test ".into()));
assert!(rt("sql/s.sql").is_err());assert!(rt("crates/d/src/x.txt").is_err());assert!(rt("crates/d/src/tests/t.rs").is_err());
assert!(eh(cv(bt),"TARGET_UNVERIFIED]"));
wr(&ds.join("b.rs"),"use crate::a;\npub fn b(){a::a();}\n#[test] fn tb(){b();}\n")?;
let rv=run_cia_impact_check(&tmp,hf,Some("WT-79A"),&[ap.into()],&[],&BTreeSet::new())?;
let vm=|r:&CiaReport,d:bool|verify_cia_targets_machine(&tmp,r,&bs(&[bt]),d);
assert_eq!(vm(&rv,false)?,bs(&[bt]));
let mut rd=rv.clone();rd.items[0].boundary=CB::DbQuery;
assert!(eh(vm(&rd,false),"DBTEST_REQUIRED]"));assert_eq!(vm(&rd,true)?,bs(&[bt]));
let mut rsq=rv;rsq.items[0].target_path="sql/s.sql".into();
assert!(eh(vm(&rsq,false),"DBTEST_REQUIRED]"));assert_eq!(vm(&rsq,true)?,bs(&[bt]));
rm(&tmp);Ok(())
}
}
