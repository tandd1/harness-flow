//! @module: NAUTILUS_RUST_NODE
//! @pillar: P1_GOVERNANCE_AND_ARCHITECTURE_SSOT
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Universal Aerospace CIA Gate adapter combining `sqlparser` PostgreSQL DDL/view extraction, `syn` Rust ICD/SQL reference extraction, live `pg_depend` queries, `--impact-check` CLI, and fail-closed Gates A & B
//! @q2_coupling: Upstream(lifecycle.rs, git_worktree.rs, architecture_db_sync.rs) -> Downstream(harness_core_pure::cia_engine, sqlparser, syn, pg_store::PgExecutor)
//! @q3_bounds: Fail-closed on invalid SQL DDL, corrupt Graphify JSON, invalid report hashes, out-of-scope BREAKING targets (Gate A), and unresolved OPEN BREAKING checklist items (Gate B); bounded iterators only
//! @q4_test: crates/nautilus-rust-harness/src/cia_gate.rs::test_wt79a_cia_gate_sqlparser_syn_gates_and_rc3_yaml

use crate::architecture_db_sync::{PathProbeKind, probe_path_kind, read_head_commit_info};
use crate::config::{HarnessRuntimeConfig, PgConnectionConfig, get_arg_value};
use crate::pg_store::PgExecutor;
use anyhow::{Context, Result, anyhow, bail};
use harness_core_pure::architecture_ssot::{
    ArchitectureEdge, ArchitectureNode, EdgeKind, NodeKind, NodeStatus, StorageEngine,
    compute_ssot_fnv1a64_hex, validate_project_id, validate_safe_rel_path,
};
use harness_core_pure::cia_engine::{
    ArchitectureColumn, CiaReport, CiaSeverity, CiaStatus, compute_cia_report,
    compute_cia_report_hash, parse_graphify_rust_call_edges, render_vcrm_table,
};
use sqlparser::ast::{
    AlterColumnOperation, AlterTableOperation, ColumnOption, ObjectName, ObjectType, Query,
    SetExpr, Statement, TableConstraint, TableFactor, TableWithJoins,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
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
        tbl: &str,
        name: &str,
        dt: String,
        null: bool,
        ord: u32,
    ) -> Result<ArchitectureColumn> {
        let c = ArchitectureColumn {
            project_id: self.proj.into(),
            table_node_key: tbl.into(),
            column_name: name.into(),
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

fn mk_edge(
    proj: &str,
    from: &str,
    to: &str,
    kind: EdgeKind,
    ev: &str,
    sha: &str,
) -> ArchitectureEdge {
    ArchitectureEdge {
        project_id: proj.into(),
        from_node_key: from.into(),
        to_node_key: to.into(),
        edge_kind: kind,
        evidence_path: ev.into(),
        last_commit_sha: sha.into(),
        is_active: true,
    }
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
            } else if u.starts_with("CREATE MATERIALIZED VIEW IF NOT EXISTS ") {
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
                in_d = false;
                tag.clear();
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
    for j in &twj.joins {
        tables_factor(&j.relation, out);
    }
}

fn tables_set(e: &SetExpr, out: &mut BTreeSet<String>) {
    if let SetExpr::Select(s) = e {
        for twj in &s.from {
            tables_twj(twj, out);
        }
    } else if let SetExpr::Query(q) = e {
        tables_query(q, out);
    } else if let SetExpr::SetOperation { left, right, .. } = e {
        tables_set(left, out);
        tables_set(right, out);
    }
}

fn tables_query(q: &Query, out: &mut BTreeSet<String>) {
    if let Some(w) = &q.with {
        for cte in &w.cte_tables {
            tables_query(&cte.query, out);
        }
    }
    tables_set(&q.body, out);
}

/// Parses PostgreSQL DDL via `sqlparser` into table/view nodes, columns, and FK/view edges (`REQ-WT79A-03`).
pub fn parse_sql_schema_with_sqlparser(
    project_id: &str,
    rel_path: &str,
    sql_raw: &str,
    commit_sha: &str,
) -> Result<SqlAstSchemaExtract> {
    let proj = validate_project_id(project_id).map_err(|e| anyhow!("{e}"))?;
    let rel = validate_safe_rel_path(rel_path).map_err(|e| anyhow!("{e}"))?;
    let sha = commit_sha.trim();
    if sha.is_empty() {
        bail!("[CIA_SQL_EMPTY_COMMIT] commit_sha cannot be empty.");
    }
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
        .with_context(|| format!("[CIA_SQLPARSER_INVALID_DDL] Invalid PostgreSQL DDL `{rel}`"))?;
    let (mut nodes, mut cols, mut ords, mut edges) = (
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::<String, u32>::new(),
        BTreeSet::new(),
    );
    let p3 = Some("P3_PERSISTENCE_AND_STATE_STORAGE");

    for stmt in stmts {
        if let Statement::CreateTable(ct) = stmt {
            let key = ctx.key(&ct.name);
            nodes.insert(key.clone(), ctx.node(&key, NodeKind::DbTable, p3));
            for (i, c) in ct.columns.iter().enumerate() {
                let cn = c.name.value.trim().to_ascii_lowercase();
                let mut null = true;
                for o in &c.options {
                    if matches!(
                        o.option,
                        ColumnOption::NotNull
                            | ColumnOption::Unique {
                                is_primary: true,
                                ..
                            }
                    ) {
                        null = false;
                    } else if let ColumnOption::ForeignKey { foreign_table, .. } = &o.option {
                        edges.insert(ctx.edge(&key, &ctx.key(foreign_table), EdgeKind::ForeignKey));
                    }
                }
                let ord = u32::try_from(i + 1)
                    .map_err(|e| anyhow!("[CIA_COLUMN_ORDINAL_OVERFLOW] {e}"))?;
                ords.insert(key.clone(), ord);
                cols.insert(
                    (key.clone(), cn.clone()),
                    ctx.col(&key, &cn, c.data_type.to_string(), null, ord)?,
                );
            }
            for c in &ct.constraints {
                if let TableConstraint::ForeignKey { foreign_table, .. } = c {
                    edges.insert(ctx.edge(&key, &ctx.key(foreign_table), EdgeKind::ForeignKey));
                }
            }
        } else if let Statement::AlterTable {
            name, operations, ..
        } = stmt
        {
            let key = ctx.key(&name);
            for op in operations {
                if let AlterTableOperation::AddColumn { column_def: d, .. } = op {
                    let cn = d.name.value.trim().to_ascii_lowercase();
                    let null = !d
                        .options
                        .iter()
                        .any(|o| matches!(o.option, ColumnOption::NotNull));
                    let ord = ords.get(&key).copied().unwrap_or(0).saturating_add(1);
                    ords.insert(key.clone(), ord);
                    cols.insert(
                        (key.clone(), cn.clone()),
                        ctx.col(&key, &cn, d.data_type.to_string(), null, ord)?,
                    );
                } else if let AlterTableOperation::DropColumn { column_name, .. } = op {
                    if let Some(c) =
                        cols.get_mut(&(key.clone(), column_name.value.trim().to_ascii_lowercase()))
                    {
                        c.is_active = false;
                    }
                } else if let AlterTableOperation::AlterColumn {
                    column_name, op, ..
                } = op
                {
                    if let Some(c) =
                        cols.get_mut(&(key.clone(), column_name.value.trim().to_ascii_lowercase()))
                    {
                        if matches!(op, AlterColumnOperation::SetNotNull) {
                            c.is_nullable = false;
                        } else if matches!(op, AlterColumnOperation::DropNotNull) {
                            c.is_nullable = true;
                        } else if let AlterColumnOperation::SetDataType { data_type, .. } = op {
                            c.data_type = data_type.to_string();
                        }
                    }
                } else if let AlterTableOperation::AddConstraint(TableConstraint::ForeignKey {
                    foreign_table,
                    ..
                }) = op
                {
                    edges.insert(ctx.edge(&key, &ctx.key(&foreign_table), EdgeKind::ForeignKey));
                }
            }
        } else if let Statement::CreateView {
            name,
            materialized,
            query,
            ..
        } = stmt
        {
            let vk = ctx.key(&name);
            let kind = if materialized {
                NodeKind::DbMatview
            } else {
                NodeKind::DbView
            };
            nodes.insert(vk.clone(), ctx.node(&vk, kind, p3));
            let mut refs = BTreeSet::new();
            tables_query(&query, &mut refs);
            for r in refs {
                let to = format!("{}:{r}", ctx.pfx);
                if to != vk {
                    edges.insert(ctx.edge(&vk, &to, EdgeKind::DependsOnView));
                }
            }
        } else if let Statement::Drop {
            object_type: ObjectType::Table | ObjectType::View,
            names,
            ..
        } = stmt
        {
            for n in names {
                let key = ctx.key(&n);
                nodes.remove(&key);
                cols.retain(|(t, _), _| t != &key);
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
        for w in toks.windows(2) {
            let kind = match w[0].to_ascii_uppercase().as_str() {
                "FROM" | "JOIN" => EdgeKind::ReadsDb,
                "INTO" | "UPDATE" => EdgeKind::WritesDb,
                _ => continue,
            };
            if let Some(to) = known_tables_by_ident.get(&w[1].to_ascii_lowercase()) {
                edges.insert(mk_edge(&proj, &from, to, kind, &rel, commit_sha));
            }
        }
    }
    Ok(edges.into_iter().collect())
}

/// Parses `view_fqn|dep_fqn` lines from `pg_depend` into `DependsOnView` edges.
pub fn parse_pg_depend_rows(
    project_id: &str,
    commit_sha: &str,
    raw: &str,
) -> Result<Vec<ArchitectureEdge>> {
    let proj = validate_project_id(project_id).map_err(|e| anyhow!("{e}"))?;
    Ok(raw
        .lines()
        .filter_map(|l| l.trim().split_once('|'))
        .filter(|(v, d)| !v.is_empty() && !d.is_empty() && v != d)
        .map(|(v, d)| {
            mk_edge(
                &proj,
                &format!("pg5442:{}", v.to_ascii_lowercase()),
                &format!("pg5442:{}", d.to_ascii_lowercase()),
                EdgeKind::DependsOnView,
                "pg5442:pg_depend",
                commit_sha,
            )
        })
        .collect())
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
        .context("[CIA_PG_DEPEND_QUERY_FAILED] pg_depend query failed")?;
    parse_pg_depend_rows(&proj, commit_sha, &raw)
}

fn sq(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

/// Builds inner SQL statements for idempotent `harness.architecture_columns` sync (`REQ-WT79A-03`).
pub fn build_architecture_columns_upsert_statements(
    project_id: &str,
    columns: &[ArchitectureColumn],
) -> Result<String> {
    let proj = validate_project_id(project_id).map_err(|e| anyhow!("{e}"))?;
    let pq = sq(&proj);
    let mut out =
        format!("UPDATE harness.architecture_columns SET is_active=FALSE WHERE project_id={pq};\n");
    for c in columns {
        c.validate().map_err(|e| anyhow!("{e}"))?;
        if c.project_id != proj {
            bail!(
                "[CIA_COL_SQL_PROJECT_MISMATCH] `{}` != `{proj}`.",
                c.project_id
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
    let (mut cols, mut tbls, mut mods) = (Vec::new(), BTreeMap::new(), BTreeMap::new());
    for sp in sql_files {
        let rel = sp
            .strip_prefix(repo_root)
            .map_err(|_| anyhow!("[CIA_SQL_PATH_OUTSIDE_REPO] `{}`", sp.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        let ext = parse_sql_schema_with_sqlparser(
            project_id,
            &rel,
            &fs::read_to_string(sp)?,
            commit_sha,
        )?;
        for n in ext.nodes {
            nodes_by_key.entry(n.node_key.clone()).or_insert(n);
        }
        edges_set.extend(ext.edges);
        cols.extend(ext.columns);
    }
    for n in nodes_by_key
        .values()
        .filter(|n| n.status == NodeStatus::Active)
    {
        match n.node_kind {
            NodeKind::DbTable | NodeKind::DbView | NodeKind::DbMatview => {
                if let Some((_, fqn)) = n.node_key.split_once(':') {
                    tbls.insert(fqn.to_ascii_lowercase(), n.node_key.clone());
                    if let Some((_, s)) = fqn.split_once('.') {
                        tbls.entry(s.to_ascii_lowercase())
                            .or_insert_with(|| n.node_key.clone());
                    }
                }
            }
            NodeKind::RustModule => {
                if let Some(s) = Path::new(&n.source_path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    && s != "lib"
                    && s != "main"
                {
                    mods.insert(s.into(), n.node_key.clone());
                }
            }
            NodeKind::ConfigFile
            | NodeKind::Container
            | NodeKind::WorkflowFlow
            | NodeKind::SpecDoc => {}
        }
    }
    let gp = repo_root.join("graphify-out/graph.json");
    match probe_path_kind(&gp, "CIA_GRAPHIFY_STAT_FAILED")? {
        PathProbeKind::File => {
            edges_set.extend(
                parse_graphify_rust_call_edges(project_id, &fs::read_to_string(&gp)?, commit_sha)
                    .map_err(|e| anyhow!("{e}"))?,
            );
        }
        PathProbeKind::Missing => {}
        PathProbeKind::Dir | PathProbeKind::Other => bail!(
            "[CIA_GRAPHIFY_NON_FILE] `{}` must be a regular file.",
            gp.display()
        ),
    }
    let rpaths: Vec<String> = nodes_by_key
        .values()
        .filter(|n| n.node_kind == NodeKind::RustModule && n.status == NodeStatus::Active)
        .map(|n| n.source_path.clone())
        .collect();
    for rel in rpaths {
        let full = repo_root.join(&rel);
        if probe_path_kind(&full, "CIA_RUST_STAT_FAILED")? == PathProbeKind::File {
            edges_set.extend(extract_rust_sql_and_icd_edges(
                project_id,
                &rel,
                &fs::read_to_string(&full)?,
                commit_sha,
                &mods,
                &tbls,
            )?);
        }
    }
    Ok(cols)
}

fn collect_ext(root: &Path, sub: &str, ext: &str) -> Result<Vec<PathBuf>> {
    let base = root.join(sub);
    if probe_path_kind(&base, "CIA_SCAN_DIR_STAT_FAILED")? != PathProbeKind::Dir {
        return Ok(Vec::new());
    }
    let (mut stack, mut out) = (vec![base], Vec::new());
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir)? {
            let e = e?;
            let (p, ft) = (e.path(), e.file_type()?);
            if ft.is_dir() {
                let n = e.file_name();
                if n != "target" && n != ".git" && n != ".worktrees" {
                    stack.push(p);
                }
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
        bail!("[CIA_INVALID_WT_ID] `{t}` must start with `WT-`.");
    };
    if s.is_empty() || s.len() > 24 || !s.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("[CIA_INVALID_WT_ID] `{t}` must match `WT-<alnum>` (1..=24).");
    }
    Ok(format!("wt{}", s.to_ascii_lowercase()))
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
    let sha = if probe_path_kind(&repo_root.join(".git"), "CIA_GIT_STAT_FAILED")?
        == PathProbeKind::Missing
    {
        "0000000".into()
    } else {
        read_head_commit_info(repo_root)?.0
    };
    let (mut nodes_map, mut edges_set) = (BTreeMap::new(), BTreeSet::new());
    for rf in collect_ext(repo_root, "crates", "rs")? {
        let rel = rf
            .strip_prefix(repo_root)?
            .to_string_lossy()
            .replace('\\', "/");
        let key = format!("rust:{rel}");
        let h = compute_ssot_fnv1a64_hex(&fs::read(&rf)?);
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
    let nodes: Vec<_> = nodes_map.into_values().collect();
    let edges: Vec<_> = edges_set.into_iter().collect();
    let report = compute_cia_report(
        project_id,
        wt_id,
        touched_paths,
        allowed_paths,
        &nodes,
        &edges,
        verified_targets,
    )
    .map_err(|e| anyhow!("{e}"))?;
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

/// Gate A (`--preflight-wt`): halts if any `BREAKING` downstream target falls outside `allowed_paths`.
pub fn evaluate_preflight_cia_gate_a(
    repo_root: &Path,
    project_id: &str,
    wt_id: &str,
    target_files: &[String],
    allowed_paths: &[String],
) -> Result<Option<String>> {
    if target_files.is_empty() || allowed_paths.is_empty() {
        return Ok(None);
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
            "[CIA_SCOPE_INCOMPLETE] {} BREAKING target(s) outside allowed_paths: {}",
            rep.out_of_scope_breaking.len(),
            rep.out_of_scope_breaking.join(", ")
        )
    }))
}

/// Gate B (`Stage 1` & `--close-prepare`): blocks tampered or unresolved `BREAKING` CIA checklists.
pub fn evaluate_stage1_cia_gate_b(repo_root: &Path, wt_id: &str) -> Result<Option<String>> {
    let p = repo_root.join(format!(
        "docs/reports/cia_checklist_{}.json",
        wt_slug(wt_id)?
    ));
    match probe_path_kind(&p, "CIA_CHECKLIST_STAT_FAILED")? {
        PathProbeKind::Missing => return Ok(None),
        PathProbeKind::File => {}
        PathProbeKind::Dir | PathProbeKind::Other => bail!(
            "[CIA_CHECKLIST_NON_FILE] `{}` must be a regular file.",
            p.display()
        ),
    }
    let rep: CiaReport = serde_json::from_str(&fs::read_to_string(&p)?)
        .with_context(|| format!("[CIA_CHECKLIST_MALFORMED] Invalid JSON `{}`", p.display()))?;
    let exp = compute_cia_report_hash(
        &rep.project_id,
        rep.wt_id.as_deref(),
        &rep.touched_paths,
        &rep.items,
    )
    .map_err(|e| anyhow!("[CIA_CHECKLIST_HASH_ERROR] {e}"))?;
    if rep.report_hash != exp {
        return Ok(Some(format!(
            "[CIA_CHECKLIST_TAMPERED] `{}` hash mismatch.",
            p.display()
        )));
    }
    if rep.wt_id.as_deref() != Some(wt_id) {
        return Ok(Some(format!(
            "[CIA_CHECKLIST_WT_MISMATCH] `{:?}` != `{wt_id}`.",
            rep.wt_id
        )));
    }
    let open: Vec<String> = rep
        .items
        .iter()
        .filter(|i| {
            i.severity == CiaSeverity::Breaking
                && !matches!(i.status, CiaStatus::Verified | CiaStatus::Waived)
        })
        .map(|i| format!("{}:{}", i.cid, i.impacted_target))
        .collect();
    Ok((!open.is_empty()).then(|| {
        format!(
            "[CIA_CHECKLIST_UNRESOLVED] {} OPEN BREAKING item(s): {}",
            open.len(),
            open.join(", ")
        )
    }))
}

/// Fast-CLI handler for `--impact-check [--wt-id <WT>] [--paths a,b] [--json]`.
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
        bail!("[CIA_IMPACT_EMPTY_PATHS] Supply `--paths <rel1,rel2>` with `--impact-check`.");
    }
    let rep = run_cia_impact_check(
        &config.repo.repo_root,
        &config.repo.project_id,
        wt_id.as_deref(),
        &touched,
        &[],
        &BTreeSet::new(),
    )?;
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
    fn test_wt79a_cia_gate_sqlparser_syn_gates_and_rc3_yaml() -> Result<()> {
        // 1. sqlparser DDL extraction: CREATE TABLE + FK + ALTER TABLE + CREATE VIEW + DROP + real sql/08
        let ddl = r#"
            CREATE TABLE harness.alpha (
                id BIGINT PRIMARY KEY,
                name VARCHAR(64) NOT NULL
            );
            CREATE TABLE harness.beta (
                id BIGINT PRIMARY KEY,
                alpha_id BIGINT REFERENCES harness.alpha(id)
            );
            ALTER TABLE harness.beta ADD COLUMN note TEXT;
            ALTER TABLE harness.beta ALTER COLUMN note SET NOT NULL;
            ALTER TABLE harness.beta DROP COLUMN note;
            ALTER TABLE harness.beta SET (autovacuum_vacuum_scale_factor = 0.02);
            CREATE MATERIALIZED VIEW harness.mv_beta AS
                SELECT id FROM harness.beta
                WITH NO DATA;
            CREATE VIEW harness.v_beta AS
                SELECT b.id, a.name FROM harness.beta b JOIN harness.alpha a ON a.id = b.alpha_id;
        "#;
        let ts_ddl = r#"
            CREATE TABLE public.bars_1m (symbol TEXT NOT NULL);
            CREATE MATERIALIZED VIEW IF NOT EXISTS public.cagg_15m
            WITH (timescaledb.continuous) AS
                SELECT symbol FROM public.bars_1m;
        "#;
        let ts_ext = parse_sql_schema_with_sqlparser(
            "nautilus-rust-v2",
            "sql/timescale_ticks/test.sql",
            ts_ddl,
            "8432517",
        )?;
        assert!(ts_ext.nodes.iter().any(|n| {
            n.node_key == "ts5443:public.cagg_15m" && n.node_kind == NodeKind::DbMatview
        }));
        assert!(ts_ext.edges.iter().any(|e| {
            e.edge_kind == EdgeKind::DependsOnView
                && e.from_node_key == "ts5443:public.cagg_15m"
                && e.to_node_key == "ts5443:public.bars_1m"
        }));
        let ext = parse_sql_schema_with_sqlparser("harness-flow", "sql/test.sql", ddl, "8432517")?;
        assert!(
            ext.nodes
                .iter()
                .any(|n| n.node_key == "pg5442:harness.alpha" && n.node_kind == NodeKind::DbTable)
        );
        assert!(
            ext.nodes
                .iter()
                .any(|n| n.node_key == "pg5442:harness.v_beta" && n.node_kind == NodeKind::DbView)
        );
        assert!(
            ext.columns
                .iter()
                .any(|c| c.column_name == "name" && !c.is_nullable)
        );
        assert!(
            ext.columns
                .iter()
                .any(|c| c.column_name == "note" && !c.is_active)
        );
        assert!(ext.edges.iter().any(|e| {
            e.edge_kind == EdgeKind::ForeignKey
                && e.from_node_key == "pg5442:harness.beta"
                && e.to_node_key == "pg5442:harness.alpha"
        }));
        assert!(ext.edges.iter().any(|e| {
            e.edge_kind == EdgeKind::DependsOnView
                && e.from_node_key == "pg5442:harness.v_beta"
                && e.to_node_key == "pg5442:harness.alpha"
        }));

        // Fail-closed on invalid SQL DDL and empty commit
        assert!(
            parse_sql_schema_with_sqlparser(
                "harness-flow",
                "sql/bad.sql",
                "CREATE TABL ???;",
                "8432517"
            )
            .is_err()
        );
        assert!(parse_sql_schema_with_sqlparser("harness-flow", "sql/a.sql", ddl, "  ").is_err());

        // All real sql/*.sql migrations in harness-flow parse cleanly (including pg_dump \restrict & PL/pgSQL)
        let sql_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sql");
        let mut parsed_real_sql_count = 0usize;
        for entry in fs::read_dir(&sql_dir)? {
            let p = entry?.path();
            if p.extension().and_then(|e| e.to_str()) == Some("sql") {
                let fname = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown.sql");
                let raw = fs::read_to_string(&p)?;
                let _ = parse_sql_schema_with_sqlparser(
                    "harness-flow",
                    &format!("sql/{fname}"),
                    &raw,
                    "8432517",
                )?;
                parsed_real_sql_count += 1;
            }
        }
        assert!(
            parsed_real_sql_count >= 8,
            "expected >= 8 real sql/*.sql migrations parsed, got {parsed_real_sql_count}"
        );

        // Real sql/08 includes harness.architecture_columns
        let sql08_path = sql_dir.join("08_unified_living_architecture_ssot.sql");
        let sql08_raw = fs::read_to_string(&sql08_path)?;
        let ext08 = parse_sql_schema_with_sqlparser(
            "harness-flow",
            "sql/08_unified_living_architecture_ssot.sql",
            &sql08_raw,
            "8432517",
        )?;
        assert!(
            ext08
                .nodes
                .iter()
                .any(|n| n.node_key == "pg5442:harness.architecture_columns")
        );
        assert!(ext08.columns.iter().any(|c| c.table_node_key
            == "pg5442:harness.architecture_columns"
            && c.column_name == "ordinal_position"));

        // parse_pg_depend_rows unit check (valid + self-loop/malformed skipped)
        let pg_dep_edges = parse_pg_depend_rows(
            "harness-flow",
            "8432517",
            "harness.v_a|harness.tbl_a\nharness.self|harness.self\nbad_line\n",
        )?;
        assert_eq!(pg_dep_edges.len(), 1);
        assert_eq!(pg_dep_edges[0].edge_kind, EdgeKind::DependsOnView);

        // 2. Column upsert SQL valid + project mismatch fail-closed
        let col_sql = build_architecture_columns_upsert_statements("harness-flow", &ext08.columns)?;
        assert!(col_sql.contains("INSERT INTO harness.architecture_columns"));
        let mut wrong_col = ext08.columns[0].clone();
        wrong_col.project_id = "other-proj".into();
        assert!(
            build_architecture_columns_upsert_statements("harness-flow", &[wrong_col]).is_err()
        );

        // 3. syn Rust ICD + SQL literal extractor (both bare literals and format! macros)
        let rust_src = r#"
            use crate::pg_store::StateStore;
            fn run() {
                let _q1 = format!("SELECT id FROM harness.alpha WHERE id = {}", 1);
                let _q2 = "INSERT INTO harness.beta VALUES (1, 2)";
            }
        "#;
        let mut known_rust = BTreeMap::new();
        known_rust.insert(
            "pg_store".to_string(),
            "rust:crates/nautilus-rust-harness/src/pg_store.rs".to_string(),
        );
        let mut known_tbl = BTreeMap::new();
        known_tbl.insert(
            "harness.alpha".to_string(),
            "pg5442:harness.alpha".to_string(),
        );
        known_tbl.insert(
            "harness.beta".to_string(),
            "pg5442:harness.beta".to_string(),
        );
        let syn_edges = extract_rust_sql_and_icd_edges(
            "harness-flow",
            "crates/nautilus-rust-harness/src/demo.rs",
            rust_src,
            "8432517",
            &known_rust,
            &known_tbl,
        )?;
        assert!(syn_edges.iter().any(|e| e.edge_kind == EdgeKind::Calls));
        assert!(syn_edges.iter().any(|e| e.edge_kind == EdgeKind::ReadsDb));
        assert!(syn_edges.iter().any(|e| e.edge_kind == EdgeKind::WritesDb));

        // 4. Gate A & Gate B E2E on isolated temp repo
        let ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt79a_cia_gate_{}_{ns}", std::process::id()));
        fs::create_dir_all(tmp.join("sql"))?;
        fs::create_dir_all(tmp.join("crates/demo/src"))?;
        fs::write(tmp.join("sql/schema.sql"), ddl)?;
        fs::write(tmp.join("crates/demo/src/reader.rs"), rust_src)?;

        // Gate A catches out-of-scope BREAKING Rust reader when allowed_paths only covers sql/**
        let gate_a_err = evaluate_preflight_cia_gate_a(
            &tmp,
            "harness-flow",
            "WT-79A",
            &["sql/schema.sql".to_string()],
            &["sql/**".to_string()],
        )?;
        assert!(
            gate_a_err
                .as_deref()
                .is_some_and(|m| m.contains("[CIA_SCOPE_INCOMPLETE]")),
            "expected Gate A halt, got {gate_a_err:?}"
        );

        // Gate B catches OPEN BREAKING checklist item written by Gate A
        let gate_b_err = evaluate_stage1_cia_gate_b(&tmp, "WT-79A")?;
        assert!(
            gate_b_err
                .as_deref()
                .is_some_and(|m| m.contains("[CIA_CHECKLIST_UNRESOLVED]")),
            "expected Gate B block, got {gate_b_err:?}"
        );

        // Tampered report_hash fails closed
        let chk_path = tmp.join("docs/reports/cia_checklist_wt79a.json");
        let mut rep: CiaReport = serde_json::from_str(&fs::read_to_string(&chk_path)?)?;
        rep.report_hash = "deadbeef".to_string();
        fs::write(&chk_path, serde_json::to_string_pretty(&rep)?)?;
        let tamper_err = evaluate_stage1_cia_gate_b(&tmp, "WT-79A")?;
        assert!(
            tamper_err
                .as_deref()
                .is_some_and(|m| m.contains("[CIA_CHECKLIST_TAMPERED]"))
        );

        // Marking all items verified + valid hash clears Gate B
        for item in &mut rep.items {
            item.status = CiaStatus::Verified;
        }
        rep.unresolved_blocking.clear();
        rep.report_hash = compute_cia_report_hash(
            &rep.project_id,
            rep.wt_id.as_deref(),
            &rep.touched_paths,
            &rep.items,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        fs::write(&chk_path, serde_json::to_string_pretty(&rep)?)?;
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-79A")?.is_none());

        // Path-traversal wt_id and directory-replacing checklist fail closed
        assert!(evaluate_stage1_cia_gate_b(&tmp, "../evil").is_err());
        assert!(evaluate_stage1_cia_gate_b(&tmp, "WT-").is_err());
        let dir_chk = tmp.join("docs/reports/cia_checklist_wt99.json");
        fs::create_dir_all(&dir_chk)?;
        let dir_err = evaluate_stage1_cia_gate_b(&tmp, "WT-99")
            .expect_err("directory checklist must fail closed")
            .to_string();
        assert!(dir_err.contains("[CIA_CHECKLIST_NON_FILE]"));

        // 5. RC-3: Verify GHA mutate-shard timeout-minutes <= 20
        let wf_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.github/workflows/harness_flow_mutation_offload.yml");
        let wf_raw = fs::read_to_string(&wf_path)?;
        let mut in_mutate_shard = false;
        let mut found_timeout: Option<u32> = None;
        for line in wf_raw.lines() {
            if line.starts_with("  mutate-shard:") {
                in_mutate_shard = true;
                continue;
            }
            if in_mutate_shard && line.starts_with("  ") && !line.starts_with("    ") {
                break;
            }
            if in_mutate_shard && let Some(val) = line.trim().strip_prefix("timeout-minutes:") {
                found_timeout = val.trim().parse::<u32>().ok();
                break;
            }
        }
        assert!(
            found_timeout.is_some_and(|t| t > 0 && t <= 20),
            "RC-3 violated: mutate-shard timeout-minutes must be in 1..=20, got {found_timeout:?}"
        );

        if let Err(e) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {e}");
        }
        Ok(())
    }
}
