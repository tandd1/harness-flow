//! @module: HARNESS_CORE_PURE
//! @pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure zero-I/O Universal Aerospace CIA Engine, column SSOT model, reverse-BFS impact analyzer, compact VCRM checklist renderer, and Graphify Rust call-edge parser
//! @q2_coupling: Upstream(nautilus-rust-harness: cia_gate.rs, architecture_db_sync.rs) -> Downstream(harness_core_pure::architecture_ssot, std, serde, serde_json; zero I/O)
//! @q3_bounds: Zero I/O; zero extra deps; reverse BFS bounded strictly to depth <= 2; VCRM table <= 15 rows; fail-closed on empty keys, path traversal, invalid identifiers, or malformed Graphify JSON
//! @q4_test: crates/harness-core-pure/src/cia_engine.rs::test_wt79a_cia_engine_bfs_vcrm_and_graphify_invariants

use crate::architecture_ssot::{
    ArchitectureEdge, ArchitectureNode, EdgeKind, NodeKind, NodeStatus,
    compute_canonical_json_hash, validate_project_id, validate_safe_rel_path,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Maximum VCRM rows rendered in terminal output.
pub const MAX_VCRM_TABLE_ROWS: usize = 15;
/// Maximum reverse-BFS traversal depth (`d=1`, `d=2`).
pub const MAX_CIA_TRAVERSAL_DEPTH: u8 = 2;

/// Column metadata matching `harness.architecture_columns` (`REQ-WT79A-01`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ArchitectureColumn {
    /// Governing project ID.
    pub project_id: String,
    /// Parent table node key.
    pub table_node_key: String,
    /// Lowercase column name.
    pub column_name: String,
    /// Canonical SQL type string.
    pub data_type: String,
    /// Nullability flag.
    pub is_nullable: bool,
    /// 1-indexed ordinal position (`>= 1`).
    pub ordinal_position: u32,
    /// Relative DDL source path.
    pub source_path: String,
    /// Git commit SHA.
    pub last_commit_sha: String,
    /// Active schema flag.
    pub is_active: bool,
}

impl ArchitectureColumn {
    /// Validates `L5_FAIL_CLOSED` column invariants.
    pub fn validate(&self) -> Result<(), String> {
        validate_project_id(&self.project_id)?;
        if self.table_node_key.trim().is_empty() {
            return Err("[CIA_EMPTY_TABLE_KEY] empty.".into());
        }
        if !is_valid_sql_ident(&self.column_name) {
            return Err(format!("[CIA_INVALID_COLUMN_NAME] `{}`.", self.column_name));
        }
        if self.data_type.trim().is_empty() {
            return Err(format!("[CIA_EMPTY_DATA_TYPE] `{}`.", self.column_name));
        }
        if self.ordinal_position == 0 {
            return Err(format!(
                "[CIA_INVALID_ORDINAL] `{}` >= 1.",
                self.column_name
            ));
        }
        validate_safe_rel_path(&self.source_path)?;
        if self.last_commit_sha.trim().is_empty() {
            return Err("[CIA_EMPTY_COMMIT_SHA] empty.".into());
        }
        Ok(())
    }
}

/// Aerospace ICD coupling boundary (`REQ-WT79A-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CiaBoundary {
    /// Rust-to-Rust caller ICD.
    RustIcd,
    /// SQL table/column FK coupling.
    DbColumn,
    /// SQL view/matview dependency.
    DbView,
    /// Rust SQL query coupling.
    DbQuery,
    /// Config schema coupling.
    ConfigSchema,
    /// Operator surface (`:8089`/Telegram).
    ApiUi8089,
    /// Wire/WAL/Redis contract.
    WireContract,
    /// Docs/`@q2_coupling`/Rules SSOT.
    DocSsot,
}

impl CiaBoundary {
    /// Uppercase label for VCRM output.
    pub const fn label(self) -> &'static str {
        match self {
            Self::RustIcd => "RUST_ICD",
            Self::DbColumn => "DB_COLUMN",
            Self::DbView => "DB_VIEW",
            Self::DbQuery => "DB_QUERY",
            Self::ConfigSchema => "CONFIG_SCHEMA",
            Self::ApiUi8089 => "API_UI_8089",
            Self::WireContract => "WIRE_CONTRACT",
            Self::DocSsot => "DOC_SSOT",
        }
    }
}

/// Downstream CIA impact severity (`REQ-WT79A-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CiaSeverity {
    /// Direct breaking contract dependency.
    Breaking,
    /// Secondary contract sync item.
    ContractSync,
    /// Verification-only downstream target.
    VerifyOnly,
}

impl CiaSeverity {
    /// Uppercase label for VCRM output.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Breaking => "BREAKING",
            Self::ContractSync => "CONTRACT_SYNC",
            Self::VerifyOnly => "VERIFY_ONLY",
        }
    }
}

/// Machine-verified status of a VCRM row (`REQ-WT79A-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CiaStatus {
    /// Unresolved impact.
    Open,
    /// Machine-verified resolved.
    Verified,
    /// Owner-waived.
    Waived,
}

impl CiaStatus {
    /// Uppercase label for VCRM output.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Verified => "VERIFIED",
            Self::Waived => "WAIVED",
        }
    }
}

/// Deterministic VCRM integration checklist row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiaChecklistItem {
    /// Checklist ID (`CIA-01`, ...).
    pub cid: String,
    /// Coupling boundary.
    pub boundary: CiaBoundary,
    /// Upstream source path.
    pub source_path: String,
    /// Downstream node key.
    pub impacted_target: String,
    /// Downstream relative path.
    pub target_path: String,
    /// Traversal hop depth (`1..=2`).
    pub depth: u8,
    /// Impact severity.
    pub severity: CiaSeverity,
    /// Required action.
    pub required_action: String,
    /// Verification status.
    pub status: CiaStatus,
    /// Evidence note.
    pub evidence: String,
}

/// Complete deterministic CIA report persisted per worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiaReport {
    /// Optional worktree ID.
    pub wt_id: Option<String>,
    /// Project ID.
    pub project_id: String,
    /// Normalized touched paths.
    pub touched_paths: Vec<String>,
    /// Sorted VCRM items.
    pub items: Vec<CiaChecklistItem>,
    /// Out-of-scope `BREAKING` targets (Gate A).
    pub out_of_scope_breaking: Vec<String>,
    /// Unresolved `OPEN` `BREAKING` CIDs (Gate B).
    pub unresolved_blocking: Vec<String>,
    /// Tamper-evident canonical hash.
    pub report_hash: String,
}

fn is_valid_sql_ident(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty() && t.len() <= 128 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Matches a relative path against contract globs (`dir/**`, `dir/*`, or exact).
pub fn cia_path_matches_allowed(rel_path: &str, allowed_patterns: &[String]) -> bool {
    let n = rel_path.trim().replace('\\', "/");
    let n = n.strip_prefix("./").unwrap_or(&n);
    allowed_patterns.iter().any(|raw| {
        let p = raw.trim().replace('\\', "/");
        let p = p.strip_prefix("./").unwrap_or(&p);
        !p.is_empty()
            && (p == n
                || p.strip_suffix("/**")
                    .is_some_and(|x| n == x || n.starts_with(&format!("{x}/")))
                || p.strip_suffix("/*").is_some_and(|x| {
                    n.strip_prefix(&format!("{x}/"))
                        .is_some_and(|r| !r.contains('/'))
                })
                || (p.ends_with('/') && n.starts_with(p)))
    })
}

fn classify_edge(
    kind: EdgeKind,
    target: NodeKind,
    depth: u8,
) -> (CiaBoundary, CiaSeverity, &'static str) {
    let (b, act) = match kind {
        EdgeKind::Calls => (CiaBoundary::RustIcd, "Verify caller signature & tests"),
        EdgeKind::ReadsDb | EdgeKind::WritesDb => {
            (CiaBoundary::DbQuery, "Verify SQL columns & --dbtest-verify")
        }
        EdgeKind::DependsOnView => (CiaBoundary::DbView, "Verify view projection parity"),
        EdgeKind::ForeignKey => (CiaBoundary::DbColumn, "Verify FK type/nullability"),
        EdgeKind::Configures => (CiaBoundary::ConfigSchema, "Verify config serde keys"),
        EdgeKind::Supersedes => (CiaBoundary::DocSsot, "Verify tombstone parity"),
    };
    let sev = if depth <= 1 {
        match kind {
            EdgeKind::ReadsDb
            | EdgeKind::WritesDb
            | EdgeKind::DependsOnView
            | EdgeKind::ForeignKey => CiaSeverity::Breaking,
            EdgeKind::Calls if target == NodeKind::RustModule => CiaSeverity::Breaking,
            EdgeKind::Configures => CiaSeverity::ContractSync,
            EdgeKind::Calls | EdgeKind::Supersedes => CiaSeverity::VerifyOnly,
        }
    } else if matches!(
        kind,
        EdgeKind::DependsOnView | EdgeKind::ReadsDb | EdgeKind::WritesDb
    ) {
        CiaSeverity::ContractSync
    } else {
        CiaSeverity::VerifyOnly
    };
    (b, sev, act)
}

/// Computes tamper-evident hash binding `(project_id, wt_id, touched_paths, items)`.
pub fn compute_cia_report_hash(
    project_id: &str,
    wt_id: Option<&str>,
    touched_paths: &[String],
    items: &[CiaChecklistItem],
) -> Result<String, String> {
    compute_canonical_json_hash(&(project_id, wt_id, touched_paths, items))
}

/// Computes bounded reverse-BFS (`d=1`, `d=2`) Aerospace CIA report from architecture nodes & edges.
pub fn compute_cia_report(
    project_id: &str,
    wt_id: Option<&str>,
    touched_paths: &[String],
    allowed_paths: &[String],
    nodes: &[ArchitectureNode],
    edges: &[ArchitectureEdge],
    verified_target_paths: &BTreeSet<String>,
) -> Result<CiaReport, String> {
    let proj = validate_project_id(project_id)?;
    let mut touched_set = BTreeSet::new();
    for r in touched_paths {
        touched_set.insert(validate_safe_rel_path(r)?);
    }
    let norm_touched: Vec<String> = touched_set.iter().cloned().collect();

    let (mut by_key, mut by_path) = (BTreeMap::new(), BTreeMap::<&str, Vec<&str>>::new());
    for n in nodes.iter().filter(|n| n.status == NodeStatus::Active) {
        by_key.insert(n.node_key.as_str(), n);
        by_path
            .entry(n.source_path.as_str())
            .or_default()
            .push(n.node_key.as_str());
    }
    let mut rev: BTreeMap<&str, Vec<(&str, EdgeKind)>> = BTreeMap::new();
    for e in edges.iter().filter(|e| {
        e.is_active
            && e.from_node_key != e.to_node_key
            && by_key.contains_key(e.from_node_key.as_str())
            && by_key.contains_key(e.to_node_key.as_str())
    }) {
        rev.entry(&e.to_node_key)
            .or_default()
            .push((&e.from_node_key, e.edge_kind));
    }
    for v in rev.values_mut() {
        v.sort_unstable();
        v.dedup();
    }

    let (mut seeds, mut q, mut vis) = (BTreeSet::new(), VecDeque::new(), BTreeMap::new());
    for p in &norm_touched {
        for &k in by_path.get(p.as_str()).into_iter().flatten() {
            if seeds.insert(k) {
                vis.insert(k, 0u8);
                q.push_back((k, p.as_str(), 0u8));
            }
        }
    }
    let mut best: BTreeMap<&str, (u8, CiaSeverity, CiaBoundary, &str, &'static str)> =
        BTreeMap::new();
    while let Some((cur, orig, d)) = q.pop_front() {
        if d >= MAX_CIA_TRAVERSAL_DEPTH {
            continue;
        }
        let nd = d.saturating_add(1);
        for &(dep, ek) in rev.get(cur).into_iter().flatten() {
            let Some(dn) = by_key.get(dep) else { continue };
            if dep == cur || dn.source_path == orig {
                continue;
            }
            let (b, sev, act) = classify_edge(ek, dn.node_kind, nd);
            if best.get(dep).is_none_or(|p| (sev, nd) < (p.1, p.0)) {
                best.insert(dep, (nd, sev, b, orig, act));
            }
            if vis.get(dep).copied().is_none_or(|pd| nd < pd) {
                vis.insert(dep, nd);
                q.push_back((dep, orig, nd));
            }
        }
    }

    let mut rows: Vec<_> = best
        .into_iter()
        .filter_map(|(k, (d, s, b, o, a))| {
            by_key
                .get(k)
                .map(|n| (s, d, k, b, o, a, n.source_path.as_str()))
        })
        .collect();
    rows.sort_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));

    let (mut items, mut oos, mut unres) =
        (Vec::with_capacity(rows.len()), BTreeSet::new(), Vec::new());
    for (i, (sev, depth, dep, boundary, orig, act, tp)) in rows.into_iter().enumerate() {
        let cid = format!("CIA-{:02}", i + 1);
        let (status, ev) = if touched_set.contains(tp) {
            (CiaStatus::Verified, "Co-modified in worktree diff")
        } else if verified_target_paths.contains(tp) || verified_target_paths.contains(dep) {
            (
                CiaStatus::Verified,
                "Verified by compile/test/dbtest evidence",
            )
        } else {
            (
                CiaStatus::Open,
                "Awaiting co-update or machine verification",
            )
        };
        if sev == CiaSeverity::Breaking {
            if !allowed_paths.is_empty() && !cia_path_matches_allowed(tp, allowed_paths) {
                oos.insert(tp.into());
            }
            if status == CiaStatus::Open {
                unres.push(cid.clone());
            }
        }
        items.push(CiaChecklistItem {
            cid,
            boundary,
            source_path: orig.into(),
            impacted_target: dep.into(),
            target_path: tp.into(),
            depth,
            severity: sev,
            required_action: act.into(),
            status,
            evidence: ev.into(),
        });
    }
    let report_hash = compute_cia_report_hash(&proj, wt_id, &norm_touched, &items)?;
    Ok(CiaReport {
        wt_id: wt_id.map(str::to_string),
        project_id: proj,
        touched_paths: norm_touched,
        items,
        out_of_scope_breaking: oos.into_iter().collect(),
        unresolved_blocking: unres,
        report_hash,
    })
}

/// Renders a compact `<= 15`-row Aerospace VCRM table.
pub fn render_vcrm_table(report: &CiaReport) -> String {
    let mut out = format!(
        "[AEROSPACE_CIA_REPORT] project={} wt={} touched={} impacted={} out_of_scope={} unresolved_blocking={}\n",
        report.project_id,
        report.wt_id.as_deref().unwrap_or("AD_HOC"),
        report.touched_paths.len(),
        report.items.len(),
        report.out_of_scope_breaking.len(),
        report.unresolved_blocking.len(),
    );
    if report.items.is_empty() {
        out.push_str("  (no impacted targets)\n");
        return out;
    }
    out.push_str("| CID | Boundary | Depth | Severity | Status | Impacted Target |\n| :--- | :--- | :---: | :---: | :---: | :--- |\n");
    for i in report.items.iter().take(MAX_VCRM_TABLE_ROWS) {
        out.push_str(&format!(
            "| {} | {} | d={} | {} | {} | `{}` |\n",
            i.cid,
            i.boundary.label(),
            i.depth,
            i.severity.label(),
            i.status.label(),
            i.impacted_target
        ));
    }
    if report.items.len() > MAX_VCRM_TABLE_ROWS {
        out.push_str(&format!(
            "... (+{} more; see JSON)\n",
            report.items.len().saturating_sub(MAX_VCRM_TABLE_ROWS)
        ));
    }
    out
}

#[derive(Debug, Deserialize)]
struct GDoc {
    nodes: Vec<GNode>,
    links: Vec<GLink>,
}
#[derive(Debug, Deserialize)]
struct GNode {
    id: String,
    #[serde(default)]
    file_type: Option<String>,
    #[serde(default)]
    source_file: Option<String>,
    #[serde(default)]
    is_active: Option<bool>,
    #[serde(default)]
    status: Option<String>,
}
#[derive(Debug, Deserialize)]
struct GLink {
    source: String,
    target: String,
    #[serde(default)]
    relation: Option<String>,
}

/// Parses `graphify-out/graph.json` (pure Rust, zero C deps) into Rust `EdgeKind::Calls` edges.
pub fn parse_graphify_rust_call_edges(
    project_id: &str,
    graph_json_raw: &str,
    commit_sha: &str,
) -> Result<Vec<ArchitectureEdge>, String> {
    let proj = validate_project_id(project_id)?;
    let sha = commit_sha.trim();
    if sha.is_empty() {
        return Err("[CIA_GRAPHIFY_EMPTY_COMMIT] commit_sha cannot be empty.".into());
    }
    let doc: GDoc = serde_json::from_str(graph_json_raw)
        .map_err(|e| format!("[CIA_GRAPHIFY_JSON_INVALID] {e}"))?;
    let mut files = BTreeMap::new();
    for n in &doc.nodes {
        let active = n.is_active.unwrap_or(true)
            && n.status
                .as_deref()
                .is_none_or(|s| s.eq_ignore_ascii_case("active"));
        if active
            && n.file_type.as_deref() == Some("code")
            && let Some(raw) = n.source_file.as_deref()
        {
            let norm = raw.trim().replace('\\', "/");
            if norm.ends_with(".rs") && norm.starts_with("crates/") {
                files.insert(n.id.as_str(), validate_safe_rel_path(&norm)?);
            }
        }
    }
    let mut edges = BTreeSet::new();
    for l in &doc.links {
        if matches!(
            l.relation.as_deref().unwrap_or(""),
            "calls" | "imports_from" | "depends_on" | "references"
        ) && let (Some(f), Some(t)) =
            (files.get(l.source.as_str()), files.get(l.target.as_str()))
            && f != t
        {
            edges.insert(ArchitectureEdge {
                project_id: proj.clone(),
                from_node_key: format!("rust:{f}"),
                to_node_key: format!("rust:{t}"),
                edge_kind: EdgeKind::Calls,
                evidence_path: f.clone(),
                last_commit_sha: sha.into(),
                is_active: true,
            });
        }
    }
    Ok(edges.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::architecture_ssot::StorageEngine;

    #[rustfmt::skip]
    fn mk_node(key: &str, kind: NodeKind, path: &str) -> ArchitectureNode {
        ArchitectureNode { project_id: "harness-flow".into(), node_key: key.into(), node_kind: kind, storage_engine: if kind == NodeKind::RustModule { StorageEngine::None } else { StorageEngine::Postgres5442 }, pillar: None, source_path: path.into(), status: NodeStatus::Active, introduced_wt: None, retired_wt: None, superseded_by_key: None, archive_reason: None, source_hash: "abcd1234".into(), last_commit_sha: "8432517".into(), metadata: BTreeMap::new() }
    }

    #[rustfmt::skip]
    fn mk_edge(from: &str, to: &str, kind: EdgeKind, ev: &str) -> ArchitectureEdge {
        ArchitectureEdge { project_id: "harness-flow".into(), from_node_key: from.into(), to_node_key: to.into(), edge_kind: kind, evidence_path: ev.into(), last_commit_sha: "8432517".into(), is_active: true }
    }

    #[test]
    fn test_wt79a_cia_engine_bfs_vcrm_and_graphify_invariants() {
        // 1. ArchitectureColumn validation (positive + negative guards)
        let valid_col = ArchitectureColumn {
            project_id: "harness-flow".into(),
            table_node_key: "pg5442:harness.architecture_nodes".into(),
            column_name: "node_key".into(),
            data_type: "VARCHAR(255)".into(),
            is_nullable: false,
            ordinal_position: 1,
            source_path: "sql/08_unified_living_architecture_ssot.sql".into(),
            last_commit_sha: "8432517".into(),
            is_active: true,
        };
        assert!(valid_col.validate().is_ok());

        let mut bad_col = valid_col.clone();
        bad_col.ordinal_position = 0;
        assert!(bad_col.validate().is_err());

        let mut bad_ident = valid_col.clone();
        bad_ident.column_name = "bad;DROP".into();
        assert!(bad_ident.validate().is_err());

        let mut empty_tbl = valid_col.clone();
        empty_tbl.table_node_key = "   ".into();
        assert!(empty_tbl.validate().is_err());

        let mut empty_dt = valid_col.clone();
        empty_dt.data_type = String::new();
        assert!(empty_dt.validate().is_err());

        let mut empty_sha = valid_col;
        empty_sha.last_commit_sha = String::new();
        assert!(empty_sha.validate().is_err());

        // 2. Reverse BFS d=1 (BREAKING) + d=2 (CONTRACT_SYNC/VERIFY_ONLY) + Gate A & Gate B
        let nodes = vec![
            mk_node(
                "pg5442:harness.worktree_cards",
                NodeKind::DbTable,
                "sql/01_harness.sql",
            ),
            mk_node(
                "pg5442:harness.v_active_cards",
                NodeKind::DbView,
                "sql/02_views.sql",
            ),
            mk_node(
                "rust:crates/nautilus-rust-harness/src/pg_store.rs",
                NodeKind::RustModule,
                "crates/nautilus-rust-harness/src/pg_store.rs",
            ),
            mk_node(
                "rust:crates/nautilus-rust-harness/src/lifecycle.rs",
                NodeKind::RustModule,
                "crates/nautilus-rust-harness/src/lifecycle.rs",
            ),
        ];
        let edges = vec![
            mk_edge(
                "pg5442:harness.v_active_cards",
                "pg5442:harness.worktree_cards",
                EdgeKind::DependsOnView,
                "sql/02_views.sql",
            ),
            mk_edge(
                "rust:crates/nautilus-rust-harness/src/pg_store.rs",
                "pg5442:harness.worktree_cards",
                EdgeKind::ReadsDb,
                "crates/nautilus-rust-harness/src/pg_store.rs",
            ),
            mk_edge(
                "rust:crates/nautilus-rust-harness/src/lifecycle.rs",
                "rust:crates/nautilus-rust-harness/src/pg_store.rs",
                EdgeKind::Calls,
                "crates/nautilus-rust-harness/src/lifecycle.rs",
            ),
        ];

        let touched = vec!["sql/01_harness.sql".to_string()];
        let narrow_allowed = vec!["sql/**".to_string()];
        let rep_res = compute_cia_report(
            "harness-flow",
            Some("WT-79A"),
            &touched,
            &narrow_allowed,
            &nodes,
            &edges,
            &BTreeSet::new(),
        );
        assert!(rep_res.is_ok());
        let Ok(rep) = rep_res else {
            return;
        };
        assert_eq!(rep.items.len(), 3);
        assert_eq!(
            rep.out_of_scope_breaking,
            vec!["crates/nautilus-rust-harness/src/pg_store.rs".to_string()]
        );
        assert_eq!(rep.unresolved_blocking.len(), 2);
        let tbl = render_vcrm_table(&rep);
        assert!(tbl.contains("AEROSPACE_CIA_REPORT"));
        assert!(tbl.contains("BREAKING"));
        assert!(tbl.contains("DB_VIEW"));
        assert!(tbl.contains("DB_QUERY"));

        // Marking direct dependents verified clears Gate B blockers
        let mut verified = BTreeSet::new();
        verified.insert("sql/02_views.sql".to_string());
        verified.insert("crates/nautilus-rust-harness/src/pg_store.rs".to_string());
        let wide_allowed = vec!["sql/**".to_string(), "crates/**".to_string()];
        let rep_ok_res = compute_cia_report(
            "harness-flow",
            Some("WT-79A"),
            &touched,
            &wide_allowed,
            &nodes,
            &edges,
            &verified,
        );
        assert!(rep_ok_res.is_ok());
        let Ok(rep_ok) = rep_ok_res else {
            return;
        };
        assert!(rep_ok.out_of_scope_breaking.is_empty());
        assert!(rep_ok.unresolved_blocking.is_empty());

        // Path glob helper checks
        assert!(cia_path_matches_allowed("sql/01.sql", &["sql/*".into()]));
        assert!(!cia_path_matches_allowed(
            "sql/sub/01.sql",
            &["sql/*".into()]
        ));
        assert!(cia_path_matches_allowed(
            "sql/sub/01.sql",
            &["sql/**".into()]
        ));

        // 3. Graphify JSON pure parser (active vs inactive/archived + fail-closed invalid)
        let graph_json = r#"{
          "nodes": [
            {"id": "n1", "file_type": "code", "source_file": "crates/nautilus-rust-harness/src/lifecycle.rs", "is_active": true, "status": "ACTIVE"},
            {"id": "n2", "file_type": "code", "source_file": "crates/nautilus-rust-harness/src/pg_store.rs"},
            {"id": "n3", "file_type": "document", "source_file": "docs/README.md"},
            {"id": "n4", "file_type": "code", "source_file": "crates/nautilus-rust-harness/src/retired.rs", "is_active": false},
            {"id": "n5", "file_type": "code", "source_file": "crates/nautilus-rust-harness/src/archived.rs", "status": "ARCHIVED"}
          ],
          "links": [
            {"source": "n1", "target": "n2", "relation": "calls"},
            {"source": "n1", "target": "n1", "relation": "calls"},
            {"source": "n1", "target": "n3", "relation": "references"},
            {"source": "n1", "target": "n4", "relation": "calls"},
            {"source": "n1", "target": "n5", "relation": "calls"},
            {"source": "n2", "target": "n1", "relation": "contains"}
          ]
        }"#;
        let call_res = parse_graphify_rust_call_edges("harness-flow", graph_json, "8432517");
        assert!(call_res.is_ok());
        let Ok(call_edges) = call_res else {
            return;
        };
        assert_eq!(call_edges.len(), 1);
        assert_eq!(call_edges[0].edge_kind, EdgeKind::Calls);
        assert_eq!(
            call_edges[0].from_node_key,
            "rust:crates/nautilus-rust-harness/src/lifecycle.rs"
        );
        assert_eq!(
            call_edges[0].to_node_key,
            "rust:crates/nautilus-rust-harness/src/pg_store.rs"
        );

        assert!(parse_graphify_rust_call_edges("harness-flow", "{bad json", "8432517").is_err());
        assert!(parse_graphify_rust_call_edges("harness-flow", graph_json, "   ").is_err());
    }

    #[test]
    #[rustfmt::skip]
    fn test_wt79a_cia_engine_mut_boundaries() {
        assert_eq!((CiaStatus::Open.label(), CiaStatus::Verified.label(), CiaStatus::Waived.label()), ("OPEN", "VERIFIED", "WAIVED"));
        assert!(cia_path_matches_allowed("crates/a.rs", &["crates/".into()]) && !cia_path_matches_allowed("docs/a.md", &["crates/".into()]));
        let (c, r, o, z) = ("crates/a/src/c.rs", "crates/a/src/r.rs", "crates/a/src/o.rs", "crates/a/src/z.rs");
        let (kc, kr, ko, kz, kg) = ("rust:crates/a/src/c.rs", "rust:crates/a/src/r.rs", "rust:crates/a/src/o.rs", "rust:crates/a/src/z.rs", "cfg:configs/x.toml");
        let mut arch = mk_node(kz, NodeKind::RustModule, z); arch.status = NodeStatus::Archived;
        let ns = vec![mk_node(kc, NodeKind::RustModule, c), mk_node(kr, NodeKind::RustModule, r), mk_node(kg, NodeKind::ConfigFile, "configs/x.toml"), mk_node("rust:crates/a/src/c2.rs", NodeKind::RustModule, c), mk_node(ko, NodeKind::RustModule, o), arch];
        let mut off_e = mk_edge(ko, kc, EdgeKind::Calls, o); off_e.is_active = false;
        let es = vec![mk_edge(kr, kc, EdgeKind::Calls, r), mk_edge(kg, kc, EdgeKind::Calls, "configs/x.toml"), mk_edge("rust:crates/a/src/c2.rs", kc, EdgeKind::Calls, c), mk_edge(kc, kc, EdgeKind::Calls, c), off_e, mk_edge(kz, kc, EdgeKind::Calls, z), mk_edge(kr, "rust:crates/a/src/g.rs", EdgeKind::Calls, r)];
        let rep = compute_cia_report("harness-flow", Some("WT-79A"), &[c.into()], &[], &ns, &es, &BTreeSet::new()).expect("r");
        assert_eq!(rep.items.len(), 2);
        assert_eq!(rep.items[0].severity, CiaSeverity::Breaking);
        assert_eq!(rep.items[1].severity, CiaSeverity::VerifyOnly);
        let h2 = compute_cia_report_hash("harness-flow", Some("WT-79A"), &rep.touched_paths, &[]).expect("h2");
        assert!(!rep.report_hash.is_empty() && rep.report_hash != "xyzzy" && rep.report_hash != h2);
        let mut r15 = rep.clone(); r15.items = (0..MAX_VCRM_TABLE_ROWS).map(|_| rep.items[0].clone()).collect();
        assert!(!render_vcrm_table(&rep).contains("... (+") && !render_vcrm_table(&r15).contains("... (+"));
        r15.items.push(rep.items[0].clone());
        assert!(render_vcrm_table(&r15).contains("... (+1 more; see JSON)"));
        let g = r#"{"nodes":[{"id":"a","file_type":"code","source_file":"crates/x/src/a.rs"},{"id":"b","file_type":"code","source_file":"scripts/b.rs"},{"id":"c","file_type":"code","source_file":"crates/x/Cargo.toml"}],"links":[{"source":"a","target":"b","relation":"calls"},{"source":"a","target":"c","relation":"calls"}]}"#;
        assert!(parse_graphify_rust_call_edges("harness-flow", g, "8432517").expect("g").is_empty());
    }
}
