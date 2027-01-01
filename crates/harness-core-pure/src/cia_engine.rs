//! @module: HARNESS_CORE_PURE
//! @pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure zero-I/O Aerospace CIA Engine, column SSOT, reverse-BFS (d<=2), VCRM, and Graphify parser
//! @q2_coupling: Upstream(nautilus-rust-harness: cia_gate.rs, architecture_db_sync.rs) -> Downstream(architecture_ssot, std, serde)
//! @q3_bounds: Zero I/O; zero extra deps; BFS d<=2; VCRM <=15 rows; fail-closed on invalid keys/idents/paths/JSON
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

/// Column metadata for `harness.architecture_columns` (`REQ-WT79A-01`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ArchitectureColumn {
    /// Project ID.
    pub project_id: String,
    /// Table node key.
    pub table_node_key: String,
    /// Column name.
    pub column_name: String,
    /// SQL data type.
    pub data_type: String,
    /// Nullability.
    pub is_nullable: bool,
    /// 1-based ordinal.
    pub ordinal_position: u32,
    /// DDL path.
    pub source_path: String,
    /// Commit SHA.
    pub last_commit_sha: String,
    /// Active flag.
    pub is_active: bool,
}

impl ArchitectureColumn {
    /// Validates `L5_FAIL_CLOSED` column invariants.
    pub fn validate(&self) -> Result<(), String> {
        validate_project_id(&self.project_id)?;
        if self.table_node_key.trim().is_empty() || self.table_node_key.len() > 255 {
            return Err("[CIA_EMPTY_TABLE_KEY] empty or >255.".into());
        }
        if !vid(&self.column_name) {
            return Err(format!("[CIA_INVALID_COLUMN_NAME] `{}`.", self.column_name));
        }
        if self.data_type.trim().is_empty() || self.data_type.len() > 128 {
            return Err(format!("[CIA_EMPTY_DATA_TYPE] `{}`.", self.column_name));
        }
        if self.ordinal_position == 0 {
            return Err(format!(
                "[CIA_INVALID_ORDINAL] `{}` >= 1.",
                self.column_name
            ));
        }
        validate_safe_rel_path(&self.source_path)?;
        if self.last_commit_sha.trim().is_empty() || self.last_commit_sha.len() > 64 {
            return Err("[CIA_EMPTY_COMMIT_SHA] empty or >64.".into());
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

fn vid(raw: &str) -> bool {
    let b = raw.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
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

fn ce(
    kind: EdgeKind,
    cur: &str,
    target: NodeKind,
    depth: u8,
) -> (CiaBoundary, CiaSeverity, &'static str) {
    if cur.starts_with("api8089:") || cur.starts_with("tg:") {
        let sev = if depth <= 1 {
            CiaSeverity::Breaking
        } else {
            CiaSeverity::ContractSync
        };
        return (
            CiaBoundary::ApiUi8089,
            sev,
            "Verify :8089 route / Telegram DTO parity",
        );
    }
    if cur.starts_with("wire:") || cur.starts_with("wal:") || cur.starts_with("redis:") {
        let sev = if depth <= 1 {
            CiaSeverity::Breaking
        } else {
            CiaSeverity::ContractSync
        };
        return (
            CiaBoundary::WireContract,
            sev,
            "Verify wire/WAL/Redis contract parity",
        );
    }
    let (b, act) = if cur.starts_with("doct:") || target == NodeKind::SpecDoc {
        let sev = if depth <= 1 {
            CiaSeverity::ContractSync
        } else {
            CiaSeverity::VerifyOnly
        };
        return (
            CiaBoundary::DocSsot,
            sev,
            "Verify @q2_coupling / Doct SSOT parity",
        );
    } else {
        match kind {
            EdgeKind::Calls => (CiaBoundary::RustIcd, "Verify caller signature & tests"),
            EdgeKind::ReadsDb | EdgeKind::WritesDb => {
                (CiaBoundary::DbQuery, "Verify SQL columns & --dbtest-verify")
            }
            EdgeKind::DependsOnView => (CiaBoundary::DbView, "Verify view projection parity"),
            EdgeKind::ForeignKey => (CiaBoundary::DbColumn, "Verify FK type/nullability"),
            EdgeKind::Configures => (CiaBoundary::ConfigSchema, "Verify config serde keys"),
            EdgeKind::Supersedes => (
                CiaBoundary::DocSsot,
                "Verify @q2_coupling / Doct SSOT parity",
            ),
        }
    };
    let sev = if depth <= 1 {
        match kind {
            EdgeKind::ReadsDb
            | EdgeKind::WritesDb
            | EdgeKind::DependsOnView
            | EdgeKind::ForeignKey => CiaSeverity::Breaking,
            EdgeKind::Calls if target == NodeKind::RustModule => CiaSeverity::Breaking,
            EdgeKind::Configures | EdgeKind::Supersedes => CiaSeverity::ContractSync,
            EdgeKind::Calls => CiaSeverity::VerifyOnly,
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
    let mut ts = BTreeSet::new();
    for r in touched_paths {
        ts.insert(validate_safe_rel_path(r)?);
    }
    let nt: Vec<String> = ts.iter().cloned().collect();

    let (mut bk, mut tr, mut bp) = (
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::<&str, Vec<&str>>::new(),
    );
    for n in nodes {
        if n.status == NodeStatus::Active {
            bk.insert(n.node_key.as_str(), n);
            bp.entry(n.source_path.as_str())
                .or_default()
                .push(n.node_key.as_str());
        } else if ts.contains(n.source_path.as_str()) {
            tr.insert(n.node_key.as_str(), n);
            bp.entry(n.source_path.as_str())
                .or_default()
                .push(n.node_key.as_str());
        }
    }
    let mut rev: BTreeMap<&str, Vec<(&str, EdgeKind)>> = BTreeMap::new();
    for e in edges.iter().filter(|e| {
        e.is_active
            && e.from_node_key != e.to_node_key
            && bk.contains_key(e.from_node_key.as_str())
            && (bk.contains_key(e.to_node_key.as_str()) || tr.contains_key(e.to_node_key.as_str()))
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
    for p in &nt {
        for &k in bp.get(p.as_str()).into_iter().flatten() {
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
            let Some(dn) = bk.get(dep) else { continue };
            if dep == cur || dn.source_path == orig {
                continue;
            }
            let (b, sev, act) = ce(ek, cur, dn.node_kind, nd);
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
            bk.get(k)
                .map(|n| (s, d, k, b, o, a, n.source_path.as_str()))
        })
        .collect();
    rows.sort_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));

    let (mut items, mut oos, mut unres) =
        (Vec::with_capacity(rows.len()), BTreeSet::new(), Vec::new());
    for (i, (sev, depth, dep, boundary, orig, act, tp)) in rows.into_iter().enumerate() {
        let cid = format!("CIA-{:02}", i + 1);
        let (status, ev) = if ts.contains(tp) {
            (CiaStatus::Verified, "Co-modified")
        } else if verified_target_paths.contains(tp) || verified_target_paths.contains(dep) {
            (CiaStatus::Verified, "Machine-verified")
        } else {
            (CiaStatus::Open, "Pending")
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
    let report_hash = compute_cia_report_hash(&proj, wt_id, &nt, &items)?;
    Ok(CiaReport {
        wt_id: wt_id.map(str::to_string),
        project_id: proj,
        touched_paths: nt,
        items,
        out_of_scope_breaking: oos.into_iter().collect(),
        unresolved_blocking: unres,
        report_hash,
    })
}

/// Renders a compact `<= 15`-row Aerospace VCRM table.
pub fn render_vcrm_table(r: &CiaReport) -> String {
    let mut out = format!(
        "[AEROSPACE_CIA_REPORT] project={} wt={} touched={} impacted={} out_of_scope={} unresolved_blocking={}\n",
        r.project_id,
        r.wt_id.as_deref().unwrap_or("AD_HOC"),
        r.touched_paths.len(),
        r.items.len(),
        r.out_of_scope_breaking.len(),
        r.unresolved_blocking.len(),
    );
    if r.items.is_empty() {
        out.push_str("  (no impacted targets)\n");
        return out;
    }
    out.push_str("| CID | Boundary | Depth | Severity | Status | Impacted Target |\n| :--- | :--- | :---: | :---: | :---: | :--- |\n");
    for i in r.items.iter().take(MAX_VCRM_TABLE_ROWS) {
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
    if r.items.len() > MAX_VCRM_TABLE_ROWS {
        out.push_str(&format!(
            "... (+{} more; see JSON)\n",
            r.items.len().saturating_sub(MAX_VCRM_TABLE_ROWS)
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
    relation: String,
}

const CR: &[&str] = &["calls", "imports_from", "depends_on", "references"];
const SR: &str = "contains method case_of defines implements inherits extends uses mentions imports re_exports dispatches_to same_type_as rationale_for semantically_similar_to conceptually_related_to shares_data_with";

/// Parses `graphify-out/graph.json` into Rust `EdgeKind::Calls` edges, requiring explicit membership in `active_rust_nodes`.
pub fn parse_graphify_rust_call_edges(
    pid: &str,
    raw_json: &str,
    sha: &str,
    active: &BTreeSet<String>,
) -> Result<Vec<ArchitectureEdge>, String> {
    let (proj, sha) = (validate_project_id(pid)?, sha.trim());
    if sha.is_empty() {
        return Err("[CIA_GRAPHIFY_EMPTY_COMMIT]".into());
    }
    let doc: GDoc =
        serde_json::from_str(raw_json).map_err(|e| format!("[CIA_GRAPHIFY_JSON_INVALID] {e}"))?;
    let mut files = BTreeMap::new();
    for n in &doc.nodes {
        let id = n.id.trim();
        if id.is_empty() || n.status.as_deref().is_some_and(|s| s.trim().is_empty()) {
            return Err("[CIA_GRAPHIFY_INVALID_NODE]".into());
        }
        let act = n.is_active != Some(false)
            && n.status
                .as_deref()
                .is_none_or(|s| s.trim().eq_ignore_ascii_case("active"));
        if act
            && n.file_type.as_deref() == Some("code")
            && let Some(raw) = n.source_file.as_deref()
        {
            let norm = raw.trim().replace('\\', "/");
            if norm.ends_with(".rs") && norm.starts_with("crates/") {
                let safe = validate_safe_rel_path(&norm)?;
                if active.contains(&format!("rust:{safe}")) {
                    files.insert(id, safe);
                }
            }
        }
    }
    let mut edges = BTreeSet::new();
    for l in &doc.links {
        let (src, tgt, rel) = (l.source.trim(), l.target.trim(), l.relation.trim());
        if src.is_empty() || tgt.is_empty() {
            return Err("[CIA_GRAPHIFY_INVALID_LINK]".into());
        }
        let is_call = if CR.contains(&rel) {
            true
        } else if SR.split_ascii_whitespace().any(|r| r == rel) {
            false
        } else {
            return Err(format!("[CIA_GRAPHIFY_INVALID_RELATION] `{rel}`."));
        };
        if is_call
            && let (Some(f), Some(t)) = (files.get(src), files.get(tgt))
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
#[rustfmt::skip]
mod tests {
use super::*;
use crate::architecture_ssot::StorageEngine as SE;
use CiaSeverity as Sv;
use EdgeKind as EK;
use NodeKind as NK;
fn mn(k:&str,d:NK,p:&str)->ArchitectureNode{
ArchitectureNode{project_id:"harness-flow".into(),node_key:k.into(),node_kind:d,storage_engine:if d==NK::RustModule{SE::None}else{SE::Postgres5442},pillar:None,source_path:p.into(),status:NodeStatus::Active,introduced_wt:None,retired_wt:None,superseded_by_key:None,archive_reason:None,source_hash:"abcd1234".into(),last_commit_sha:"8432517".into(),metadata:BTreeMap::new()}
}
fn me(f:&str,t:&str,k:EK,e:&str)->ArchitectureEdge{
ArchitectureEdge{project_id:"harness-flow".into(),from_node_key:f.into(),to_node_key:t.into(),edge_kind:k,evidence_path:e.into(),last_commit_sha:"8432517".into(),is_active:true}
}
#[test]
fn test_wt79a_cia_engine_bfs_vcrm_and_graphify_invariants(){
let(p,h)=("harness-flow","8432517");
let vc=ArchitectureColumn{project_id:p.into(),table_node_key:"pg5442:h.n".into(),column_name:"node_key".into(),data_type:"VARCHAR(255)".into(),is_nullable:false,ordinal_position:1,source_path:"sql/08.sql".into(),last_commit_sha:h.into(),is_active:true};
assert!(vc.validate().is_ok());
let mut b=vc.clone();b.ordinal_position=0;assert!(b.validate().is_err());
let mut b=vc.clone();b.column_name="bad;DROP".into();assert!(b.validate().is_err());
let mut b=vc.clone();b.column_name="1column".into();assert!(b.validate().is_err());
let mut b=vc.clone();b.column_name=" col".into();assert!(b.validate().is_err());
let mut b=vc.clone();b.column_name="_ok_1".into();assert!(b.validate().is_ok());
let mut b=vc.clone();
b.table_node_key="   ".into();assert!(b.validate().is_err());
b.table_node_key="a".repeat(255);assert!(b.validate().is_ok());
b.table_node_key="a".repeat(256);assert!(b.validate().is_err());
b.table_node_key=vc.table_node_key.clone();
b.data_type="".into();assert!(b.validate().is_err());
b.data_type="T".repeat(128);assert!(b.validate().is_ok());
b.data_type="T".repeat(129);assert!(b.validate().is_err());
b.data_type=vc.data_type;
b.last_commit_sha="".into();assert!(b.validate().is_err());
b.last_commit_sha="a".repeat(64);assert!(b.validate().is_ok());
b.last_commit_sha="a".repeat(65);assert!(b.validate().is_err());
let(d,lc,pg)=("crates/n/src/","crates/n/src/l.rs","crates/n/src/p.rs");
let(klc,kpg,kw,kv)=(format!("rust:{lc}"),format!("rust:{pg}"),"pg5442:h.w","pg5442:h.v");
let ns=vec![mn(kw,NK::DbTable,"sql/1.sql"),mn(kv,NK::DbView,"sql/2.sql"),mn(&kpg,NK::RustModule,pg),mn(&klc,NK::RustModule,lc)];
let es=vec![me(kv,kw,EK::DependsOnView,"sql/2.sql"),me(&kpg,kw,EK::ReadsDb,pg),me(&klc,&kpg,EK::Calls,lc)];
let td=vec!["sql/1.sql".into()];
let rr=compute_cia_report(p,Some("WT-79A"),&td,&["sql/**".into()],&ns,&es,&BTreeSet::new());
assert!(rr.is_ok());
let Ok(rep)=rr else{return;};
assert_eq!(rep.items.len(),3);
assert_eq!(rep.out_of_scope_breaking,vec![pg.to_string()]);
assert_eq!(rep.unresolved_blocking.len(),2);
let tbl=render_vcrm_table(&rep);
assert!(tbl.contains("AEROSPACE_CIA_REPORT"));assert!(tbl.contains("BREAKING"));assert!(tbl.contains("DB_VIEW"));assert!(tbl.contains("DB_QUERY"));
let vt=BTreeSet::from(["sql/2.sql".into(),pg.into()]);
let ro=compute_cia_report(p,Some("WT-79A"),&td,&["sql/**".into(),"crates/**".into()],&ns,&es,&vt);
assert!(ro.is_ok());
let Ok(ok)=ro else{return;};
assert!(ok.out_of_scope_breaking.is_empty());assert!(ok.unresolved_blocking.is_empty());
assert!(cia_path_matches_allowed("sql/1.sql",&["sql/*".into()]));
assert!(!cia_path_matches_allowed("sql/s/1.sql",&["sql/*".into()]));
assert!(cia_path_matches_allowed("sql/s/1.sql",&["sql/**".into()]));
let gj=&format!(r#"{{"nodes":[{{"id":"n1","file_type":"code","source_file":"{d}l.rs","is_active":true,"status":"ACTIVE"}},{{"id":"n2","file_type":"code","source_file":"{d}p.rs"}},{{"id":"n3","file_type":"document","source_file":"docs/R.md"}},{{"id":"n4","file_type":"code","source_file":"{d}r.rs","is_active":false}},{{"id":"n5","file_type":"code","source_file":"{d}a.rs","status":"ARCHIVED"}},{{"id":"n6","file_type":"code","source_file":"{d}u.rs"}}],"links":[{{"source":"n1","target":"n2","relation":"calls"}},{{"source":"n1","target":"n1","relation":"calls"}},{{"source":"n1","target":"n3","relation":"references"}},{{"source":"n1","target":"n4","relation":"calls"}},{{"source":"n1","target":"n5","relation":"calls"}},{{"source":"n1","target":"n6","relation":"calls"}},{{"source":"n2","target":"n1","relation":"contains"}}]}}"#);
let act=BTreeSet::from([klc.clone(),kpg.clone(),format!("rust:{d}r.rs"),format!("rust:{d}a.rs")]);
let gp=|j:&str|parse_graphify_rust_call_edges(p,j,h,&act);
let gl=|l:&str|gp(&format!(r#"{{"nodes":[{{"id":"a"}}],"links":[{{{l}}}]}}"#));
let cr=gp(gj);
assert!(cr.is_ok());
let Ok(ce)=cr else{return;};
assert_eq!(ce.len(),1);assert_eq!(ce[0].edge_kind,EK::Calls);assert_eq!(ce[0].from_node_key,klc);assert_eq!(ce[0].to_node_key,kpg);
assert!(parse_graphify_rust_call_edges(p,gj,h,&BTreeSet::new()).expect("e").is_empty());
assert!(gp("{bad").is_err());
assert!(parse_graphify_rust_call_edges(p,gj," ",&act).is_err());
assert!(gl(r#""source":"a","target":"a""#).is_err());
assert!(gl(r#""source":"a","target":"a","relation":null"#).is_err());
assert!(gl(r#""source":"a","target":"a","relation":"""#).is_err());
assert!(gl(r#""source":"a","target":"a","relation":"bad""#).is_err());
assert!(gp(r#"{"nodes":[{"id":" "}],"links":[]}"#).is_err());
assert!(gp(r#"{"nodes":[{"id":"a","status":" "}],"links":[]}"#).is_err());
assert!(gl(r#""source":" ","target":"a","relation":"calls""#).is_err());
assert!(gl(r#""source":"a","target":"a","relation":"implements""#).expect("i").is_empty());
}
#[test]
fn test_wt79a_cia_engine_mut_boundaries(){
let(p,h,rm,cl)=("harness-flow","8432517",NK::RustModule,EK::Calls);
assert_eq!((CiaStatus::Open.label(),CiaStatus::Verified.label(),CiaStatus::Waived.label()),("OPEN","VERIFIED","WAIVED"));
assert!(cia_path_matches_allowed("crates/a.rs",&["crates/".into()])&&!cia_path_matches_allowed("docs/a.md",&["crates/".into()]));
let(c,r,o,z,x)=("crates/a/src/c.rs","crates/a/src/r.rs","crates/a/src/o.rs","crates/a/src/z.rs","configs/x.toml");
let(kc,kr,ko,kz,kg)=(format!("rust:{c}"),format!("rust:{r}"),format!("rust:{o}"),format!("rust:{z}"),format!("cfg:{x}"));
let mut ar=mn(&kz,rm,z);ar.status=NodeStatus::Archived;
let mut rt=mn("pg5442:h.d",NK::DbTable,"sql/d.sql");rt.status=NodeStatus::Dropped;rt.retired_wt=Some("DDL_DROP".into());
let ns=vec![mn(&kc,rm,c),mn(&kr,rm,r),mn(&kg,NK::ConfigFile,x),mn("rust:crates/a/src/c2.rs",rm,c),mn(&ko,rm,o),ar,rt];
let mut oe=me(&ko,&kc,cl,o);oe.is_active=false;
let es=vec![me(&kr,&kc,cl,r),me(&kg,&kc,cl,x),me("rust:crates/a/src/c2.rs",&kc,cl,c),me(&kc,&kc,cl,c),oe,me(&kz,&kc,cl,z),me(&kr,"rust:crates/a/src/g.rs",cl,r),me(&kr,"pg5442:h.d",EK::ReadsDb,r)];
let rep=compute_cia_report(p,Some("WT-79A"),&[c.into()],&[],&ns,&es,&BTreeSet::new()).expect("r");
assert_eq!(rep.items.len(),2);
assert!(rep.items.iter().any(|i|i.impacted_target==kr&&i.severity==Sv::Breaking));
assert!(rep.items.iter().any(|i|i.impacted_target==kg&&i.severity==Sv::VerifyOnly));
let rd=compute_cia_report(p,Some("WT-79A"),&["sql/d.sql".into()],&[],&ns,&es,&BTreeSet::new()).expect("rd");
assert!(rd.items.iter().any(|i|i.impacted_target==kr&&i.severity==Sv::Breaking));
let h2=compute_cia_report_hash(p,Some("WT-79A"),&rep.touched_paths,&[]).expect("h2");
assert!(!rep.report_hash.is_empty()&&rep.report_hash!="xyzzy"&&rep.report_hash!=h2);
let mut r15=rep.clone();r15.items=(0..MAX_VCRM_TABLE_ROWS).map(|_|rep.items[0].clone()).collect();
assert!(!render_vcrm_table(&rep).contains("... (+")&&!render_vcrm_table(&r15).contains("... (+"));
r15.items.push(rep.items[0].clone());
assert!(render_vcrm_table(&r15).contains("... (+1 more; see JSON)"));
let g=r#"{"nodes":[{"id":"a","file_type":"code","source_file":"crates/x/src/a.rs"},{"id":"b","file_type":"code","source_file":"scripts/b.rs"},{"id":"c","file_type":"code","source_file":"crates/x/Cargo.toml"}],"links":[{"source":"a","target":"b","relation":"calls"},{"source":"a","target":"c","relation":"calls"}]}"#;
let ga=BTreeSet::from(["rust:crates/x/src/a.rs".into(),"rust:scripts/b.rs".into(),"rust:crates/x/Cargo.toml".into()]);
assert!(parse_graphify_rust_call_edges(p,g,h,&ga).expect("g").is_empty());
let(api,tg,wr,wl,rdn,dc)=("api8089:/api/digest","tg:telegram_routing","wire:OrderDto","wal:Gate03Wal","redis:ticks:btc","doct:crates/a/src/c.rs");
use CiaBoundary as CB;
let(u1,u2)=("rust:crates/a/src/u1.rs","rust:crates/a/src/u2.rs");
let bns=vec![mn(api,NK::WorkflowFlow,c),mn(tg,NK::WorkflowFlow,x),mn(wr,NK::WorkflowFlow,c),mn(wl,NK::WorkflowFlow,c),mn(rdn,NK::WorkflowFlow,c),mn(dc,NK::SpecDoc,c),mn(u1,rm,r),mn(u2,rm,o)];
let bes=vec![me(u1,api,cl,r),me(u2,u1,cl,o),me(u1,tg,cl,r),me(u1,wr,cl,r),me(u1,wl,cl,r),me(u1,rdn,cl,r),me(u1,dc,cl,r),me(u1,&kg,EK::Configures,r)];
let r_api=compute_cia_report(p,Some("WT-79B"),&[c.into()],&[],&bns,&[me(u1,api,cl,r),me(u2,api,cl,o)],&BTreeSet::new()).expect("api");
assert!(r_api.items.iter().any(|i|i.impacted_target==u1&&i.boundary==CB::ApiUi8089&&i.severity==Sv::Breaking));
let r_tg=compute_cia_report(p,Some("WT-79B"),&[x.into()],&[],&bns,&[me(u1,tg,cl,r)],&BTreeSet::new()).expect("tg");
assert!(r_tg.items.iter().any(|i|i.impacted_target==u1&&i.boundary==CB::ApiUi8089&&i.severity==Sv::Breaking));
for k in [wr,wl,rdn]{
let rw=compute_cia_report(p,Some("WT-79B"),&[c.into()],&[],&bns,&[me(u1,k,cl,r)],&BTreeSet::new()).expect("w");
assert!(rw.items.iter().any(|i|i.impacted_target==u1&&i.boundary==CB::WireContract&&i.severity==Sv::Breaking));
}
let r_dc=compute_cia_report(p,Some("WT-79B"),&[c.into()],&[],&bns,&[me(u1,dc,cl,r)],&BTreeSet::new()).expect("dc");
assert!(r_dc.items.iter().any(|i|i.impacted_target==u1&&i.boundary==CB::DocSsot&&i.severity==Sv::ContractSync));
let r_cfg=compute_cia_report(p,Some("WT-79B"),&[x.into()],&[],&[mn(&kg,NK::ConfigFile,x),mn(u1,rm,r)],&[me(u1,&kg,EK::Configures,r)],&BTreeSet::new()).expect("cfg");
assert!(r_cfg.items.iter().any(|i|i.impacted_target==u1&&i.boundary==CB::ConfigSchema&&i.severity==Sv::ContractSync));
let r_d2=compute_cia_report(p,Some("WT-79B"),&[c.into()],&[],&bns,&bes,&BTreeSet::new()).expect("d2");
assert!(r_d2.items.iter().any(|i|i.impacted_target==u2&&i.depth==2));
assert_eq!(ce(cl,api,rm,2).1,Sv::ContractSync);
assert_eq!(ce(cl,wr,rm,2).1,Sv::ContractSync);
assert_eq!(ce(cl,dc,rm,2).1,Sv::VerifyOnly);
assert_eq!(ce(cl,"rust:x",NK::SpecDoc,1).0,CB::DocSsot);
assert_eq!(ce(EK::Supersedes,"rust:x",rm,1).0,CB::DocSsot);
assert_eq!(ce(EK::Supersedes,"rust:x",rm,1).1,Sv::ContractSync);
assert_eq!(ce(EK::Supersedes,"rust:x",rm,1).2,"Verify @q2_coupling / Doct SSOT parity");
assert_eq!(ce(EK::Supersedes,"rust:x",rm,2).1,Sv::VerifyOnly);
}
}
