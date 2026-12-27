//! @module: HARNESS_CORE_PURE
//! @pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure zero-I/O Unified Living Architecture SSOT engine (SQL DDL & @archived parser, @doct lifecycle, snapshot diff, dynamic Mermaid TD, fail-closed 4-marker Atlas, and project-scoped Data-Flow model)
//! @q2_coupling: Upstream(nautilus-rust-harness: architecture_db_sync.rs, doct_scanner.rs, archify_html_compiler.rs) -> Downstream(std, serde, serde_json; zero I/O)
//! @q3_bounds: Zero I/O; Mermaid labels <= 42 chars & output < 5000 B; status != ACTIVE requires non-empty retired_wt; relative paths reject '..' and absolute roots; 4/4 Atlas markers mandatory
//! @q4_test: crates/harness-core-pure/src/architecture_ssot.rs::test_wt75a_architecture_ssot_fm1_to_fm6_invariants

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum rendered characters for any Mermaid node label (`SPEC_WT75A` terminal readability bound).
pub const MAX_MERMAID_LABEL_CHARS: usize = 42;
/// Maximum total bytes for a generated Master Atlas Mermaid topology block (`<= 5 KB`).
pub const MAX_MERMAID_BYTES: usize = 4_800;

/// The 4 mandatory auto-generated block marker pairs enforced fail-closed on `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`.
pub const ATLAS_MANDATORY_MARKERS: [(&str, &str, &str); 4] = [
    (
        "META",
        "<!-- AUTO-GENERATED-META:START -->",
        "<!-- AUTO-GENERATED-META:END -->",
    ),
    (
        "MINDMAP-AS-CODE",
        "<!-- AUTO-GENERATED-MINDMAP-AS-CODE:START -->",
        "<!-- AUTO-GENERATED-MINDMAP-AS-CODE:END -->",
    ),
    (
        "DOCT-INVENTORY",
        "<!-- AUTO-GENERATED-DOCT-INVENTORY:START -->",
        "<!-- AUTO-GENERATED-DOCT-INVENTORY:END -->",
    ),
    (
        "ARCHIVE-TOMBSTONE",
        "<!-- AUTO-GENERATED-ARCHIVE-TOMBSTONE:START -->",
        "<!-- AUTO-GENERATED-ARCHIVE-TOMBSTONE:END -->",
    ),
];

/// Authoritative node kind matching `harness.architecture_nodes.node_kind` SQL `CHECK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NodeKind {
    /// Rust source module under `crates/**`.
    RustModule,
    /// SQL database table (`CREATE TABLE`).
    DbTable,
    /// SQL database view (`CREATE VIEW`).
    DbView,
    /// SQL materialized view (`CREATE MATERIALIZED VIEW`).
    DbMatview,
    /// Static declarative configuration file (`configs/**`).
    ConfigFile,
    /// Runtime container / CLI service node.
    Container,
    /// Governed workflow / pipeline flow node.
    WorkflowFlow,
    /// Specification / ADR document node.
    SpecDoc,
}

impl NodeKind {
    /// Canonical uppercase SQL `CHECK` wire value.
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::RustModule => "RUST_MODULE",
            Self::DbTable => "DB_TABLE",
            Self::DbView => "DB_VIEW",
            Self::DbMatview => "DB_MATVIEW",
            Self::ConfigFile => "CONFIG_FILE",
            Self::Container => "CONTAINER",
            Self::WorkflowFlow => "WORKFLOW_FLOW",
            Self::SpecDoc => "SPEC_DOC",
        }
    }
}

/// Authoritative lifecycle status matching `harness.architecture_nodes.status` SQL `CHECK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NodeStatus {
    /// Currently live and governed.
    Active,
    /// Explicitly retired and archived (`retired_wt` mandatory).
    Archived,
    /// Replaced by a newer canonical node (`retired_wt` mandatory).
    Superseded,
    /// Removed from disk or dropped via DDL (`retired_wt` mandatory).
    Dropped,
}

impl NodeStatus {
    /// Canonical uppercase SQL `CHECK` wire value.
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Archived => "ARCHIVED",
            Self::Superseded => "SUPERSEDED",
            Self::Dropped => "DROPPED",
        }
    }

    /// Parses a case-insensitive status string fail-closed (`L5_FAIL_CLOSED`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ACTIVE" => Ok(Self::Active),
            "ARCHIVED" => Ok(Self::Archived),
            "SUPERSEDED" => Ok(Self::Superseded),
            "DROPPED" => Ok(Self::Dropped),
            other => Err(format!(
                "[ARCH_INVALID_NODE_STATUS] Unsupported node status `{other}`."
            )),
        }
    }
}

/// Authoritative storage engine matching `harness.architecture_nodes.storage_engine` SQL `CHECK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageEngine {
    /// Non-database node (Rust module, config, doc).
    None,
    /// Primary Harness / Trading PostgreSQL (`:5442`).
    Postgres5442,
    /// Market ticks & features TimescaleDB (`:5443`).
    Timescale5443,
    /// Live Redis stream / telemetry bus (`:6389`).
    Redis6389,
    /// Embedded SQLite store (e.g. `.codegraph/codegraph.db`).
    Sqlite,
    /// Other external storage engine.
    Other,
}

impl StorageEngine {
    /// Canonical lowercase SQL `CHECK` wire value.
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Postgres5442 => "postgres_5442",
            Self::Timescale5443 => "timescale_5443",
            Self::Redis6389 => "redis_6389",
            Self::Sqlite => "sqlite",
            Self::Other => "other",
        }
    }

    /// Short canonical key prefix for `node_key`.
    pub const fn key_prefix(self) -> &'static str {
        match self {
            Self::None => "mod",
            Self::Postgres5442 => "pg5442",
            Self::Timescale5443 => "ts5443",
            Self::Redis6389 => "redis6389",
            Self::Sqlite => "sqlite",
            Self::Other => "db",
        }
    }
}

/// Authoritative edge kind matching `harness.architecture_edges.edge_kind` SQL `CHECK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EdgeKind {
    /// Code module call/dependency edge.
    Calls,
    /// Module reads from a DB object.
    ReadsDb,
    /// Module writes to a DB object.
    WritesDb,
    /// View depends on another DB object.
    DependsOnView,
    /// Foreign key dependency between tables.
    ForeignKey,
    /// Replacement edge from newer node to archived/superseded node.
    Supersedes,
    /// Configuration file governs a module/service.
    Configures,
}

impl EdgeKind {
    /// Canonical uppercase SQL `CHECK` wire value.
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::Calls => "CALLS",
            Self::ReadsDb => "READS_DB",
            Self::WritesDb => "WRITES_DB",
            Self::DependsOnView => "DEPENDS_ON_VIEW",
            Self::ForeignKey => "FOREIGN_KEY",
            Self::Supersedes => "SUPERSEDES",
            Self::Configures => "CONFIGURES",
        }
    }
}

/// Single authoritative node record matching `harness.architecture_nodes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureNode {
    /// Governing repository project identifier (`harness-flow`, `nautilus-rust-v2`, ...).
    pub project_id: String,
    /// Unique canonical node key within `project_id` (e.g. `rust:crates/...`, `pg5442:harness.project_registry`).
    pub node_key: String,
    /// Node category.
    pub node_kind: NodeKind,
    /// Storage engine (`none` for Rust/config nodes).
    pub storage_engine: StorageEngine,
    /// Optional architecture pillar tag.
    #[serde(default)]
    pub pillar: Option<String>,
    /// Canonical repository-relative path using forward slashes.
    pub source_path: String,
    /// Node lifecycle state.
    pub status: NodeStatus,
    /// Optional introducing worktree ID.
    #[serde(default)]
    pub introduced_wt: Option<String>,
    /// Mandatory retiring worktree ID whenever `status != NodeStatus::Active`.
    #[serde(default)]
    pub retired_wt: Option<String>,
    /// Optional replacement node key.
    #[serde(default)]
    pub superseded_by_key: Option<String>,
    /// Optional archival rationale.
    #[serde(default)]
    pub archive_reason: Option<String>,
    /// Deterministic FNV-1a64 or SHA-256 hex digest of source content.
    pub source_hash: String,
    /// Git commit SHA observed when scanning this node.
    pub last_commit_sha: String,
    /// Extensible deterministic metadata key-value map.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl ArchitectureNode {
    /// Validates all `L5_FAIL_CLOSED` invariants on this node prior to persistence or rendering.
    pub fn validate(&self) -> Result<(), String> {
        validate_project_id(&self.project_id)?;
        if self.node_key.trim().is_empty() {
            return Err("[ARCH_EMPTY_NODE_KEY] ArchitectureNode.node_key cannot be empty.".into());
        }
        validate_safe_rel_path(&self.source_path)?;
        if self.source_hash.trim().is_empty() {
            return Err(format!(
                "[ARCH_EMPTY_SOURCE_HASH] Node `{}` is missing source_hash.",
                self.node_key
            ));
        }
        if self.status != NodeStatus::Active {
            let retired_ok = self
                .retired_wt
                .as_deref()
                .is_some_and(|w| !w.trim().is_empty());
            if !retired_ok {
                return Err(format!(
                    "[ARCH_MISSING_RETIRED_WT] Non-active node `{}` ({}) requires non-empty retired_wt.",
                    self.node_key,
                    self.status.as_sql_str()
                ));
            }
        }
        Ok(())
    }
}

/// Single authoritative edge record matching `harness.architecture_edges`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ArchitectureEdge {
    /// Governing repository project identifier.
    pub project_id: String,
    /// Source node key.
    pub from_node_key: String,
    /// Target node key.
    pub to_node_key: String,
    /// Edge relation type.
    pub edge_kind: EdgeKind,
    /// Repository-relative file where the dependency evidence was found.
    pub evidence_path: String,
    /// Git commit SHA observed when extracting this edge.
    pub last_commit_sha: String,
    /// Whether the edge currently exists in active code/DDL.
    pub is_active: bool,
}

/// Derived tombstone record exported to `docs/architecture/living_architecture_tombstones.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedTombstoneRecord {
    /// Project owning this tombstone.
    pub project_id: String,
    /// Archived/superseded/dropped node key.
    pub node_key: String,
    /// Node category.
    pub node_kind: NodeKind,
    /// Storage engine (`postgres_5442`, `timescale_5443`, `none`, ...).
    pub storage_engine: StorageEngine,
    /// Repository-relative source path.
    pub source_path: String,
    /// Lifecycle status (`ARCHIVED`, `SUPERSEDED`, `DROPPED`).
    pub status: NodeStatus,
    /// Retiring worktree ID (non-empty).
    pub retired_wt: String,
    /// Optional replacement node key.
    #[serde(default)]
    pub superseded_by_key: Option<String>,
    /// Optional resolved replacement source path.
    #[serde(default)]
    pub replacement_source_path: Option<String>,
    /// Optional archival rationale.
    #[serde(default)]
    pub archive_reason: Option<String>,
}

/// Complete deterministic architecture snapshot for one repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureSnapshot {
    /// Schema format identifier (`living-ssot-v1`).
    pub schema_version: String,
    /// Project identifier.
    pub project_id: String,
    /// Git `HEAD` commit SHA (or `"unknown"` when outside git).
    pub commit_sha: String,
    /// Deterministic canonical hash of the snapshot nodes & edges.
    pub snapshot_hash: String,
    /// Sorted architecture nodes.
    pub nodes: Vec<ArchitectureNode>,
    /// Sorted architecture edges.
    pub edges: Vec<ArchitectureEdge>,
    /// Derived non-active tombstones for offline `FileOnly` & Anti-Resurrection consumers.
    pub tombstones: Vec<ArchivedTombstoneRecord>,
}

/// Pure freshness telemetry for `.codegraph/` and `graphify-out/`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GraphFreshnessSummary {
    /// Current `HEAD` short/full commit SHA.
    #[serde(default)]
    pub head_commit_sha: Option<String>,
    /// Whether `.codegraph/codegraph.db` exists and is at least as fresh as `HEAD`.
    #[serde(default)]
    pub codegraph_fresh: Option<bool>,
    /// Commit SHA parsed from `graphify-out/GRAPH_REPORT.md` (`Built from commit:`).
    #[serde(default)]
    pub graphify_commit_sha: Option<String>,
    /// Whether `graphify_commit_sha` matches `head_commit_sha` prefix.
    #[serde(default)]
    pub graphify_fresh: Option<bool>,
}

/// Metadata summary rendered into `<!-- AUTO-GENERATED-META:START -->`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlasMetaSummary {
    /// Governing project ID.
    pub project_id: String,
    /// Observed Git `HEAD` commit SHA.
    pub commit_sha: String,
    /// Count of scanned Rust source files.
    pub rust_files_count: usize,
    /// Count of active DB objects (`DB_TABLE`, `DB_VIEW`, `DB_MATVIEW`).
    pub active_db_objects_count: usize,
    /// Count of non-active tombstone nodes.
    pub archived_tombstones_count: usize,
    /// Count of active configuration files.
    pub config_files_count: usize,
    /// CodeGraph / Graphify freshness summary.
    pub freshness: GraphFreshnessSummary,
}

/// Pure project-scoped Data-Flow node for Archify HTML rendering (`FM-3` zero cross-repo leaks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataflowNodeSpec {
    /// SVG element identifier.
    pub id: String,
    /// Horizontal lane index (`0`=Configs, `1`=Crates/Modules, `2`=SQL Schemas).
    pub lane: usize,
    /// Column index within lane (`0..5`).
    pub col: usize,
    /// Visual CSS kind (`frontend`, `backend`, `database`, `security`, `cloud`, `messagebus`).
    pub kind: String,
    /// Primary label.
    pub label: String,
    /// Secondary subtitle.
    pub sub: String,
    /// Short badge tag.
    pub tag: String,
    /// Animation choreography step (`0..=5`).
    pub step: usize,
    /// Canonical representative relative path for source evidence modal.
    pub rel_path: String,
}

/// Pure project-scoped Data-Flow edge for Archify HTML rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataflowEdgeSpec {
    /// SVG edge identifier.
    pub id: String,
    /// Source node `id`.
    pub from: String,
    /// Target node `id`.
    pub to: String,
    /// Edge label.
    pub label: String,
    /// Edge visual style (`default`, `emphasis`, `security`, `dashed`).
    pub variant: String,
    /// Animation choreography step.
    pub step: usize,
}

/// Complete dynamic Data-Flow graph rendered into `living_architecture_dataflow.html`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataflowGraphModel {
    /// Project identifier owning this graph.
    pub project_id: String,
    /// Lane 0 title.
    pub lane0_title: String,
    /// Lane 1 title.
    pub lane1_title: String,
    /// Lane 2 title.
    pub lane2_title: String,
    /// Rendered nodes across all 3 lanes.
    pub nodes: Vec<DataflowNodeSpec>,
    /// Rendered directed edges between lanes.
    pub edges: Vec<DataflowEdgeSpec>,
}

/// Validates a canonical project slug matching `harness.project_registry` SQL `CHECK`.
pub fn validate_project_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || trimmed.len() > 32 {
        return Err(format!(
            "[ARCH_INVALID_PROJECT_ID] Project ID `{trimmed}` must be 2..=32 characters."
        ));
    }
    let bytes = trimmed.as_bytes();
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let rest_ok = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(format!(
            "[ARCH_INVALID_PROJECT_ID] Project ID `{trimmed}` must match ^[a-z0-9][a-z0-9_-]{{1,31}}$."
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes a repository-relative path fail-closed (`FM-5` traversal containment).
pub fn validate_safe_rel_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("[ARCH_EMPTY_REL_PATH] Relative path cannot be empty.".into());
    }
    if trimmed.bytes().any(|b| b < 0x20) {
        return Err(format!(
            "[ARCH_CONTROL_CHAR_PATH] Relative path `{trimmed}` contains control characters."
        ));
    }
    let normalized = trimmed.replace('\\', "/");
    let stripped = normalized.strip_prefix("./").unwrap_or(&normalized);
    if stripped.starts_with('/') || stripped.contains(':') {
        return Err(format!(
            "[ARCH_ABSOLUTE_PATH_FORBIDDEN] Path `{trimmed}` must be repository-relative."
        ));
    }
    if stripped.split('/').any(|seg| seg == ".." || seg.is_empty()) {
        return Err(format!(
            "[ARCH_PATH_TRAVERSAL_FORBIDDEN] Path `{trimmed}` contains invalid segment."
        ));
    }
    Ok(stripped.to_string())
}

/// Computes deterministic 64-bit FNV-1a lowercase hex digest (16 hex chars, zero external deps).
pub fn compute_ssot_fnv1a64_hex(bytes: &[u8]) -> String {
    const OFFSET_BASIS: u64 = 0xcbf29ce484222325;
    const PRIME: u64 = 0x100000001b3;
    let mut hash = OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(PRIME);
    }
    format!("{hash:016x}")
}

/// Serializes `value` into deterministic canonical JSON (sorted object keys) and hashes it with FNV-1a64.
pub fn compute_canonical_json_hash<T: Serialize>(value: &T) -> Result<String, String> {
    let raw_val = serde_json::to_value(value)
        .map_err(|e| format!("[ARCH_CANONICAL_JSON_ERR] Failed serializing value: {e}"))?;
    let canonical = canonicalize_json_value(raw_val);
    let serialized = serde_json::to_string(&canonical)
        .map_err(|e| format!("[ARCH_CANONICAL_JSON_ERR] Failed encoding canonical JSON: {e}"))?;
    Ok(compute_ssot_fnv1a64_hex(serialized.as_bytes()))
}

fn canonicalize_json_value(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(canonicalize_json_value).collect())
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => val,
    }
}

/// Parsed fields of a `-- @archived(...)` SQL comment directive.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedArchiveAnnotation {
    key: Option<String>,
    status: NodeStatus,
    retired_wt: String,
    superseded_by_key: Option<String>,
    reason: Option<String>,
}

fn parse_archive_annotation_line(line: &str) -> Result<Option<ParsedArchiveAnnotation>, String> {
    let trimmed = line.trim();
    let Some(rest) = trimmed.strip_prefix("--") else {
        return Ok(None);
    };
    let rest_trim = rest.trim();
    let Some(after_tag) = rest_trim.strip_prefix("@archived") else {
        return Ok(None);
    };
    let inner_with_parens = after_tag.trim();
    let Some(body) = inner_with_parens
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
    else {
        return Err(format!(
            "[ARCHIVE_ANNOTATION_INVALID] Malformed `@archived` directive `{trimmed}`: expected `@archived(wt=WT-XX, ...)`."
        ));
    };
    if body.trim().is_empty() {
        return Err(
            "[ARCHIVE_ANNOTATION_INVALID] Empty `@archived()` directive requires at least `wt=...`."
                .into(),
        );
    }

    let mut key = None;
    let mut status = NodeStatus::Archived;
    let mut retired_wt: Option<String> = None;
    let mut superseded_by_key = None;
    let mut reason = None;

    for part in body.split(',') {
        let seg = part.trim();
        if seg.is_empty() {
            continue;
        }
        let Some((k_raw, v_raw)) = seg.split_once('=') else {
            return Err(format!(
                "[ARCHIVE_ANNOTATION_INVALID] Malformed field `{seg}` in `{trimmed}`: expected `key=value`."
            ));
        };
        let k = k_raw.trim().to_ascii_lowercase();
        let v = v_raw
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_string();
        if v.is_empty() {
            return Err(format!(
                "[ARCHIVE_ANNOTATION_INVALID] Empty value for `{k}` in `{trimmed}`."
            ));
        }
        match k.as_str() {
            "wt" | "retired_wt" => retired_wt = Some(v),
            "key" | "node_key" => key = Some(v),
            "replaced_by" | "superseded_by" => {
                superseded_by_key = Some(v);
                if status == NodeStatus::Archived {
                    status = NodeStatus::Superseded;
                }
            }
            "status" => {
                let parsed = NodeStatus::parse(&v)?;
                if parsed == NodeStatus::Active {
                    return Err(format!(
                        "[ARCHIVE_ANNOTATION_INVALID] `@archived` cannot set status=ACTIVE in `{trimmed}`."
                    ));
                }
                status = parsed;
            }
            "reason" => reason = Some(v),
            unknown => {
                return Err(format!(
                    "[ARCHIVE_ANNOTATION_INVALID] Unknown field `{unknown}` in `{trimmed}`."
                ));
            }
        }
    }

    let wt = retired_wt.ok_or_else(|| {
        format!(
            "[ARCHIVE_ANNOTATION_MISSING_WT] `@archived` directive `{trimmed}` requires `wt=<WT-ID>`."
        )
    })?;

    Ok(Some(ParsedArchiveAnnotation {
        key,
        status,
        retired_wt: wt,
        superseded_by_key,
        reason,
    }))
}

fn detect_sql_storage_engine(rel_path: &str, sql_raw: &str) -> StorageEngine {
    let lower_path = rel_path.to_ascii_lowercase();
    let lower_sql = sql_raw.to_ascii_lowercase();
    if lower_path.contains("timescale")
        || lower_sql.contains("create_hypertable")
        || lower_sql.contains("timescaledb")
    {
        StorageEngine::Timescale5443
    } else {
        StorageEngine::Postgres5442
    }
}

fn clean_sql_identifier(token: &str) -> Option<String> {
    let cleaned = token
        .trim()
        .trim_end_matches(['(', ';', ',', ')'])
        .replace('"', "");
    if cleaned.is_empty() {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();
    if lower
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        if lower.contains('.') {
            Some(lower)
        } else {
            Some(format!("public.{lower}"))
        }
    } else {
        None
    }
}

fn parse_create_or_drop_object(line: &str) -> Option<(bool, NodeKind, String)> {
    let code_only = line.split("--").next().unwrap_or("").trim();
    if code_only.is_empty() {
        return None;
    }
    let pairs: Vec<(String, &str)> = code_only
        .split_whitespace()
        .map(|raw| (raw.to_ascii_uppercase(), raw))
        .collect();
    let up: Vec<&str> = pairs.iter().map(|(u, _)| u.as_str()).collect();
    let orig: Vec<&str> = pairs.iter().map(|(_, r)| *r).collect();

    if let Some(after_create) = up.strip_prefix(&["CREATE"]) {
        let mut rest = after_create
            .strip_prefix(&["OR", "REPLACE"])
            .unwrap_or(after_create);
        if let Some((first, tail)) = rest.split_first()
            && matches!(*first, "TEMP" | "TEMPORARY" | "UNLOGGED")
        {
            rest = tail;
        }
        let (kind, after_kind) = if let Some(t) = rest.strip_prefix(&["MATERIALIZED", "VIEW"]) {
            (NodeKind::DbMatview, t)
        } else if let Some(t) = rest.strip_prefix(&["TABLE"]) {
            (NodeKind::DbTable, t)
        } else if let Some(t) = rest.strip_prefix(&["VIEW"]) {
            (NodeKind::DbView, t)
        } else {
            return None;
        };
        let after_if = after_kind
            .strip_prefix(&["IF", "NOT", "EXISTS"])
            .unwrap_or(after_kind);
        let ident_idx = up.len().checked_sub(after_if.len())?;
        let ident = orig.get(ident_idx).and_then(|t| clean_sql_identifier(t))?;
        return Some((true, kind, ident));
    }

    if let Some(after_drop) = up.strip_prefix(&["DROP"]) {
        let (kind, after_kind) = if let Some(t) = after_drop.strip_prefix(&["MATERIALIZED", "VIEW"])
        {
            (NodeKind::DbMatview, t)
        } else if let Some(t) = after_drop.strip_prefix(&["TABLE"]) {
            (NodeKind::DbTable, t)
        } else if let Some(t) = after_drop.strip_prefix(&["VIEW"]) {
            (NodeKind::DbView, t)
        } else {
            return None;
        };
        let after_if = after_kind
            .strip_prefix(&["IF", "EXISTS"])
            .unwrap_or(after_kind);
        let ident_idx = up.len().checked_sub(after_if.len())?;
        let ident = orig.get(ident_idx).and_then(|t| clean_sql_identifier(t))?;
        return Some((false, kind, ident));
    }

    None
}

fn extract_references_target(line: &str) -> Option<String> {
    let code_only = line.split("--").next().unwrap_or("");
    let tokens: Vec<&str> = code_only.split_whitespace().collect();
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.eq_ignore_ascii_case("REFERENCES")
            && let Some(target_tok) = tokens.get(idx + 1)
        {
            let before_paren = target_tok.split('(').next().unwrap_or(target_tok);
            return clean_sql_identifier(before_paren);
        }
    }
    None
}

/// Parses a single SQL schema/migration file into `ArchitectureNode` and `ArchitectureEdge` records (`L1_AST` + `L3_DB_SCHEMA`).
/// Fails closed on invalid `project_id`, unsafe `rel_path`, empty SQL input, or malformed `-- @archived(...)` directives.
pub fn parse_sql_ddl_and_archived_annotations(
    project_id: &str,
    rel_path: &str,
    sql_raw: &str,
    commit_sha: &str,
) -> Result<(Vec<ArchitectureNode>, Vec<ArchitectureEdge>), String> {
    let valid_proj = validate_project_id(project_id)?;
    let valid_path = validate_safe_rel_path(rel_path)?;
    if sql_raw.trim().is_empty() {
        return Err(format!(
            "[ARCH_EMPTY_SQL_FILE] SQL file `{valid_path}` cannot be empty."
        ));
    }

    let engine = detect_sql_storage_engine(&valid_path, sql_raw);
    let prefix = engine.key_prefix();
    let file_hash = compute_ssot_fnv1a64_hex(sql_raw.as_bytes());
    let commit = if commit_sha.trim().is_empty() {
        "unknown"
    } else {
        commit_sha.trim()
    };

    let mut nodes_by_key: BTreeMap<String, ArchitectureNode> = BTreeMap::new();
    let mut edges_set: BTreeSet<ArchitectureEdge> = BTreeSet::new();
    let mut pending_archive: Option<ParsedArchiveAnnotation> = None;
    let mut current_table_key: Option<String> = None;

    for raw_line in sql_raw.lines() {
        if let Some(ann) = parse_archive_annotation_line(raw_line)? {
            if let Some(explicit_key) = ann.key.clone() {
                let normalized_key = if explicit_key.contains(':') {
                    explicit_key
                } else {
                    format!("{prefix}:{explicit_key}")
                };
                let node = ArchitectureNode {
                    project_id: valid_proj.clone(),
                    node_key: normalized_key.clone(),
                    node_kind: NodeKind::DbTable,
                    storage_engine: engine,
                    pillar: Some("P1_DATABASE_SCHEMA_AND_STORAGE".to_string()),
                    source_path: valid_path.clone(),
                    status: ann.status,
                    introduced_wt: None,
                    retired_wt: Some(ann.retired_wt.clone()),
                    superseded_by_key: ann.superseded_by_key.clone(),
                    archive_reason: ann.reason.clone(),
                    source_hash: file_hash.clone(),
                    last_commit_sha: commit.to_string(),
                    metadata: BTreeMap::new(),
                };
                node.validate()?;
                nodes_by_key.insert(normalized_key, node);
            } else {
                pending_archive = Some(ann);
            }
            continue;
        }

        if let Some((is_create, kind, qualified_name)) = parse_create_or_drop_object(raw_line) {
            let node_key = format!("{prefix}:{qualified_name}");
            let (status, retired_wt, superseded_by_key, archive_reason) =
                if let Some(ann) = pending_archive.take() {
                    let eff_status = if !is_create {
                        NodeStatus::Dropped
                    } else {
                        ann.status
                    };
                    (
                        eff_status,
                        Some(ann.retired_wt),
                        ann.superseded_by_key,
                        ann.reason,
                    )
                } else if is_create {
                    (NodeStatus::Active, None, None, None)
                } else {
                    // Unannotated `DROP ... IF EXISTS` before a recreate is ignored unless annotated with `@archived(wt=...)`.
                    current_table_key = None;
                    continue;
                };

            let node = ArchitectureNode {
                project_id: valid_proj.clone(),
                node_key: node_key.clone(),
                node_kind: kind,
                storage_engine: engine,
                pillar: Some("P1_DATABASE_SCHEMA_AND_STORAGE".to_string()),
                source_path: valid_path.clone(),
                status,
                introduced_wt: None,
                retired_wt,
                superseded_by_key: superseded_by_key.clone(),
                archive_reason,
                source_hash: file_hash.clone(),
                last_commit_sha: commit.to_string(),
                metadata: BTreeMap::new(),
            };
            node.validate()?;
            nodes_by_key.insert(node_key.clone(), node);

            if is_create && kind == NodeKind::DbTable {
                current_table_key = Some(node_key.clone());
            } else {
                current_table_key = None;
            }
            if let Some(repl) = superseded_by_key {
                edges_set.insert(ArchitectureEdge {
                    project_id: valid_proj.clone(),
                    from_node_key: repl,
                    to_node_key: node_key,
                    edge_kind: EdgeKind::Supersedes,
                    evidence_path: valid_path.clone(),
                    last_commit_sha: commit.to_string(),
                    is_active: true,
                });
            }
            continue;
        }

        if let Some(from_key) = current_table_key.as_ref() {
            if let Some(target_ident) = extract_references_target(raw_line) {
                let target_key = format!("{prefix}:{target_ident}");
                if target_key != *from_key {
                    edges_set.insert(ArchitectureEdge {
                        project_id: valid_proj.clone(),
                        from_node_key: from_key.clone(),
                        to_node_key: target_key,
                        edge_kind: EdgeKind::ForeignKey,
                        evidence_path: valid_path.clone(),
                        last_commit_sha: commit.to_string(),
                        is_active: true,
                    });
                }
            }
            if raw_line.split("--").next().unwrap_or("").contains(';') {
                current_table_key = None;
            }
        }
    }

    if let Some(dangling) = pending_archive {
        return Err(format!(
            "[ARCHIVE_ANNOTATION_DANGLING] `@archived(wt={})` in `{valid_path}` had no target `CREATE`/`DROP` statement or `key=` field.",
            dangling.retired_wt
        ));
    }

    Ok((
        nodes_by_key.into_values().collect(),
        edges_set.into_iter().collect(),
    ))
}

/// Parses optional lifecycle `@doct` metadata tags (`@status`, `@retired_wt`, `@superseded_by`, `@archive_reason`) fail-closed.
pub fn parse_doct_lifecycle_metadata(
    tags: &BTreeMap<String, String>,
) -> Result<(NodeStatus, Option<String>, Option<String>, Option<String>), String> {
    let status = match tags.get("@status") {
        Some(raw) if !raw.trim().is_empty() => NodeStatus::parse(raw)?,
        _ => NodeStatus::Active,
    };
    let retired_wt = tags
        .get("@retired_wt")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let superseded_by = tags
        .get("@superseded_by")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let archive_reason = tags
        .get("@archive_reason")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if status != NodeStatus::Active && retired_wt.is_none() {
        return Err(format!(
            "[DOCT_LIFECYCLE_MISSING_RETIRED_WT] `@status: {}` requires non-empty `@retired_wt`.",
            status.as_sql_str()
        ));
    }
    Ok((status, retired_wt, superseded_by, archive_reason))
}

/// Diffs `current` against an optional previous `ArchitectureSnapshot`, marking disappeared active nodes as `DROPPED`.
/// Fails closed on cross-project identity mismatch (`FM-3`) or empty `default_retired_wt`.
pub fn diff_architecture_snapshots(
    prev: Option<&ArchitectureSnapshot>,
    current: &mut ArchitectureSnapshot,
    default_retired_wt: &str,
) -> Result<usize, String> {
    let Some(prev_snap) = prev else {
        rebuild_tombstones(current);
        return Ok(0);
    };
    if prev_snap.project_id != current.project_id {
        return Err(format!(
            "[ARCH_SNAPSHOT_PROJECT_MISMATCH] Previous snapshot project `{}` != current `{}`.",
            prev_snap.project_id, current.project_id
        ));
    }
    let retired_wt = default_retired_wt.trim();
    let curr_keys: BTreeSet<String> = current.nodes.iter().map(|n| n.node_key.clone()).collect();
    let mut newly_dropped = 0usize;

    for old_node in &prev_snap.nodes {
        if curr_keys.contains(&old_node.node_key) {
            continue;
        }
        if old_node.status == NodeStatus::Active {
            if retired_wt.is_empty() {
                return Err(format!(
                    "[ARCH_DIFF_MISSING_RETIRED_WT] Disappeared node `{}` requires non-empty retired_wt.",
                    old_node.node_key
                ));
            }
            let mut dropped = old_node.clone();
            dropped.status = NodeStatus::Dropped;
            dropped.retired_wt = Some(retired_wt.to_string());
            dropped.last_commit_sha = current.commit_sha.clone();
            if dropped.archive_reason.is_none() {
                dropped.archive_reason =
                    Some("Detected absent during snapshot diff reconciliation".to_string());
            }
            dropped.validate()?;
            current.nodes.push(dropped);
            newly_dropped += 1;
        } else {
            current.nodes.push(old_node.clone());
        }
    }

    current.nodes.sort_by(|a, b| a.node_key.cmp(&b.node_key));
    rebuild_tombstones(current);
    current.snapshot_hash = compute_canonical_json_hash(&(&current.nodes, &current.edges))?;
    Ok(newly_dropped)
}

/// Rebuilds the deterministic `tombstones` vector on an `ArchitectureSnapshot` from non-active nodes.
pub fn rebuild_tombstones(snapshot: &mut ArchitectureSnapshot) {
    let source_by_key: BTreeMap<&str, &str> = snapshot
        .nodes
        .iter()
        .map(|n| (n.node_key.as_str(), n.source_path.as_str()))
        .collect();
    let mut tombstones: Vec<ArchivedTombstoneRecord> = snapshot
        .nodes
        .iter()
        .filter(|n| n.status != NodeStatus::Active)
        .map(|n| ArchivedTombstoneRecord {
            project_id: n.project_id.clone(),
            node_key: n.node_key.clone(),
            node_kind: n.node_kind,
            storage_engine: n.storage_engine,
            source_path: n.source_path.clone(),
            status: n.status,
            retired_wt: n.retired_wt.clone().unwrap_or_default(),
            superseded_by_key: n.superseded_by_key.clone(),
            replacement_source_path: n
                .superseded_by_key
                .as_deref()
                .and_then(|k| source_by_key.get(k).map(|p| (*p).to_string())),
            archive_reason: n.archive_reason.clone(),
        })
        .collect();
    tombstones.sort_by(|a, b| a.node_key.cmp(&b.node_key));
    snapshot.tombstones = tombstones;
}

/// Sanitizes and bounds a Mermaid label strictly to `<= MAX_MERMAID_LABEL_CHARS` with zero parser-breaking characters.
pub fn sanitize_mermaid_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '"' | '[' | ']' | '<' | '>' | '\r' | '\n' | '|' | '`' => ' ',
            other => other,
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let char_count = collapsed.chars().count();
    if char_count <= MAX_MERMAID_LABEL_CHARS {
        collapsed
    } else {
        let prefix: String = collapsed
            .chars()
            .take(MAX_MERMAID_LABEL_CHARS - 3)
            .collect();
        format!("{prefix}...")
    }
}

fn sanitize_mermaid_id(prefix: &str, raw: &str, idx: usize) -> String {
    let stem: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(18)
        .collect();
    if stem.is_empty() {
        format!("{prefix}_{idx}")
    } else {
        format!("{prefix}_{stem}_{idx}")
    }
}

/// Generates a bounded, terminal-readable `flowchart TD` Mermaid topology strictly from `nodes` & `edges` (`<= 42` char labels, `< 5 KB`).
pub fn render_topology_mermaid_td(
    project_id: &str,
    nodes: &[ArchitectureNode],
    edges: &[ArchitectureEdge],
) -> String {
    let root_label = sanitize_mermaid_label(&format!("{project_id} Living SSOT"));
    let mut active_containers: Vec<String> = Vec::new();
    let mut crate_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut db_counts: BTreeMap<StorageEngine, usize> = BTreeMap::new();
    let mut archived_labels: Vec<String> = Vec::new();

    for node in nodes {
        if node.status != NodeStatus::Active {
            let short_key = node
                .node_key
                .split(':')
                .next_back()
                .unwrap_or(&node.node_key);
            archived_labels.push(format!(
                "{} ({})",
                short_key,
                node.retired_wt.as_deref().unwrap_or("RETIRED")
            ));
            continue;
        }
        match node.node_kind {
            NodeKind::Container | NodeKind::WorkflowFlow => {
                active_containers.push(node.source_path.clone());
            }
            NodeKind::RustModule => {
                let crate_name = node
                    .source_path
                    .strip_prefix("crates/")
                    .and_then(|s| s.split('/').next())
                    .unwrap_or("workspace");
                *crate_counts.entry(crate_name.to_string()).or_insert(0) += 1;
            }
            NodeKind::DbTable | NodeKind::DbView | NodeKind::DbMatview => {
                *db_counts.entry(node.storage_engine).or_insert(0) += 1;
            }
            NodeKind::ConfigFile | NodeKind::SpecDoc => {}
        }
    }

    let mut out = String::from("```mermaid\nflowchart TD\n");
    out.push_str(&format!("    ROOT[\"{root_label}\"]\n"));

    out.push_str("    subgraph SG_CONTAINERS[\"A. RUNTIME & ENTRYPOINTS\"]\n");
    if active_containers.is_empty() {
        let lbl = sanitize_mermaid_label(&format!("{project_id} CLI / Runtime"));
        out.push_str(&format!("        C_ENTRY[\"{lbl}\"]\n"));
    } else {
        for (idx, item) in active_containers.iter().take(4).enumerate() {
            let id = sanitize_mermaid_id("C", item, idx);
            let lbl = sanitize_mermaid_label(item);
            out.push_str(&format!("        {id}[\"{lbl}\"]\n"));
        }
    }
    out.push_str("    end\n");

    out.push_str("    subgraph SG_CRATES[\"B. ACTIVE CRATES & MODULES\"]\n");
    if crate_counts.is_empty() {
        out.push_str("        CR_NONE[\"No Rust crates indexed\"]\n");
    } else {
        for (idx, (crate_name, count)) in crate_counts.iter().take(8).enumerate() {
            let id = sanitize_mermaid_id("CR", crate_name, idx);
            let lbl = sanitize_mermaid_label(&format!("{crate_name} ({count} .rs)"));
            out.push_str(&format!("        {id}[\"{lbl}\"]\n"));
        }
    }
    out.push_str("    end\n");

    out.push_str("    subgraph SG_INFRA[\"C. AUTHORITATIVE DB & STORAGE\"]\n");
    if db_counts.is_empty() {
        out.push_str("        DB_NONE[\"No SQL objects indexed\"]\n");
    } else {
        for (idx, (engine, count)) in db_counts.iter().enumerate() {
            let id = sanitize_mermaid_id("DB", engine.as_sql_str(), idx);
            let lbl = sanitize_mermaid_label(&format!("{} ({count} objs)", engine.as_sql_str()));
            out.push_str(&format!("        {id}[\"{lbl}\"]\n"));
        }
    }
    out.push_str("    end\n");

    if !archived_labels.is_empty() {
        out.push_str("    subgraph SG_ARCHIVED[\"D. ARCHIVED / DROPPED TOMBSTONES\"]\n");
        for (idx, label) in archived_labels.iter().take(6).enumerate() {
            let id = sanitize_mermaid_id("AR", label, idx);
            let lbl = sanitize_mermaid_label(label);
            out.push_str(&format!("        {id}[\"{lbl}\"]\n"));
        }
        out.push_str("    end\n");
    }

    let active_edge_count = edges.iter().filter(|e| e.is_active).count();
    out.push_str("    ROOT --> SG_CONTAINERS\n");
    out.push_str("    SG_CONTAINERS --> SG_CRATES\n");
    if active_edge_count > 0 {
        let edge_lbl = sanitize_mermaid_label(&format!("{active_edge_count} verified edges"));
        out.push_str(&format!("    SG_CRATES -->|\"{edge_lbl}\"| SG_INFRA\n"));
    } else {
        out.push_str("    SG_CRATES --> SG_INFRA\n");
    }
    if !archived_labels.is_empty() {
        out.push_str("    SG_INFRA -.->|\"tombstones\"| SG_ARCHIVED\n");
    }
    out.push_str("```\n");

    debug_assert!(out.len() <= MAX_MERMAID_BYTES);
    out
}

/// Replaces content between `start_marker` and `end_marker` **Fail-Closed** (`L5_FAIL_CLOSED`).
/// Returns `Err("[MISSING_ATLAS_MARKER] ...")` if either marker is absent or inverted (`FM-1`/`FM-2`).
pub fn replace_required_auto_block(
    content: &str,
    start_marker: &str,
    end_marker: &str,
    generated: &str,
) -> Result<String, String> {
    let Some(start_idx) = content.find(start_marker) else {
        return Err(format!(
            "[MISSING_ATLAS_MARKER] Missing required start marker `{start_marker}`."
        ));
    };
    let Some(end_idx) = content.find(end_marker) else {
        return Err(format!(
            "[MISSING_ATLAS_MARKER] Missing required end marker `{end_marker}`."
        ));
    };
    if end_idx <= start_idx {
        return Err(format!(
            "[MISSING_ATLAS_MARKER] End marker `{end_marker}` appears before start marker `{start_marker}`."
        ));
    }

    let mut updated = String::with_capacity(content.len() + generated.len() + 8);
    updated.push_str(&content[..start_idx + start_marker.len()]);
    updated.push_str("\n\n");
    updated.push_str(generated.trim_end());
    updated.push_str("\n\n");
    updated.push_str(&content[end_idx..]);
    Ok(updated)
}

/// Renders the `<!-- AUTO-GENERATED-META:START -->` Markdown table for `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`.
pub fn render_atlas_meta_block(meta: &AtlasMetaSummary) -> String {
    let cg = match meta.freshness.codegraph_fresh {
        Some(true) => "FRESH",
        Some(false) => "STALE",
        None => "UNINDEXED",
    };
    let gf_sha = meta
        .freshness
        .graphify_commit_sha
        .as_deref()
        .unwrap_or("UNINDEXED");
    let gf_state = match meta.freshness.graphify_fresh {
        Some(true) => "FRESH",
        Some(false) => "STALE",
        None => "UNINDEXED",
    };
    format!(
        "| Atlas SSOT Field | Machine-Measured Value |\n\
         | :--- | :--- |\n\
         | **Project ID** | `{}` |\n\
         | **Commit Binding (`HEAD`)** | `{}` |\n\
         | **Rust Source Modules** | `{}` `.rs` files |\n\
         | **Active DB Objects (`PG/TS`)** | `{}` objects |\n\
         | **Archived / Dropped Tombstones** | `{}` tombstones |\n\
         | **Static Configs** | `{}` files |\n\
         | **CodeGraph Freshness** | `{cg}` |\n\
         | **Graphify Freshness** | `{gf_state}` (`{gf_sha}`) |\n",
        meta.project_id,
        meta.commit_sha,
        meta.rust_files_count,
        meta.active_db_objects_count,
        meta.archived_tombstones_count,
        meta.config_files_count,
    )
}

/// Renders the `<!-- AUTO-GENERATED-ARCHIVE-TOMBSTONE:START -->` Markdown table.
pub fn render_atlas_tombstone_table(tombstones: &[ArchivedTombstoneRecord]) -> String {
    let mut out = String::from(
        "| Node Key | Kind | Engine | Status | Retired WT | Superseded By | Reason |\n\
         | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n",
    );
    if tombstones.is_empty() {
        out.push_str("| *(none)* | `-` | `-` | `ZERO_ACTIVE_TOMBSTONES` | `-` | `-` | All tracked modules and DB objects are currently `ACTIVE`. |\n");
        return out;
    }
    for t in tombstones {
        let repl = t.superseded_by_key.as_deref().unwrap_or("-");
        let reason = t
            .archive_reason
            .as_deref()
            .unwrap_or("-")
            .replace('|', "\\|")
            .replace('\n', " ");
        out.push_str(&format!(
            "| `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | {} |\n",
            t.node_key,
            t.node_kind.as_sql_str(),
            t.storage_engine.as_sql_str(),
            t.status.as_sql_str(),
            t.retired_wt,
            repl,
            reason
        ));
    }
    out
}

/// Parses the commit SHA from the `Built from commit:` line in `graphify-out/GRAPH_REPORT.md` (`L1_AST` pure parser).
pub fn parse_graphify_built_commit(graph_report_md: &str) -> Option<String> {
    for line in graph_report_md.lines() {
        if let Some((_, rhs)) = line.split_once("Built from commit:") {
            let candidate = rhs.trim().trim_matches('`').trim();
            if candidate.len() >= 7
                && candidate.len() <= 40
                && candidate.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Some(candidate.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Checks whether a Graphify short/full commit SHA matches the current Git `HEAD` commit SHA.
pub fn commit_sha_matches(head_sha: &str, recorded_sha: &str) -> bool {
    let head = head_sha.trim().to_ascii_lowercase();
    let rec = recorded_sha.trim().to_ascii_lowercase();
    if head.len() < 7 || rec.len() < 7 {
        return false;
    }
    head.starts_with(&rec) || rec.starts_with(&head)
}

/// Builds a project-scoped 3-lane Data-Flow graph strictly from actual project files (`FM-3` zero cross-repo leaks).
pub fn build_project_dataflow_graph(
    project_id: &str,
    rust_rel_paths: &[String],
    cfg_rel_paths: &[String],
    sql_rel_paths: &[String],
) -> Result<DataflowGraphModel, String> {
    let valid_proj = validate_project_id(project_id)?;

    let mut cfg_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in cfg_rel_paths {
        let norm = validate_safe_rel_path(path)?;
        let bucket = norm
            .strip_prefix("configs/")
            .and_then(|s| s.split('/').next())
            .unwrap_or("configs")
            .to_string();
        cfg_groups.entry(bucket).or_default().push(norm);
    }

    let mut crate_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in rust_rel_paths {
        let norm = validate_safe_rel_path(path)?;
        let bucket = norm
            .strip_prefix("crates/")
            .and_then(|s| s.split('/').next())
            .unwrap_or("crates")
            .to_string();
        crate_groups.entry(bucket).or_default().push(norm);
    }

    let mut sql_sorted: Vec<String> = Vec::with_capacity(sql_rel_paths.len());
    for path in sql_rel_paths {
        sql_sorted.push(validate_safe_rel_path(path)?);
    }
    sql_sorted.sort();

    let mut nodes: Vec<DataflowNodeSpec> = Vec::new();
    let mut cfg_ids: Vec<String> = Vec::new();
    if cfg_groups.is_empty() {
        let id = "cfg_none".to_string();
        nodes.push(DataflowNodeSpec {
            id: id.clone(),
            lane: 0,
            col: 0,
            kind: "frontend".to_string(),
            label: "configs/ (0 files)".to_string(),
            sub: format!("{valid_proj} static configs"),
            tag: "L4_JSON_WIRE".to_string(),
            step: 0,
            rel_path: "docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md".to_string(),
        });
        cfg_ids.push(id);
    } else {
        for (col, (bucket, files)) in cfg_groups.iter().enumerate() {
            let id = format!("cfg_{col}");
            let rep = files.first().cloned().unwrap_or_default();
            nodes.push(DataflowNodeSpec {
                id: id.clone(),
                lane: 0,
                col,
                kind: if bucket.contains("risk") || bucket.contains("universe") {
                    "security".to_string()
                } else {
                    "frontend".to_string()
                },
                label: sanitize_mermaid_label(&format!("configs/{bucket}")),
                sub: format!("{} config file(s)", files.len()),
                tag: "L4_JSON_WIRE".to_string(),
                step: col.min(2),
                rel_path: rep,
            });
            cfg_ids.push(id);
        }
    }

    let mut crate_ids: Vec<String> = Vec::new();
    if crate_groups.is_empty() {
        let id = "crate_none".to_string();
        nodes.push(DataflowNodeSpec {
            id: id.clone(),
            lane: 1,
            col: 0,
            kind: "backend".to_string(),
            label: "crates/ (0 files)".to_string(),
            sub: format!("{valid_proj} workspace"),
            tag: "L1_AST".to_string(),
            step: 1,
            rel_path: "Cargo.toml".to_string(),
        });
        crate_ids.push(id);
    } else {
        for (col, (crate_name, files)) in crate_groups.iter().enumerate() {
            let id = format!("crate_{col}");
            let rep = files.first().cloned().unwrap_or_default();
            nodes.push(DataflowNodeSpec {
                id: id.clone(),
                lane: 1,
                col,
                kind: if crate_name.contains("risk") || crate_name.contains("harness") {
                    "security".to_string()
                } else {
                    "backend".to_string()
                },
                label: sanitize_mermaid_label(crate_name),
                sub: format!("{} Rust module(s)", files.len()),
                tag: "L1_AST".to_string(),
                step: (col + 1).min(3),
                rel_path: rep,
            });
            crate_ids.push(id);
        }
    }

    let mut sql_ids: Vec<String> = Vec::new();
    if sql_sorted.is_empty() {
        let id = "sql_none".to_string();
        nodes.push(DataflowNodeSpec {
            id: id.clone(),
            lane: 2,
            col: 0,
            kind: "database".to_string(),
            label: "sql/ (0 schemas)".to_string(),
            sub: "PostgreSQL :5442".to_string(),
            tag: "L3_DB_SCHEMA".to_string(),
            step: 3,
            rel_path: "docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md".to_string(),
        });
        sql_ids.push(id);
    } else {
        for (col, rel_path) in sql_sorted.iter().enumerate() {
            let id = format!("sql_{col}");
            let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
            let engine_sub = if rel_path.to_ascii_lowercase().contains("timescale") {
                "Timescale :5443"
            } else {
                "Postgres :5442"
            };
            nodes.push(DataflowNodeSpec {
                id: id.clone(),
                lane: 2,
                col,
                kind: "database".to_string(),
                label: sanitize_mermaid_label(fname),
                sub: engine_sub.to_string(),
                tag: "L3_DB_SCHEMA".to_string(),
                step: (col + 3).min(5),
                rel_path: rel_path.clone(),
            });
            sql_ids.push(id);
        }
    }

    let mut edges: Vec<DataflowEdgeSpec> = Vec::new();
    let mut edge_num = 1usize;
    for (idx, cfg_id) in cfg_ids.iter().enumerate() {
        let target = &crate_ids[idx % crate_ids.len()];
        edges.push(DataflowEdgeSpec {
            id: format!("e{edge_num}"),
            from: cfg_id.clone(),
            to: target.clone(),
            label: "configures".to_string(),
            variant: "emphasis".to_string(),
            step: 1,
        });
        edge_num += 1;
    }
    for (idx, sql_id) in sql_ids.iter().enumerate() {
        let source = &crate_ids[idx % crate_ids.len()];
        edges.push(DataflowEdgeSpec {
            id: format!("e{edge_num}"),
            from: source.clone(),
            to: sql_id.clone(),
            label: "persists".to_string(),
            variant: "default".to_string(),
            step: 3,
        });
        edge_num += 1;
    }

    Ok(DataflowGraphModel {
        project_id: valid_proj,
        lane0_title: format!(
            "01 / Declarative Configs SSOT ({} files in configs/*)",
            cfg_rel_paths.len()
        ),
        lane1_title: format!(
            "02 / Pure-Rust Crate Consumers ({} files across {} crates)",
            rust_rel_paths.len(),
            crate_groups.len()
        ),
        lane2_title: format!(
            "03 / PostgreSQL (:5442) & TimescaleDB (:5443) Schemas ({} files in sql/*)",
            sql_rel_paths.len()
        ),
        nodes,
        edges,
    })
}

/// Hard ceiling on `[ARCHIVED / TOMBSTONE GUARD]` items injected into Station 1 `--prepare-wt` (`SPEC_WT75B` R1).
pub const MAX_JIT_TOMBSTONE_GUARDS: usize = 5;

/// Minimum identifier token length for `Anti-Resurrection Gate` matching (`SPEC_WT75B` R2).
pub const MIN_ANTI_RESURRECTION_TOKEN_LEN: usize = 5;

/// Default monotonic runtime budget ceiling when `--max-budget` is omitted on `--prepare-wt` (`SPEC_WT75B` R3).
pub const DEFAULT_MONOTONIC_BUDGET: u64 = 5_800;

/// Exact 7 canonical documentation paths (6 top-level `docs/` directories plus `docs/architecture/archive`) enforced by `ssot-and-atlas-governance.md` and `--init-project` (`SPEC_WT75B` R5).
pub const CANONICAL_DOCS_SUBDIRS: &[&str] = &[
    "docs/specs",
    "docs/plans",
    "docs/architecture",
    "docs/architecture/archive",
    "docs/decisions",
    "docs/traces",
    "docs/reports",
];

/// Compact Tombstone Guard entry injected during Station 1 `--prepare-wt` (`SPEC_WT75B` R1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneGuardEntry {
    /// Canonical retired node key (e.g. `pg5442:harness.legacy_queue` or `rust:crates/...`).
    pub node_key: String,
    /// Repository-relative source path of the retired object.
    pub source_path: String,
    /// Non-active status (`ARCHIVED`, `SUPERSEDED`, `DROPPED`).
    pub status: NodeStatus,
    /// Worktree ID that retired this object.
    pub retired_wt: String,
    /// Optional replacement node key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by_key: Option<String>,
    /// Optional replacement source path (resolved via `v_archived_tombstones` or local snapshot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_source_path: Option<String>,
    /// Human-readable archival reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_reason: Option<String>,
}

/// Offline / FileOnly stale-lesson hit matching a lesson anchor against a retired tombstone (`SPEC_WT75B` R1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneStaleLessonMatch {
    /// Lesson identifier (`HL-*`, `L-*`, `LC-*`).
    pub lesson_id: String,
    /// Matched retired node key.
    pub node_key: String,
    /// Matched retired source path.
    pub source_path: String,
    /// Non-active tombstone status.
    pub node_status: NodeStatus,
    /// Worktree that retired the object.
    pub retired_wt: String,
    /// Optional replacement node key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by_key: Option<String>,
}

/// Violation emitted by the `Anti-Resurrection Gate` when added diff lines reference a buried tombstone (`SPEC_WT75B` R2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiResurrectionViolation {
    /// Repository-relative path of the modified file.
    pub file_path: String,
    /// 1-based line number in the new file (`+` hunk).
    pub line_number: usize,
    /// Canonical tombstone identifier token matched on the added line.
    pub matched_token: String,
    /// Retired tombstone node key.
    pub tombstone_node_key: String,
    /// Non-active status of the retired tombstone.
    pub tombstone_status: NodeStatus,
    /// Worktree ID that retired the object.
    pub retired_wt: String,
    /// Replacement node key or guidance hint.
    pub replacement_hint: String,
    /// Compact snippet of the offending added line.
    pub snippet: String,
}

/// Structured 5-Section Handoff summary persisted at worktree closure (`SPEC_WT75B` R5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiveSectionHandoffSummary {
    /// Schema version (`"handoff-5section-v1"`).
    pub schema_version: String,
    /// Worktree ID (`WT-X`).
    pub wt_id: String,
    /// Canonical `config_pin_hash` bound to the worktree contract (or `"UNPINNED"` if legacy).
    pub config_pin_hash: String,
    /// Section 1: Verified outcomes (`tier3_files`, `c_h_score`, `defects_logged`).
    pub verified_outcomes: Vec<String>,
    /// Section 2: Failed approaches / defects / friction tags observed so the next agent never repeats them.
    pub failed_approaches: Vec<String>,
    /// Section 3: Archived/superseded/dropped tombstones touched or retired in this worktree.
    pub archived_tombstones_touched: Vec<String>,
    /// Section 4: Actionable handover directives / lessons for the next agent.
    pub next_directives: Vec<String>,
    /// Section 5: Monotonic budget ceiling recorded for this worktree (if pinned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monotonic_budget: Option<u64>,
}

fn prefix_matches_path(rel_path: &str, raw_prefix: &str) -> bool {
    let p = raw_prefix.trim().replace('\\', "/");
    let r = rel_path.trim().replace('\\', "/");
    if p.is_empty() || r.is_empty() {
        return false;
    }
    if p == "**" || p == "*" {
        return true;
    }
    if let Some(stem) = p.strip_suffix("/**") {
        let dir = stem.trim_end_matches('/');
        r == dir || r.starts_with(&format!("{dir}/"))
    } else if let Some(stem) = p.strip_suffix("/*") {
        let dir = stem.trim_end_matches('/');
        r == dir || r.starts_with(&format!("{dir}/"))
    } else if p.ends_with('/') {
        r.starts_with(&p)
    } else {
        r == p || r.starts_with(&format!("{p}/"))
    }
}

/// Selects up to `limit.min(MAX_JIT_TOMBSTONE_GUARDS)` active tombstone guards relevant to `allowed_crate_prefix`
/// (prioritizing path-matched tombstones first, then retired DB objects, deterministically sorted by `node_key`).
pub fn select_tombstone_guards_for_scope(
    tombstones: &[TombstoneGuardEntry],
    allowed_crate_prefix: &str,
    limit: usize,
) -> Vec<TombstoneGuardEntry> {
    let cap = limit.min(MAX_JIT_TOMBSTONE_GUARDS);
    if cap == 0 || tombstones.is_empty() {
        return Vec::new();
    }
    let prefixes: Vec<&str> = allowed_crate_prefix
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mut ranked: Vec<(u8, TombstoneGuardEntry)> = tombstones
        .iter()
        .filter(|t| t.status != NodeStatus::Active && !t.retired_wt.trim().is_empty())
        .filter_map(|t| {
            let path_hit = prefixes
                .iter()
                .any(|p| prefix_matches_path(&t.source_path, p));
            let is_db = t.node_key.starts_with("pg5442:")
                || t.node_key.starts_with("ts5443:")
                || t.node_key.starts_with("redis6389:");
            if path_hit {
                Some((0u8, t.clone()))
            } else if is_db {
                Some((1u8, t.clone()))
            } else {
                None
            }
        })
        .collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.node_key.cmp(&b.1.node_key)));
    ranked.dedup_by(|a, b| a.1.node_key == b.1.node_key);
    ranked.into_iter().take(cap).map(|(_, e)| e).collect()
}

/// Renders the Station 1 `[ARCHIVED / TOMBSTONE GUARD]` block for `--prepare-wt` (`SPEC_WT75B` R1).
pub fn render_jit_tombstone_guard_block(entries: &[TombstoneGuardEntry]) -> String {
    if entries.is_empty() {
        return String::new();
    }
    let mut out = format!(
        "🪦 [ARCHIVED / TOMBSTONE GUARD] ({} retired object(s) — DO NOT RESURRECT):\n",
        entries.len()
    );
    for e in entries {
        let repl = e
            .replacement_source_path
            .as_deref()
            .or(e.superseded_by_key.as_deref())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("none");
        let reason = e
            .archive_reason
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("retired");
        out.push_str(&format!(
            "   • [{}] `{}` (`{}`) retired in `{}` -> use `{}` ({})\n",
            e.status.as_sql_str(),
            e.node_key,
            e.source_path,
            e.retired_wt,
            repl,
            reason
        ));
    }
    out
}

/// Matches a single lesson `source_anchor` against a retired tombstone (`node_key`, `source_path`, or short object name),
/// mirroring `harness.v_hsm8_stale_lesson_candidates` 1:1 (`SPEC_WT75B` R1).
pub fn anchor_matches_tombstone(anchor: &str, tombstone: &ArchivedTombstoneRecord) -> bool {
    let a = anchor.trim().replace('\\', "/");
    let a = a.strip_prefix("./").unwrap_or(&a);
    if a.is_empty() || tombstone.status == NodeStatus::Active {
        return false;
    }
    if a == tombstone.node_key || a == tombstone.source_path {
        return true;
    }
    if let Some((_, obj)) = tombstone.node_key.split_once(':') {
        let short_name = obj.rsplit('.').next().unwrap_or(obj);
        if a == obj || (short_name.len() >= MIN_ANTI_RESURRECTION_TOKEN_LEN && a == short_name) {
            return true;
        }
    }
    false
}

/// Offline (`FileOnly`) equivalent of `harness.v_hsm8_stale_lesson_candidates` (`SPEC_WT75B` R1).
pub fn find_tombstone_stale_lessons_offline(
    lessons: &[(String, Vec<String>)],
    tombstones: &[ArchivedTombstoneRecord],
) -> Vec<TombstoneStaleLessonMatch> {
    let mut hits = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for (lesson_id, anchors) in lessons {
        for anchor in anchors {
            for tomb in tombstones {
                if anchor_matches_tombstone(anchor, tomb)
                    && seen.insert((lesson_id.clone(), tomb.node_key.clone()))
                {
                    hits.push(TombstoneStaleLessonMatch {
                        lesson_id: lesson_id.clone(),
                        node_key: tomb.node_key.clone(),
                        source_path: tomb.source_path.clone(),
                        node_status: tomb.status,
                        retired_wt: tomb.retired_wt.clone(),
                        superseded_by_key: tomb.superseded_by_key.clone(),
                    });
                }
            }
        }
    }
    hits.sort_by(|a, b| {
        a.lesson_id
            .cmp(&b.lesson_id)
            .then_with(|| a.node_key.cmp(&b.node_key))
    });
    hits
}

/// Extracts canonical identifier tokens (`>= MIN_ANTI_RESURRECTION_TOKEN_LEN`) from a retired tombstone
/// for `Anti-Resurrection Gate` scanning (`SPEC_WT75B` R2).
pub fn extract_tombstone_match_tokens(tombstone: &ArchivedTombstoneRecord) -> Vec<String> {
    if tombstone.status == NodeStatus::Active {
        return Vec::new();
    }
    let mut tokens: BTreeSet<String> = BTreeSet::new();
    let src = tombstone.source_path.trim().replace('\\', "/");
    if src.len() >= MIN_ANTI_RESURRECTION_TOKEN_LEN {
        tokens.insert(src);
    }
    if let Some((prefix, body)) = tombstone.node_key.split_once(':') {
        match prefix {
            "pg5442" | "ts5443" | "redis6389" => {
                let body_trim = body.trim();
                if body_trim.len() >= MIN_ANTI_RESURRECTION_TOKEN_LEN {
                    tokens.insert(body_trim.to_string());
                }
                if let Some((_, short_obj)) = body_trim.rsplit_once('.')
                    && short_obj.len() >= MIN_ANTI_RESURRECTION_TOKEN_LEN
                {
                    tokens.insert(short_obj.to_string());
                }
            }
            "rust" => {
                if let Some(stem) = body
                    .trim()
                    .rsplit('/')
                    .next()
                    .map(|f| f.strip_suffix(".rs").unwrap_or(f))
                    && stem.len() >= MIN_ANTI_RESURRECTION_TOKEN_LEN
                    && !matches!(stem, "lib" | "main" | "mod" | "tests" | "utils" | "types")
                {
                    tokens.insert(stem.to_string());
                }
            }
            _ => {
                if body.trim().len() >= MIN_ANTI_RESURRECTION_TOKEN_LEN {
                    tokens.insert(body.trim().to_string());
                }
            }
        }
    }
    tokens.into_iter().collect()
}

/// Returns `true` when `rel_path` is a governance/documentation/tombstone path exempt from Anti-Resurrection scans.
pub fn is_anti_resurrection_exempt_path(rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    let norm = norm.strip_prefix("./").unwrap_or(&norm);
    norm.starts_with("docs/architecture/")
        || norm.starts_with("docs/specs/")
        || norm.starts_with("docs/plans/")
        || norm.starts_with("docs/traces/")
        || norm.starts_with("docs/reports/")
        || norm.starts_with("docs/decisions/")
        || norm.ends_with(".md")
}

fn contains_identifier_token(haystack: &str, token: &str) -> bool {
    if token.is_empty() || haystack.len() < token.len() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let tbytes = token.as_bytes();
    let is_ident_char = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0usize;
    while let Some(rel_idx) = haystack[start..].find(token) {
        let idx = start + rel_idx;
        let end = idx + tbytes.len();
        let left_ok = idx == 0 || !is_ident_char(bytes[idx - 1]);
        let right_ok = end == bytes.len() || !is_ident_char(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// Scans unified `git diff` added lines (`+...`) against retired `tombstones` (`SPEC_WT75B` R2, `L5_FAIL_CLOSED`).
/// Ignores `+++` diff headers, documentation/tombstone files, and explicit `@archived` / `DROP TABLE|VIEW` retirement lines.
pub fn scan_added_diff_lines_for_resurrection(
    diff_text: &str,
    tombstones: &[ArchivedTombstoneRecord],
) -> Vec<AntiResurrectionViolation> {
    let indexed: Vec<(&ArchivedTombstoneRecord, Vec<String>)> = tombstones
        .iter()
        .filter(|t| t.status != NodeStatus::Active)
        .map(|t| (t, extract_tombstone_match_tokens(t)))
        .filter(|(_, toks)| !toks.is_empty())
        .collect();
    if indexed.is_empty() || diff_text.trim().is_empty() {
        return Vec::new();
    }

    let mut violations = Vec::new();
    let mut current_file = String::new();
    let mut current_line = 0usize;

    for raw_line in diff_text.lines() {
        if let Some(rhs) = raw_line.strip_prefix("+++ b/") {
            current_file = rhs.trim().replace('\\', "/");
            current_line = 0;
            continue;
        }
        if raw_line.starts_with("+++ ") {
            current_file.clear();
            current_line = 0;
            continue;
        }
        if raw_line.starts_with("@@ ") {
            if let Some(plus_part) = raw_line.split('+').nth(1) {
                let num_str = plus_part
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .unwrap_or("0");
                current_line = num_str.parse::<usize>().unwrap_or(0);
            }
            continue;
        }
        if let Some(added) = raw_line.strip_prefix('+') {
            let line_no = current_line.max(1);
            current_line = current_line.saturating_add(1);
            if current_file.is_empty() || is_anti_resurrection_exempt_path(&current_file) {
                continue;
            }
            let trimmed = added.trim();
            let is_sql_teardown = {
                let mut words = trimmed.split_whitespace();
                match (words.next(), words.next()) {
                    (Some(first), Some(second)) if first.eq_ignore_ascii_case("DROP") => {
                        second.eq_ignore_ascii_case("TABLE")
                            || second.eq_ignore_ascii_case("VIEW")
                            || (second.eq_ignore_ascii_case("MATERIALIZED")
                                && words
                                    .next()
                                    .is_some_and(|third| third.eq_ignore_ascii_case("VIEW")))
                    }
                    _ => false,
                }
            };
            if trimmed.is_empty()
                || trimmed.contains("@archived")
                || trimmed.contains("@status:")
                || is_sql_teardown
            {
                continue;
            }
            for (tomb, tokens) in &indexed {
                if let Some(matched) = tokens
                    .iter()
                    .find(|tok| contains_identifier_token(added, tok))
                {
                    let replacement_hint = tomb
                        .superseded_by_key
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| "no replacement (permanently retired)".to_string());
                    let snippet: String = trimmed.chars().take(120).collect();
                    violations.push(AntiResurrectionViolation {
                        file_path: current_file.clone(),
                        line_number: line_no,
                        matched_token: matched.clone(),
                        tombstone_node_key: tomb.node_key.clone(),
                        tombstone_status: tomb.status,
                        retired_wt: tomb.retired_wt.clone(),
                        replacement_hint,
                        snippet,
                    });
                    break;
                }
            }
        }
    }

    violations
}

/// Computes the deterministic canonical 16-hex FNV-1a64 `config_pin_hash` over `task_contract.json`
/// security/scope fields (`SPEC_WT75B` R3, `FM-4` fail-closed against silent resume drift).
pub fn compute_contract_config_pin_hash(
    contract_json: &serde_json::Value,
) -> Result<String, String> {
    let obj = contract_json.as_object().ok_or_else(|| {
        "[CONFIG_PIN_INVALID_CONTRACT] Contract root must be a JSON object.".to_string()
    })?;
    let wt_id = ["wt_id", "task_id", "work_package_id"]
        .iter()
        .find_map(|k| {
            obj.get(*k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            "[CONFIG_PIN_MISSING_WT_ID] Contract missing non-empty `wt_id`/`task_id`.".to_string()
        })?;
    let branch_name = obj
        .get("branch_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let risk_lane = obj
        .get("risk_lane")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("standard");
    let requires_db_test = obj
        .get("requires_db_test")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let spec_path = obj
        .get("spec_path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let plan_path = obj
        .get("plan_path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let mut allowed_paths: Vec<String> = obj
        .get("allowed_paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().replace('\\', "/")))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    allowed_paths.sort();
    allowed_paths.dedup();
    if allowed_paths.is_empty() {
        return Err(
            "[CONFIG_PIN_EMPTY_ALLOWED_PATHS] Contract must declare at least one `allowed_paths` entry."
                .to_string(),
        );
    }

    let pin_subset = serde_json::json!({
        "allowed_paths": allowed_paths,
        "branch_name": branch_name,
        "plan_path": plan_path,
        "requires_db_test": requires_db_test,
        "risk_lane": risk_lane,
        "spec_path": spec_path,
        "wt_id": wt_id,
    });
    compute_canonical_json_hash(&pin_subset)
}

/// Verifies `config_pin_hash` immutability and monotonic (non-increasing) `monotonic_budget` across resumes (`FM-4`).
pub fn verify_resume_config_pin_and_budget(
    pinned_hash: Option<&str>,
    current_hash: &str,
    pinned_budget: Option<u64>,
    requested_budget: Option<u64>,
) -> Result<u64, String> {
    let cur = current_hash.trim();
    if cur.len() != 16 || !cur.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "[RESUME_CONFIG_PIN_INVALID] Current config_pin_hash `{cur}` must be 16 hex chars."
        ));
    }
    if let Some(pinned) = pinned_hash.map(str::trim).filter(|s| !s.is_empty())
        && !pinned.eq_ignore_ascii_case(cur)
    {
        return Err(format!(
            "[RESUME_CONFIG_PIN_DRIFT] Live contract config_pin_hash `{cur}` drifted from pinned `{pinned}` (`FM-4` fail-closed). Re-provision explicitly with `--prepare-wt --force-contract` if Owner approved scope changes."
        ));
    }
    let baseline = match pinned_budget {
        Some(0) => {
            return Err(
                "[MONOTONIC_BUDGET_INVALID] Pinned monotonic_budget must be >= 1.".to_string(),
            );
        }
        Some(b) => b,
        None => DEFAULT_MONOTONIC_BUDGET,
    };
    let effective = match requested_budget {
        Some(0) => {
            return Err(
                "[MONOTONIC_BUDGET_WIDENED] Requested monotonic_budget `0` is invalid (must be in 1..=pinned)."
                    .to_string(),
            );
        }
        Some(req) if req > baseline => {
            return Err(format!(
                "[MONOTONIC_BUDGET_WIDENED] Requested budget `{req}` exceeds pinned monotonic ceiling `{baseline}` (`FM-4` fail-closed: budget may only stay equal or tighten on resume)."
            ));
        }
        Some(req) => req,
        None => baseline,
    };
    Ok(effective)
}

/// Extracts concise failed approaches / friction items from `TRACE_<WT>.md` (`SPEC_WT75B` R5).
pub fn extract_failed_approaches_from_trace(trace_md: &str) -> Vec<String> {
    let mut section = 0u8;
    let mut items = Vec::new();
    for line in trace_md.lines().map(str::trim) {
        if line.starts_with("## [") {
            section = if line.starts_with("## [DEFECTS_AND_BUGS_FIXED]")
                || line.starts_with("## [FRICTION_TAGS]")
                || line.starts_with("## [FAILED_APPROACHES]")
            {
                1
            } else {
                0
            };
            continue;
        }
        if section == 1 && (line.starts_with("- ") || line.starts_with("* ")) {
            let item = line[2..].trim();
            let lower = item.to_ascii_lowercase();
            if !item.is_empty()
                && !lower.starts_with("none recorded")
                && !lower.starts_with("zero defects")
                && lower != "none"
            {
                items.push(item.chars().take(180).collect());
            }
        }
    }
    if items.is_empty() {
        items.push("NONE_RECORDED".to_string());
    }
    items
}

/// Builds a deterministic, validated `FiveSectionHandoffSummary` (`SPEC_WT75B` R5).
#[allow(clippy::too_many_arguments)]
pub fn build_five_section_handoff_summary(
    wt_id: &str,
    config_pin_hash: Option<&str>,
    monotonic_budget: Option<u64>,
    tier3_files: usize,
    defects: usize,
    c_h_score: f64,
    trace_md: &str,
    tombstones: &[ArchivedTombstoneRecord],
    directives: &[String],
) -> Result<FiveSectionHandoffSummary, String> {
    let wt = wt_id.trim();
    if wt.is_empty() {
        return Err("[HANDOFF_INVALID_WT_ID] wt_id must be non-empty.".to_string());
    }
    if !c_h_score.is_finite() {
        return Err("[HANDOFF_INVALID_CH_SCORE] c_h_score must be finite.".to_string());
    }
    let pin = config_pin_hash
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("UNPINNED")
        .to_string();
    let verified_outcomes = vec![
        format!("tier3_verified_files={tier3_files}"),
        format!("defects_logged={defects}"),
        format!("c_h_score={c_h_score:.4}"),
    ];
    let failed_approaches = extract_failed_approaches_from_trace(trace_md);
    let mut archived_tombstones_touched: Vec<String> = tombstones
        .iter()
        .filter(|t| t.retired_wt.eq_ignore_ascii_case(wt))
        .map(|t| format!("{} ({})", t.node_key, t.status.as_sql_str()))
        .collect();
    archived_tombstones_touched.sort();
    archived_tombstones_touched.dedup();
    if archived_tombstones_touched.is_empty() {
        archived_tombstones_touched.push("NONE".to_string());
    }
    let next_directives = if directives.is_empty() {
        vec!["NO_NEW_LESSON_CANDIDATES".to_string()]
    } else {
        directives.to_vec()
    };
    Ok(FiveSectionHandoffSummary {
        schema_version: "handoff-5section-v1".to_string(),
        wt_id: wt.to_string(),
        config_pin_hash: pin,
        verified_outcomes,
        failed_approaches,
        archived_tombstones_touched,
        next_directives,
        monotonic_budget,
    })
}

/// Validates `--init-project --stack` allowlist (`rust`, `python`, `ts`, `polyglot`) (`SPEC_WT75B` R5).
pub fn validate_init_project_stack(raw_stack: &str) -> Result<&'static str, String> {
    match raw_stack.trim().to_ascii_lowercase().as_str() {
        "rust" => Ok("rust"),
        "python" => Ok("python"),
        "ts" | "typescript" => Ok("ts"),
        "polyglot" => Ok("polyglot"),
        other => Err(format!(
            "[INIT_PROJECT_INVALID_STACK] Unsupported language_stack `{other}` (allowed: rust, python, ts, polyglot)."
        )),
    }
}

/// Renders a canonical `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` scaffold containing all 4 mandatory markers (`SPEC_WT75B` R5).
pub fn render_canonical_4_marker_atlas_scaffold(
    project_id: &str,
    language_stack: &str,
) -> Result<String, String> {
    let valid_proj = validate_project_id(project_id)?;
    let valid_stack = validate_init_project_stack(language_stack)?;
    Ok(format!(
        "# 00_MASTER_LIVING_ARCHITECTURE_ATLAS — `{valid_proj}`\n\n\
         - **Language Stack**: `{valid_stack}`\n\
         - **Governance Standard**: Unified Living Architecture SSOT (6 Canonical `docs/` Directories + 4 Mandatory Auto-Sync Markers)\n\n\
         ## 1. Living SSOT Metadata & Graph Freshness\n\
         <!-- AUTO-GENERATED-META:START -->\n\
         _Pending first `harness-rust.cmd --sync --verify` run._\n\
         <!-- AUTO-GENERATED-META:END -->\n\n\
         ## 2. Master Architecture Topology (`flowchart TD`)\n\
         <!-- AUTO-GENERATED-MINDMAP-AS-CODE:START -->\n\
         ```mermaid\n\
         flowchart TD\n\
             INIT[\"{valid_proj}: pending --sync\"]\n\
         ```\n\
         <!-- AUTO-GENERATED-MINDMAP-AS-CODE:END -->\n\n\
         ## 3. Living Doct Code & Schema Inventory\n\
         <!-- AUTO-GENERATED-DOCT-INVENTORY:START -->\n\
         _Pending first `harness-rust.cmd --sync --verify` run._\n\
         <!-- AUTO-GENERATED-DOCT-INVENTORY:END -->\n\n\
         ## 4. Archived / Superseded / Dropped Tombstones (`Anti-Resurrection SSOT`)\n\
         <!-- AUTO-GENERATED-ARCHIVE-TOMBSTONE:START -->\n\
         _No archived, superseded, or dropped architecture tombstones recorded._\n\
         <!-- AUTO-GENERATED-ARCHIVE-TOMBSTONE:END -->\n"
    ))
}

#[cfg(test)]
#[allow(clippy::panic_in_result_fn)]
mod tests {
    use super::*;

    #[test]
    fn test_wt75a_architecture_ssot_fm1_to_fm6_invariants() -> Result<(), String> {
        // FM-1 / FM-2: Project ID and path containment fail-closed checks
        assert!(validate_project_id("harness-flow").is_ok());
        assert!(validate_project_id("a").is_err());
        assert!(validate_project_id("Bad_Upper").is_err());
        assert!(validate_project_id("-starts-dash").is_err());
        assert!(validate_project_id(&"a".repeat(33)).is_err());

        assert_eq!(
            validate_safe_rel_path("./sql\\08_ssot.sql")?,
            "sql/08_ssot.sql"
        );
        assert!(validate_safe_rel_path("").is_err());
        assert!(validate_safe_rel_path("../secret.sql").is_err());
        assert!(validate_safe_rel_path("/etc/passwd").is_err());
        assert!(validate_safe_rel_path("C:/harness-flow/sql/08.sql").is_err());
        assert!(validate_safe_rel_path("sql/\0bad.sql").is_err());

        // Deterministic canonical JSON hash invariant (order-independent object keys)
        let mut a = BTreeMap::new();
        a.insert("b", 2);
        a.insert("a", 1);
        let h1 = compute_canonical_json_hash(
            &serde_json::json!({"b": 2, "a": 1, "nested": [{"z": 9, "x": 8}]}),
        )?;
        let h2 = compute_canonical_json_hash(
            &serde_json::json!({"nested": [{"x": 8, "z": 9}], "a": 1, "b": 2}),
        )?;
        assert_eq!(h1.len(), 16);
        assert_eq!(h1, h2);
        assert_ne!(
            compute_ssot_fnv1a64_hex(b"alpha"),
            compute_ssot_fnv1a64_hex(b"beta")
        );

        // SQL DDL + @archived parser (PostgreSQL :5442 + Foreign Key + Supersedes + Timescale :5443)
        let pg_sql = r#"
CREATE TABLE IF NOT EXISTS harness.project_registry (
    project_id VARCHAR(32) PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS harness.architecture_nodes (
    project_id VARCHAR(32) REFERENCES harness.project_registry(project_id)
);
CREATE OR REPLACE VIEW harness.v_archived_tombstones AS SELECT 1;
CREATE MATERIALIZED VIEW harness.mv_summary AS SELECT 1;
-- @archived(wt=WT-75A, replaced_by=pg5442:harness.architecture_nodes, reason="Legacy view retired")
DROP VIEW IF EXISTS harness.v_legacy_old;
-- @archived(key=harness.removed_tbl, wt=WT-75A, status=DROPPED, reason="Purged in wave 3")
"#;
        let (nodes, edges) = parse_sql_ddl_and_archived_annotations(
            "harness-flow",
            "sql/08_unified_living_architecture_ssot.sql",
            pg_sql,
            "ade09ca",
        )?;
        assert_eq!(nodes.len(), 6);
        assert!(nodes.iter().any(|n| {
            n.node_key == "pg5442:harness.project_registry"
                && n.node_kind == NodeKind::DbTable
                && n.storage_engine == StorageEngine::Postgres5442
                && n.status == NodeStatus::Active
        }));
        assert!(nodes.iter().any(|n| {
            n.node_key == "pg5442:harness.mv_summary" && n.node_kind == NodeKind::DbMatview
        }));
        assert!(nodes.iter().any(|n| {
            n.node_key == "pg5442:harness.v_legacy_old"
                && n.status == NodeStatus::Dropped
                && n.retired_wt.as_deref() == Some("WT-75A")
                && n.superseded_by_key.as_deref() == Some("pg5442:harness.architecture_nodes")
        }));
        assert!(nodes.iter().any(|n| {
            n.node_key == "pg5442:harness.removed_tbl"
                && n.status == NodeStatus::Dropped
                && n.retired_wt.as_deref() == Some("WT-75A")
        }));
        assert!(edges.iter().any(|e| {
            e.from_node_key == "pg5442:harness.architecture_nodes"
                && e.to_node_key == "pg5442:harness.project_registry"
                && e.edge_kind == EdgeKind::ForeignKey
        }));
        assert!(edges.iter().any(|e| {
            e.from_node_key == "pg5442:harness.architecture_nodes"
                && e.to_node_key == "pg5442:harness.v_legacy_old"
                && e.edge_kind == EdgeKind::Supersedes
        }));

        // TimescaleDB :5443 detection
        let ts_sql = "CREATE TABLE IF NOT EXISTS public.market_bars_1m (ts TIMESTAMPTZ);\nSELECT create_hypertable('public.market_bars_1m', 'ts');\n";
        let (ts_nodes, _) = parse_sql_ddl_and_archived_annotations(
            "nautilus-rust-v2",
            "sql/timescale_ticks/01_bars.sql",
            ts_sql,
            "5a2242c",
        )?;
        assert_eq!(ts_nodes.len(), 1);
        assert_eq!(ts_nodes[0].storage_engine, StorageEngine::Timescale5443);
        assert_eq!(ts_nodes[0].node_key, "ts5443:public.market_bars_1m");

        // FM-1 / FM-2: Malformed / empty / dangling @archived directives fail closed
        assert!(
            parse_sql_ddl_and_archived_annotations("harness-flow", "sql/empty.sql", "   ", "abc")
                .is_err()
        );
        assert!(
            parse_sql_ddl_and_archived_annotations(
                "harness-flow",
                "sql/bad.sql",
                "-- @archived()\nDROP VIEW foo;",
                "abc"
            )
            .is_err()
        );
        assert!(
            parse_sql_ddl_and_archived_annotations(
                "harness-flow",
                "sql/bad2.sql",
                "-- @archived(reason=missing_wt)\nDROP VIEW foo;",
                "abc"
            )
            .is_err()
        );
        assert!(
            parse_sql_ddl_and_archived_annotations(
                "harness-flow",
                "sql/bad3.sql",
                "-- @archived(wt=WT-75A, status=ACTIVE)\nCREATE TABLE foo (id INT);",
                "abc"
            )
            .is_err()
        );
        assert!(
            parse_sql_ddl_and_archived_annotations(
                "harness-flow",
                "sql/dangling.sql",
                "-- @archived(wt=WT-75A)\nSELECT 1;",
                "abc"
            )
            .is_err()
        );

        // @doct lifecycle metadata validation
        let mut tags = BTreeMap::new();
        assert_eq!(parse_doct_lifecycle_metadata(&tags)?.0, NodeStatus::Active);
        tags.insert("@status".to_string(), "SUPERSEDED".to_string());
        assert!(parse_doct_lifecycle_metadata(&tags).is_err());
        tags.insert("@retired_wt".to_string(), "WT-75A".to_string());
        tags.insert(
            "@superseded_by".to_string(),
            "rust:crates/new.rs".to_string(),
        );
        tags.insert("@archive_reason".to_string(), "Replaced".to_string());
        let (st, rwt, sup, rsn) = parse_doct_lifecycle_metadata(&tags)?;
        assert_eq!(st, NodeStatus::Superseded);
        assert_eq!(rwt.as_deref(), Some("WT-75A"));
        assert_eq!(sup.as_deref(), Some("rust:crates/new.rs"));
        assert_eq!(rsn.as_deref(), Some("Replaced"));

        Ok(())
    }

    #[test]
    fn test_wt75a_snapshot_diff_mermaid_atlas_markers_and_dataflow_isolation() -> Result<(), String>
    {
        let active_a = ArchitectureNode {
            project_id: "harness-flow".to_string(),
            node_key: "rust:crates/harness-core-pure/src/lib.rs".to_string(),
            node_kind: NodeKind::RustModule,
            storage_engine: StorageEngine::None,
            pillar: Some("P2".to_string()),
            source_path: "crates/harness-core-pure/src/lib.rs".to_string(),
            status: NodeStatus::Active,
            introduced_wt: Some("WT-62A".to_string()),
            retired_wt: None,
            superseded_by_key: None,
            archive_reason: None,
            source_hash: "0123456789abcdef".to_string(),
            last_commit_sha: "ade09ca".to_string(),
            metadata: BTreeMap::new(),
        };
        let active_removed = ArchitectureNode {
            node_key: "rust:crates/nautilus-rust-harness/src/old_mod.rs".to_string(),
            source_path: "crates/nautilus-rust-harness/src/old_mod.rs".to_string(),
            ..active_a.clone()
        };
        let prev = ArchitectureSnapshot {
            schema_version: "living-ssot-v1".to_string(),
            project_id: "harness-flow".to_string(),
            commit_sha: "0000001".to_string(),
            snapshot_hash: "1111111111111111".to_string(),
            nodes: vec![active_a.clone(), active_removed],
            edges: Vec::new(),
            tombstones: Vec::new(),
        };
        let mut curr = ArchitectureSnapshot {
            schema_version: "living-ssot-v1".to_string(),
            project_id: "harness-flow".to_string(),
            commit_sha: "ade09ca".to_string(),
            snapshot_hash: String::new(),
            nodes: vec![active_a],
            edges: Vec::new(),
            tombstones: Vec::new(),
        };

        // FM-3: Cross-project diff fails closed
        let mut other_proj = curr.clone();
        other_proj.project_id = "nautilus-rust-v2".to_string();
        assert!(diff_architecture_snapshots(Some(&prev), &mut other_proj, "WT-75A").is_err());

        // Missing retired_wt on disappearance fails closed
        let mut missing_wt_curr = curr.clone();
        assert!(diff_architecture_snapshots(Some(&prev), &mut missing_wt_curr, "  ").is_err());

        // Valid diff marks removed node as DROPPED and rebuilds tombstones
        let dropped = diff_architecture_snapshots(Some(&prev), &mut curr, "WT-75A")?;
        assert_eq!(dropped, 1);
        assert_eq!(curr.tombstones.len(), 1);
        assert_eq!(curr.tombstones[0].status, NodeStatus::Dropped);
        assert_eq!(curr.tombstones[0].retired_wt, "WT-75A");

        // Dynamic Mermaid TD bounds (<= 42 char labels, < 5 KB, SG_ARCHIVED present)
        let long_label = sanitize_mermaid_label(
            "A_very_long_label_with_\"quotes\"_[brackets]_exceeding_42_chars",
        );
        assert!(long_label.chars().count() <= MAX_MERMAID_LABEL_CHARS);
        assert!(!long_label.contains('"'));
        assert!(!long_label.contains('['));
        let mermaid = render_topology_mermaid_td("harness-flow", &curr.nodes, &curr.edges);
        assert!(mermaid.contains("flowchart TD"));
        assert!(mermaid.contains("SG_CONTAINERS"));
        assert!(mermaid.contains("SG_CRATES"));
        assert!(mermaid.contains("SG_INFRA"));
        assert!(mermaid.contains("SG_ARCHIVED"));
        assert!(mermaid.len() < MAX_MERMAID_BYTES);

        // Fail-closed 4-marker replacement
        assert_eq!(ATLAS_MANDATORY_MARKERS.len(), 4);
        let doc =
            "Header\n<!-- AUTO-GENERATED-META:START -->\nold\n<!-- AUTO-GENERATED-META:END -->\n";
        let replaced = replace_required_auto_block(
            doc,
            "<!-- AUTO-GENERATED-META:START -->",
            "<!-- AUTO-GENERATED-META:END -->",
            "new body",
        )?;
        assert!(replaced.contains("new body"));
        assert!(!replaced.contains("\nold\n"));
        assert!(
            replace_required_auto_block(
                "No markers here",
                "<!-- AUTO-GENERATED-META:START -->",
                "<!-- AUTO-GENERATED-META:END -->",
                "x"
            )
            .is_err()
        );
        assert!(
            replace_required_auto_block(
                "<!-- AUTO-GENERATED-META:END --><!-- AUTO-GENERATED-META:START -->",
                "<!-- AUTO-GENERATED-META:START -->",
                "<!-- AUTO-GENERATED-META:END -->",
                "x"
            )
            .is_err()
        );

        // Graphify commit parser & Atlas renderers
        let report_md = "## Graph Freshness\n- Built from commit: `ade09ca7`\n";
        assert_eq!(
            parse_graphify_built_commit(report_md).as_deref(),
            Some("ade09ca7")
        );
        assert!(commit_sha_matches(
            "ade09ca76d0fab0be876723be0fbbcec21049c18",
            "ade09ca7"
        ));
        assert!(!commit_sha_matches("ade09ca7", "deadbeef"));

        let meta_md = render_atlas_meta_block(&AtlasMetaSummary {
            project_id: "harness-flow".to_string(),
            commit_sha: "ade09ca".to_string(),
            rust_files_count: 29,
            active_db_objects_count: 25,
            archived_tombstones_count: 1,
            config_files_count: 1,
            freshness: GraphFreshnessSummary {
                head_commit_sha: Some("ade09ca".to_string()),
                codegraph_fresh: Some(true),
                graphify_commit_sha: Some("ade09ca7".to_string()),
                graphify_fresh: Some(true),
            },
        });
        assert!(meta_md.contains("`harness-flow`"));
        assert!(meta_md.contains("`FRESH`"));
        let tomb_md = render_atlas_tombstone_table(&curr.tombstones);
        assert!(tomb_md.contains("old_mod.rs"));
        assert!(render_atlas_tombstone_table(&[]).contains("ZERO_ACTIVE_TOMBSTONES"));

        // FM-3: Project-scoped Data-Flow graph contains ZERO nautilus-rust-v2 hardcoded nodes for harness-flow
        let df = build_project_dataflow_graph(
            "harness-flow",
            &[
                "crates/harness-core-pure/src/lib.rs".to_string(),
                "crates/nautilus-rust-harness/src/doct_scanner.rs".to_string(),
            ],
            &["configs/harness/rules.json".to_string()],
            &[
                "sql/02_harness_master_schema.sql".to_string(),
                "sql/08_unified_living_architecture_ssot.sql".to_string(),
            ],
        )?;
        assert_eq!(df.project_id, "harness-flow");
        assert!(
            df.nodes
                .iter()
                .any(|n| n.label.contains("harness-core-pure"))
        );
        assert!(df.nodes.iter().any(|n| n.label.contains("08_unified")));
        assert!(
            !df.nodes
                .iter()
                .any(|n| n.label.contains("03_hsm8_learning"))
        );
        assert!(
            !df.nodes
                .iter()
                .any(|n| n.label.contains("module-c-learning"))
        );
        assert!(!df.edges.is_empty());

        Ok(())
    }

    #[test]
    fn test_wt75a_architecture_ssot_exhaustive_boundaries() -> Result<(), String> {
        // 1. Exhaustive enum SQL wire string assertions
        assert_eq!(NodeKind::RustModule.as_sql_str(), "RUST_MODULE");
        assert_eq!(NodeKind::DbTable.as_sql_str(), "DB_TABLE");
        assert_eq!(NodeKind::DbView.as_sql_str(), "DB_VIEW");
        assert_eq!(NodeKind::DbMatview.as_sql_str(), "DB_MATVIEW");
        assert_eq!(NodeKind::ConfigFile.as_sql_str(), "CONFIG_FILE");
        assert_eq!(NodeKind::Container.as_sql_str(), "CONTAINER");
        assert_eq!(NodeKind::WorkflowFlow.as_sql_str(), "WORKFLOW_FLOW");
        assert_eq!(NodeKind::SpecDoc.as_sql_str(), "SPEC_DOC");

        assert_eq!(NodeStatus::Active.as_sql_str(), "ACTIVE");
        assert_eq!(NodeStatus::Archived.as_sql_str(), "ARCHIVED");
        assert_eq!(NodeStatus::Superseded.as_sql_str(), "SUPERSEDED");
        assert_eq!(NodeStatus::Dropped.as_sql_str(), "DROPPED");

        assert_eq!(StorageEngine::None.as_sql_str(), "none");
        assert_eq!(StorageEngine::Postgres5442.as_sql_str(), "postgres_5442");
        assert_eq!(StorageEngine::Timescale5443.as_sql_str(), "timescale_5443");
        assert_eq!(StorageEngine::Redis6389.as_sql_str(), "redis_6389");
        assert_eq!(StorageEngine::Sqlite.as_sql_str(), "sqlite");
        assert_eq!(StorageEngine::Other.as_sql_str(), "other");

        assert_eq!(EdgeKind::Calls.as_sql_str(), "CALLS");
        assert_eq!(EdgeKind::ReadsDb.as_sql_str(), "READS_DB");
        assert_eq!(EdgeKind::WritesDb.as_sql_str(), "WRITES_DB");
        assert_eq!(EdgeKind::DependsOnView.as_sql_str(), "DEPENDS_ON_VIEW");
        assert_eq!(EdgeKind::ForeignKey.as_sql_str(), "FOREIGN_KEY");
        assert_eq!(EdgeKind::Supersedes.as_sql_str(), "SUPERSEDES");
        assert_eq!(EdgeKind::Configures.as_sql_str(), "CONFIGURES");

        // 2. ArchitectureNode::validate fail-closed & validate_project_id / validate_safe_rel_path boundaries
        assert!(validate_project_id("a").is_err());
        assert_eq!(validate_project_id("ab")?, "ab");
        assert_eq!(validate_project_id("a_b-1")?, "a_b-1");
        assert_eq!(validate_project_id(&"a".repeat(32))?, "a".repeat(32));
        assert!(validate_project_id(&"a".repeat(33)).is_err());
        assert!(validate_project_id("a!b").is_err());

        assert!(validate_safe_rel_path("\x00bad").is_err());
        assert!(validate_safe_rel_path("\x1fbad").is_err());
        assert_eq!(
            validate_safe_rel_path("dir/file name.rs")?,
            "dir/file name.rs"
        );

        let bad_node = ArchitectureNode {
            project_id: "harness-flow".to_string(),
            node_key: "".to_string(),
            node_kind: NodeKind::RustModule,
            storage_engine: StorageEngine::None,
            pillar: None,
            source_path: "crates/a/src/lib.rs".to_string(),
            status: NodeStatus::Active,
            introduced_wt: None,
            retired_wt: None,
            superseded_by_key: None,
            archive_reason: None,
            source_hash: "0123456789abcdef".to_string(),
            last_commit_sha: "ade09ca".to_string(),
            metadata: BTreeMap::new(),
        };
        assert!(bad_node.validate().is_err());

        // 3. Exact FNV-1a64 test vectors & canonical JSON key ordering
        assert_eq!(compute_ssot_fnv1a64_hex(b""), "cbf29ce484222325");
        assert_eq!(compute_ssot_fnv1a64_hex(b"foobar"), "85944171f73967e8");
        let val_ab = serde_json::json!({"b": [2, 1], "a": {"z": 9, "m": 3}});
        let expected_canon = r#"{"a":{"m":3,"z":9},"b":[2,1]}"#;
        assert_eq!(
            compute_canonical_json_hash(&val_ab)?,
            compute_ssot_fnv1a64_hex(expected_canon.as_bytes())
        );

        // 4. Archive annotation edge cases & storage engine detection triggers
        assert!(parse_archive_annotation_line("-- @archived(wt=WT-1").is_err());
        assert!(parse_archive_annotation_line("-- @archived wt=WT-1)").is_err());
        let dropped_ann = parse_archive_annotation_line(
            "-- @archived(wt=WT-75A, status=DROPPED, replaced_by=pg5442:harness.new_tbl)",
        )?
        .ok_or("expected annotation")?;
        assert_eq!(dropped_ann.status, NodeStatus::Dropped);
        assert_eq!(dropped_ann.retired_wt, "WT-75A");

        assert_eq!(
            detect_sql_storage_engine("sql/timescale_ticks.sql", "CREATE TABLE t (x INT);"),
            StorageEngine::Timescale5443
        );
        assert_eq!(
            detect_sql_storage_engine("sql/01_bars.sql", "SELECT create_hypertable('bars','ts');"),
            StorageEngine::Timescale5443
        );
        assert_eq!(
            detect_sql_storage_engine("sql/01_bars.sql", "-- timescaledb"),
            StorageEngine::Timescale5443
        );
        assert_eq!(
            detect_sql_storage_engine("sql/01_pg.sql", "CREATE TABLE t (x INT);"),
            StorageEngine::Postgres5442
        );

        // 5. SQL DDL parser forms & view REFERENCES non-FK isolation
        assert_eq!(
            parse_create_or_drop_object("CREATE OR REPLACE VIEW harness.v_a AS SELECT 1;"),
            Some((true, NodeKind::DbView, "harness.v_a".to_string()))
        );
        assert_eq!(
            parse_create_or_drop_object(
                "CREATE UNLOGGED TABLE IF NOT EXISTS harness.t_u (id INT);"
            ),
            Some((true, NodeKind::DbTable, "harness.t_u".to_string()))
        );
        assert_eq!(
            parse_create_or_drop_object(
                "CREATE MATERIALIZED VIEW IF NOT EXISTS harness.mv_a AS SELECT 1;"
            ),
            Some((true, NodeKind::DbMatview, "harness.mv_a".to_string()))
        );
        assert_eq!(
            parse_create_or_drop_object("DROP MATERIALIZED VIEW IF EXISTS harness.mv_a;"),
            Some((false, NodeKind::DbMatview, "harness.mv_a".to_string()))
        );
        assert_eq!(
            parse_create_or_drop_object("DROP VIEW IF EXISTS harness.v_a;"),
            Some((false, NodeKind::DbView, "harness.v_a".to_string()))
        );
        assert_eq!(
            parse_create_or_drop_object("CREATE INDEX idx_x ON t(id);"),
            None
        );

        let view_ref_sql = "CREATE VIEW harness.v_ref AS\nSELECT 1 REFERENCES harness.other(id);\n";
        let (v_nodes, v_edges) = parse_sql_ddl_and_archived_annotations(
            "harness-flow",
            "sql/09_view_ref.sql",
            view_ref_sql,
            "ade09ca",
        )?;
        assert_eq!(v_nodes.len(), 1);
        assert!(v_edges.is_empty());

        // 6. @doct lifecycle whitespace status guard
        let mut ws_tags = BTreeMap::new();
        ws_tags.insert("@status".to_string(), "   ".to_string());
        let (st, rwt, _, _) = parse_doct_lifecycle_metadata(&ws_tags)?;
        assert_eq!(st, NodeStatus::Active);
        assert_eq!(rwt, None);

        // 7. Mermaid sanitizer & render_topology_mermaid_td count/branch accuracy
        let exact_42 = "a".repeat(MAX_MERMAID_LABEL_CHARS);
        assert_eq!(sanitize_mermaid_label(&exact_42), exact_42);
        let over_43 = "a".repeat(MAX_MERMAID_LABEL_CHARS + 1);
        assert_eq!(
            sanitize_mermaid_label(&over_43),
            format!("{}...", "a".repeat(MAX_MERMAID_LABEL_CHARS - 3))
        );
        assert_eq!(sanitize_mermaid_id("CR", "my_crate-1", 2), "CR_my_crate1_2");
        assert_eq!(sanitize_mermaid_id("CR", "---", 3), "CR_3");

        let mk_node = |key: &str,
                       kind: NodeKind,
                       eng: StorageEngine,
                       path: &str,
                       status: NodeStatus,
                       rwt: Option<&str>| ArchitectureNode {
            project_id: "harness-flow".to_string(),
            node_key: key.to_string(),
            node_kind: kind,
            storage_engine: eng,
            pillar: None,
            source_path: path.to_string(),
            status,
            introduced_wt: None,
            retired_wt: rwt.map(str::to_string),
            superseded_by_key: None,
            archive_reason: None,
            source_hash: "0123456789abcdef".to_string(),
            last_commit_sha: "ade09ca".to_string(),
            metadata: BTreeMap::new(),
        };
        let rich_nodes = vec![
            mk_node(
                "ctr:cli",
                NodeKind::Container,
                StorageEngine::None,
                "bin/harness",
                NodeStatus::Active,
                None,
            ),
            mk_node(
                "rust:crates/core/src/a.rs",
                NodeKind::RustModule,
                StorageEngine::None,
                "crates/core/src/a.rs",
                NodeStatus::Active,
                None,
            ),
            mk_node(
                "rust:crates/core/src/b.rs",
                NodeKind::RustModule,
                StorageEngine::None,
                "crates/core/src/b.rs",
                NodeStatus::Active,
                None,
            ),
            mk_node(
                "pg5442:harness.t1",
                NodeKind::DbTable,
                StorageEngine::Postgres5442,
                "sql/01.sql",
                NodeStatus::Active,
                None,
            ),
            mk_node(
                "pg5442:harness.t2",
                NodeKind::DbTable,
                StorageEngine::Postgres5442,
                "sql/01.sql",
                NodeStatus::Active,
                None,
            ),
            mk_node(
                "pg5442:harness.old",
                NodeKind::DbTable,
                StorageEngine::Postgres5442,
                "sql/01.sql",
                NodeStatus::Archived,
                Some("WT-75A"),
            ),
        ];
        let one_edge = vec![ArchitectureEdge {
            project_id: "harness-flow".to_string(),
            from_node_key: "pg5442:harness.t1".to_string(),
            to_node_key: "pg5442:harness.t2".to_string(),
            edge_kind: EdgeKind::ForeignKey,
            evidence_path: "sql/01.sql".to_string(),
            last_commit_sha: "ade09ca".to_string(),
            is_active: true,
        }];
        let mm_rich = render_topology_mermaid_td("harness-flow", &rich_nodes, &one_edge);
        assert!(mm_rich.contains("core (2 .rs)"));
        assert!(mm_rich.contains("postgres_5442 (2 objs)"));
        assert!(mm_rich.contains("1 verified edges"));
        assert!(mm_rich.contains("SG_ARCHIVED"));
        assert!(mm_rich.contains("tombstones"));

        let active_only: Vec<ArchitectureNode> = rich_nodes
            .into_iter()
            .filter(|n| n.status == NodeStatus::Active)
            .collect();
        let mm_plain = render_topology_mermaid_td("harness-flow", &active_only, &[]);
        assert!(!mm_plain.contains("SG_ARCHIVED"));
        assert!(!mm_plain.contains("tombstones"));
        assert!(mm_plain.contains("SG_CRATES --> SG_INFRA\n"));
        assert!(!mm_plain.contains("verified edges"));

        // 8. Graphify SHA boundaries & commit_sha_matches length boundaries
        assert_eq!(
            parse_graphify_built_commit("Built from commit: `abcdef`"),
            None
        );
        assert_eq!(
            parse_graphify_built_commit(&format!("Built from commit: `{}`", "a".repeat(41))),
            None
        );
        assert_eq!(
            parse_graphify_built_commit("Built from commit: `zzzzzzzz`"),
            None
        );
        assert_eq!(
            parse_graphify_built_commit("Built from commit: `abcdef0`").as_deref(),
            Some("abcdef0")
        );
        assert!(!commit_sha_matches("abcdef", "abcdef0123"));
        assert!(!commit_sha_matches("abcdef0123", "abcdef"));
        assert!(commit_sha_matches("abcdef0", "abcdef0"));

        // 9. Data-flow graph node kinds, step arithmetic, modulo routing, and edge ID numbering
        let df_multi = build_project_dataflow_graph(
            "harness-flow",
            &[
                "crates/alpha/src/lib.rs".to_string(),
                "crates/harness-core/src/lib.rs".to_string(),
                "crates/risk-core/src/lib.rs".to_string(),
            ],
            &[
                "configs/gates/g.json".to_string(),
                "configs/risk/r.json".to_string(),
                "configs/universe/u.json".to_string(),
            ],
            &[
                "sql/01.sql".to_string(),
                "sql/02.sql".to_string(),
                "sql/03.sql".to_string(),
            ],
        )?;
        let node_by_id = |id: &str| {
            df_multi
                .nodes
                .iter()
                .find(|n| n.id == id)
                .cloned()
                .ok_or_else(|| format!("missing {id}"))
        };
        assert_eq!(node_by_id("cfg_0")?.kind, "frontend");
        assert_eq!(node_by_id("cfg_1")?.kind, "security");
        assert_eq!(node_by_id("cfg_2")?.kind, "security");
        assert_eq!(node_by_id("crate_0")?.kind, "backend");
        assert_eq!(node_by_id("crate_0")?.step, 1);
        assert_eq!(node_by_id("crate_1")?.kind, "security");
        assert_eq!(node_by_id("crate_1")?.step, 2);
        assert_eq!(node_by_id("crate_2")?.kind, "security");
        assert_eq!(node_by_id("crate_2")?.step, 3);
        assert_eq!(node_by_id("sql_0")?.step, 3);
        assert_eq!(node_by_id("sql_1")?.step, 4);
        assert_eq!(node_by_id("sql_2")?.step, 5);
        let edge_triples: Vec<(&str, &str, &str)> = df_multi
            .edges
            .iter()
            .map(|e| (e.id.as_str(), e.from.as_str(), e.to.as_str()))
            .collect();
        assert_eq!(
            edge_triples,
            vec![
                ("e1", "cfg_0", "crate_0"),
                ("e2", "cfg_1", "crate_1"),
                ("e3", "cfg_2", "crate_2"),
                ("e4", "crate_0", "sql_0"),
                ("e5", "crate_1", "sql_1"),
                ("e6", "crate_2", "sql_2"),
            ]
        );

        // 10. Archive annotation exact value & boundary stripping (no trailing ')' leakage)
        let parsed_simple = parse_archive_annotation_line("-- @archived(wt=WT-70)")?
            .ok_or("expected parsed archive annotation")?;
        assert_eq!(parsed_simple.retired_wt, "WT-70");
        assert_eq!(parsed_simple.status, NodeStatus::Archived);
        assert_eq!(parsed_simple.reason, None);
        let parsed_reason = parse_archive_annotation_line(
            "-- @archived(wt=WT-70, replaced_by=pg5442:harness.v2, reason=\"legacy\")",
        )?
        .ok_or("expected parsed reason annotation")?;
        assert_eq!(parsed_reason.retired_wt, "WT-70");
        assert_eq!(
            parsed_reason.superseded_by_key.as_deref(),
            Some("pg5442:harness.v2")
        );
        assert_eq!(parsed_reason.status, NodeStatus::Superseded);
        assert_eq!(parsed_reason.reason.as_deref(), Some("legacy"));
        assert!(parse_archive_annotation_line("-- @archived()").is_err());
        assert!(parse_archive_annotation_line("-- @archived(wt=WT-70").is_err());

        // 11. Unbounded column assignment (>5 nodes per lane preserved without silent truncation)
        let wide_crates: Vec<String> = (0..7).map(|i| format!("crates/c{i}/src/lib.rs")).collect();
        let wide_cfgs: Vec<String> = (0..7).map(|i| format!("configs/b{i}/cfg.json")).collect();
        let wide_sqls: Vec<String> = (1..=8).map(|i| format!("sql/{i:02}_schema.sql")).collect();
        let df_wide =
            build_project_dataflow_graph("harness-flow", &wide_crates, &wide_cfgs, &wide_sqls)?;
        assert_eq!(df_wide.nodes.iter().filter(|n| n.lane == 0).count(), 7);
        assert_eq!(df_wide.nodes.iter().filter(|n| n.lane == 1).count(), 7);
        assert_eq!(df_wide.nodes.iter().filter(|n| n.lane == 2).count(), 8);
        assert!(df_wide.nodes.iter().any(|n| n.lane == 2 && n.col == 7));

        Ok(())
    }

    #[test]
    fn test_wt75b_tombstone_guards_anti_resurrection_noca_handoff_and_init_project()
    -> Result<(), String> {
        let mk_tomb = |key: &str, path: &str, wt: &str, repl: Option<&str>, active: bool| {
            ArchivedTombstoneRecord {
                project_id: "harness-flow".to_string(),
                node_key: key.to_string(),
                node_kind: if key.starts_with("pg5442:") {
                    NodeKind::DbTable
                } else {
                    NodeKind::RustModule
                },
                storage_engine: if key.starts_with("pg5442:") {
                    StorageEngine::Postgres5442
                } else {
                    StorageEngine::None
                },
                source_path: path.to_string(),
                status: if active {
                    NodeStatus::Active
                } else if repl.is_some() {
                    NodeStatus::Superseded
                } else {
                    NodeStatus::Archived
                },
                retired_wt: wt.to_string(),
                superseded_by_key: repl.map(str::to_string),
                replacement_source_path: None,
                archive_reason: Some("retired legacy".to_string()),
            }
        };

        // 1. select_tombstone_guards_for_scope: excludes Active, prioritizes scope + DB, caps at 5
        let mut many_tombs = vec![
            mk_tomb(
                "rust:active_mod",
                "crates/a/src/active.rs",
                "WT-1",
                None,
                true,
            ),
            mk_tomb(
                "rust:legacy_router",
                "crates/target/src/legacy_router.rs",
                "WT-70",
                Some("rust:new_router"),
                false,
            ),
            mk_tomb(
                "pg5442:harness.legacy_audit_log",
                "sql/01_legacy.sql",
                "WT-68",
                Some("pg5442:harness.security_audit_events"),
                false,
            ),
        ];
        for idx in 0..8 {
            many_tombs.push(mk_tomb(
                &format!("pg5442:harness.old_tbl_{idx}"),
                &format!("sql/0{idx}_old.sql"),
                &format!("WT-5{idx}"),
                None,
                false,
            ));
        }
        let guard_entries: Vec<TombstoneGuardEntry> = many_tombs
            .iter()
            .map(|t| TombstoneGuardEntry {
                node_key: t.node_key.clone(),
                source_path: t.source_path.clone(),
                status: t.status,
                retired_wt: t.retired_wt.clone(),
                superseded_by_key: t.superseded_by_key.clone(),
                replacement_source_path: t.replacement_source_path.clone(),
                archive_reason: t.archive_reason.clone(),
            })
            .collect();
        let guards = select_tombstone_guards_for_scope(
            &guard_entries,
            "crates/target",
            MAX_JIT_TOMBSTONE_GUARDS + 3,
        );
        assert_eq!(guards.len(), MAX_JIT_TOMBSTONE_GUARDS);
        assert!(guards.iter().all(|g| g.node_key != "rust:active_mod"));
        assert_eq!(guards[0].node_key, "rust:legacy_router");
        assert_eq!(guards[1].node_key, "pg5442:harness.legacy_audit_log");
        let rendered = render_jit_tombstone_guard_block(&guards);
        assert!(rendered.contains("[ARCHIVED / TOMBSTONE GUARD]"));
        assert!(rendered.contains("rust:legacy_router"));
        assert!(rendered.contains("WT-70"));
        assert!(rendered.contains("rust:new_router"));
        assert!(render_jit_tombstone_guard_block(&[]).is_empty());

        // 2. anchor_matches_tombstone & find_tombstone_stale_lessons_offline
        assert!(anchor_matches_tombstone(
            "harness.legacy_audit_log",
            &many_tombs[2]
        ));
        assert!(anchor_matches_tombstone("legacy_audit_log", &many_tombs[2]));
        assert!(anchor_matches_tombstone(
            "crates/target/src/legacy_router.rs",
            &many_tombs[1]
        ));
        assert!(!anchor_matches_tombstone(
            "crates/a/src/active.rs",
            &many_tombs[0]
        ));
        let stale = find_tombstone_stale_lessons_offline(
            &[
                ("HL-900".to_string(), vec!["legacy_audit_log".to_string()]),
                (
                    "HL-901".to_string(),
                    vec!["crates/a/src/active.rs".to_string()],
                ),
                (
                    "HL-902".to_string(),
                    vec!["crates/target/src/legacy_router.rs".to_string()],
                ),
            ],
            &many_tombs,
        );
        assert_eq!(stale.len(), 2);
        assert_eq!(stale[0].lesson_id, "HL-900");
        assert_eq!(stale[0].node_key, "pg5442:harness.legacy_audit_log");
        assert_eq!(stale[1].lesson_id, "HL-902");
        assert_eq!(stale[1].retired_wt, "WT-70");

        // 3. extract_tombstone_match_tokens, exempt paths, and scan_added_diff_lines_for_resurrection
        let sql_tokens = extract_tombstone_match_tokens(&many_tombs[2]);
        assert!(sql_tokens.contains(&"harness.legacy_audit_log".to_string()));
        assert!(sql_tokens.contains(&"legacy_audit_log".to_string()));
        let generic_mod = mk_tomb("rust:lib", "crates/foo/src/lib.rs", "WT-10", None, false);
        assert!(!extract_tombstone_match_tokens(&generic_mod).contains(&"lib".to_string()));
        assert!(is_anti_resurrection_exempt_path(
            "docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"
        ));
        assert!(is_anti_resurrection_exempt_path("docs/specs/SPEC_X.md"));
        assert!(!is_anti_resurrection_exempt_path(
            "crates/nautilus-rust-harness/src/pg_store.rs"
        ));
        let sample_diff = concat!(
            "diff --git a/docs/architecture/notes.md b/docs/architecture/notes.md\n",
            "+++ b/docs/architecture/notes.md\n",
            "+Mentions legacy_audit_log in docs only\n",
            "diff --git a/crates/nautilus-rust-harness/src/pg_store.rs b/crates/nautilus-rust-harness/src/pg_store.rs\n",
            "+++ b/crates/nautilus-rust-harness/src/pg_store.rs\n",
            "-let old = \"SELECT * FROM harness.legacy_audit_log\";\n",
            "+// @archived(wt=WT-68) legacy_audit_log\n",
            "+",
            "DROP",
            " ",
            "TABLE",
            " IF EXISTS harness.legacy_audit_log;\n",
            "+let live = \"SELECT * FROM harness.legacy_audit_log WHERE id = 1\";\n",
            "+let other = \"SELECT * FROM legacy_audit_log_v2\";\n",
            "diff --git a/crates/target/src/lib.rs b/crates/target/src/lib.rs\n",
            "+++ b/crates/target/src/lib.rs\n",
            "+use crate::legacy_router::route;\n"
        );
        let violations = scan_added_diff_lines_for_resurrection(sample_diff, &many_tombs);
        assert_eq!(violations.len(), 2, "got: {violations:?}");
        assert_eq!(
            violations[0].file_path,
            "crates/nautilus-rust-harness/src/pg_store.rs"
        );
        assert_eq!(
            violations[0].tombstone_node_key,
            "pg5442:harness.legacy_audit_log"
        );
        assert_eq!(violations[1].file_path, "crates/target/src/lib.rs");
        assert_eq!(violations[1].tombstone_node_key, "rust:legacy_router");

        // 4. NOCA config_pin_hash & monotonic_budget fail-closed verification
        let c1 = serde_json::json!({
            "wt_id": "WT-75B",
            "branch_name": "feat/wt75B-task",
            "allowed_paths": ["crates/b.rs", "crates/a.rs"],
            "risk_lane": "high_risk",
            "requires_db_test": true,
            "spec_path": "docs/specs/SPEC_WT75B.md",
            "plan_path": "docs/plans/PLAN_WT75B.md"
        });
        let c2_reordered = serde_json::json!({
            "plan_path": "docs/plans/PLAN_WT75B.md",
            "spec_path": "docs/specs/SPEC_WT75B.md",
            "requires_db_test": true,
            "risk_lane": "high_risk",
            "allowed_paths": ["crates/a.rs", "crates/b.rs"],
            "branch_name": "feat/wt75B-task",
            "task_id": "WT-75B"
        });
        let c3_drifted = serde_json::json!({
            "wt_id": "WT-75B",
            "branch_name": "feat/wt75B-task",
            "allowed_paths": ["crates/a.rs", "crates/b.rs", "bin/releases/**"],
            "risk_lane": "high_risk",
            "requires_db_test": true,
            "spec_path": "docs/specs/SPEC_WT75B.md",
            "plan_path": "docs/plans/PLAN_WT75B.md"
        });
        let pin1 = compute_contract_config_pin_hash(&c1)?;
        let pin2 = compute_contract_config_pin_hash(&c2_reordered)?;
        let pin3 = compute_contract_config_pin_hash(&c3_drifted)?;
        assert_eq!(pin1.len(), 16);
        assert_eq!(pin1, pin2);
        assert_ne!(pin1, pin3);
        assert!(compute_contract_config_pin_hash(&serde_json::json!(["not_object"])).is_err());

        assert_eq!(
            verify_resume_config_pin_and_budget(Some(&pin1), &pin2, Some(5800), Some(4200))?,
            4200
        );
        assert_eq!(
            verify_resume_config_pin_and_budget(Some(&pin1), &pin2, Some(4200), None)?,
            4200
        );
        let drift_err =
            verify_resume_config_pin_and_budget(Some(&pin1), &pin3, Some(5800), None).unwrap_err();
        assert!(drift_err.contains("RESUME_CONFIG_PIN_DRIFT"), "{drift_err}");
        let widen_err =
            verify_resume_config_pin_and_budget(Some(&pin1), &pin2, Some(4200), Some(5000))
                .unwrap_err();
        assert!(
            widen_err.contains("MONOTONIC_BUDGET_WIDENED"),
            "{widen_err}"
        );
        let zero_err = verify_resume_config_pin_and_budget(Some(&pin1), &pin2, Some(4200), Some(0))
            .unwrap_err();
        assert!(zero_err.contains("MONOTONIC_BUDGET_WIDENED"), "{zero_err}");

        // 5. 5-Section Handoff extraction & summary builder
        let trace_md = concat!(
            "# TRACE_WT75B\n",
            "## [FRICTION_TAGS]\n",
            "- First attempt failed with T7 line limit overflow.\n",
            "- Blocked by stale Graphify commit before rebuild.\n",
            "## [DECISIONS]\n",
            "- All tests passed cleanly afterwards.\n"
        );
        let failed = extract_failed_approaches_from_trace(trace_md);
        assert_eq!(failed.len(), 2);
        assert!(failed[0].contains("T7 line limit"));
        let summary = build_five_section_handoff_summary(
            "WT-75B",
            Some(&pin1),
            Some(4200),
            9,
            0,
            0.05,
            trace_md,
            &many_tombs,
            &["Run --close-prepare WT-75B".to_string()],
        )?;
        assert_eq!(summary.config_pin_hash, pin1);
        assert_eq!(summary.monotonic_budget, Some(4200));
        assert!(!summary.archived_tombstones_touched.is_empty());
        let empty_summary =
            build_five_section_handoff_summary("WT-75B", None, None, 0, 0, 0.0, "", &[], &[])?;
        assert_eq!(empty_summary.config_pin_hash, "UNPINNED");
        assert_eq!(empty_summary.monotonic_budget, None);
        assert_eq!(empty_summary.failed_approaches, vec!["NONE_RECORDED"]);
        assert!(
            build_five_section_handoff_summary("WT-75B", None, None, 0, 0, f64::NAN, "", &[], &[])
                .is_err()
        );

        // 6. --init-project stack validator & 4-marker Atlas scaffold
        assert_eq!(validate_init_project_stack("RUST")?, "rust");
        assert_eq!(validate_init_project_stack("polyglot")?, "polyglot");
        assert!(validate_init_project_stack("fortran").is_err());
        assert_eq!(CANONICAL_DOCS_SUBDIRS.len(), 7);
        let atlas = render_canonical_4_marker_atlas_scaffold("nautilus-quant", "rust")?;
        for marker in [
            "AUTO-GENERATED-META:START",
            "AUTO-GENERATED-META:END",
            "AUTO-GENERATED-MINDMAP-AS-CODE:START",
            "AUTO-GENERATED-MINDMAP-AS-CODE:END",
            "AUTO-GENERATED-DOCT-INVENTORY:START",
            "AUTO-GENERATED-DOCT-INVENTORY:END",
            "AUTO-GENERATED-ARCHIVE-TOMBSTONE:START",
            "AUTO-GENERATED-ARCHIVE-TOMBSTONE:END",
        ] {
            assert!(atlas.contains(marker), "missing marker {marker}");
        }
        assert!(render_canonical_4_marker_atlas_scaffold("BAD ID!", "rust").is_err());

        Ok(())
    }

    #[test]
    fn test_wt75b_mutation_hardening_edge_boundaries() -> Result<(), String> {
        // 1. Exhaustive prefix_matches_path & select_tombstone_guards_for_scope boundaries
        assert!(!prefix_matches_path("crates/target/a.rs", ""));
        assert!(!prefix_matches_path("", "crates/target"));
        assert!(prefix_matches_path("crates/target/a.rs", "**"));
        assert!(prefix_matches_path("crates/target/a.rs", "*"));
        assert!(prefix_matches_path("crates/target", "crates/target/**"));
        assert!(prefix_matches_path(
            "crates/target/a.rs",
            "crates/target/**"
        ));
        assert!(!prefix_matches_path(
            "crates/target_other/a.rs",
            "crates/target/**"
        ));
        assert!(prefix_matches_path("crates/target", "crates/target/*"));
        assert!(prefix_matches_path("crates/target/a.rs", "crates/target/*"));
        assert!(!prefix_matches_path(
            "crates/target_other/a.rs",
            "crates/target/*"
        ));
        assert!(prefix_matches_path("crates/target/a.rs", "crates/target/"));
        assert!(prefix_matches_path("crates/target", "crates/target"));

        let extra_entries = vec![
            TombstoneGuardEntry {
                node_key: "rust:blank_wt_mod".to_string(),
                source_path: "crates/target/src/blank_wt.rs".to_string(),
                status: NodeStatus::Archived,
                retired_wt: "   ".to_string(),
                superseded_by_key: None,
                replacement_source_path: None,
                archive_reason: Some("   ".to_string()),
            },
            TombstoneGuardEntry {
                node_key: "ts5443:market.old_bars".to_string(),
                source_path: "sql/02_ts.sql".to_string(),
                status: NodeStatus::Dropped,
                retired_wt: "WT-61".to_string(),
                superseded_by_key: None,
                replacement_source_path: None,
                archive_reason: Some("   ".to_string()),
            },
            TombstoneGuardEntry {
                node_key: "redis6389:old_cache_key".to_string(),
                source_path: "configs/redis.toml".to_string(),
                status: NodeStatus::Superseded,
                retired_wt: "WT-62".to_string(),
                superseded_by_key: Some("redis6389:new_cache_key".to_string()),
                replacement_source_path: None,
                archive_reason: Some("replaced by v2".to_string()),
            },
            TombstoneGuardEntry {
                node_key: "rust:unrelated_other".to_string(),
                source_path: "crates/unrelated/src/x.rs".to_string(),
                status: NodeStatus::Archived,
                retired_wt: "WT-63".to_string(),
                superseded_by_key: None,
                replacement_source_path: None,
                archive_reason: None,
            },
        ];
        assert!(select_tombstone_guards_for_scope(&extra_entries, "crates/target", 0).is_empty());
        assert!(select_tombstone_guards_for_scope(&[], "crates/target", 5).is_empty());
        let extra_selected = select_tombstone_guards_for_scope(&extra_entries, "crates/target", 5);
        assert_eq!(extra_selected.len(), 2);
        assert!(
            extra_selected
                .iter()
                .all(|g| g.node_key != "rust:blank_wt_mod")
        );
        assert!(
            extra_selected
                .iter()
                .all(|g| g.node_key != "rust:unrelated_other")
        );
        assert!(
            extra_selected
                .iter()
                .any(|g| g.node_key == "ts5443:market.old_bars")
        );
        assert!(
            extra_selected
                .iter()
                .any(|g| g.node_key == "redis6389:old_cache_key")
        );
        let extra_rendered = render_jit_tombstone_guard_block(&extra_selected);
        assert!(extra_rendered.contains("(replaced by v2)"));
        assert!(extra_rendered.contains("(retired)"));

        // 2. extract_tombstone_match_tokens length & rust-path arm boundaries
        let mk = |key: &str, src: &str, wt: &str, sup: Option<&str>| ArchivedTombstoneRecord {
            project_id: "harness-flow".to_string(),
            node_key: key.to_string(),
            node_kind: NodeKind::RustModule,
            storage_engine: StorageEngine::None,
            source_path: src.to_string(),
            status: NodeStatus::Superseded,
            retired_wt: wt.to_string(),
            superseded_by_key: sup.map(str::to_string),
            replacement_source_path: None,
            archive_reason: Some("retired".to_string()),
        };
        let rust_path_mod = mk(
            "rust:crates/target/src/my_old_mod.rs",
            "a.rs",
            "WT-11",
            None,
        );
        let rust_path_tokens = extract_tombstone_match_tokens(&rust_path_mod);
        assert!(rust_path_tokens.contains(&"my_old_mod".to_string()));
        assert!(!rust_path_tokens.contains(&"a.rs".to_string()));
        let exact5_src = mk("config:abcd", "ab.rs", "WT-12", None);
        let exact5_tokens = extract_tombstone_match_tokens(&exact5_src);
        assert!(exact5_tokens.contains(&"ab.rs".to_string()));
        assert!(!exact5_tokens.contains(&"abcd".to_string()));
        let exact5_cfg = mk("config:abcde", "a.rs", "WT-13", None);
        assert!(extract_tombstone_match_tokens(&exact5_cfg).contains(&"abcde".to_string()));

        // 3. Every is_anti_resurrection_exempt_path branch independently (non-.md files)
        assert!(is_anti_resurrection_exempt_path(
            "docs/architecture/tombstones.json"
        ));
        assert!(is_anti_resurrection_exempt_path(
            "docs/specs/spec_meta.yaml"
        ));
        assert!(is_anti_resurrection_exempt_path(
            "docs/plans/plan_meta.yaml"
        ));
        assert!(is_anti_resurrection_exempt_path(
            "docs/traces/trace_raw.txt"
        ));
        assert!(is_anti_resurrection_exempt_path("docs/reports/audit.json"));
        assert!(is_anti_resurrection_exempt_path("docs/decisions/adr.txt"));
        assert!(is_anti_resurrection_exempt_path("README.md"));
        assert!(!is_anti_resurrection_exempt_path(
            "crates/nautilus-rust-harness/src/pg_store.rs"
        ));

        // 4. contains_identifier_token exact length & index-0 boundaries
        assert!(!contains_identifier_token("abc", ""));
        assert!(!contains_identifier_token("abc", "abcd"));
        assert!(contains_identifier_token("abcde", "abcde"));
        assert!(contains_identifier_token("legacy_router", "legacy_router"));
        assert!(!contains_identifier_token(
            "xlegacy_router",
            "legacy_router"
        ));

        // 5. scan_added_diff_lines_for_resurrection hunk line numbers, SQL teardown & blank hint
        let tombs = vec![
            mk(
                "pg5442:harness.legacy_audit_log",
                "sql/01_legacy.sql",
                "WT-68",
                Some("pg5442:harness.security_audit_events"),
            ),
            mk(
                "rust:crates/target/src/dead_blank_hint.rs",
                "crates/target/src/dead_blank_hint.rs",
                "WT-69",
                Some("   "),
            ),
        ];
        assert!(scan_added_diff_lines_for_resurrection("   ", &tombs).is_empty());
        assert!(scan_added_diff_lines_for_resurrection("+use dead_blank_hint;", &[]).is_empty());
        let diff = concat!(
            "diff --git a/crates/nautilus-rust-harness/src/pg_store.rs b/crates/nautilus-rust-harness/src/pg_store.rs\n",
            "+++ b/crates/nautilus-rust-harness/src/pg_store.rs\n",
            "@@ -1,3 +40,8 @@\n",
            "+",
            "DROP",
            " ",
            "TABLE",
            " IF EXISTS harness.legacy_audit_log;\n",
            "+",
            "DROP",
            " ",
            "VIEW",
            " IF EXISTS harness.legacy_audit_log;\n",
            "+",
            "DROP",
            " ",
            "MATERIALIZED",
            " ",
            "VIEW",
            " IF EXISTS harness.legacy_audit_log;\n",
            "+SELECT TABLE harness.legacy_audit_log;\n",
            "+",
            "DROP",
            " MATERIALIZED INDEX harness.legacy_audit_log;\n",
            "+let live = \"SELECT * FROM harness.legacy_audit_log WHERE id = 1\";\n",
            "diff --git a/crates/target/src/lib.rs b/crates/target/src/lib.rs\n",
            "+++ b/crates/target/src/lib.rs\n",
            "@@ -1,1 +10,1 @@\n",
            "+use crate::dead_blank_hint::go;\n"
        );
        let violations = scan_added_diff_lines_for_resurrection(diff, &tombs);
        assert_eq!(violations.len(), 4, "got: {violations:?}");
        assert_eq!(violations[0].line_number, 43);
        assert_eq!(
            violations[0].replacement_hint,
            "pg5442:harness.security_audit_events"
        );
        assert_eq!(violations[1].line_number, 44);
        assert_eq!(violations[2].line_number, 45);
        assert_eq!(violations[3].line_number, 10);
        assert!(violations[3].replacement_hint.contains("no replacement"));

        // 6. verify_resume_config_pin_and_budget exact equality & hex/len validation
        let pin = "0123456789abcdef";
        assert_eq!(
            verify_resume_config_pin_and_budget(Some(pin), pin, Some(4200), Some(4200))?,
            4200
        );
        assert!(verify_resume_config_pin_and_budget(None, "abcdef", Some(100), None).is_err());
        assert!(
            verify_resume_config_pin_and_budget(None, "zzzzzzzzzzzzzzzz", Some(100), None).is_err()
        );

        // 7. extract_failed_approaches_from_trace sentinel-entry filters
        let trace_md = concat!(
            "# TRACE\n",
            "## [DEFECTS_AND_BUGS_FIXED]\n",
            "- \n",
            "- None recorded.\n",
            "- Zero defects logged during initialization.\n",
            "- None\n",
            "## [FRICTION_TAGS]\n",
            "- Real friction item.\n"
        );
        let failed = extract_failed_approaches_from_trace(trace_md);
        assert_eq!(failed, vec!["Real friction item.".to_string()]);

        Ok(())
    }
}
