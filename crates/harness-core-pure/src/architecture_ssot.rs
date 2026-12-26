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
}
