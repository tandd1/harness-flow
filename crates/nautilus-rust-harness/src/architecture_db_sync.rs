//! @module: NAUTILUS_RUST_NODE
//! @pillar: P3_PERSISTENCE_AND_STATE_STORAGE
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Dual-mode Unified Living Architecture SSOT snapshot builder, PostgreSQL :5442 upsert adapter, offline tombstone exporter, and pure-Rust CodeGraph/Graphify freshness reader
//! @q2_coupling: Upstream(doct_scanner.rs::run_doct_sync_and_verify) -> Downstream(harness_core_pure::architecture_ssot, pg_store::PgExecutor, docs/architecture/living_architecture_tombstones.json, PostgreSQL :5442)
//! @q3_bounds: Zero edits to pg_store.rs; FileOnly writes deterministic tombstones JSON without DB calls; Postgres upserts strictly valid FK-closed nodes/edges; SQL quotes escaped fail-closed
//! @q4_test: crates/nautilus-rust-harness/src/architecture_db_sync.rs::test_wt75a_architecture_db_sync_file_only_sql_batch_and_freshness

use crate::config::{PgConnectionConfig, RepoContext, StateBackend, get_arg_value};
use crate::doct_scanner::RustFileDoctRecord;
use crate::pg_store::PgExecutor;
use anyhow::{Context, Result};
use harness_core_pure::architecture_ssot::{
    ArchitectureEdge, ArchitectureNode, ArchitectureSnapshot, AtlasMetaSummary, EdgeKind,
    GraphFreshnessSummary, NodeKind, NodeStatus, StorageEngine, commit_sha_matches,
    compute_canonical_json_hash, compute_ssot_fnv1a64_hex, diff_architecture_snapshots,
    parse_doct_lifecycle_metadata, parse_graphify_built_commit,
    parse_sql_ddl_and_archived_annotations, rebuild_tombstones, render_atlas_meta_block,
    render_atlas_tombstone_table, replace_required_auto_block, validate_project_id,
    validate_safe_rel_path,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

/// Canonical derived tombstone and snapshot JSON path inside every governed repository.
pub const TOMBSTONES_JSON_REL_PATH: &str = "docs/architecture/living_architecture_tombstones.json";

/// Precomputed Unified Living Architecture SSOT bundle consumed by `doct_scanner.rs`.
#[derive(Debug, Clone)]
pub struct PreparedArchitectureSsot {
    /// Complete deterministic architecture snapshot (nodes, edges, tombstones).
    pub snapshot: ArchitectureSnapshot,
    /// Metadata summary rendered into `AUTO-GENERATED-META`.
    pub atlas_meta: AtlasMetaSummary,
    /// Count of active database objects (`DB_TABLE`, `DB_VIEW`, `DB_MATVIEW`).
    pub active_db_objects_count: usize,
    /// Count of archived, superseded, or dropped tombstones.
    pub archived_tombstones_count: usize,
}

/// Builds the complete `PreparedArchitectureSsot` bundle (Git `HEAD`, Graph freshness, SQL/Rust/Config snapshot).
pub fn prepare_architecture_ssot(
    repo_ctx: &RepoContext,
    args: &[String],
    records: &[RustFileDoctRecord],
    cfg_files: &[PathBuf],
    sql_files: &[PathBuf],
) -> Result<PreparedArchitectureSsot> {
    let (head_sha, head_epoch_secs) = read_head_commit_info(&repo_ctx.repo_root)?;
    let freshness = read_graph_freshness(&repo_ctx.repo_root, &head_sha, Some(head_epoch_secs))?;
    let sync_wt_label = resolve_sync_wt_label(args);
    let snapshot = build_live_architecture_snapshot(
        repo_ctx,
        records,
        cfg_files,
        sql_files,
        &head_sha,
        &sync_wt_label,
    )?;
    let active_db_objects_count = snapshot
        .nodes
        .iter()
        .filter(|n| {
            n.status == NodeStatus::Active
                && matches!(
                    n.node_kind,
                    NodeKind::DbTable | NodeKind::DbView | NodeKind::DbMatview
                )
        })
        .count();
    let archived_tombstones_count = snapshot.tombstones.len();
    let atlas_meta = AtlasMetaSummary {
        project_id: repo_ctx.project_id.clone(),
        commit_sha: head_sha,
        rust_files_count: records.len(),
        active_db_objects_count,
        archived_tombstones_count,
        config_files_count: cfg_files.len(),
        freshness,
    };
    Ok(PreparedArchitectureSsot {
        snapshot,
        atlas_meta,
        active_db_objects_count,
        archived_tombstones_count,
    })
}

/// Fail-closed 4-marker synchronization for `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`.
/// Returns `Err("[MISSING_ATLAS_MARKER] ...")` if the Atlas file is absent or any of the 4 mandatory markers is missing.
pub fn sync_master_atlas_4_markers(
    master_atlas: &Path,
    snapshot: &ArchitectureSnapshot,
    atlas_meta: &AtlasMetaSummary,
    top_mermaid: &str,
    inventory_md: &str,
) -> Result<bool> {
    if !master_atlas.exists() {
        anyhow::bail!(
            "[MISSING_ATLAS_MARKER] Master Living Architecture Atlas `{}` does not exist; refusing silent --sync skip (all 4 mandatory markers are required).",
            master_atlas.display()
        );
    }
    let meta_md = render_atlas_meta_block(atlas_meta);
    let tombstones_md = render_atlas_tombstone_table(&snapshot.tombstones);
    let orig = fs::read_to_string(master_atlas)
        .with_context(|| format!("Failed reading `{}`", master_atlas.display()))?;
    let mut updated = orig.clone();
    for (start_m, end_m, payload) in [
        (
            "<!-- AUTO-GENERATED-META:START -->",
            "<!-- AUTO-GENERATED-META:END -->",
            meta_md.as_str(),
        ),
        (
            "<!-- AUTO-GENERATED-MINDMAP-AS-CODE:START -->",
            "<!-- AUTO-GENERATED-MINDMAP-AS-CODE:END -->",
            top_mermaid,
        ),
        (
            "<!-- AUTO-GENERATED-DOCT-INVENTORY:START -->",
            "<!-- AUTO-GENERATED-DOCT-INVENTORY:END -->",
            inventory_md,
        ),
        (
            "<!-- AUTO-GENERATED-ARCHIVE-TOMBSTONE:START -->",
            "<!-- AUTO-GENERATED-ARCHIVE-TOMBSTONE:END -->",
            tombstones_md.as_str(),
        ),
    ] {
        updated = replace_required_auto_block(&updated, start_m, end_m, payload)
            .map_err(|e| anyhow::anyhow!("{e} in `{}`", master_atlas.display()))?;
    }
    if updated != orig {
        fs::write(master_atlas, updated)
            .with_context(|| format!("Failed writing `{}`", master_atlas.display()))?;
        return Ok(true);
    }
    Ok(false)
}

/// Parses `git show -s --format=%H %ct HEAD` stdout fail-closed (`L5_FAIL_CLOSED`).
fn parse_git_head_commit_output(text: &str) -> Result<(String, u64)> {
    let mut parts = text.split_whitespace();
    let sha = parts
        .next()
        .filter(|s| s.len() >= 7 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "[GIT_HEAD_UNAVAILABLE] Invalid or missing Git HEAD SHA in output `{}`",
                text.trim()
            )
        })?;
    let epoch = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "[GIT_HEAD_UNAVAILABLE] Invalid or missing Git HEAD commit timestamp in output `{}`",
                text.trim()
            )
        })?;
    Ok((sha, epoch))
}

/// Reads current Git `HEAD` full commit SHA and commit Unix timestamp (`seconds`), failing closed on any Git error.
pub fn read_head_commit_info(repo_root: &Path) -> Result<(String, u64)> {
    let out = Command::new("git")
        .args(["show", "-s", "--format=%H %ct", "HEAD"])
        .current_dir(repo_root)
        .output()
        .with_context(|| {
            format!(
                "[GIT_HEAD_UNAVAILABLE] Failed invoking `git show` in `{}`",
                repo_root.display()
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!(
            "[GIT_HEAD_UNAVAILABLE] `git show HEAD` exited with {} in `{}`: {}",
            out.status,
            repo_root.display(),
            stderr.trim()
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_git_head_commit_output(&text)
}

/// Resolves the retiring worktree label for snapshot diff reconciliation during `--sync`.
pub fn resolve_sync_wt_label(args: &[String]) -> String {
    for flag in [
        "--prepare-wt",
        "--close-prepare",
        "--complete-seal",
        "--pipeline",
        "--audit-quality",
        "--wt-id",
    ] {
        if let Some(wt) = get_arg_value(args, flag)
            && !wt.trim().is_empty()
        {
            return wt.trim().to_string();
        }
    }
    "SYNC_RECONCILED".to_string()
}

/// Reads `.codegraph/codegraph.db` and `graphify-out/GRAPH_REPORT.md` freshness in pure Rust (zero Python/SQLite CLI).
/// Fail-closed: propagates read/parse errors when `GRAPH_REPORT.md` or `codegraph.db` is present and unreadable/malformed;
/// represents an absent index explicitly with `Some(false)` freshness (`STALE`/`UNINDEXED`).
pub fn read_graph_freshness(
    repo_root: &Path,
    head_sha: &str,
    head_epoch_secs: Option<u64>,
) -> Result<GraphFreshnessSummary> {
    let trimmed_head = head_sha.trim();
    let head_opt = (!trimmed_head.is_empty()).then(|| trimmed_head.to_string());

    let codegraph_db = repo_root.join(".codegraph").join("codegraph.db");
    let codegraph_fresh = if codegraph_db.is_file() {
        let mtime_secs = fs::metadata(&codegraph_db)
            .with_context(|| {
                format!(
                    "[CODEGRAPH_STAT_FAILED] Failed reading metadata for `{}`",
                    codegraph_db.display()
                )
            })?
            .modified()
            .with_context(|| {
                format!(
                    "[CODEGRAPH_STAT_FAILED] Failed reading mtime for `{}`",
                    codegraph_db.display()
                )
            })?
            .duration_since(UNIX_EPOCH)
            .with_context(|| {
                format!(
                    "[CODEGRAPH_STAT_FAILED] Clock before UNIX_EPOCH for `{}`",
                    codegraph_db.display()
                )
            })?
            .as_secs();
        Some(head_epoch_secs.is_some_and(|commit_secs| mtime_secs.saturating_add(2) >= commit_secs))
    } else {
        Some(false)
    };

    let graph_report = repo_root.join("graphify-out").join("GRAPH_REPORT.md");
    let (graphify_commit_sha, graphify_fresh) = if graph_report.exists() {
        let md = fs::read_to_string(&graph_report).with_context(|| {
            format!(
                "[GRAPH_REPORT_READ_FAILED] Failed reading `{}`",
                graph_report.display()
            )
        })?;
        let sha = parse_graphify_built_commit(&md).ok_or_else(|| {
            anyhow::anyhow!(
                "[GRAPH_REPORT_PARSE_FAILED] Missing valid `Built from commit:` SHA in `{}`",
                graph_report.display()
            )
        })?;
        let fresh = head_opt
            .as_deref()
            .is_some_and(|h| commit_sha_matches(h, &sha));
        (Some(sha), Some(fresh))
    } else {
        (None, Some(false))
    };

    Ok(GraphFreshnessSummary {
        head_commit_sha: head_opt,
        codegraph_fresh,
        graphify_commit_sha,
        graphify_fresh,
    })
}

/// Builds a deterministic, fail-closed `ArchitectureSnapshot` from Rust `@doct` records, configs, and SQL schemas.
pub fn build_live_architecture_snapshot(
    repo_ctx: &RepoContext,
    records: &[RustFileDoctRecord],
    cfg_files: &[PathBuf],
    sql_files: &[PathBuf],
    head_sha: &str,
    default_retired_wt: &str,
) -> Result<ArchitectureSnapshot> {
    let project_id =
        validate_project_id(&repo_ctx.project_id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let commit = head_sha.trim();
    if commit.is_empty() {
        anyhow::bail!(
            "[GIT_HEAD_EMPTY] Commit SHA cannot be empty when building architecture snapshot."
        );
    }

    let mut nodes_by_key: BTreeMap<String, ArchitectureNode> = BTreeMap::new();
    let mut edges_set: BTreeSet<ArchitectureEdge> = BTreeSet::new();

    for rec in records {
        let rel = validate_safe_rel_path(&rec.rel_path).map_err(|e| anyhow::anyhow!("{e}"))?;
        let (status, retired_wt, superseded_by_key, archive_reason) =
            parse_doct_lifecycle_metadata(&rec.tags).map_err(|e| anyhow::anyhow!("{e}"))?;
        let full_path = repo_ctx.repo_root.join(&rel);
        let source_bytes = fs::read(&full_path).with_context(|| {
            format!(
                "Failed reading Rust module `{}` for SSOT hash",
                full_path.display()
            )
        })?;
        let node_key = format!("rust:{rel}");
        let mut metadata = BTreeMap::new();
        metadata.insert("maturity_tier".to_string(), rec.maturity_tier.clone());
        metadata.insert("symbols_count".to_string(), rec.symbols.len().to_string());
        let node = ArchitectureNode {
            project_id: project_id.clone(),
            node_key: node_key.clone(),
            node_kind: NodeKind::RustModule,
            storage_engine: StorageEngine::None,
            pillar: rec.tags.get("@pillar").cloned(),
            source_path: rel.clone(),
            status,
            introduced_wt: None,
            retired_wt,
            superseded_by_key: superseded_by_key.clone(),
            archive_reason,
            source_hash: compute_ssot_fnv1a64_hex(&source_bytes),
            last_commit_sha: commit.to_string(),
            metadata,
        };
        node.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Some(repl) = superseded_by_key {
            edges_set.insert(ArchitectureEdge {
                project_id: project_id.clone(),
                from_node_key: repl,
                to_node_key: node_key.clone(),
                edge_kind: EdgeKind::Supersedes,
                evidence_path: rel,
                last_commit_sha: commit.to_string(),
                is_active: true,
            });
        }
        nodes_by_key.insert(node_key, node);
    }

    for cfg_path in cfg_files {
        let rel_raw = cfg_path
            .strip_prefix(&repo_ctx.repo_root)
            .map_err(|_| {
                anyhow::anyhow!(
                    "[ARCH_SSOT_PATH_OUTSIDE_REPO] config path `{}` is outside repo_root `{}`",
                    cfg_path.display(),
                    repo_ctx.repo_root.display()
                )
            })?
            .to_string_lossy()
            .replace('\\', "/");
        let rel = validate_safe_rel_path(&rel_raw).map_err(|e| anyhow::anyhow!("{e}"))?;
        let bytes = fs::read(cfg_path).with_context(|| {
            format!(
                "Failed reading config `{}` for SSOT hash",
                cfg_path.display()
            )
        })?;
        let node_key = format!("cfg:{rel}");
        let node = ArchitectureNode {
            project_id: project_id.clone(),
            node_key: node_key.clone(),
            node_kind: NodeKind::ConfigFile,
            storage_engine: StorageEngine::None,
            pillar: Some("P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES".to_string()),
            source_path: rel,
            status: NodeStatus::Active,
            introduced_wt: None,
            retired_wt: None,
            superseded_by_key: None,
            archive_reason: None,
            source_hash: compute_ssot_fnv1a64_hex(&bytes),
            last_commit_sha: commit.to_string(),
            metadata: BTreeMap::new(),
        };
        node.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
        nodes_by_key.insert(node_key, node);
    }

    for sql_path in sql_files {
        let rel_raw = sql_path
            .strip_prefix(&repo_ctx.repo_root)
            .map_err(|_| {
                anyhow::anyhow!(
                    "[ARCH_SSOT_PATH_OUTSIDE_REPO] SQL path `{}` is outside repo_root `{}`",
                    sql_path.display(),
                    repo_ctx.repo_root.display()
                )
            })?
            .to_string_lossy()
            .replace('\\', "/");
        let rel = validate_safe_rel_path(&rel_raw).map_err(|e| anyhow::anyhow!("{e}"))?;
        let sql_raw = fs::read_to_string(sql_path)
            .with_context(|| format!("Failed reading SQL schema `{}`", sql_path.display()))?;
        let (sql_nodes, sql_edges) =
            parse_sql_ddl_and_archived_annotations(&project_id, &rel, &sql_raw, commit)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        for node in sql_nodes {
            nodes_by_key.insert(node.node_key.clone(), node);
        }
        for edge in sql_edges {
            edges_set.insert(edge);
        }
    }

    let mut snapshot = ArchitectureSnapshot {
        schema_version: "living-ssot-v1".to_string(),
        project_id,
        commit_sha: commit.to_string(),
        snapshot_hash: String::new(),
        nodes: nodes_by_key.into_values().collect(),
        edges: edges_set.into_iter().collect(),
        tombstones: Vec::new(),
    };

    let prev_path = repo_ctx.repo_root.join(TOMBSTONES_JSON_REL_PATH);
    let prev_snapshot: Option<ArchitectureSnapshot> = if prev_path.is_file() {
        let raw = fs::read_to_string(&prev_path).with_context(|| {
            format!(
                "Failed reading previous SSOT snapshot `{}`",
                prev_path.display()
            )
        })?;
        let parsed: ArchitectureSnapshot = serde_json::from_str(&raw).with_context(|| {
            format!(
                "Malformed previous SSOT snapshot JSON `{}`",
                prev_path.display()
            )
        })?;
        Some(parsed)
    } else {
        None
    };

    if let Some(prev) = prev_snapshot.as_ref() {
        diff_architecture_snapshots(Some(prev), &mut snapshot, default_retired_wt)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    } else {
        rebuild_tombstones(&mut snapshot);
        snapshot.snapshot_hash = compute_canonical_json_hash(&(&snapshot.nodes, &snapshot.edges))
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }

    Ok(snapshot)
}

fn sql_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

fn sql_opt_quote(opt: Option<&str>) -> String {
    match opt {
        Some(v) => sql_quote(v),
        None => "NULL".to_string(),
    }
}

/// Builds an idempotent, transactional PostgreSQL `:5442` upsert script for `project_registry`,
/// `architecture_nodes`, and FK-closed `architecture_edges` (`L3_DB_SCHEMA`, `L5_FAIL_CLOSED`).
pub fn build_architecture_ssot_upsert_sql(snapshot: &ArchitectureSnapshot) -> Result<String> {
    let valid_proj =
        validate_project_id(&snapshot.project_id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let proj_sql = sql_quote(&valid_proj);
    let commit_sql = sql_quote(&snapshot.commit_sha);

    let mut out = String::from("BEGIN;\n");
    out.push_str(&format!(
        "INSERT INTO harness.project_registry (project_id, language_stack, status, last_synced_sha, updated_at)\n\
         VALUES ({proj_sql}, 'rust', 'ACTIVE', {commit_sql}, NOW())\n\
         ON CONFLICT (project_id) DO UPDATE SET last_synced_sha = EXCLUDED.last_synced_sha, updated_at = NOW();\n"
    ));

    let mut present_keys: BTreeSet<&str> = BTreeSet::new();
    for node in &snapshot.nodes {
        node.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
        if node.project_id != valid_proj {
            anyhow::bail!(
                "[ARCH_SQL_PROJECT_MISMATCH] Node `{}` project `{}` != snapshot project `{valid_proj}`.",
                node.node_key,
                node.project_id
            );
        }
        present_keys.insert(node.node_key.as_str());
        let meta_json = serde_json::to_string(&node.metadata)
            .context("Failed serializing ArchitectureNode metadata to JSON")?;
        out.push_str(&format!(
            "INSERT INTO harness.architecture_nodes (\
             project_id, node_key, node_kind, storage_engine, pillar, source_path, status, \
             introduced_wt, retired_wt, superseded_by_key, archive_reason, source_hash, \
             last_commit_sha, metadata, updated_at) VALUES (\
             {proj_sql}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}::jsonb, NOW()) \
             ON CONFLICT (project_id, node_key) DO UPDATE SET \
             node_kind = EXCLUDED.node_kind, storage_engine = EXCLUDED.storage_engine, \
             pillar = EXCLUDED.pillar, source_path = EXCLUDED.source_path, \
             status = EXCLUDED.status, retired_wt = COALESCE(EXCLUDED.retired_wt, harness.architecture_nodes.retired_wt), \
             superseded_by_key = EXCLUDED.superseded_by_key, archive_reason = EXCLUDED.archive_reason, \
             source_hash = EXCLUDED.source_hash, last_commit_sha = EXCLUDED.last_commit_sha, \
             metadata = EXCLUDED.metadata, updated_at = NOW();\n",
            sql_quote(&node.node_key),
            sql_quote(node.node_kind.as_sql_str()),
            sql_quote(node.storage_engine.as_sql_str()),
            sql_opt_quote(node.pillar.as_deref()),
            sql_quote(&node.source_path),
            sql_quote(node.status.as_sql_str()),
            sql_opt_quote(node.introduced_wt.as_deref()),
            sql_opt_quote(node.retired_wt.as_deref()),
            sql_opt_quote(node.superseded_by_key.as_deref()),
            sql_opt_quote(node.archive_reason.as_deref()),
            sql_quote(&node.source_hash),
            sql_quote(&node.last_commit_sha),
            sql_quote(&meta_json),
        ));
    }

    out.push_str(&format!(
        "UPDATE harness.architecture_edges SET is_active = FALSE WHERE project_id = {proj_sql};\n"
    ));

    for edge in &snapshot.edges {
        if edge.project_id != valid_proj {
            anyhow::bail!(
                "[ARCH_SQL_EDGE_PROJECT_MISMATCH] Edge `{} -> {}` project `{}` != `{valid_proj}`.",
                edge.from_node_key,
                edge.to_node_key,
                edge.project_id
            );
        }
        if !present_keys.contains(edge.from_node_key.as_str())
            || !present_keys.contains(edge.to_node_key.as_str())
        {
            continue;
        }
        out.push_str(&format!(
            "INSERT INTO harness.architecture_edges (\
             project_id, from_node_key, to_node_key, edge_kind, evidence_path, last_commit_sha, is_active) \
             VALUES ({proj_sql}, {}, {}, {}, {}, {}, {}) \
             ON CONFLICT (project_id, from_node_key, to_node_key, edge_kind) DO UPDATE SET \
             evidence_path = EXCLUDED.evidence_path, last_commit_sha = EXCLUDED.last_commit_sha, \
             is_active = EXCLUDED.is_active;\n",
            sql_quote(&edge.from_node_key),
            sql_quote(&edge.to_node_key),
            sql_quote(edge.edge_kind.as_sql_str()),
            sql_quote(&edge.evidence_path),
            sql_quote(&edge.last_commit_sha),
            if edge.is_active { "TRUE" } else { "FALSE" },
        ));
    }

    out.push_str("COMMIT;\n");
    Ok(out)
}

/// Persists `ArchitectureSnapshot` deterministically to `living_architecture_tombstones.json`
/// and (when `StateBackend::Postgres`) atomically upserts into PostgreSQL `:5442` via `PgExecutor`.
pub fn sync_architecture_ssot_snapshot(
    repo_ctx: &RepoContext,
    backend: StateBackend,
    pg_cfg: &PgConnectionConfig,
    snapshot: &ArchitectureSnapshot,
) -> Result<PathBuf> {
    let out_path = repo_ctx.repo_root.join(TOMBSTONES_JSON_REL_PATH);
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "Failed creating architecture SSOT dir `{}`",
                parent.display()
            )
        })?;
    }
    let serialized = serde_json::to_string_pretty(snapshot)
        .context("Failed serializing ArchitectureSnapshot JSON")?;
    fs::write(&out_path, format!("{serialized}\n"))
        .with_context(|| format!("Failed writing `{}`", out_path.display()))?;

    if backend == StateBackend::Postgres {
        let sql_batch = build_architecture_ssot_upsert_sql(snapshot)?;
        PgExecutor::new(pg_cfg.clone())
            .exec_sql_batch(&sql_batch)
            .context("Failed syncing Unified Living Architecture SSOT to PostgreSQL :5442")?;
    }

    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wt75a_architecture_db_sync_file_only_sql_batch_and_freshness() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt75a_arch_db_sync_{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .context("System clock before UNIX_EPOCH")?
                .as_nanos()
        ));
        let crate_dir = tmp.join("crates").join("nautilus-rust-harness").join("src");
        let sql_dir = tmp.join("sql");
        let cfg_dir = tmp.join("configs").join("gates");
        let graphify_dir = tmp.join("graphify-out");
        let codegraph_dir = tmp.join(".codegraph");
        fs::create_dir_all(&crate_dir)?;
        fs::create_dir_all(&sql_dir)?;
        fs::create_dir_all(&cfg_dir)?;
        fs::create_dir_all(&graphify_dir)?;
        fs::create_dir_all(&codegraph_dir)?;
        fs::write(
            tmp.join("crates")
                .join("nautilus-rust-harness")
                .join("Cargo.toml"),
            "[package]\nname = \"nautilus-rust-harness\"\n",
        )?;
        fs::write(crate_dir.join("lib.rs"), "pub fn ok() {}\n")?;
        fs::write(cfg_dir.join("invariants.json"), "{}\n")?;
        fs::write(
            sql_dir.join("08_ssot.sql"),
            "CREATE TABLE IF NOT EXISTS harness.project_registry (project_id VARCHAR(32) PRIMARY KEY);\n\
             CREATE TABLE IF NOT EXISTS harness.architecture_nodes (project_id VARCHAR(32) REFERENCES harness.project_registry(project_id));\n\
             -- @archived(wt=WT-75A, replaced_by=pg5442:harness.architecture_nodes, reason=\"Retired 'legacy' view\")\n\
             DROP VIEW IF EXISTS harness.v_old;\n",
        )?;

        // Absent GRAPH_REPORT.md and absent codegraph.db must explicitly report fail-closed Some(false)
        let absent_fresh = read_graph_freshness(&tmp, "ade09ca", Some(1))?;
        assert_eq!(absent_fresh.codegraph_fresh, Some(false));
        assert_eq!(absent_fresh.graphify_commit_sha, None);
        assert_eq!(absent_fresh.graphify_fresh, Some(false));

        // Malformed GRAPH_REPORT.md must fail closed with [GRAPH_REPORT_PARSE_FAILED]
        fs::write(
            graphify_dir.join("GRAPH_REPORT.md"),
            "# Graph without commit header\n",
        )?;
        let malformed_err = read_graph_freshness(&tmp, "ade09ca", Some(1))
            .expect_err("malformed GRAPH_REPORT.md must fail closed");
        assert!(
            malformed_err
                .to_string()
                .contains("[GRAPH_REPORT_PARSE_FAILED]")
        );

        fs::write(
            graphify_dir.join("GRAPH_REPORT.md"),
            "# Graph\n- Built from commit: `ade09ca7`\n",
        )?;
        fs::write(codegraph_dir.join("codegraph.db"), b"sqlite-stub")?;

        let freshness =
            read_graph_freshness(&tmp, "ade09ca76d0fab0be876723be0fbbcec21049c18", Some(1))?;
        assert_eq!(freshness.codegraph_fresh, Some(true));
        assert_eq!(freshness.graphify_commit_sha.as_deref(), Some("ade09ca7"));
        assert_eq!(freshness.graphify_fresh, Some(true));
        let stale_cg = read_graph_freshness(
            &tmp,
            "ade09ca76d0fab0be876723be0fbbcec21049c18",
            Some(u64::MAX - 10),
        )?;
        assert_eq!(stale_cg.codegraph_fresh, Some(false));

        let repo_ctx = RepoContext::from_repo_root(tmp.clone());
        let mut tags = BTreeMap::new();
        tags.insert(
            "@pillar".to_string(),
            "P3_PERSISTENCE_AND_STATE_STORAGE".to_string(),
        );
        let rec = RustFileDoctRecord {
            rel_path: "crates/nautilus-rust-harness/src/lib.rs".to_string(),
            taxonomy_scope: "CRATE_ROOT".to_string(),
            total_lines: 1,
            executable_code_lines: 1,
            safety_guard_count: 1,
            stub_violation_count: 0,
            protecting_test_target: "lib.rs::test_ok".to_string(),
            test_assertion_count: 1,
            maturity_tier: "TIER_3_PRODUCTION_VERIFIED".to_string(),
            legacy_origins_evidence: Vec::new(),
            tags,
            symbols: Vec::new(),
            unit_tests: Vec::new(),
        };

        // Empty commit SHA fails closed (zero synthetic "unknown")
        let empty_sha_err = build_live_architecture_snapshot(
            &repo_ctx,
            std::slice::from_ref(&rec),
            &[cfg_dir.join("invariants.json")],
            &[sql_dir.join("08_ssot.sql")],
            "   ",
            "WT-75A",
        )
        .expect_err("empty head_sha must fail closed");
        assert!(empty_sha_err.to_string().contains("[GIT_HEAD_EMPTY]"));

        let snap = build_live_architecture_snapshot(
            &repo_ctx,
            std::slice::from_ref(&rec),
            &[cfg_dir.join("invariants.json")],
            &[sql_dir.join("08_ssot.sql")],
            "ade09ca",
            "WT-75A",
        )?;
        assert_eq!(snap.project_id, "harness-flow");
        assert_eq!(snap.tombstones.len(), 1);
        assert_eq!(snap.tombstones[0].node_key, "pg5442:harness.v_old");
        assert_eq!(snap.snapshot_hash.len(), 16);

        // Verify FileOnly sync writes deterministic tombstones JSON without calling PostgreSQL
        let out_path = sync_architecture_ssot_snapshot(
            &repo_ctx,
            StateBackend::FileOnly,
            &PgConnectionConfig::from_env(),
            &snap,
        )?;
        assert!(out_path.is_file());

        // Verify SQL batch escapes single quotes properly and keeps FK-closed edges
        let sql_batch = build_architecture_ssot_upsert_sql(&snap)?;
        assert!(sql_batch.starts_with("BEGIN;\n"));
        assert!(sql_batch.ends_with("COMMIT;\n"));
        assert!(sql_batch.contains("INSERT INTO harness.project_registry"));
        assert!(sql_batch.contains("INSERT INTO harness.architecture_nodes"));
        assert!(sql_batch.contains("INSERT INTO harness.architecture_edges"));
        assert!(sql_batch.contains("Retired ''legacy'' view"));

        // Verify second snapshot without lib.rs detects DROPPED tombstone
        let snap2 = build_live_architecture_snapshot(
            &repo_ctx,
            &[],
            &[cfg_dir.join("invariants.json")],
            &[sql_dir.join("08_ssot.sql")],
            "ade09cb",
            "WT-75A",
        )?;
        assert!(snap2.tombstones.iter().any(|t| t.node_key
            == "rust:crates/nautilus-rust-harness/src/lib.rs"
            && t.status == NodeStatus::Dropped));

        // Fail-closed: cfg/sql paths outside repo_root must error with [ARCH_SSOT_PATH_OUTSIDE_REPO]
        let ext_cfg_err = build_live_architecture_snapshot(
            &repo_ctx,
            std::slice::from_ref(&rec),
            &[PathBuf::from("D:/nautilus-rust-v2/configs/risk.json")],
            &[sql_dir.join("08_ssot.sql")],
            "ade09cb",
            "WT-75A",
        )
        .expect_err("external cfg_path outside repo_root must fail closed");
        assert!(
            ext_cfg_err
                .to_string()
                .contains("[ARCH_SSOT_PATH_OUTSIDE_REPO]")
        );
        let ext_sql_err = build_live_architecture_snapshot(
            &repo_ctx,
            std::slice::from_ref(&rec),
            &[cfg_dir.join("invariants.json")],
            &[PathBuf::from(
                "D:/nautilus-rust-v2/sql/03_hsm8_learning.sql",
            )],
            "ade09cb",
            "WT-75A",
        )
        .expect_err("external sql_path outside repo_root must fail closed");
        assert!(
            ext_sql_err
                .to_string()
                .contains("[ARCH_SSOT_PATH_OUTSIDE_REPO]")
        );

        let wt = resolve_sync_wt_label(&[
            "bin".to_string(),
            "--close-prepare".to_string(),
            "WT-75A".to_string(),
        ]);
        assert_eq!(wt, "WT-75A");
        assert_eq!(
            resolve_sync_wt_label(&["bin".to_string()]),
            "SYNC_RECONCILED"
        );

        // Verify read_head_commit_info and prepare_architecture_ssot fail closed outside git repo
        let non_git_err = read_head_commit_info(&tmp)
            .expect_err("non-git directory must fail closed with [GIT_HEAD_UNAVAILABLE]");
        assert!(non_git_err.to_string().contains("[GIT_HEAD_UNAVAILABLE]"));
        let prep_non_git_err = prepare_architecture_ssot(
            &repo_ctx,
            &[
                "bin".to_string(),
                "--wt-id".to_string(),
                "WT-75A".to_string(),
            ],
            std::slice::from_ref(&rec),
            &[cfg_dir.join("invariants.json")],
            &[sql_dir.join("08_ssot.sql")],
        )
        .expect_err("prepare_architecture_ssot must fail closed without valid git HEAD");
        assert!(
            prep_non_git_err
                .to_string()
                .contains("[GIT_HEAD_UNAVAILABLE]")
        );

        // Verify parse_git_head_commit_output exact boundaries (7-char hex vs 6-char / non-hex / bad epoch)
        assert_eq!(
            parse_git_head_commit_output("ABCDEF0 1700000000")?,
            ("abcdef0".to_string(), 1_700_000_000)
        );
        assert!(parse_git_head_commit_output("abcdef 1700000000").is_err());
        assert!(parse_git_head_commit_output("zzzzzzz 1700000000").is_err());
        assert!(parse_git_head_commit_output("abcdef0 not_a_num").is_err());
        assert!(parse_git_head_commit_output("").is_err());

        // Initialize ephemeral git repo inside tmp and verify read_head_commit_info & prepare_architecture_ssot
        for args in [
            vec!["init"],
            vec!["config", "user.email", "test@example.com"],
            vec!["config", "user.name", "Test User"],
            vec!["add", "crates/nautilus-rust-harness/Cargo.toml"],
            vec!["-c", "commit.gpgsign=false", "commit", "-m", "init"],
        ] {
            let status = std::process::Command::new("git")
                .current_dir(&tmp)
                .args(&args)
                .status()?;
            assert!(
                status.success(),
                "git {args:?} failed in ephemeral test repo"
            );
        }
        let (real_sha, real_epoch) = read_head_commit_info(&tmp)?;
        assert_eq!(real_sha.len(), 40);
        assert!(real_sha.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(real_epoch > 1_000_000_000);

        let prepared = prepare_architecture_ssot(
            &repo_ctx,
            &[
                "bin".to_string(),
                "--wt-id".to_string(),
                "WT-75A".to_string(),
            ],
            &[rec.clone()],
            &[cfg_dir.join("invariants.json")],
            &[sql_dir.join("08_ssot.sql")],
        )?;
        assert_eq!(prepared.active_db_objects_count, 2);
        assert_eq!(prepared.archived_tombstones_count, 1);
        assert_eq!(prepared.atlas_meta.active_db_objects_count, 2);
        assert_eq!(prepared.atlas_meta.commit_sha, real_sha);

        // Verify read_graph_freshness whitespace head_sha & None epoch fail closed to Some(false)
        let fresh_ws = read_graph_freshness(&tmp, "   ", None)?;
        assert_eq!(fresh_ws.head_commit_sha, None);
        assert_eq!(fresh_ws.codegraph_fresh, Some(false));
        assert_eq!(fresh_ws.graphify_fresh, Some(false));

        // Verify build_architecture_ssot_upsert_sql drops dangling edges on either missing endpoint
        let mut snap_dangling = snap.clone();
        snap_dangling.edges.push(ArchitectureEdge {
            project_id: "harness-flow".to_string(),
            from_node_key: "pg5442:harness.project_registry".to_string(),
            to_node_key: "pg5442:harness.missing_target".to_string(),
            edge_kind: EdgeKind::ForeignKey,
            evidence_path: "sql/08_ssot.sql".to_string(),
            last_commit_sha: "ade09ca".to_string(),
            is_active: true,
        });
        snap_dangling.edges.push(ArchitectureEdge {
            project_id: "harness-flow".to_string(),
            from_node_key: "pg5442:harness.missing_source".to_string(),
            to_node_key: "pg5442:harness.project_registry".to_string(),
            edge_kind: EdgeKind::ForeignKey,
            evidence_path: "sql/08_ssot.sql".to_string(),
            last_commit_sha: "ade09ca".to_string(),
            is_active: true,
        });
        let sql_dangling = build_architecture_ssot_upsert_sql(&snap_dangling)?;
        assert!(!sql_dangling.contains("missing_target"));
        assert!(!sql_dangling.contains("missing_source"));

        // Verify sync_master_atlas_4_markers fails closed when the Master Atlas file is absent
        let missing_atlas = tmp.join("docs/architecture/DOES_NOT_EXIST_ATLAS.md");
        let missing_atlas_meta = AtlasMetaSummary {
            project_id: "harness-flow".to_string(),
            commit_sha: "deadbee".to_string(),
            rust_files_count: 1,
            active_db_objects_count: 1,
            archived_tombstones_count: 0,
            config_files_count: 0,
            freshness: read_graph_freshness(&tmp, "deadbee", Some(1))?,
        };
        let absent_atlas_err = sync_master_atlas_4_markers(
            &missing_atlas,
            &snap,
            &missing_atlas_meta,
            "flowchart TD\n",
            "| File |\n",
        )
        .expect_err("absent Master Atlas must fail closed");
        assert!(
            absent_atlas_err
                .to_string()
                .contains("[MISSING_ATLAS_MARKER]")
        );

        // Verify StateBackend::Postgres attempts PG execution and fails closed on unreachable port
        let mut bad_pg = PgConnectionConfig::from_env();
        bad_pg.host = "127.0.0.1".to_string();
        bad_pg.port = 1;
        bad_pg.docker_container = "nonexistent_wt75a_pg_container_xyz".to_string();
        let pg_err =
            sync_architecture_ssot_snapshot(&repo_ctx, StateBackend::Postgres, &bad_pg, &snap);
        assert!(pg_err.is_err());

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("[WARN] temp cleanup skipped: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75a_sql_08_idempotent_double_apply_and_schema_canary() -> Result<()> {
        let migration_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../sql/08_unified_living_architecture_ssot.sql");
        let migration_sql = fs::read_to_string(&migration_path)
            .with_context(|| format!("Failed reading {}", migration_path.display()))?;

        // Structural contract assertions (always executed even in headless CI)
        for required_ddl in [
            "CREATE TABLE IF NOT EXISTS harness.project_registry",
            "CREATE TABLE IF NOT EXISTS harness.architecture_nodes",
            "CREATE TABLE IF NOT EXISTS harness.architecture_edges",
            "CREATE OR REPLACE VIEW harness.v_archived_tombstones",
            "CREATE OR REPLACE VIEW harness.v_hsm8_stale_lesson_candidates",
            "chk_arch_nodes_retired_wt_fail_closed",
            "fk_defect_registry_project_id",
            "fk_known_tech_debt_project_id",
            "fk_lessons_learned_project_id",
            "fk_otel_trace_summaries_project_id",
            "fk_security_audit_events_project_id",
            "fk_session_handovers_project_id",
            "fk_task_execution_ledger_project_id",
            "fk_worktree_cards_project_id",
        ] {
            assert!(
                migration_sql.contains(required_ddl),
                "Missing expected DDL fragment `{required_ddl}` in sql/08_unified_living_architecture_ssot.sql"
            );
        }

        // Live PostgreSQL :5442 transactional double-apply canary (BEGIN ... ROLLBACK)
        let pg_cfg = PgConnectionConfig::from_env();
        let exec = PgExecutor::new(pg_cfg);
        let probe = exec.exec_sql("SELECT 1;");
        if probe.is_err() && std::env::var("CI").ok().as_deref() == Some("true") {
            return Ok(());
        }
        probe.context("Live PostgreSQL :5442 must be reachable for WT-75A SQL-08 canary")?;

        let canary_sql = format!(
            "BEGIN;\n\
             SELECT pg_advisory_xact_lock(75001);\n\
             {migration_sql}\n\
             {migration_sql}\n\
             DO $$\n\
             DECLARE\n\
                 v_cnt INTEGER;\n\
                 v_check_blocked BOOLEAN := FALSE;\n\
             BEGIN\n\
                 -- 1. Verify 3 new tables exist\n\
                 SELECT count(*) INTO v_cnt\n\
                 FROM information_schema.tables\n\
                 WHERE table_schema = 'harness'\n\
                   AND table_type = 'BASE TABLE'\n\
                   AND table_name IN ('project_registry', 'architecture_nodes', 'architecture_edges');\n\
                 IF v_cnt <> 3 THEN\n\
                     RAISE EXCEPTION 'Expected 3 new architecture SSOT tables, found %', v_cnt;\n\
                 END IF;\n\
                 -- 2. Verify 2 new views exist and are selectable\n\
                 SELECT count(*) INTO v_cnt\n\
                 FROM information_schema.views\n\
                 WHERE table_schema = 'harness'\n\
                   AND table_name IN ('v_archived_tombstones', 'v_hsm8_stale_lesson_candidates');\n\
                 IF v_cnt <> 2 THEN\n\
                     RAISE EXCEPTION 'Expected 2 new architecture SSOT views, found %', v_cnt;\n\
                 END IF;\n\
                 PERFORM 1 FROM harness.v_archived_tombstones LIMIT 1;\n\
                 PERFORM 1 FROM harness.v_hsm8_stale_lesson_candidates LIMIT 1;\n\
                 -- 3. Verify all 5 legacy views remain intact and selectable\n\
                 SELECT count(*) INTO v_cnt\n\
                 FROM information_schema.views\n\
                 WHERE table_schema = 'harness'\n\
                   AND table_name IN (\n\
                       'trace_registry',\n\
                       'v_active_lessons',\n\
                       'v_defect_escape_scorecard',\n\
                       'v_learning_scorecard',\n\
                       'v_unverified_ac_audit'\n\
                   );\n\
                 IF v_cnt <> 5 THEN\n\
                     RAISE EXCEPTION 'Expected 5 legacy harness views intact, found %', v_cnt;\n\
                 END IF;\n\
                 PERFORM 1 FROM harness.trace_registry LIMIT 1;\n\
                 PERFORM 1 FROM harness.v_active_lessons LIMIT 1;\n\
                 PERFORM 1 FROM harness.v_defect_escape_scorecard LIMIT 1;\n\
                 PERFORM 1 FROM harness.v_learning_scorecard LIMIT 1;\n\
                 PERFORM 1 FROM harness.v_unverified_ac_audit LIMIT 1;\n\
                 -- 4. Verify all 8 legacy tables have FK to harness.project_registry and 0 old project_id CHECKs\n\
                 SELECT count(*) INTO v_cnt\n\
                 FROM pg_constraint c\n\
                 JOIN pg_class cl ON c.conrelid = cl.oid\n\
                 JOIN pg_namespace ns ON cl.relnamespace = ns.oid\n\
                 JOIN pg_class ref_cl ON c.confrelid = ref_cl.oid\n\
                 WHERE ns.nspname = 'harness'\n\
                   AND c.contype = 'f'\n\
                   AND ref_cl.relname = 'project_registry'\n\
                   AND c.conname IN (\n\
                       'fk_defect_registry_project_id',\n\
                       'fk_known_tech_debt_project_id',\n\
                       'fk_lessons_learned_project_id',\n\
                       'fk_otel_trace_summaries_project_id',\n\
                       'fk_security_audit_events_project_id',\n\
                       'fk_session_handovers_project_id',\n\
                       'fk_task_execution_ledger_project_id',\n\
                       'fk_worktree_cards_project_id'\n\
                   );\n\
                 IF v_cnt <> 8 THEN\n\
                     RAISE EXCEPTION 'Expected 8 legacy project_id FKs to project_registry, found %', v_cnt;\n\
                 END IF;\n\
                 SELECT count(*) INTO v_cnt\n\
                 FROM pg_constraint c\n\
                 JOIN pg_namespace ns ON c.connamespace = ns.oid\n\
                 WHERE ns.nspname = 'harness'\n\
                   AND c.contype = 'c'\n\
                   AND c.conname IN (\n\
                       'defect_registry_project_id_check',\n\
                       'known_tech_debt_project_id_check',\n\
                       'lessons_learned_project_id_check',\n\
                       'otel_trace_summaries_project_id_check',\n\
                       'security_audit_events_project_id_check',\n\
                       'session_handovers_project_id_check',\n\
                       'task_execution_ledger_project_id_check',\n\
                       'worktree_cards_project_id_check'\n\
                   );\n\
                 IF v_cnt <> 0 THEN\n\
                     RAISE EXCEPTION 'Expected 0 legacy hardcoded project_id CHECKs remaining, found %', v_cnt;\n\
                 END IF;\n\
                 -- 5. Verify VARCHAR(32) preserved on project_id across new and legacy tables\n\
                 SELECT count(*) INTO v_cnt\n\
                 FROM information_schema.columns\n\
                 WHERE table_schema = 'harness'\n\
                   AND column_name = 'project_id'\n\
                   AND data_type = 'character varying'\n\
                   AND character_maximum_length = 32\n\
                   AND table_name IN ('project_registry', 'architecture_nodes', 'architecture_edges', 'lessons_learned');\n\
                 IF v_cnt <> 4 THEN\n\
                     RAISE EXCEPTION 'Expected VARCHAR(32) project_id on 4 tables, found %', v_cnt;\n\
                 END IF;\n\
                 -- 6. Verify L5_FAIL_CLOSED chk_arch_nodes_retired_wt_fail_closed blocks ARCHIVED without retired_wt\n\
                 BEGIN\n\
                     INSERT INTO harness.architecture_nodes (\n\
                         project_id, node_key, node_kind, storage_engine, source_path,\n\
                         status, retired_wt, source_hash, last_commit_sha\n\
                     ) VALUES (\n\
                         'harness-flow', 'canary:invalid_archived', 'DB_TABLE', 'postgres_5442',\n\
                         'sql/canary.sql', 'ARCHIVED', NULL, 'hash', 'deadbee'\n\
                     );\n\
                 EXCEPTION WHEN check_violation THEN\n\
                     v_check_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_check_blocked THEN\n\
                     RAISE EXCEPTION 'chk_arch_nodes_retired_wt_fail_closed failed to block ARCHIVED node with NULL retired_wt';\n\
                 END IF;\n\
             END $$;\n\
             SELECT 'WT75A_SQL08_CANARY_PASS';\n\
             ROLLBACK;\n"
        );
        let out = exec
            .exec_sql_batch(&canary_sql)
            .context("WT-75A SQL-08 double-apply transactional canary failed")?;
        assert!(
            out.contains("WT75A_SQL08_CANARY_PASS"),
            "Expected WT75A_SQL08_CANARY_PASS marker from live PG canary, got: {out}"
        );
        Ok(())
    }
}
