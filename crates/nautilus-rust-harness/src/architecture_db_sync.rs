//! @module: NAUTILUS_RUST_NODE
//! @pillar: P3_PERSISTENCE_AND_STATE_STORAGE
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Dual-mode Unified Living Architecture SSOT snapshot builder, PostgreSQL :5442 upsert adapter, offline tombstone exporter, and pure-Rust CodeGraph/Graphify freshness reader
//! @q2_coupling: Upstream(doct_scanner.rs::run_doct_sync_and_verify) -> Downstream(harness_core_pure::architecture_ssot, pg_store::PgExecutor, docs/architecture/living_architecture_tombstones.json, PostgreSQL :5442)
//! @q3_bounds: FileOnly writes deterministic tombstones JSON and 5-section handoff summaries without DB calls; Postgres upserts strictly valid FK-closed nodes/edges and project_registry; SQL quotes escaped fail-closed
//! @q4_test: crates/nautilus-rust-harness/src/architecture_db_sync.rs::test_wt75a_architecture_db_sync_file_only_sql_batch_and_freshness

use crate::config::{
    HarnessRuntimeConfig, PgConnectionConfig, RepoContext, StateBackend, get_arg_value,
};
use crate::doct_scanner::RustFileDoctRecord;
use crate::learning_loop_engine::StaleLessonDecision;
use crate::learning_release::RustRuntimeRegistry;
use crate::pg_store::{PgExecutor, StateStore};
use anyhow::{Context, Result};
use harness_core_pure::architecture_ssot::{
    ArchitectureEdge, ArchitectureNode, ArchitectureSnapshot, ArchivedTombstoneRecord,
    AtlasMetaSummary, CANONICAL_DOCS_SUBDIRS, EdgeKind, FiveSectionHandoffSummary,
    GraphFreshnessSummary, MAX_JIT_TOMBSTONE_GUARDS, NodeKind, NodeStatus, StorageEngine,
    TombstoneGuardEntry, build_five_section_handoff_summary, commit_sha_matches,
    compute_canonical_json_hash, compute_ssot_fnv1a64_hex, diff_architecture_snapshots,
    parse_doct_lifecycle_metadata, parse_graphify_built_commit,
    parse_sql_ddl_and_archived_annotations, rebuild_tombstones, render_atlas_meta_block,
    render_atlas_tombstone_table, render_canonical_4_marker_atlas_scaffold,
    render_jit_tombstone_guard_block, replace_required_auto_block,
    select_tombstone_guards_for_scope, validate_init_project_stack, validate_project_id,
    validate_safe_rel_path,
};
use serde::{Deserialize, Serialize};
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

    let _ = crate::cia_gate::enrich_architecture_graph_with_cia_edges(
        &repo_ctx.repo_root,
        &project_id,
        commit,
        &mut nodes_by_key,
        &mut edges_set,
        sql_files,
    )?;
    crate::cia_boundary_adapters::enrich_architecture_graph_with_boundaries_3_to_6(
        &repo_ctx.repo_root,
        &project_id,
        commit,
        &mut nodes_by_key,
        &mut edges_set,
    )?;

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
        let mut snap = snapshot.clone();
        let keys: BTreeSet<&str> = snap.nodes.iter().map(|n| n.node_key.as_str()).collect();
        let deps = crate::cia_gate::query_live_pg_depend_edges(
            pg_cfg,
            &snap.project_id,
            &snap.commit_sha,
        )?;
        let mut eset: BTreeSet<ArchitectureEdge> = snap.edges.iter().cloned().collect();
        eset.extend(deps.into_iter().filter(|e| {
            keys.contains(e.from_node_key.as_str()) && keys.contains(e.to_node_key.as_str())
        }));
        snap.edges = eset.into_iter().collect();

        let sql_rels: BTreeSet<String> = snap
            .nodes
            .iter()
            .filter(|n| {
                n.source_path.ends_with(".sql")
                    && (n.status == NodeStatus::Active
                        || n.retired_wt.as_deref() == Some("DDL_DROP"))
            })
            .map(|n| n.source_path.clone())
            .collect();
        let mut loaded = Vec::with_capacity(sql_rels.len());
        for rel in sql_rels {
            let sp = repo_ctx.repo_root.join(&rel);
            match probe_path_kind(&sp, "ARCH_SQL_STAT_FAILED")? {
                PathProbeKind::File => loaded.push((rel, fs::read_to_string(&sp)?)),
                PathProbeKind::Missing => anyhow::bail!("[ARCH_SQL_MISSING] `{}`", sp.display()),
                PathProbeKind::Dir | PathProbeKind::Other => {
                    anyhow::bail!("[ARCH_SQL_NON_FILE] `{}`", sp.display())
                }
            }
        }
        let base_cols =
            crate::cia_gate::load_existing_architecture_columns_from_pg(pg_cfg, &snap.project_id)?;
        let rec = crate::cia_gate::parse_sql_schema_with_sqlparser(
            &snap.project_id,
            &loaded,
            &snap.commit_sha,
            &base_cols,
        )?;
        let batch_sql = build_architecture_ssot_with_columns_upsert_sql(&snap, &rec.columns)?;
        PgExecutor::new(pg_cfg.clone())
            .exec_sql_batch(&batch_sql)
            .context("Failed atomically syncing Unified Living Architecture SSOT + columns to PostgreSQL :5442")?;
    }

    Ok(out_path)
}

fn build_architecture_ssot_with_columns_upsert_sql(
    snap: &ArchitectureSnapshot,
    cols: &[harness_core_pure::cia_engine::ArchitectureColumn],
) -> Result<String> {
    let base = build_architecture_ssot_upsert_sql(snap)?;
    let Some(pfx) = base.strip_suffix("COMMIT;\n") else {
        anyhow::bail!("[ARCH_SQL_TX_MALFORMED] missing COMMIT terminator.");
    };
    let col_sql = if cols.is_empty() {
        format!(
            "UPDATE harness.architecture_columns SET is_active=FALSE WHERE project_id='{}';\n",
            snap.project_id.replace('\'', "''")
        )
    } else {
        crate::cia_gate::build_architecture_columns_upsert_statements(&snap.project_id, cols)?
    };
    Ok(format!("{pfx}{col_sql}COMMIT;\n"))
}

#[derive(Debug, Clone, Deserialize)]
struct Hsm8TombstoneStaleRow {
    lesson_id: String,
    node_key: String,
    node_status: String,
    #[serde(default)]
    retired_wt: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ArchivedTombstoneViewRow {
    node_key: String,
    source_path: String,
    status: String,
    retired_wt: String,
    #[serde(default)]
    superseded_by_key: Option<String>,
    #[serde(default)]
    replacement_source_path: Option<String>,
    #[serde(default)]
    archive_reason: Option<String>,
}

/// Shared fail-closed filesystem path classification (`REQ-WT79A-06` / `RC-2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathProbeKind {
    /// Path does not exist (`NotFound` or non-directory parent `NotADirectory`/`ENOTDIR`).
    Missing,
    /// Existing regular file.
    File,
    /// Existing directory.
    Dir,
    /// Existing non-file/non-directory entry (e.g. socket/FIFO).
    Other,
}

/// Single canonical fail-closed classifier shared by `probe_path_kind` and `classify_optional_path_stat` (`REQ-WT79A-06` / `RC-2`).
fn classify_path_probe_result(
    stat: std::io::Result<PathProbeKind>,
    path: &Path,
    err_code: &str,
) -> Result<PathProbeKind> {
    match stat {
        Ok(kind) => Ok(kind),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(PathProbeKind::Missing)
        }
        Err(err) => anyhow::bail!(
            "[{err_code}] Failed inspecting `{}` metadata: {err}",
            path.display()
        ),
    }
}

/// Inspects `path` metadata fail-closed (`REQ-WT79A-06` / `RC-2`): maps `NotFound` and
/// `NotADirectory` (`ENOTDIR`) to `Ok(PathProbeKind::Missing)` and propagates all other I/O errors.
pub fn probe_path_kind(path: &Path, err_code: &str) -> Result<PathProbeKind> {
    let stat = fs::metadata(path).map(|meta| {
        if meta.is_file() {
            PathProbeKind::File
        } else if meta.is_dir() {
            PathProbeKind::Dir
        } else {
            PathProbeKind::Other
        }
    });
    classify_path_probe_result(stat, path, err_code)
}

pub(crate) fn classify_optional_path_stat(
    stat: std::io::Result<bool>,
    path: &Path,
    expected_kind: &str,
    err_code: &str,
) -> Result<bool> {
    let mapped = stat.map(|ok| {
        if ok {
            PathProbeKind::File
        } else {
            PathProbeKind::Other
        }
    });
    match classify_path_probe_result(mapped, path, err_code)? {
        PathProbeKind::File => Ok(true),
        PathProbeKind::Missing => Ok(false),
        PathProbeKind::Dir | PathProbeKind::Other => anyhow::bail!(
            "[{err_code}] Path `{}` exists but is not {expected_kind}.",
            path.display()
        ),
    }
}

/// Classifies an optional regular-file `fs::metadata` result fail-closed:
/// returns `Ok(true)` for a regular file, `Ok(false)` only for `ErrorKind::NotFound`,
/// and `Err` for non-file entries or any non-`NotFound` metadata error.
pub fn classify_optional_file_stat(
    stat: std::io::Result<bool>,
    path: &Path,
    err_code: &str,
) -> Result<bool> {
    classify_optional_path_stat(stat, path, "a regular file", err_code)
}

/// Builds the read-only SQL query against `harness.v_hsm8_stale_lesson_candidates` (`SPEC_WT75B` R1 / `REQ-WT77B-04`).
pub fn build_hsm8_tombstone_stale_query_sql(project_id: &str) -> String {
    let proj_sql = sql_quote(project_id);
    format!(
        "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text FROM (\
            SELECT lesson_id, node_key, node_status, retired_wt \
            FROM harness.v_hsm8_stale_lesson_candidates \
            WHERE node_project_id = {proj_sql} AND lesson_project_id IN ({proj_sql}, 'shared') \
            ORDER BY lesson_id ASC, node_key ASC\
         ) t;"
    )
}

/// Parses and validates `harness.v_hsm8_stale_lesson_candidates` JSON rows fail-closed,
/// rejecting null or empty `retired_wt` provenance without synthetic fallbacks (`SPEC_WT75B` R1).
pub fn parse_hsm8_tombstone_stale_rows(
    raw: &str,
    project_id: &str,
) -> Result<Vec<(String, String)>> {
    let rows: Vec<Hsm8TombstoneStaleRow> = serde_json::from_str(raw.trim()).with_context(|| {
        format!(
            "[HSM8_TOMBSTONE_PARSE_FAILED] Malformed json_agg payload from v_hsm8_stale_lesson_candidates for `{project_id}`"
        )
    })?;
    let mut markers = Vec::with_capacity(rows.len());
    for row in rows {
        let lesson_id = row.lesson_id.trim();
        let node_key = row.node_key.trim();
        let node_status = row.node_status.trim();
        let retired_wt = row
            .retired_wt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "[HSM8_TOMBSTONE_PROVENANCE_MISSING] View `v_hsm8_stale_lesson_candidates` returned missing/empty `retired_wt` for lesson `{lesson_id}` node `{node_key}` (`{project_id}`)."
                )
            })?;
        if lesson_id.is_empty() || node_key.is_empty() || node_status.is_empty() {
            anyhow::bail!(
                "[HSM8_TOMBSTONE_PROVENANCE_MISSING] View `v_hsm8_stale_lesson_candidates` returned empty identifier/status fields for `{project_id}`."
            );
        }
        markers.push((
            lesson_id.to_string(),
            format!("TOMBSTONE:{node_key}({node_status}@{retired_wt})"),
        ));
    }
    Ok(markers)
}

/// Builds the fail-closed SQL statement transitioning a tombstone-anchored lesson `VALID -> SUPERSEDED` (`SPEC_WT75B` R1).
pub fn build_supersede_tombstone_lesson_sql(
    lesson_id: &str,
    anchors: &[String],
    head_sha: &str,
) -> String {
    let esc_id = sql_quote(lesson_id);
    let esc_reason = sql_quote(&format!("TOMBSTONE_STALE:{}", anchors.join(",")));
    let sha_trunc: String = head_sha.trim().chars().take(40).collect();
    let esc_sha = sql_quote(&sha_trunc);
    format!(
        "WITH updated AS (\
             UPDATE harness.lessons_learned \
             SET validity_state = 'SUPERSEDED', deprecation_reason = {esc_reason}, \
                 deprecated_at = COALESCE(deprecated_at, NOW()), \
                 last_verified_sha = {esc_sha}, updated_at = NOW() \
             WHERE lesson_id = {esc_id} AND validity_state = 'VALID' \
             RETURNING lesson_id\
         ) SELECT COUNT(*) FROM updated;"
    )
}

/// Merges `harness.v_hsm8_stale_lesson_candidates` tombstone matches into `prune_stale_lessons` decisions (`SPEC_WT75B` R1).
pub fn merge_tombstone_stale_decisions(
    store: &StateStore,
    mut decisions: Vec<StaleLessonDecision>,
) -> Result<Vec<StaleLessonDecision>> {
    if store.backend == StateBackend::FileOnly {
        let tombstones = load_local_tombstones_file(&store.repo.repo_root)?;
        if tombstones.is_empty() {
            return Ok(decisions);
        }
        let lesson_inputs: Vec<(String, Vec<String>)> = decisions
            .iter()
            .map(|d| (d.lesson_id.clone(), d.checked_anchors.clone()))
            .collect();
        let hits = harness_core_pure::architecture_ssot::find_tombstone_stale_lessons_offline(
            &lesson_inputs,
            &tombstones,
        );
        for hit in hits {
            let marker = format!(
                "TOMBSTONE:{}({}@{})",
                hit.node_key,
                hit.node_status.as_sql_str(),
                hit.retired_wt
            );
            if let Some(existing) = decisions.iter_mut().find(|d| d.lesson_id == hit.lesson_id) {
                existing.stale = true;
                if !existing.checked_anchors.contains(&marker) {
                    existing.checked_anchors.push(marker);
                }
            }
        }
        decisions.sort_by(|a, b| a.lesson_id.cmp(&b.lesson_id));
        return Ok(decisions);
    }
    let raw = store
        .pg
        .exec_sql(&build_hsm8_tombstone_stale_query_sql(&store.repo.project_id))
        .with_context(|| {
            format!(
                "[HSM8_TOMBSTONE_QUERY_FAILED] Failed querying harness.v_hsm8_stale_lesson_candidates for `{}`",
                store.repo.project_id
            )
        })?;
    let parsed_markers = parse_hsm8_tombstone_stale_rows(&raw, &store.repo.project_id)?;
    let mut by_lesson: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (lesson_id, marker) in parsed_markers {
        by_lesson.entry(lesson_id).or_default().push(marker);
    }
    for (lesson_id, markers) in by_lesson {
        if let Some(existing) = decisions.iter_mut().find(|d| d.lesson_id == lesson_id) {
            existing.stale = true;
            for m in markers {
                if !existing.checked_anchors.contains(&m) {
                    existing.checked_anchors.push(m);
                }
            }
        } else {
            decisions.push(StaleLessonDecision {
                lesson_id,
                checked_anchors: markers,
                stale: true,
            });
        }
    }
    decisions.sort_by(|a, b| a.lesson_id.cmp(&b.lesson_id));
    Ok(decisions)
}

/// Loads retired tombstones from `docs/architecture/living_architecture_tombstones.json`,
/// returning `Ok(None)` only on `NotFound` and failing closed on stat/non-file/read/parse errors.
pub fn load_local_tombstones_optional(
    repo_root: &Path,
    stat_err_code: &str,
) -> Result<Option<Vec<ArchivedTombstoneRecord>>> {
    let path = repo_root.join(TOMBSTONES_JSON_REL_PATH);
    if !classify_optional_file_stat(
        fs::metadata(&path).map(|m| m.is_file()),
        &path,
        stat_err_code,
    )? {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).with_context(|| {
        format!(
            "[TOMBSTONES_READ_FAILED] Unable to read `{}`",
            path.display()
        )
    })?;
    let snapshot: ArchitectureSnapshot = serde_json::from_str(&raw).with_context(|| {
        format!(
            "[TOMBSTONES_PARSE_FAILED] Malformed ArchitectureSnapshot JSON at `{}`",
            path.display()
        )
    })?;
    Ok(Some(snapshot.tombstones))
}

/// Loads retired tombstones from `docs/architecture/living_architecture_tombstones.json` (`FileOnly` / local fallback).
pub fn load_local_tombstones_file(repo_root: &Path) -> Result<Vec<ArchivedTombstoneRecord>> {
    Ok(load_local_tombstones_optional(repo_root, "TOMBSTONES_STAT_FAILED")?.unwrap_or_default())
}

fn parse_node_status_sql(raw: &str) -> Result<NodeStatus> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ACTIVE" => Ok(NodeStatus::Active),
        "ARCHIVED" => Ok(NodeStatus::Archived),
        "SUPERSEDED" => Ok(NodeStatus::Superseded),
        "DROPPED" => Ok(NodeStatus::Dropped),
        other => anyhow::bail!("[TOMBSTONE_STATUS_INVALID] Unknown node status `{other}`"),
    }
}

/// Loads up to `limit.min(MAX_JIT_TOMBSTONE_GUARDS)` tombstone guard entries for Station 1 `--prepare-wt`
/// (`Postgres`: queries `harness.v_archived_tombstones` fail-closed; `FileOnly`: reads local snapshot) (`SPEC_WT75B` R1).
pub fn load_tombstone_guards_for_prepare(
    store: &StateStore,
    allowed_crate_prefix: &str,
    limit: usize,
) -> Result<Vec<TombstoneGuardEntry>> {
    let cap = limit.min(MAX_JIT_TOMBSTONE_GUARDS);
    if cap == 0 {
        return Ok(Vec::new());
    }
    let all_entries: Vec<TombstoneGuardEntry> = if store.backend == StateBackend::Postgres {
        let proj_sql = sql_quote(&store.repo.project_id);
        let sql = format!(
            "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text FROM (\
                SELECT node_key, source_path, status, retired_wt, \
                       superseded_by_key, replacement_source_path, archive_reason \
                FROM harness.v_archived_tombstones \
                WHERE project_id = {proj_sql} \
                ORDER BY node_key ASC\
             ) t;"
        );
        let raw = store.pg.exec_sql(&sql).with_context(|| {
            format!(
                "[TOMBSTONE_GUARD_DB_FAILED] Failed querying harness.v_archived_tombstones for `{}`",
                store.repo.project_id
            )
        })?;
        let rows: Vec<ArchivedTombstoneViewRow> =
            serde_json::from_str(raw.trim()).with_context(|| {
                format!(
                    "[TOMBSTONE_GUARD_PARSE_FAILED] Malformed json_agg payload from v_archived_tombstones for `{}`",
                    store.repo.project_id
                )
            })?;
        let mut parsed = Vec::with_capacity(rows.len());
        for row in rows {
            parsed.push(TombstoneGuardEntry {
                node_key: row.node_key,
                source_path: row.source_path,
                status: parse_node_status_sql(&row.status)?,
                retired_wt: row.retired_wt,
                superseded_by_key: row.superseded_by_key,
                replacement_source_path: row.replacement_source_path,
                archive_reason: row.archive_reason,
            });
        }
        parsed
    } else {
        load_local_tombstones_file(&store.repo.repo_root)?
            .into_iter()
            .map(|t| TombstoneGuardEntry {
                node_key: t.node_key,
                source_path: t.source_path,
                status: t.status,
                retired_wt: t.retired_wt,
                superseded_by_key: t.superseded_by_key,
                replacement_source_path: None,
                archive_reason: t.archive_reason,
            })
            .collect()
    };
    Ok(select_tombstone_guards_for_scope(
        &all_entries,
        allowed_crate_prefix,
        cap,
    ))
}

/// Prints the Station 1 `[ARCHIVED / TOMBSTONE GUARD]` warning block during `--prepare-wt` (`SPEC_WT75B` R1).
pub fn print_prepare_wt_tombstone_guards(
    store: &StateStore,
    allowed_crate_prefix: &str,
) -> Result<Vec<TombstoneGuardEntry>> {
    let guards =
        load_tombstone_guards_for_prepare(store, allowed_crate_prefix, MAX_JIT_TOMBSTONE_GUARDS)?;
    let rendered = render_jit_tombstone_guard_block(&guards);
    if !rendered.is_empty() {
        print!("{rendered}");
    }
    Ok(guards)
}

/// Persists `docs/reports/handoff_5section_<wt_slug>.json` and returns compact 5-section summary metadata (`SPEC_WT75B` R5).
#[allow(clippy::too_many_arguments)]
pub fn persist_five_section_handoff_for_trace(
    main_root: &Path,
    wt_id: &str,
    wt_slug: &str,
    config_pin_hash: Option<&str>,
    monotonic_budget: Option<u64>,
    tier3_files: usize,
    defects: usize,
    c_h_score: f64,
    trace_md: &str,
    directives: &[String],
) -> Result<(FiveSectionHandoffSummary, String)> {
    let tombstones = load_local_tombstones_file(main_root)?;
    let summary = build_five_section_handoff_summary(
        wt_id,
        config_pin_hash,
        monotonic_budget,
        tier3_files,
        defects,
        c_h_score,
        trace_md,
        &tombstones,
        directives,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let slug_lower = wt_slug.to_ascii_lowercase();
    let out_path = main_root
        .join("docs")
        .join("reports")
        .join(format!("handoff_5section_{slug_lower}.json"));
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(&summary)
        .context("Failed serializing FiveSectionHandoffSummary")?;
    fs::write(&out_path, format!("{json}\n"))
        .with_context(|| format!("Failed writing `{}`", out_path.display()))?;
    let enriched = format!(
        "[config_pin={} | failed_approaches={} | tombstones={}]",
        summary.config_pin_hash,
        summary.failed_approaches.join("; "),
        summary.archived_tombstones_touched.join(", ")
    );
    Ok((summary, enriched))
}

/// Compact adapter for `learning_loop_engine::sync_lessons_and_handover_from_trace_in_dir`
/// that persists the 5-section handoff summary and appends its metadata to `base_directives`.
pub(crate) fn sync_handoff(
    main_root: &Path,
    meta: (&str, &str, &str, &str),
    card: Option<&crate::domain::WorktreeHarnessCardState>,
    metrics: (usize, usize, f64),
    next_directives: &[String],
) -> Result<String> {
    let (wt_id, wt_slug, trace_raw, base_directives) = meta;
    let (tier3_files, open_defects, c_h_score) = metrics;
    let (pin, bud) = card.map_or((None, None), |c| {
        (c.config_pin_hash.as_deref(), c.monotonic_budget)
    });
    let (_, h_meta) = persist_five_section_handoff_for_trace(
        main_root,
        wt_id,
        wt_slug,
        pin,
        bud,
        tier3_files,
        open_defects,
        c_h_score,
        trace_raw,
        next_directives,
    )?;
    Ok(format!("{base_directives} {h_meta}"))
}

/// Selects the tombstone `SUPERSEDED_BY_TOMBSTONE` SQL update when a stale lesson decision
/// carries a `TOMBSTONE:` anchor, otherwise invokes `fallback_sql`.
pub(crate) fn pick_prune_sql<F>(
    dec: &StaleLessonDecision,
    head_sha: &str,
    fallback_sql: F,
) -> String
where
    F: FnOnce() -> String,
{
    if dec
        .checked_anchors
        .iter()
        .any(|a| a.starts_with("TOMBSTONE:"))
    {
        build_supersede_tombstone_lesson_sql(&dec.lesson_id, &dec.checked_anchors, head_sha)
    } else {
        fallback_sql()
    }
}

/// Result summary emitted by `--init-project` (`SPEC_WT75B` R5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitProjectResult {
    /// Validated project identifier.
    pub project_id: String,
    /// Validated language stack (`rust`, `python`, `ts`, `polyglot`).
    pub language_stack: String,
    /// Normalized target repository root path.
    pub repo_root: PathBuf,
    /// Path to scaffolded 4-marker `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`.
    pub atlas_path: PathBuf,
    /// Number of canonical `docs/` directories ensured (`7` incl. `docs/architecture/archive`).
    pub canonical_dirs_ensured: usize,
    /// Whether `harness/config/rust_runtime_registry.json` was updated with this project root.
    pub registry_updated: bool,
    /// Whether `harness.project_registry` in PostgreSQL `:5442` was upserted.
    pub pg_registered: bool,
}

/// Onboards a new satellite repository with the exact 6 canonical `docs/` directories,
/// 4-marker `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, `rust_runtime_registry.json` registration,
/// and `harness.project_registry` upsert (`SPEC_WT75B` R5, `L5_FAIL_CLOSED`).
pub fn execute_init_project(
    config: &HarnessRuntimeConfig,
    raw_project_id: &str,
    target_repo_root: &Path,
    raw_stack: &str,
) -> Result<InitProjectResult> {
    let project_id = validate_project_id(raw_project_id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let stack = validate_init_project_stack(raw_stack).map_err(|e| anyhow::anyhow!("{e}"))?;
    let root_norm = target_repo_root.to_string_lossy().replace('\\', "/");
    let root_lower = root_norm.to_ascii_lowercase();
    if root_norm.trim().is_empty()
        || (root_lower.contains("nautilus-v2") && !root_lower.contains("nautilus-rust-v2"))
    {
        anyhow::bail!(
            "[INIT_PROJECT_LEGACY_FORBIDDEN] Refusing `--init-project` against empty or frozen read-only legacy path `{root_norm}`."
        );
    }
    let _ = classify_optional_path_stat(
        fs::metadata(target_repo_root).map(|m| m.is_dir()),
        target_repo_root,
        "a directory",
        "INIT_PROJECT_STAT_FAILED",
    )?;

    fs::create_dir_all(target_repo_root).with_context(|| {
        format!(
            "Failed creating target project root `{}`",
            target_repo_root.display()
        )
    })?;
    for rel_dir in CANONICAL_DOCS_SUBDIRS {
        fs::create_dir_all(target_repo_root.join(rel_dir))
            .with_context(|| format!("Failed creating canonical dir `{rel_dir}`"))?;
    }

    let atlas_path = target_repo_root
        .join("docs")
        .join("architecture")
        .join("00_MASTER_LIVING_ARCHITECTURE_ATLAS.md");
    if !classify_optional_file_stat(
        fs::metadata(&atlas_path).map(|m| m.is_file()),
        &atlas_path,
        "INIT_PROJECT_ATLAS_STAT_FAILED",
    )? {
        let scaffold = render_canonical_4_marker_atlas_scaffold(&project_id, stack)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        fs::write(&atlas_path, scaffold)
            .with_context(|| format!("Failed writing `{}`", atlas_path.display()))?;
    }

    let mut registry_updated = false;
    let reg_path = config.repo.runtime_registry_path();
    if classify_optional_file_stat(
        fs::metadata(&reg_path).map(|m| m.is_file()),
        &reg_path,
        "INIT_PROJECT_REGISTRY_STAT_FAILED",
    )? {
        let raw_reg = fs::read_to_string(&reg_path)
            .with_context(|| format!("Failed reading `{}`", reg_path.display()))?;
        let mut reg: RustRuntimeRegistry = serde_json::from_str(&raw_reg)
            .with_context(|| format!("Malformed JSON in `{}`", reg_path.display()))?;
        let entry_str = target_repo_root.to_string_lossy().replace('\\', "/");
        if !reg
            .registered_projects
            .iter()
            .any(|p| p.replace('\\', "/").eq_ignore_ascii_case(&entry_str))
        {
            reg.registered_projects.push(entry_str);
            let serialized = serde_json::to_string_pretty(&reg)?;
            fs::write(&reg_path, format!("{serialized}\n"))
                .with_context(|| format!("Failed updating `{}`", reg_path.display()))?;
            registry_updated = true;
        }
    }

    let mut pg_registered = false;
    if config.state_backend == StateBackend::Postgres {
        let sql = format!(
            "INSERT INTO harness.project_registry (project_id, language_stack, status, updated_at) \
             VALUES ({}, {}, 'ACTIVE', NOW()) \
             ON CONFLICT (project_id) DO UPDATE SET language_stack = EXCLUDED.language_stack, status = 'ACTIVE', updated_at = NOW();",
            sql_quote(&project_id),
            sql_quote(stack)
        );
        PgExecutor::new(config.pg.clone())
            .exec_sql(&sql)
            .with_context(|| {
                format!(
                    "[INIT_PROJECT_PG_FAILED] Failed registering `{project_id}` in harness.project_registry"
                )
            })?;
        pg_registered = true;
    }

    Ok(InitProjectResult {
        project_id,
        language_stack: stack.to_string(),
        repo_root: target_repo_root.to_path_buf(),
        atlas_path,
        canonical_dirs_ensured: CANONICAL_DOCS_SUBDIRS.len(),
        registry_updated,
        pg_registered,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wt79a_rc2_probe_path_kind_fail_closed() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("clock")?
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt79a_rc2_probe_{}_{ns}", std::process::id()));
        fs::create_dir_all(&tmp)?;
        let file_path = tmp.join("regular.txt");
        fs::write(&file_path, "ok")?;

        assert_eq!(probe_path_kind(&tmp, "PROBE_ERR")?, PathProbeKind::Dir);
        assert_eq!(
            probe_path_kind(&file_path, "PROBE_ERR")?,
            PathProbeKind::File
        );
        assert_eq!(
            probe_path_kind(&tmp.join("absent.txt"), "PROBE_ERR")?,
            PathProbeKind::Missing
        );
        // ENOTDIR / NotADirectory (treating regular file as parent dir) maps cleanly to Missing
        assert_eq!(
            probe_path_kind(&file_path.join("child"), "PROBE_ERR")?,
            PathProbeKind::Missing
        );
        // Non-NotFound / non-ENOTDIR errors still fail closed
        let perm_err = classify_optional_path_stat(
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied",
            )),
            &file_path,
            "a regular file",
            "PROBE_PERM",
        )
        .expect_err("permission denied must fail closed")
        .to_string();
        assert!(perm_err.contains("PROBE_PERM"));

        if let Err(e) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {e}");
        }
        Ok(())
    }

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

        let empty_tx = build_architecture_ssot_with_columns_upsert_sql(&snap, &[])?;
        assert!(empty_tx.starts_with("BEGIN;\n") && empty_tx.ends_with("COMMIT;\n"));
        assert!(empty_tx.contains("UPDATE harness.architecture_columns SET is_active=FALSE WHERE project_id='harness-flow';"));
        assert!(!empty_tx.contains("INSERT INTO harness.architecture_columns"));
        let c1 = crate::cia_gate::parse_sql_schema_with_sqlparser(
            "harness-flow",
            &[(
                "sql/08_ssot.sql".into(),
                "CREATE TABLE harness.project_registry (project_id VARCHAR(32) PRIMARY KEY);"
                    .into(),
            )],
            "ade09ca",
            &[],
        )?
        .columns;
        assert!(
            build_architecture_ssot_with_columns_upsert_sql(&snap, &c1)?
                .contains("INSERT INTO harness.architecture_columns")
        );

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

        let hsm8_query_sql = build_hsm8_tombstone_stale_query_sql("harness-flow");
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
                 PERFORM project_id, node_project_id, lesson_project_id FROM harness.v_hsm8_stale_lesson_candidates WHERE node_project_id = 'harness-flow' AND lesson_project_id IN ('harness-flow', 'shared') LIMIT 1;\n\
                 PERFORM project_id FROM harness.v_hsm8_stale_lesson_candidates WHERE project_id IN ('harness-flow', 'shared') LIMIT 1;\n\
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
             {hsm8_query_sql}\n\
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
        assert!(
            out.lines().any(|l| l.trim().starts_with('[')),
            "Expected JSON array output from live build_hsm8_tombstone_stale_query_sql execution, got: {out}"
        );
        Ok(())
    }

    #[test]
    fn test_wt75b_hsm8_tombstone_sql_guards_handoff_and_init_project() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt75b_arch_db_sync_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .context("System clock before UNIX_EPOCH")?
                .as_nanos()
        ));
        fs::create_dir_all(tmp.join("docs/architecture"))?;
        fs::create_dir_all(tmp.join("harness/config"))?;
        fs::write(
            tmp.join("harness/config/rust_runtime_registry.json"),
            serde_json::to_string_pretty(&RustRuntimeRegistry {
                schema_version: "1.0.0".to_string(),
                latest_active_runtime: "NRH-2.0.10".to_string(),
                active_version: "NRH-2.0.10".to_string(),
                binary_fnv1a64: "1111222233334444".to_string(),
                source_code_fnv1a64: "5555666677778888".to_string(),
                vault_path: "D:/harness-flow/bin/releases/NRH-2.0.10/nautilus-rust-harness.exe"
                    .to_string(),
                registered_projects: vec![],
            })?,
        )?;

        // 1. SQL builders & pick_prune_sql routing
        let stale_q = build_hsm8_tombstone_stale_query_sql("harness-flow");
        assert!(stale_q.contains("v_hsm8_stale_lesson_candidates"));
        assert!(stale_q.contains("'harness-flow'"));
        assert!(stale_q.contains("'shared'"));
        assert!(stale_q.contains("node_project_id = 'harness-flow'"));
        assert!(stale_q.contains("lesson_project_id IN ('harness-flow', 'shared')"));
        let sup_sql = build_supersede_tombstone_lesson_sql(
            "HL-404",
            &["TOMBSTONE:pg5442:harness.old_tbl@WT-70".to_string()],
            "abc1234",
        );
        assert!(sup_sql.contains("validity_state = 'SUPERSEDED'"));
        assert!(sup_sql.contains("TOMBSTONE_STALE:"));
        assert!(sup_sql.contains("HL-404"));
        let tomb_dec = StaleLessonDecision {
            lesson_id: "HL-404".to_string(),
            stale: true,
            checked_anchors: vec!["TOMBSTONE:pg5442:harness.old_tbl@WT-70".to_string()],
        };
        let picked_tomb = pick_prune_sql(&tomb_dec, "abc1234", || "FALLBACK_SQL".to_string());
        assert!(picked_tomb.contains("TOMBSTONE_STALE:"));
        let normal_dec = StaleLessonDecision {
            lesson_id: "HL-405".to_string(),
            stale: true,
            checked_anchors: vec!["crates/a.rs".to_string()],
        };
        assert_eq!(
            pick_prune_sql(&normal_dec, "abc1234", || "FALLBACK_SQL".to_string()),
            "FALLBACK_SQL"
        );

        // 2. Local tombstones file + prepare guards (FileOnly)
        assert!(load_local_tombstones_file(&tmp)?.is_empty());
        let tomb_payload = ArchitectureSnapshot {
            schema_version: "living-ssot-v1".to_string(),
            project_id: "harness-flow".to_string(),
            commit_sha: "abc1234".to_string(),
            snapshot_hash: "0123456789abcdef".to_string(),
            nodes: vec![],
            edges: vec![],
            tombstones: vec![ArchivedTombstoneRecord {
                project_id: "harness-flow".to_string(),
                node_key: "pg5442:harness.legacy_queue".to_string(),
                node_kind: NodeKind::DbTable,
                storage_engine: StorageEngine::Postgres5442,
                source_path: "sql/01_legacy.sql".to_string(),
                status: NodeStatus::Superseded,
                retired_wt: "WT-75B".to_string(),
                superseded_by_key: Some("pg5442:harness.worktree_cards".to_string()),
                replacement_source_path: None,
                archive_reason: Some("replaced".to_string()),
            }],
        };
        fs::write(
            tmp.join(TOMBSTONES_JSON_REL_PATH),
            serde_json::to_string_pretty(&tomb_payload)?,
        )?;
        let cfg = HarnessRuntimeConfig {
            repo: RepoContext {
                repo_root: tmp.clone(),
                main_root: tmp.clone(),
                project_id: "harness-flow".to_string(),
                is_harness_flow: true,
                is_worktree: false,
                legacy_python_root: tmp.join("legacy"),
                harness_flow_root: tmp.clone(),
                nautilus_rust_root: tmp.join("nr"),
                vault_root: tmp.join("vault"),
            },
            state_backend: StateBackend::FileOnly,
            pg: PgConnectionConfig::from_env(),
            config_errors: Vec::new(),
        };
        let store = StateStore::new(&cfg);
        let guards = load_tombstone_guards_for_prepare(
            &store,
            "crates/nautilus-rust-harness",
            MAX_JIT_TOMBSTONE_GUARDS,
        )?;
        assert_eq!(guards.len(), 1);
        assert_eq!(guards[0].node_key, "pg5442:harness.legacy_queue");
        let printed_guards =
            print_prepare_wt_tombstone_guards(&store, "crates/nautilus-rust-harness")?;
        assert_eq!(printed_guards.len(), 1);
        let merged_offline = merge_tombstone_stale_decisions(
            &store,
            vec![
                StaleLessonDecision {
                    lesson_id: "HL-75B-1".to_string(),
                    checked_anchors: vec!["legacy_queue".to_string()],
                    stale: false,
                },
                StaleLessonDecision {
                    lesson_id: "HL-75B-2".to_string(),
                    checked_anchors: vec!["crates/live/src/ok.rs".to_string()],
                    stale: false,
                },
            ],
        )?;
        assert_eq!(merged_offline.len(), 2);
        assert!(merged_offline[0].stale);
        assert!(
            merged_offline[0]
                .checked_anchors
                .iter()
                .any(|a| a.contains("TOMBSTONE:pg5442:harness.legacy_queue"))
        );
        assert!(!merged_offline[1].stale);

        // 3. 5-section handoff persistence & card metadata enrichment
        let mut card = crate::domain::WorktreeHarnessCardState {
            wt_id: "WT-75B".to_string(),
            config_pin_hash: Some("0123456789abcdef".to_string()),
            monotonic_budget: Some(4800),
            ..Default::default()
        };
        let enriched = sync_handoff(
            &tmp,
            (
                "WT-75B",
                "wt75b",
                "## [FRICTION_TAGS]\n- Blocked on first compile due to T7 cap\n## [DECISIONS]\n- Resolved cleanly\n",
                "Proceed to audit",
            ),
            Some(&card),
            (9, 0, 0.05),
            &["Run --audit-quality WT-75B".to_string()],
        )?;
        assert!(enriched.contains("config_pin=0123456789abcdef"));
        assert!(enriched.contains("pg5442:harness.legacy_queue"));
        let handoff_file = tmp.join("docs/reports/handoff_5section_wt75b.json");
        assert!(handoff_file.is_file());
        let loaded: FiveSectionHandoffSummary =
            serde_json::from_str(&fs::read_to_string(&handoff_file)?)?;
        assert_eq!(loaded.config_pin_hash, "0123456789abcdef");
        assert_eq!(loaded.monotonic_budget, Some(4800));
        assert_eq!(loaded.failed_approaches.len(), 1);
        card.config_pin_hash = None;
        assert!(card.config_pin_hash.is_none());

        // 4. --init-project onboarding (6 canonical dirs + 4-marker Atlas + registry + fail-closed guards)
        let sat_root = tmp.join("satellite-alpha");
        let res = execute_init_project(&cfg, "satellite-alpha", &sat_root, "rust")?;
        assert_eq!(res.project_id, "satellite-alpha");
        assert_eq!(res.language_stack, "rust");
        assert_eq!(res.canonical_dirs_ensured, 7);
        assert!(res.registry_updated);
        assert!(!res.pg_registered);
        for d in CANONICAL_DOCS_SUBDIRS {
            assert!(sat_root.join(d).is_dir(), "missing dir {d}");
        }
        let atlas_txt = fs::read_to_string(&res.atlas_path)?;
        assert!(atlas_txt.contains("AUTO-GENERATED-META:START"));
        assert!(atlas_txt.contains("AUTO-GENERATED-MINDMAP-AS-CODE:START"));
        assert!(atlas_txt.contains("AUTO-GENERATED-DOCT-INVENTORY:START"));
        assert!(atlas_txt.contains("AUTO-GENERATED-ARCHIVE-TOMBSTONE:START"));

        // Idempotent second run does not overwrite customized Atlas or duplicate registry entry
        fs::write(&res.atlas_path, format!("{atlas_txt}\n<!-- custom -->\n"))?;
        let res2 = execute_init_project(&cfg, "satellite-alpha", &sat_root, "rust")?;
        assert!(!res2.registry_updated);
        assert!(fs::read_to_string(&res.atlas_path)?.contains("<!-- custom -->"));

        // Fail-closed rejections: legacy nautilus-v2, bad stack, bad project_id
        let legacy_err =
            execute_init_project(&cfg, "legacy-proj", &tmp.join("nautilus-v2"), "python")
                .unwrap_err()
                .to_string();
        assert!(
            legacy_err.contains("INIT_PROJECT_LEGACY_FORBIDDEN"),
            "{legacy_err}"
        );
        assert!(execute_init_project(&cfg, "bad proj!", &tmp.join("x"), "rust").is_err());
        assert!(execute_init_project(&cfg, "valid-proj", &tmp.join("x"), "cobol").is_err());
        let file_root = tmp.join("not-a-dir.txt");
        fs::write(&file_root, "file")?;
        let file_err = execute_init_project(&cfg, "file-proj", &file_root, "rust")
            .unwrap_err()
            .to_string();
        assert!(
            file_err.contains("INIT_PROJECT_STAT_FAILED") && file_err.contains("a directory"),
            "{file_err}"
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75b_hsm8_stale_provenance_and_strict_file_stat_fail_closed() -> Result<()> {
        // 1. Stale query SQL must not fabricate synthetic 'UNKNOWN' retired_wt fallback
        let sql = build_hsm8_tombstone_stale_query_sql("harness-flow");
        assert!(sql.contains("SELECT lesson_id, node_key, node_status, retired_wt"));
        assert!(!sql.contains("'UNKNOWN'"));

        // 2. parse_hsm8_tombstone_stale_rows rejects null/empty provenance & empty fields fail-closed
        let valid_json = r#"[{"lesson_id":"HL-1","node_key":"pg5442:harness.old","node_status":"SUPERSEDED","retired_wt":"WT-75B"}]"#;
        let ok_rows = parse_hsm8_tombstone_stale_rows(valid_json, "harness-flow")?;
        assert_eq!(
            ok_rows,
            vec![(
                "HL-1".to_string(),
                "TOMBSTONE:pg5442:harness.old(SUPERSEDED@WT-75B)".to_string()
            )]
        );
        let null_wt = r#"[{"lesson_id":"HL-1","node_key":"pg5442:harness.old","node_status":"SUPERSEDED","retired_wt":null}]"#;
        assert!(
            parse_hsm8_tombstone_stale_rows(null_wt, "harness-flow")
                .unwrap_err()
                .to_string()
                .contains("HSM8_TOMBSTONE_PROVENANCE_MISSING")
        );
        let blank_wt = r#"[{"lesson_id":"HL-1","node_key":"pg5442:harness.old","node_status":"SUPERSEDED","retired_wt":"  "}]"#;
        assert!(
            parse_hsm8_tombstone_stale_rows(blank_wt, "harness-flow")
                .unwrap_err()
                .to_string()
                .contains("HSM8_TOMBSTONE_PROVENANCE_MISSING")
        );
        let empty_lesson = r#"[{"lesson_id":"","node_key":"pg5442:harness.old","node_status":"SUPERSEDED","retired_wt":"WT-75B"}]"#;
        assert!(
            parse_hsm8_tombstone_stale_rows(empty_lesson, "harness-flow")
                .unwrap_err()
                .to_string()
                .contains("HSM8_TOMBSTONE_PROVENANCE_MISSING")
        );
        let empty_node = r#"[{"lesson_id":"HL-1","node_key":"","node_status":"SUPERSEDED","retired_wt":"WT-75B"}]"#;
        assert!(
            parse_hsm8_tombstone_stale_rows(empty_node, "harness-flow")
                .unwrap_err()
                .to_string()
                .contains("HSM8_TOMBSTONE_PROVENANCE_MISSING")
        );
        let empty_status = r#"[{"lesson_id":"HL-1","node_key":"pg5442:harness.old","node_status":"","retired_wt":"WT-75B"}]"#;
        assert!(
            parse_hsm8_tombstone_stale_rows(empty_status, "harness-flow")
                .unwrap_err()
                .to_string()
                .contains("HSM8_TOMBSTONE_PROVENANCE_MISSING")
        );

        // 3. classify_optional_file_stat treats ONLY NotFound as absent; rejects non-file & permission/IO errors
        let p = Path::new("docs/architecture/living_architecture_tombstones.json");
        assert!(classify_optional_file_stat(Ok(true), p, "ERR_CODE")?);
        assert!(!classify_optional_file_stat(
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "missing")),
            p,
            "ERR_CODE"
        )?);
        assert!(
            classify_optional_file_stat(Ok(false), p, "ERR_CODE")
                .unwrap_err()
                .to_string()
                .contains("ERR_CODE")
        );
        assert!(
            classify_optional_file_stat(
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied"
                )),
                p,
                "ERR_CODE"
            )
            .unwrap_err()
            .to_string()
            .contains("ERR_CODE")
        );

        // 4. load_local_tombstones_file fails closed when tombstone path is a directory
        let tmp = std::env::temp_dir().join(format!(
            "wt75b_tomb_dir_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir_all(tmp.join(TOMBSTONES_JSON_REL_PATH))?;
        let dir_err = load_local_tombstones_file(&tmp).unwrap_err().to_string();
        assert!(dir_err.contains("TOMBSTONES_STAT_FAILED"), "{dir_err}");

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }
}
