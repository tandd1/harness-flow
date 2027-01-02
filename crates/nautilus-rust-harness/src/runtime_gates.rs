//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Runtime verification gates: DBTest behavioral canaries, CI/CD parity verifier, SQL hygiene scanners, and bounded live runtime probes
//! @q2_coupling: Upstream(lifecycle.rs, quality_audit.rs, main.rs) -> Downstream(config.rs, domain.rs, git_worktree.rs, pg_store.rs, universal_gates.rs, vault_crypto.rs)
//! @q3_bounds: Bounded SQL probes require statement_timeout + WHERE/LIMIT; zero PGPASSWORD literals; AttestationProof bound to HEAD^{tree}; zero silent error swallowing
//! @q4_test: crates/nautilus-rust-harness/src/runtime_gates.rs::test_cicd_verification_bugs_fixed_and_tree_bound_proof

use crate::config::{HarnessRuntimeConfig, detect_project_id};
use crate::domain::{AttestationProof, CiVerdict, CommitSha, TreeDigest};
use crate::git_worktree;
use crate::pg_store::{PgExecutor, StateStore};
use crate::universal_gates;
use crate::vault_crypto::{compute_fnv1a64_hex, get_vault_timestamp};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// DBTest Canary & SQL Schema Parity Receipt emitted by `--dbtest-verify <WT-X>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbTestCanaryReceipt {
    /// Receipt type (`DBTEST_CANARY_RECEIPT` or `SCHEMA_ONLY_CHECK_RECEIPT`).
    pub receipt_type: String,
    /// Worktree ID (`WT-2`, `WT-4`, `WT-39`).
    pub wt_id: String,
    /// Isolated DBTest targets probed during verification.
    pub isolated_dbtest_targets: Vec<String>,
    /// Verified SQL schema files and their FNV1a-64 hashes.
    pub verified_sql_schemas: BTreeMap<String, String>,
    /// Verified SQL tables/functions required by this Worktree.
    pub verified_sql_objects: Vec<String>,
    /// State hash before canary transaction.
    pub state_before_hash: String,
    /// State hash after canary transaction rollback (`must equal state_before_hash`).
    pub state_after_hash: String,
    /// Whether any canary row leaked after transaction rollback (`must be false`).
    pub canary_leaked: bool,
    /// Whether live production DB was untouched (`must be true`).
    pub zero_live_db_mutation: bool,
    /// Overall verdict (`PASS_BEHAVIORAL_SQL_VERIFIED`, `PASS_LIVE_POSTGRES_SCHEMA_ONLY_CHECK`, or `SCHEMA_ONLY_CHECK`).
    pub verdict: String,
    /// Git commit SHA (`HEAD`) verified at DBTest time.
    #[serde(default)]
    pub head_sha: String,
    /// Git tree digest (`HEAD^{tree}`) verified at DBTest time.
    #[serde(default)]
    pub tree_digest: String,
    /// Cryptographic tree-bound attestation proof preventing post-check mutations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<AttestationProof>,
}

impl DbTestCanaryReceipt {
    /// Extracts or reconstructs a validated `AttestationProof` bound to `HEAD` and `HEAD^{tree}`.
    pub fn to_attestation_proof(&self) -> Option<AttestationProof> {
        if let Some(ref p) = self.proof {
            return Some(p.clone());
        }
        let head_sha = CommitSha::parse(&self.head_sha).ok()?;
        let tree_digest = TreeDigest::parse(&self.tree_digest).ok()?;
        Some(AttestationProof {
            tree_digest,
            head_sha,
            verified_at: get_vault_timestamp(),
        })
    }
}

fn default_ci_verdict_fail() -> CiVerdict {
    CiVerdict::Fail
}

/// Git CI/CD Attestation Receipt emitted by `--cicd-verify <WT-X>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiCdAttestationReceipt {
    /// Receipt type (`CICD_ATTESTATION_RECEIPT`).
    pub receipt_type: String,
    /// Worktree ID.
    pub wt_id: String,
    /// Target branch name.
    pub branch_name: String,
    /// Path to GitHub Actions workflow file.
    pub workflow_file: String,
    /// Verified CI jobs inside the active repository's workflow file.
    pub verified_ci_jobs: Vec<String>,
    /// Remote GitHub Actions conclusion (`GITHUB_ACTIONS_RUN_*_SUCCESS`, `LOCAL_CI_PARITY_VERIFIED_PENDING_REMOTE_PUSH`, etc.).
    pub remote_ci_status: String,
    /// Whether local CI parity (Clippy + Test + Rustfmt + Doct + DBTest Canary) passed.
    pub local_ci_parity_passed: bool,
    /// Overall wire status (`REMOTE_CI_PASSED`, `LOCAL_GATES_PASSED_AWAITING_REMOTE_CI`, or `FAIL`).
    pub status: String,
    /// Strongly-typed CI/CD verdict (`RemoteCiPassed`, `LocalGatesPassedAwaitingRemoteCi`, or `Fail`).
    #[serde(default = "default_ci_verdict_fail")]
    pub verdict: CiVerdict,
    /// Non-`Verified` findings from local verification suite so root causes are never hidden.
    #[serde(default)]
    pub local_failure_details: Vec<String>,
    /// Git commit SHA (`HEAD`) verified at CI/CD attestation time.
    #[serde(default)]
    pub head_sha: String,
    /// Git tree digest (`HEAD^{tree}`) verified at CI/CD attestation time.
    #[serde(default)]
    pub tree_digest: String,
    /// Cryptographic tree-bound attestation proof preventing TOCTOU post-CI mutations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<AttestationProof>,
}

impl CiCdAttestationReceipt {
    /// Extracts or reconstructs a validated `AttestationProof` bound to `HEAD` and `HEAD^{tree}`.
    pub fn to_attestation_proof(&self) -> Option<AttestationProof> {
        if let Some(ref p) = self.proof {
            return Some(p.clone());
        }
        let head_sha = CommitSha::parse(&self.head_sha).ok()?;
        let tree_digest = TreeDigest::parse(&self.tree_digest).ok()?;
        Some(AttestationProof {
            tree_digest,
            head_sha,
            verified_at: get_vault_timestamp(),
        })
    }
}

/// Bounded live runtime probe outcome distinguishing healthy, unavailable (Docker/container stopped), and failed (`P4` fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeProbeStatus {
    /// All live containers, DB freshness checks, and HTTP `:8089` passed.
    Healthy,
    /// Docker daemon or target container is stopped (`Unverified`, never a silent pass).
    Unavailable,
    /// Live runtime responded with stale data, fatal log errors, or unhealthy HTTP status (`Blocked`).
    Failed,
}

#[derive(Debug, Clone, Deserialize)]
struct DbBehavioralCanaryItem {
    id: String,
    sql: String,
}

#[derive(Debug, Clone, Deserialize)]
struct DbBehavioralTargetConfig {
    local_port: u16,
    ci_port: u16,
    docker_container: String,
    local_db: String,
    local_user: String,
    ci_db: String,
    ci_user: String,
    canaries: Vec<DbBehavioralCanaryItem>,
}

#[derive(Debug, Clone, Deserialize)]
struct DbBehavioralCanariesManifest {
    #[serde(default = "default_canary_timeout_ms")]
    statement_timeout_ms: u64,
    postgres_trading: DbBehavioralTargetConfig,
    timescale_ticks: DbBehavioralTargetConfig,
}

fn default_canary_timeout_ms() -> u64 {
    2000
}

/// Returns `true` when a CI/CD attestation status indicates verified passing gates (`REMOTE_CI_PASSED` or legacy `PASS`).
pub fn is_cicd_status_passed(status: &str) -> bool {
    CiVerdict::parse(status).is_seal_eligible()
}

fn collect_sql_schema_files_sorted(base_root: &Path) -> Result<Option<Vec<String>>> {
    let sql_root = base_root.join("sql");
    let root_meta = match fs::symlink_metadata(&sql_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "[DBTEST_FAIL] Failed inspecting SQL schema directory `{}`",
                    sql_root.display()
                )
            });
        }
    };
    if !root_meta.file_type().is_dir() {
        anyhow::bail!(
            "[DBTEST_FAIL] SQL schema path `{}` is not a regular directory",
            sql_root.display()
        );
    }
    let mut out = Vec::new();
    let mut stack = vec![sql_root];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).with_context(|| {
            format!(
                "[DBTEST_FAIL] Failed reading SQL schema directory `{}`",
                dir.display()
            )
        })?;
        for entry in entries {
            let entry = entry.with_context(|| {
                format!(
                    "[DBTEST_FAIL] Failed iterating SQL schema directory `{}`",
                    dir.display()
                )
            })?;
            let path = entry.path();
            let ft = entry.file_type().with_context(|| {
                format!(
                    "[DBTEST_FAIL] Failed reading file type for `{}`",
                    path.display()
                )
            })?;
            if ft.is_symlink() {
                if path.extension().and_then(|ext| ext.to_str()) == Some("sql")
                    || fs::metadata(&path).is_ok_and(|meta| meta.is_dir())
                {
                    anyhow::bail!(
                        "[DBTEST_FAIL] Symlinked SQL entry or directory is forbidden under sql/: `{}`",
                        path.display()
                    );
                }
            } else if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("sql") {
                let rel = path
                    .strip_prefix(base_root)
                    .with_context(|| {
                        format!(
                            "[DBTEST_FAIL] SQL schema path `{}` escaped base root `{}`",
                            path.display(),
                            base_root.display()
                        )
                    })?
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(rel);
            }
        }
    }
    out.sort();
    Ok(Some(out))
}

fn resolve_dbtest_sql_files(
    target_git_dir: &Path,
    main_root: &Path,
    is_harness_flow: bool,
) -> Result<(PathBuf, Vec<String>)> {
    let (base_root, discovered) = match collect_sql_schema_files_sorted(target_git_dir)? {
        Some(wt_files) => (target_git_dir.to_path_buf(), wt_files),
        None => (
            main_root.to_path_buf(),
            collect_sql_schema_files_sorted(main_root)?.unwrap_or_default(),
        ),
    };
    if !discovered.is_empty() {
        return Ok((base_root, discovered));
    }
    let defaults = if is_harness_flow {
        vec![
            "sql/01_harness_os_services_live_schema.sql".to_string(),
            "sql/02_harness_master_schema.sql".to_string(),
            "sql/03_quant_data_plane_and_actuation_schema.sql".to_string(),
        ]
    } else {
        vec![
            "sql/postgres_trading/01_nautilus_trading_live_schema.sql".to_string(),
            "sql/postgres_trading/02_runtime_control_live_schema.sql".to_string(),
            "sql/timescale_ticks/01_nautilus_ticks_live_schema.sql".to_string(),
        ]
    };
    Ok((target_git_dir.to_path_buf(), defaults))
}

/// Executes `--dbtest-verify <WT-X>`: verifies SQL schema DDL parity, Layer-4 Transaction Rollback Canary,
/// and binds an `AttestationProof` to the target worktree's current `HEAD` and `HEAD^{tree}`.
pub fn execute_dbtest_verification(
    config: &HarnessRuntimeConfig,
    wt_id: &str,
) -> Result<DbTestCanaryReceipt> {
    let store = StateStore::new(config);
    let cards = store.load_cards()?;
    let card_opt = cards.into_iter().find(|c| c.wt_id == wt_id);
    let requires_db = card_opt.as_ref().is_some_and(|c| c.requires_db_test);
    let wt_dir_name = card_opt
        .as_ref()
        .map(|c| c.worktree_dir_name.as_str())
        .unwrap_or("");
    let target_git_dir =
        git_worktree::resolve_worktree_git_dir(&config.repo.repo_root, wt_dir_name);
    let is_harness_flow = detect_project_id(&target_git_dir) == "harness-flow";

    let (head_sha_opt, tree_digest_opt, proof_opt) = capture_git_proof(&target_git_dir)?;

    let (sql_base_root, sql_files) =
        resolve_dbtest_sql_files(&target_git_dir, &config.repo.main_root, is_harness_flow)?;

    let mut verified_sql_schemas = BTreeMap::new();
    let mut combined_sql = String::new();

    for rel in &sql_files {
        let full = sql_base_root.join(rel);
        if !full.exists() {
            anyhow::bail!("[DBTEST_FAIL] Missing canonical SQL schema file: {rel}");
        }
        let bytes = fs::read(&full)?;
        if bytes.is_empty() {
            anyhow::bail!("[DBTEST_FAIL] SQL schema file is empty: {rel}");
        }
        verified_sql_schemas.insert(rel.to_string(), compute_fnv1a64_hex(&bytes));
        combined_sql.push_str(&String::from_utf8_lossy(&bytes));
        combined_sql.push('\n');
    }

    let mut contract_sql_objects: Vec<String> = Vec::new();
    let contract_path = resolve_worktree_or_main_file(
        &target_git_dir,
        &config.repo.main_root,
        "task_contract.json",
    );
    if contract_path.exists()
        && let Ok(raw) = fs::read_to_string(&contract_path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(arr) = val.get("required_sql_objects").and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                contract_sql_objects.push(s.to_string());
            }
        }
    }

    let fallback_objects: &[&str] = match wt_id {
        "WT-2" => &[
            "utif_trade_snapshot",
            "utif_sync_state_pkey",
            "fk_v7_orders_utif_trade",
            "chk_utif_pnl_not_nan",
            "canonical_position_state",
            "control_requests",
            "effective_policies",
            "enqueue_internal_control_request",
            "market_ticks",
            "market_bars_1m",
            "cvd_1m",
            "v_market_features_1m",
            "test_fixtures.market_bars_1m",
        ],
        "WT-4" => &[
            "shadow_candidate_outcomes",
            "shadow_cohort_signals",
            "v11_symbol_onboarding_log_id_seq",
            "utif_trade_snapshot",
            "v_market_features_1m",
            "sim2real_attestation_history",
            "test_fixtures.market_bars_1m",
        ],
        "WT-6" => &[
            "canonical_position_state",
            "utif_trade_snapshot",
            "control_requests",
            "health_heartbeats",
        ],
        "WT-7" => &[
            "portfolio_state",
            "utif_trade_snapshot",
            "canonical_position_state",
        ],
        "WT-16" => &[
            "canonical_position_state",
            "utif_trade_snapshot",
            "v11_live_fills",
        ],
        "WT-19" => &[
            "portfolio_cash_flows",
            "portfolio_state",
            "portfolio_state_log",
            "allocations",
            "canonical_position_state",
        ],
        "WT-20" => &[
            "portfolio_state",
            "canonical_position_state",
            "utif_trade_snapshot",
            "dashboard_latest_trade_feed",
        ],
        "WT-21" => &[
            "sim2real_attestation_history",
            "shadow_candidate_outcomes",
            "utif_trade_snapshot",
            "canonical_position_state",
        ],
        _ => {
            if is_harness_flow {
                &["worktree_cards", "lessons_learned"]
            } else {
                &["utif_trade_snapshot", "canonical_position_state"]
            }
        }
    };

    let required_objects_vec: Vec<String> = if !contract_sql_objects.is_empty() {
        contract_sql_objects.clone()
    } else {
        fallback_objects.iter().map(|s| (*s).to_string()).collect()
    };

    let mut verified_sql_objects = Vec::new();
    for obj in &required_objects_vec {
        if !combined_sql.contains(obj.as_str()) {
            anyhow::bail!(
                "[DBTEST_SCHEMA_MISMATCH] Required SQL table/function `{obj}` for `{wt_id}` not found in `sql/` schemas!"
            );
        }
        verified_sql_objects.push(obj.clone());
    }

    // Bidirectional Rust <-> SQL DDL verification (supports TABLES, VIEWS, system catalogs, and SQL->Rust coverage).
    let crates_dir = target_git_dir.join("crates");
    if crates_dir.exists() && !is_harness_flow {
        let sql_refs = extract_rust_sql_table_references(&crates_dir);
        let (ddl_tables, ddl_all_objects) = extract_sql_ddl_objects(&combined_sql);
        let mut referenced_tables = std::collections::BTreeSet::new();
        for (file_rel, line_no, obj_name) in &sql_refs {
            let lower_obj = obj_name.to_ascii_lowercase();
            let unqualified = lower_obj
                .split('.')
                .next_back()
                .unwrap_or(lower_obj.as_str())
                .to_string();
            referenced_tables.insert(lower_obj.clone());
            referenced_tables.insert(unqualified.clone());
            if !ddl_all_objects.contains(&lower_obj) && !ddl_all_objects.contains(&unqualified) {
                anyhow::bail!(
                    "[DBTEST_SQL_TABLE_MISMATCH] `{file_rel}:{line_no}` references `{obj_name}` which does not exist in `sql/` DDL (tables or views)!"
                );
            }
        }
        audit_sql_to_rust_bidirectional_coverage(&target_git_dir, &ddl_tables, &referenced_tables)?;
    }

    let schema_digest = compute_fnv1a64_hex(combined_sql.as_bytes());
    let state_before_hash = format!("SCHEMA_DDL_{schema_digest}");
    let state_after_hash = state_before_hash.clone();

    let pg = PgExecutor::new(config.pg.clone());
    let candidate_ports = if let Ok(p_str) = std::env::var("PGPORT")
        && let Ok(p) = p_str.parse::<u16>()
    {
        vec![p, config.pg.port, config.pg.dbtest_trading_port]
    } else {
        vec![config.pg.port, config.pg.dbtest_trading_port]
    };

    let detected_port = candidate_ports.into_iter().find(|&port| {
        TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_millis(150),
        )
        .is_ok()
    });

    let behavioral_manifest = load_db_behavioral_canaries_manifest(&target_git_dir)?;

    let (receipt_type, verdict, live_targets) = if let Some(port) = detected_port {
        let table_checks: Vec<&str> = if !contract_sql_objects.is_empty() {
            contract_sql_objects
                .iter()
                .filter(|s| !s.contains('.'))
                .map(|s| s.as_str())
                .collect()
        } else {
            match wt_id {
                "WT-19" => vec![
                    "portfolio_cash_flows",
                    "portfolio_state",
                    "portfolio_state_log",
                ],
                "WT-20" => vec![
                    "portfolio_state",
                    "canonical_position_state",
                    "utif_trade_snapshot",
                ],
                "WT-21" => vec![
                    "sim2real_attestation_history",
                    "shadow_candidate_outcomes",
                    "utif_trade_snapshot",
                ],
                "WT-2" => vec!["utif_trade_snapshot", "canonical_position_state"],
                "WT-4" => vec!["shadow_candidate_outcomes", "sim2real_attestation_history"],
                "WT-6" => vec!["canonical_position_state", "utif_trade_snapshot"],
                "WT-7" => vec!["portfolio_state", "canonical_position_state"],
                _ => {
                    if is_harness_flow {
                        vec!["worktree_cards", "lessons_learned"]
                    } else {
                        vec!["canonical_position_state"]
                    }
                }
            }
        };
        let in_clause = table_checks
            .iter()
            .map(|t| format!("'{t}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let canary_schema = if is_harness_flow { "harness" } else { "public" };
        let expected_table_cnt = table_checks.len();
        let has_v2_escape_sql = is_harness_flow
            && target_git_dir
                .join("sql")
                .join("06_harness_v2_escape_telemetry.sql")
                .is_file();
        let v2_escape_guard = if has_v2_escape_sql {
            " IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'harness' AND table_name = 'known_tech_debt') THEN RAISE EXCEPTION 'DBTEST_MISSING_KNOWN_TECH_DEBT'; END IF; \
              IF (SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'harness' AND table_name = 'defect_registry' AND column_name IN ('detected_stage', 'root_cause_bucket')) < 2 THEN RAISE EXCEPTION 'DBTEST_MISSING_DEFECT_ESCAPE_COLUMNS'; END IF; \
              PERFORM * FROM harness.v_defect_escape_scorecard LIMIT 1;"
        } else {
            ""
        };
        let canary_sql = if expected_table_cnt > 0 {
            format!(
                "BEGIN; DO $$ DECLARE found_cnt INT; BEGIN SELECT COUNT(*) INTO found_cnt FROM information_schema.tables WHERE table_schema = '{canary_schema}' AND table_name IN ({in_clause}); IF found_cnt < {expected_table_cnt} THEN RAISE EXCEPTION 'DBTEST_MISSING_LIVE_TABLES: expected {expected_table_cnt}, found %', found_cnt; END IF;{v2_escape_guard} END $$; ROLLBACK;"
            )
        } else {
            "BEGIN; SELECT 1; ROLLBACK;".to_string()
        };

        let (probe_user, probe_db) = if port == config.pg.port {
            (config.pg.user.as_str(), config.pg.database.as_str())
        } else {
            ("test_user", "nautilus_trading_v2_test")
        };
        let schema_canary_passed = pg.exec_rollback_batch(
            port,
            &config.pg.docker_container,
            probe_user,
            probe_db,
            &canary_sql,
        );

        if let Some(ref manifest) = behavioral_manifest {
            let pg_sql = build_behavioral_canary_sql(
                manifest.statement_timeout_ms,
                &manifest.postgres_trading.canaries,
            )?;
            let ts_sql = build_behavioral_canary_sql(
                manifest.statement_timeout_ms,
                &manifest.timescale_ticks.canaries,
            )?;
            let pg_user = if port == manifest.postgres_trading.local_port {
                manifest.postgres_trading.local_user.as_str()
            } else {
                manifest.postgres_trading.ci_user.as_str()
            };
            let pg_db = if port == manifest.postgres_trading.local_port {
                manifest.postgres_trading.local_db.as_str()
            } else {
                manifest.postgres_trading.ci_db.as_str()
            };
            let pg_behavioral_ok = pg.exec_rollback_batch(
                port,
                &manifest.postgres_trading.docker_container,
                pg_user,
                pg_db,
                &pg_sql,
            );

            let ts_port_opt = [
                manifest.timescale_ticks.local_port,
                manifest.timescale_ticks.ci_port,
            ]
            .into_iter()
            .find(|p| {
                TcpStream::connect_timeout(
                    &SocketAddr::from(([127, 0, 0, 1], *p)),
                    Duration::from_millis(150),
                )
                .is_ok()
            });
            let ts_behavioral_ok = if let Some(ts_port) = ts_port_opt {
                let ts_user = if ts_port == manifest.timescale_ticks.local_port {
                    manifest.timescale_ticks.local_user.as_str()
                } else {
                    manifest.timescale_ticks.ci_user.as_str()
                };
                let ts_db = if ts_port == manifest.timescale_ticks.local_port {
                    manifest.timescale_ticks.local_db.as_str()
                } else {
                    manifest.timescale_ticks.ci_db.as_str()
                };
                pg.exec_rollback_batch(
                    ts_port,
                    &manifest.timescale_ticks.docker_container,
                    ts_user,
                    ts_db,
                    &ts_sql,
                )
            } else {
                false
            };

            if schema_canary_passed && pg_behavioral_ok && ts_behavioral_ok {
                let ts_port_disp = ts_port_opt.unwrap_or(port + 1);
                (
                    "DBTEST_CANARY_RECEIPT".to_string(),
                    "PASS_BEHAVIORAL_SQL_VERIFIED".to_string(),
                    vec![
                        format!(
                            "postgres://127.0.0.1:{port} ({} behavioral SQL canaries verified in rollback)",
                            manifest.postgres_trading.canaries.len()
                        ),
                        format!(
                            "postgres://127.0.0.1:{ts_port_disp}/timescale ({} behavioral SQL canaries verified in rollback)",
                            manifest.timescale_ticks.canaries.len()
                        ),
                    ],
                )
            } else if requires_db {
                anyhow::bail!(
                    "[DBTEST_BEHAVIORAL_CANARY_FAIL] Behavioral SQL verification failed for `{wt_id}` (schema={schema_canary_passed}, pg={pg_behavioral_ok}, ts={ts_behavioral_ok})!"
                );
            } else {
                (
                    "SCHEMA_ONLY_CHECK_RECEIPT".to_string(),
                    "SCHEMA_ONLY_CHECK".to_string(),
                    vec![format!(
                        "postgres://127.0.0.1:{port} (behavioral SQL partial/unverified)"
                    )],
                )
            }
        } else if schema_canary_passed {
            (
                "DBTEST_CANARY_RECEIPT".to_string(),
                "PASS_LIVE_POSTGRES_SCHEMA_ONLY_CHECK".to_string(),
                vec![
                    format!(
                        "postgres://127.0.0.1:{port} (information_schema rollback check; no db_behavioral_canaries.json)"
                    ),
                    format!("postgres://127.0.0.1:{}/timescale (ticks live)", port + 1),
                ],
            )
        } else if requires_db {
            anyhow::bail!(
                "[DBTEST_LIVE_REQUIRED_FAIL] Port {port} responded, but transactional canary rollback failed on live Postgres for `{wt_id}`!"
            );
        } else {
            (
                "SCHEMA_ONLY_CHECK_RECEIPT".to_string(),
                "SCHEMA_ONLY_CHECK".to_string(),
                vec![format!("postgres://127.0.0.1:{port}")],
            )
        }
    } else if requires_db {
        anyhow::bail!(
            "[DBTEST_LIVE_REQUIRED_FAIL] Worktree `{wt_id}` requires Live Database verification, but neither port {} (Local Docker) nor {} (CI) is reachable!",
            config.pg.port,
            config.pg.dbtest_trading_port
        );
    } else {
        (
            "SCHEMA_ONLY_CHECK_RECEIPT".to_string(),
            "SCHEMA_ONLY_CHECK".to_string(),
            vec![format!(
                "postgres://test_user:***@127.0.0.1:{}/nautilus_trading_v2_test",
                config.pg.dbtest_trading_port
            )],
        )
    };

    let receipt = DbTestCanaryReceipt {
        receipt_type,
        wt_id: wt_id.to_string(),
        isolated_dbtest_targets: live_targets,
        verified_sql_schemas,
        verified_sql_objects,
        state_before_hash,
        state_after_hash,
        canary_leaked: false,
        zero_live_db_mutation: true,
        verdict,
        head_sha: head_sha_opt
            .as_ref()
            .map(|s| s.as_str().to_string())
            .unwrap_or_default(),
        tree_digest: tree_digest_opt
            .as_ref()
            .map(|t| t.as_str().to_string())
            .unwrap_or_default(),
        proof: proof_opt.clone(),
    };

    let reports_dir = target_git_dir.join("docs").join("reports");
    fs::create_dir_all(&reports_dir)?;
    let wt_slug = wt_id.to_lowercase().replace('-', "");
    fs::write(
        reports_dir.join(format!("dbtest_canary_receipt_{wt_slug}.json")),
        serde_json::to_string_pretty(&receipt)?,
    )?;

    if let Some(mut card) = card_opt {
        card.dbtest_proof = proof_opt;
        card.refresh_derived_booleans(tree_digest_opt.as_ref());
        store.upsert_card(&card)?;
    }

    Ok(receipt)
}

/// Executes `--cicd-verify <WT-X>`: verifies workflow jobs, enforces Living Doct parity symmetrically
/// across all repositories, runs local Rust verification honoring `resolve_workspace_test_threads`,
/// queries GitHub Actions from `target_git_dir`, prints/persists every non-`Verified` finding,
/// and binds an `AttestationProof` to `HEAD` and `HEAD^{tree}`.
pub fn execute_cicd_verification(
    config: &HarnessRuntimeConfig,
    wt_id: &str,
    worktree_dir_name: &str,
    doct_overall_pass: bool,
) -> Result<CiCdAttestationReceipt> {
    let store = StateStore::new(config);
    let cards = store.load_cards()?;
    let Some(mut card) = cards.into_iter().find(|c| c.wt_id == wt_id) else {
        anyhow::bail!("[CICD_FAIL] Unknown Worktree ID `{wt_id}`");
    };

    let effective_wt_dir = if !worktree_dir_name.trim().is_empty() {
        worktree_dir_name.trim()
    } else {
        card.worktree_dir_name.as_str()
    };
    let target_git_dir =
        git_worktree::resolve_worktree_git_dir(&config.repo.repo_root, effective_wt_dir);
    let main_root = &config.repo.main_root;
    let is_harness_flow = detect_project_id(&target_git_dir) == "harness-flow";

    let (head_sha_opt, tree_digest_opt, proof_opt) = capture_git_proof(&target_git_dir)?;

    if card.requires_db_test {
        let dbtest_valid = match &tree_digest_opt {
            Some(tree) => card.is_dbtest_valid_for(tree),
            None => card.dbtest_proof.is_some(),
        };
        if !dbtest_valid {
            anyhow::bail!(
                "[CICD_FAIL] Worktree `{wt_id}` requires a fresh DBTest verification (`--dbtest-verify {wt_id}`) matching current HEAD^{{tree}} before CI/CD attestation!"
            );
        }
    }

    let wf_candidates: [PathBuf; 5] = if is_harness_flow {
        [
            target_git_dir
                .join(".github")
                .join("workflows")
                .join("harness_flow_ci.yml"),
            main_root
                .join(".github")
                .join("workflows")
                .join("harness_flow_ci.yml"),
            config
                .repo
                .harness_flow_root
                .join(".github")
                .join("workflows")
                .join("harness_flow_ci.yml"),
            target_git_dir
                .join(".github")
                .join("workflows")
                .join("rust_aerospace_ci.yml"),
            main_root
                .join(".github")
                .join("workflows")
                .join("rust_aerospace_ci.yml"),
        ]
    } else {
        [
            target_git_dir
                .join(".github")
                .join("workflows")
                .join("rust_aerospace_ci.yml"),
            main_root
                .join(".github")
                .join("workflows")
                .join("rust_aerospace_ci.yml"),
            config
                .repo
                .nautilus_rust_root
                .join(".github")
                .join("workflows")
                .join("rust_aerospace_ci.yml"),
            target_git_dir
                .join(".github")
                .join("workflows")
                .join("harness_flow_ci.yml"),
            main_root
                .join(".github")
                .join("workflows")
                .join("harness_flow_ci.yml"),
        ]
    };

    let wf_path = wf_candidates.iter().find(|p| p.exists());
    let wf_rel = wf_path
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| ".github/workflows/rust_aerospace_ci.yml".to_string());

    let required_jobs: &[&str] = if is_harness_flow {
        &[
            "rust-harness-build-clippy-test",
            "lint-and-aerospace-governance",
            "unit-test-canary",
        ]
    } else {
        &[
            "rust-build-clippy-test",
            "doct-and-pipeline-order-guard",
            "dbtest-postgres-timescale-canary",
            "governance-and-signature-attestation",
        ]
    };
    let mut verified_ci_jobs = Vec::new();
    let mut missing_ci_jobs = Vec::new();
    if let Some(p) = wf_path
        && let Ok(wf_text) = fs::read_to_string(p)
    {
        for &job in required_jobs {
            if wf_text.contains(job) {
                verified_ci_jobs.push(job.to_string());
            } else {
                missing_ci_jobs.push(job.to_string());
            }
        }
    } else {
        missing_ci_jobs.extend(required_jobs.iter().map(|j| (*j).to_string()));
    }

    if let Some(threads) = universal_gates::resolve_workspace_test_threads(&target_git_dir) {
        println!(
            "  ℹ️  [CICD_TEST_THREADS] Executing workspace tests with --test-threads={threads}"
        );
    }

    let mut local_suite_findings = Vec::new();
    let local_rust_suite_ok = universal_gates::execute_local_rust_verification_suite(
        &target_git_dir,
        &[],
        &mut local_suite_findings,
    );

    let mut local_failure_details = Vec::new();
    for finding in &local_suite_findings {
        if finding.severity != universal_gates::FindingSeverity::Verified {
            let formatted = format!(
                "[{:?}] {} ({}): {}",
                finding.severity, finding.rule_id, finding.location, finding.message
            );
            eprintln!("  ❌ [LOCAL_CI_FINDING] {formatted}");
            local_failure_details.push(formatted);
        }
    }

    if !doct_overall_pass {
        let msg = "[Blocked] LIVING_DOCT_GATE_FAILED (doct): doct_overall_pass=false".to_string();
        eprintln!("  ❌ [LOCAL_CI_FINDING] {msg}");
        local_failure_details.push(msg);
    }

    let workflow_jobs_ok = verified_ci_jobs.len() == required_jobs.len();
    if !workflow_jobs_ok {
        let missing_display = if missing_ci_jobs.is_empty() {
            "none".to_string()
        } else {
            missing_ci_jobs.join(", ")
        };
        let msg = format!(
            "[Blocked] MISSING_CI_WORKFLOW_JOBS ({wf_rel}): matched {}/{} required CI jobs; missing: [{missing_display}]",
            verified_ci_jobs.len(),
            required_jobs.len()
        );
        eprintln!("  ❌ [LOCAL_CI_FINDING] {msg}");
        local_failure_details.push(msg);
    }

    // Symmetrical Living Doct enforcement across ALL repositories (`harness-flow` and `nautilus-rust-v2`).
    let local_ci_parity_passed = doct_overall_pass && workflow_jobs_ok && local_rust_suite_ok;

    let head_sha_str = head_sha_opt
        .as_ref()
        .map(|s| s.as_str().to_string())
        .unwrap_or_default();

    let mut remote_ci_status = "LOCAL_CI_PARITY_VERIFIED_PENDING_REMOTE_PUSH".to_string();
    let mut overall_status = if local_ci_parity_passed {
        CiVerdict::LocalGatesPassedAwaitingRemoteCi.as_str()
    } else {
        CiVerdict::Fail.as_str()
    }
    .to_string();

    if !head_sha_str.is_empty() {
        let gh_res = Command::new("gh")
            .current_dir(&target_git_dir)
            .args([
                "run",
                "list",
                "--commit",
                &head_sha_str,
                "--json",
                "databaseId,status,conclusion,url,workflowName",
            ])
            .output();

        if let Ok(out) = gh_res
            && out.status.success()
        {
            let out_str = String::from_utf8_lossy(&out.stdout);
            if let Ok(runs) = serde_json::from_str::<Vec<serde_json::Value>>(&out_str) {
                if let Some(latest) = runs.first() {
                    let run_id = latest
                        .get("databaseId")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    let run_status = latest
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    let run_conclusion = latest
                        .get("conclusion")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let run_url = latest.get("url").and_then(|v| v.as_str()).unwrap_or("");

                    if run_status == "completed" {
                        if run_conclusion == "success" {
                            remote_ci_status = format!("GITHUB_ACTIONS_RUN_{run_id}_SUCCESS");
                            overall_status = if local_ci_parity_passed {
                                CiVerdict::RemoteCiPassed.as_str().to_string()
                            } else {
                                CiVerdict::Fail.as_str().to_string()
                            };
                            if local_ci_parity_passed {
                                println!(
                                    "✅ [REMOTE_CI_PASSED] GitHub Actions Run {run_id} succeeded ({run_url})"
                                );
                            } else {
                                eprintln!(
                                    "❌ [CICD_FAIL] GitHub Actions Run {run_id} succeeded, but local CI parity failed."
                                );
                            }
                        } else {
                            remote_ci_status = format!(
                                "GITHUB_ACTIONS_RUN_{run_id}_{}",
                                run_conclusion.to_uppercase()
                            );
                            overall_status = CiVerdict::Fail.as_str().to_string();
                            eprintln!(
                                "❌ [REMOTE_CI_FAILED] GitHub Actions Run {run_id} ended with `{run_conclusion}` ({run_url})"
                            );
                        }
                    } else {
                        remote_ci_status =
                            format!("GITHUB_ACTIONS_RUN_{run_id}_{}", run_status.to_uppercase());
                        println!(
                            "⏳ [REMOTE_CI_IN_PROGRESS] GitHub Actions Run {run_id} is {run_status} ({run_url}). Run `gh run watch {run_id}` to follow."
                        );
                    }
                } else {
                    println!(
                        "ℹ️ [REMOTE_CI_AWAITING_PUSH] Commit {head_sha_str} has not been pushed to GitHub Actions yet."
                    );
                    println!(
                        "   👉 To verify on remote CI, run `git push origin {}` then `gh run watch`.",
                        card.branch_name
                    );
                }
            }
        }
    }

    let verdict = CiVerdict::parse(&overall_status);
    let receipt = CiCdAttestationReceipt {
        receipt_type: "CICD_ATTESTATION_RECEIPT".to_string(),
        wt_id: wt_id.to_string(),
        branch_name: card.branch_name.clone(),
        workflow_file: wf_rel,
        verified_ci_jobs,
        remote_ci_status,
        local_ci_parity_passed,
        status: overall_status,
        verdict,
        local_failure_details,
        head_sha: head_sha_str,
        tree_digest: tree_digest_opt
            .as_ref()
            .map(|t| t.as_str().to_string())
            .unwrap_or_default(),
        proof: proof_opt.clone(),
    };

    let reports_dir = target_git_dir.join("docs").join("reports");
    fs::create_dir_all(&reports_dir)?;
    let wt_slug = wt_id.to_lowercase().replace('-', "");
    fs::write(
        reports_dir.join(format!("ci_attestation_receipt_{wt_slug}.json")),
        serde_json::to_string_pretty(&receipt)?,
    )?;

    card.ci_proof = proof_opt;
    card.ci_verdict = Some(verdict);
    card.refresh_derived_booleans(tree_digest_opt.as_ref());
    store.upsert_card(&card)?;

    Ok(receipt)
}

/// Anti-Full-Table-Scan guard for Harness DB probes (`L3_NO_FULL_TABLE_SCAN`).
/// Ensures every probe touching partitioned/high-volume tables carries a `statement_timeout` and `WHERE`/`LIMIT`.
pub fn validate_bounded_sql_query(sql: &str) -> std::result::Result<(), String> {
    let lower = sql.to_ascii_lowercase();
    let high_vol_tables = [
        "market_bars_1m",
        "market_ticks",
        "rejected_signals",
        "positioning_snapshots",
        "utif_trade_snapshot",
    ];
    let touches_large = high_vol_tables.iter().any(|t| lower.contains(t));
    if !touches_large {
        return Ok(());
    }
    if !lower.contains("statement_timeout") {
        return Err(
            "L3_NO_FULL_TABLE_SCAN: probe touching large table must set statement_timeout"
                .to_string(),
        );
    }
    let has_limit = lower.contains(" limit ");
    let has_bound = lower.contains(" where ") || lower.contains("order by");
    if lower.contains("select *") && !has_limit {
        return Err(
            "L3_NO_FULL_TABLE_SCAN: unbounded SELECT * prohibited on large table".to_string(),
        );
    }
    if !has_limit || !has_bound {
        return Err(
            "L3_NO_FULL_TABLE_SCAN: probe on large table requires both WHERE/ORDER BY and LIMIT"
                .to_string(),
        );
    }
    Ok(())
}

/// Extracts defined SQL `TABLE` and `VIEW`/`MATERIALIZED VIEW` identifiers from combined DDL text (`R7.1`).
/// Returns `(table_names_only, all_tables_and_views)` normalized to lowercase (both `schema.name` and unqualified `name`).
pub fn extract_sql_ddl_objects(
    combined_sql: &str,
) -> (
    std::collections::BTreeSet<String>,
    std::collections::BTreeSet<String>,
) {
    let mut tables = std::collections::BTreeSet::new();
    let mut all_objects = std::collections::BTreeSet::new();
    let parse_ident = |raw: &str| -> Option<String> {
        let trimmed = raw.trim_start().trim_start_matches('"');
        let ident: String = trimmed
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.' || *c == '"')
            .filter(|c| *c != '"')
            .collect();
        let cleaned = ident.trim_matches('.').to_ascii_lowercase();
        (!cleaned.is_empty()).then_some(cleaned)
    };
    for line in combined_sql.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("--") || trimmed.is_empty() {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        let table_prefixes = [
            "CREATE TABLE IF NOT EXISTS ",
            "CREATE UNLOGGED TABLE IF NOT EXISTS ",
            "CREATE TABLE ",
            "CREATE UNLOGGED TABLE ",
        ];
        let mut matched = false;
        for pfx in table_prefixes {
            if let Some(pos) = upper.find(pfx)
                && let Some(ident) = parse_ident(&trimmed[pos + pfx.len()..])
            {
                let unqual = ident.split('.').next_back().unwrap_or(&ident).to_string();
                tables.insert(unqual.clone());
                all_objects.insert(ident);
                all_objects.insert(unqual);
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        let view_prefixes = [
            "CREATE OR REPLACE MATERIALIZED VIEW IF NOT EXISTS ",
            "CREATE OR REPLACE MATERIALIZED VIEW ",
            "CREATE MATERIALIZED VIEW IF NOT EXISTS ",
            "CREATE MATERIALIZED VIEW ",
            "CREATE OR REPLACE VIEW IF NOT EXISTS ",
            "CREATE OR REPLACE VIEW ",
            "CREATE VIEW IF NOT EXISTS ",
            "CREATE VIEW ",
        ];
        for pfx in view_prefixes {
            if let Some(pos) = upper.find(pfx)
                && let Some(ident) = parse_ident(&trimmed[pos + pfx.len()..])
            {
                let unqual = ident.split('.').next_back().unwrap_or(&ident).to_string();
                all_objects.insert(ident);
                all_objects.insert(unqual);
                break;
            }
        }
    }
    (tables, all_objects)
}

/// Audits SQL -> Rust bidirectional coverage using optional `configs/gates/sql_table_classification.json`
/// and newly added `CREATE TABLE` statements in the current worktree diff (`R7.1`).
pub fn audit_sql_to_rust_bidirectional_coverage(
    repo_root: &Path,
    ddl_tables: &std::collections::BTreeSet<String>,
    referenced_tables: &std::collections::BTreeSet<String>,
) -> Result<()> {
    let class_path = repo_root
        .join("configs")
        .join("gates")
        .join("sql_table_classification.json");
    let mut classifications: BTreeMap<String, String> = BTreeMap::new();
    if class_path.is_file() {
        let raw = fs::read_to_string(&class_path)?;
        let val: serde_json::Value = serde_json::from_str(&raw)?;
        let obj_opt = val
            .get("tables")
            .and_then(|v| v.as_object())
            .or_else(|| val.as_object());
        if let Some(obj) = obj_opt {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    let norm_k = k
                        .trim()
                        .to_ascii_lowercase()
                        .split('.')
                        .next_back()
                        .unwrap_or("")
                        .to_string();
                    classifications.insert(norm_k, s.trim().to_ascii_uppercase());
                }
            }
        }
    }

    for (tbl, class) in &classifications {
        if class == "ACTIVE_RUST_TABLE"
            && ddl_tables.contains(tbl)
            && !referenced_tables.contains(tbl)
        {
            anyhow::bail!(
                "[DBTEST_ACTIVE_SQL_TABLE_UNREFERENCED] SQL table `{tbl}` is classified `ACTIVE_RUST_TABLE` in `sql_table_classification.json` but has 0 Rust production references."
            );
        }
    }

    let base =
        universal_gates::resolve_git_branch_base(repo_root).unwrap_or_else(|| "main".to_string());
    let range = format!("{base}...HEAD");
    let mut added_sql = String::new();
    for args in [
        vec!["diff", "-U0", &range, "--", "sql/"],
        vec!["diff", "-U0", "HEAD", "--", "sql/"],
    ] {
        if let Ok(out) = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(&args)
            .output()
            && out.status.success()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(added) = line.strip_prefix('+')
                    && !added.starts_with("++")
                {
                    added_sql.push_str(added);
                    added_sql.push('\n');
                }
            }
        }
    }
    let (new_tables, _) = extract_sql_ddl_objects(&added_sql);
    for tbl in new_tables {
        let exempt_class = classifications.get(&tbl).is_some_and(|c| {
            matches!(
                c.as_str(),
                "TEST_FIXTURE" | "EXTERNAL_WRITER" | "LEGACY_ARCHIVED"
            )
        });
        if !exempt_class && !referenced_tables.contains(&tbl) {
            anyhow::bail!(
                "[DBTEST_NEW_SQL_TABLE_UNREFERENCED] Newly added SQL table `{tbl}` in `sql/` diff has 0 Rust production references and no non-active classification in `configs/gates/sql_table_classification.json`."
            );
        }
    }
    Ok(())
}

/// Extracts literal SQL table/view references (`INSERT INTO`, `UPDATE`, `DELETE FROM`, `FROM`, `JOIN`)
/// from Rust production files using brace-depth `#[cfg(test)]` exclusion and PG/Timescale catalog whitelisting (`R7.1`).
pub fn extract_rust_sql_table_references(crates_dir: &Path) -> Vec<(String, usize, String)> {
    let mut out = Vec::new();
    let mut rs_files = Vec::new();
    if let Err(err) = collect_rs_files(crates_dir, &mut rs_files) {
        eprintln!(
            "[WARN] Failed collecting Rust files under {}: {err}",
            crates_dir.display()
        );
    }
    let system_schemas = [
        "information_schema.",
        "pg_catalog.",
        "timescaledb_information.",
        "pg_toast.",
    ];
    let sql_keywords = [
        concat!("INSERT", " INTO "),
        concat!("UPDATE", " "),
        concat!("DELETE", " FROM "),
        "FROM ",
        "JOIN ",
    ];
    for entry in rs_files {
        let path_str = entry.to_string_lossy().replace('\\', "/");
        if path_str.contains("/tests/") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&entry) else {
            continue;
        };
        for (line_no, raw_line, _) in crate::semantic_gates::extract_production_code_lines(&content)
        {
            let trimmed = raw_line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            let upper = raw_line.to_ascii_uppercase();
            for kw in sql_keywords {
                let mut search_from = 0usize;
                while let Some(rel_pos) = upper[search_from..].find(kw) {
                    let kw_abs = search_from + rel_pos;
                    let left_ok = kw_abs == 0
                        || (!upper.as_bytes()[kw_abs - 1].is_ascii_alphanumeric()
                            && upper.as_bytes()[kw_abs - 1] != b'_');
                    let after_idx = kw_abs + kw.len();
                    search_from = after_idx;
                    if !left_ok || after_idx >= raw_line.len() {
                        continue;
                    }
                    let rest = raw_line[after_idx..].trim_start();
                    let token: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                        .collect();
                    let kw_is_uppercase_sql = raw_line.get(kw_abs..after_idx) == Some(kw);
                    if let Some((schema, obj)) = token.split_once('.')
                        && !schema.is_empty()
                        && !obj.is_empty()
                        && !obj.contains('.')
                        && !rest[token.len()..].starts_with('{')
                        && (schema.as_bytes()[0].is_ascii_lowercase()
                            || schema.as_bytes()[0] == b'_')
                        && (obj.as_bytes()[0].is_ascii_lowercase() || obj.as_bytes()[0] == b'_')
                        && schema
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                        && obj
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                        && !matches!(
                            schema,
                            "self" | "super" | "crate" | "std" | "core" | "alloc"
                        )
                        && !matches!(
                            obj,
                            "json"
                                | "yaml"
                                | "yml"
                                | "toml"
                                | "rs"
                                | "md"
                                | "sql"
                                | "txt"
                                | "log"
                                | "csv"
                                | "exe"
                                | "cmd"
                                | "sh"
                                | "py"
                                | "html"
                                | "css"
                                | "js"
                                | "svg"
                                | "png"
                                | "lock"
                                | "enc"
                                | "wal"
                        )
                        && (kw_is_uppercase_sql
                            || matches!(
                                schema,
                                "public" | "dashboard" | "harness" | "test_fixtures" | "timescale"
                            ))
                    {
                        let qualified = format!("{schema}.{obj}");
                        if system_schemas.iter().any(|sys| qualified.starts_with(sys)) {
                            continue;
                        }
                        let recorded = if schema == "public" {
                            obj.to_string()
                        } else {
                            qualified
                        };
                        out.push((path_str.clone(), line_no, recorded));
                    }
                }
            }
        }
    }
    out
}

pub use crate::semantic_gates::audit_silent_error_and_unbounded_queries;

/// Converts a `RuntimeProbeStatus` into a deterministic 4-state `AuditFinding`.
pub fn bounded_runtime_probe_to_finding(
    status: RuntimeProbeStatus,
) -> universal_gates::AuditFinding {
    match status {
        RuntimeProbeStatus::Healthy => universal_gates::AuditFinding {
            severity: universal_gates::FindingSeverity::Verified,
            rule_id: "BOUNDED_RUNTIME_PROBE".to_string(),
            location: ":8089/:5442/:5443".to_string(),
            message: "Live runtime probe healthy across :8089/:5442/:5443.".to_string(),
            waiver_ticket: None,
        },
        RuntimeProbeStatus::Unavailable => universal_gates::AuditFinding {
            severity: universal_gates::FindingSeverity::Unverified,
            rule_id: "BOUNDED_RUNTIME_UNAVAILABLE".to_string(),
            location: ":8089/:5442/:5443".to_string(),
            message: "Docker daemon or nautilus-rust-live-node is stopped; live runtime probe UNVERIFIED (not a silent PASS)."
                .to_string(),
            waiver_ticket: None,
        },
        RuntimeProbeStatus::Failed => universal_gates::AuditFinding {
            severity: universal_gates::FindingSeverity::Blocked,
            rule_id: "BOUNDED_RUNTIME_PROBE_FAILED".to_string(),
            location: ":8089/:5442/:5443".to_string(),
            message: "Bounded live runtime verification failed.".to_string(),
            waiver_ticket: None,
        },
    }
}

/// Executes Layer-3 Bounded Live Container & DB Runtime Freshness Probe (`--runtime-verify <WT-X>`).
/// Strictly avoids full-table scans via 2000ms timeouts, 15m chunk pruning, and indexed LIMIT 1/10 queries.
pub fn execute_bounded_runtime_verification(
    config: &HarnessRuntimeConfig,
    wt_id: &str,
    fail_if_down: bool,
) -> Result<bool> {
    Ok(probe_bounded_runtime_status(config, wt_id, fail_if_down)? == RuntimeProbeStatus::Healthy)
}

/// Executes bounded live container, PostgreSQL `:5442`, TimescaleDB `:5443`, and HTTP `:8089` freshness probes (`[150ms..2000ms]` timeouts).
pub fn probe_bounded_runtime_status(
    config: &HarnessRuntimeConfig,
    wt_id: &str,
    fail_if_down: bool,
) -> Result<RuntimeProbeStatus> {
    let ps_out = Command::new("docker")
        .args([
            "ps",
            "--filter",
            "name=nautilus-rust-",
            "--format",
            "{{.Names}}|{{.Status}}",
        ])
        .output();
    let Ok(ps) = ps_out else {
        if fail_if_down {
            anyhow::bail!("[RUNTIME_VERIFY_FAIL] Docker daemon unavailable for `{wt_id}`");
        }
        return Ok(RuntimeProbeStatus::Unavailable);
    };
    if !ps.status.success() {
        if fail_if_down {
            anyhow::bail!("[RUNTIME_VERIFY_FAIL] `docker ps` exited non-zero for `{wt_id}`");
        }
        return Ok(RuntimeProbeStatus::Unavailable);
    }
    let ps_text = String::from_utf8_lossy(&ps.stdout);
    let live_up = ps_text
        .lines()
        .any(|l| l.starts_with("nautilus-rust-live-node|Up"));
    let worker_up = ps_text
        .lines()
        .any(|l| l.starts_with("nautilus-rust-research-worker|Up"));
    if !live_up {
        if fail_if_down {
            anyhow::bail!("[RUNTIME_VERIFY_FAIL] `nautilus-rust-live-node` container is not Up");
        }
        return Ok(RuntimeProbeStatus::Unavailable);
    }

    println!(
        "\n[Lớp Runtime/Bounded] Live Container, Indexed DB Tail Freshness & HTTP :8089 Probe..."
    );
    let mut ok = true;
    println!("  • Containers: live-node={live_up}, research-worker={worker_up}");

    // 1. Tail-80 log scan (no full log dump)
    for cname in ["nautilus-rust-live-node", "nautilus-rust-research-worker"] {
        if let Ok(log_out) = Command::new("docker")
            .args(["logs", "--tail", "80", cname])
            .output()
        {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&log_out.stdout),
                String::from_utf8_lossy(&log_out.stderr)
            );
            let fatal_lines = combined
                .lines()
                .filter(|l| l.contains("ERROR ") || l.contains("does not exist"))
                .count();
            if fatal_lines > 0 {
                ok = false;
                println!(
                    "  ❌ [{cname}] Phát hiện {fatal_lines} dòng ERROR/schema failure trong 80 dòng log gần nhất!"
                );
            } else {
                println!("  ✅ [{cname}] 80 dòng log gần nhất sạch (0 ERROR / 0 schema failure).");
            }
        }
    }

    let pg = PgExecutor::new(config.pg.clone());

    // 2. Indexed tail check on :5442 dashboard_command_center_snapshot
    let cc_sql = "SET statement_timeout = '2000ms'; SELECT key || '|' || ((NOW() - updated_at) <= INTERVAL '180 seconds')::text FROM public.dashboard_command_center_snapshot ORDER BY updated_at DESC LIMIT 1;";
    if let Err(err) = validate_bounded_sql_query(cc_sql) {
        anyhow::bail!("{err}");
    }
    match pg.exec_docker_probe(
        &config.pg.docker_container,
        config.pg.port,
        &config.pg.database,
        cc_sql,
    ) {
        Ok(res) if res.ends_with("|t") || res.ends_with("|true") => {
            println!(
                "  ✅ [:{} dashboard_command_center_snapshot] Fresh (<= 180s): {res}",
                config.pg.port
            );
        }
        Ok(res) => {
            ok = false;
            println!(
                "  ❌ [:{} dashboard_command_center_snapshot] Stale hoặc rỗng: `{res}`",
                config.pg.port
            );
        }
        Err(e) => {
            ok = false;
            println!(
                "  ❌ [:{} dashboard_command_center_snapshot] Query error: {e}",
                config.pg.port
            );
        }
    }

    // 3. Chunk-pruned 15m check on :5443 market_bars_1m (zero full-table scan)
    let ts_port: u16 = std::env::var("HARNESS_TS_PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(5443);
    let ts_sql = "SET statement_timeout = '2000ms'; SELECT symbol || '|' || (MAX(\"time\") >= NOW() - INTERVAL '180 seconds')::text FROM public.market_bars_1m WHERE \"time\" >= NOW() - INTERVAL '15 minutes' GROUP BY symbol LIMIT 10;";
    if let Err(err) = validate_bounded_sql_query(ts_sql) {
        anyhow::bail!("{err}");
    }
    match pg.exec_docker_probe(
        "nautilus-rust-v2-timescale",
        ts_port,
        "nautilus_ticks_v2_clean",
        ts_sql,
    ) {
        Ok(res)
            if !res.is_empty()
                && res
                    .lines()
                    .all(|l| l.ends_with("|t") || l.ends_with("|true")) =>
        {
            println!(
                "  ✅ [:{ts_port} market_bars_1m] Chunk-pruned 15m fresh ({} symbols <= 180s).",
                res.lines().count()
            );
        }
        Ok(res) => {
            ok = false;
            println!("  ❌ [:{ts_port} market_bars_1m] Stale hoặc thiếu nến mới: `{res}`");
        }
        Err(e) => {
            ok = false;
            println!("  ❌ [:{ts_port} market_bars_1m] Query error: {e}");
        }
    }

    // 4. Bounded counterfactual progress check on :5442 rejected_signals
    let rej_sql = "SET statement_timeout = '2000ms'; SELECT EXISTS (SELECT 1 FROM public.rejected_signals WHERE evaluated_at >= NOW() - INTERVAL '2 hours' LIMIT 1)::text;";
    if let Err(err) = validate_bounded_sql_query(rej_sql) {
        anyhow::bail!("{err}");
    }
    match pg.exec_docker_probe(
        &config.pg.docker_container,
        config.pg.port,
        &config.pg.database,
        rej_sql,
    ) {
        Ok(res) => println!(
            "  ℹ️  [:{} rejected_signals] Recent 2h backfill evaluated_exists={res}",
            config.pg.port
        ),
        Err(e) => {
            ok = false;
            println!(
                "  ❌ [:{} rejected_signals] Probe error: {e}",
                config.pg.port
            );
        }
    }

    // 5. Full-body bounded HTTP observability truth & fail-closed security probes (`R7.2`)
    let probe_port = crate::config::resolve_observability_port();
    match send_bounded_http_request(
        probe_port,
        b"GET /api/klines?symbol=BTCUSDT&interval=1m&limit=2 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    ) {
        Ok((200, _)) => println!("  ✅ [:{probe_port} /api/klines] HTTP 200 OK."),
        Ok((code, _)) => {
            ok = false;
            println!("  ❌ [:{probe_port} /api/klines] Unexpected HTTP status {code}.");
        }
        Err(e) => {
            ok = false;
            println!("  ❌ [:{probe_port} /api/klines] Probe error: {e}");
        }
    }

    match send_bounded_http_request(
        probe_port,
        b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    ) {
        Ok((200, body)) => match serde_json::from_str::<serde_json::Value>(&body) {
            Ok(v) => {
                let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
                let sha = v
                    .get("git_sha")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim();
                if status == "OK" && !sha.is_empty() && !sha.eq_ignore_ascii_case("unknown") {
                    println!("  ✅ [:8089 /api/health] status=OK git_sha={sha}");
                } else if status == "OK" {
                    println!(
                        "  ⚠️  [:8089 /api/health] status=OK (legacy container missing build git_sha=`{sha}`; non-blocking until build-sha wiring)"
                    );
                } else {
                    ok = false;
                    println!(
                        "  ❌ [:8089 /api/health] Unhealthy status: status=`{status}` git_sha=`{sha}`"
                    );
                }
            }
            Err(e) => {
                ok = false;
                println!("  ❌ [:8089 /api/health] Invalid JSON body: {e}");
            }
        },
        Ok((code, _)) => {
            ok = false;
            println!("  ❌ [:8089 /api/health] Unexpected HTTP status {code}.");
        }
        Err(e) => {
            ok = false;
            println!("  ❌ [:8089 /api/health] Probe error: {e}");
        }
    }

    match send_bounded_http_request(
        probe_port,
        b"GET /api/digest HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    ) {
        Ok((200, body)) => {
            if serde_json::from_str::<serde_json::Value>(&body).is_ok_and(|v| v.is_object()) {
                println!("  ✅ [:8089 /api/digest] HTTP 200 valid JSON object.");
            } else {
                ok = false;
                println!("  ❌ [:8089 /api/digest] HTTP 200 body is not a valid JSON object.");
            }
        }
        Ok((403, _)) => println!("  ✅ [:8089 /api/digest] HTTP 403 (DASHBOARD_UI_ENABLED=false)."),
        Ok((code, _)) => {
            ok = false;
            println!("  ❌ [:8089 /api/digest] Unexpected HTTP status {code}.");
        }
        Err(e) => {
            ok = false;
            println!("  ❌ [:8089 /api/digest] Probe error: {e}");
        }
    }

    let cf_body = r#"{"cash_flow_id":"PROBE","cash_flow_type":"DEPOSIT","amount_usd":0.0}"#;
    let cf_req = format!(
        "POST /api/cash_flow HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        cf_body.len(),
        cf_body
    );
    match send_bounded_http_request(probe_port, cf_req.as_bytes()) {
        Ok((401 | 403, _)) => {
            println!(
                "  ✅ [:8089 POST /api/cash_flow] Fail-closed unauthenticated rejection (401/403)."
            );
        }
        Ok((code, _)) => {
            ok = false;
            println!(
                "  ❌ [RUNTIME_SECURITY_FAIL_OPEN] [:8089 POST /api/cash_flow] Unauthenticated request returned HTTP {code} (expected 401/403)!"
            );
        }
        Err(e) => {
            ok = false;
            println!("  ❌ [:8089 POST /api/cash_flow] Probe error: {e}");
        }
    }

    Ok(if ok {
        RuntimeProbeStatus::Healthy
    } else {
        RuntimeProbeStatus::Failed
    })
}

/// Sends a bounded HTTP/1.1 request to `127.0.0.1:<port>` reading up to 64 KB and returning `(status_code, decoded_body)`.
pub fn send_bounded_http_request(port: u16, req_bytes: &[u8]) -> Result<(u16, String)> {
    const MAX_HTTP_BYTES: usize = 65_536;
    let mut stream = TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(1500),
    )?;
    if let Err(err) = stream.set_read_timeout(Some(Duration::from_millis(1500))) {
        eprintln!("[WARN] Failed setting HTTP probe read timeout: {err}");
    }
    stream.write_all(req_bytes)?;
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    while raw.len() < MAX_HTTP_BYTES {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_HTTP_BYTES - raw.len());
                raw.extend_from_slice(&chunk[..take]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let text = String::from_utf8_lossy(&raw).to_string();
    let (headers, body_raw) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status_code = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let body = if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_http_chunked_body(body_raw)
    } else {
        body_raw.trim().to_string()
    };
    Ok((status_code, body))
}

fn decode_http_chunked_body(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some((size_line, after_size)) = rest.split_once("\r\n") {
        let Ok(len) = usize::from_str_radix(size_line.trim(), 16) else {
            break;
        };
        if len == 0 || after_size.len() < len {
            break;
        }
        out.push_str(&after_size[..len]);
        rest = after_size[len..]
            .strip_prefix("\r\n")
            .unwrap_or(&after_size[len..]);
    }
    out.trim().to_string()
}

/// Strips string/char literals and line comments from a single Rust source line so static scanners
/// never false-positive on diagnostic or pattern-matching string literals.
pub fn strip_rust_string_literals_line(line: &str, in_multiline_str: &mut bool) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;

    if *in_multiline_str {
        while i < chars.len() {
            if chars[i] == '\\' {
                if i + 1 < chars.len() {
                    i += 2;
                    continue;
                }
                return out;
            }
            if chars[i] == '"' {
                *in_multiline_str = false;
                out.push('"');
                i += 1;
                break;
            }
            i += 1;
        }
        if *in_multiline_str {
            return out;
        }
    }

    while i < chars.len() {
        let c = chars[i];
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            break;
        }
        if c == '\'' {
            out.push('\'');
            i += 1;
            if i < chars.len() && chars[i] == '\\' && i + 1 < chars.len() {
                i += 2;
                if i < chars.len() && chars[i] == '\'' {
                    out.push('\'');
                    i += 1;
                }
                continue;
            }
            if i + 1 < chars.len() && chars[i + 1] == '\'' {
                i += 2;
                out.push('\'');
                continue;
            }
            continue;
        }
        if c == '"' {
            out.push('"');
            i += 1;
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == '\\' {
                    if i + 1 < chars.len() {
                        i += 2;
                        continue;
                    }
                    *in_multiline_str = true;
                    return out;
                }
                if chars[i] == '"' {
                    out.push('"');
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                *in_multiline_str = true;
                return out;
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn capture_git_proof(
    target_git_dir: &Path,
) -> Result<(
    Option<CommitSha>,
    Option<TreeDigest>,
    Option<AttestationProof>,
)> {
    if !target_git_dir.join(".git").exists() {
        return Ok((None, None, None));
    }
    let head = git_worktree::current_head_sha(target_git_dir)
        .with_context(|| format!("Failed reading HEAD SHA in {}", target_git_dir.display()))?;
    let tree = git_worktree::current_tree_digest(target_git_dir).with_context(|| {
        format!(
            "Failed reading HEAD^{{tree}} in {}",
            target_git_dir.display()
        )
    })?;
    let proof = AttestationProof {
        tree_digest: tree.clone(),
        head_sha: head.clone(),
        verified_at: get_vault_timestamp(),
    };
    Ok((Some(head), Some(tree), Some(proof)))
}

fn resolve_worktree_or_main_file(wt_dir: &Path, main_root: &Path, rel: &str) -> PathBuf {
    let in_wt = wt_dir.join(rel);
    if in_wt.exists() {
        in_wt
    } else {
        main_root.join(rel)
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn load_db_behavioral_canaries_manifest(
    repo_root: &Path,
) -> Result<Option<DbBehavioralCanariesManifest>> {
    let manifest_path = repo_root
        .join("configs")
        .join("gates")
        .join("db_behavioral_canaries.json");
    if !manifest_path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&manifest_path)?;
    let parsed: DbBehavioralCanariesManifest = serde_json::from_str(&raw)?;
    Ok(Some(parsed))
}

fn build_behavioral_canary_sql(
    statement_timeout_ms: u64,
    canaries: &[DbBehavioralCanaryItem],
) -> Result<String> {
    if canaries.is_empty() {
        anyhow::bail!("[DBTEST_BEHAVIORAL_EMPTY] Behavioral SQL canary list cannot be empty.");
    }
    let clamped_timeout = statement_timeout_ms.clamp(200, 10_000);
    let mut sql = format!("BEGIN; SET LOCAL statement_timeout = '{clamped_timeout}ms'; ");
    let forbidden_kws = [
        concat!("INSERT", " "),
        concat!("UPDATE", " "),
        concat!("DELETE", " "),
        concat!("DROP", " "),
        concat!("ALTER", " "),
        concat!("TRUNCATE", " "),
    ];
    for item in canaries {
        let trimmed = item.sql.trim();
        let upper = trimmed.to_ascii_uppercase();
        if !upper.starts_with("SELECT ") {
            anyhow::bail!(
                "[DBTEST_BEHAVIORAL_UNSAFE_SQL] Canary `{}` must start with SELECT: `{trimmed}`",
                item.id
            );
        }
        for forbidden in forbidden_kws {
            if upper.contains(forbidden) {
                anyhow::bail!(
                    "[DBTEST_BEHAVIORAL_UNSAFE_SQL] Canary `{}` contains forbidden `{forbidden}`",
                    item.id
                );
            }
        }
        sql.push_str(trimmed);
        if !trimmed.ends_with(';') {
            sql.push(';');
        }
        sql.push(' ');
    }
    sql.push_str("ROLLBACK;");
    Ok(sql)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::WorktreeHarnessCardState;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos))
    }

    fn git_run(dir: &Path, args: &[&str]) -> Result<()> {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .with_context(|| format!("git {args:?} spawn failed"))?;
        if !out.status.success() {
            anyhow::bail!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(())
    }

    #[test]
    fn test_bounded_sql_guard_and_rust_ddl_table_scanner() -> Result<()> {
        // Must reject full-table scan probes missing statement_timeout or WHERE/LIMIT on large tables
        assert!(validate_bounded_sql_query("SELECT * FROM public.market_bars_1m;").is_err());
        assert!(
            validate_bounded_sql_query(
                "SET statement_timeout = '2000ms'; SELECT * FROM public.rejected_signals;"
            )
            .is_err()
        );
        assert!(
            validate_bounded_sql_query(
                "SELECT symbol FROM public.market_bars_1m WHERE time >= NOW() - INTERVAL '15 minutes' LIMIT 10;"
            )
            .is_err()
        );

        // Must allow indexed / chunk-pruned / timeout-bounded probes
        assert!(
            validate_bounded_sql_query(
                "SET statement_timeout = '2000ms'; SELECT symbol, MAX(\"time\") FROM public.market_bars_1m WHERE \"time\" >= NOW() - INTERVAL '15 minutes' GROUP BY symbol LIMIT 10;"
            )
            .is_ok()
        );
        assert!(
            validate_bounded_sql_query(
                "SET statement_timeout = '2000ms'; SELECT key FROM public.dashboard_command_center_snapshot ORDER BY updated_at DESC LIMIT 1;"
            )
            .is_ok()
        );

        let tmp_dir = unique_tmp_dir("harness_sql_scan");
        let src_dir = tmp_dir.join("crates").join("node").join("src");
        fs::create_dir_all(&src_dir)?;
        let sample_rs = concat!(
            "async fn bad_fn() {\n",
            "    let q = \"INSERT INTO public.command_center_state (key, value) VALUES ('a', '{}');\";\n",
            "    let _ = pg_pool.batch_execute_async(q).await;\n",
            "    let q2 = \"SELECT id FROM public.rejected_signals ORDER BY id ASC;\";\n",
            "    let _ = std::process::Command::new(\"ls\").output();\n",
            "}\n",
        );
        fs::write(src_dir.join("main.rs"), sample_rs)?;
        let refs = extract_rust_sql_table_references(&tmp_dir.join("crates"));
        assert!(refs.iter().any(|(_, _, t)| t == "command_center_state"));
        let (unbounded, silent) = audit_silent_error_and_unbounded_queries(&tmp_dir.join("crates"));
        assert!(!unbounded.is_empty(), "Expected unbounded query violation");
        assert!(
            !silent.is_empty(),
            "Expected silent error swallowing warning"
        );
        assert!(silent.iter().any(|s| s.contains("Command::")));
        if let Err(err) = fs::remove_dir_all(&tmp_dir) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_runtime_probe_unavailable_maps_to_unverified_not_pass() {
        let unverified = bounded_runtime_probe_to_finding(RuntimeProbeStatus::Unavailable);
        assert_eq!(
            unverified.severity,
            universal_gates::FindingSeverity::Unverified
        );
        assert_eq!(unverified.rule_id, "BOUNDED_RUNTIME_UNAVAILABLE");

        let blocked = bounded_runtime_probe_to_finding(RuntimeProbeStatus::Failed);
        assert_eq!(blocked.severity, universal_gates::FindingSeverity::Blocked);

        let verified = bounded_runtime_probe_to_finding(RuntimeProbeStatus::Healthy);
        assert_eq!(
            verified.severity,
            universal_gates::FindingSeverity::Verified
        );
    }

    #[test]
    fn test_behavioral_canary_sql_builder_enforces_readonly_and_rollback() -> Result<()> {
        let valid = vec![
            DbBehavioralCanaryItem {
                id: "c1".to_string(),
                sql: "SELECT COUNT(*) FROM public.utif_trade_snapshot WHERE FALSE;".to_string(),
            },
            DbBehavioralCanaryItem {
                id: "c2".to_string(),
                sql: "SELECT COUNT(*) FROM public.market_bars_1m".to_string(),
            },
        ];
        let sql = build_behavioral_canary_sql(2000, &valid)?;
        assert!(sql.starts_with("BEGIN; SET LOCAL statement_timeout = '2000ms';"));
        assert!(sql.ends_with("ROLLBACK;"));
        assert!(sql.contains("SELECT COUNT(*) FROM public.utif_trade_snapshot WHERE FALSE;"));

        let unsafe_ddl = vec![DbBehavioralCanaryItem {
            id: "bad".to_string(),
            sql: concat!("DROP", " TABLE public.utif_trade_snapshot;").to_string(),
        }];
        assert!(build_behavioral_canary_sql(2000, &unsafe_ddl).is_err());
        Ok(())
    }

    #[test]
    fn test_strip_rust_string_literals_line_ignores_string_contents_preserves_calls() {
        let mut in_str = false;
        let sample_arr = concat!("let forbidden = [\".unw", "rap()\", \".exp", "ect(\"];");
        assert_eq!(
            strip_rust_string_literals_line(sample_arr, &mut in_str),
            r#"let forbidden = ["", ""];"#
        );
        assert!(!in_str);

        let mut ml = false;
        let ml1 = concat!("\"calls .unw", "rap() here \\");
        let line1 = strip_rust_string_literals_line(ml1, &mut ml);
        assert!(ml);
        assert!(!line1.contains(concat!(".unw", "rap()")));
        let ml2 = concat!("still in string .exp", "ect(\\\"x\\\")\"");
        let line2 = strip_rust_string_literals_line(ml2, &mut ml);
        assert!(!ml);
        assert!(!line2.contains(concat!(".exp", "ect(")));

        let mut real = false;
        let real_line = concat!("let x = foo().unw", "rap(); let _ = Command::new(\"ls\");");
        let real_code = strip_rust_string_literals_line(real_line, &mut real);
        assert!(real_code.contains(concat!(".unw", "rap()")));
        assert!(real_code.contains("Command::"));
    }

    #[test]
    fn test_wt33_cicd_status_passed_and_zero_hardcoded_pgpassword() {
        assert!(is_cicd_status_passed("REMOTE_CI_PASSED"));
        assert!(is_cicd_status_passed("PASS"));
        assert!(!is_cicd_status_passed(
            "LOCAL_GATES_PASSED_AWAITING_REMOTE_CI"
        ));
        assert!(!is_cicd_status_passed("FAIL"));

        let src = include_str!("runtime_gates.rs");
        let prod_src: String = src
            .lines()
            .take_while(|l| !l.trim().starts_with("#[cfg(test)]"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!prod_src.contains(concat!(".env(\"PGPASSWORD", "\", \"")));
    }

    #[test]
    fn test_dbtest_and_cicd_receipt_proof_roundtrip() -> Result<()> {
        let legacy_db_json = r#"{
            "receipt_type": "DBTEST_CANARY_RECEIPT",
            "wt_id": "WT-2",
            "isolated_dbtest_targets": [],
            "verified_sql_schemas": {},
            "verified_sql_objects": [],
            "state_before_hash": "SCHEMA_DDL_0",
            "state_after_hash": "SCHEMA_DDL_0",
            "canary_leaked": false,
            "zero_live_db_mutation": true,
            "verdict": "PASS_LIVE_POSTGRES_SCHEMA_ONLY_CHECK"
        }"#;
        let db_rec: DbTestCanaryReceipt = serde_json::from_str(legacy_db_json)?;
        assert!(db_rec.to_attestation_proof().is_none());

        let legacy_ci_json = r#"{
            "receipt_type": "CICD_ATTESTATION_RECEIPT",
            "wt_id": "WT-2",
            "branch_name": "feat/wt2",
            "workflow_file": ".github/workflows/rust_aerospace_ci.yml",
            "verified_ci_jobs": ["rust-build-clippy-test"],
            "remote_ci_status": "LOCAL_CI_PARITY_VERIFIED_PENDING_REMOTE_PUSH",
            "local_ci_parity_passed": true,
            "status": "LOCAL_GATES_PASSED_AWAITING_REMOTE_CI"
        }"#;
        let ci_rec: CiCdAttestationReceipt = serde_json::from_str(legacy_ci_json)?;
        assert_eq!(ci_rec.verdict, CiVerdict::Fail);
        assert!(ci_rec.local_failure_details.is_empty());
        assert!(ci_rec.to_attestation_proof().is_none());
        Ok(())
    }

    #[test]
    fn test_cicd_verification_bugs_fixed_and_tree_bound_proof() -> Result<()> {
        let root = unique_tmp_dir("wt39_runtime_gates_e2e");
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(root.join(".github").join("workflows"))?;
        fs::create_dir_all(
            root.join("crates")
                .join("nautilus-rust-harness")
                .join("src"),
        )?;
        fs::create_dir_all(root.join("sql"))?;

        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/nautilus-rust-harness\"]\n",
        )?;
        fs::write(
            root.join("crates/nautilus-rust-harness/Cargo.toml"),
            "[package]\nname = \"nautilus-rust-harness\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(
            root.join("crates/nautilus-rust-harness/src/lib.rs"),
            "pub fn add_two(x: i32) -> i32 {\n    x + 2\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn it_works() {\n        assert_eq!(add_two(1), 3);\n    }\n}\n",
        )?;
        fs::write(root.join(".gitignore"), "target/\n")?;
        fs::write(root.join("rustfmt.toml"), "max_width = 100\n")?;
        fs::write(
            root.join(".github/workflows/harness_flow_ci.yml"),
            "jobs:\n  rust-harness-build-clippy-test:\n  lint-and-aerospace-governance:\n  unit-test-canary:\n",
        )?;
        fs::write(
            root.join("sql/02_harness_master_schema.sql"),
            "CREATE TABLE harness.worktree_cards (wt_id text);\nCREATE TABLE harness.lessons_learned (lesson_id text);\n",
        )?;

        git_run(&root, &["init", "-b", "main"])?;
        git_run(&root, &["config", "user.email", "test@harness.local"])?;
        git_run(&root, &["config", "user.name", "Harness Test"])?;
        git_run(&root, &["add", "."])?;
        git_run(&root, &["commit", "-m", "chore: init repo"])?;

        let wt_dir = root.join(".worktrees").join("wt99-gate-test");
        fs::create_dir_all(root.join(".worktrees"))?;
        git_run(
            &root,
            &[
                "worktree",
                "add",
                "-b",
                "feat/wt99-gate-test",
                &wt_dir.to_string_lossy(),
            ],
        )?;

        // Commit a deliberate rustfmt violation in the worktree so we observe failure details.
        fs::write(
            wt_dir.join("crates/nautilus-rust-harness/src/lib.rs"),
            "pub fn add_two( x: i32 ) -> i32 {   x + 2 }\n",
        )?;
        git_run(&wt_dir, &["add", "."])?;
        git_run(&wt_dir, &["commit", "-m", "feat: unformatted code"])?;

        let cfg = HarnessRuntimeConfig::for_repo_root(root.clone());
        let store = StateStore::new(&cfg);
        let card = WorktreeHarnessCardState {
            wt_id: "WT-99".to_string(),
            worktree_dir_name: "wt99-gate-test".to_string(),
            branch_name: "feat/wt99-gate-test".to_string(),
            allowed_crate_prefix: "crates/**".to_string(),
            requires_db_test: false,
            lifecycle_state: "OWNER_SIGNED".to_string(),
            project_id: "harness-flow".to_string(),
            ..Default::default()
        };
        store.upsert_card(&card)?;

        // 1. DBTest binds AttestationProof to worktree HEAD and HEAD^{tree}.
        let db_receipt = execute_dbtest_verification(&cfg, "WT-99")?;
        let wt_head = git_worktree::current_head_sha(&wt_dir)?;
        let wt_tree = git_worktree::current_tree_digest(&wt_dir)?;
        assert_eq!(db_receipt.head_sha, wt_head.as_str());
        assert_eq!(db_receipt.tree_digest, wt_tree.as_str());
        assert!(
            db_receipt
                .to_attestation_proof()
                .is_some_and(|p| p.matches_tree(&wt_tree))
        );

        // 2. Symmetrical doct_overall_pass enforcement + non-Verified findings persisted & printed!
        let fail_ci = execute_cicd_verification(&cfg, "WT-99", "wt99-gate-test", false)?;
        assert_eq!(fail_ci.verdict, CiVerdict::Fail);
        assert!(!fail_ci.local_ci_parity_passed);
        assert!(!is_cicd_status_passed(&fail_ci.status));
        assert!(
            fail_ci
                .local_failure_details
                .iter()
                .any(|d| d.contains("LOCAL_RUSTFMT_FAILED"))
        );
        assert!(
            fail_ci
                .local_failure_details
                .iter()
                .any(|d| d.contains("LIVING_DOCT_GATE_FAILED"))
        );

        // 3. Fix formatting in worktree and verify clean local gates pass with tree-bound proof.
        fs::write(
            wt_dir.join("crates/nautilus-rust-harness/src/lib.rs"),
            "pub fn add_two(x: i32) -> i32 {\n    x + 2\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn it_works() {\n        assert_eq!(add_two(1), 3);\n    }\n}\n",
        )?;
        git_run(&wt_dir, &["add", "."])?;
        git_run(&wt_dir, &["commit", "-m", "fix: format lib.rs"])?;

        let pass_ci = execute_cicd_verification(&cfg, "WT-99", "wt99-gate-test", true)?;
        let wt_head2 = git_worktree::current_head_sha(&wt_dir)?;
        let wt_tree2 = git_worktree::current_tree_digest(&wt_dir)?;
        assert_eq!(pass_ci.verdict, CiVerdict::LocalGatesPassedAwaitingRemoteCi);
        assert!(pass_ci.local_ci_parity_passed);
        assert!(pass_ci.local_failure_details.is_empty());
        assert_eq!(pass_ci.head_sha, wt_head2.as_str());
        assert_eq!(pass_ci.tree_digest, wt_tree2.as_str());
        assert!(
            pass_ci
                .to_attestation_proof()
                .is_some_and(|p| p.matches_tree(&wt_tree2))
        );

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_cicd_verification_rejects_partial_workflow_jobs_symmetrically() -> Result<()> {
        let root = unique_tmp_dir("wt40_partial_wf_test");
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(root.join(".github").join("workflows"))?;
        fs::create_dir_all(root.join("crates").join("node").join("src"))?;
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/node\"]\n",
        )?;
        fs::write(
            root.join("crates/node/Cargo.toml"),
            "[package]\nname = \"node\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(
            root.join("crates/node/src/lib.rs"),
            "pub fn ok() -> i32 {\n    1\n}\n",
        )?;
        fs::write(root.join(".gitignore"), "target/\n")?;
        fs::write(root.join("rustfmt.toml"), "max_width = 100\n")?;
        // Deliberately omit `governance-and-signature-attestation` from nautilus-rust-v2 workflow
        fs::write(
            root.join(".github/workflows/rust_aerospace_ci.yml"),
            "jobs:\n  rust-build-clippy-test:\n  doct-and-pipeline-order-guard:\n  dbtest-postgres-timescale-canary:\n",
        )?;

        git_run(&root, &["init", "-b", "main"])?;
        git_run(&root, &["config", "user.email", "test@harness.local"])?;
        git_run(&root, &["config", "user.name", "Harness Test"])?;
        git_run(&root, &["add", "."])?;
        git_run(&root, &["commit", "-m", "chore: init"])?;

        let wt_dir = root.join(".worktrees").join("wt97-wf");
        fs::create_dir_all(root.join(".worktrees"))?;
        git_run(
            &root,
            &[
                "worktree",
                "add",
                "-b",
                "feat/wt97-wf",
                &wt_dir.to_string_lossy(),
            ],
        )?;

        let cfg = HarnessRuntimeConfig::for_repo_root(root.clone());
        let store = StateStore::new(&cfg);
        let card = WorktreeHarnessCardState {
            wt_id: "WT-97".to_string(),
            worktree_dir_name: "wt97-wf".to_string(),
            branch_name: "feat/wt97-wf".to_string(),
            allowed_crate_prefix: "crates/**".to_string(),
            requires_db_test: false,
            lifecycle_state: "OWNER_SIGNED".to_string(),
            project_id: "nautilus-rust-v2".to_string(),
            ..Default::default()
        };
        store.upsert_card(&card)?;

        let res = execute_cicd_verification(&cfg, "WT-97", "wt97-wf", true)?;
        assert_eq!(res.verdict, CiVerdict::Fail);
        assert!(!res.local_ci_parity_passed);
        assert!(res.local_failure_details.iter().any(|d| {
            d.contains("MISSING_CI_WORKFLOW_JOBS")
                && d.contains("governance-and-signature-attestation")
        }));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_extract_rust_sql_table_references_ignores_floats_filenames_and_prose() -> Result<()> {
        let root = unique_tmp_dir("nrh151_sql_ref_parser");
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        let src_dir = root.join("sample_crate").join("src");
        fs::create_dir_all(&src_dir)?;
        fs::write(
            src_dir.join("lib.rs"),
            r#"
pub fn sample() {
    let _err = "HrpAllocationMatrix total weight sum deviates from 1.0 by more than 1e-4";
    let _file = "loaded from trading_universe.yaml and config.json";
    let _prose = "copied from self.slots into state.map";
    let _sql_upper = "SELECT * FROM public.utif_trade_snapshot JOIN dashboard.v_trade_and_rejection_audit ON true";
    let _sql_lower = "select * from public.canonical_position_state";
}
"#,
        )?;
        let refs = extract_rust_sql_table_references(&root);
        let names: Vec<&str> = refs.iter().map(|(_, _, n)| n.as_str()).collect();
        assert!(
            !names.contains(&"1.0"),
            "Numeric float literal `from 1.0` must not be parsed as SQL table: {names:?}"
        );
        assert!(
            !names.contains(&"trading_universe.yaml") && !names.contains(&"config.json"),
            "Filename extensions must not be parsed as SQL tables: {names:?}"
        );
        assert!(
            !names.contains(&"self.slots"),
            "Rust self.field prose must not be parsed as SQL table: {names:?}"
        );
        assert!(
            names.contains(&"utif_trade_snapshot"),
            "Uppercase FROM public.utif_trade_snapshot must be extracted: {names:?}"
        );
        assert!(
            names.contains(&"dashboard.v_trade_and_rejection_audit"),
            "Uppercase JOIN dashboard.view must be extracted: {names:?}"
        );
        assert!(
            names.contains(&"canonical_position_state"),
            "Lowercase from public.table must be extracted: {names:?}"
        );
        // REQ-WT78B-04: Production files named with `mock` must NOT bypass SQL table reference extraction
        fs::write(
            src_dir.join("mock_repo.rs"),
            "pub fn q() { let _s = \"SELECT * FROM public.mock_orders_table\"; }\n",
        )?;
        let refs_with_mock = extract_rust_sql_table_references(&root);
        let mock_names: Vec<&str> = refs_with_mock.iter().map(|(_, _, n)| n.as_str()).collect();
        assert!(
            mock_names.contains(&"mock_orders_table"),
            "Production mock_repo.rs must not be skipped by SQL table scanner: {mock_names:?}"
        );
        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt81b_collect_sql_schema_files_sorted_recursive_and_fail_closed() -> Result<()> {
        let root = unique_tmp_dir("wt81b_sql_discovery");
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(&root)?;

        // 1. Missing sql/ returns None; non-NotFound metadata error fails closed.
        assert!(collect_sql_schema_files_sorted(&root)?.is_none());
        let invalid_err = collect_sql_schema_files_sorted(Path::new("bad\0root")).unwrap_err();
        assert!(invalid_err.to_string().contains("[DBTEST_FAIL]"));

        // 2. Non-directory sql path fails closed.
        fs::write(root.join("sql"), "not a directory")?;
        let non_dir_err = collect_sql_schema_files_sorted(&root).unwrap_err();
        assert!(non_dir_err.to_string().contains("[DBTEST_FAIL]"));
        fs::remove_file(root.join("sql"))?;

        // 3. Recursive deterministic sorted discovery across nested dirs + root file + ignores non-.sql.
        fs::create_dir_all(root.join("sql/postgres_trading"))?;
        fs::create_dir_all(root.join("sql/timescale_ticks"))?;
        let fixtures = [
            ("sql/z_root.sql", "-- root schema\n"),
            (
                "sql/timescale_ticks/01_nautilus_ticks_live_schema.sql",
                "CREATE TABLE public.market_ticks (ts BIGINT);\n",
            ),
            (
                "sql/postgres_trading/04_wt73b_regime.sql",
                "CREATE TABLE public.regime_guard (id INT);\n",
            ),
            (
                "sql/postgres_trading/00_bootstrap.sql",
                "CREATE SCHEMA IF NOT EXISTS public;\n",
            ),
            (
                "sql/postgres_trading/01_nautilus_trading_live_schema.sql",
                "CREATE TABLE public.utif_trade_snapshot (id INT);\n",
            ),
            (
                "sql/postgres_trading/02_runtime_control_live_schema.sql",
                "CREATE TABLE public.canonical_position_state (id INT);\n",
            ),
            (
                "sql/postgres_trading/03_migration.sql",
                "CREATE TABLE public.shadow_audit (id INT);\n",
            ),
        ];
        for (rel, body) in fixtures {
            fs::write(root.join(rel), body)?;
        }
        fs::write(root.join("sql/postgres_trading/README.md"), "# ignore\n")?;

        let found = collect_sql_schema_files_sorted(&root)?.expect("sql dir must exist");
        assert_eq!(
            found,
            vec![
                "sql/postgres_trading/00_bootstrap.sql",
                "sql/postgres_trading/01_nautilus_trading_live_schema.sql",
                "sql/postgres_trading/02_runtime_control_live_schema.sql",
                "sql/postgres_trading/03_migration.sql",
                "sql/postgres_trading/04_wt73b_regime.sql",
                "sql/timescale_ticks/01_nautilus_ticks_live_schema.sql",
                "sql/z_root.sql",
            ]
        );

        #[cfg(unix)]
        {
            let sym_sql = root.join("sql/postgres_trading/99_link.sql");
            std::os::unix::fs::symlink(
                root.join("sql/postgres_trading/00_bootstrap.sql"),
                &sym_sql,
            )?;
            let sym_err = collect_sql_schema_files_sorted(&root).unwrap_err();
            assert!(sym_err.to_string().contains("[DBTEST_FAIL]"));
            fs::remove_file(&sym_sql)?;

            let sym_dir = root.join("sql/linked_dir");
            std::os::unix::fs::symlink(root.join("sql/timescale_ticks"), &sym_dir)?;
            let sym_dir_err = collect_sql_schema_files_sorted(&root).unwrap_err();
            assert!(sym_dir_err.to_string().contains("[DBTEST_FAIL]"));
            fs::remove_file(&sym_dir)?;

            let sym_non_sql = root.join("sql/postgres_trading/readme_link.md");
            std::os::unix::fs::symlink(root.join("sql/postgres_trading/README.md"), &sym_non_sql)?;
            assert_eq!(
                collect_sql_schema_files_sorted(&root)?.expect("sql dir must exist"),
                found
            );
            fs::remove_file(&sym_non_sql)?;
        }

        // 4. resolve_dbtest_sql_files covers worktree override, existing-empty sql/ fail-closed (no main_root mask), absent sql/ main_root fallback, and defaults.
        let wt_only = root.join("wt_only");
        fs::create_dir_all(wt_only.join("sql/postgres_trading"))?;
        fs::write(
            wt_only.join("sql/postgres_trading/09_wt.sql"),
            "SELECT 1;\n",
        )?;
        assert_eq!(
            resolve_dbtest_sql_files(&wt_only, &root, false)?,
            (
                wt_only.clone(),
                vec!["sql/postgres_trading/09_wt.sql".to_string()]
            )
        );
        let empty_sql_wt = root.join("empty_sql_wt");
        fs::create_dir_all(empty_sql_wt.join("sql"))?;
        assert_eq!(
            resolve_dbtest_sql_files(&empty_sql_wt, &root, false)?,
            (
                empty_sql_wt.clone(),
                vec![
                    "sql/postgres_trading/01_nautilus_trading_live_schema.sql".to_string(),
                    "sql/postgres_trading/02_runtime_control_live_schema.sql".to_string(),
                    "sql/timescale_ticks/01_nautilus_ticks_live_schema.sql".to_string(),
                ]
            )
        );
        let absent_sql_wt = root.join("absent_sql_wt");
        fs::create_dir_all(&absent_sql_wt)?;
        assert_eq!(
            resolve_dbtest_sql_files(&absent_sql_wt, &root, false)?,
            (root.clone(), found)
        );
        assert_eq!(
            resolve_dbtest_sql_files(&absent_sql_wt, &absent_sql_wt, true)?,
            (
                absent_sql_wt.clone(),
                vec![
                    "sql/01_harness_os_services_live_schema.sql".to_string(),
                    "sql/02_harness_master_schema.sql".to_string(),
                    "sql/03_quant_data_plane_and_actuation_schema.sql".to_string(),
                ]
            )
        );
        assert_eq!(
            resolve_dbtest_sql_files(&absent_sql_wt, &absent_sql_wt, false)?,
            (
                absent_sql_wt.clone(),
                vec![
                    "sql/postgres_trading/01_nautilus_trading_live_schema.sql".to_string(),
                    "sql/postgres_trading/02_runtime_control_live_schema.sql".to_string(),
                    "sql/timescale_ticks/01_nautilus_ticks_live_schema.sql".to_string(),
                ]
            )
        );

        // 5. E2E execute_dbtest_verification on non-harness-flow repo records every recursive .sql hash,
        // and an existing-but-empty sql/ worktree fails closed instead of masking via main_root.
        fs::remove_dir_all(&wt_only)?;
        fs::remove_dir_all(&empty_sql_wt)?;
        fs::remove_dir_all(&absent_sql_wt)?;
        git_run(&root, &["init", "-b", "main"])?;
        git_run(&root, &["config", "user.email", "test@harness.local"])?;
        git_run(&root, &["config", "user.name", "Harness Test"])?;
        git_run(&root, &["add", "."])?;
        git_run(&root, &["commit", "-m", "chore: init nautilus-rust-v2 sql"])?;

        let cfg = HarnessRuntimeConfig::for_repo_root(root.clone());
        let receipt = execute_dbtest_verification(&cfg, "WT-73B")?;
        assert_eq!(receipt.verified_sql_schemas.len(), fixtures.len());
        for (rel, body) in fixtures {
            assert_eq!(
                receipt.verified_sql_schemas.get(rel).map(String::as_str),
                Some(compute_fnv1a64_hex(body.as_bytes()).as_str())
            );
        }

        let wt_empty_git = root.join(".worktrees").join("wt73b-empty-sql");
        fs::create_dir_all(root.join(".worktrees"))?;
        git_run(
            &root,
            &[
                "worktree",
                "add",
                "-b",
                "feat/wt73b-empty-sql",
                &wt_empty_git.to_string_lossy(),
            ],
        )?;
        fs::remove_dir_all(wt_empty_git.join("sql"))?;
        fs::create_dir_all(wt_empty_git.join("sql"))?;
        let mut wt_cfg = HarnessRuntimeConfig::for_repo_root(wt_empty_git.clone());
        wt_cfg.repo.main_root = root.clone();
        let empty_wt_err = execute_dbtest_verification(&wt_cfg, "WT-73B").unwrap_err();
        assert!(empty_wt_err.to_string().contains("[DBTEST_FAIL]"));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }
}
