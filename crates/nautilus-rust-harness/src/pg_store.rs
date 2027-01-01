//! @module: NAUTILUS_RUST_NODE
//! @pillar: P3_PERSISTENCE_AND_STATE_STORAGE
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Single-authority StateStore (Postgres :5442 or FileOnly), unified PgExecutor, SQL upsert builders, worktree card provisioning, and Markdown/JSON exporters
//! @q2_coupling: Upstream(lifecycle.rs, runtime_gates.rs, quality_audit.rs, learning_release.rs, main.rs) -> Downstream(config.rs, domain.rs, git_worktree.rs, semantic_gates.rs, universal_gates.rs, PostgreSQL :5442)
//! @q3_bounds: Zero shadow state JSON inside .worktrees/*; fail-closed error propagation on DB/stdin writes; composite (project_id, wt_id) isolation; JSONB proof parity; auto-provisioned worktree_binding in task_contract.json
//! @q4_test: crates/nautilus-rust-harness/src/pg_store.rs::test_pg_store_file_only_no_worktree_shadow_and_sql_proof_persistence

use crate::config::{
    HarnessRuntimeConfig, PgConnectionConfig, RepoContext, StateBackend, detect_project_id,
};
use crate::domain::{DefectRegistryEntry, WorktreeHarnessCardState};
use crate::error_sanitizer::{DEFAULT_AGENT_ERROR_MAX_CHARS, sanitize_agent_error};
use crate::git_worktree;
use crate::universal_gates;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Single unified PostgreSQL CLI executor parameterized by `PgConnectionConfig` (replaces 4 duplicate psql helpers).
#[derive(Debug, Clone)]
pub struct PgExecutor {
    /// Centralized PostgreSQL and Docker connection coordinates.
    pub cfg: PgConnectionConfig,
}

impl PgExecutor {
    /// Creates a `PgExecutor` bound to the given `PgConnectionConfig`.
    pub fn new(cfg: PgConnectionConfig) -> Self {
        Self { cfg }
    }

    /// Resolves the PostgreSQL password from `HARNESS_PGPASSWORD` or `PGPASSWORD` (`L5_FAIL_CLOSED`).
    pub fn resolve_pgpassword() -> Result<String> {
        for key in ["HARNESS_PGPASSWORD", "PGPASSWORD"] {
            if let Ok(val) = std::env::var(key)
                && !val.trim().is_empty()
            {
                return Ok(val);
            }
        }
        anyhow::bail!(
            "[MISSING_DB_CREDENTIALS] PostgreSQL password not found in HARNESS_PGPASSWORD/PGPASSWORD; run via `harness-rust.cmd --vault-run` or export PGPASSWORD."
        )
    }

    /// Executes a single SQL statement against primary Harness PostgreSQL (`docker exec` first, then local `psql`).
    pub fn exec_sql(&self, sql: &str) -> Result<String> {
        let port_str = self.cfg.port.to_string();
        let docker_res = Command::new("docker")
            .args([
                "exec",
                "-i",
                &self.cfg.docker_container,
                "psql",
                "-p",
                &port_str,
                "-U",
                &self.cfg.user,
                "-d",
                &self.cfg.database,
                "-t",
                "-A",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                sql,
            ])
            .output();
        let docker_err = match docker_res {
            Ok(out) if out.status.success() => {
                return Ok(String::from_utf8_lossy(&out.stdout).to_string());
            }
            Ok(out) => sanitize_agent_error(
                &String::from_utf8_lossy(&out.stderr),
                DEFAULT_AGENT_ERROR_MAX_CHARS,
            ),
            Err(e) => sanitize_agent_error(&e.to_string(), DEFAULT_AGENT_ERROR_MAX_CHARS),
        };

        let pg_password = Self::resolve_pgpassword().with_context(|| {
            format!(
                "PostgreSQL :{} docker exec failed ({docker_err}) and local psql password is unavailable",
                self.cfg.port
            )
        })?;
        let psql_out = Command::new("psql")
            .args([
                "-h",
                &self.cfg.host,
                "-p",
                &port_str,
                "-U",
                &self.cfg.user,
                "-d",
                &self.cfg.database,
                "-t",
                "-A",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                sql,
            ])
            .env("PGPASSWORD", &pg_password)
            .output()
            .with_context(|| format!("Failed spawning local psql for port {}", self.cfg.port))?;
        if psql_out.status.success() {
            return Ok(String::from_utf8_lossy(&psql_out.stdout).to_string());
        }
        let psql_err = sanitize_agent_error(
            &String::from_utf8_lossy(&psql_out.stderr),
            DEFAULT_AGENT_ERROR_MAX_CHARS,
        );
        anyhow::bail!(
            "PostgreSQL :{} unreachable via docker exec ({docker_err}) and psql ({psql_err})",
            self.cfg.port
        )
    }

    /// Executes a multi-statement SQL script atomically via stdin pipe against primary Harness PostgreSQL (`L5_FAIL_CLOSED`).
    pub fn exec_sql_batch(&self, sql: &str) -> Result<String> {
        if sql.trim().is_empty() {
            return Ok(String::new());
        }
        let port_str = self.cfg.port.to_string();
        let docker_err = match Command::new("docker")
            .args([
                "exec",
                "-i",
                &self.cfg.docker_container,
                "psql",
                "-p",
                &port_str,
                "-U",
                &self.cfg.user,
                "-d",
                &self.cfg.database,
                "-t",
                "-A",
                "-v",
                "ON_ERROR_STOP=1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(mut child) => {
                if let Some(mut stdin) = child.stdin.take() {
                    stdin
                        .write_all(sql.as_bytes())
                        .context("Failed writing SQL batch to docker psql stdin")?;
                }
                let out = child
                    .wait_with_output()
                    .context("Failed waiting for docker psql batch output")?;
                if out.status.success() {
                    return Ok(String::from_utf8_lossy(&out.stdout).to_string());
                }
                sanitize_agent_error(
                    &String::from_utf8_lossy(&out.stderr),
                    DEFAULT_AGENT_ERROR_MAX_CHARS,
                )
            }
            Err(e) => sanitize_agent_error(&e.to_string(), DEFAULT_AGENT_ERROR_MAX_CHARS),
        };

        let pg_password = Self::resolve_pgpassword().with_context(|| {
            format!(
                "PostgreSQL :{} docker batch failed ({docker_err}) and local psql password is unavailable",
                self.cfg.port
            )
        })?;
        let mut child = Command::new("psql")
            .args([
                "-h",
                &self.cfg.host,
                "-p",
                &port_str,
                "-U",
                &self.cfg.user,
                "-d",
                &self.cfg.database,
                "-t",
                "-A",
                "-v",
                "ON_ERROR_STOP=1",
            ])
            .env("PGPASSWORD", &pg_password)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| {
                format!(
                    "Failed spawning local psql batch for port {}",
                    self.cfg.port
                )
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(sql.as_bytes())
                .context("Failed writing SQL batch to local psql stdin")?;
        }
        let out = child
            .wait_with_output()
            .context("Failed waiting for local psql batch output")?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).to_string());
        }
        let psql_err = sanitize_agent_error(
            &String::from_utf8_lossy(&out.stderr),
            DEFAULT_AGENT_ERROR_MAX_CHARS,
        );
        anyhow::bail!(
            "PostgreSQL :{} batch failed via docker exec ({docker_err}) and psql ({psql_err})",
            self.cfg.port
        )
    }

    /// Decodes `docker exec psql` probe output fail-closed, sanitizing stderr credentials and filtering `SET` noise.
    pub(crate) fn parse_docker_probe_output(
        success: bool,
        stdout: &[u8],
        stderr: &[u8],
    ) -> Result<String, String> {
        if !success {
            return Err(sanitize_agent_error(
                &String::from_utf8_lossy(stderr),
                DEFAULT_AGENT_ERROR_MAX_CHARS,
            ));
        }
        let raw_stdout = String::from_utf8_lossy(stdout);
        let filtered: Vec<&str> = raw_stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && *l != "SET")
            .collect();
        Ok(filtered.join("\n"))
    }

    /// Executes a bounded read-only probe SQL query inside a target Docker PostgreSQL container.
    pub fn exec_docker_probe(
        &self,
        container: &str,
        port: u16,
        db: &str,
        sql: &str,
    ) -> Result<String, String> {
        let out = Command::new("docker")
            .args([
                "exec",
                container,
                "psql",
                "-U",
                &self.cfg.user,
                "-d",
                db,
                "-p",
                &port.to_string(),
                "-t",
                "-A",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                sql,
            ])
            .output()
            .map_err(|e| format!("docker exec failed: {e}"))?;
        Self::parse_docker_probe_output(out.status.success(), &out.stdout, &out.stderr)
    }

    /// Executes a read-only `BEGIN ... ROLLBACK;` behavioral canary batch against either Docker or local `psql`.
    pub fn exec_rollback_batch(
        &self,
        port: u16,
        docker_container: &str,
        user: &str,
        db_name: &str,
        batch_sql: &str,
    ) -> bool {
        let port_str = port.to_string();
        let mut last_err = String::new();
        if !docker_container.trim().is_empty()
            && (port == self.cfg.port
                || port == self.cfg.dbtest_trading_port
                || port == 5442
                || port == 5443)
        {
            match Command::new("docker")
                .args([
                    "exec",
                    "-i",
                    docker_container,
                    "psql",
                    "-p",
                    &port_str,
                    "-U",
                    user,
                    "-d",
                    db_name,
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-c",
                    batch_sql,
                ])
                .output()
            {
                Ok(out) => {
                    if out.status.success()
                        && String::from_utf8_lossy(&out.stdout).contains("ROLLBACK")
                    {
                        return true;
                    }
                    last_err = sanitize_agent_error(
                        &format!(
                            "docker exec psql failed (exit={:?}): {}",
                            out.status.code(),
                            String::from_utf8_lossy(&out.stderr).trim()
                        ),
                        DEFAULT_AGENT_ERROR_MAX_CHARS,
                    );
                }
                Err(err) => {
                    last_err = sanitize_agent_error(
                        &format!("docker exec spawn failed: {err}"),
                        DEFAULT_AGENT_ERROR_MAX_CHARS,
                    );
                }
            }
        }

        let mut cmd = Command::new("psql");
        cmd.args([
            "-h",
            &self.cfg.host,
            "-p",
            &port_str,
            "-U",
            user,
            "-d",
            db_name,
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            batch_sql,
        ]);
        match Self::resolve_pgpassword() {
            Ok(pwd) => {
                cmd.env("PGPASSWORD", pwd);
            }
            Err(err) => {
                if !last_err.is_empty() {
                    last_err.push_str("; ");
                }
                last_err.push_str(&format!("PGPASSWORD unavailable: {err}"));
            }
        }
        match cmd.output() {
            Ok(out) => {
                if out.status.success() && String::from_utf8_lossy(&out.stdout).contains("ROLLBACK")
                {
                    return true;
                }
                let stderr = sanitize_agent_error(
                    &String::from_utf8_lossy(&out.stderr),
                    DEFAULT_AGENT_ERROR_MAX_CHARS,
                );
                let safe_prior = sanitize_agent_error(&last_err, DEFAULT_AGENT_ERROR_MAX_CHARS);
                eprintln!(
                    "⚠️ [PG_ROLLBACK_BATCH_FAIL] port={port} db={db_name}: {stderr} (prior: {safe_prior})"
                );
            }
            Err(err) => {
                let safe_err =
                    sanitize_agent_error(&err.to_string(), DEFAULT_AGENT_ERROR_MAX_CHARS);
                let safe_prior = sanitize_agent_error(&last_err, DEFAULT_AGENT_ERROR_MAX_CHARS);
                eprintln!(
                    "⚠️ [PG_ROLLBACK_BATCH_FAIL] port={port} db={db_name} psql spawn failed: {safe_err} (prior: {safe_prior})"
                );
            }
        }
        false
    }
}

/// Single-authority state store backing all Harness worktree cards (`Postgres` in prod, `FileOnly` in offline/E2E mode).
#[derive(Debug, Clone)]
pub struct StateStore {
    /// Repository context providing canonical `main_root` and `project_id`.
    pub repo: RepoContext,
    /// PostgreSQL executor for `StateBackend::Postgres`.
    pub pg: PgExecutor,
    /// Active authoritative backend (`Postgres` or `FileOnly`).
    pub backend: StateBackend,
}

impl StateStore {
    /// Constructs a `StateStore` from the centralized `HarnessRuntimeConfig`.
    pub fn new(config: &HarnessRuntimeConfig) -> Self {
        Self {
            repo: config.repo.clone(),
            pg: PgExecutor::new(config.pg.clone()),
            backend: config.state_backend,
        }
    }

    /// Loads all Worktree cards from the single authoritative backend (`L5_FAIL_CLOSED`).
    /// Never reads shadow JSON files inside `.worktrees/*`.
    pub fn load_cards(&self) -> Result<Vec<WorktreeHarnessCardState>> {
        match self.backend {
            StateBackend::Postgres => self.load_cards_from_postgres(),
            StateBackend::FileOnly => self.load_cards_from_main_json(),
        }
    }

    /// Persists all Worktree cards atomically to the authoritative backend and refreshes derived `main_root` JSON.
    /// NEVER writes `worktree_harness_state.json` inside `.worktrees/*`.
    pub fn save_cards(&self, cards: &[WorktreeHarnessCardState]) -> Result<()> {
        let mut hydrated: Vec<WorktreeHarnessCardState> = cards.to_vec();
        for card in &mut hydrated {
            hydrate_worktree_card_metadata(&self.repo.repo_root, card);
            let live_tree = resolve_live_tree_for_card(&self.repo.repo_root, card);
            card.refresh_derived_booleans(live_tree.as_ref());
        }
        match self.backend {
            StateBackend::Postgres => {
                if !hydrated.is_empty() {
                    let batch_sql = build_batch_sync_worktree_cards_sql(&hydrated);
                    self.pg.exec_sql_batch(&batch_sql).context(
                        "Failed persisting worktree cards to PostgreSQL :5442 authoritative SSOT",
                    )?;
                }
                self.write_derived_main_json(&hydrated)?;
            }
            StateBackend::FileOnly => {
                self.write_derived_main_json(&hydrated)?;
            }
        }
        Ok(())
    }

    /// Upserts a single Worktree card authoritatively and updates derived `main_root` JSON.
    pub fn upsert_card(&self, card: &WorktreeHarnessCardState) -> Result<()> {
        let mut hydrated = card.clone();
        hydrate_worktree_card_metadata(&self.repo.repo_root, &mut hydrated);
        let live_tree = resolve_live_tree_for_card(&self.repo.repo_root, &hydrated);
        hydrated.refresh_derived_booleans(live_tree.as_ref());

        match self.backend {
            StateBackend::Postgres => {
                let sql = build_sync_worktree_card_sql(&hydrated);
                self.pg.exec_sql(&sql).with_context(|| {
                    format!(
                        "Failed upserting card `{}` to PostgreSQL :5442",
                        hydrated.wt_id
                    )
                })?;
                match self.load_cards_from_postgres() {
                    Ok(all_cards) => {
                        self.write_derived_main_json(&all_cards)?;
                    }
                    Err(err) => {
                        let safe_err = sanitize_agent_error(
                            &format!("{err:#}"),
                            DEFAULT_AGENT_ERROR_MAX_CHARS,
                        );
                        eprintln!(
                            "⚠️ [PG_STORE_DERIVED_EXPORT_WARN] Failed reloading cards from PostgreSQL after upserting `{}`: {safe_err}",
                            hydrated.wt_id
                        );
                    }
                }
            }
            StateBackend::FileOnly => {
                let mut cards = self.load_cards_from_main_json()?;
                if let Some(slot) = cards.iter_mut().find(|c| c.wt_id == hydrated.wt_id) {
                    *slot = hydrated;
                } else {
                    cards.push(hydrated);
                }
                self.write_derived_main_json(&cards)?;
            }
        }
        Ok(())
    }

    /// Synchronizes `task_execution_ledger`, `session_handovers`, and `defect_registry` to DB `:5442` (`L5_FAIL_CLOSED`).
    pub fn sync_closed_worktree_ledgers(
        &self,
        card: &WorktreeHarnessCardState,
        verified_tier3_files: usize,
        c_h_score: f64,
        defects: &[DefectRegistryEntry],
    ) -> Result<()> {
        if self.backend == StateBackend::FileOnly {
            return Ok(());
        }
        let mut statements = Vec::new();
        statements.push(build_sync_task_execution_ledger_sql(card));
        let handover_note = if card.topic.trim().is_empty() {
            format!("Milestone {} sealed cleanly.", card.wt_id)
        } else {
            format!("Milestone {} ({}) sealed cleanly.", card.wt_id, card.topic)
        };
        statements.push(build_sync_session_handover_sql(
            card,
            verified_tier3_files,
            c_h_score,
            &handover_note,
        ));
        let project_id = if card.project_id.trim().is_empty() {
            self.repo.project_id.as_str()
        } else {
            card.project_id.as_str()
        };
        for defect in defects {
            if defect.wt_id == card.wt_id {
                statements.push(build_sync_defect_registry_sql(project_id, defect));
            }
        }
        let mut batch = String::from("BEGIN;\n");
        for stmt in statements {
            batch.push_str(&stmt);
            batch.push('\n');
        }
        batch.push_str("COMMIT;\n");
        self.pg
            .exec_sql_batch(&batch)
            .with_context(|| format!("Failed syncing closed ledgers for `{}` to DB", card.wt_id))?;
        Ok(())
    }

    /// Exports `docs/traces/TRACE_REGISTRY.md` strictly to `main_root` from the active authoritative backend.
    pub fn export_trace_registry_to_markdown(&self) -> Result<PathBuf> {
        let mut cards = self.load_cards()?;
        for card in &mut cards {
            hydrate_worktree_card_metadata(&self.repo.main_root, card);
        }
        if cards.is_empty() {
            anyhow::bail!(
                "No worktree cards available for `{}` to generate TRACE_REGISTRY.md",
                self.repo.project_id
            );
        }
        let md = build_trace_registry_markdown(&self.repo.main_root, &cards);
        let target_path = self.repo.main_trace_registry_path();
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target_path, md)?;
        Ok(target_path)
    }

    /// Exports authoritative cards into `main_root/docs/reports/worktree_harness_state.json`.
    pub fn export_state_to_json(&self) -> Result<PathBuf> {
        let cards = self.load_cards()?;
        let target_path = self.write_derived_main_json(&cards)?;
        println!(
            "📋 [EXPORT STATE SUCCESS] Written to {}",
            target_path.display()
        );
        Ok(target_path)
    }

    fn load_cards_from_postgres(&self) -> Result<Vec<WorktreeHarnessCardState>> {
        let esc_proj = self.repo.project_id.replace('\'', "''");
        let sql = format!(
            "SELECT COALESCE(json_agg(json_build_object(\
                'wt_id', wt_id, \
                'worktree_dir_name', worktree_dir_name, \
                'branch_name', branch_name, \
                'allowed_crate_prefix', allowed_crate_prefix, \
                'requires_db_test', requires_db_test, \
                'lifecycle_state', lifecycle_state, \
                'dbtest_verified', dbtest_verified, \
                'cicd_verified', cicd_verified, \
                'defects_logged', defects_logged, \
                'owner_signature_hash', COALESCE(owner_signature_hash, ''), \
                'merged_main_sha', COALESCE(merged_main_sha, ''), \
                'project_id', COALESCE(project_id, ''), \
                'epoch', COALESCE(epoch, ''), \
                'topic', COALESCE(topic, ''), \
                'spec_path', COALESCE(spec_path, ''), \
                'plan_path', COALESCE(plan_path, ''), \
                'trace_path', COALESCE(trace_path, ''), \
                'rubric_score', rubric_score, \
                'decisions_count', decisions_count, \
                'dbtest_proof', CASE WHEN jsonb_typeof(dbtest_canary_card->'dbtest_proof') = 'object' THEN dbtest_canary_card->'dbtest_proof' ELSE NULL END, \
                'ci_proof', CASE WHEN jsonb_typeof(ci_attestation_card->'ci_proof') = 'object' THEN ci_attestation_card->'ci_proof' ELSE NULL END, \
                'ci_verdict', CASE WHEN jsonb_typeof(ci_attestation_card->'ci_verdict') = 'string' THEN ci_attestation_card->'ci_verdict' ELSE NULL END, \
                'pre_sign_tree_hash', CASE WHEN jsonb_typeof(settled_state_card->'pre_sign_tree_hash') = 'string' THEN settled_state_card->'pre_sign_tree_hash' ELSE NULL END, \
                'preflight_spec_hash', CASE WHEN jsonb_typeof(settled_state_card->'preflight_spec_hash') = 'string' THEN settled_state_card->'preflight_spec_hash' ELSE NULL END, \
                'owner_signed_tree_hash', CASE WHEN jsonb_typeof(settled_state_card->'owner_signed_tree_hash') = 'string' THEN settled_state_card->'owner_signed_tree_hash' ELSE NULL END, \
                'sealed_head_sha', CASE WHEN jsonb_typeof(settled_state_card->'sealed_head_sha') = 'string' THEN settled_state_card->'sealed_head_sha' ELSE NULL END, \
                'config_pin_hash', CASE WHEN jsonb_typeof(settled_state_card->'config_pin_hash') = 'string' THEN settled_state_card->'config_pin_hash' ELSE NULL END, \
                'monotonic_budget', CASE WHEN jsonb_typeof(settled_state_card->'monotonic_budget') = 'number' THEN settled_state_card->'monotonic_budget' ELSE NULL END\
            ) ORDER BY NULLIF(regexp_replace(wt_id, '[^0-9]', '', 'g'), '')::int NULLS LAST, wt_id), '[]'::json)::text \
            FROM harness.worktree_cards WHERE project_id = '{esc_proj}';"
        );
        let raw = self.pg.exec_sql(&sql).with_context(|| {
            format!(
                "Failed loading authoritative worktree cards from PostgreSQL :{} for `{}`",
                self.pg.cfg.port, self.repo.project_id
            )
        })?;
        let trimmed = raw.trim();
        let cards: Vec<WorktreeHarnessCardState> = if trimmed.is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(trimmed).with_context(|| {
                format!(
                    "Failed parsing PostgreSQL worktree_cards JSON payload for `{}`",
                    self.repo.project_id
                )
            })?
        };
        if cards.is_empty() && self.repo.project_id == "nautilus-rust-v2" {
            return Ok(default_worktree_cards());
        }
        Ok(cards)
    }

    fn load_cards_from_main_json(&self) -> Result<Vec<WorktreeHarnessCardState>> {
        let state_path = self.repo.main_state_json_path();
        if state_path.exists() {
            let raw = fs::read_to_string(&state_path).with_context(|| {
                format!(
                    "Failed reading FileOnly state store: {}",
                    state_path.display()
                )
            })?;
            let parsed: Vec<WorktreeHarnessCardState> =
                serde_json::from_str(&raw).with_context(|| {
                    format!(
                        "Corrupt JSON in FileOnly state store: {}",
                        state_path.display()
                    )
                })?;
            return Ok(parsed);
        }
        let defaults = if self.repo.project_id == "nautilus-rust-v2" {
            default_worktree_cards()
        } else {
            Vec::new()
        };
        self.write_derived_main_json(&defaults)?;
        Ok(defaults)
    }

    fn write_derived_main_json(&self, cards: &[WorktreeHarnessCardState]) -> Result<PathBuf> {
        let target_path = self.repo.main_state_json_path();
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json_str = serde_json::to_string_pretty(cards)?;
        fs::write(&target_path, json_str)
            .with_context(|| format!("Failed writing state JSON to {}", target_path.display()))?;
        Ok(target_path)
    }
}

fn resolve_live_tree_for_card(
    repo_root: &Path,
    card: &WorktreeHarnessCardState,
) -> Option<crate::domain::TreeDigest> {
    if card.lifecycle_state == crate::domain::LifecycleState::ClosedWithEvidence.as_str()
        || card.worktree_dir_name.trim().is_empty()
    {
        return None;
    }
    let main_root = git_worktree::resolve_main_root(repo_root);
    let wt_candidate = main_root
        .join(".worktrees")
        .join(card.worktree_dir_name.trim());
    if !wt_candidate.is_dir() {
        return None;
    }
    let wt_dir = git_worktree::resolve_worktree_git_dir(repo_root, &card.worktree_dir_name);
    git_worktree::current_tree_digest(&wt_dir).ok()
}

// ============================================================================
// SQL Upsert & Export Builders (Composite `(project_id, wt_id)` + JSONB Proofs)
// ============================================================================

/// Builds an idempotent SQL upsert for `harness.worktree_cards` scoped by `(project_id, wt_id)`,
/// persisting WT-39 cryptographic proofs into existing JSONB columns with zero DDL changes.
pub fn build_sync_worktree_card_sql(card: &WorktreeHarnessCardState) -> String {
    let esc = |s: &str| s.replace('\'', "''");
    let project_id = if card.project_id.trim().is_empty() {
        "nautilus-rust-v2"
    } else {
        card.project_id.trim()
    };
    let epoch = if card.epoch.trim().is_empty() {
        derive_epoch_for_wt_id(&card.wt_id)
    } else {
        card.epoch.trim().to_string()
    };
    let rubric = card.rubric_score.min(100);
    let topic: String = card.topic.trim().chars().take(128).collect();

    let mut settled_patch = serde_json::Map::new();
    if let Some(ref pre_tree) = card.pre_sign_tree_hash {
        settled_patch.insert(
            "pre_sign_tree_hash".to_string(),
            serde_json::Value::String(pre_tree.as_str().to_string()),
        );
    }
    if let Some(ref preflight_hash) = card.preflight_spec_hash {
        settled_patch.insert(
            "preflight_spec_hash".to_string(),
            serde_json::Value::String(preflight_hash.clone()),
        );
    }
    if let Some(ref tree) = card.owner_signed_tree_hash {
        settled_patch.insert(
            "owner_signed_tree_hash".to_string(),
            serde_json::Value::String(tree.as_str().to_string()),
        );
    }
    if let Some(ref sealed) = card.sealed_head_sha {
        settled_patch.insert(
            "sealed_head_sha".to_string(),
            serde_json::Value::String(sealed.as_str().to_string()),
        );
    }
    if let Some(ref pin) = card.config_pin_hash {
        settled_patch.insert(
            "config_pin_hash".to_string(),
            serde_json::Value::String(pin.clone()),
        );
    }
    if let Some(budget) = card.monotonic_budget {
        settled_patch.insert(
            "monotonic_budget".to_string(),
            serde_json::Value::Number(serde_json::Number::from(budget)),
        );
    }
    let settled_json = serde_json::Value::Object(settled_patch).to_string();

    let mut dbtest_patch = serde_json::Map::new();
    if let Some(ref proof) = card.dbtest_proof
        && let Ok(val) = serde_json::to_value(proof)
    {
        dbtest_patch.insert("dbtest_proof".to_string(), val);
    }
    let dbtest_json = serde_json::Value::Object(dbtest_patch).to_string();

    let mut ci_patch = serde_json::Map::new();
    if let Some(ref proof) = card.ci_proof
        && let Ok(val) = serde_json::to_value(proof)
    {
        ci_patch.insert("ci_proof".to_string(), val);
    }
    if let Some(verdict) = card.ci_verdict
        && let Ok(val) = serde_json::to_value(verdict)
    {
        ci_patch.insert("ci_verdict".to_string(), val);
    }
    let ci_json = serde_json::Value::Object(ci_patch).to_string();

    format!(
        "INSERT INTO harness.worktree_cards (wt_id, project_id, worktree_dir_name, branch_name, allowed_crate_prefix, requires_db_test, lifecycle_state, dbtest_verified, cicd_verified, defects_logged, owner_signature_hash, merged_main_sha, settled_state_card, dbtest_canary_card, ci_attestation_card, epoch, topic, spec_path, plan_path, trace_path, rubric_score, decisions_count, updated_at) VALUES ('{}', '{}', '{}', '{}', '{}', {}, '{}', {}, {}, {}, '{}', '{}', '{}'::jsonb, '{}'::jsonb, '{}'::jsonb, '{}', '{}', '{}', '{}', '{}', {}, {}, NOW()) ON CONFLICT (project_id, wt_id) DO UPDATE SET worktree_dir_name = EXCLUDED.worktree_dir_name, branch_name = EXCLUDED.branch_name, allowed_crate_prefix = EXCLUDED.allowed_crate_prefix, requires_db_test = EXCLUDED.requires_db_test, lifecycle_state = EXCLUDED.lifecycle_state, dbtest_verified = EXCLUDED.dbtest_verified, cicd_verified = EXCLUDED.cicd_verified, defects_logged = EXCLUDED.defects_logged, owner_signature_hash = EXCLUDED.owner_signature_hash, merged_main_sha = CASE WHEN EXCLUDED.merged_main_sha <> '' THEN EXCLUDED.merged_main_sha ELSE harness.worktree_cards.merged_main_sha END, settled_state_card = (COALESCE(harness.worktree_cards.settled_state_card, '{{}}'::jsonb) - 'pre_sign_tree_hash' - 'preflight_spec_hash' - 'owner_signed_tree_hash' - 'sealed_head_sha') || EXCLUDED.settled_state_card, dbtest_canary_card = (COALESCE(harness.worktree_cards.dbtest_canary_card, '{{}}'::jsonb) - 'dbtest_proof') || EXCLUDED.dbtest_canary_card, ci_attestation_card = (COALESCE(harness.worktree_cards.ci_attestation_card, '{{}}'::jsonb) - 'ci_proof' - 'ci_verdict') || EXCLUDED.ci_attestation_card, epoch = EXCLUDED.epoch, topic = CASE WHEN EXCLUDED.topic <> '' THEN EXCLUDED.topic ELSE harness.worktree_cards.topic END, spec_path = CASE WHEN EXCLUDED.spec_path <> '' THEN EXCLUDED.spec_path ELSE harness.worktree_cards.spec_path END, plan_path = CASE WHEN EXCLUDED.plan_path <> '' THEN EXCLUDED.plan_path ELSE harness.worktree_cards.plan_path END, trace_path = CASE WHEN EXCLUDED.trace_path <> '' THEN EXCLUDED.trace_path ELSE harness.worktree_cards.trace_path END, rubric_score = EXCLUDED.rubric_score, decisions_count = GREATEST(harness.worktree_cards.decisions_count, EXCLUDED.decisions_count), updated_at = NOW();",
        esc(&card.wt_id),
        esc(project_id),
        esc(&card.worktree_dir_name),
        esc(&card.branch_name),
        esc(&card.allowed_crate_prefix),
        card.requires_db_test,
        esc(&card.lifecycle_state),
        card.dbtest_verified,
        card.cicd_verified,
        card.defects_logged,
        esc(&card.owner_signature_hash),
        esc(&card.merged_main_sha),
        esc(&settled_json),
        esc(&dbtest_json),
        esc(&ci_json),
        esc(&epoch),
        esc(&topic),
        esc(&card.spec_path),
        esc(&card.plan_path),
        esc(&card.trace_path),
        rubric,
        card.decisions_count,
    )
}

/// Builds a single transactional SQL batch upserting all Worktree Harness Cards into `harness.worktree_cards`.
pub fn build_batch_sync_worktree_cards_sql(cards: &[WorktreeHarnessCardState]) -> String {
    if cards.is_empty() {
        return String::new();
    }
    let mut batch = String::from("BEGIN;\n");
    for card in cards {
        batch.push_str(&build_sync_worktree_card_sql(card));
        batch.push('\n');
    }
    batch.push_str("COMMIT;\n");
    batch
}

/// Builds an idempotent SQL upsert into `harness.task_execution_ledger` for a sealed Worktree.
pub fn build_sync_task_execution_ledger_sql(card: &WorktreeHarnessCardState) -> String {
    let esc = |s: &str| s.replace('\'', "''");
    let project_id = if card.project_id.trim().is_empty() {
        "nautilus-rust-v2"
    } else {
        card.project_id.trim()
    };
    let (wt_num, _, _) = normalize_wt_id_parts(&card.wt_id);
    let task_id = if project_id == "nautilus-rust-v2" {
        format!("Milestone_WT_{wt_num}")
    } else {
        format!("Milestone_HF_WT_{wt_num}")
    };
    let task_title = if card.topic.trim().is_empty() {
        format!("Milestone {}", card.wt_id)
    } else {
        format!("{} ({})", card.wt_id, card.topic.trim())
    };
    let title_safe: String = task_title.chars().take(255).collect();
    let objective = if card.spec_path.trim().is_empty() {
        card.allowed_crate_prefix.clone()
    } else {
        format!("SSOT Spec: {}", card.spec_path.trim())
    };
    let sha_safe: String = card.merged_main_sha.chars().take(40).collect();
    let risk_lane = if card.requires_db_test {
        "high_risk"
    } else {
        "standard"
    };
    let ledger_state = if card.lifecycle_state == "CLOSED_WITH_EVIDENCE" {
        "COMPLETED"
    } else {
        card.lifecycle_state.as_str()
    };
    let files_count = card
        .allowed_crate_prefix
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .count();
    format!(
        "INSERT INTO harness.task_execution_ledger (task_id, project_id, wt_id, task_title, risk_lane, objective, lifecycle_state, commit_sha, files_changed_count, test_suite_passed, owner_sign_hash, updated_at) VALUES ('{}', '{}', '{}', '{}', '{}', '{}', '{}', '{}', {}, {}, '{}', NOW()) ON CONFLICT (task_id) DO UPDATE SET project_id = EXCLUDED.project_id, wt_id = EXCLUDED.wt_id, task_title = EXCLUDED.task_title, objective = EXCLUDED.objective, lifecycle_state = EXCLUDED.lifecycle_state, commit_sha = CASE WHEN EXCLUDED.commit_sha <> '' THEN EXCLUDED.commit_sha ELSE harness.task_execution_ledger.commit_sha END, files_changed_count = GREATEST(harness.task_execution_ledger.files_changed_count, EXCLUDED.files_changed_count), test_suite_passed = (harness.task_execution_ledger.test_suite_passed OR EXCLUDED.test_suite_passed), owner_sign_hash = CASE WHEN EXCLUDED.owner_sign_hash <> '' THEN EXCLUDED.owner_sign_hash ELSE harness.task_execution_ledger.owner_sign_hash END, updated_at = NOW();",
        esc(&task_id),
        esc(project_id),
        esc(&card.wt_id),
        esc(&title_safe),
        esc(risk_lane),
        esc(&objective),
        esc(ledger_state),
        esc(&sha_safe),
        files_count,
        card.cicd_verified,
        esc(&card.owner_signature_hash),
    )
}

/// Builds an idempotent SQL insert for `harness.session_handovers` scoped by `(project_id, wt_id)`.
pub fn build_sync_session_handover_sql(
    card: &WorktreeHarnessCardState,
    verified_tier3_files: usize,
    c_h_score: f64,
    directives_summary: &str,
) -> String {
    let esc = |s: &str| s.replace('\'', "''");
    let project_id = if card.project_id.trim().is_empty() {
        "nautilus-rust-v2"
    } else {
        card.project_id.trim()
    };
    let (wt_num, _, _) = normalize_wt_id_parts(&card.wt_id);
    let task_id = if project_id == "nautilus-rust-v2" {
        format!("Milestone_WT_{wt_num}")
    } else {
        format!("Milestone_HF_WT_{wt_num}")
    };
    let ch = if c_h_score.is_finite() {
        c_h_score.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let summary_text = if directives_summary.trim().is_empty() {
        "Sealed with evidence via NRH single SSOT flow.".to_string()
    } else {
        directives_summary.trim().to_string()
    };
    let trace_safe: String = card.trace_path.chars().take(255).collect();
    format!(
        "INSERT INTO harness.session_handovers (project_id, wt_id, task_id, defects_count, verified_tier3_files, c_h_score, directives_summary, trace_path) SELECT '{}', '{}', '{}', {}, {}, {:.4}, '{}', '{}' WHERE NOT EXISTS (SELECT 1 FROM harness.session_handovers WHERE project_id = '{}' AND wt_id = '{}');",
        esc(project_id),
        esc(&card.wt_id),
        esc(&task_id),
        card.defects_logged,
        verified_tier3_files,
        ch,
        esc(&summary_text),
        esc(&trace_safe),
        esc(project_id),
        esc(&card.wt_id),
    )
}

/// Builds idempotent SQL upsert into `harness.defect_registry`.
pub fn build_sync_defect_registry_sql(project_id: &str, defect: &DefectRegistryEntry) -> String {
    let esc = |s: &str| s.replace('\'', "''");
    let summary = format!(
        "Symptom: {} | Cause: {} | Fix: {}",
        defect.symptom, defect.root_cause, defect.fix_applied
    );
    let lower = summary.to_ascii_lowercase();
    let f_class = if lower.contains("clippy") || lower.contains("redundant") {
        "CLIPPY_LINT"
    } else if lower.contains("borrow") || lower.contains("type") {
        "TYPE_MISMATCH"
    } else if lower.contains("sql") || lower.contains("db") || lower.contains("schema") {
        "DB_SCHEMA"
    } else if lower.contains("ast") || lower.contains("taxonomy") {
        "AST_TAXONOMY"
    } else {
        "QUALITY_AUDIT"
    };
    let res_status = if defect.fix_applied == "PENDING_FIX" {
        "UNRESOLVED"
    } else {
        "REPAIRED"
    };
    let (detected_stage, root_cause_bucket) =
        crate::telemetry_soak_gate::classify_defect_stage_and_bucket(defect);
    let sig_safe: String = defect.failure_signature_hash.chars().take(64).collect();
    let attempts = defect.attempt_count.max(1);
    format!(
        "UPDATE harness.defect_registry SET attempt_count = GREATEST(attempt_count, {attempts}), failure_class = '{f_class}', last_error_summary = '{sum}', resolution_status = '{res_status}', detected_stage = CASE WHEN harness.defect_registry.detected_stage IN ('POST_SEAL_ESCAPE', 'LIVE_RUNTIME') THEN harness.defect_registry.detected_stage ELSE '{detected_stage}' END, root_cause_bucket = '{root_cause_bucket}', updated_at = NOW() WHERE project_id = '{proj}' AND wt_id = '{wt}' AND failure_signature_hash = '{sig}'; \
         INSERT INTO harness.defect_registry (project_id, wt_id, failure_signature_hash, attempt_count, failure_class, last_error_summary, resolution_status, detected_stage, root_cause_bucket) SELECT wc.project_id, wc.wt_id, '{sig}', {attempts}, '{f_class}', '{sum}', '{res_status}', '{detected_stage}', '{root_cause_bucket}' FROM harness.worktree_cards wc WHERE wc.project_id = '{proj}' AND wc.wt_id = '{wt}' AND NOT EXISTS (SELECT 1 FROM harness.defect_registry dr WHERE dr.project_id = wc.project_id AND dr.wt_id = wc.wt_id AND dr.failure_signature_hash = '{sig}');",
        sig = esc(&sig_safe),
        sum = esc(&summary),
        proj = esc(project_id),
        wt = esc(&defect.wt_id),
    )
}

/// Formats `docs/traces/TRACE_REGISTRY.md` deterministically from authoritative `WorktreeHarnessCardState` records.
pub fn build_trace_registry_markdown(
    repo_root: &Path,
    cards: &[WorktreeHarnessCardState],
) -> String {
    let mut md = String::from(
        "# TRACE_REGISTRY.md — SỔ BỘ QUẢN LÝ DẤU VẾT & CHỨNG CỨ WORKTREES\n\n\
         > [!NOTE] CƠ SỞ DỮ LIỆU ĐỘC LẬP & DUY NHẤT (SSOT)\n\
         > Toàn bộ thông tin trong bảng này được đồng bộ và trích xuất trực tiếp từ view `harness.trace_registry`\n\
         > tại cơ sở dữ liệu PostgreSQL `:5442` (`nautilus_trading_v2_clean`). Không chỉnh sửa file này thủ công.\n\n\
         | WT ID | Kỷ Nguyên (Epoch) | Chủ Đề / Topic | Đặc Tả (Spec) | Kế Hoạch (Plan) | Nhật Ký Dấu Vết (Trace) | Trạng Thái (State) | Commit SHA | Chữ Ký Xác Thực (Owner Sig) |\n\
         | :---: | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: |\n",
    );
    let main_root = git_worktree::resolve_main_root(repo_root);
    let link_or_dash = |label: &str, rel: &str| -> String {
        let trimmed = rel.trim();
        if trimmed.is_empty() || !main_root.join(trimmed).is_file() {
            "-".to_string()
        } else {
            format!("[`{label}`]({trimmed})")
        }
    };
    for card in cards {
        let epoch_val = if card.epoch.trim().is_empty() {
            derive_epoch_for_wt_id(&card.wt_id)
        } else {
            card.epoch.trim().to_string()
        };
        let topic_val = if card.topic.trim().is_empty() {
            "-".to_string()
        } else {
            card.topic.trim().to_string()
        };
        let spec_cell = link_or_dash("SPEC", &card.spec_path);
        let plan_cell = link_or_dash("PLAN", &card.plan_path);
        let trace_cell = link_or_dash("TRACE", &card.trace_path);
        let sha_cell = if card.merged_main_sha.trim().is_empty() {
            "-".to_string()
        } else {
            let trimmed = card.merged_main_sha.trim();
            if trimmed == "SEALED_AND_READY_FOR_FF_MERGE" || trimmed == "main_head" {
                trimmed.to_string()
            } else {
                trimmed.chars().take(7).collect()
            }
        };
        let sig_cell = if card.owner_signature_hash.trim().is_empty() {
            "-".to_string()
        } else {
            let prefix: String = card.owner_signature_hash.trim().chars().take(12).collect();
            format!("{prefix}...")
        };
        md.push_str(&format!(
            "| **`{}`** | `{}` | {} | {} | {} | {} | `{}` | `{}` | `{}` |\n",
            card.wt_id,
            epoch_val,
            topic_val,
            spec_cell,
            plan_cell,
            trace_cell,
            card.lifecycle_state,
            sha_cell,
            sig_cell,
        ));
    }
    md
}

// ============================================================================
// Card Metadata Hydration, Contract Provisioning & Defect Registry Helpers
// ============================================================================

const DEFAULT_PROJECT_PROTECTED_SYNC_BIN: &str =
    "crates/nautilus-rust-node/src/bin/arch_doc_sync.rs";

/// Resolves fail-closed `forbidden_paths` for a generated `task_contract.json` (`REQ-WT71-02`).
///
/// - For `harness-flow`, `bin/releases/**` is ALWAYS forbidden (never exempt via SPEC).
/// - For project repos, `crates/nautilus-rust-node/src/bin/arch_doc_sync.rs` is protected by
///   default and exempted ONLY when explicitly named as an exact normalized path in `spec_targets`
///   (wildcard globs such as `crates/**` never bypass protection).
pub fn resolve_contract_forbidden_paths(
    is_hf_project: bool,
    spec_targets: &[String],
) -> Vec<String> {
    if is_hf_project {
        return vec!["bin/releases/**".to_string()];
    }
    let explicitly_targeted = spec_targets.iter().any(|raw| {
        let mut norm = raw.trim().replace('\\', "/");
        while let Some(stripped) = norm.strip_prefix("./") {
            norm = stripped.to_string();
        }
        norm == DEFAULT_PROJECT_PROTECTED_SYNC_BIN
    });
    if explicitly_targeted {
        Vec::new()
    } else {
        vec![DEFAULT_PROJECT_PROTECTED_SYNC_BIN.to_string()]
    }
}

/// Normalizes a Worktree ID into `(numeric_part, WT-<num>, WT<num>)`.
pub fn normalize_wt_id_parts(wt_id: &str) -> (String, String, String) {
    let wt_num = wt_id
        .trim()
        .trim_start_matches("WT-")
        .trim_start_matches("wt-")
        .trim_start_matches("WT")
        .trim_start_matches("wt")
        .to_string();
    let wt_upper = format!("WT-{wt_num}");
    let wt_slug = format!("WT{wt_num}");
    (wt_num, wt_upper, wt_slug)
}

/// Derives the canonical 20-worktree Epoch bucket (`epoch_01_wt01_wt20`, `epoch_02_wt21_wt40`, ...).
pub fn derive_epoch_for_wt_id(wt_id: &str) -> String {
    let digits: String = wt_id.chars().filter(|c| c.is_ascii_digit()).collect();
    let num = digits.parse::<usize>().unwrap_or(0);
    if num <= 20 {
        return "epoch_01_wt01_wt20".to_string();
    }
    let block = (num - 1) / 20;
    let start = block * 20 + 1;
    let end = (block + 1) * 20;
    format!("epoch_{:02}_wt{:02}_wt{:02}", block + 1, start, end)
}

/// Extracts uppercase `<TOPIC>` from symmetric `SPEC_WT<X>_<TOPIC>.md` filenames.
pub fn derive_topic_from_spec_path(wt_id: &str, spec_path: &Path) -> String {
    let (wt_num, _, _) = normalize_wt_id_parts(wt_id);
    let Some(stem) = spec_path.file_stem().and_then(|s| s.to_str()) else {
        return String::new();
    };
    let upper = stem.to_ascii_uppercase();
    let p_nodash = format!("SPEC_WT{wt_num}_");
    let p_dash = format!("SPEC_WT-{wt_num}_");
    let raw = if upper.starts_with(&p_nodash) {
        &stem[p_nodash.len()..]
    } else if upper.starts_with(&p_dash) {
        &stem[p_dash.len()..]
    } else {
        stem
    };
    raw.trim().chars().take(128).collect()
}

/// Counts bullet items recorded inside `## [DECISIONS]` of `TRACE_WT<X>.md`.
pub fn count_trace_decisions(trace_path: &Path) -> usize {
    let Ok(text) = fs::read_to_string(trace_path) else {
        return 0;
    };
    let mut in_decisions = false;
    let mut count = 0usize;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("## [DECISIONS]") {
            in_decisions = true;
            continue;
        }
        if in_decisions && t.starts_with("## [") {
            break;
        }
        if in_decisions && (t.starts_with("- ") || t.starts_with("* ")) {
            count += 1;
        }
    }
    count
}

fn repo_rel_forward_for_roots(repo_root: &Path, main_root: &Path, full_path: &Path) -> String {
    full_path
        .strip_prefix(repo_root)
        .or_else(|_| full_path.strip_prefix(main_root))
        .unwrap_or(full_path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Locates symmetric `SPEC_WT<X>_*.md` and `PLAN_WT<X>_*.md` with worktree-first SSOT precedence.
pub fn find_spec_and_plan_paths(
    repo_root: &Path,
    wt_id: &str,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let (_, wt_upper, wt_slug) = normalize_wt_id_parts(wt_id);
    let main_root = git_worktree::resolve_main_root(repo_root);
    let mut search_roots: Vec<&Path> = vec![repo_root];
    if main_root.as_path() != repo_root {
        search_roots.push(main_root.as_path());
    }
    let find_matching = |subdir: &str, prefix_kind: &str| -> Option<PathBuf> {
        let p1 = format!("{prefix_kind}_{wt_slug}_").to_ascii_uppercase();
        let p2 = format!("{prefix_kind}_{wt_slug}.").to_ascii_uppercase();
        let p3 = format!("{prefix_kind}_{wt_upper}_").to_ascii_uppercase();
        let p4 = format!("{prefix_kind}_{wt_upper}.").to_ascii_uppercase();
        for root in &search_roots {
            let dir = root.join("docs").join(subdir);
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            let mut matches: Vec<PathBuf> = entries
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    if !p.is_file() {
                        return None;
                    }
                    let name = p.file_name()?.to_string_lossy().to_ascii_uppercase();
                    if name.ends_with(".MD")
                        && (name.starts_with(&p1)
                            || name.starts_with(&p2)
                            || name.starts_with(&p3)
                            || name.starts_with(&p4))
                    {
                        Some(p)
                    } else {
                        None
                    }
                })
                .collect();
            matches.sort();
            if let Some(found) = matches.into_iter().next() {
                return Some(found);
            }
        }
        None
    };
    (
        find_matching("specs", "SPEC"),
        find_matching("plans", "PLAN"),
    )
}

/// Populates `project_id`, `epoch`, `topic`, `spec_path`, `plan_path`, `trace_path`, `rubric_score`,
/// and `decisions_count` on `card` directly from repository SSOT files on disk.
pub fn hydrate_worktree_card_metadata(repo_root: &Path, card: &mut WorktreeHarnessCardState) {
    let main_root = git_worktree::resolve_main_root(repo_root);
    let detected_proj = detect_project_id(&main_root);
    if card.project_id.trim().is_empty() {
        card.project_id = detected_proj.to_string();
    }

    let expected_epoch = derive_epoch_for_wt_id(&card.wt_id);
    if card.epoch.trim().is_empty()
        || (card.epoch == "epoch_01_wt01_wt20" && expected_epoch != "epoch_01_wt01_wt20")
        || card.epoch.chars().all(|c| c.is_ascii_digit())
    {
        card.epoch = expected_epoch;
    }

    let (spec_opt, plan_opt) = find_spec_and_plan_paths(repo_root, &card.wt_id);
    if let Some(sp) = spec_opt {
        let rel = repo_rel_forward_for_roots(repo_root, &main_root, &sp);
        if !rel.is_empty() {
            card.spec_path = rel;
        }
        let parsed_topic = derive_topic_from_spec_path(&card.wt_id, &sp);
        if !parsed_topic.is_empty() {
            card.topic = parsed_topic;
        }
    }
    if let Some(pp) = plan_opt {
        let rel = repo_rel_forward_for_roots(repo_root, &main_root, &pp);
        if !rel.is_empty() {
            card.plan_path = rel;
        }
    }

    let (_, _, wt_slug) = normalize_wt_id_parts(&card.wt_id);
    let trace_rel = format!("docs/traces/TRACE_{wt_slug}.md");
    let wt_trace = repo_root.join(&trace_rel);
    let main_trace = main_root.join(&trace_rel);
    let trace_full = if wt_trace.is_file() {
        wt_trace
    } else {
        main_trace
    };
    if trace_full.is_file() {
        card.trace_path = trace_rel;
        let dec = count_trace_decisions(&trace_full);
        if dec > card.decisions_count {
            card.decisions_count = dec;
        }
    }

    card.rubric_score = card.rubric_score.min(100);
}

/// Returns the default 6 legacy Worktree cards (`WT-1` .. `WT-6`) for `nautilus-rust-v2`.
pub fn default_worktree_cards() -> Vec<WorktreeHarnessCardState> {
    vec![
        WorktreeHarnessCardState {
            wt_id: "WT-1".to_string(),
            worktree_dir_name: "wt1-common-icd".to_string(),
            branch_name: "feat/wt1-common-icd".to_string(),
            allowed_crate_prefix: "crates/common-icd/".to_string(),
            requires_db_test: false,
            lifecycle_state: "UNINITIALIZED".to_string(),
            dbtest_verified: true,
            cicd_verified: false,
            defects_logged: 0,
            owner_signature_hash: String::new(),
            merged_main_sha: String::new(),
            epoch: "epoch_01_wt01_wt20".to_string(),
            rubric_score: 0,
            ..Default::default()
        },
        WorktreeHarnessCardState {
            wt_id: "WT-2".to_string(),
            worktree_dir_name: "wt2-module-a-data".to_string(),
            branch_name: "feat/wt2-module-a-data".to_string(),
            allowed_crate_prefix: "crates/module-a-data-plane/".to_string(),
            requires_db_test: true,
            lifecycle_state: "UNINITIALIZED".to_string(),
            dbtest_verified: false,
            cicd_verified: false,
            defects_logged: 0,
            owner_signature_hash: String::new(),
            merged_main_sha: String::new(),
            epoch: "epoch_01_wt01_wt20".to_string(),
            rubric_score: 0,
            ..Default::default()
        },
        WorktreeHarnessCardState {
            wt_id: "WT-3".to_string(),
            worktree_dir_name: "wt3-module-b-strategy".to_string(),
            branch_name: "feat/wt3-module-b-strategy".to_string(),
            allowed_crate_prefix: "crates/module-b-strategy-core/".to_string(),
            requires_db_test: false,
            lifecycle_state: "UNINITIALIZED".to_string(),
            dbtest_verified: true,
            cicd_verified: false,
            defects_logged: 0,
            owner_signature_hash: String::new(),
            merged_main_sha: String::new(),
            epoch: "epoch_01_wt01_wt20".to_string(),
            rubric_score: 0,
            ..Default::default()
        },
        WorktreeHarnessCardState {
            wt_id: "WT-4".to_string(),
            worktree_dir_name: "wt4-module-c-learning".to_string(),
            branch_name: "feat/wt4-module-c-learning".to_string(),
            allowed_crate_prefix: "crates/module-c-learning-loop/".to_string(),
            requires_db_test: true,
            lifecycle_state: "UNINITIALIZED".to_string(),
            dbtest_verified: false,
            cicd_verified: false,
            defects_logged: 0,
            owner_signature_hash: String::new(),
            merged_main_sha: String::new(),
            epoch: "epoch_01_wt01_wt20".to_string(),
            rubric_score: 0,
            ..Default::default()
        },
        WorktreeHarnessCardState {
            wt_id: "WT-5".to_string(),
            worktree_dir_name: "wt5-module-d-telemetry".to_string(),
            branch_name: "feat/wt5-module-d-telemetry".to_string(),
            allowed_crate_prefix: "crates/module-d-telemetry/".to_string(),
            requires_db_test: false,
            lifecycle_state: "UNINITIALIZED".to_string(),
            dbtest_verified: true,
            cicd_verified: false,
            defects_logged: 0,
            owner_signature_hash: String::new(),
            merged_main_sha: String::new(),
            epoch: "epoch_01_wt01_wt20".to_string(),
            rubric_score: 0,
            ..Default::default()
        },
        WorktreeHarnessCardState {
            wt_id: "WT-6".to_string(),
            worktree_dir_name: "wt6-module-e-and-node".to_string(),
            branch_name: "feat/wt6-module-e-and-node".to_string(),
            allowed_crate_prefix: "crates/module-e-risk-recon/,crates/nautilus-rust-node/"
                .to_string(),
            requires_db_test: true,
            lifecycle_state: "UNINITIALIZED".to_string(),
            dbtest_verified: false,
            cicd_verified: false,
            defects_logged: 0,
            owner_signature_hash: String::new(),
            merged_main_sha: String::new(),
            epoch: "epoch_01_wt01_wt20".to_string(),
            rubric_score: 0,
            ..Default::default()
        },
    ]
}

/// Extracts `target_files` entries from a SPEC Markdown YAML frontmatter block.
pub fn extract_yaml_target_files_from_spec(spec_path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(spec_path) else {
        return Vec::new();
    };
    let mut lines = raw.lines();
    let Some(first) = lines.next() else {
        return Vec::new();
    };
    if first.trim() != "---" {
        return Vec::new();
    }
    let mut in_target_files = false;
    let mut targets = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        if trimmed == "---" {
            break;
        }
        if trimmed == "target_files:" || trimmed.starts_with("target_files:") {
            in_target_files = true;
            if let Some(inline) = trimmed.strip_prefix("target_files:") {
                let inline_trimmed = inline.trim();
                if inline_trimmed.starts_with('[') && inline_trimmed.ends_with(']') {
                    let inner = &inline_trimmed[1..inline_trimmed.len() - 1];
                    for item in inner.split(',') {
                        let cleaned = item
                            .trim()
                            .trim_matches('"')
                            .trim_matches('\'')
                            .replace('\\', "/");
                        if !cleaned.is_empty() {
                            targets.push(cleaned);
                        }
                    }
                    in_target_files = false;
                }
            }
            continue;
        }
        if in_target_files {
            if !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.is_empty() {
                in_target_files = false;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("- ") {
                let cleaned = rest
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .replace('\\', "/");
                if !cleaned.is_empty() {
                    targets.push(cleaned);
                }
            }
        }
    }
    targets
}

/// Derives `(allowed_paths, allowed_source_files)` globs from SPEC `target_files`.
pub fn derive_allowed_paths_from_spec_targets(targets: &[String]) -> (Vec<String>, Vec<String>) {
    let mut allowed_paths = vec!["task_contract.json".to_string()];
    let mut allowed_source_files: Vec<String> = Vec::new();
    let push_unique = |list: &mut Vec<String>, item: String| {
        if !list.iter().any(|x| x == &item) {
            list.push(item);
        }
    };

    for t in targets {
        let norm = t.trim().trim_start_matches("./").replace('\\', "/");
        if norm.is_empty() {
            continue;
        }
        if let Some(rest) = norm.strip_prefix("crates/")
            && let Some(crate_name) = rest.split('/').next()
            && !crate_name.is_empty()
        {
            let glob = format!("crates/{crate_name}/**");
            push_unique(&mut allowed_paths, glob.clone());
            push_unique(&mut allowed_source_files, glob);
            continue;
        }
        if norm.starts_with("configs/") {
            push_unique(&mut allowed_paths, "configs/**".to_string());
        } else if norm.starts_with("sql/") {
            push_unique(&mut allowed_paths, "sql/**".to_string());
        } else if norm.starts_with("docs/") {
            push_unique(&mut allowed_paths, "docs/**".to_string());
        } else {
            push_unique(&mut allowed_paths, norm);
        }
    }

    if allowed_paths.len() == 1 {
        push_unique(&mut allowed_paths, "crates/**".to_string());
        push_unique(&mut allowed_source_files, "crates/**".to_string());
    }
    if allowed_paths.iter().any(|p| p == "Cargo.toml") {
        push_unique(&mut allowed_paths, "Cargo.lock".to_string());
    }
    push_unique(&mut allowed_paths, "docs/**".to_string());
    (allowed_paths, allowed_source_files)
}

/// Derives canonical `.worktrees/<slug>` directory name from a SPEC filename.
pub fn derive_worktree_dir_from_spec(wt_num: &str, spec_path: Option<&Path>) -> String {
    if let Some(sp) = spec_path
        && let Some(stem) = sp.file_stem().and_then(|s| s.to_str())
    {
        let upper = stem.to_ascii_uppercase();
        let p_nodash = format!("SPEC_WT{wt_num}_");
        let p_dash = format!("SPEC_WT-{wt_num}_");
        let topic_raw = if upper.starts_with(&p_nodash) {
            &stem[p_nodash.len()..]
        } else if upper.starts_with(&p_dash) {
            &stem[p_dash.len()..]
        } else {
            ""
        };
        let topic_slug = topic_raw
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .split('-')
            .filter(|seg| !seg.is_empty())
            .collect::<Vec<&str>>()
            .join("-");
        if !topic_slug.is_empty() {
            return format!("wt{wt_num}-{topic_slug}");
        }
    }
    format!("wt{wt_num}-task")
}

/// Checks whether a parsed `task_contract.json` value belongs to `wt_id`.
pub fn contract_matches_wt_id(val: &serde_json::Value, wt_id: &str) -> bool {
    let (_, wt_upper, _) = normalize_wt_id_parts(wt_id);
    let tid = val
        .get("task_id")
        .or_else(|| val.get("work_package_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if tid.is_empty() {
        return false;
    }
    normalize_wt_id_parts(tid).1 == wt_upper
}

/// Infers `requires_db_test` from SPEC target files and content unless overridden by `--no-db-test`.
pub fn infer_requires_db_test_from_spec(
    targets: &[String],
    spec_path: Option<&Path>,
    no_db_flag: bool,
) -> bool {
    if no_db_flag {
        return false;
    }
    if targets.iter().any(|t| {
        t.starts_with("sql/")
            || t.contains("module-a-data-plane")
            || t.contains("module-e-risk-recon")
            || t.contains("module-d-telemetry")
            || t.contains("nautilus-rust-node")
    }) {
        return true;
    }
    if let Some(sp) = spec_path
        && let Ok(text) = fs::read_to_string(sp)
    {
        let lower = text.to_ascii_lowercase();
        return lower.contains("5442")
            || lower.contains("5443")
            || lower.contains("6389")
            || lower.contains("postgres")
            || lower.contains("timescale")
            || lower.contains("redis");
    }
    true
}

/// Provisions an isolated git worktree directory and auto-generates `task_contract.json` from SPEC frontmatter.
pub fn provision_worktree_contract_and_git_dir(
    repo_root: &Path,
    card: &WorktreeHarnessCardState,
    risk_lane: &str,
    permitted_deps: &[String],
    spec_path: Option<&Path>,
    plan_path: Option<&Path>,
    force_contract: bool,
) -> Result<Option<(PathBuf, String, Vec<String>)>> {
    let main_root = git_worktree::resolve_main_root(repo_root);
    let wt_dir = main_root.join(".worktrees").join(&card.worktree_dir_name);

    if !wt_dir.exists() && main_root.join(".git").exists() {
        fs::create_dir_all(main_root.join(".worktrees"))
            .context("Failed creating .worktrees directory")?;
        let branch_exists = Command::new("git")
            .args([
                "-C",
                main_root.to_str().unwrap_or("."),
                "rev-parse",
                "--verify",
                &format!("refs/heads/{}", card.branch_name),
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let wt_out = if branch_exists {
            Command::new("git")
                .args([
                    "-C",
                    main_root.to_str().unwrap_or("."),
                    "worktree",
                    "add",
                    wt_dir.to_str().unwrap_or("."),
                    &card.branch_name,
                ])
                .output()?
        } else {
            Command::new("git")
                .args([
                    "-C",
                    main_root.to_str().unwrap_or("."),
                    "worktree",
                    "add",
                    "-b",
                    &card.branch_name,
                    wt_dir.to_str().unwrap_or("."),
                    "HEAD",
                ])
                .output()?
        };
        if !wt_out.status.success() {
            anyhow::bail!(
                "[PREPARE_WORKTREE_GIT_FAILED] Could not create worktree `{}`: {}",
                wt_dir.display(),
                String::from_utf8_lossy(&wt_out.stderr)
            );
        }
        println!(
            "🌿 [GIT WORKTREE CREATED] {} (branch `{}`)",
            wt_dir.display(),
            card.branch_name
        );
    }

    let target_contract_dir = if wt_dir.exists() {
        wt_dir
    } else if !main_root.join(".git").exists() {
        repo_root.to_path_buf()
    } else {
        return Ok(None);
    };
    let contract_path = target_contract_dir.join("task_contract.json");

    if contract_path.exists()
        && !force_contract
        && let Ok(raw) = fs::read_to_string(&contract_path)
        && let Ok(existing_val) = serde_json::from_str::<serde_json::Value>(&raw)
        && contract_matches_wt_id(&existing_val, &card.wt_id)
    {
        let mut hasher = Sha256::new();
        hasher.update(raw.as_bytes());
        let sha = format!("{:x}", hasher.finalize());
        let existing_paths = existing_val
            .get("allowed_paths")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        return Ok(Some((contract_path, sha, existing_paths)));
    }

    let (_, wt_upper, wt_slug) = normalize_wt_id_parts(&card.wt_id);
    let wt_lower = wt_slug.to_ascii_lowercase();
    let targets = spec_path
        .map(extract_yaml_target_files_from_spec)
        .unwrap_or_default();
    let (mut allowed_paths, mut allowed_source_files) = if !targets.is_empty() {
        derive_allowed_paths_from_spec_targets(&targets)
    } else {
        let from_prefix: Vec<String> = card
            .allowed_crate_prefix
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let src: Vec<String> = from_prefix
            .iter()
            .filter(|p| p.starts_with("crates/"))
            .cloned()
            .collect();
        (from_prefix, src)
    };
    if !allowed_paths.iter().any(|p| p == "task_contract.json") {
        allowed_paths.insert(0, "task_contract.json".to_string());
    }
    if allowed_source_files.is_empty() {
        allowed_source_files = allowed_paths
            .iter()
            .filter(|p| p.starts_with("crates/"))
            .cloned()
            .collect();
    }

    let is_hf_project = detect_project_id(&main_root) == "harness-flow";
    let normalized_lane = crate::semantic_gates::normalize_risk_lane(risk_lane)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let auto_high_risk = card.requires_db_test
        || crate::semantic_gates::any_high_risk_path(targets.iter().map(String::as_str))
        || crate::semantic_gates::any_high_risk_path(allowed_paths.iter().map(String::as_str));
    let effective_risk_lane = if normalized_lane == "high_risk" || auto_high_risk {
        "high_risk"
    } else {
        "standard"
    };
    let requires_independent_reviewer = effective_risk_lane == "high_risk";

    let doct_verify_cmd = if is_hf_project {
        "D:\\harness-flow\\harness-rust.cmd --sync --verify"
    } else {
        "cargo run --bin arch_doc_sync -- --sync --verify"
    };
    let forbidden_paths = resolve_contract_forbidden_paths(is_hf_project, &targets);
    if !is_hf_project && forbidden_paths.is_empty() {
        println!(
            "🔓 [FORBIDDEN_PATH_SPEC_EXEMPT] `{DEFAULT_PROJECT_PROTECTED_SYNC_BIN}` explicitly listed in SPEC target_files; excluded from forbidden_paths."
        );
    }

    let mut acceptance_criteria = vec![
        serde_json::json!({
            "ac_id": format!("AC-TRACE-{wt_slug}"),
            "description": format!("Maintain DO-178C 6-section execution trace for {wt_upper}"),
            "target_file": format!("docs/traces/TRACE_{wt_slug}.md"),
            "verification_command": format!("D:\\harness-flow\\harness-rust.cmd --audit-quality {wt_upper}"),
            "evidence_path": format!("docs/traces/TRACE_{wt_slug}.md"),
            "evidence_sha256": serde_json::Value::Null
        }),
        serde_json::json!({
            "ac_id": format!("AC-DOCT-SSOT-{wt_slug}"),
            "description": format!("Verify Living Architecture Atlas, Dossiers and 8-tag Doct-as-Code parity for {wt_upper}"),
            "target_file": "docs/",
            "verification_command": doct_verify_cmd,
            "evidence_path": "docs/reports/migration_audit_summary.json",
            "evidence_sha256": serde_json::Value::Null
        }),
    ];
    let required_sql_objects: Vec<&str> = if card.requires_db_test {
        acceptance_criteria.push(serde_json::json!({
            "ac_id": format!("AC-SQL-CANARY-{wt_slug}"),
            "description": if is_hf_project {
                format!("Verify Harness PostgreSQL 5442 schema parity via --dbtest-verify {wt_upper}")
            } else {
                format!("Verify PostgreSQL 5442 and TimescaleDB 5443 canary via Harness --dbtest-verify {wt_upper}")
            },
            "target_file": "sql/",
            "verification_command": format!("D:\\harness-flow\\harness-rust.cmd --dbtest-verify {wt_upper}"),
            "evidence_path": format!("docs/reports/dbtest_canary_receipt_{wt_lower}.json"),
            "evidence_sha256": serde_json::Value::Null
        }));
        if is_hf_project {
            vec![
                "worktree_cards",
                "trace_registry",
                "task_execution_ledger",
                "defect_registry",
                "otel_trace_summaries",
                "session_handovers",
            ]
        } else {
            vec!["utif_trade_snapshot", "canonical_position_state"]
        }
    } else {
        Vec::new()
    };

    let rel_or_empty = |opt_p: Option<&Path>| -> serde_json::Value {
        match opt_p {
            Some(p) => {
                let rel = repo_rel_forward_for_roots(repo_root, &main_root, p);
                serde_json::Value::String(rel)
            }
            None => serde_json::Value::Null,
        }
    };

    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let touches_code_or_config = allowed_paths
        .iter()
        .any(|p| p.starts_with("crates/") || p.starts_with("configs/"));
    let mut behavioral_acs: Vec<serde_json::Value> = Vec::new();
    if touches_code_or_config {
        behavioral_acs.push(serde_json::json!({
            "ac_id": format!("AC-BEHAVIOR-{wt_slug}"),
            "description": format!("Execute Pure-Rust workspace tests & clippy parity for {wt_upper}"),
            "target_file": allowed_source_files.first().cloned().unwrap_or_else(|| "crates/".to_string()),
            "verification_command": "cargo test --workspace",
            "expected_exit_code": 0,
            "evidence_path": format!("docs/reports/ac_behavior_{wt_lower}.log"),
            "evidence_sha256": serde_json::Value::Null
        }));
    }
    let discovered_bins = universal_gates::discover_workspace_binaries(&target_contract_dir);
    let mut impacted_binaries_map = serde_json::Map::new();
    for (bin_name, _) in &discovered_bins {
        let default_note = if discovered_bins.len() == 1 && touches_code_or_config {
            format!("Primary workspace binary updated per {wt_upper} SPEC")
        } else {
            String::new()
        };
        impacted_binaries_map.insert(bin_name.clone(), serde_json::Value::String(default_note));
    }

    let base_commit_sha = if target_contract_dir.join(".git").exists() {
        let merge_base = Command::new("git")
            .current_dir(&target_contract_dir)
            .args(["merge-base", "HEAD", "main"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());
        merge_base
            .or_else(|| {
                Command::new("git")
                    .current_dir(&target_contract_dir)
                    .args(["rev-parse", "HEAD"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "UNCOMMITTED_NON_GIT".to_string())
    } else {
        "UNCOMMITTED_NON_GIT".to_string()
    };

    let approved_ssot_version_bumps: Vec<
        harness_core_pure::halt_gate_rules::ApprovedSsotVersionBump,
    > = match spec_path {
        Some(sp) if sp.is_file() => {
            let raw = fs::read_to_string(sp).with_context(|| {
                format!(
                    "[SPEC_READ_ERROR] Failed reading SPEC `{}` for approved_ssot_version_bumps",
                    sp.display()
                )
            })?;
            harness_core_pure::halt_gate_rules::extract_yaml_approved_ssot_bumps_from_spec_str(&raw)
        }
        _ => Vec::new(),
    };

    let contract_json = serde_json::json!({
        "schema_version": "1.0.0",
        "task_id": wt_upper,
        "work_package_id": wt_upper,
        "wt_kind": "feature",
        "regression_or_parity_test": serde_json::Value::Null,
        "impacted_binaries": impacted_binaries_map,
        "worktree_binding": {
            "worktree_root": target_contract_dir.to_string_lossy().replace('\\', "/"),
            "branch_name": card.branch_name,
            "base_commit_sha": base_commit_sha
        },
        "status": "PREPARED_AUTO_CONTRACT",
        "risk_lane": effective_risk_lane,
        "requires_independent_reviewer": requires_independent_reviewer,
        "worktree": card.worktree_dir_name,
        "branch_name": card.branch_name,
        "requires_db_test": card.requires_db_test,
        "allowed_paths": allowed_paths,
        "allowed_source_files": allowed_source_files,
        "approved_ssot_version_bumps": approved_ssot_version_bumps,
        "permitted_dependencies": permitted_deps,
        "forbidden_paths": forbidden_paths,
        "required_sql_objects": required_sql_objects,
        "spec_path": rel_or_empty(spec_path),
        "plan_path": rel_or_empty(plan_path),
        "acceptance_criteria": acceptance_criteria,
        "behavioral_acs": behavioral_acs,
        "risk_lane_approval": {
            "selected_lane": effective_risk_lane,
            "approved_by": if auto_high_risk && normalized_lane != "high_risk" {
                "auto_escalated_by_prepare_wt"
            } else {
                "owner_via_prepare_wt"
            },
            "epoch_secs": now_epoch
        },
        "created_epoch_secs": now_epoch
    });

    let serialized = serde_json::to_string_pretty(&contract_json)?;
    fs::write(&contract_path, format!("{serialized}\n"))?;
    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    let sha = format!("{:x}", hasher.finalize());

    Ok(Some((contract_path, sha, allowed_paths)))
}

/// Discovers or constructs a new `WorktreeHarnessCardState` for an unregistered `wt_id`.
pub fn discover_and_create_worktree_card(
    repo_root: &Path,
    wt_id: &str,
) -> Result<WorktreeHarnessCardState> {
    let main_root = git_worktree::resolve_main_root(repo_root);
    let (wt_num, _, _) = normalize_wt_id_parts(wt_id);
    let (spec_opt, _) = find_spec_and_plan_paths(repo_root, wt_id);
    let spec_targets = spec_opt
        .as_deref()
        .map(extract_yaml_target_files_from_spec)
        .unwrap_or_default();

    let wt_parent = main_root.join(".worktrees");
    let mut discovered_dir: Option<String> = None;
    let mut discovered_branch: Option<String> = None;

    if wt_parent.exists()
        && let Ok(entries) = fs::read_dir(&wt_parent)
    {
        for entry in entries.flatten() {
            if let Ok(ft) = entry.file_type()
                && ft.is_dir()
            {
                let name = entry.file_name().to_string_lossy().to_string();
                let lower = name.to_lowercase();
                if lower == format!("wt{wt_num}")
                    || lower.starts_with(&format!("wt{wt_num}-"))
                    || lower.starts_with(&format!("wt-{wt_num}-"))
                {
                    discovered_dir = Some(name.clone());
                    discovered_branch = Some(format!("feat/{name}"));
                    break;
                }
            }
        }
    }

    let git_branch_out = git_worktree::current_branch_name(repo_root)
        .ok()
        .filter(|s| !s.is_empty());

    let fallback_dir = derive_worktree_dir_from_spec(&wt_num, spec_opt.as_deref());
    let branch_name = if let Some(ref gb) = git_branch_out {
        if gb.contains(&format!("wt{wt_num}")) || gb.contains(&format!("wt-{wt_num}")) {
            gb.clone()
        } else {
            discovered_branch.unwrap_or_else(|| format!("feat/{fallback_dir}"))
        }
    } else {
        discovered_branch.unwrap_or_else(|| format!("feat/{fallback_dir}"))
    };

    let worktree_dir_name = discovered_dir.unwrap_or_else(|| {
        branch_name
            .strip_prefix("feat/")
            .unwrap_or(&fallback_dir)
            .to_string()
    });

    let candidate_contract_paths = [
        repo_root.join("task_contract.json"),
        main_root
            .join(".worktrees")
            .join(&worktree_dir_name)
            .join("task_contract.json"),
        main_root.join("task_contract.json"),
    ];
    let mut allowed_prefix = String::new();
    let mut requires_db_test =
        infer_requires_db_test_from_spec(&spec_targets, spec_opt.as_deref(), false);

    for cp in &candidate_contract_paths {
        if cp.exists()
            && let Ok(raw) = fs::read_to_string(cp)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && contract_matches_wt_id(&val, wt_id)
        {
            if let Some(paths) = val.get("allowed_paths").and_then(|p| p.as_array()) {
                let joined = paths
                    .iter()
                    .filter_map(|p| p.as_str())
                    .collect::<Vec<&str>>()
                    .join(",");
                if !joined.is_empty() {
                    allowed_prefix = joined;
                }
            }
            if let Some(rdb) = val.get("requires_db_test").and_then(|r| r.as_bool()) {
                requires_db_test = rdb;
            }
            break;
        }
    }

    if allowed_prefix.is_empty() && !spec_targets.is_empty() {
        let (derived_paths, _) = derive_allowed_paths_from_spec_targets(&spec_targets);
        allowed_prefix = derived_paths.join(",");
    }
    if allowed_prefix.is_empty() {
        allowed_prefix = "task_contract.json,crates/**,docs/**".to_string();
    }

    let mut card = WorktreeHarnessCardState {
        wt_id: wt_id.to_string(),
        worktree_dir_name,
        branch_name,
        allowed_crate_prefix: allowed_prefix,
        requires_db_test,
        lifecycle_state: "PREPARED_LESSONS_INJECTED".to_string(),
        dbtest_verified: false,
        cicd_verified: false,
        defects_logged: 0,
        owner_signature_hash: String::new(),
        merged_main_sha: String::new(),
        project_id: detect_project_id(&main_root).to_string(),
        epoch: derive_epoch_for_wt_id(wt_id),
        rubric_score: 0,
        ..Default::default()
    };
    hydrate_worktree_card_metadata(&main_root, &mut card);
    Ok(card)
}

/// Ensures a 6-section DO-178C `docs/traces/TRACE_WT<X>.md` template exists in the target worktree.
pub fn ensure_or_create_trace_template(
    repo_root: &Path,
    wt_id: &str,
    worktree_dir_name: Option<&str>,
) -> Result<()> {
    let wt_slug = wt_id.replace('-', "");
    let trace_file_name = format!("TRACE_{wt_slug}.md");
    let main_root = git_worktree::resolve_main_root(repo_root);
    let mut targets = vec![repo_root.to_path_buf()];
    if let Some(dir_name) = worktree_dir_name {
        let wt_path = main_root.join(".worktrees").join(dir_name);
        if wt_path.is_dir() && wt_path != repo_root {
            targets.push(wt_path);
        }
    }

    let template_content = format!(
        r#"# TRACE_{wt_slug} — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- Initialized execution trace for {wt_id}.

## [DEFECTS_AND_BUGS_FIXED]
- Zero defects logged during initialization.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Pre-flight tokens audited. Batch read <= 800 lines enforced.

## [FRICTION_TAGS]
- None recorded.

## [LESSON_CANDIDATES]
- Candidate lessons to be recorded upon milestone closure.

## [ACCOUNTABILITY_FOOTER]
- Worktree: {wt_id}
- Lifecycle: PREPARED_LESSONS_INJECTED
"#
    );

    let mut generated = false;
    for target in &targets {
        let trace_dir = target.join("docs").join("traces");
        let trace_path = trace_dir.join(&trace_file_name);
        if !trace_path.exists() {
            fs::create_dir_all(&trace_dir)
                .with_context(|| format!("Failed creating trace dir {}", trace_dir.display()))?;
            fs::write(&trace_path, &template_content).with_context(|| {
                format!("Failed writing trace template {}", trace_path.display())
            })?;
            generated = true;
        }
    }

    if generated {
        println!(
            "📝 [TRACE AUTO-GENERATED] Tự động sinh template Trace chuẩn 6 blocks: docs/traces/{trace_file_name}"
        );
    } else if let Some(primary) = targets.last() {
        let trace_path = primary.join("docs").join("traces").join(&trace_file_name);
        if let Ok(text) = fs::read_to_string(&trace_path) {
            let mut missing = Vec::new();
            for req in [
                "## [DECISIONS]",
                "## [DEFECTS_AND_BUGS_FIXED]",
                "## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]",
                "## [FRICTION_TAGS]",
                "## [LESSON_CANDIDATES]",
                "## [ACCOUNTABILITY_FOOTER]",
            ] {
                if !text.contains(req) {
                    missing.push(req);
                }
            }
            if !missing.is_empty() {
                eprintln!(
                    "⚠️ [TRACE INCOMPLETE] `docs/traces/{trace_file_name}` is missing mandatory sections: {missing:?}"
                );
            }
        }
    }
    Ok(())
}

/// Fail-closed loader for `docs/reports/defect_and_bug_registry.json`.
/// Returns `Ok(Vec::new())` only when the file does not exist; returns `Err` on I/O or corrupt JSON.
pub fn try_load_defect_registry(repo_root: &Path) -> Result<Vec<DefectRegistryEntry>> {
    let p = repo_root
        .join("docs")
        .join("reports")
        .join("defect_and_bug_registry.json");
    if !p.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&p)
        .with_context(|| format!("Failed reading defect registry at `{}`", p.display()))?;
    serde_json::from_str::<Vec<DefectRegistryEntry>>(&raw)
        .with_context(|| format!("Corrupt JSON in defect registry at `{}`", p.display()))
}

/// Loads `docs/reports/defect_and_bug_registry.json` from `repo_root` (returns empty vec if absent; warns on corrupt JSON).
pub fn load_defect_registry(repo_root: &Path) -> Vec<DefectRegistryEntry> {
    match try_load_defect_registry(repo_root) {
        Ok(entries) => entries,
        Err(err) => {
            eprintln!("⚠️ [DEFECT_REGISTRY_LOAD_WARN] {err}");
            Vec::new()
        }
    }
}

/// Persists `docs/reports/defect_and_bug_registry.json` under `repo_root`.
pub fn save_defect_registry(repo_root: &Path, entries: &[DefectRegistryEntry]) -> Result<()> {
    let reports_dir = repo_root.join("docs").join("reports");
    fs::create_dir_all(&reports_dir)?;
    fs::write(
        reports_dir.join("defect_and_bug_registry.json"),
        serde_json::to_string_pretty(entries)?,
    )?;
    Ok(())
}

/// Machine-checked worktree binding auto-provisioned in `task_contract.json` (`WT-54` R4).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeBinding {
    /// Canonical forward-slash path to the worktree root directory.
    pub worktree_root: String,
    /// Git branch name bound to this worktree contract.
    pub branch_name: String,
    /// Base commit SHA (`merge-base HEAD main` or `HEAD`).
    pub base_commit_sha: String,
}

/// Structured output of a bounded subprocess command executed for a behavioral AC (`WT-54` R3).
#[derive(Debug, Clone)]
pub struct CommandTimeoutResult {
    /// Process exit code (`-1` when killed or terminated without status code).
    pub exit_code: i32,
    /// Captured UTF-8 stdout.
    pub stdout: String,
    /// Captured UTF-8 stderr.
    pub stderr: String,
    /// `true` if the process exceeded `timeout_secs` and was terminated.
    pub timed_out: bool,
}

/// Validates a repository-relative AC `evidence_path` against path traversal and rooted/drive escapes (`WT-54` R3).
pub fn validate_safe_relative_evidence_path(
    evidence_path: &str,
) -> std::result::Result<(), String> {
    let trimmed = evidence_path.trim();
    if trimmed.is_empty() {
        return Err("evidence_path is empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("evidence_path contains null byte".to_string());
    }
    if trimmed.contains(':') || trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(format!(
            "evidence_path `{trimmed}` must be repository-relative (rooted or drive-qualified path forbidden)"
        ));
    }
    if trimmed.replace('\\', "/").split('/').any(|s| s == "..") {
        return Err(format!(
            "evidence_path `{trimmed}` contains forbidden parent traversal `..`"
        ));
    }
    Ok(())
}

pub(crate) fn tokenize_safe_verification_command(
    raw_command: &str,
) -> std::result::Result<Vec<String>, String> {
    let trimmed = raw_command.trim();
    if trimmed.is_empty() {
        return Err("verification_command is empty".to_string());
    }
    for forbidden in [";", "&", "|", ">", "<", "`", "$(", "\n", "\r"] {
        if trimmed.contains(forbidden) {
            return Err(format!(
                "verification_command `{trimmed}` contains forbidden shell metacharacter `{forbidden}`"
            ));
        }
    }
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quote: Option<char> = None;
    for ch in trimmed.chars() {
        match in_quote {
            Some(q) if ch == q => in_quote = None,
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => in_quote = Some(ch),
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if in_quote.is_some() {
        return Err(format!(
            "verification_command `{trimmed}` has unclosed quote"
        ));
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return Err("verification_command produced zero tokens".to_string());
    }
    let bin_leaf = Path::new(&tokens[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&tokens[0])
        .to_ascii_lowercase();
    const ALLOWED_BINS: [&str; 14] = [
        "cargo",
        "cargo.exe",
        "git",
        "git.exe",
        "psql",
        "psql.exe",
        "curl",
        "curl.exe",
        "harness-rust.cmd",
        "arch_doc_sync",
        "arch_doc_sync.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
    ];
    if !ALLOWED_BINS.contains(&bin_leaf.as_str()) && bin_leaf != "pwsh.exe" {
        return Err(format!(
            "verification_command binary `{bin_leaf}` is not in the fail-closed verifier allowlist"
        ));
    }
    for arg in &tokens[1..] {
        if matches!(
            arg.as_str(),
            "--audit-quality" | "--close-prepare" | "--verify-acs" | "--pipeline"
        ) {
            return Err(format!(
                "verification_command contains forbidden self-recursive flag `{arg}`"
            ));
        }
    }
    Ok(tokens)
}

/// Returns `true` when tokenized verification command invokes `cargo test` (`SPEC_WT66` R4).
pub fn should_apply_workspace_test_threads(tokens: &[String]) -> bool {
    let Some(first) = tokens.first() else {
        return false;
    };
    let exe = first.to_ascii_lowercase();
    let is_cargo = exe == "cargo" || exe == "cargo.exe";
    is_cargo && tokens.get(1).is_some_and(|sub| sub == "test")
}

/// Executes a tokenized AC verification command with a strict timeout using file-backed capture (Windows grandchild-safe).
pub fn run_command_with_timeout(
    repo_root: &Path,
    raw_command: &str,
    timeout_secs: u64,
) -> Result<CommandTimeoutResult> {
    let tokens = tokenize_safe_verification_command(raw_command)
        .map_err(|e| anyhow::anyhow!("[AC_COMMAND_REJECTED] {e}"))?;
    run_tokenized_command_with_timeout(repo_root, &tokens, timeout_secs)
}

pub(crate) fn run_tokenized_command_with_timeout(
    repo_root: &Path,
    tokens: &[String],
    timeout_secs: u64,
) -> Result<CommandTimeoutResult> {
    let mut cmd = Command::new(&tokens[0]);
    cmd.current_dir(repo_root)
        .args(&tokens[1..])
        .env_remove("HARNESS_MUTATION_OFFLOAD");
    if should_apply_workspace_test_threads(tokens)
        && std::env::var_os("RUST_TEST_THREADS").is_none()
        && let Some(threads) = universal_gates::resolve_workspace_test_threads(repo_root)
    {
        cmd.env("RUST_TEST_THREADS", threads.to_string());
    }
    let captured = crate::process_io::run_command_file_captured(
        &mut cmd,
        crate::process_io::FileCaptureOptions {
            scratch_dir: None,
            stdout: crate::process_io::StreamCapture::File,
            stderr: crate::process_io::StreamCapture::File,
            timeout: Some(std::time::Duration::from_secs(timeout_secs.max(1))),
            poll_interval: std::time::Duration::from_millis(25),
        },
        |_| {},
    )
    .with_context(|| {
        format!(
            "Failed executing verification command `{}` in `{}`",
            tokens[0],
            repo_root.display()
        )
    })?;
    let exit_code = if captured.timed_out {
        -1
    } else {
        captured.status.code().unwrap_or(-1)
    };
    Ok(CommandTimeoutResult {
        exit_code,
        stdout: String::from_utf8_lossy(&captured.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&captured.stderr).into_owned(),
        timed_out: captured.timed_out,
    })
}

/// Default timeout (seconds) for executing a behavioral AC command (`REQ-WT78A-02`).
pub const DEFAULT_BEHAVIORAL_AC_TIMEOUT_SECS: u64 = 300;
/// Minimum permitted `HARNESS_AC_TIMEOUT_SECS` bound (seconds).
pub const MIN_BEHAVIORAL_AC_TIMEOUT_SECS: u64 = 30;
/// Maximum permitted `HARNESS_AC_TIMEOUT_SECS` bound (seconds).
pub const MAX_BEHAVIORAL_AC_TIMEOUT_SECS: u64 = 900;

/// Resolves and strictly bounds the behavioral AC command timeout (`[30, 900]`, default `300s`, `L5_FAIL_CLOSED`).
pub fn resolve_behavioral_ac_timeout_secs(
    raw_env: Option<&str>,
) -> std::result::Result<u64, String> {
    let Some(raw) = raw_env else {
        return Ok(DEFAULT_BEHAVIORAL_AC_TIMEOUT_SECS);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_BEHAVIORAL_AC_TIMEOUT_SECS);
    }
    let parsed = trimmed.parse::<u64>().map_err(|_| {
        format!(
            "[AUDIT_FAIL: INVALID_AC_TIMEOUT] HARNESS_AC_TIMEOUT_SECS=`{trimmed}` is not a valid unsigned integer in [{MIN_BEHAVIORAL_AC_TIMEOUT_SECS}, {MAX_BEHAVIORAL_AC_TIMEOUT_SECS}]."
        )
    })?;
    if !(MIN_BEHAVIORAL_AC_TIMEOUT_SECS..=MAX_BEHAVIORAL_AC_TIMEOUT_SECS).contains(&parsed) {
        return Err(format!(
            "[AUDIT_FAIL: INVALID_AC_TIMEOUT] HARNESS_AC_TIMEOUT_SECS={parsed} is outside permitted bounds [{MIN_BEHAVIORAL_AC_TIMEOUT_SECS}, {MAX_BEHAVIORAL_AC_TIMEOUT_SECS}]."
        ));
    }
    Ok(parsed)
}

/// Executes a behavioral AC verification command, enforces exit code parity, and persists stdout/stderr evidence (`WT-54` R3).
pub fn execute_behavioral_ac_to_evidence(
    repo_root: &Path,
    ac_id: &str,
    verification_command: &str,
    expected_exit_code: i32,
    evidence_file: &Path,
) -> std::result::Result<(), String> {
    let env_timeout = match std::env::var("HARNESS_AC_TIMEOUT_SECS") {
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(
                "[AUDIT_FAIL: INVALID_AC_TIMEOUT] HARNESS_AC_TIMEOUT_SECS is not valid UTF-8."
                    .to_string(),
            );
        }
    };
    let timeout_secs = resolve_behavioral_ac_timeout_secs(env_timeout.as_deref())?;
    let cmd_res = crate::escalation_gate::run_cargo_test_split_build_and_exec(
        repo_root,
        verification_command,
        timeout_secs,
    )
    .map_err(|e| {
        format!(
            "[AUDIT_FAIL: AC_COMMAND_FAILED] AC `{ac_id}` failed to execute `{verification_command}`: {e}"
        )
    })?;
    if cmd_res.timed_out || cmd_res.exit_code != expected_exit_code {
        return Err(format!(
            "[AUDIT_FAIL: AC_COMMAND_FAILED] AC `{ac_id}` command `{verification_command}` exited with {} (expected {expected_exit_code}, timed_out={}, build_ms={}, exec_ms={}).",
            cmd_res.exit_code, cmd_res.timed_out, cmd_res.build_ms, cmd_res.exec_ms
        ));
    }
    if let Some(parent) = evidence_file.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("[AUDIT_FAIL: EVIDENCE_DIR_ERR] {e}"))?;
    }
    let log_payload = format!(
        "AC_ID: {ac_id}\nCOMMAND: {verification_command}\nEXIT_CODE: {}\n[AC_TIMING] build_ms={} exec_ms={} split={}\n--- STDOUT ---\n{}\n--- STDERR ---\n{}\n",
        cmd_res.exit_code,
        cmd_res.build_ms,
        cmd_res.exec_ms,
        cmd_res.split_applied,
        cmd_res.stdout,
        cmd_res.stderr
    );
    fs::write(evidence_file, log_payload.as_bytes())
        .map_err(|e| format!("[AUDIT_FAIL: EVIDENCE_WRITE_ERR] {e}"))
}

/// Validates `task_contract.json.worktree_binding` (`WT-54` R4) without interfering with RFC-8785 `ExecutionBinding`.
pub fn validate_worktree_binding(
    repo_root: &Path,
    raw_val: &serde_json::Value,
) -> std::result::Result<(), String> {
    let binding: WorktreeBinding = serde_json::from_value(raw_val.clone())
        .map_err(|e| format!("Malformed worktree_binding payload: {e}"))?;
    if binding.worktree_root.trim().is_empty() || binding.worktree_root.contains("..") {
        return Err(
            "worktree_binding.worktree_root must be non-empty and free of `..`".to_string(),
        );
    }
    if binding.branch_name.trim().is_empty() {
        return Err("worktree_binding.branch_name must be non-empty".to_string());
    }
    let sha = binding.base_commit_sha.trim();
    let is_valid_sha = sha == "UNCOMMITTED_NON_GIT"
        || (sha.len() >= 7 && sha.chars().all(|c| c.is_ascii_hexdigit()));
    if !is_valid_sha {
        return Err(format!(
            "worktree_binding.base_commit_sha `{sha}` is not a valid commit hash"
        ));
    }
    if repo_root.join(".git").exists()
        && let Ok(out) = Command::new("git")
            .current_dir(repo_root)
            .args(["rev-parse", "--abbrev-ref", "HEAD"])
            .output()
        && out.status.success()
    {
        let current_branch = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !current_branch.is_empty()
            && current_branch != "HEAD"
            && current_branch != binding.branch_name.trim()
        {
            return Err(format!(
                "worktree_binding.branch_name (`{}`) != active git branch (`{current_branch}`)",
                binding.branch_name
            ));
        }
    }
    Ok(())
}

/// Derives `cargo test --doc ...` when `tokens` runs default/package/workspace tests (`RC-4`).
pub(crate) fn build_cargo_doctest_tokens(tokens: &[String]) -> Option<Vec<String>> {
    const EXCL: &[&str] = &[
        "--lib",
        "--bin",
        "--bins",
        "--test",
        "--tests",
        "--bench",
        "--benches",
        "--example",
        "--examples",
        "--all-targets",
    ];
    let dd = tokens
        .iter()
        .position(|t| t == "--")
        .unwrap_or(tokens.len());
    if tokens[..dd].iter().any(|t| {
        EXCL.contains(&t.as_str())
            || ["--bin=", "--test=", "--bench=", "--example="]
                .iter()
                .any(|p| t.starts_with(p))
    }) {
        return None;
    }
    let mut out = Vec::with_capacity(tokens.len() + 1);
    out.extend([tokens[0].clone(), tokens[1].clone(), "--doc".into()]);
    out.extend(tokens[2..].iter().cloned());
    Some(out)
}

/// Returns true when `--no-run --message-format=json` stdout contains a doc-testable library target.
pub(crate) fn has_doc_testable_lib_target(stdout: &str) -> bool {
    const KINDS: &[&str] = &["lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"];
    stdout
        .lines()
        .filter(|l| l.trim_start().starts_with('{'))
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .any(|v| {
            v.get("reason").and_then(|x| x.as_str()) == Some("compiler-artifact")
                && v.pointer("/target/kind")
                    .and_then(|k| k.as_array())
                    .is_some_and(|ks| {
                        ks.iter()
                            .any(|k| k.as_str().is_some_and(|s| KINDS.contains(&s)))
                    })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{AttestationProof, CiVerdict};

    #[test]
    fn test_pg_store_file_only_no_worktree_shadow_and_sql_proof_persistence() -> Result<()> {
        let unique = format!(
            "wt39_pg_store_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(&root)?;

        let run_git = |dir: &Path, args: &[&str]| -> Result<()> {
            let out = Command::new("git").arg("-C").arg(dir).args(args).output()?;
            if !out.status.success() {
                anyhow::bail!("git {args:?} failed");
            }
            Ok(())
        };
        run_git(&root, &["init", "-b", "main"])?;
        run_git(&root, &["config", "user.email", "test@harness.local"])?;
        run_git(&root, &["config", "user.name", "Harness Test"])?;
        fs::write(root.join("README.md"), "init\n")?;
        run_git(&root, &["add", "."])?;
        run_git(&root, &["commit", "-m", "chore: init"])?;

        let wt_dir = root.join(".worktrees").join("wt88-store");
        fs::create_dir_all(root.join(".worktrees"))?;
        run_git(
            &root,
            &[
                "worktree",
                "add",
                "-b",
                "feat/wt88-store",
                &wt_dir.to_string_lossy(),
            ],
        )?;

        let cfg = HarnessRuntimeConfig::for_repo_root(wt_dir.clone());
        assert_eq!(cfg.state_backend, StateBackend::FileOnly);
        let store = StateStore::new(&cfg);

        let tree = git_worktree::current_tree_digest(&wt_dir)?;
        let head = git_worktree::current_head_sha(&wt_dir)?;
        let card = WorktreeHarnessCardState {
            wt_id: "WT-88".to_string(),
            worktree_dir_name: "wt88-store".to_string(),
            branch_name: "feat/wt88-store".to_string(),
            allowed_crate_prefix: "crates/**,o'malley".to_string(),
            requires_db_test: true,
            lifecycle_state: "OWNER_SIGNED".to_string(),
            owner_signature_hash: "c".repeat(128),
            dbtest_proof: Some(AttestationProof {
                tree_digest: tree.clone(),
                head_sha: head.clone(),
                verified_at: "2026-12-13T00:00:00Z".to_string(),
            }),
            ci_proof: Some(AttestationProof {
                tree_digest: tree.clone(),
                head_sha: head.clone(),
                verified_at: "2026-12-13T00:01:00Z".to_string(),
            }),
            ci_verdict: Some(CiVerdict::RemoteCiPassed),
            owner_signed_tree_hash: Some(tree),
            sealed_head_sha: Some(head),
            ..Default::default()
        };

        store.upsert_card(&card)?;

        // Single-authority invariant: main_root gets the JSON; .worktrees/wt88-store MUST NOT!
        assert!(
            root.join("docs/reports/worktree_harness_state.json")
                .is_file()
        );
        assert!(
            !wt_dir
                .join("docs/reports/worktree_harness_state.json")
                .exists(),
            "Worktree shadow worktree_harness_state.json MUST NEVER be created"
        );

        let reloaded = store.load_cards()?;
        let found = reloaded
            .iter()
            .find(|c| c.wt_id == "WT-88")
            .ok_or_else(|| anyhow::anyhow!("WT-88 card missing after upsert"))?;
        assert!(found.dbtest_proof.is_some());
        assert_eq!(found.ci_verdict, Some(CiVerdict::RemoteCiPassed));
        assert!(found.dbtest_verified);
        assert!(found.cicd_verified);

        let sql = build_sync_worktree_card_sql(found);
        assert!(sql.contains("ON CONFLICT (project_id, wt_id) DO UPDATE"));
        assert!(sql.contains("o''malley"));
        assert!(sql.contains("owner_signed_tree_hash"));
        assert!(sql.contains("dbtest_proof"));
        assert!(sql.contains("ci_proof"));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_pg_store_stale_proof_projects_false_when_head_tree_moves() -> Result<()> {
        let unique = format!(
            "wt40_pg_store_stale_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(&root)?;

        let run_git = |dir: &Path, args: &[&str]| -> Result<()> {
            let out = Command::new("git").arg("-C").arg(dir).args(args).output()?;
            if !out.status.success() {
                anyhow::bail!("git {args:?} failed");
            }
            Ok(())
        };
        run_git(&root, &["init", "-b", "main"])?;
        run_git(&root, &["config", "user.email", "test@harness.local"])?;
        run_git(&root, &["config", "user.name", "Harness Test"])?;
        fs::write(root.join("README.md"), "init\n")?;
        run_git(&root, &["add", "."])?;
        run_git(&root, &["commit", "-m", "chore: init"])?;

        let wt_dir = root.join(".worktrees").join("wt89-stale");
        fs::create_dir_all(root.join(".worktrees"))?;
        run_git(
            &root,
            &[
                "worktree",
                "add",
                "-b",
                "feat/wt89-stale",
                &wt_dir.to_string_lossy(),
            ],
        )?;

        let old_tree = git_worktree::current_tree_digest(&wt_dir)?;
        let old_head = git_worktree::current_head_sha(&wt_dir)?;

        // Advance HEAD^{tree} in the worktree so old_tree becomes stale
        fs::write(wt_dir.join("moved.txt"), "new tree content\n")?;
        run_git(&wt_dir, &["add", "."])?;
        run_git(&wt_dir, &["commit", "-m", "feat: move HEAD tree"])?;

        let cfg = HarnessRuntimeConfig::for_repo_root(wt_dir);
        let store = StateStore::new(&cfg);
        let card = WorktreeHarnessCardState {
            wt_id: "WT-89".to_string(),
            worktree_dir_name: "wt89-stale".to_string(),
            branch_name: "feat/wt89-stale".to_string(),
            requires_db_test: true,
            lifecycle_state: "OWNER_SIGNED".to_string(),
            dbtest_verified: true,
            cicd_verified: true,
            dbtest_proof: Some(AttestationProof {
                tree_digest: old_tree.clone(),
                head_sha: old_head.clone(),
                verified_at: "2026-12-13T00:00:00Z".to_string(),
            }),
            ci_proof: Some(AttestationProof {
                tree_digest: old_tree,
                head_sha: old_head,
                verified_at: "2026-12-13T00:01:00Z".to_string(),
            }),
            ci_verdict: Some(CiVerdict::RemoteCiPassed),
            ..Default::default()
        };

        store.upsert_card(&card)?;
        let reloaded = store.load_cards()?;
        let found = reloaded
            .iter()
            .find(|c| c.wt_id == "WT-89")
            .ok_or_else(|| anyhow::anyhow!("WT-89 card missing after upsert"))?;
        assert!(!found.dbtest_verified);
        assert!(!found.cicd_verified);

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt48_jsonb_key_removal_valid_ledger_export_and_corrupt_defect_fail_closed() -> Result<()>
    {
        // R1.2: Cleared (None) proof keys must be stripped via JSONB `-` before `||`
        let card = WorktreeHarnessCardState {
            wt_id: "WT-48".to_string(),
            project_id: "harness-flow".to_string(),
            worktree_dir_name: "wt48-ssot".to_string(),
            branch_name: "feat/wt48-ssot".to_string(),
            requires_db_test: false,
            lifecycle_state: "PREPARED_LESSONS_INJECTED".to_string(),
            ..Default::default()
        };
        let sync_sql = build_sync_worktree_card_sql(&card);
        assert!(sync_sql.contains("- 'pre_sign_tree_hash'"));
        assert!(sync_sql.contains("- 'owner_signed_tree_hash'"));
        assert!(sync_sql.contains("- 'dbtest_proof'"));
        assert!(sync_sql.contains("- 'ci_proof' - 'ci_verdict'"));

        // R1.3: Markdown ledger export query must exclude SUPERSEDED/DEPRECATED lessons
        let export_sql = crate::learning_loop_engine::build_export_ledger_query_sql("harness-flow");
        assert!(export_sql.contains("AND validity_state = 'VALID'"));

        // R1.5: Task execution ledger risk_lane uses canonical `standard`, never `normal`
        let ledger_sql = build_sync_task_execution_ledger_sql(&card);
        assert!(ledger_sql.contains("'standard'"));
        assert!(!ledger_sql.contains("'normal'"));

        // R2.3: try_load_defect_registry fails closed on corrupt JSON instead of wiping defects
        let tmp = std::env::temp_dir().join("wt48_corrupt_defect_test");
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        fs::create_dir_all(tmp.join("docs/reports"))?;
        assert!(try_load_defect_registry(&tmp)?.is_empty());
        fs::write(
            tmp.join("docs/reports/defect_and_bug_registry.json"),
            "{not-valid-json",
        )?;
        assert!(try_load_defect_registry(&tmp).is_err());

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt60b_pg_executor_docker_probe_output_sanitization_and_fail_closed() {
        let pw = ["pg", "Sec99"].concat();
        let raw_err = format!("FATAL: {}://u:{}@127.0.0.1:5442/db", "postgres", pw);
        let err = PgExecutor::parse_docker_probe_output(false, b"ignored", raw_err.as_bytes())
            .unwrap_err();
        assert!(err.contains("FATAL:"));
        assert!(err.contains("[REDACTED]"));
        assert!(!err.contains(&pw));

        let ok = PgExecutor::parse_docker_probe_output(true, b"SET\n  42 \n\nSET\n99\n", b"")
            .expect("ok probe");
        assert_eq!(ok, "42\n99");
    }

    #[test]
    fn test_wt66_should_apply_workspace_test_threads() {
        let mk = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(should_apply_workspace_test_threads(&mk(&[
            "cargo",
            "test",
            "--workspace"
        ])));
        assert!(should_apply_workspace_test_threads(&mk(&[
            "CARGO.EXE",
            "test"
        ])));
        assert!(!should_apply_workspace_test_threads(&mk(&[
            "cargo",
            "clippy",
            "--workspace"
        ])));
        assert!(!should_apply_workspace_test_threads(&mk(&["git", "test"])));
        assert!(!should_apply_workspace_test_threads(&mk(&["cargo"])));
        assert!(!should_apply_workspace_test_threads(&mk(&[])));
    }

    #[test]
    fn test_wt71_resolve_contract_forbidden_paths_spec_exact_match_and_fail_closed() {
        let mk = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        // 1. harness-flow ALWAYS keeps bin/releases/** forbidden even if SPEC mentions it.
        assert_eq!(
            resolve_contract_forbidden_paths(
                true,
                &mk(&["bin/releases/**", "bin/releases/NRH-2.0.8"])
            ),
            vec!["bin/releases/**".to_string()]
        );
        // 2. Project repo keeps arch_doc_sync.rs protected by default and rejects wildcard bypasses.
        assert_eq!(
            resolve_contract_forbidden_paths(false, &mk(&[])),
            vec!["crates/nautilus-rust-node/src/bin/arch_doc_sync.rs".to_string()]
        );
        assert_eq!(
            resolve_contract_forbidden_paths(
                false,
                &mk(&["crates/**", "crates/nautilus-rust-node/**"])
            ),
            vec!["crates/nautilus-rust-node/src/bin/arch_doc_sync.rs".to_string()]
        );
        // 3. Project repo exempts arch_doc_sync.rs ONLY on exact normalized path match.
        assert!(
            resolve_contract_forbidden_paths(
                false,
                &mk(&["./crates\\nautilus-rust-node\\src\\bin\\arch_doc_sync.rs"])
            )
            .is_empty()
        );
    }

    #[test]
    fn test_wt75b_worktree_card_sql_persists_and_preserves_noca_config_pin_and_budget() {
        let card_pinned = WorktreeHarnessCardState {
            wt_id: "WT-75B".to_string(),
            project_id: "harness-flow".to_string(),
            config_pin_hash: Some("abcdef0123456789".to_string()),
            monotonic_budget: Some(4200),
            ..Default::default()
        };
        let sql_pinned = build_sync_worktree_card_sql(&card_pinned);
        assert!(sql_pinned.contains("\"config_pin_hash\":\"abcdef0123456789\""));
        assert!(sql_pinned.contains("\"monotonic_budget\":4200"));
        assert!(!sql_pinned.contains("- 'config_pin_hash'"));
        assert!(!sql_pinned.contains("- 'monotonic_budget'"));

        // Partial upsert with None must omit the keys from EXCLUDED and preserve persisted pin/budget
        let card_unpinned = WorktreeHarnessCardState {
            wt_id: "WT-75B".to_string(),
            project_id: "harness-flow".to_string(),
            config_pin_hash: None,
            monotonic_budget: None,
            ..Default::default()
        };
        let sql_unpinned = build_sync_worktree_card_sql(&card_unpinned);
        assert!(!sql_unpinned.contains("\"config_pin_hash\""));
        assert!(!sql_unpinned.contains("\"monotonic_budget\""));
        assert!(!sql_unpinned.contains("- 'config_pin_hash'"));
        assert!(!sql_unpinned.contains("- 'monotonic_budget'"));
    }

    #[cfg(windows)]
    #[test]
    fn test_wt75c_run_command_with_timeout_grandchild_inherited_handles_do_not_hang() -> Result<()>
    {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "harness_wt75c_pg_grandchild_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        let script = dir.join("spawn_grandchild.ps1");
        let pid_file = dir.join("grandchild.pid");
        fs::write(
            &script,
            format!(
                "Write-Output 'PG_CHILD_STDOUT_OK'\r\n\
                 [Console]::Error.WriteLine('PG_CHILD_STDERR_OK')\r\n\
                 $psi = New-Object System.Diagnostics.ProcessStartInfo\r\n\
                 $psi.FileName = 'ping.exe'\r\n\
                 $psi.Arguments = '-n 16 127.0.0.1'\r\n\
                 $psi.UseShellExecute = $false\r\n\
                 $p = [System.Diagnostics.Process]::Start($psi)\r\n\
                 Set-Content -Path '{}' -Value $p.Id\r\n",
                pid_file.display()
            ),
        )?;
        let cmd = format!(
            "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\"",
            script.display()
        );
        let started = std::time::Instant::now();
        let res = run_command_with_timeout(&dir, &cmd, 15)?;
        let elapsed = started.elapsed();
        if let Ok(raw_pid) = fs::read_to_string(&pid_file)
            && !raw_pid.trim().is_empty()
        {
            let _status = Command::new("taskkill")
                .args(["/PID", raw_pid.trim(), "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _cleanup = fs::remove_dir_all(&dir);
        assert!(!res.timed_out);
        assert_eq!(res.exit_code, 0);
        assert!(
            res.stdout.contains("PG_CHILD_STDOUT_OK"),
            "stdout was: {}",
            res.stdout
        );
        assert!(
            res.stderr.contains("PG_CHILD_STDERR_OK"),
            "stderr was: {}",
            res.stderr
        );
        assert!(
            elapsed < std::time::Duration::from_secs(9),
            "run_command_with_timeout blocked {elapsed:?} waiting for detached grandchild handle EOF"
        );

        // Verify timed-out command enforces exit_code == -1 and timed_out == true
        // using native `curl` against a silent loopback listener (avoids killing cold-starting
        // `powershell.exe` mid-CLR/AMSI init under Windows CPU load).
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accepted_bg = std::sync::Arc::clone(&accepted);
        let hold_handle = std::thread::spawn(move || {
            if let Ok((mut stream, _addr)) = listener.accept() {
                accepted_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 256];
                while std::io::Read::read(&mut stream, &mut buf).unwrap_or(0) > 0 {}
            }
        });
        let curl_cmd = format!("curl -sS http://127.0.0.1:{port}/wt75c_timeout");
        let timeout_res = run_command_with_timeout(std::env::temp_dir().as_path(), &curl_cmd, 1)?;
        if !accepted.load(std::sync::atomic::Ordering::SeqCst) {
            let _wake = std::net::TcpStream::connect(("127.0.0.1", port));
        }
        let _join = hold_handle.join();
        assert!(
            timeout_res.timed_out,
            "expected curl against silent loopback listener to time out at 1s"
        );
        assert_eq!(
            timeout_res.exit_code, -1,
            "timed-out run_command_with_timeout must report exit_code == -1"
        );
        Ok(())
    }

    #[test]
    fn test_wt78a_resolve_behavioral_ac_timeout_secs_bounds_and_fail_closed() {
        assert_eq!(
            resolve_behavioral_ac_timeout_secs(None),
            Ok(DEFAULT_BEHAVIORAL_AC_TIMEOUT_SECS)
        );
        assert_eq!(resolve_behavioral_ac_timeout_secs(Some("")), Ok(300));
        assert_eq!(resolve_behavioral_ac_timeout_secs(Some("   ")), Ok(300));
        assert_eq!(resolve_behavioral_ac_timeout_secs(Some("30")), Ok(30));
        assert_eq!(resolve_behavioral_ac_timeout_secs(Some("600")), Ok(600));
        assert_eq!(resolve_behavioral_ac_timeout_secs(Some("900")), Ok(900));
        for bad in [
            "0",
            "29",
            "901",
            "-10",
            "abc",
            "300s",
            "9999999999999999999999",
        ] {
            let err = resolve_behavioral_ac_timeout_secs(Some(bad))
                .expect_err(&format!("must reject invalid timeout `{bad}`"));
            assert!(err.contains("INVALID_AC_TIMEOUT"), "got: {err}");
        }
    }
}
