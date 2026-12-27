//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: R1 Staging E2E bounded runtime soak gate (15..=20s) for downstream trading worktrees
//! @q2_coupling: Upstream(lifecycle.rs::run_pre_sign_audit) -> Downstream(config.rs, pg_store.rs, runtime_gates.rs, telemetry_soak_gate.rs, universal_gates.rs, vault_crypto.rs)
//! @q3_bounds: Duration 15..=20s; isolated soak port != live port; NAUTILUS_LIVE_ORDERS_ENABLED=false; TELEGRAM_BROADCAST_ENABLED=false; SQL statement_timeout=2000ms + LIMIT; fail-closed Vault/git/HTTP/DB; RAII ChildGuard Drop cleanup
//! @q4_test: crates/nautilus-rust-harness/src/runtime_soak_gate.rs::test_wt58b_soak_bounds_http_sql_vault_and_guard_invariants

use crate::config::{HarnessRuntimeConfig, PgConnectionConfig};
use crate::learning_release::parse_cargo_artifact_executable;
use crate::pg_store::PgExecutor;
use crate::runtime_gates::{send_bounded_http_request, validate_bounded_sql_query};
use crate::telemetry_soak_gate::record_gate_history_event;
use crate::universal_gates::{AuditFinding, FindingSeverity};
use crate::vault_crypto::read_all_vault_secrets_with_root;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default isolated HTTP port for Staging E2E runtime soak (never collides with live `:8089`).
pub const DEFAULT_SOAK_PORT: u16 = 18089;
/// Default live observability HTTP port reserved for production node.
pub const DEFAULT_LIVE_OBSERVABILITY_PORT: u16 = 8089;
/// Default Docker container name for TimescaleDB log inspection.
pub const DEFAULT_TIMESCALE_CONTAINER: &str = "nautilus-rust-v2-timescale";
/// Mandatory non-live execution role enforced on all Staging E2E soak runs.
pub const SOAK_NODE_ROLE: &str = "RESEARCH_SHADOW_WORKER";
/// Maximum bytes retained per stream while draining child stdout/stderr pipes to EOF (`512 KiB`).
pub const MAX_SOAK_LOG_CAPTURE_BYTES: usize = 512 * 1024;

/// Returns `true` when changed paths touch soak-critical trading runtime crates or SQL migrations.
pub fn diff_requires_runtime_soak(changed: &[String]) -> bool {
    const PREFIXES: [&str; 5] = [
        "crates/nautilus-rust-node/",
        "crates/module-a-data-plane/",
        "crates/module-d-telemetry/",
        "crates/module-e-risk-recon/",
        "sql/",
    ];
    changed.iter().any(|p| {
        let normalized = p.trim().replace('\\', "/");
        let stripped = normalized.trim_start_matches("./");
        PREFIXES.iter().any(|pre| stripped.starts_with(pre))
    })
}

/// Validates that `session_id` has the `harness_soak_` prefix and strictly safe ASCII `[a-z0-9_]` characters.
pub fn is_valid_soak_session_id(session_id: &str) -> bool {
    let Some(suffix) = session_id.strip_prefix("harness_soak_") else {
        return false;
    };
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Configuration parameters for a bounded Staging E2E Runtime Soak run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoakGateConfig {
    /// Worktree identifier (`WT-X`).
    pub wt_id: String,
    /// Isolated soak session and node identifier (`harness_soak_<slug>`).
    pub session_id: String,
    /// Isolated HTTP observability port for the soak node (default `18089`).
    pub port: u16,
    /// Reserved live observability port that soak must never collide with (default `8089`).
    pub live_port: u16,
    /// Bounded soak execution duration in seconds (`15..=20`).
    pub duration_secs: u64,
    /// Node execution role (`RESEARCH_SHADOW_WORKER`, never `LIVE_UNIFIED_HOT_PATH` on shared DB).
    pub node_role: String,
    /// Must always be `false` during soak.
    pub live_orders_enabled: bool,
    /// Must always be `false` during soak.
    pub telegram_broadcast_enabled: bool,
    /// Whether the soak shares the live PostgreSQL instance (`:5442`).
    pub shared_live_db: bool,
    /// Parameterized TimescaleDB Docker container name for log inspection.
    pub timescale_container: String,
    /// Non-empty ephemeral operator unlock token arming `/api/cash_flow` authentication.
    pub operator_unlock_token: String,
}

/// Outcome of `execute_bounded_runtime_soak_gate` (`WT-58B` R1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoakGateReport {
    /// True iff build, HTTP health JSON, auth probe, log scan, DB drift check, and cleanup passed.
    pub passed: bool,
    /// Fail-closed machine-readable block code when `!passed`.
    pub blocked_code: Option<String>,
    /// Concise diagnostic summary.
    pub summary: String,
    /// Count of temporary soak rows cleaned from `:5442`.
    pub cleaned_rows: usize,
}

/// Converts a `SoakGateReport` into a fail-closed `AuditFinding` bound to `127.0.0.1:{port}`.
pub fn soak_report_to_finding(r: SoakGateReport, port: u16) -> AuditFinding {
    let sev = if r.passed {
        FindingSeverity::Verified
    } else {
        FindingSeverity::Blocked
    };
    let default_id = if r.passed {
        "RUNTIME_SOAK_VERIFIED"
    } else {
        "RUNTIME_SOAK_ANOMALY_DETECTED"
    };
    AuditFinding {
        severity: sev,
        rule_id: r.blocked_code.unwrap_or_else(|| default_id.to_string()),
        location: format!("127.0.0.1:{port}"),
        message: r.summary,
        waiver_ticket: None,
    }
}

#[derive(Debug, Clone)]
struct SoakCapture {
    health_status: u16,
    health_body: String,
    health_transport_err: Option<String>,
    cf_status: u16,
    cf_body: String,
    cf_transport_err: Option<String>,
    child_exited_early: Option<i32>,
    proc_logs: String,
    db_logs: String,
    live_prod_drift: usize,
    cleaned_rows: usize,
}

trait SoakRunner {
    fn execute_soak(&self, cfg: &SoakGateConfig) -> Result<SoakCapture>;
}

/// Enforces all 7 fail-closed safety bounds before spawning a soak process.
pub fn validate_soak_bounds(
    cfg: &SoakGateConfig,
) -> std::result::Result<(), (&'static str, String)> {
    if !(15..=20).contains(&cfg.duration_secs) {
        return Err((
            "RUNTIME_SOAK_INVALID_BOUNDS",
            format!("Duration {}s outside 15..=20s.", cfg.duration_secs),
        ));
    }
    if cfg.port == 0 || cfg.port == cfg.live_port {
        return Err((
            "RUNTIME_SOAK_LIVE_PORT_COLLISION",
            format!(
                "Invalid soak port {} (reserved live port {}).",
                cfg.port, cfg.live_port
            ),
        ));
    }
    if cfg.live_orders_enabled {
        return Err((
            "RUNTIME_SOAK_LIVE_ORDERS_FORBIDDEN",
            "NAUTILUS_LIVE_ORDERS_ENABLED must be false.".into(),
        ));
    }
    if cfg.telegram_broadcast_enabled {
        return Err((
            "RUNTIME_SOAK_TELEGRAM_FORBIDDEN",
            "TELEGRAM_BROADCAST_ENABLED must be false.".into(),
        ));
    }
    if cfg.shared_live_db && !cfg.node_role.eq_ignore_ascii_case(SOAK_NODE_ROLE) {
        return Err((
            "RUNTIME_SOAK_LIVE_ROLE_COLLISION",
            format!(
                "Refusing non-soak role `{}` on shared DB (must be `{SOAK_NODE_ROLE}`).",
                cfg.node_role
            ),
        ));
    }
    if !is_valid_soak_session_id(&cfg.session_id) {
        return Err((
            "RUNTIME_SOAK_INVALID_SESSION_ID",
            format!("Invalid soak session_id `{}`.", cfg.session_id),
        ));
    }
    if cfg.operator_unlock_token.trim().is_empty() {
        return Err((
            "RUNTIME_SOAK_INVALID_UNLOCK_TOKEN",
            "NAUTILUS_OPERATOR_UNLOCK_TOKEN must be non-empty during soak.".into(),
        ));
    }
    Ok(())
}

/// Scans combined soak process and database logs for fatal runtime/auth/clock anomalies.
pub fn scan_soak_logs(logs: &str) -> Option<String> {
    const BAD: [&str; 7] = [
        "ClockDrift",
        "password authentication failed",
        "639.90",
        "90005.0",
        "FATAL",
        " ERROR ",
        "ERROR:",
    ];
    for line in logs.lines() {
        let trimmed = line.trim();
        if let Some(needle) = BAD.iter().find(|n| trimmed.contains(**n)) {
            return Some(format!(
                "Soak anomaly `{needle}`: {}",
                trimmed.chars().take(120).collect::<String>()
            ));
        }
    }
    None
}

/// Validates L4 HTTP health JSON (`status == "OK"`) and unauthenticated `/api/cash_flow` auth discrimination.
pub fn validate_soak_http(
    health_status: u16,
    health_body: &str,
    cf_status: u16,
    cf_body: &str,
) -> std::result::Result<(), (&'static str, String)> {
    if health_status == 0 {
        return Err((
            "RUNTIME_SOAK_HEALTH_TRANSPORT_ERROR",
            "GET /api/health failed to connect or read HTTP response (status=0).".into(),
        ));
    }
    if health_status != 200 {
        return Err((
            "RUNTIME_SOAK_HEALTH_FAIL",
            format!("GET /api/health returned HTTP {health_status}."),
        ));
    }
    let parsed: serde_json::Value = serde_json::from_str(health_body).map_err(|err| {
        (
            "RUNTIME_SOAK_HEALTH_PAYLOAD_INVALID",
            format!("GET /api/health returned invalid JSON: {err}"),
        )
    })?;
    let status_ok = parsed
        .get("status")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("OK"));
    if !status_ok {
        return Err((
            "RUNTIME_SOAK_HEALTH_PAYLOAD_INVALID",
            format!(
                "GET /api/health JSON missing status=\"OK\": {}",
                health_body.chars().take(120).collect::<String>()
            ),
        ));
    }
    if cf_status == 0 {
        return Err((
            "RUNTIME_SOAK_AUTH_TRANSPORT_ERROR",
            "POST /api/cash_flow failed to connect or read HTTP response (status=0).".into(),
        ));
    }
    if !matches!(cf_status, 401 | 403) {
        return Err((
            "RUNTIME_SOAK_AUTH_FAIL_OPEN",
            format!("POST /api/cash_flow unauthenticated returned HTTP {cf_status}."),
        ));
    }
    if cf_body.contains("DASHBOARD_UI_DISABLED") {
        return Err((
            "RUNTIME_SOAK_UI_DISABLED_FALSE_403",
            "403 caused by DASHBOARD_UI_DISABLED rather than auth enforcement.".into(),
        ));
    }
    Ok(())
}

/// Builds bounded L3 SQL checking `live_production` session drift inside a `2000ms` transaction timeout.
pub fn build_soak_drift_sql(window_secs: u64) -> Result<String> {
    if window_secs == 0 || window_secs > 300 {
        anyhow::bail!(
            "[RUNTIME_SOAK_INVALID_SQL_WINDOW] Drift window `{window_secs}`s outside 1..=300s."
        );
    }
    let sql = format!(
        "BEGIN; SET LOCAL statement_timeout = '2000ms'; SELECT (COALESCE((SELECT COUNT(*) FROM (SELECT 1 FROM public.rejected_signals WHERE session_id='live_production' AND created_at>=NOW()-INTERVAL '{window_secs} seconds' LIMIT 1000) s1),0)+COALESCE((SELECT COUNT(*) FROM (SELECT 1 FROM public.strategy_sessions WHERE session_id='live_production' AND updated_at>=NOW()-INTERVAL '{window_secs} seconds' LIMIT 1000) s2),0))::text; COMMIT;"
    );
    if let Err(err) = validate_bounded_sql_query(&sql) {
        anyhow::bail!("{err}");
    }
    Ok(sql)
}

/// Builds bounded L3 SQL cleaning temporary `harness_soak_*` rows inside a `2000ms` transaction timeout.
pub fn build_soak_cleanup_sql(session_id: &str) -> Result<String> {
    if !is_valid_soak_session_id(session_id) {
        anyhow::bail!(
            "[RUNTIME_SOAK_INVALID_SESSION_ID] Refusing cleanup SQL for invalid session_id `{session_id}`."
        );
    }
    let sql = format!(
        "BEGIN; SET LOCAL statement_timeout = '2000ms'; WITH d1 AS (DELETE FROM public.rejected_signals WHERE ctid IN (SELECT ctid FROM public.rejected_signals WHERE session_id='{session_id}' LIMIT 10000) RETURNING 1), d2 AS (DELETE FROM public.strategy_sessions WHERE ctid IN (SELECT ctid FROM public.strategy_sessions WHERE session_id='{session_id}' LIMIT 10000) RETURNING 1) SELECT ((SELECT COUNT(*) FROM d1)+(SELECT COUNT(*) FROM d2))::text; COMMIT;"
    );
    if let Err(err) = validate_bounded_sql_query(&sql) {
        anyhow::bail!("{err}");
    }
    Ok(sql)
}

/// Parses exact single numeric row from `psql -t -A` output after filtering `BEGIN`/`SET`/`COMMIT` tags.
pub fn parse_soak_count_sql_output(raw: &str) -> Result<usize> {
    let data_lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !matches!(*line, "BEGIN" | "SET" | "COMMIT"))
        .collect();
    if data_lines.len() != 1 {
        anyhow::bail!(
            "[RUNTIME_SOAK_SQL_OUTPUT_INVALID] Expected exactly 1 numeric row, got {} line(s): `{}`",
            data_lines.len(),
            raw.trim()
        );
    }
    data_lines[0].parse::<usize>().with_context(|| {
        format!(
            "[RUNTIME_SOAK_SQL_OUTPUT_INVALID] Non-numeric SQL count `{}`",
            data_lines[0]
        )
    })
}

/// Fail-closed Vault loader decrypting `vault_root/vault.enc` for soak child process injection.
pub fn load_soak_vault_envs(vault_root: &Path) -> Result<BTreeMap<String, String>> {
    let vault_file = vault_root.join("vault.enc");
    if !vault_file.is_file() {
        anyhow::bail!(
            "[RUNTIME_SOAK_VAULT_MISSING] Required Vault file not found at `{}`.",
            vault_file.display()
        );
    }
    let mut envs =
        read_all_vault_secrets_with_root(&vault_file, vault_root).with_context(|| {
            format!(
                "[RUNTIME_SOAK_VAULT_DECRYPT_FAIL] Failed decrypting `{}`",
                vault_file.display()
            )
        })?;
    envs.insert("AK_VAULT_ENFORCE_STAGE0".into(), "1".into());
    envs.insert("AK_VAULT_INJECTED".into(), "1".into());
    envs.insert(
        "AK_VAULT_SOURCE".into(),
        vault_file.to_string_lossy().into_owned(),
    );
    Ok(envs)
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

/// Redacts embedded URI credentials (scheme + authority), key-value credential pairs,
/// bearer authorization tokens, and compact or spaced JSON secret values (`SPEC_WT64` R4).
pub fn redact_soak_log_secrets(raw: &str) -> String {
    let mut cleaned = Vec::new();
    let mut mask_next = false;
    for tok in raw.split_whitespace() {
        if mask_next {
            cleaned.push("***".to_string());
            mask_next = false;
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if lower == "bearer" {
            cleaned.push("Bearer".to_string());
            mask_next = true;
            continue;
        }
        if let Some((scheme, rest)) = tok.split_once("://")
            && let Some((_, host_and_path)) = rest.rsplit_once('@')
        {
            cleaned.push(format!("{scheme}://***@{host_and_path}"));
            continue;
        }
        if let Some((k, _)) = tok.split_once('=')
            && ["password", "secret", "token", "api_key"]
                .iter()
                .any(|kw| k.to_ascii_lowercase().contains(kw))
        {
            cleaned.push(format!("{k}=***"));
            continue;
        }
        if let Some((k, v)) = tok.split_once(':')
            && ["\"password\"", "\"secret\"", "\"token\"", "\"api_key\""]
                .iter()
                .any(|kw| k.to_ascii_lowercase().contains(kw))
        {
            if v.is_empty() {
                cleaned.push(format!("{k}:"));
                mask_next = true;
            } else {
                cleaned.push(format!("{k}:\"***\""));
            }
            continue;
        }
        cleaned.push(tok.to_string());
    }
    cleaned.join(" ")
}

/// Formats a bounded (`<= max_chars`), secret-redacted tail of soak child logs (`SPEC_WT64` R4).
pub fn format_redacted_soak_log_tail(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let non_empty: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.is_empty() {
        return String::new();
    }
    let joined = non_empty.join(" | ");
    let redacted = redact_soak_log_secrets(&joined);
    let total_chars = redacted.chars().count();
    if total_chars <= max_chars {
        redacted
    } else {
        redacted
            .chars()
            .skip(total_chars.saturating_sub(max_chars))
            .collect()
    }
}

/// Builds the authoritative environment map for the `nautilus-rust-node` soak child process.
/// Safety overrides ALWAYS take precedence over decrypted Vault values.
pub fn build_soak_child_env(
    cfg: &SoakGateConfig,
    vault_envs: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut envs = vault_envs.clone();
    for host_key in ["POSTGRES_HOST", "TIMESCALE_HOST", "REDIS_HOST"] {
        if envs.get(host_key).is_none_or(|v| !is_loopback_host(v)) {
            envs.insert(host_key.to_string(), "127.0.0.1".to_string());
        }
    }
    let overrides = [
        ("NAUTILUS_EXECUTION_MODE", "DAEMON".to_string()),
        ("NAUTILUS_NODE_ID", cfg.session_id.clone()),
        ("NAUTILUS_NODE_ROLE", SOAK_NODE_ROLE.to_string()),
        ("NAUTILUS_OBSERVABILITY_PORT", cfg.port.to_string()),
        ("NAUTILUS_DASHBOARD_ENABLED", "true".to_string()),
        ("NAUTILUS_DASHBOARD_UI_ENABLED", "true".to_string()),
        (
            "NAUTILUS_OPERATOR_UNLOCK_TOKEN",
            cfg.operator_unlock_token.clone(),
        ),
        ("NAUTILUS_LIVE_ORDERS_ENABLED", "false".to_string()),
        ("TELEGRAM_BROADCAST_ENABLED", "false".to_string()),
        ("NAUTILUS_SESSION_ID", cfg.session_id.clone()),
        ("NAUTILUS_STAGING_SOAK", "1".to_string()),
        ("NAUTILUS_VERIFY_LIVE_TCP", "1".to_string()),
        ("POSTGRES_PORT", "5442".to_string()),
        ("TIMESCALE_PORT", "5443".to_string()),
        ("TIMESCALEDB_PORT", "5443".to_string()),
        ("REDIS_PORT", "6389".to_string()),
    ];
    for (k, v) in overrides {
        envs.insert(k.to_string(), v);
    }
    envs
}

fn drain_pipe_bounded<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut retained = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(max_bytes.saturating_sub(retained.len()));
                retained.extend_from_slice(&chunk[..take]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                eprintln!("⚠️ [SOAK_PIPE_DRAIN_WARN] {err}");
                break;
            }
        }
    }
    retained
}

/// RAII child process guard guaranteeing concurrent pipe draining, termination, and OS reaping (`L5_FAIL_CLOSED`).
pub struct SoakChildGuard {
    child: Option<Child>,
    stdout_reader: Option<JoinHandle<Vec<u8>>>,
    stderr_reader: Option<JoinHandle<Vec<u8>>>,
}

impl SoakChildGuard {
    /// Wraps a spawned child process, spawning bounded pipe drainer threads so OS pipe buffers never deadlock.
    pub fn new(mut child: Child) -> Self {
        let stdout_reader = child
            .stdout
            .take()
            .map(|out| thread::spawn(move || drain_pipe_bounded(out, MAX_SOAK_LOG_CAPTURE_BYTES)));
        let stderr_reader = child
            .stderr
            .take()
            .map(|err| thread::spawn(move || drain_pipe_bounded(err, MAX_SOAK_LOG_CAPTURE_BYTES)));
        Self {
            child: Some(child),
            stdout_reader,
            stderr_reader,
        }
    }

    /// Non-blocking check whether the child has already exited.
    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(None),
        }
    }

    /// Explicitly terminates the child, joins both pipe drainer threads, and disarms the `Drop` guard.
    pub fn finish_and_collect(mut self) -> Result<Output> {
        let mut child = self.child.take().ok_or_else(|| {
            anyhow::anyhow!("[RUNTIME_SOAK_CHILD_TAKEN] Soak child handle already consumed.")
        })?;
        if let Err(err) = child.kill() {
            eprintln!("⚠️ [SOAK_KILL_WARN] {err}");
        }
        let status = child
            .wait()
            .context("[RUNTIME_SOAK_CHILD_WAIT_FAIL] Failed waiting for soak child exit")?;
        let stdout = match self.stdout_reader.take() {
            Some(handle) => handle.join().map_err(|_| {
                anyhow::anyhow!("[RUNTIME_SOAK_PIPE_PANIC] stdout drainer thread panicked")
            })?,
            None => Vec::new(),
        };
        let stderr = match self.stderr_reader.take() {
            Some(handle) => handle.join().map_err(|_| {
                anyhow::anyhow!("[RUNTIME_SOAK_PIPE_PANIC] stderr drainer thread panicked")
            })?,
            None => Vec::new(),
        };
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }
}

impl Drop for SoakChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Err(err) = child.kill() {
                eprintln!("⚠️ [SOAK_DROP_KILL_WARN] {err}");
            }
            if let Err(err) = child.wait() {
                eprintln!("⚠️ [SOAK_DROP_WAIT_WARN] {err}");
            }
        }
        if let Some(Err(_)) = self.stdout_reader.take().map(JoinHandle::join) {
            eprintln!("⚠️ [SOAK_DROP_STDOUT_JOIN_WARN] stdout drainer thread panicked");
        }
        if let Some(Err(_)) = self.stderr_reader.take().map(JoinHandle::join) {
            eprintln!("⚠️ [SOAK_DROP_STDERR_JOIN_WARN] stderr drainer thread panicked");
        }
    }
}

fn fail_soak(code: &str, summary: String, cleaned_rows: usize) -> SoakGateReport {
    SoakGateReport {
        passed: false,
        blocked_code: Some(code.to_string()),
        summary,
        cleaned_rows,
    }
}

fn evaluate_soak_with_runner(
    cfg: &SoakGateConfig,
    runner: &dyn SoakRunner,
) -> Result<SoakGateReport> {
    if let Err((code, summary)) = validate_soak_bounds(cfg) {
        return Ok(fail_soak(code, summary, 0));
    }
    let cap = runner.execute_soak(cfg)?;
    if let Some(exit_code) = cap.child_exited_early {
        let tail = format_redacted_soak_log_tail(&cap.proc_logs, 320);
        let mut summary = format!(
            "Soak child exited prematurely (code={exit_code}) before completing {}s soak window.",
            cfg.duration_secs
        );
        if !tail.is_empty() {
            summary.push_str(&format!(" tail={tail}"));
        }
        return Ok(fail_soak(
            "RUNTIME_SOAK_PREMATURE_EXIT",
            summary,
            cap.cleaned_rows,
        ));
    }
    if let Err((code, mut summary)) = validate_soak_http(
        cap.health_status,
        &cap.health_body,
        cap.cf_status,
        &cap.cf_body,
    ) {
        if code == "RUNTIME_SOAK_HEALTH_TRANSPORT_ERROR"
            && let Some(err) = cap.health_transport_err.as_deref()
        {
            summary.push_str(&format!(" last_err={err}"));
        } else if code == "RUNTIME_SOAK_AUTH_TRANSPORT_ERROR"
            && let Some(err) = cap.cf_transport_err.as_deref()
        {
            summary.push_str(&format!(" last_err={err}"));
        }
        return Ok(fail_soak(code, summary, cap.cleaned_rows));
    }
    if let Some(anomaly) = scan_soak_logs(&format!("{}\n{}", cap.proc_logs, cap.db_logs)) {
        return Ok(fail_soak(
            "RUNTIME_SOAK_ANOMALY_DETECTED",
            anomaly,
            cap.cleaned_rows,
        ));
    }
    if cap.live_prod_drift > 0 {
        let msg = format!(
            "{} live_production row(s) written during `{}`.",
            cap.live_prod_drift, cfg.session_id
        );
        return Ok(fail_soak(
            "SOAK_SESSION_ID_HARDCODE_DRIFT",
            msg,
            cap.cleaned_rows,
        ));
    }
    Ok(SoakGateReport {
        passed: true,
        blocked_code: None,
        summary: format!(
            "{}s soak :{} PASS (health_len={}, cf={}, cleaned={}).",
            cfg.duration_secs,
            cfg.port,
            cap.health_body.len(),
            cap.cf_status,
            cap.cleaned_rows
        ),
        cleaned_rows: cap.cleaned_rows,
    })
}

fn parse_env_port(env_name: &str, raw: Option<&str>, default_port: u16) -> Result<u16> {
    let Some(raw_val) = raw else {
        return Ok(default_port);
    };
    let trimmed = raw_val.trim();
    let port = trimmed.parse::<u16>().map_err(|_| {
        anyhow::anyhow!(
            "[RUNTIME_SOAK_INVALID_PORT_ENV] Invalid `{env_name}` value `{trimmed}` (expected 1..=65535)."
        )
    })?;
    if port == 0 {
        anyhow::bail!(
            "[RUNTIME_SOAK_INVALID_PORT_ENV] Invalid `{env_name}` value `0` (expected 1..=65535)."
        );
    }
    Ok(port)
}

fn parse_env_non_empty(env_name: &str, raw: Option<&str>, default_val: &str) -> Result<String> {
    let Some(raw_val) = raw else {
        return Ok(default_val.to_string());
    };
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        anyhow::bail!("[RUNTIME_SOAK_INVALID_ENV] `{env_name}` must not be empty.");
    }
    Ok(trimmed.to_string())
}

fn epoch_secs_from_time(now: SystemTime) -> Result<u64> {
    let dur = now.duration_since(UNIX_EPOCH).with_context(
        || "[RUNTIME_SOAK_SYSTEM_CLOCK_ERROR] System clock is earlier than UNIX_EPOCH",
    )?;
    Ok(dur.as_secs())
}

fn read_env_opt(env_name: &str) -> Result<Option<String>> {
    match std::env::var(env_name) {
        Ok(val) => Ok(Some(val)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("[RUNTIME_SOAK_INVALID_ENV] `{env_name}` contains non-UTF-8 characters.")
        }
    }
}

fn finalize_with_guaranteed_cleanup<T, F>(primary: Result<T>, cleanup: F) -> Result<(T, usize)>
where
    F: FnOnce() -> Result<usize>,
{
    let cleanup_res = cleanup();
    match (primary, cleanup_res) {
        (Ok(val), Ok(cleaned)) => Ok((val, cleaned)),
        (Ok(_), Err(clean_err)) => Err(clean_err),
        (Err(primary_err), Ok(_)) => Err(primary_err),
        (Err(primary_err), Err(clean_err)) => {
            eprintln!("⚠️ [RUNTIME_SOAK_CLEANUP_SECONDARY_WARN] {clean_err:#}");
            Err(primary_err)
        }
    }
}

struct SoakPollResult {
    health_status: u16,
    health_body: String,
    health_transport_err: Option<String>,
    cf_status: u16,
    cf_body: String,
    cf_transport_err: Option<String>,
    child_exited_early: Option<i32>,
}

fn run_soak_poll_loop<W, H>(
    limit: Duration,
    poll_interval: Duration,
    h_req: &[u8],
    cf_req: &[u8],
    mut try_wait_fn: W,
    mut http_fn: H,
) -> SoakPollResult
where
    W: FnMut() -> Option<i32>,
    H: FnMut(&[u8]) -> Result<(u16, String)>,
{
    let started = Instant::now();
    let (mut hc, mut hb, mut cfc, mut cfb) = (0u16, String::new(), 0u16, String::new());
    let (mut last_health_err, mut last_cf_err): (Option<String>, Option<String>) = (None, None);
    let mut child_exited_early: Option<i32> = None;
    while started.elapsed() < limit {
        if let Some(code) = try_wait_fn() {
            child_exited_early = Some(code);
            break;
        }
        if hc != 200 {
            match http_fn(h_req) {
                Ok((c, b)) => {
                    (hc, hb) = (c, b);
                    last_health_err = None;
                }
                Err(err) => {
                    last_health_err = Some(err.to_string());
                }
            }
        }
        if hc == 200 && cfc == 0 {
            match http_fn(cf_req) {
                Ok((c, b)) => {
                    (cfc, cfb) = (c, b);
                    last_cf_err = None;
                }
                Err(err) => {
                    last_cf_err = Some(err.to_string());
                }
            }
        }
        // Bounded poll interval inside explicit 15..=20s deadline loop.
        #[allow(clippy::disallowed_methods)]
        thread::sleep(poll_interval);
    }
    SoakPollResult {
        health_status: hc,
        health_body: hb,
        health_transport_err: last_health_err,
        cf_status: cfc,
        cf_body: cfb,
        cf_transport_err: last_cf_err,
        child_exited_early,
    }
}

struct LiveSoakRunner<'a> {
    wt_dir: &'a Path,
    pg_cfg: &'a PgConnectionConfig,
    vault_root: PathBuf,
}

impl LiveSoakRunner<'_> {
    fn count_sql(&self, sql: &str, ctx: &str) -> Result<usize> {
        let raw = PgExecutor::new(self.pg_cfg.clone())
            .exec_sql(sql)
            .with_context(|| ctx.to_string())?;
        parse_soak_count_sql_output(&raw).with_context(|| ctx.to_string())
    }

    fn run_guaranteed_cleanup(&self, session_id: &str) -> Result<usize> {
        let clean_sql = build_soak_cleanup_sql(session_id)?;
        self.count_sql(&clean_sql, "[RUNTIME_SOAK_CLEANUP_FAIL]")
    }
}

impl SoakRunner for LiveSoakRunner<'_> {
    fn execute_soak(&self, cfg: &SoakGateConfig) -> Result<SoakCapture> {
        let mut build_cmd = Command::new("cargo");
        build_cmd.current_dir(self.wt_dir).args([
            "build",
            "--bin",
            "nautilus-rust-node",
            "--message-format=json-render-diagnostics",
        ]);
        let out = crate::process_io::run_command_file_captured(
            &mut build_cmd,
            crate::process_io::FileCaptureOptions::simple(
                crate::process_io::StreamCapture::File,
                crate::process_io::StreamCapture::File,
            ),
            |_| {},
        )
        .context("[RUNTIME_SOAK_BUILD_SPAWN_FAIL] Failed spawning cargo build")?;
        if !out.status.success() {
            anyhow::bail!(
                "[RUNTIME_SOAK_BUILD_FAIL] {}",
                String::from_utf8_lossy(&out.stderr)
                    .chars()
                    .take(240)
                    .collect::<String>()
            );
        }
        let build_stdout = String::from_utf8(out.stdout)
            .context("[RUNTIME_SOAK_BUILD_FAIL] cargo build emitted non-UTF-8 JSON diagnostics")?;
        let bin = parse_cargo_artifact_executable(&build_stdout, "nautilus-rust-node")
            .context("[RUNTIME_SOAK_BINARY_MISSING] Failed resolving Cargo artifact executable")?;
        if !bin.is_file() {
            anyhow::bail!("[RUNTIME_SOAK_BINARY_MISSING] `{}`", bin.display());
        }
        let since = epoch_secs_from_time(SystemTime::now())?;
        let vault_envs = load_soak_vault_envs(&self.vault_root)?;
        let mut child_envs = build_soak_child_env(cfg, &vault_envs);
        child_envs.insert(
            "NAUTILUS_REPO_ROOT".to_string(),
            self.wt_dir.to_string_lossy().into_owned(),
        );
        let port_s = cfg.port.to_string();
        let spawned = Command::new(&bin)
            .current_dir(self.wt_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .envs(&child_envs)
            .spawn()
            .context("[RUNTIME_SOAK_SPAWN_FAIL] Failed spawning nautilus-rust-node")?;
        let mut guard = SoakChildGuard::new(spawned);

        let (started, limit) = (Instant::now(), Duration::from_secs(cfg.duration_secs));
        let h_req = format!(
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port_s}\r\nConnection: close\r\n\r\n"
        );
        let cf_payload = r#"{"cash_flow_id":"SOAK","cash_flow_type":"DEPOSIT","amount_usd":0.0}"#;
        let cf_req = format!(
            "POST /api/cash_flow HTTP/1.1\r\nHost: 127.0.0.1:{port_s}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cf_payload}",
            cf_payload.len()
        );
        let poll = run_soak_poll_loop(
            limit,
            Duration::from_millis(500),
            h_req.as_bytes(),
            cf_req.as_bytes(),
            || match guard.try_wait() {
                Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
                _ => None,
            },
            |req| send_bounded_http_request(cfg.port, req),
        );
        let primary: Result<(Output, String, usize)> = (|| {
            let child_out = guard.finish_and_collect()?;
            let mut db_logs = String::new();
            for container in [
                self.pg_cfg.docker_container.as_str(),
                cfg.timescale_container.as_str(),
            ] {
                let log_out = Command::new("docker")
                    .args(["logs", "--since", &since.to_string(), container])
                    .output()
                    .with_context(|| {
                        format!(
                            "[RUNTIME_SOAK_DOCKER_LOG_FAIL] Failed reading logs for `{container}`"
                        )
                    })?;
                if !log_out.status.success() {
                    anyhow::bail!("[RUNTIME_SOAK_DB_CONTAINER_MISSING] `{container}`");
                }
                db_logs.push_str(&String::from_utf8_lossy(&log_out.stdout));
                db_logs.push_str(&String::from_utf8_lossy(&log_out.stderr));
            }
            let drift_window = started.elapsed().as_secs().saturating_add(10).clamp(1, 300);
            let drift_sql = build_soak_drift_sql(drift_window)?;
            let live_prod_drift =
                self.count_sql(&drift_sql, "[RUNTIME_SOAK_DB_DRIFT_QUERY_FAIL]")?;
            Ok((child_out, db_logs, live_prod_drift))
        })();

        let ((child_out, db_logs, live_prod_drift), cleaned_rows) =
            finalize_with_guaranteed_cleanup(primary, || {
                self.run_guaranteed_cleanup(&cfg.session_id)
            })?;
        Ok(SoakCapture {
            health_status: poll.health_status,
            health_body: poll.health_body,
            health_transport_err: poll.health_transport_err,
            cf_status: poll.cf_status,
            cf_body: poll.cf_body,
            cf_transport_err: poll.cf_transport_err,
            child_exited_early: poll.child_exited_early,
            proc_logs: format!(
                "{}\n{}",
                String::from_utf8_lossy(&child_out.stdout),
                String::from_utf8_lossy(&child_out.stderr)
            ),
            db_logs,
            live_prod_drift,
            cleaned_rows,
        })
    }
}

/// Executes the Staging E2E Bounded Runtime Soak Gate (`15..=20s`) on target downstream repos.
pub fn execute_bounded_runtime_soak_gate(
    config: &HarnessRuntimeConfig,
    wt_dir: &Path,
    wt_id: &str,
    port: u16,
) -> Result<SoakGateReport> {
    let wt_slug = wt_id
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let live_port_raw = read_env_opt("HARNESS_LIVE_OBSERVABILITY_PORT")?;
    let live_port = parse_env_port(
        "HARNESS_LIVE_OBSERVABILITY_PORT",
        live_port_raw.as_deref(),
        DEFAULT_LIVE_OBSERVABILITY_PORT,
    )?;
    let ts_raw = read_env_opt("HARNESS_TS_CONTAINER")?;
    let timescale_container = parse_env_non_empty(
        "HARNESS_TS_CONTAINER",
        ts_raw.as_deref(),
        DEFAULT_TIMESCALE_CONTAINER,
    )?;
    let epoch = epoch_secs_from_time(SystemTime::now())?;
    let cfg = SoakGateConfig {
        wt_id: wt_id.to_string(),
        session_id: format!("harness_soak_{wt_slug}"),
        port,
        live_port,
        duration_secs: 15,
        node_role: "RESEARCH_SHADOW_WORKER".to_string(),
        live_orders_enabled: false,
        telegram_broadcast_enabled: false,
        shared_live_db: true,
        timescale_container,
        operator_unlock_token: format!("soak_ephemeral_{wt_slug}_{epoch}"),
    };
    let runner = LiveSoakRunner {
        wt_dir,
        pg_cfg: &config.pg,
        vault_root: config.repo.vault_root.clone(),
    };
    let report = evaluate_soak_with_runner(&cfg, &runner)?;
    record_gate_history_event(wt_dir, wt_id, "soak_gate", report.passed, &report.summary)?;
    Ok(report)
}

/// Runs the bounded runtime soak gate when `!is_harness_flow` and `git diff main...HEAD` touches soak-critical paths.
pub fn maybe_run_runtime_soak_for_diff(
    config: &HarnessRuntimeConfig,
    wt_dir: &Path,
    wt_id: &str,
    soak_port: u16,
) -> Result<Option<SoakGateReport>> {
    if config.repo.is_harness_flow {
        return Ok(None);
    }
    let out = Command::new("git")
        .current_dir(wt_dir)
        .args(["diff", "--name-only", "main...HEAD"])
        .output()
        .context(
            "[RUNTIME_SOAK_GIT_DIFF_FAIL] Failed executing `git diff --name-only main...HEAD`",
        )?;
    if !out.status.success() {
        anyhow::bail!(
            "[RUNTIME_SOAK_GIT_DIFF_FAIL] `git diff --name-only main...HEAD` exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let changed: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if !diff_requires_runtime_soak(&changed) {
        return Ok(None);
    }
    Ok(Some(execute_bounded_runtime_soak_gate(
        config, wt_dir, wt_id, soak_port,
    )?))
}

fn apply_soak_outcome_to_audit_errors(
    wt_dir: &Path,
    wt_id: &str,
    port: u16,
    outcome: Result<Option<SoakGateReport>>,
    audit_errors: &mut Vec<String>,
) -> Result<Option<SoakGateReport>> {
    match outcome {
        Ok(None) => Ok(None),
        Ok(Some(rep)) => {
            if !rep.passed {
                let finding = soak_report_to_finding(rep.clone(), port);
                audit_errors.push(format!(
                    "[{}] {} ({})",
                    finding.rule_id, finding.message, finding.location
                ));
            }
            Ok(Some(rep))
        }
        Err(err) => {
            let msg = format!("{err:#}");
            record_gate_history_event(wt_dir, wt_id, "soak_gate", false, &msg).with_context(
                || {
                    format!(
                        "[RUNTIME_SOAK_HISTORY_WRITE_FAIL] Failed recording soak failure for `{wt_id}`"
                    )
                },
            )?;
            audit_errors.push(format!("[RUNTIME_SOAK_EXECUTION_ERROR] {msg}"));
            Ok(Some(fail_soak("RUNTIME_SOAK_EXECUTION_ERROR", msg, 0)))
        }
    }
}

/// Thin fail-closed adapter invoked by `lifecycle::run_pre_sign_audit`.
pub fn enforce_soak_gate_for_audit(
    config: &HarnessRuntimeConfig,
    wt_dir: &Path,
    wt_id: &str,
    audit_errors: &mut Vec<String>,
) -> Result<Option<SoakGateReport>> {
    if config.repo.is_harness_flow {
        return Ok(None);
    }
    let soak_port = match read_env_opt("HARNESS_SOAK_PORT")
        .and_then(|raw| parse_env_port("HARNESS_SOAK_PORT", raw.as_deref(), DEFAULT_SOAK_PORT))
    {
        Ok(port) => port,
        Err(err) => {
            return apply_soak_outcome_to_audit_errors(
                wt_dir,
                wt_id,
                DEFAULT_SOAK_PORT,
                Err(err),
                audit_errors,
            );
        }
    };
    let outcome = maybe_run_runtime_soak_for_diff(config, wt_dir, wt_id, soak_port);
    apply_soak_outcome_to_audit_errors(wt_dir, wt_id, soak_port, outcome, audit_errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct MockRunner(SoakCapture);
    impl SoakRunner for MockRunner {
        fn execute_soak(&self, _cfg: &SoakGateConfig) -> Result<SoakCapture> {
            Ok(self.0.clone())
        }
    }

    fn base_cfg() -> SoakGateConfig {
        SoakGateConfig {
            wt_id: "WT-70".into(),
            session_id: "harness_soak_wt70".into(),
            port: 18089,
            live_port: 8089,
            duration_secs: 15,
            node_role: "RESEARCH_SHADOW_WORKER".into(),
            live_orders_enabled: false,
            telegram_broadcast_enabled: false,
            shared_live_db: true,
            timescale_container: DEFAULT_TIMESCALE_CONTAINER.into(),
            operator_unlock_token: "soak_ephemeral_wt70_1".into(),
        }
    }

    fn clean_cap() -> SoakCapture {
        SoakCapture {
            health_status: 200,
            health_body: r#"{"status":"OK","node_id":"harness_soak_wt70"}"#.into(),
            health_transport_err: None,
            cf_status: 403,
            cf_body: r#"{"error":"UNAUTHORIZED"}"#.into(),
            cf_transport_err: None,
            child_exited_early: None,
            proc_logs: "INFO ready".into(),
            db_logs: "LOG ready".into(),
            live_prod_drift: 0,
            cleaned_rows: 2,
        }
    }

    fn assert_cfg_blocked(mutate: impl FnOnce(&mut SoakGateConfig), expected_code: &str) {
        let mut cfg = base_cfg();
        mutate(&mut cfg);
        let rep = evaluate_soak_with_runner(&cfg, &MockRunner(clean_cap())).unwrap();
        assert!(!rep.passed);
        assert_eq!(rep.blocked_code.as_deref(), Some(expected_code));
    }

    fn assert_cap_blocked(mutate: impl FnOnce(&mut SoakCapture), expected_code: &str) {
        let mut cap = clean_cap();
        mutate(&mut cap);
        let rep = evaluate_soak_with_runner(&base_cfg(), &MockRunner(cap)).unwrap();
        assert!(!rep.passed);
        assert_eq!(rep.blocked_code.as_deref(), Some(expected_code));
    }

    #[test]
    fn test_wt58b_soak_bounds_http_sql_vault_and_guard_invariants() {
        // 1. Clean soak pass & dynamic finding port
        let ok = evaluate_soak_with_runner(&base_cfg(), &MockRunner(clean_cap())).unwrap();
        assert!(ok.passed && ok.blocked_code.is_none() && ok.cleaned_rows == 2);
        let vf = soak_report_to_finding(ok, 19099);
        assert_eq!(vf.severity, FindingSeverity::Verified);
        assert_eq!(vf.rule_id, "RUNTIME_SOAK_VERIFIED");
        assert_eq!(vf.location, "127.0.0.1:19099");

        let bf = soak_report_to_finding(fail_soak("X_CODE", "msg".into(), 0), 18090);
        assert_eq!(
            (bf.severity, bf.rule_id.as_str(), bf.location.as_str()),
            (FindingSeverity::Blocked, "X_CODE", "127.0.0.1:18090")
        );
        let bf_default = soak_report_to_finding(
            SoakGateReport {
                passed: false,
                blocked_code: None,
                summary: "err".into(),
                cleaned_rows: 0,
            },
            18089,
        );
        assert_eq!(bf_default.rule_id, "RUNTIME_SOAK_ANOMALY_DETECTED");

        // 2. All 7 config safety bounds
        assert_cfg_blocked(|c| c.duration_secs = 14, "RUNTIME_SOAK_INVALID_BOUNDS");
        assert_cfg_blocked(|c| c.duration_secs = 21, "RUNTIME_SOAK_INVALID_BOUNDS");
        assert_cfg_blocked(|c| c.port = 0, "RUNTIME_SOAK_LIVE_PORT_COLLISION");
        assert_cfg_blocked(|c| c.port = 8089, "RUNTIME_SOAK_LIVE_PORT_COLLISION");
        assert_cfg_blocked(
            |c| {
                c.live_port = 9090;
                c.port = 9090;
            },
            "RUNTIME_SOAK_LIVE_PORT_COLLISION",
        );
        assert_cfg_blocked(
            |c| c.live_orders_enabled = true,
            "RUNTIME_SOAK_LIVE_ORDERS_FORBIDDEN",
        );
        assert_cfg_blocked(
            |c| c.telegram_broadcast_enabled = true,
            "RUNTIME_SOAK_TELEGRAM_FORBIDDEN",
        );
        assert_cfg_blocked(
            |c| c.node_role = "LIVE_UNIFIED_HOT_PATH".into(),
            "RUNTIME_SOAK_LIVE_ROLE_COLLISION",
        );
        assert_cfg_blocked(
            |c| c.session_id = "live_production".into(),
            "RUNTIME_SOAK_INVALID_SESSION_ID",
        );
        assert_cfg_blocked(
            |c| c.session_id = "harness_soak_".into(),
            "RUNTIME_SOAK_INVALID_SESSION_ID",
        );
        assert_cfg_blocked(
            |c| c.session_id = "harness_soak_wt70;DROP".into(),
            "RUNTIME_SOAK_INVALID_SESSION_ID",
        );
        assert_cfg_blocked(
            |c| c.operator_unlock_token = "   ".into(),
            "RUNTIME_SOAK_INVALID_UNLOCK_TOKEN",
        );
        let mut isolated_live = base_cfg();
        isolated_live.duration_secs = 20;
        isolated_live.shared_live_db = false;
        isolated_live.node_role = "LIVE_UNIFIED_HOT_PATH".into();
        assert!(validate_soak_bounds(&isolated_live).is_ok());

        // 3. L4 HTTP health JSON & transport vs auth discrimination (including transport error detail)
        let mut h_tr_cap = clean_cap();
        h_tr_cap.health_status = 0;
        h_tr_cap.health_transport_err = Some("connection refused".into());
        let h_tr_rep = evaluate_soak_with_runner(&base_cfg(), &MockRunner(h_tr_cap)).unwrap();
        assert_eq!(
            h_tr_rep.blocked_code.as_deref(),
            Some("RUNTIME_SOAK_HEALTH_TRANSPORT_ERROR")
        );
        assert!(h_tr_rep.summary.contains("connection refused"));
        assert_cap_blocked(|c| c.health_status = 503, "RUNTIME_SOAK_HEALTH_FAIL");
        assert_cap_blocked(
            |c| c.health_body = "not-json".into(),
            "RUNTIME_SOAK_HEALTH_PAYLOAD_INVALID",
        );
        assert_cap_blocked(
            |c| c.health_body = r#"{"status":"DEGRADED"}"#.into(),
            "RUNTIME_SOAK_HEALTH_PAYLOAD_INVALID",
        );
        assert_cap_blocked(
            |c| c.health_body = r#"{"node_id":"x"}"#.into(),
            "RUNTIME_SOAK_HEALTH_PAYLOAD_INVALID",
        );
        let mut cf_tr_cap = clean_cap();
        cf_tr_cap.cf_status = 0;
        cf_tr_cap.cf_transport_err = Some("timed out".into());
        let cf_tr_rep = evaluate_soak_with_runner(&base_cfg(), &MockRunner(cf_tr_cap)).unwrap();
        assert_eq!(
            cf_tr_rep.blocked_code.as_deref(),
            Some("RUNTIME_SOAK_AUTH_TRANSPORT_ERROR")
        );
        assert!(cf_tr_rep.summary.contains("timed out"));
        assert_cap_blocked(|c| c.cf_status = 200, "RUNTIME_SOAK_AUTH_FAIL_OPEN");
        assert_cap_blocked(|c| c.cf_status = 500, "RUNTIME_SOAK_AUTH_FAIL_OPEN");
        assert_cap_blocked(
            |c| c.cf_body = "DASHBOARD_UI_DISABLED".into(),
            "RUNTIME_SOAK_UI_DISABLED_FALSE_403",
        );
        assert!(validate_soak_http(200, r#"{"status":"OK"}"#, 401, "{}").is_ok());

        // 4. Premature exit, log anomaly & DB drift detection
        assert_cap_blocked(
            |c| c.child_exited_early = Some(1),
            "RUNTIME_SOAK_PREMATURE_EXIT",
        );
        assert_cap_blocked(
            |c| c.child_exited_early = Some(0),
            "RUNTIME_SOAK_PREMATURE_EXIT",
        );
        assert_cap_blocked(
            |c| c.proc_logs = "ClockDrift detected".into(),
            "RUNTIME_SOAK_ANOMALY_DETECTED",
        );
        assert_cap_blocked(|c| c.live_prod_drift = 2, "SOAK_SESSION_ID_HARDCODE_DRIFT");
        assert!(scan_soak_logs("INFO ok\nDEBUG done").is_none());
        for bad in [
            "ClockDrift",
            "password authentication failed",
            "639.90",
            "90005.0",
            "FATAL: crash",
            "2026 ERROR boom",
            "ERROR: fail",
        ] {
            assert!(scan_soak_logs(bad).is_some(), "expected match for `{bad}`");
        }

        // 5. Diff trigger coverage
        for hit in [
            "crates/nautilus-rust-node/src/main.rs",
            "./crates/module-a-data-plane/src/lib.rs",
            "crates\\module-d-telemetry\\src\\lib.rs",
            "crates/module-e-risk-recon/src/lib.rs",
            "sql/06_soak.sql",
        ] {
            assert!(diff_requires_runtime_soak(&[hit.to_string()]));
        }
        assert!(!diff_requires_runtime_soak(&[
            "docs/specs/SPEC_WT58B.md".into(),
            "crates/nautilus-rust-harness/src/lib.rs".into(),
        ]));

        // 6. L3 bounded SQL builders & psql output parser
        assert!(build_soak_drift_sql(0).is_err());
        assert!(build_soak_drift_sql(301).is_err());
        assert!(build_soak_drift_sql(300).is_ok());
        let drift_sql = build_soak_drift_sql(25).unwrap();
        assert!(drift_sql.contains("SET LOCAL statement_timeout = '2000ms'"));
        assert!(drift_sql.contains("INTERVAL '25 seconds'"));
        assert!(drift_sql.contains("LIMIT 1000"));
        assert!(validate_bounded_sql_query(&drift_sql).is_ok());

        assert!(build_soak_cleanup_sql("live_production").is_err());
        let clean_sql = build_soak_cleanup_sql("harness_soak_wt58b").unwrap();
        assert!(clean_sql.contains("SET LOCAL statement_timeout = '2000ms'"));
        assert!(clean_sql.contains("LIMIT 10000"));
        assert!(clean_sql.contains("harness_soak_wt58b"));
        assert!(validate_bounded_sql_query(&clean_sql).is_ok());

        assert_eq!(
            parse_soak_count_sql_output("BEGIN\nSET\n0\nCOMMIT\n").unwrap(),
            0
        );
        assert_eq!(parse_soak_count_sql_output("SET\n42\n").unwrap(), 42);
        assert!(parse_soak_count_sql_output("").is_err());
        assert!(parse_soak_count_sql_output("BEGIN\nSET\nCOMMIT\n").is_err());
        assert!(parse_soak_count_sql_output("1\n2\n").is_err());
        assert!(parse_soak_count_sql_output("SET\nNaN\n").is_err());

        // 7. Fail-closed env parsers, clock validation & child env safety overrides
        assert_eq!(
            parse_env_port("HARNESS_SOAK_PORT", Some("19000"), 18089).unwrap(),
            19000
        );
        assert_eq!(
            parse_env_port("HARNESS_SOAK_PORT", None, 18089).unwrap(),
            18089
        );
        assert!(
            parse_env_port("HARNESS_SOAK_PORT", Some("0"), 18089)
                .unwrap_err()
                .to_string()
                .contains("RUNTIME_SOAK_INVALID_PORT_ENV")
        );
        assert!(
            parse_env_port("HARNESS_SOAK_PORT", Some("not_a_port"), 18089)
                .unwrap_err()
                .to_string()
                .contains("RUNTIME_SOAK_INVALID_PORT_ENV")
        );
        assert_eq!(
            parse_env_non_empty("HARNESS_TS_CONTAINER", Some(" custom-ts "), "def").unwrap(),
            "custom-ts"
        );
        assert_eq!(
            parse_env_non_empty("HARNESS_TS_CONTAINER", None, "def").unwrap(),
            "def"
        );
        assert!(
            parse_env_non_empty("HARNESS_TS_CONTAINER", Some("   "), "def")
                .unwrap_err()
                .to_string()
                .contains("RUNTIME_SOAK_INVALID_ENV")
        );
        assert!(epoch_secs_from_time(SystemTime::now()).unwrap() > 0);
        let pre_epoch = UNIX_EPOCH - Duration::from_secs(1);
        assert!(
            epoch_secs_from_time(pre_epoch)
                .unwrap_err()
                .to_string()
                .contains("RUNTIME_SOAK_SYSTEM_CLOCK_ERROR")
        );

        let mut raw_vault = BTreeMap::new();
        raw_vault.insert("NAUTILUS_LIVE_ORDERS_ENABLED".into(), "true".into());
        raw_vault.insert("TELEGRAM_BROADCAST_ENABLED".into(), "true".into());
        raw_vault.insert("NAUTILUS_NODE_ROLE".into(), "LIVE_UNIFIED_HOT_PATH".into());
        raw_vault.insert("NAUTILUS_OBSERVABILITY_PORT".into(), "8089".into());
        raw_vault.insert("BINANCE_API_KEY".into(), "k1".into());
        let child_env = build_soak_child_env(&base_cfg(), &raw_vault);
        for (k, expected) in [
            ("NAUTILUS_EXECUTION_MODE", "DAEMON"),
            ("NAUTILUS_NODE_ID", "harness_soak_wt70"),
            ("NAUTILUS_NODE_ROLE", SOAK_NODE_ROLE),
            ("NAUTILUS_OBSERVABILITY_PORT", "18089"),
            ("NAUTILUS_DASHBOARD_ENABLED", "true"),
            ("NAUTILUS_DASHBOARD_UI_ENABLED", "true"),
            ("NAUTILUS_OPERATOR_UNLOCK_TOKEN", "soak_ephemeral_wt70_1"),
            ("NAUTILUS_LIVE_ORDERS_ENABLED", "false"),
            ("TELEGRAM_BROADCAST_ENABLED", "false"),
            ("NAUTILUS_SESSION_ID", "harness_soak_wt70"),
            ("NAUTILUS_STAGING_SOAK", "1"),
            ("NAUTILUS_VERIFY_LIVE_TCP", "1"),
            ("BINANCE_API_KEY", "k1"),
        ] {
            assert_eq!(
                child_env.get(k).map(String::as_str),
                Some(expected),
                "env override mismatch for `{k}`"
            );
        }

        // Guaranteed cleanup executes even when primary fails, and propagates cleanup errors when primary succeeds
        let mut cleanup_called = false;
        let err_res: Result<((), usize)> =
            finalize_with_guaranteed_cleanup(Err(anyhow::anyhow!("docker logs fail")), || {
                cleanup_called = true;
                Ok(4)
            });
        assert!(
            cleanup_called
                && err_res
                    .unwrap_err()
                    .to_string()
                    .contains("docker logs fail")
        );
        let ok_cleanup_err =
            finalize_with_guaranteed_cleanup(Ok("ok"), || Err(anyhow::anyhow!("cleanup boom")));
        assert!(
            ok_cleanup_err
                .unwrap_err()
                .to_string()
                .contains("cleanup boom")
        );
        let (ok_val, cleaned_cnt) = finalize_with_guaranteed_cleanup(Ok("ok"), || Ok(7)).unwrap();
        assert_eq!((ok_val, cleaned_cnt), ("ok", 7));

        // Bounded pipe drainer retains up to cap while draining entire stream to EOF + handles Interrupted/Other
        let big_stream = vec![b'X'; 16_384];
        let mut cursor = std::io::Cursor::new(&big_stream);
        let retained = drain_pipe_bounded(&mut cursor, 4096);
        assert_eq!(retained.len(), 4096);
        assert_eq!(cursor.position() as usize, big_stream.len());

        struct FlakyReader {
            step: u8,
        }
        impl Read for FlakyReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.step += 1;
                match self.step {
                    1 => Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "eintr",
                    )),
                    2 => {
                        buf[..4].copy_from_slice(b"ABCD");
                        Ok(4)
                    }
                    3 => {
                        buf[..3].copy_from_slice(b"EFG");
                        Ok(3)
                    }
                    4 => Err(std::io::Error::other("io fail")),
                    5 => {
                        buf[..1].copy_from_slice(b"Z");
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }
        let flaky_out = drain_pipe_bounded(FlakyReader { step: 0 }, 10);
        assert_eq!(flaky_out, b"ABCDEFG");

        // read_env_opt distinguishes present vs absent env vars
        assert!(read_env_opt("PATH").unwrap().is_some());
        assert!(
            read_env_opt("HARNESS_WT58B_DEFINITELY_UNSET_VAR_98765")
                .unwrap()
                .is_none()
        );

        // run_soak_poll_loop covers retry, success, auth failure, and early child exit
        let mut h_calls = 0usize;
        let mut cf_calls = 0usize;
        let poll_ok = run_soak_poll_loop(
            Duration::from_millis(500),
            Duration::from_millis(5),
            b"H",
            b"CF",
            || None,
            |req| {
                if req == b"H" {
                    h_calls += 1;
                    if h_calls == 1 {
                        anyhow::bail!("conn refused")
                    }
                    Ok((200, r#"{"status":"OK"}"#.into()))
                } else {
                    cf_calls += 1;
                    if cf_calls == 1 {
                        anyhow::bail!("cf retry")
                    }
                    Ok((403, "DENIED".into()))
                }
            },
        );
        assert_eq!(
            (
                poll_ok.health_status,
                poll_ok.cf_status,
                poll_ok.child_exited_early
            ),
            (200, 403, None)
        );
        assert!(poll_ok.health_transport_err.is_none() && poll_ok.cf_transport_err.is_none());

        let poll_early = run_soak_poll_loop(
            Duration::from_millis(200),
            Duration::from_millis(5),
            b"H",
            b"CF",
            || Some(42),
            |_| Ok((200, "{}".into())),
        );
        assert_eq!(poll_early.child_exited_early, Some(42));
        assert_eq!(poll_early.health_status, 0);

        let poll_err = run_soak_poll_loop(
            Duration::from_millis(20),
            Duration::from_millis(5),
            b"H",
            b"CF",
            || None,
            |_| anyhow::bail!("down"),
        );
        assert_eq!(poll_err.health_status, 0);
        assert!(
            poll_err
                .health_transport_err
                .as_deref()
                .is_some_and(|e| e.contains("down"))
        );

        // 8. Fail-closed Vault decryption & audit error adapter
        let tmp = std::env::temp_dir().join(format!(
            "nrh_wt58b_soak_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1)
        ));
        fs::create_dir_all(&tmp).unwrap();
        let miss_err = load_soak_vault_envs(&tmp).unwrap_err().to_string();
        assert!(miss_err.contains("RUNTIME_SOAK_VAULT_MISSING"));
        fs::write(tmp.join("vault.enc"), "corrupt-json").unwrap();
        let bad_err = load_soak_vault_envs(&tmp).unwrap_err().to_string();
        assert!(bad_err.contains("RUNTIME_SOAK_VAULT_DECRYPT_FAIL"));

        // Valid v2 vault decryption succeeds and injects stage0 flags
        fs::write(
            tmp.join(".vault.key"),
            "wt58b-test-master-key-material-32bytes!",
        )
        .unwrap();
        let entry = crate::vault_crypto::encrypt_vault_secret_v2(
            &tmp,
            "DB_USER",
            "nautilus_user",
            "staging",
        )
        .unwrap();
        let mut secrets = BTreeMap::new();
        secrets.insert("DB_USER".to_string(), entry);
        let store = crate::vault_crypto::VaultStoreFile {
            schema_version: "2.0.0".into(),
            updated_at: "2026-12-17Z".into(),
            secrets,
        };
        crate::vault_crypto::save_vault_store(&tmp.join("vault.enc"), &store).unwrap();
        let loaded = load_soak_vault_envs(&tmp).unwrap();
        assert_eq!(
            loaded.get("DB_USER").map(String::as_str),
            Some("nautilus_user")
        );
        assert_eq!(
            loaded.get("AK_VAULT_INJECTED").map(String::as_str),
            Some("1")
        );

        // Audit adapter records blocked/error states fail-closed & propagates history write errors
        let mut errs = Vec::new();
        assert!(
            apply_soak_outcome_to_audit_errors(&tmp, "WT-58B", 18089, Ok(None), &mut errs)
                .unwrap()
                .is_none()
        );
        assert!(errs.is_empty());
        let failed = fail_soak("RUNTIME_SOAK_HEALTH_FAIL", "503".into(), 0);
        let res =
            apply_soak_outcome_to_audit_errors(&tmp, "WT-58B", 18089, Ok(Some(failed)), &mut errs)
                .unwrap();
        assert!(res.is_some() && errs.len() == 1 && errs[0].contains("RUNTIME_SOAK_HEALTH_FAIL"));

        // Non-git directory causes gate-history write error to propagate fail-closed
        let hist_err = apply_soak_outcome_to_audit_errors(
            &tmp,
            "WT-58B",
            18089,
            Err(anyhow::anyhow!("vault error")),
            &mut errs,
        )
        .unwrap_err()
        .to_string();
        assert!(hist_err.contains("RUNTIME_SOAK_HISTORY_WRITE_FAIL"));

        // Real git repo directory records soak_gate=false in gate_history and appends audit error
        let git_tmp = tmp.join("git_repo");
        fs::create_dir_all(&git_tmp).unwrap();
        assert!(
            Command::new("git")
                .current_dir(&git_tmp)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );
        let res_err = apply_soak_outcome_to_audit_errors(
            &git_tmp,
            "WT-58B",
            18089,
            Err(anyhow::anyhow!("vault error")),
            &mut errs,
        )
        .unwrap();
        let blocked_err = res_err.expect("execution error must return explicit blocked report");
        assert!(
            !blocked_err.passed
                && blocked_err.blocked_code.as_deref() == Some("RUNTIME_SOAK_EXECUTION_ERROR")
                && errs.len() == 2
                && errs[1].contains("RUNTIME_SOAK_EXECUTION_ERROR")
        );
        let hist_file = git_tmp.join(".git/harness_state/gate_history_wt58b.jsonl");
        let hist_raw = fs::read_to_string(&hist_file).unwrap();
        assert!(hist_raw.contains("\"gate_name\":\"soak_gate\""));
        assert!(hist_raw.contains("\"passed\":false"));

        // Self-repo harness-flow skips soak cleanly; non-harness non-git dir fails closed on git diff
        let self_cfg = HarnessRuntimeConfig::from_args(&[
            "bin".into(),
            "--repo-root".into(),
            "D:/harness-flow".into(),
        ]);
        let mut self_errs = Vec::new();
        assert!(
            enforce_soak_gate_for_audit(&self_cfg, &tmp, "WT-58B", &mut self_errs)
                .unwrap()
                .is_none()
        );
        assert!(self_errs.is_empty());

        let mut downstream_cfg = self_cfg;
        downstream_cfg.repo.is_harness_flow = false;
        let diff_err =
            maybe_run_runtime_soak_for_diff(&downstream_cfg, &tmp, "WT-58B", DEFAULT_SOAK_PORT)
                .unwrap_err()
                .to_string();
        assert!(diff_err.contains("RUNTIME_SOAK_GIT_DIFF_FAIL"));

        // Downstream enforce_soak_gate_for_audit on non-main git repo records soak_gate=false and blocks
        let mut ds_errs = Vec::new();
        let ds_rep = enforce_soak_gate_for_audit(&downstream_cfg, &git_tmp, "WT-58B", &mut ds_errs)
            .unwrap()
            .expect("downstream git diff error must return blocked report");
        assert!(
            !ds_rep.passed
                && ds_rep.blocked_code.as_deref() == Some("RUNTIME_SOAK_EXECUTION_ERROR")
                && ds_errs.len() == 1
        );

        // Downstream doc-only diff against real main branch returns Ok(None) cleanly
        assert!(
            Command::new("git")
                .current_dir(&git_tmp)
                .args(["checkout", "-q", "-b", "main"])
                .status()
                .unwrap()
                .success()
        );
        fs::write(git_tmp.join("README.md"), "base\n").unwrap();
        assert!(
            Command::new("git")
                .current_dir(&git_tmp)
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "add",
                    "README.md"
                ])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .current_dir(&git_tmp)
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "commit",
                    "-q",
                    "-m",
                    "base"
                ])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .current_dir(&git_tmp)
                .args(["checkout", "-q", "-b", "feat/doc"])
                .status()
                .unwrap()
                .success()
        );
        fs::write(git_tmp.join("README.md"), "doc update\n").unwrap();
        assert!(
            Command::new("git")
                .current_dir(&git_tmp)
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "commit",
                    "-q",
                    "-am",
                    "doc"
                ])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            maybe_run_runtime_soak_for_diff(&downstream_cfg, &git_tmp, "WT-58B", DEFAULT_SOAK_PORT)
                .unwrap()
                .is_none()
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("⚠️ [TEST_CLEANUP_WARN] {err}");
        }
    }

    fn is_pid_alive(pid: u32) -> bool {
        if cfg!(windows) {
            let out = Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
                .output()
                .expect("tasklist should execute");
            let stdout = String::from_utf8_lossy(&out.stdout);
            stdout.contains(&format!("\"{pid}\""))
        } else {
            Command::new("kill")
                .args(["-0", &pid.to_string()])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
    }

    fn spawn_sleeper_child() -> Child {
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("ping");
            c.args(["-n", "7", "127.0.0.1"]);
            c
        } else {
            let mut c = Command::new("sleep");
            c.arg("6");
            c
        };
        cmd.stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    #[test]
    fn test_soak_child_guard_drop_kills_and_reaps_process() {
        let mut child = spawn_sleeper_child();
        let pid = child.id();
        let mut stdout = child.stdout.take().unwrap();
        let started = Instant::now();
        {
            let mut guard = SoakChildGuard::new(child);
            assert!(
                is_pid_alive(pid),
                "child pid {pid} must be alive in OS process table before Drop"
            );
            assert!(
                guard.try_wait().unwrap().is_none(),
                "child pid {pid} must still be running before Drop"
            );
        }
        let mut buf = Vec::new();
        let read_res = stdout.read_to_end(&mut buf);
        assert!(read_res.is_ok());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "SoakChildGuard::drop must immediately kill & reap child (took {:?})",
            started.elapsed()
        );
        assert!(
            !is_pid_alive(pid),
            "child pid {pid} must no longer exist in OS process table after Drop"
        );

        // Also verify explicit finish_and_collect terminates and reaps cleanly
        let child2 = spawn_sleeper_child();
        let pid2 = child2.id();
        let guard2 = SoakChildGuard::new(child2);
        let out2 = guard2.finish_and_collect().unwrap();
        assert!(!out2.status.success());
        assert!(
            !is_pid_alive(pid2),
            "child pid {pid2} must no longer exist after finish_and_collect"
        );

        // Verify noisy child writing >64 KiB to stdout & stderr does not deadlock OS pipe buffers
        let mut noisy_cmd = if cfg!(windows) {
            let mut c = Command::new("powershell");
            c.args([
                "-NoProfile",
                "-Command",
                "$s='A'*1024; 1..70 | ForEach-Object { [Console]::Out.WriteLine($s); [Console]::Error.WriteLine($s) }",
            ]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args([
                "-c",
                "i=0; while [ $i -lt 70 ]; do printf '%01024d\\n' 0; printf '%01024d\\n' 0 >&2; i=$((i+1)); done",
            ]);
            c
        };
        let noisy_child = noisy_cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let noisy_started = Instant::now();
        let mut noisy_guard = SoakChildGuard::new(noisy_child);
        let mut exited = false;
        while noisy_started.elapsed() < Duration::from_secs(10) {
            if matches!(noisy_guard.try_wait(), Ok(Some(_))) {
                exited = true;
                break;
            }
            #[allow(clippy::disallowed_methods)]
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            exited,
            "noisy child writing >64 KiB must exit without pipe buffer deadlock"
        );
        let noisy_out = noisy_guard.finish_and_collect().unwrap();
        assert!(noisy_out.status.success());
        assert!(
            noisy_out.stdout.len() >= 65_536 && noisy_out.stderr.len() >= 65_536,
            "expected >=64 KiB drained on both stdout ({}) and stderr ({})",
            noisy_out.stdout.len(),
            noisy_out.stderr.len()
        );
    }

    #[test]
    fn test_wt64_r4_soak_loopback_host_override_and_redacted_premature_exit_tail() {
        let mut vault_docker = BTreeMap::new();
        vault_docker.insert(
            "POSTGRES_HOST".into(),
            "nautilus-rust-v2-postgres".to_string(),
        );
        vault_docker.insert(
            "TIMESCALE_HOST".into(),
            "nautilus-rust-v2-timescale".to_string(),
        );
        vault_docker.insert("REDIS_HOST".into(), "nautilus-rust-v2-redis".to_string());
        let env_docker = build_soak_child_env(&base_cfg(), &vault_docker);
        assert_eq!(
            env_docker.get("POSTGRES_HOST").map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            env_docker.get("TIMESCALE_HOST").map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            env_docker.get("REDIS_HOST").map(String::as_str),
            Some("127.0.0.1")
        );

        // Existing loopback host (localhost / ::1) is preserved
        let mut vault_local = BTreeMap::new();
        vault_local.insert("POSTGRES_HOST".into(), "localhost".to_string());
        vault_local.insert("TIMESCALE_HOST".into(), "::1".to_string());
        let env_local = build_soak_child_env(&base_cfg(), &vault_local);
        assert_eq!(
            env_local.get("POSTGRES_HOST").map(String::as_str),
            Some("localhost")
        );
        assert_eq!(
            env_local.get("TIMESCALE_HOST").map(String::as_str),
            Some("::1")
        );
        assert_eq!(
            env_local.get("REDIS_HOST").map(String::as_str),
            Some("127.0.0.1")
        );

        // Premature exit tail redacts URI credentials, password/api_key/Bearer/JSON (compact & spaced) and respects max_chars
        assert_eq!(format_redacted_soak_log_tail("   \n\n", 80), "");
        assert_eq!(format_redacted_soak_log_tail("boot failed", 0), "");
        let uri_scheme = "postgresql";
        let uri_auth = ["u", ":", "TopSecretPass99"].concat();
        let uri_sample = [uri_scheme, "://", &uri_auth, "@127.0.0.1:5442/db"].concat();
        let raw_log = format!(
            "ERR {uri_sample} {}={} {}={} Bearer {} \"{}\":\"{}\" \"{}\": \"{}\"\n",
            "password",
            "LeakMe123",
            "api_key",
            "KeyLeak77",
            "JwtLeak88",
            "token",
            "JsonLeak66",
            "secret",
            "SpacedLeak55"
        );
        let tail = format_redacted_soak_log_tail(&raw_log, 240);
        assert!(
            tail.contains("***@127.0.0.1:5442/db")
                && tail.contains("password=***")
                && tail.contains("api_key=***")
                && tail.contains("Bearer ***")
                && !tail.contains("TopSecretPass99")
                && !tail.contains("LeakMe123")
                && !tail.contains("KeyLeak77")
                && !tail.contains("JwtLeak88")
                && !tail.contains("JsonLeak66")
                && !tail.contains("SpacedLeak55")
                && tail.chars().count() <= 240,
            "unexpected redacted tail: {tail}"
        );

        let long_tail = format_redacted_soak_log_tail(&"X".repeat(500), 64);
        assert_eq!(long_tail.chars().count(), 64);

        let cap = SoakCapture {
            child_exited_early: Some(1),
            proc_logs: "FATAL missing config key".to_string(),
            ..clean_cap()
        };
        let report = evaluate_soak_with_runner(&base_cfg(), &MockRunner(cap)).unwrap();
        assert!(!report.passed);
        assert_eq!(
            report.blocked_code.as_deref(),
            Some("RUNTIME_SOAK_PREMATURE_EXIT")
        );
        assert!(
            report.summary.contains("tail=FATAL missing config key"),
            "premature exit summary must include diagnostic tail: {}",
            report.summary
        );
    }

    #[test]
    fn test_wt66_soak_child_env_pins_isolated_db_and_redis_ports() {
        let mut legacy_vault = BTreeMap::new();
        legacy_vault.insert("POSTGRES_HOST".into(), "nautilus-rust-v2-postgres".into());
        legacy_vault.insert("POSTGRES_PORT".into(), "5432".into());
        legacy_vault.insert("TIMESCALE_HOST".into(), "nautilus-rust-v2-timescale".into());
        legacy_vault.insert("TIMESCALE_PORT".into(), "5433".into());
        legacy_vault.insert("TIMESCALEDB_PORT".into(), "5433".into());
        legacy_vault.insert("REDIS_HOST".into(), "nautilus-rust-v2-redis".into());
        legacy_vault.insert("REDIS_PORT".into(), "6379".into());

        let child_env = build_soak_child_env(&base_cfg(), &legacy_vault);
        assert_eq!(
            child_env.get("POSTGRES_HOST").map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            child_env.get("POSTGRES_PORT").map(String::as_str),
            Some("5442")
        );
        assert_eq!(
            child_env.get("TIMESCALE_PORT").map(String::as_str),
            Some("5443")
        );
        assert_eq!(
            child_env.get("TIMESCALEDB_PORT").map(String::as_str),
            Some("5443")
        );
        assert_eq!(
            child_env.get("REDIS_PORT").map(String::as_str),
            Some("6389")
        );
    }
}
