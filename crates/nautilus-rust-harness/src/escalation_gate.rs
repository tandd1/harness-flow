//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Machine-enforced 4-state PG `harness.escalations` lifecycle (`RC-5`), AC-BEHAVIOR compile/exec split (`RC-4`), and diamond-merge multi-parent Ed25519 provenance verifier (`RC-6`)
//! @q2_coupling: Upstream(lifecycle.rs, pg_store.rs, c3_evaluator.rs, learning_release.rs) -> Downstream(config.rs, domain.rs, git_worktree.rs, pg_store.rs, learning_release.rs, sql/09_harness_escalations_lifecycle.sql)
//! @q3_bounds: Strict 4-state forward-only transitions; fail-closed PG queries in Postgres mode; bounded `<= 32` commit diamond walk & `<= 4` merge depth; zero `Command::output()` for Cargo/test subprocesses; zero new Cargo deps
//! @q4_test: crates/nautilus-rust-harness/src/escalation_gate.rs::test_escalation_state_machine_and_three_gates

use crate::{
    config::{HarnessRuntimeConfig, StateBackend},
    pg_store::{
        StateStore, run_tokenized_command_with_timeout, tokenize_safe_verification_command,
    },
};
use anyhow::{Context, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, path::Path, time::Instant};

/// Re-exported strict Git ancestry, evil-merge, diamond-merge, and `RC-4` split-plan helpers.
pub use crate::git_worktree::{
    build_cargo_test_split_plan, is_rev_ancestor_strict, list_evil_merge_non_metadata_files,
    parse_cargo_test_executables_from_json, verify_diamond_merge_provenance,
};
/// Re-exported escalation CLI inbox, ticket, and release gate handlers (`REQ-WT80B-06`).
pub use crate::learning_release::{
    enforce_release_pg_escalations, format_harness_inbox_report, handle_escalation_cli_commands,
};

/// Maximum first-parent metadata commits walked while searching for a diamond merge (`JPL` bound).
pub const MAX_DIAMOND_METADATA_WALK: usize = 32;
/// Maximum nested diamond-merge recursion depth when verifying multi-parent provenance (`JPL` bound).
pub const MAX_DIAMOND_RECURSION_DEPTH: usize = 4;
/// Minimum compile timeout (seconds) applied to the `cargo test --no-run` pre-build phase (`RC-4`).
pub const MIN_CARGO_BUILD_PHASE_TIMEOUT_SECS: u64 = 300;

/// Strict 4-state lifecycle for PostgreSQL `harness.escalations` tickets (`REQ-WT80B-06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EscalationState {
    /// Newly opened escalation awaiting worktree assignment or owner deferral.
    #[serde(rename = "OPEN")]
    Open,
    /// Bound to an active worktree via `task_contract.json.resolves_escalations`.
    #[serde(rename = "ASSIGNED_TO_WT")]
    AssignedToWt,
    /// Verified through C3 + Owner Ed25519 seal (`--complete-seal`) at `verified_commit_sha`.
    #[serde(rename = "VERIFIED_IN_SEAL")]
    VerifiedInSeal,
    /// Proven ancestor of a packaged release binary (`--build-release-binary`).
    #[serde(rename = "RELEASED_RESOLVED")]
    ReleasedResolved,
}

impl EscalationState {
    /// Canonical database string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::AssignedToWt => "ASSIGNED_TO_WT",
            Self::VerifiedInSeal => "VERIFIED_IN_SEAL",
            Self::ReleasedResolved => "RELEASED_RESOLVED",
        }
    }
    /// Strict whitelist parser (`L5_FAIL_CLOSED`).
    pub fn parse_strict(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "OPEN" => Ok(Self::Open),
            "ASSIGNED_TO_WT" => Ok(Self::AssignedToWt),
            "VERIFIED_IN_SEAL" => Ok(Self::VerifiedInSeal),
            "RELEASED_RESOLVED" => Ok(Self::ReleasedResolved),
            other => Err(format!("[ESCALATION_INVALID_STATE] `{other}`")),
        }
    }
    /// Enforces strictly monotonic forward transitions.
    pub fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Open, Self::AssignedToWt)
                | (Self::AssignedToWt, Self::VerifiedInSeal)
                | (Self::VerifiedInSeal, Self::ReleasedResolved)
        )
    }
}

/// Strict severity whitelist for `harness.escalations` rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EscalationSeverity {
    /// Release-blocking critical defect.
    P0,
    /// Release-blocking high-priority defect.
    P1,
    /// Non-blocking medium/advisory improvement.
    P2,
}

impl EscalationSeverity {
    /// Canonical string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P0 => "P0",
            Self::P1 => "P1",
            Self::P2 => "P2",
        }
    }
    /// Strict whitelist parser (`L5_FAIL_CLOSED`).
    pub fn parse_strict(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "P0" => Ok(Self::P0),
            "P1" => Ok(Self::P1),
            "P2" => Ok(Self::P2),
            other => Err(format!("[ESCALATION_INVALID_SEVERITY] `{other}`")),
        }
    }
    /// Returns `true` when this severity blocks preflight/release.
    pub fn is_blocking(self) -> bool {
        matches!(self, Self::P0 | Self::P1)
    }
}

/// Authoritative record mirrored from PostgreSQL `harness.escalations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationRecord {
    /// Primary key (`^ESC-[0-9]{3,6}$`).
    pub esc_id: String,
    /// Owning project ID.
    pub project_id: String,
    /// Source worktree ID.
    pub source_wt: String,
    /// Blocking severity (`P0|P1|P2`).
    pub severity: EscalationSeverity,
    /// Concise title.
    pub title: String,
    /// Diagnostic details.
    pub details: String,
    /// Current 4-state phase.
    pub state: EscalationState,
    /// Assigned worktree ID.
    pub assigned_wt: Option<String>,
    /// Sealing worktree ID.
    pub verified_wt: Option<String>,
    /// Sealed HEAD SHA.
    pub verified_commit_sha: Option<String>,
    /// Release ID (`NRH-x.y.z`).
    pub released_in: Option<String>,
    /// Optional Owner deferral reason.
    pub deferred_reason: Option<String>,
}

/// Strict validator for `ESC-NNN` ticket identifiers (`^ESC-[0-9]{3,6}$`).
pub fn is_valid_esc_id(raw: &str) -> bool {
    raw.trim()
        .strip_prefix("ESC-")
        .is_some_and(|d| (3..=6).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Strict validator for `WT-*` identifiers.
pub fn is_valid_escalation_wt_id(raw: &str) -> bool {
    raw.trim().strip_prefix("WT-").is_some_and(|r| {
        (1..=24).contains(&r.len())
            && r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Strict validator for Git commit SHAs (`7..=40` hex chars).
pub fn is_valid_commit_sha(raw: &str) -> bool {
    let t = raw.trim();
    (7..=40).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn sql_quote_strict(raw: &str) -> Result<String> {
    if raw.bytes().any(|b| b == 0) {
        anyhow::bail!("[ESCALATION_SQL_INVALID_NUL]");
    }
    Ok(format!("'{}'", raw.replace('\'', "''")))
}

/// Extracts and validates `resolves_escalations` from `task_contract.json` (`L5_FAIL_CLOSED`).
pub fn extract_contract_resolves_escalations(v: &serde_json::Value) -> Result<Vec<String>, String> {
    let Some(f) = v.get("resolves_escalations").filter(|f| !f.is_null()) else {
        return Ok(Vec::new());
    };
    let arr = f.as_array().ok_or("[ESCALATION_CONTRACT_INVALID]")?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let t = item.as_str().ok_or("[ESCALATION_CONTRACT_INVALID]")?.trim();
        if !is_valid_esc_id(t) {
            return Err(format!("[ESCALATION_CONTRACT_INVALID] `{t}`"));
        }
        if !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    Ok(out)
}

/// Canonical Ed25519 signing payload authenticating Owner deferral of an `OPEN` escalation (`L5_FAIL_CLOSED`).
pub fn canonical_defer_escalation_payload(esc_id: &str, wt_id: &str, reason: &str) -> String {
    format!(
        "DEFER_ESCALATION|{}|{}|{}",
        esc_id.trim(),
        wt_id.trim(),
        reason.trim()
    )
}

fn extract_deferred_ids(
    v: &serde_json::Value,
    wt_id: &str,
    owner_vk: Option<&VerifyingKey>,
) -> Result<BTreeSet<String>, String> {
    let Some(f) = v.get("deferred_escalations").filter(|f| !f.is_null()) else {
        return Ok(BTreeSet::new());
    };
    let arr = f.as_array().ok_or("[ESCALATION_CONTRACT_INVALID]")?;
    if arr.is_empty() {
        return Ok(BTreeSet::new());
    }
    if !is_valid_escalation_wt_id(wt_id) {
        return Err(format!("[ESCALATION_INVALID_WT_ID] `{wt_id}`"));
    }
    let vk = owner_vk.ok_or("[ESCALATION_DEFER_OWNER_KEY_REQUIRED]")?;
    let mut out = BTreeSet::new();
    for x in arr {
        let id = x
            .get("esc_id")
            .and_then(|v| v.as_str())
            .map_or("", str::trim);
        let rsn = x
            .get("reason")
            .and_then(|v| v.as_str())
            .map_or("", str::trim);
        let ok = x
            .get("approved_by_owner")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let sig_hex = x
            .get("owner_signature_hex")
            .and_then(|v| v.as_str())
            .map_or("", str::trim);
        if !is_valid_esc_id(id) || rsn.is_empty() || !ok {
            return Err(format!("[ESCALATION_CONTRACT_INVALID] `{id}`"));
        }
        if sig_hex.is_empty() {
            return Err(format!("[ESCALATION_DEFER_SIGNATURE_REQUIRED] `{id}`"));
        }
        let bytes = crate::vault_crypto::decode_hex(sig_hex)
            .map_err(|_| format!("[ESCALATION_DEFER_SIGNATURE_INVALID] `{id}`"))?;
        let arr64: [u8; 64] = bytes
            .try_into()
            .map_err(|_| format!("[ESCALATION_DEFER_SIGNATURE_INVALID] `{id}`"))?;
        let sig = Signature::from_bytes(&arr64);
        let msg = canonical_defer_escalation_payload(id, wt_id, rsn);
        vk.verify_strict(msg.as_bytes(), &sig)
            .map_err(|_| format!("[ESCALATION_DEFER_SIGNATURE_INVALID] `{id}`"))?;
        out.insert(id.to_string());
    }
    Ok(out)
}

/// Gate 1 (`--preflight-wt`): Rejects unacknowledged `OPEN` `P0`/`P1` escalations (`REQ-WT80B-06`).
pub fn evaluate_preflight_open_escalations(
    rows: &[EscalationRecord],
    tc: &serde_json::Value,
    wt_id: &str,
    owner_vk: Option<&VerifyingKey>,
) -> Result<(), Vec<String>> {
    let res: BTreeSet<_> = extract_contract_resolves_escalations(tc)
        .map_err(|e| vec![e])?
        .into_iter()
        .collect();
    let def = extract_deferred_ids(tc, wt_id, owner_vk).map_err(|e| vec![e])?;
    let mut errs = Vec::new();
    for r in rows {
        if r.state == EscalationState::Open
            && r.severity.is_blocking()
            && !res.contains(&r.esc_id)
            && !def.contains(&r.esc_id)
        {
            errs.push(format!(
                "[OPEN_ESCALATIONS_UNACKNOWLEDGED] {} `{}` ({})",
                r.severity.as_str(),
                r.esc_id,
                r.title
            ));
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Gate 2 (`--close-prepare`): Validates every `resolves_escalations` ticket exists and is assignable to `wt_id`.
pub fn evaluate_close_prepare_escalation_bindings(
    bound_ids: &[String],
    rows: &[EscalationRecord],
    wt_id: &str,
) -> Result<Vec<String>, Vec<String>> {
    if !is_valid_escalation_wt_id(wt_id) {
        return Err(vec![format!("[ESCALATION_INVALID_WT_ID] `{wt_id}`")]);
    }
    let (mut ok, mut errs) = (Vec::new(), Vec::new());
    for id in bound_ids {
        let Some(rec) = rows.iter().find(|r| r.esc_id == *id) else {
            errs.push(format!("[ESCALATION_TICKET_NOT_FOUND] `{id}`"));
            continue;
        };
        let same_wt = rec.assigned_wt.as_deref().map(str::trim) == Some(wt_id.trim());
        match rec.state {
            EscalationState::Open => ok.push(id.clone()),
            EscalationState::AssignedToWt if same_wt => ok.push(id.clone()),
            st @ (EscalationState::AssignedToWt
            | EscalationState::VerifiedInSeal
            | EscalationState::ReleasedResolved) => errs.push(format!(
                "[ESCALATION_INVALID_STATE_FOR_WT] `{id}`={} ({:?}) != `{wt_id}`",
                st.as_str(),
                rec.assigned_wt
            )),
        }
    }
    if errs.is_empty() { Ok(ok) } else { Err(errs) }
}

/// Renders verbatim PostgreSQL escalation rows bound to the current worktree for C3 Arbiter inspection.
pub fn render_bound_escalations_for_c3_section(
    bound_ids: &[String],
    rows: &[EscalationRecord],
) -> String {
    if bound_ids.is_empty() {
        return String::new();
    }
    let mut out =
        String::from("Verify root-cause fix & negative tests for bound PG escalations:\n");
    for id in bound_ids {
        if let Some(r) = rows.iter().find(|r| r.esc_id == *id) {
            let (sv, st, p, t, d) = (
                r.severity.as_str(),
                r.state.as_str(),
                &r.project_id,
                &r.title,
                &r.details,
            );
            out.push_str(&format!("- {} [{sv}|{st}|{p}]: {t} — {d}\n", r.esc_id));
        } else {
            out.push_str(&format!("- {id} [MISSING_IN_PG]\n"));
        }
    }
    out
}

/// Gate 3 (`--build-release-binary`): Blocks unverified P0/P1 escalations and selects ancestor-verified `VERIFIED_IN_SEAL` tickets.
pub fn evaluate_release_escalation_gate<F>(
    rows: &[EscalationRecord],
    mut is_anc: F,
) -> Result<Vec<String>, Vec<String>>
where
    F: FnMut(&str) -> Result<bool>,
{
    let (mut errs, mut rel) = (Vec::new(), Vec::new());
    for r in rows {
        match r.state {
            EscalationState::Open | EscalationState::AssignedToWt if r.severity.is_blocking() => {
                errs.push(format!(
                    "[RELEASE_BLOCKED_UNVERIFIED_ESCALATIONS] {} `{}` ({}): {}",
                    r.severity.as_str(),
                    r.esc_id,
                    r.state.as_str(),
                    r.title
                ));
            }
            EscalationState::VerifiedInSeal => {
                let sha = r.verified_commit_sha.as_deref().map_or("", str::trim);
                if !is_valid_commit_sha(sha) {
                    errs.push(format!(
                        "[RELEASE_BLOCKED_CORRUPT_ESCALATION_SHA] `{}`",
                        r.esc_id
                    ));
                } else {
                    match is_anc(sha) {
                        Ok(true) => rel.push(r.esc_id.clone()),
                        Ok(false) if r.severity.is_blocking() => errs.push(format!(
                            "[RELEASE_BLOCKED_UNMERGED_ESCALATION] {} `{}` sealed at `{sha}` is not an ancestor of release HEAD",
                            r.severity.as_str(),
                            r.esc_id
                        )),
                        Ok(false) => {}
                        Err(e) => errs.push(format!(
                            "[RELEASE_BLOCKED_ANCESTOR_CHECK_ERROR] `{}`: {e}",
                            r.esc_id
                        )),
                    }
                }
            }
            EscalationState::Open
            | EscalationState::AssignedToWt
            | EscalationState::ReleasedResolved => {}
        }
    }
    if errs.is_empty() { Ok(rel) } else { Err(errs) }
}

/// Builds the scoped SQL query for `harness.escalations` (unscoped for `None` or central `harness-flow`, project+`shared` otherwise).
pub(crate) fn build_fetch_pg_escalations_sql(
    project_id: Option<&str>,
    include_released: bool,
) -> Result<String> {
    let mut cls = Vec::new();
    if !include_released {
        cls.push("state <> 'RELEASED_RESOLVED'".into());
    }
    let scoped = project_id
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "harness-flow");
    if let Some(pid) = scoped {
        cls.push(format!(
            "(project_id = {} OR project_id = 'shared')",
            sql_quote_strict(pid)?
        ));
    }
    let wh = if cls.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", cls.join(" AND "))
    };
    Ok(format!(
        "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text FROM (\
         SELECT esc_id, project_id, source_wt, severity, title, details, state, \
         assigned_wt, verified_wt, verified_commit_sha, released_in, deferred_reason \
         FROM harness.escalations {wh} \
         ORDER BY CASE severity WHEN 'P0' THEN 0 WHEN 'P1' THEN 1 ELSE 2 END, esc_id ASC) t;"
    ))
}

/// Fetches escalation rows from PostgreSQL `harness.escalations` (empty only in `FileOnly` mode; fail-closed in `Postgres` mode).
pub fn fetch_pg_escalations(
    store: &StateStore,
    project_id: Option<&str>,
    include_released: bool,
) -> Result<Vec<EscalationRecord>> {
    if store.backend == StateBackend::FileOnly {
        return Ok(Vec::new());
    }
    let sql = build_fetch_pg_escalations_sql(project_id, include_released)?;
    let raw = store
        .pg
        .exec_sql(&sql)
        .context("[PG_ESCALATIONS_QUERY_FAILED]")?;
    let t = raw.trim();
    if t.is_empty() {
        anyhow::bail!("[PG_ESCALATIONS_EMPTY_RESULT]");
    }
    serde_json::from_str(t).context("[PG_ESCALATIONS_PARSE_FAILED]")
}

/// Atomically inserts a new `OPEN` escalation row into PostgreSQL `harness.escalations` (no-op in `FileOnly` mode).
pub fn insert_pg_escalation(
    store: &StateStore,
    project_id: &str,
    source_wt: &str,
    severity: EscalationSeverity,
    title: &str,
    details: &str,
) -> Result<Option<String>> {
    if store.backend == StateBackend::FileOnly {
        return Ok(None);
    }
    let (pid, ttl) = (project_id.trim(), title.trim());
    if pid.is_empty() || !is_valid_escalation_wt_id(source_wt) || ttl.is_empty() {
        anyhow::bail!("[ESCALATION_INVALID_INPUT] `{pid}` `{source_wt}`");
    }
    let (qp, qw, qs, qt, qd) = (
        sql_quote_strict(pid)?,
        sql_quote_strict(source_wt.trim())?,
        sql_quote_strict(severity.as_str())?,
        sql_quote_strict(ttl)?,
        sql_quote_strict(details.trim())?,
    );
    let sql = format!(
        "WITH n AS (SELECT 'ESC-' || LPAD((COALESCE(MAX(CAST(SUBSTRING(esc_id FROM 5) AS INTEGER)),0)+1)::text,3,'0') AS id FROM harness.escalations) \
         INSERT INTO harness.escalations (esc_id, project_id, source_wt, severity, title, details, state) \
         SELECT id, {qp}, {qw}, {qs}, {qt}, {qd}, 'OPEN' FROM n RETURNING esc_id;"
    );
    let id = store
        .pg
        .exec_sql(&sql)
        .context("[PG_ESCALATIONS_INSERT_FAILED]")?
        .trim()
        .to_string();
    if !is_valid_esc_id(&id) {
        anyhow::bail!("[PG_ESCALATIONS_INSERT_INVALID_ID] `{id}`");
    }
    Ok(Some(id))
}

/// Live C3 bundle helper: fetches bound PG escalations for the active contract (fail-closed on parse, backend, PG, or missing-ticket errors).
pub fn load_bound_escalations_c3_context(wt_dir: &Path, contract_raw: &str) -> Result<String> {
    let val: serde_json::Value =
        serde_json::from_str(contract_raw).context("[PG_ESCALATIONS_CONTRACT_PARSE_ERROR]")?;
    let ids = extract_contract_resolves_escalations(&val).map_err(|e| anyhow::anyhow!("{e}"))?;
    if ids.is_empty() {
        return Ok(String::new());
    }
    let cfg = HarnessRuntimeConfig::for_repo_root(wt_dir.to_path_buf());
    let store = StateStore::new(&cfg);
    if store.backend == StateBackend::FileOnly {
        anyhow::bail!(
            "[PG_ESCALATIONS_FILE_ONLY_UNAVAILABLE] Bound escalations {ids:?} require Postgres backend."
        );
    }
    let rows = fetch_pg_escalations(&store, Some(&cfg.repo.project_id), true)?;
    let missing: Vec<&str> = ids
        .iter()
        .filter(|id| !rows.iter().any(|r| r.esc_id == **id))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        anyhow::bail!("[PG_ESCALATIONS_MISSING_TICKETS] {}", missing.join(", "));
    }
    Ok(render_bound_escalations_for_c3_section(&ids, &rows))
}

/// Fail-closed contract reader enforcing Gate 1 (`--preflight-wt`) or Gate 2 (`--close-prepare`) against PG `harness.escalations`.
pub fn enforce_contract_file_pg_escalations(
    store: &StateStore,
    project_id: &str,
    wt_id: &str,
    contract_path: &Path,
    is_close_prepare: bool,
) -> Result<(), Vec<String>> {
    let raw = fs::read_to_string(contract_path)
        .map_err(|e| vec![format!("[ESCALATION_CONTRACT_READ_ERROR] {e}")])?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| vec![format!("[ESCALATION_CONTRACT_PARSE_ERROR] {e}")])?;
    let bound = extract_contract_resolves_escalations(&val).map_err(|e| vec![e])?;
    if !bound.is_empty() && store.backend == StateBackend::FileOnly {
        let gate = if is_close_prepare {
            "--close-prepare"
        } else {
            "--preflight-wt"
        };
        return Err(vec![format!(
            "[PG_ESCALATIONS_FILE_ONLY_UNAVAILABLE] Bound escalations {bound:?} require Postgres backend for `{gate}`."
        )]);
    }
    if !is_close_prepare {
        let rows = fetch_pg_escalations(store, Some(project_id), false)
            .map_err(|e| vec![format!("{e:#}")])?;
        let has_deferred = val
            .get("deferred_escalations")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty());
        let owner_vk = if has_deferred {
            let p_err = || vec!["[ESCALATION_DEFER_VAULT_ERROR] missing contract parent".into()];
            let dir = contract_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(p_err)?;
            let (vk, _, _) = crate::vault_crypto::resolve_owner_public_key_and_pin(dir, &[])
                .map_err(|e| vec![format!("[ESCALATION_DEFER_VAULT_ERROR] {e:#}")])?;
            Some(vk)
        } else {
            None
        };
        return evaluate_preflight_open_escalations(&rows, &val, wt_id, owner_vk.as_ref());
    }
    if bound.is_empty() {
        return Ok(());
    }
    let rows =
        fetch_pg_escalations(store, Some(project_id), true).map_err(|e| vec![format!("{e:#}")])?;
    let ok_ids = evaluate_close_prepare_escalation_bindings(&bound, &rows, wt_id)?;
    let q_wt = sql_quote_strict(wt_id.trim()).map_err(|e| vec![e.to_string()])?;
    for id in ok_ids {
        let q_id = sql_quote_strict(&id).map_err(|e| vec![e.to_string()])?;
        let sql = format!(
            "WITH u AS (UPDATE harness.escalations SET state='ASSIGNED_TO_WT', assigned_wt={q_wt}, updated_at=NOW() WHERE esc_id={q_id} AND state IN ('OPEN','ASSIGNED_TO_WT') RETURNING esc_id) SELECT COUNT(*) FROM u;"
        );
        let cnt: usize = store
            .pg
            .exec_sql(&sql)
            .map_err(|e| vec![format!("[PG_ESCALATION_ASSIGN_FAILED] `{id}`: {e}")])?
            .trim()
            .parse()
            .map_err(|e| vec![format!("[PG_ESCALATION_ASSIGN_COUNT_PARSE] `{id}`: {e}")])?;
        if cnt != 1 {
            return Err(vec![format!(
                "[PG_ESCALATION_ASSIGN_CONFLICT] `{id}` updated {cnt} rows (expected 1)."
            )]);
        }
    }
    Ok(())
}

/// Transitions all `ASSIGNED_TO_WT` escalations for `wt_id` to `VERIFIED_IN_SEAL` during `--complete-seal`.
pub fn mark_pg_escalations_verified_in_seal(
    store: &StateStore,
    wt_id: &str,
    sealed_head_sha: &str,
    contract_path: Option<&Path>,
) -> Result<usize> {
    let bound = if let Some(cp) = contract_path.filter(|p| p.is_file()) {
        let raw = fs::read_to_string(cp).context("[ESCALATION_CONTRACT_READ_ERROR]")?;
        let val: serde_json::Value =
            serde_json::from_str(&raw).context("[ESCALATION_CONTRACT_PARSE_ERROR]")?;
        extract_contract_resolves_escalations(&val).map_err(|e| anyhow::anyhow!("{e}"))?
    } else {
        Vec::new()
    };
    if store.backend == StateBackend::FileOnly {
        if !bound.is_empty() {
            anyhow::bail!(
                "[PG_ESCALATIONS_FILE_ONLY_UNAVAILABLE] Bound escalations {bound:?} require Postgres backend for `--complete-seal`."
            );
        }
        return Ok(0);
    }
    if !is_valid_escalation_wt_id(wt_id) || !is_valid_commit_sha(sealed_head_sha) {
        anyhow::bail!("[PG_ESCALATION_SEAL_INVALID_ARGS] `{wt_id}` `{sealed_head_sha}`");
    }
    let (q_wt, q_sha) = (
        sql_quote_strict(wt_id.trim())?,
        sql_quote_strict(sealed_head_sha.trim())?,
    );
    let sql = format!(
        "WITH u AS (UPDATE harness.escalations SET state='VERIFIED_IN_SEAL', verified_wt={q_wt}, verified_commit_sha={q_sha}, updated_at=NOW() WHERE state='ASSIGNED_TO_WT' AND assigned_wt={q_wt} RETURNING esc_id) SELECT COALESCE(string_agg(esc_id, ','), '') FROM u;"
    );
    let raw_ids = store
        .pg
        .exec_sql(&sql)
        .context("[PG_ESCALATION_VERIFY_SEAL_FAILED]")?;
    let sealed_set: BTreeSet<String> = raw_ids
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let missing: Vec<&str> = bound
        .iter()
        .filter(|id| !sealed_set.contains(id.as_str()))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        anyhow::bail!(
            "[PG_ESCALATION_VERIFY_SEAL_MISSING_IDS] `{wt_id}` did not seal bound escalations: {}",
            missing.join(", ")
        );
    }
    Ok(sealed_set.len())
}

/// Result of executing a behavioral AC command with optional compile/execution timing split (`RC-4`).
#[derive(Debug, Clone)]
pub struct SplitAcCommandResult {
    /// Final exit code.
    pub exit_code: i32,
    /// Captured stdout.
    pub stdout: String,
    /// Captured stderr.
    pub stderr: String,
    /// True if either phase timed out.
    pub timed_out: bool,
    /// Milliseconds spent compiling.
    pub build_ms: u128,
    /// Milliseconds spent executing.
    pub exec_ms: u128,
    /// True when `--no-run` pre-compilation split ran.
    pub split_applied: bool,
}

fn join_streams(mut a: String, b: &str) -> String {
    if !a.is_empty() && !a.ends_with('\n') && !b.is_empty() {
        a.push('\n');
    }
    a.push_str(b);
    a
}

/// Executes a behavioral AC command, compiling `cargo test --no-run` once and invoking the resulting test binaries directly under a separate execution timer (`RC-4`).
pub fn run_cargo_test_split_build_and_exec(
    repo_root: &Path,
    raw_command: &str,
    timeout_secs: u64,
) -> Result<SplitAcCommandResult> {
    let tokens = tokenize_safe_verification_command(raw_command)
        .map_err(|e| anyhow::anyhow!("[AC_COMMAND_REJECTED] {e}"))?;
    let Some((bt, mut bin_args)) = build_cargo_test_split_plan(&tokens) else {
        let te = Instant::now();
        let r = run_tokenized_command_with_timeout(repo_root, &tokens, timeout_secs)?;
        return Ok(SplitAcCommandResult {
            exit_code: r.exit_code,
            stdout: r.stdout,
            stderr: r.stderr,
            timed_out: r.timed_out,
            build_ms: 0,
            exec_ms: te.elapsed().as_millis(),
            split_applied: false,
        });
    };
    let tb = Instant::now();
    let b = run_tokenized_command_with_timeout(
        repo_root,
        &bt,
        timeout_secs.max(MIN_CARGO_BUILD_PHASE_TIMEOUT_SECS),
    )?;
    let build_ms = tb.elapsed().as_millis();
    if b.timed_out || b.exit_code != 0 {
        return Ok(SplitAcCommandResult {
            exit_code: b.exit_code,
            stdout: b.stdout,
            stderr: b.stderr,
            timed_out: b.timed_out,
            build_ms,
            exec_ms: 0,
            split_applied: true,
        });
    }
    let executables = parse_cargo_test_executables_from_json(&b.stdout, repo_root);
    if executables.is_empty() {
        anyhow::bail!(
            "[AC_SPLIT_NO_TEST_EXECUTABLES] `cargo test --no-run` exited 0 but emitted 0 test executables."
        );
    }
    if std::env::var_os("RUST_TEST_THREADS").is_none()
        && !bin_args.iter().any(|a| a.starts_with("--test-threads"))
        && let Some(threads) = crate::universal_gates::resolve_workspace_test_threads(repo_root)
    {
        bin_args.push(format!("--test-threads={threads}"));
    }
    let te = Instant::now();
    let (mut stdout, mut stderr, mut final_exit, mut timed_out) =
        (String::new(), b.stderr, 0i32, false);
    for (exe, work_dir) in &executables {
        if !Path::new(exe).is_file() {
            anyhow::bail!("[AC_SPLIT_TEST_BINARY_MISSING] `{exe}`");
        }
        let elapsed = te.elapsed().as_secs();
        if elapsed >= timeout_secs {
            timed_out = true;
            final_exit = -1;
            break;
        }
        let mut run_tokens = Vec::with_capacity(1 + bin_args.len());
        run_tokens.push(exe.clone());
        run_tokens.extend(bin_args.iter().cloned());
        let r = run_tokenized_command_with_timeout(work_dir, &run_tokens, timeout_secs - elapsed)?;
        stdout = join_streams(stdout, &r.stdout);
        stderr = join_streams(stderr, &r.stderr);
        if r.timed_out {
            timed_out = true;
            final_exit = -1;
            break;
        }
        if r.exit_code != 0 {
            final_exit = r.exit_code;
            break;
        }
    }
    Ok(SplitAcCommandResult {
        exit_code: final_exit,
        stdout,
        stderr,
        timed_out,
        build_ms,
        exec_ms: te.elapsed().as_millis(),
        split_applied: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        CommitSha, LifecycleState, TreeDigest, WorktreeHarnessCardState,
        canonical_owner_sign_payload,
    };
    use crate::git_worktree::commit_tree_digest;
    use crate::learning_release::{
        ProjectRuntimePin, RustRuntimeRegistry, resolve_dynamic_registered_projects,
        sync_isolated_runtime_state_and_check_pin_changed,
    };
    use crate::vault_crypto::encode_hex;
    use ed25519_dalek::{Signer, SigningKey};
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn mk_tmp(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nrh_wt80b_{tag}_{nanos}"));
        fs::create_dir_all(&dir).expect("mkdir tmp");
        dir
    }

    fn mk_rec(
        id: &str,
        sev: EscalationSeverity,
        state: EscalationState,
        assigned: Option<&str>,
        sha: Option<&str>,
    ) -> EscalationRecord {
        EscalationRecord {
            esc_id: id.to_string(),
            project_id: "harness-flow".to_string(),
            source_wt: "WT-80B".to_string(),
            severity: sev,
            title: format!("Title {id}"),
            details: format!("Details {id}"),
            state,
            assigned_wt: assigned.map(str::to_string),
            verified_wt: assigned.map(str::to_string),
            verified_commit_sha: sha.map(str::to_string),
            released_in: None,
            deferred_reason: None,
        }
    }

    fn git_ok(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("git spawn");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn test_escalation_state_machine_and_three_gates() {
        assert!(EscalationState::Open.can_transition_to(EscalationState::AssignedToWt));
        assert!(EscalationState::AssignedToWt.can_transition_to(EscalationState::VerifiedInSeal));
        assert!(
            EscalationState::VerifiedInSeal.can_transition_to(EscalationState::ReleasedResolved)
        );
        assert!(!EscalationState::Open.can_transition_to(EscalationState::ReleasedResolved));
        assert!(!EscalationState::Open.can_transition_to(EscalationState::VerifiedInSeal));
        assert!(!EscalationState::VerifiedInSeal.can_transition_to(EscalationState::Open));
        assert_eq!(
            EscalationState::parse_strict("VERIFIED_IN_SEAL").expect("valid"),
            EscalationState::VerifiedInSeal
        );
        assert!(EscalationState::parse_strict("CLOSED").is_err());
        assert_eq!(
            EscalationSeverity::parse_strict("p0").expect("p0"),
            EscalationSeverity::P0
        );
        assert!(EscalationSeverity::parse_strict("HIGH").is_err());
        assert!(is_valid_esc_id("ESC-001"));
        assert!(!is_valid_esc_id("ESC-1"));
        assert!(!is_valid_esc_id("BUG-001"));
        assert!(is_valid_escalation_wt_id("WT-80B"));
        assert!(!is_valid_escalation_wt_id("80B"));
        assert!(is_valid_commit_sha("abcdef0"));
        assert!(!is_valid_commit_sha("not-hex"));
        assert!(sql_quote_strict("bad\0nul").is_err());

        let open_p1 = mk_rec(
            "ESC-001",
            EscalationSeverity::P1,
            EscalationState::Open,
            None,
            None,
        );
        let open_p2 = mk_rec(
            "ESC-002",
            EscalationSeverity::P2,
            EscalationState::Open,
            None,
            None,
        );
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let vk = sk.verifying_key();
        let wrong_vk = SigningKey::from_bytes(&[3u8; 32]).verifying_key();
        let defer_sig = encode_hex(
            &sk.sign(canonical_defer_escalation_payload("ESC-001", "WT-80B", "next WT").as_bytes())
                .to_bytes(),
        );
        let empty_tc = serde_json::json!({});
        let err1 = evaluate_preflight_open_escalations(
            &[open_p1.clone(), open_p2.clone()],
            &empty_tc,
            "WT-80B",
            Some(&vk),
        )
        .expect_err("open P1 blocks");
        assert!(err1[0].contains("OPEN_ESCALATIONS_UNACKNOWLEDGED"));
        assert!(
            evaluate_preflight_open_escalations(&[open_p2.clone()], &empty_tc, "WT-80B", None)
                .is_ok()
        );
        assert!(
            evaluate_preflight_open_escalations(
                &[open_p1.clone()],
                &serde_json::json!({"resolves_escalations": ["ESC-001"]}),
                "WT-80B",
                None
            )
            .is_ok()
        );
        assert!(
            evaluate_preflight_open_escalations(
                &[open_p1.clone()],
                &serde_json::json!({"deferred_escalations": [{"esc_id": "ESC-001", "reason": "later", "approved_by_owner": false}]}),
                "WT-80B",
                Some(&vk)
            )
            .is_err()
        );
        let err_unsigned_defer = evaluate_preflight_open_escalations(
            &[open_p1.clone()],
            &serde_json::json!({"deferred_escalations": [{"esc_id": "ESC-001", "reason": "next WT", "approved_by_owner": true}]}),
            "WT-80B",
            Some(&vk),
        )
        .expect_err("unsigned self-asserted deferral must be rejected");
        assert!(err_unsigned_defer[0].contains("ESCALATION_DEFER_SIGNATURE_REQUIRED"));
        let err_wrong_key_defer = evaluate_preflight_open_escalations(
            &[open_p1.clone()],
            &serde_json::json!({"deferred_escalations": [{"esc_id": "ESC-001", "reason": "next WT", "approved_by_owner": true, "owner_signature_hex": defer_sig}]}),
            "WT-80B",
            Some(&wrong_vk),
        )
        .expect_err("wrong-key deferral signature must be rejected");
        assert!(err_wrong_key_defer[0].contains("ESCALATION_DEFER_SIGNATURE_INVALID"));
        assert!(
            evaluate_preflight_open_escalations(
                &[open_p1.clone()],
                &serde_json::json!({"deferred_escalations": [{"esc_id": "ESC-001", "reason": "next WT", "approved_by_owner": true, "owner_signature_hex": defer_sig}]}),
                "WT-80B",
                Some(&vk)
            )
            .is_ok()
        );

        let bound = evaluate_close_prepare_escalation_bindings(
            &["ESC-001".to_string()],
            &[open_p1.clone()],
            "WT-80B",
        )
        .expect("bind");
        assert_eq!(bound, vec!["ESC-001".to_string()]);
        let err_missing = evaluate_close_prepare_escalation_bindings(
            &["ESC-999".to_string()],
            &[open_p1.clone()],
            "WT-80B",
        )
        .expect_err("unknown");
        assert!(err_missing[0].contains("ESCALATION_TICKET_NOT_FOUND"));
        let other_wt = mk_rec(
            "ESC-003",
            EscalationSeverity::P1,
            EscalationState::AssignedToWt,
            Some("WT-99"),
            None,
        );
        let err_other = evaluate_close_prepare_escalation_bindings(
            &["ESC-003".to_string()],
            &[other_wt],
            "WT-80B",
        )
        .expect_err("other wt");
        assert!(err_other[0].contains("ESCALATION_INVALID_STATE_FOR_WT"));
        let rendered =
            render_bound_escalations_for_c3_section(&["ESC-001".to_string()], &[open_p1.clone()]);
        assert!(rendered.contains("ESC-001") && rendered.contains("Title ESC-001"));

        let err_rel = evaluate_release_escalation_gate(&[open_p1], |_| Ok(true))
            .expect_err("open P1 blocks release");
        assert!(err_rel[0].contains("RELEASE_BLOCKED_UNVERIFIED_ESCALATIONS"));
        let ver_anc = mk_rec(
            "ESC-010",
            EscalationSeverity::P1,
            EscalationState::VerifiedInSeal,
            Some("WT-80B"),
            Some("1234567890abcdef"),
        );
        let ver_non_p1 = mk_rec(
            "ESC-011",
            EscalationSeverity::P1,
            EscalationState::VerifiedInSeal,
            Some("WT-80C"),
            Some("fedcba0987654321"),
        );
        let ver_non_p2 = mk_rec(
            "ESC-012",
            EscalationSeverity::P2,
            EscalationState::VerifiedInSeal,
            Some("WT-80D"),
            Some("fedcba0987654321"),
        );
        let err_unmerged =
            evaluate_release_escalation_gate(&[ver_anc.clone(), ver_non_p1], |sha| {
                Ok(sha == "1234567890abcdef")
            })
            .expect_err("non-ancestor verified P1 must block release");
        assert!(err_unmerged[0].contains("RELEASE_BLOCKED_UNMERGED_ESCALATION"));
        assert!(err_unmerged[0].contains("ESC-011"));
        let rel_ids = evaluate_release_escalation_gate(&[ver_anc, ver_non_p2], |sha| {
            Ok(sha == "1234567890abcdef")
        })
        .expect("ancestor P1 released while unmerged non-blocking P2 stays pending");
        assert_eq!(rel_ids, vec!["ESC-010".to_string()]);
        let mut ext_p1 = mk_rec(
            "ESC-013",
            EscalationSeverity::P1,
            EscalationState::Open,
            None,
            None,
        );
        ext_p1.project_id = "nautilus-rust-v2".to_string();
        let err_ext = evaluate_release_escalation_gate(&[ext_p1], |_| Ok(true))
            .expect_err("open P1 from registered downstream project must block release");
        assert!(err_ext[0].contains("RELEASE_BLOCKED_UNVERIFIED_ESCALATIONS"));
        let sql_rel = build_fetch_pg_escalations_sql(None, false).expect("release sql");
        assert!(sql_rel.contains("state <> 'RELEASED_RESOLVED'"));
        assert!(!sql_rel.contains("project_id ="));
        let sql_hf =
            build_fetch_pg_escalations_sql(Some("harness-flow"), false).expect("harness sql");
        assert!(!sql_hf.contains("project_id ="));
        let sql_nrv2 =
            build_fetch_pg_escalations_sql(Some("nautilus-rust-v2"), false).expect("proj sql");
        assert!(sql_nrv2.contains("(project_id = 'nautilus-rust-v2' OR project_id = 'shared')"));
        let inbox = format_harness_inbox_report(&[open_p2], false);
        assert!(inbox.contains("ESC-002") && inbox.contains("Mode=ACTIVE"));
    }

    #[test]
    fn test_rc4_cargo_test_split_builder() {
        let (build, bin_args) = build_cargo_test_split_plan(&[
            "cargo".into(),
            "test".into(),
            "--workspace".into(),
            "test_case_a".into(),
            "--".into(),
            "--nocapture".into(),
        ])
        .expect("split");
        assert_eq!(
            build,
            vec![
                "cargo",
                "test",
                "--workspace",
                "--no-run",
                "--message-format=json-render-diagnostics"
            ]
        );
        assert_eq!(bin_args, vec!["test_case_a", "--nocapture"]);
        let (build_only, bin_only) = build_cargo_test_split_plan(&[
            "cargo".into(),
            "test".into(),
            "--workspace".into(),
            "--".into(),
            "--nocapture".into(),
        ])
        .expect("split plan");
        assert_eq!(
            build_only,
            vec![
                "cargo",
                "test",
                "--workspace",
                "--no-run",
                "--message-format=json-render-diagnostics"
            ]
        );
        assert_eq!(bin_only, vec!["--nocapture"]);
        assert!(
            build_cargo_test_split_plan(&["cargo".into(), "test".into(), "--no-run".into()])
                .is_none()
        );
        assert!(
            build_cargo_test_split_plan(&["cargo".into(), "clippy".into(), "--workspace".into()])
                .is_none()
        );
        let sample_json = concat!(
            "{\"reason\":\"compiler-artifact\",\"profile\":{\"test\":false},\"executable\":\"/tmp/bin\",\"manifest_path\":\"/tmp/p/Cargo.toml\"}\n",
            "{\"reason\":\"compiler-artifact\",\"profile\":{\"test\":true},\"executable\":null,\"manifest_path\":\"/tmp/p/Cargo.toml\"}\n",
            "{\"reason\":\"compiler-artifact\",\"profile\":{\"test\":true},\"executable\":\"/tmp/test_a\",\"manifest_path\":\"/tmp/p/Cargo.toml\"}\n",
            "{\"reason\":\"compiler-artifact\",\"profile\":{\"test\":true},\"executable\":\"/tmp/test_a\",\"manifest_path\":\"/tmp/p/Cargo.toml\"}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n"
        );
        let parsed = parse_cargo_test_executables_from_json(sample_json, Path::new("/fallback"));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "/tmp/test_a");
        assert_eq!(parsed[0].1, std::path::PathBuf::from("/tmp/p"));
    }

    #[test]
    fn test_rc6_diamond_merge_provenance_positive_and_negative() -> Result<()> {
        let repo = mk_tmp("diamond");
        git_ok(&repo, &["init", "-b", "main"]);
        git_ok(&repo, &["config", "user.email", "ci@test.local"]);
        git_ok(&repo, &["config", "user.name", "CI"]);
        fs::write(repo.join("base.txt"), "base\n")?;
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "base"]);

        git_ok(&repo, &["checkout", "-b", "feat/wtA"]);
        fs::write(repo.join("a.txt"), "a\n")?;
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "wtA"]);
        let sha_a = git_ok(&repo, &["rev-parse", "HEAD"]);
        let tree_a = commit_tree_digest(&repo, &sha_a)?;

        git_ok(&repo, &["checkout", "main"]);
        git_ok(&repo, &["checkout", "-b", "feat/wtB"]);
        fs::write(repo.join("b.txt"), "b\n")?;
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "wtB"]);
        let sha_b = git_ok(&repo, &["rev-parse", "HEAD"]);
        let tree_b = commit_tree_digest(&repo, &sha_b)?;

        git_ok(&repo, &["checkout", "main"]);
        git_ok(&repo, &["merge", "--ff-only", "feat/wtA"]);
        git_ok(
            &repo,
            &["merge", "--no-ff", "feat/wtB", "-m", "diamond merge"],
        );

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let make_card = |wt: &str, br: &str, sha: &str, tree: &TreeDigest| {
            let sig = encode_hex(
                &sk.sign(canonical_owner_sign_payload(wt, br, tree).as_bytes())
                    .to_bytes(),
            );
            WorktreeHarnessCardState {
                wt_id: wt.to_string(),
                branch_name: br.to_string(),
                project_id: "harness-flow".to_string(),
                lifecycle_state: LifecycleState::ClosedWithEvidence.as_str().to_string(),
                sealed_head_sha: Some(CommitSha::parse(sha).expect("valid sha")),
                owner_signed_tree_hash: Some(tree.clone()),
                owner_signature_hash: sig,
                ..Default::default()
            }
        };
        let card_a = make_card("WT-A", "feat/wtA", &sha_a, &tree_a);
        let card_b = make_card("WT-B", "feat/wtB", &sha_b, &tree_b);

        let verdict =
            verify_diamond_merge_provenance(&repo, &[card_a.clone(), card_b.clone()], &vk)?
                .expect("verdict");
        assert!(verdict.sealed_wt_id.contains("WT-A") && verdict.sealed_wt_id.contains("WT-B"));

        let err_unsigned = verify_diamond_merge_provenance(&repo, &[card_a.clone()], &vk)
            .expect_err("unsigned parent B");
        assert!(
            err_unsigned
                .to_string()
                .contains("DIAMOND_MERGE_UNSIGNED_PARENT")
        );

        git_ok(&repo, &["checkout", "-b", "feat/wtC", &sha_a]);
        fs::write(repo.join("c.txt"), "c\n")?;
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "wtC"]);
        let sha_c = git_ok(&repo, &["rev-parse", "HEAD"]);
        let tree_c = commit_tree_digest(&repo, &sha_c)?;
        let card_c = make_card("WT-C", "feat/wtC", &sha_c, &tree_c);

        git_ok(&repo, &["checkout", "main"]);
        git_ok(&repo, &["merge", "--no-ff", "--no-commit", "feat/wtC"]);
        fs::write(repo.join("a.txt"), "evil injected line\n")?;
        git_ok(&repo, &["add", "a.txt"]);
        git_ok(&repo, &["commit", "-m", "evil merge"]);
        let err_evil = verify_diamond_merge_provenance(&repo, &[card_a, card_b, card_c], &vk)
            .expect_err("evil merge");
        assert!(
            err_evil
                .to_string()
                .contains("EVIL_MERGE_NON_METADATA_EDIT")
        );

        fs::remove_dir_all(&repo).ok();
        Ok(())
    }

    #[test]
    fn test_rc6_dynamic_registered_projects_and_no_churn_runtime_pin() -> Result<()> {
        let dir = mk_tmp("reg_proj");
        let reg_path = dir.join("rust_runtime_registry.json");
        let rust_root = dir.join("nautilus-rust-v2");
        let harness_root = dir.join("harness-flow");
        let extra_root = dir.join("custom-consumer");
        fs::create_dir_all(&rust_root)?;
        fs::create_dir_all(&harness_root)?;
        fs::create_dir_all(&extra_root)?;

        let existing = RustRuntimeRegistry {
            schema_version: "1.0.0".to_string(),
            latest_active_runtime: "NRH-2.0.14".to_string(),
            active_version: "NRH-2.0.14".to_string(),
            binary_fnv1a64: "abcd".to_string(),
            source_code_fnv1a64: "ef01".to_string(),
            vault_path: "D:/harness-flow/bin/releases/NRH-2.0.14/nautilus-rust-harness.exe"
                .to_string(),
            registered_projects: vec![
                "D:/nautilus-v2".to_string(),
                extra_root.to_string_lossy().replace('\\', "/"),
            ],
        };
        fs::write(&reg_path, serde_json::to_string_pretty(&existing)?)?;

        let resolved = resolve_dynamic_registered_projects(&reg_path, &rust_root, &harness_root)?;
        assert!(!resolved.iter().any(|p| p.contains("nautilus-v2")));
        assert!(resolved.iter().any(|p| p.contains("custom-consumer")));
        assert!(resolved.iter().any(|p| p.contains("nautilus-rust-v2")));
        assert!(resolved.iter().any(|p| p.contains("harness-flow")));

        fs::create_dir_all(rust_root.join(".git"))?;
        fs::create_dir_all(rust_root.join(".agents"))?;
        let pin = ProjectRuntimePin {
            schema_version: "1.0.0".to_string(),
            runtime_version_pin: "NRH-2.0.15".to_string(),
            central_vault_path: "D:/harness-flow/bin/releases/NRH-2.0.15/bin.exe".to_string(),
            binary_fnv1a64: "1111".to_string(),
            source_code_fnv1a64: "2222".to_string(),
            synced_at: "1000".to_string(),
        };
        assert!(sync_isolated_runtime_state_and_check_pin_changed(
            &rust_root, &pin
        )?);
        assert!(
            rust_root
                .join(".git/harness_state/runtime_sync_state.json")
                .is_file()
        );
        fs::write(
            rust_root.join(".agents/harness_runtime_lock.json"),
            serde_json::to_string_pretty(&pin)?,
        )?;
        let pin_new_ts = ProjectRuntimePin {
            synced_at: "2000".to_string(),
            ..pin.clone()
        };
        assert!(!sync_isolated_runtime_state_and_check_pin_changed(
            &rust_root,
            &pin_new_ts
        )?);
        let pin_bumped = ProjectRuntimePin {
            runtime_version_pin: "NRH-2.0.16".to_string(),
            ..pin
        };
        assert!(sync_isolated_runtime_state_and_check_pin_changed(
            &rust_root,
            &pin_bumped
        )?);

        fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn test_wt80b_lint1_lint2_lint3_lint4_and_rc4_guards() -> Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let (mp, manifest) = crate::universal_gates::load_repo_invariant_manifest(repo_root)?
            .expect("harness_invariants.json");
        let tmp = mk_tmp("lint124");
        let bad_src = tmp.join("crates/nautilus-rust-harness/src/bad_gate.rs");
        fs::create_dir_all(bad_src.parent().expect("parent"))?;
        fs::write(
            &bad_src,
            "pub fn f() -> bool {\n    let security_ok = None.unwrap_or(true);\n    let _x = (security_ok, clippy_passed: false, gate_passed: true);\n    security_ok\n}\n",
        )?;
        let mut findings = Vec::new();
        let rel_mp = mp
            .strip_prefix(repo_root)
            .unwrap_or(&mp)
            .to_string_lossy()
            .replace('\\', "/");
        crate::universal_gates::evaluate_invariant_manifest(
            &tmp,
            &rel_mp,
            &manifest,
            &mut findings,
        )?;
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"HARNESS-NO-FAIL-OPEN-UNWRAP-OR-TRUE-SECURITY"));
        assert!(ids.contains(&"HARNESS-NO-HARDCODED-GATE-PASSED-FALSE"));
        assert!(ids.contains(&"HARNESS-NO-HARDCODED-GATE-PASSED-TRUE"));

        let ddl_tok = ["DROP", "TABLE"].join(" ");
        let mut dirs: Vec<String> = Vec::new();
        let lint2_safe = tmp.join("lint2_safe");
        let test_ddl = lint2_safe.join("crates/nautilus-rust-harness/src/fixture_mod.rs");
        fs::create_dir_all(test_ddl.parent().expect("parent"))?;
        fs::write(
            &test_ddl,
            format!(
                "pub fn safe() -> usize {{ 1 }}\n#[cfg(test)]\nmod tests {{\n    #[test]\n    fn t() {{ let _s = \"{ddl_tok} foo\"; }}\n}}\n"
            ),
        )?;
        let integ_ddl = lint2_safe.join("crates/nautilus-rust-harness/tests/ddl_fixture_test.rs");
        fs::create_dir_all(integ_ddl.parent().expect("parent"))?;
        fs::write(
            &integ_ddl,
            format!("#[test]\nfn t() {{ let _s = \"{ddl_tok} bar\"; }}\n"),
        )?;
        crate::quality_audit::audit_code_hygiene_and_safety_boundaries(&lint2_safe, &mut dirs)?;
        assert!(
            !dirs
                .iter()
                .any(|d| d.contains("DESTRUCTIVE_COMMAND_VIOLATION")),
            "{dirs:?}"
        );
        let lint2_prod = tmp.join("lint2_prod");
        let prod_ddl = lint2_prod.join("crates/nautilus-rust-harness/src/prod_ddl.rs");
        fs::create_dir_all(prod_ddl.parent().expect("parent"))?;
        fs::write(
            &prod_ddl,
            format!("pub fn bad() -> &'static str {{ \"{ddl_tok} prod_tbl\" }}\n"),
        )?;
        crate::quality_audit::audit_code_hygiene_and_safety_boundaries(&lint2_prod, &mut dirs)?;
        assert!(
            dirs.iter()
                .any(|d| d.contains("DESTRUCTIVE_COMMAND_VIOLATION"))
        );

        let grepo = mk_tmp("lint4_git");
        git_ok(&grepo, &["init", "-b", "main"]);
        git_ok(&grepo, &["config", "user.email", "ci@test.local"]);
        git_ok(&grepo, &["config", "user.name", "CI"]);
        fs::create_dir_all(grepo.join("docs/reports"))?;
        fs::create_dir_all(grepo.join("crates/m/src"))?;
        fs::write(grepo.join("crates/m/src/lib.rs"), "pub fn x() {}\n")?;
        git_ok(&grepo, &["add", "."]);
        git_ok(&grepo, &["commit", "-m", "init"]);
        let base_sha = git_ok(&grepo, &["rev-parse", "HEAD"]);
        assert!(
            !crate::git_worktree::is_staged_commit_metadata_or_attestation_only(&grepo, "WT-80B")?
        );
        fs::write(
            grepo.join("docs/reports/reviewer_attestation_wt80b.json"),
            "{}\n",
        )?;
        git_ok(
            &grepo,
            &["add", "docs/reports/reviewer_attestation_wt80b.json"],
        );
        assert!(
            crate::git_worktree::is_staged_commit_metadata_or_attestation_only(&grepo, "WT-80B")?
        );
        assert!(
            !crate::git_worktree::is_staged_commit_metadata_or_attestation_only(&grepo, "WT-99")?
        );
        fs::write(
            grepo.join("crates/m/src/lib.rs"),
            "pub fn x() { let _ = 1; }\n",
        )?;
        git_ok(&grepo, &["add", "crates/m/src/lib.rs"]);
        assert!(
            !crate::git_worktree::is_staged_commit_metadata_or_attestation_only(&grepo, "WT-80B")?
        );

        fs::create_dir_all(grepo.join("crates/m/tests"))?;
        let mut huge_test = String::with_capacity(140_000);
        for i in 0..2200 {
            huge_test.push_str(&format!(
                "#[test]\nfn test_case_{i}() {{ let val = {i}; assert_eq!(val, {i}); }}\n"
            ));
        }
        fs::write(
            grepo.join("crates/m/tests/huge_integration_test.rs"),
            &huge_test,
        )?;
        git_ok(&grepo, &["add", "."]);
        git_ok(&grepo, &["commit", "-m", "add huge integration test"]);
        let bundle =
            crate::c3_evaluator::build_clean_c3_context_bundle(&grepo, "WT-80B", Some(&base_sha))?;
        assert!(
            bundle.truncated_prod_files.is_empty(),
            "{:?}",
            bundle.truncated_prod_files
        );

        let res = run_cargo_test_split_build_and_exec(&grepo, "git status --short", 30)?;
        assert_eq!(res.exit_code, 0);
        assert!(!res.split_applied);
        assert_eq!(res.build_ms, 0);
        let bad_build = run_cargo_test_split_build_and_exec(
            &grepo,
            "cargo test --manifest-path nonexistent_Cargo.toml",
            30,
        )?;
        assert!(bad_build.split_applied);
        assert_ne!(bad_build.exit_code, 0);
        assert_eq!(bad_build.exec_ms, 0);

        let rc4_dir = tmp.join("rc4_mini");
        fs::create_dir_all(rc4_dir.join("src"))?;
        fs::write(
            rc4_dir.join("Cargo.toml"),
            "[package]\nname = \"rc4_mini\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(
            rc4_dir.join("src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn test_rc4_pass_case() { assert_eq!(2 + 2, 4); }\n    #[test]\n    fn test_rc4_fail_case() { assert_eq!(2 + 2, 5); }\n}\n",
        )?;
        let pass_run =
            run_cargo_test_split_build_and_exec(&rc4_dir, "cargo test test_rc4_pass_case", 60)?;
        assert!(pass_run.split_applied);
        assert_eq!(pass_run.exit_code, 0);
        assert!(!pass_run.timed_out);
        assert!(pass_run.build_ms > 0);
        assert!(pass_run.stdout.contains("test_rc4_pass_case ... ok"));
        let fail_run =
            run_cargo_test_split_build_and_exec(&rc4_dir, "cargo test test_rc4_fail_case", 60)?;
        assert!(fail_run.split_applied);
        assert_ne!(fail_run.exit_code, 0);
        assert!(!fail_run.timed_out);
        assert!(fail_run.stdout.contains("test_rc4_fail_case ... FAILED"));

        let mut cli_cfg = HarnessRuntimeConfig::for_repo_root(grepo.clone());
        cli_cfg.state_backend = StateBackend::FileOnly;
        cli_cfg.repo.harness_flow_root = grepo.clone();
        let cli_store = StateStore::new(&cli_cfg);
        let main_err = handle_escalation_cli_commands(
            &cli_cfg,
            &cli_store,
            &[
                "--escalate-harness".into(),
                "WT-80B".into(),
                "--issue".into(),
                "on main".into(),
            ],
        )
        .expect_err("main branch must reject --escalate-harness");
        assert!(
            main_err
                .to_string()
                .contains("ESCALATION_ACTIVE_WT_REQUIRED")
        );
        git_ok(&grepo, &["checkout", "-b", "feat/wt80b-demo"]);
        fs::write(
            grepo.join("task_contract.json"),
            "{\"task_id\":\"WT-80B\"}\n",
        )?;
        let spoof_err = handle_escalation_cli_commands(
            &cli_cfg,
            &cli_store,
            &[
                "--escalate-harness".into(),
                "WT-99".into(),
                "--issue".into(),
                "spoof".into(),
            ],
        )
        .expect_err("mismatched worktree ID must be rejected");
        assert!(spoof_err.to_string().contains("ESCALATION_WT_ID_MISMATCH"));
        assert!(!cli_cfg.repo.escalations_inbox_path().exists());
        let ok_cli = handle_escalation_cli_commands(
            &cli_cfg,
            &cli_store,
            &[
                "--escalate-harness".into(),
                "WT-80B".into(),
                "--issue".into(),
                "legit active wt escalation".into(),
            ],
        )?;
        assert!(ok_cli);
        assert!(
            fs::read_to_string(cli_cfg.repo.escalations_inbox_path())?
                .contains("legit active wt escalation")
        );

        assert_eq!(
            load_bound_escalations_c3_context(&grepo, "{\"task_id\":\"WT-80B\"}")?,
            ""
        );
        let bad_json = load_bound_escalations_c3_context(&grepo, "{not-json")
            .expect_err("malformed contract json must fail closed");
        assert!(
            bad_json
                .to_string()
                .contains("PG_ESCALATIONS_CONTRACT_PARSE_ERROR")
        );
        let bad_id =
            load_bound_escalations_c3_context(&grepo, "{\"resolves_escalations\":[\"BAD-1\"]}")
                .expect_err("invalid escalation id must fail closed");
        assert!(bad_id.to_string().contains("ESCALATION_CONTRACT_INVALID"));
        fs::write(
            grepo.join("task_contract.json"),
            "{\"task_id\":\"WT-80B\",\"resolves_escalations\":[\"BAD-1\"]}\n",
        )?;
        let c3_fail =
            crate::c3_evaluator::build_clean_c3_context_bundle(&grepo, "WT-80B", Some(&base_sha))
                .expect_err("C3 bundle must propagate bound escalation loader errors");
        assert!(c3_fail.to_string().contains("ESCALATION_CONTRACT_INVALID"));

        let tc_empty = grepo.join("tc_empty.json");
        fs::write(&tc_empty, "{\"task_id\":\"WT-80B\"}\n")?;
        let tc_bound = grepo.join("tc_bound.json");
        fs::write(
            &tc_bound,
            "{\"task_id\":\"WT-80B\",\"resolves_escalations\":[\"ESC-001\"]}\n",
        )?;
        assert!(
            enforce_contract_file_pg_escalations(
                &cli_store,
                "harness-flow",
                "WT-80B",
                &tc_empty,
                true
            )
            .is_ok()
        );
        assert!(
            enforce_contract_file_pg_escalations(
                &cli_store,
                "harness-flow",
                "WT-80B",
                &tc_empty,
                false
            )
            .is_ok()
        );
        let close_fo_err = enforce_contract_file_pg_escalations(
            &cli_store,
            "harness-flow",
            "WT-80B",
            &tc_bound,
            true,
        )
        .expect_err("FileOnly --close-prepare with bound escalations must fail closed");
        assert!(
            close_fo_err
                .iter()
                .any(|e| e.contains("PG_ESCALATIONS_FILE_ONLY_UNAVAILABLE"))
        );
        let pre_fo_err = enforce_contract_file_pg_escalations(
            &cli_store,
            "harness-flow",
            "WT-80B",
            &tc_bound,
            false,
        )
        .expect_err("FileOnly --preflight-wt with bound escalations must fail closed");
        assert!(
            pre_fo_err
                .iter()
                .any(|e| e.contains("PG_ESCALATIONS_FILE_ONLY_UNAVAILABLE"))
        );
        assert_eq!(
            mark_pg_escalations_verified_in_seal(&cli_store, "WT-80B", "deadbee", Some(&tc_empty))?,
            0
        );
        let seal_fo_err =
            mark_pg_escalations_verified_in_seal(&cli_store, "WT-80B", "deadbee", Some(&tc_bound))
                .expect_err("FileOnly --complete-seal with bound escalations must fail closed");
        assert!(
            seal_fo_err
                .to_string()
                .contains("PG_ESCALATIONS_FILE_ONLY_UNAVAILABLE")
        );

        let ok_log = "running 1 test\ntest t_ok ... ok\n\ntest result: ok. 1 passed; 0 failed;\n";
        fs::write(grepo.join("docs/reports/ac_behavior_wt80b.log"), ok_log)?;
        crate::git_worktree::save_verified_audit_reuse(
            &grepo,
            "WT-80B",
            &["t_ok".into()],
            ok_log,
            false,
        )?;
        assert!(
            crate::git_worktree::try_load_verified_audit_reuse(&grepo, "WT-80B", &["t_ok".into()])
                .is_none(),
            "passing test log without strict clippy evidence must refuse audit reuse receipt"
        );

        fs::remove_dir_all(&tmp).ok();
        fs::remove_dir_all(&grepo).ok();
        Ok(())
    }

    #[test]
    fn test_wt80b_sql_09_idempotent_double_apply_and_state_transition_trigger() -> Result<()> {
        let migration_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../sql/09_harness_escalations_lifecycle.sql");
        let migration_sql = fs::read_to_string(&migration_path)
            .with_context(|| format!("Failed reading {}", migration_path.display()))?;
        for required_ddl in [
            "CREATE TABLE IF NOT EXISTS harness.escalations",
            "CREATE OR REPLACE FUNCTION harness.enforce_escalation_state_transition()",
            "CREATE OR REPLACE TRIGGER trg_harness_escalations_state_transition",
            "CREATE OR REPLACE VIEW harness.v_open_harness_escalations",
            "ILLEGAL_ESCALATION_INITIAL_STATE",
            "ILLEGAL_ESCALATION_STATE_TRANSITION",
            "IMMUTABLE_ESCALATION_SEAL_PROVENANCE",
            "IMMUTABLE_ESCALATION_RELEASED",
            "IMMUTABLE_ESCALATION_DELETE_FORBIDDEN",
        ] {
            assert!(
                migration_sql.contains(required_ddl),
                "Missing expected DDL fragment `{required_ddl}` in sql/09_harness_escalations_lifecycle.sql"
            );
        }

        let exec = crate::pg_store::PgExecutor::new(crate::config::PgConnectionConfig::from_env());
        let probe = exec.exec_sql("SELECT 1;");
        if probe.is_err() && std::env::var("CI").ok().as_deref() == Some("true") {
            return Ok(());
        }
        probe.context("Live PostgreSQL :5442 must be reachable for WT-80B SQL-09 canary")?;

        let canary_sql = format!(
            "BEGIN;\n\
             SELECT pg_advisory_xact_lock(80009);\n\
             {migration_sql}\n\
             {migration_sql}\n\
             DO $$\n\
             DECLARE\n\
                 v_blocked BOOLEAN;\n\
             BEGIN\n\
                 -- 1. Direct INSERT into non-OPEN state must be rejected\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     INSERT INTO harness.escalations (esc_id, project_id, source_wt, severity, title, state, verified_wt, verified_commit_sha)\n\
                     VALUES ('ESC-999990', 'harness-flow', 'WT-80B', 'P1', 'illegal init', 'VERIFIED_IN_SEAL', 'WT-80B', 'deadbee');\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block non-OPEN initial INSERT'; END IF;\n\
                 -- 2. Valid OPEN insert\n\
                 INSERT INTO harness.escalations (esc_id, project_id, source_wt, severity, title, state)\n\
                 VALUES ('ESC-999991', 'harness-flow', 'WT-80B', 'P1', 'lifecycle canary', 'OPEN');\n\
                 -- 3. Reject OPEN -> VERIFIED_IN_SEAL skip\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     UPDATE harness.escalations SET state='VERIFIED_IN_SEAL', verified_wt='WT-80B', verified_commit_sha='deadbee' WHERE esc_id='ESC-999991';\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block OPEN -> VERIFIED_IN_SEAL'; END IF;\n\
                 -- 4. Reject OPEN -> RELEASED_RESOLVED skip\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     UPDATE harness.escalations SET state='RELEASED_RESOLVED', released_in='NRH-2.0.15' WHERE esc_id='ESC-999991';\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block OPEN -> RELEASED_RESOLVED'; END IF;\n\
                 -- 5. Allow OPEN -> ASSIGNED_TO_WT and same-state update\n\
                 UPDATE harness.escalations SET state='ASSIGNED_TO_WT', assigned_wt='WT-80B' WHERE esc_id='ESC-999991';\n\
                 UPDATE harness.escalations SET state='ASSIGNED_TO_WT', assigned_wt='WT-80B', details='idempotent bind' WHERE esc_id='ESC-999991';\n\
                 -- 6. Reject backward ASSIGNED_TO_WT -> OPEN and skip ASSIGNED_TO_WT -> RELEASED_RESOLVED\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     UPDATE harness.escalations SET state='OPEN' WHERE esc_id='ESC-999991';\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block ASSIGNED_TO_WT -> OPEN'; END IF;\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     UPDATE harness.escalations SET state='RELEASED_RESOLVED', released_in='NRH-2.0.15' WHERE esc_id='ESC-999991';\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block ASSIGNED_TO_WT -> RELEASED_RESOLVED'; END IF;\n\
                 -- 7. Reject mismatched verified_wt on seal, allow ASSIGNED_TO_WT -> VERIFIED_IN_SEAL, reject backward & provenance tampering\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     UPDATE harness.escalations SET state='VERIFIED_IN_SEAL', verified_wt='WT-99', verified_commit_sha='deadbee' WHERE esc_id='ESC-999991';\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block verified_wt != assigned_wt'; END IF;\n\
                 UPDATE harness.escalations SET state='VERIFIED_IN_SEAL', verified_wt='WT-80B', verified_commit_sha='deadbee' WHERE esc_id='ESC-999991';\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     UPDATE harness.escalations SET verified_commit_sha='cafebabe' WHERE esc_id='ESC-999991';\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block verified_commit_sha tamper in VERIFIED_IN_SEAL'; END IF;\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     UPDATE harness.escalations SET verified_wt='WT-99' WHERE esc_id='ESC-999991';\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block verified_wt tamper in VERIFIED_IN_SEAL'; END IF;\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     UPDATE harness.escalations SET state='ASSIGNED_TO_WT' WHERE esc_id='ESC-999991';\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block VERIFIED_IN_SEAL -> ASSIGNED_TO_WT'; END IF;\n\
                 -- 8. Allow VERIFIED_IN_SEAL -> RELEASED_RESOLVED, reject released_in tamper, backward, and DELETE\n\
                 UPDATE harness.escalations SET state='RELEASED_RESOLVED', released_in='NRH-2.0.15' WHERE esc_id='ESC-999991';\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     UPDATE harness.escalations SET released_in='NRH-9.9.99' WHERE esc_id='ESC-999991';\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block released_in tamper in RELEASED_RESOLVED'; END IF;\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     UPDATE harness.escalations SET state='VERIFIED_IN_SEAL' WHERE esc_id='ESC-999991';\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block RELEASED_RESOLVED -> VERIFIED_IN_SEAL'; END IF;\n\
                 v_blocked := FALSE;\n\
                 BEGIN\n\
                     DELETE FROM harness.escalations WHERE esc_id='ESC-999991';\n\
                 EXCEPTION WHEN invalid_parameter_value THEN\n\
                     v_blocked := TRUE;\n\
                 END;\n\
                 IF NOT v_blocked THEN RAISE EXCEPTION 'Failed to block DELETE on harness.escalations'; END IF;\n\
             END $$;\n\
             SELECT 'WT80B_SQL09_CANARY_PASS';\n\
             ROLLBACK;\n"
        );
        let out = exec
            .exec_sql_batch(&canary_sql)
            .context("WT-80B SQL-09 double-apply & trigger transactional canary failed")?;
        assert!(
            out.contains("WT80B_SQL09_CANARY_PASS"),
            "Expected WT80B_SQL09_CANARY_PASS marker, got: {out}"
        );
        Ok(())
    }
}
