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
/// Re-exported escalation CLI inbox, ticket, pure validation, and release gate handlers (`REQ-WT80B-06`).
pub use crate::learning_release::{
    build_mark_escalations_verified_in_seal_sql, enforce_release_pg_escalations,
    format_harness_inbox_report, handle_escalation_cli_commands, parse_exact_one_updated_row,
    verify_and_render_bound_escalations,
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
    verify_and_render_bound_escalations(&ids, &rows)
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
        let raw_cnt = store
            .pg
            .exec_sql(&sql)
            .map_err(|e| vec![format!("[PG_ESCALATION_ASSIGN_FAILED] `{id}`: {e}")])?;
        parse_exact_one_updated_row(&raw_cnt, &id, "PG_ESCALATION_ASSIGN").map_err(|e| vec![e])?;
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
    let sql = build_mark_escalations_verified_in_seal_sql(wt_id, sealed_head_sha, &bound)?;
    store
        .pg
        .exec_sql_batch(&sql)
        .context("[PG_ESCALATION_VERIFY_SEAL_FAILED]")?;
    Ok(bound.len())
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

fn append_workspace_test_threads(repo_root: &Path, args: &mut Vec<String>, with_sep: bool) {
    if std::env::var_os("RUST_TEST_THREADS").is_none()
        && !args.iter().any(|a| a.starts_with("--test-threads"))
        && let Some(threads) = crate::universal_gates::resolve_workspace_test_threads(repo_root)
    {
        if with_sep && !args.iter().any(|a| a == "--") {
            args.push("--".into());
        }
        args.push(format!("--test-threads={threads}"));
    }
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
    append_workspace_test_threads(repo_root, &mut bin_args, false);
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
    if final_exit == 0
        && !timed_out
        && crate::pg_store::has_doc_testable_lib_target(&b.stdout)
        && let Some(mut doc_tokens) = crate::pg_store::build_cargo_doctest_tokens(&tokens)
    {
        append_workspace_test_threads(repo_root, &mut doc_tokens, true);
        let elapsed = te.elapsed().as_secs();
        if elapsed >= timeout_secs {
            timed_out = true;
            final_exit = -1;
        } else {
            let r =
                run_tokenized_command_with_timeout(repo_root, &doc_tokens, timeout_secs - elapsed)?;
            stdout = join_streams(stdout, &r.stdout);
            stderr = join_streams(stderr, &r.stderr);
            if r.timed_out {
                timed_out = true;
                final_exit = -1;
            } else if r.exit_code != 0 {
                final_exit = r.exit_code;
            }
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
        use EscalationSeverity::{P0, P1, P2};
        use EscalationState::*;
        use serde_json::json as j;
        assert!(Open.can_transition_to(AssignedToWt));
        assert!(AssignedToWt.can_transition_to(VerifiedInSeal));
        assert!(VerifiedInSeal.can_transition_to(ReleasedResolved));
        assert!(!Open.can_transition_to(ReleasedResolved));
        assert!(!Open.can_transition_to(VerifiedInSeal));
        assert!(!VerifiedInSeal.can_transition_to(Open));
        for (s, x) in [
            (Open, "OPEN"),
            (AssignedToWt, "ASSIGNED_TO_WT"),
            (VerifiedInSeal, "VERIFIED_IN_SEAL"),
            (ReleasedResolved, "RELEASED_RESOLVED"),
        ] {
            assert_eq!(s.as_str(), x);
        }
        assert_eq!((P0.as_str(), P1.as_str(), P2.as_str()), ("P0", "P1", "P2"));
        assert_eq!(
            EscalationState::parse_strict("VERIFIED_IN_SEAL").expect("v"),
            VerifiedInSeal
        );
        assert!(EscalationState::parse_strict("CLOSED").is_err());
        assert_eq!(EscalationSeverity::parse_strict("p0").expect("p0"), P0);
        assert!(EscalationSeverity::parse_strict("HIGH").is_err());
        assert!(
            is_valid_esc_id("ESC-001") && !is_valid_esc_id("ESC-1") && !is_valid_esc_id("BUG-001")
        );
        assert!(is_valid_escalation_wt_id("WT-80B") && is_valid_escalation_wt_id("WT-80_B-1"));
        assert!(!is_valid_escalation_wt_id("80B") && !is_valid_escalation_wt_id("WT-"));
        assert!(is_valid_commit_sha("abcdef0") && !is_valid_commit_sha("not-hex"));
        assert!(sql_quote_strict("bad\0nul").is_err());

        let ids = extract_contract_resolves_escalations(
            &j!({"resolves_escalations":["ESC-001","ESC-001","ESC-002"]}),
        )
        .expect("dedup");
        assert_eq!(ids, vec!["ESC-001", "ESC-002"]);
        assert_eq!(
            canonical_defer_escalation_payload(" ESC-001 ", " WT-80B ", " r "),
            "DEFER_ESCALATION|ESC-001|WT-80B|r"
        );
        assert!(parse_exact_one_updated_row(" 1\n", "ESC-001", "T").is_ok());
        for bad in ["0", "2", "x"] {
            assert!(parse_exact_one_updated_row(bad, "ESC-001", "T").is_err());
        }
        let dup = vec!["ESC-001".into(), "ESC-001".into(), "ESC-002".into()];
        let bms = build_mark_escalations_verified_in_seal_sql;
        let sn = bms("WT-80B", "deadbee", &dup).expect("s2");
        assert!(
            sn.starts_with("BEGIN;\n")
                && sn.ends_with("COMMIT;\n")
                && sn.contains("FOR UPDATE")
                && sn.contains("ARRAY['ESC-001','ESC-002']::TEXT[]")
                && sn.contains("v_cnt <> 2")
        );
        let se = bms("WT-80B", "deadbee", &[]).expect("s0");
        assert!(se.contains("'{}'::TEXT[]") && se.contains("v_cnt <> 0"));
        assert!(bms("BAD", "deadbee", &[]).is_err());
        assert!(bms("WT-80B", "bad!", &[]).is_err());
        assert!(bms("WT-80B", "deadbee", &["BAD".into()]).is_err());

        let (p1, p2) = (
            mk_rec("ESC-001", P1, Open, None, None),
            mk_rec("ESC-002", P2, Open, None, None),
        );
        let vrb = verify_and_render_bound_escalations;
        assert!(
            vrb(&["ESC-001".into()], &[p1.clone()])
                .expect("vr")
                .contains("ESC-001")
        );
        assert!(vrb(&["ESC-001".into(), "ESC-999".into()], &[p1.clone()]).is_err());

        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let (vk, wvk) = (
            sk.verifying_key(),
            SigningKey::from_bytes(&[3u8; 32]).verifying_key(),
        );
        let sig = encode_hex(
            &sk.sign(canonical_defer_escalation_payload("ESC-001", "WT-80B", "next WT").as_bytes())
                .to_bytes(),
        );
        let ep = evaluate_preflight_open_escalations;
        assert!(
            ep(&[p1.clone(), p2.clone()], &j!({}), "WT-80B", Some(&vk)).expect_err("p1")[0]
                .contains("OPEN_ESCALATIONS_UNACKNOWLEDGED")
        );
        assert!(ep(&[p2.clone()], &j!({}), "WT-80B", None).is_ok());
        assert!(
            ep(
                &[p1.clone()],
                &j!({"resolves_escalations":["ESC-001"]}),
                "WT-80B",
                None
            )
            .is_ok()
        );
        for (id, r, ok) in [
            ("BAD", "ok", true),
            ("ESC-001", "", true),
            ("ESC-001", "later", false),
        ] {
            let x = j!({"deferred_escalations":[{"esc_id":id,"reason":r,"approved_by_owner":ok,"owner_signature_hex":"00"}]});
            assert!(
                ep(&[p1.clone()], &x, "WT-80B", Some(&vk)).expect_err("i")[0]
                    .contains("ESCALATION_CONTRACT_INVALID")
            );
        }
        let d_un = j!({"deferred_escalations":[{"esc_id":"ESC-001","reason":"next WT","approved_by_owner":true}]});
        let d_sg = j!({"deferred_escalations":[{"esc_id":"ESC-001","reason":"next WT","approved_by_owner":true,"owner_signature_hex":sig}]});
        assert!(
            ep(&[p1.clone()], &d_un, "WT-80B", Some(&vk)).expect_err("u")[0]
                .contains("ESCALATION_DEFER_SIGNATURE_REQUIRED")
        );
        assert!(
            ep(&[p1.clone()], &d_sg, "WT-80B", Some(&wvk)).expect_err("w")[0]
                .contains("ESCALATION_DEFER_SIGNATURE_INVALID")
        );
        assert!(ep(&[p1.clone()], &d_sg, "WT-80B", Some(&vk)).is_ok());

        let eb = evaluate_close_prepare_escalation_bindings;
        assert_eq!(
            eb(&["ESC-001".into()], &[p1.clone()], "WT-80B").expect("b"),
            vec!["ESC-001"]
        );
        let swt = mk_rec("ESC-004", P1, AssignedToWt, Some("WT-80B"), None);
        assert_eq!(
            eb(&["ESC-004".into()], &[swt], "WT-80B").expect("same"),
            vec!["ESC-004"]
        );
        assert!(
            eb(&["ESC-999".into()], &[p1.clone()], "WT-80B").expect_err("m")[0]
                .contains("ESCALATION_TICKET_NOT_FOUND")
        );
        let oth = mk_rec("ESC-003", P1, AssignedToWt, Some("WT-99"), None);
        assert!(
            eb(&["ESC-003".into()], &[oth], "WT-80B").expect_err("o")[0]
                .contains("ESCALATION_INVALID_STATE_FOR_WT")
        );
        let rnd = render_bound_escalations_for_c3_section(&["ESC-001".into()], &[p1.clone()]);
        assert!(rnd.contains("ESC-001") && rnd.contains("Title ESC-001"));

        use evaluate_release_escalation_gate as eg;
        assert!(
            eg(&[p1], |_| Ok(true)).expect_err("p1")[0]
                .contains("RELEASE_BLOCKED_UNVERIFIED_ESCALATIONS")
        );
        let p2a = mk_rec("ESC-005", P2, AssignedToWt, Some("WT-80B"), None);
        assert!(eg(&[p2.clone(), p2a], |_| Ok(true)).expect("p2").is_empty());
        let va = mk_rec(
            "ESC-010",
            P1,
            VerifiedInSeal,
            Some("WT-80B"),
            Some("1234567890abcdef"),
        );
        let vn1 = mk_rec(
            "ESC-011",
            P1,
            VerifiedInSeal,
            Some("WT-80C"),
            Some("fedcba0987654321"),
        );
        let vn2 = mk_rec(
            "ESC-012",
            P2,
            VerifiedInSeal,
            Some("WT-80D"),
            Some("fedcba0987654321"),
        );
        let eu = eg(&[va.clone(), vn1], |s| Ok(s == "1234567890abcdef")).expect_err("unm");
        assert!(eu[0].contains("RELEASE_BLOCKED_UNMERGED_ESCALATION"));
        assert!(eu[0].contains("ESC-011"));
        assert_eq!(
            eg(&[va, vn2], |s| Ok(s == "1234567890abcdef")).expect("r"),
            vec!["ESC-010"]
        );
        let mut ep1 = mk_rec("ESC-013", P1, Open, None, None);
        ep1.project_id = "nautilus-rust-v2".into();
        assert!(
            eg(&[ep1], |_| Ok(true)).expect_err("ext")[0]
                .contains("RELEASE_BLOCKED_UNVERIFIED_ESCALATIONS")
        );
        let bfs = build_fetch_pg_escalations_sql;
        let sr = bfs(None, false).expect("sr");
        assert!(sr.contains("state <> 'RELEASED_RESOLVED'") && !sr.contains("project_id ="));
        assert!(
            !bfs(Some("harness-flow"), false)
                .expect("sh")
                .contains("project_id =")
        );
        assert!(
            bfs(Some("nautilus-rust-v2"), false)
                .expect("sn")
                .contains("(project_id = 'nautilus-rust-v2' OR project_id = 'shared')")
        );
        let ib = format_harness_inbox_report(&[p2], false);
        assert!(ib.contains("ESC-002") && ib.contains("Mode=ACTIVE"));
        assert_eq!(join_streams("a".into(), "b"), "a\nb");
        assert_eq!(join_streams("a\n".into(), "b"), "a\nb");
        assert_eq!(join_streams("".into(), "b"), "b");
        assert_eq!(join_streams("a".into(), ""), "a");
    }

    #[test]
    fn test_rc4_cargo_test_split_builder() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        let (b, a) = build_cargo_test_split_plan(&s(&[
            "cargo",
            "test",
            "--workspace",
            "test_case_a",
            "--",
            "--nocapture",
        ]))
        .expect("split");
        let exp = vec![
            "cargo",
            "test",
            "--workspace",
            "--no-run",
            "--message-format=json-render-diagnostics",
        ];
        assert_eq!(b, exp);
        assert_eq!(a, vec!["test_case_a", "--nocapture"]);
        let (b2, a2) =
            build_cargo_test_split_plan(&s(&["cargo", "test", "--workspace", "--", "--nocapture"]))
                .expect("split2");
        assert_eq!(b2, exp);
        assert_eq!(a2, vec!["--nocapture"]);
        assert!(build_cargo_test_split_plan(&s(&["cargo", "test", "--no-run"])).is_none());
        assert!(
            build_cargo_test_split_plan(&s(&["cargo", "test", "--message-format", "json"]))
                .is_none()
        );
        assert!(
            build_cargo_test_split_plan(&s(&["cargo", "test", "--message-format=short"])).is_none()
        );
        assert!(build_cargo_test_split_plan(&s(&["cargo", "clippy", "--workspace"])).is_none());
        let sj = concat!(
            "{\"reason\":\"compiler-artifact\",\"profile\":{\"test\":false},\"executable\":\"/tmp/bin\",\"manifest_path\":\"/tmp/p/Cargo.toml\"}\n",
            "{\"reason\":\"compiler-artifact\",\"profile\":{\"test\":true},\"executable\":null,\"manifest_path\":\"/tmp/p/Cargo.toml\"}\n",
            "{\"reason\":\"compiler-artifact\",\"profile\":{\"test\":true},\"executable\":\"/tmp/test_a\",\"manifest_path\":\"/tmp/p/Cargo.toml\"}\n",
            "{\"reason\":\"compiler-artifact\",\"profile\":{\"test\":true},\"executable\":\"/tmp/test_a\",\"manifest_path\":\"/tmp/p/Cargo.toml\"}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n"
        );
        let p = parse_cargo_test_executables_from_json(sj, Path::new("/fallback"));
        assert_eq!(
            (p.len(), p[0].0.as_str(), p[0].1.as_path()),
            (1, "/tmp/test_a", Path::new("/tmp/p"))
        );
    }

    #[test]
    fn test_rc6_diamond_merge_provenance_positive_and_negative() -> Result<()> {
        let repo = mk_tmp("diamond");
        let g = |a: &[&str]| git_ok(&repo, a);
        let cf = |f: &str, c: &str, m: &str| -> Result<String> {
            fs::write(repo.join(f), c)?;
            g(&["add", f]);
            g(&["commit", "-m", m]);
            Ok(g(&["rev-parse", "HEAD"]))
        };
        g(&["init", "-b", "main"]);
        g(&["config", "user.email", "ci@test.local"]);
        g(&["config", "user.name", "CI"]);
        let base_sha = cf("base.txt", "base\n", "base")?;

        g(&["checkout", "-b", "feat/wtA"]);
        let sha_a = cf("a.txt", "a\n", "wtA")?;
        let tree_a = commit_tree_digest(&repo, &sha_a)?;
        g(&["checkout", "main"]);
        g(&["checkout", "-b", "feat/wtB"]);
        let sha_b = cf("b.txt", "b\n", "wtB")?;
        let tree_b = commit_tree_digest(&repo, &sha_b)?;
        g(&["checkout", "main"]);
        g(&["merge", "--ff-only", "feat/wtA"]);
        g(&["merge", "--no-ff", "feat/wtB", "-m", "diamond merge"]);
        let dia_sha = g(&["rev-parse", "HEAD"]);
        assert!(is_rev_ancestor_strict(&repo, &base_sha, "HEAD")?);
        assert!(!is_rev_ancestor_strict(&repo, "HEAD", &base_sha)?);

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let mkc = |wt: &str, br: &str, sha: &str, tr: &TreeDigest| WorktreeHarnessCardState {
            wt_id: wt.into(),
            branch_name: br.into(),
            project_id: "harness-flow".into(),
            lifecycle_state: LifecycleState::ClosedWithEvidence.as_str().into(),
            sealed_head_sha: Some(CommitSha::parse(sha).expect("sha")),
            owner_signed_tree_hash: Some(tr.clone()),
            owner_signature_hash: encode_hex(
                &sk.sign(canonical_owner_sign_payload(wt, br, tr).as_bytes())
                    .to_bytes(),
            ),
            ..Default::default()
        };
        let (ca, cb) = (
            mkc("WT-A", "feat/wtA", &sha_a, &tree_a),
            mkc("WT-B", "feat/wtB", &sha_b, &tree_b),
        );
        let vdp = |cs: &[WorktreeHarnessCardState]| verify_diamond_merge_provenance(&repo, cs, &vk);
        let vd = vdp(&[ca.clone(), cb.clone()])?.expect("verdict");
        assert!(vd.sealed_wt_id.contains("WT-A") && vd.sealed_wt_id.contains("WT-B"));
        assert!(
            vdp(&[ca.clone()])
                .expect_err("unsigned")
                .to_string()
                .contains("DIAMOND_MERGE_UNSIGNED_PARENT")
        );
        let mut bad_b = cb.clone();
        bad_b.owner_signature_hash = "00".repeat(64);
        assert!(vdp(&[ca.clone(), bad_b]).is_err());

        fs::create_dir_all(repo.join("docs/reports"))?;
        cf("docs/reports/worktree_harness_state.json", "{}\n", "meta")?;
        assert!(vdp(&[ca.clone(), cb.clone()])?.is_some());
        cf("nonmeta.txt", "x\n", "nonmeta")?;
        assert!(vdp(&[ca.clone(), cb.clone()])?.is_none());
        g(&["reset", "--hard", &dia_sha]);

        let mut cd = vec![ca.clone(), cb.clone()];
        for k in 1..=5usize {
            let br = format!("feat/d{k}");
            g(&["checkout", "-b", &br, &base_sha]);
            let sh = cf(&format!("d{k}.txt"), "d\n", &br)?;
            let tr = commit_tree_digest(&repo, &sh)?;
            cd.push(mkc(&format!("WT-D{k}"), &br, &sh, &tr));
            g(&["checkout", "main"]);
            g(&["merge", "--no-ff", &br, "-m", &br]);
            if k == 4 {
                assert!(vdp(&cd)?.is_some());
            } else if k == 5 {
                assert!(vdp(&cd).is_err());
            }
        }
        g(&["reset", "--hard", &dia_sha]);
        g(&["checkout", "-b", "feat/wtC", &sha_a]);
        let sha_c = cf("c.txt", "c\n", "wtC")?;
        let cc = mkc(
            "WT-C",
            "feat/wtC",
            &sha_c,
            &commit_tree_digest(&repo, &sha_c)?,
        );
        g(&["checkout", "main"]);
        g(&["merge", "--no-ff", "--no-commit", "feat/wtC"]);
        cf("a.txt", "evil injected line\n", "evil merge")?;
        assert!(
            vdp(&[ca, cb, cc])
                .expect_err("evil")
                .to_string()
                .contains("EVIL_MERGE_NON_METADATA_EDIT")
        );
        fs::remove_dir_all(&repo).ok();
        Ok(())
    }

    #[test]
    fn test_rc6_dynamic_registered_projects_and_no_churn_runtime_pin() -> Result<()> {
        let d = mk_tmp("reg_proj");
        let (reg, rr, hr, ex) = (
            d.join("rust_runtime_registry.json"),
            d.join("nautilus-rust-v2"),
            d.join("harness-flow"),
            d.join("custom-consumer"),
        );
        for p in [&rr, &hr, &ex] {
            fs::create_dir_all(p)?;
        }
        let reg_val = RustRuntimeRegistry {
            schema_version: "1.0.0".into(),
            latest_active_runtime: "NRH-2.0.14".into(),
            active_version: "NRH-2.0.14".into(),
            binary_fnv1a64: "abcd".into(),
            source_code_fnv1a64: "ef01".into(),
            vault_path: "D:/harness-flow/bin/releases/NRH-2.0.14/nautilus-rust-harness.exe".into(),
            registered_projects: vec![
                "D:/nautilus-v2".into(),
                "nautilus-v2".into(),
                "D:/nautilus-v2/sub".into(),
                ex.to_string_lossy().replace('\\', "/"),
            ],
        };
        fs::write(&reg, serde_json::to_string_pretty(&reg_val)?)?;
        let res = resolve_dynamic_registered_projects(&reg, &rr, &hr)?;
        assert!(!res.iter().any(|p| p.contains("nautilus-v2")));
        assert!(res.iter().any(|p| p.contains("custom-consumer")));
        assert!(res.iter().any(|p| p.contains("nautilus-rust-v2")));
        assert!(res.iter().any(|p| p.contains("harness-flow")));
        fs::create_dir_all(rr.join(".git"))?;
        fs::create_dir_all(rr.join(".agents"))?;
        let sp = sync_isolated_runtime_state_and_check_pin_changed;
        let pin = ProjectRuntimePin {
            schema_version: "1.0.0".into(),
            runtime_version_pin: "NRH-2.0.15".into(),
            central_vault_path: "D:/harness-flow/bin/releases/NRH-2.0.15/bin.exe".into(),
            binary_fnv1a64: "1111".into(),
            source_code_fnv1a64: "2222".into(),
            synced_at: "1000".into(),
        };
        assert!(sp(&rr, &pin)?);
        assert!(
            rr.join(".git/harness_state/runtime_sync_state.json")
                .is_file()
        );
        fs::write(
            rr.join(".agents/harness_runtime_lock.json"),
            serde_json::to_string_pretty(&pin)?,
        )?;
        assert!(!sp(
            &rr,
            &ProjectRuntimePin {
                synced_at: "2000".into(),
                ..pin.clone()
            }
        )?);
        assert!(sp(
            &rr,
            &ProjectRuntimePin {
                runtime_version_pin: "NRH-2.0.16".into(),
                ..pin
            }
        )?);
        fs::remove_dir_all(&d).ok();
        Ok(())
    }

    #[test]
    fn test_wt80b_lint1_lint2_lint3_lint4_and_rc4_guards() -> Result<()> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("root");
        let (mp, manifest) =
            crate::universal_gates::load_repo_invariant_manifest(root)?.expect("inv");
        let tmp = mk_tmp("lint124");
        let wf = |p: std::path::PathBuf, c: &str| -> Result<()> {
            fs::create_dir_all(p.parent().expect("p"))?;
            fs::write(p, c)?;
            Ok(())
        };
        wf(
            tmp.join("crates/nautilus-rust-harness/src/bad_gate.rs"),
            "pub fn f() -> bool {\n    let security_ok = None.unwrap_or(true);\n    let _x = (security_ok, clippy_passed: false, gate_passed: true);\n    security_ok\n}\n",
        )?;
        let mut fnd = Vec::new();
        let rel = mp
            .strip_prefix(root)
            .unwrap_or(&mp)
            .to_string_lossy()
            .replace('\\', "/");
        crate::universal_gates::evaluate_invariant_manifest(&tmp, &rel, &manifest, &mut fnd)?;
        let ids: Vec<&str> = fnd.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"HARNESS-NO-FAIL-OPEN-UNWRAP-OR-TRUE-SECURITY"));
        assert!(ids.contains(&"HARNESS-NO-HARDCODED-GATE-PASSED-FALSE"));
        assert!(ids.contains(&"HARNESS-NO-HARDCODED-GATE-PASSED-TRUE"));

        let mut dirs = Vec::new();
        let (l2s, l2p) = (tmp.join("lint2_safe"), tmp.join("lint2_prod"));
        wf(
            l2s.join("crates/nautilus-rust-harness/src/fixture_mod.rs"),
            "pub fn safe() -> usize { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { let _s = \"DROP TABLE foo\"; }\n}\n",
        )?;
        wf(
            l2s.join("crates/nautilus-rust-harness/tests/ddl_fixture_test.rs"),
            "#[test]\nfn t() { let _s = \"DROP TABLE bar\"; }\n",
        )?;
        let aud = crate::quality_audit::audit_code_hygiene_and_safety_boundaries;
        aud(&l2s, &mut dirs)?;
        assert!(
            !dirs
                .iter()
                .any(|d| d.contains("DESTRUCTIVE_COMMAND_VIOLATION")),
            "{dirs:?}"
        );
        for tok in [
            "DROP TABLE",
            "DROP DATABASE",
            "TRUNCATE TABLE",
            "FLUSHALL",
            "FLUSHDB",
        ] {
            dirs.clear();
            wf(
                l2p.join("crates/nautilus-rust-harness/src/prod_ddl.rs"),
                &format!("pub fn bad() -> &'static str {{ \"{tok} prod_tbl\" }}\n"),
            )?;
            aud(&l2p, &mut dirs)?;
            assert!(
                dirs.iter()
                    .any(|d| d.contains("DESTRUCTIVE_COMMAND_VIOLATION")),
                "{tok}"
            );
        }

        let gr = mk_tmp("lint4_git");
        let gg = |a: &[&str]| git_ok(&gr, a);
        gg(&["init", "-b", "main"]);
        gg(&["config", "user.email", "ci@test.local"]);
        gg(&["config", "user.name", "CI"]);
        fs::create_dir_all(gr.join("docs/reports"))?;
        wf(gr.join("crates/m/src/lib.rs"), "pub fn x() {}\n")?;
        gg(&["add", "."]);
        gg(&["commit", "-m", "init"]);
        let base_sha = gg(&["rev-parse", "HEAD"]);
        let is_m = crate::git_worktree::is_staged_commit_metadata_or_attestation_only;
        assert!(!is_m(&gr, "WT-80B")?);
        wf(
            gr.join("docs/reports/reviewer_attestation_wt80b.json"),
            "{}\n",
        )?;
        wf(gr.join("docs/reports/audit_findings_wt80b.json"), "{}\n")?;
        gg(&[
            "add",
            "docs/reports/reviewer_attestation_wt80b.json",
            "docs/reports/audit_findings_wt80b.json",
        ]);
        assert!(is_m(&gr, "WT-80B")?);
        assert!(!is_m(&gr, "WT-99")?);
        wf(
            gr.join("crates/m/src/lib.rs"),
            "pub fn x() { let _ = 1; }\n",
        )?;
        gg(&["add", "crates/m/src/lib.rs"]);
        assert!(!is_m(&gr, "WT-80B")?);

        let mut huge = String::with_capacity(140_000);
        for i in 0..2200 {
            huge.push_str(&format!(
                "#[test]\nfn test_case_{i}() {{ let val = {i}; assert_eq!(val, {i}); }}\n"
            ));
        }
        wf(gr.join("crates/m/tests/huge_integration_test.rs"), &huge)?;
        gg(&["add", "."]);
        gg(&["commit", "-m", "huge"]);
        let c3b = crate::c3_evaluator::build_clean_c3_context_bundle;
        assert!(
            c3b(&gr, "WT-80B", Some(&base_sha))?
                .truncated_prod_files
                .is_empty()
        );

        let rsp = run_cargo_test_split_build_and_exec;
        let res = rsp(&gr, "git status --short", 30)?;
        assert_eq!(res.exit_code, 0);
        assert!(!res.split_applied);
        assert_eq!(res.build_ms, 0);
        let bad_b = rsp(&gr, "cargo test --manifest-path nonexistent_Cargo.toml", 30)?;
        assert!(bad_b.split_applied);
        assert_ne!(bad_b.exit_code, 0);
        assert_eq!(bad_b.exec_ms, 0);

        let mut cfg = HarnessRuntimeConfig::for_repo_root(gr.clone());
        cfg.state_backend = StateBackend::FileOnly;
        cfg.repo.harness_flow_root = gr.clone();
        let st = StateStore::new(&cfg);
        let hc = |w: &str, m: &str| {
            handle_escalation_cli_commands(
                &cfg,
                &st,
                &[
                    "--escalate-harness".into(),
                    w.into(),
                    "--issue".into(),
                    m.into(),
                ],
            )
        };
        assert!(
            hc("WT-80B", "on main")
                .expect_err("main")
                .to_string()
                .contains("ESCALATION_ACTIVE_WT_REQUIRED")
        );
        gg(&["checkout", "-b", "feat/wt80b-demo"]);
        wf(gr.join("task_contract.json"), "{\"task_id\":\"WT-80B\"}\n")?;
        assert!(
            hc("WT-99", "spoof")
                .expect_err("spoof")
                .to_string()
                .contains("ESCALATION_WT_ID_MISMATCH")
        );
        assert!(!cfg.repo.escalations_inbox_path().exists());
        assert!(hc("WT-80B", "legit active wt escalation")?);
        assert!(
            fs::read_to_string(cfg.repo.escalations_inbox_path())?
                .contains("legit active wt escalation")
        );

        let (w, hf, p1, fo) = (
            "WT-80B",
            "harness-flow",
            EscalationSeverity::P1,
            "PG_ESCALATIONS_FILE_ONLY_UNAVAILABLE",
        );
        let (lbc, ef, mps, hdl, svr, tlr, ipe, erp, hec, att) = (
            load_bound_escalations_c3_context,
            enforce_contract_file_pg_escalations,
            mark_pg_escalations_verified_in_seal,
            crate::pg_store::has_doc_testable_lib_target,
            crate::git_worktree::save_verified_audit_reuse,
            crate::git_worktree::try_load_verified_audit_reuse,
            insert_pg_escalation,
            enforce_release_pg_escalations,
            handle_escalation_cli_commands,
            append_workspace_test_threads,
        );
        assert_eq!(lbc(&gr, "{\"task_id\":\"WT-80B\"}")?, "");
        assert!(
            lbc(&gr, "{not-json")
                .expect_err("j")
                .to_string()
                .contains("PG_ESCALATIONS_CONTRACT_PARSE_ERROR")
        );
        assert!(
            lbc(&gr, "{\"resolves_escalations\":[\"BAD-1\"]}")
                .expect_err("b")
                .to_string()
                .contains("ESCALATION_CONTRACT_INVALID")
        );
        wf(
            gr.join("task_contract.json"),
            "{\"task_id\":\"WT-80B\",\"resolves_escalations\":[\"BAD-1\"]}\n",
        )?;
        assert!(
            c3b(&gr, w, Some(&base_sha))
                .expect_err("c3")
                .to_string()
                .contains("ESCALATION_CONTRACT_INVALID")
        );

        let (te, td, tb) = (gr.join("te.json"), gr.join("td.json"), gr.join("tb.json"));
        wf(
            te.clone(),
            "{\"task_id\":\"WT-80B\",\"deferred_escalations\":[]}\n",
        )?;
        wf(
            td.clone(),
            "{\"deferred_escalations\":[{\"esc_id\":\"ESC-001\",\"reason\":\"r\",\"approved_by_owner\":true,\"owner_signature_hex\":\"00\"}]}\n",
        )?;
        wf(
            tb.clone(),
            "{\"task_id\":\"WT-80B\",\"resolves_escalations\":[\"ESC-001\"]}\n",
        )?;
        assert!(ef(&st, hf, w, &te, true).is_ok());
        assert!(ef(&st, hf, w, &te, false).is_ok());
        let de = ef(&st, hf, w, &td, false).expect_err("defer");
        assert!(de[0].contains("VAULT") || de[0].contains("SIG"));
        assert!(
            ef(&st, hf, w, &tb, true)
                .expect_err("c")
                .iter()
                .any(|e| e.contains(fo))
        );
        assert!(
            ef(&st, hf, w, &tb, false)
                .expect_err("p")
                .iter()
                .any(|e| e.contains(fo))
        );
        assert_eq!(mps(&st, w, "deadbee", Some(&te))?, 0);
        assert!(
            mps(&st, w, "deadbee", Some(&tb))
                .expect_err("s")
                .to_string()
                .contains(fo)
        );
        assert!(hdl(
            r#"{"reason":"compiler-artifact","target":{"kind":["lib"]}}"#
        ));
        assert!(!hdl(
            r#"{"reason":"compiler-artifact","target":{"kind":["bin"]}}"#
        ));

        let ok_log = "running 1 test\ntest t_ok ... ok\n\ntest result: ok. 1 passed; 0 failed;\n";
        let tk = vec!["t_ok".into()];
        wf(gr.join("docs/reports/ac_behavior_wt80b.log"), ok_log)?;
        svr(&gr, w, &tk, ok_log, false)?;
        assert!(tlr(&gr, w, &tk).is_none());
        svr(&gr, w, &tk, "test result: FAILED", true)?;
        assert!(tlr(&gr, w, &tk).is_none());
        svr(&gr, w, &tk, ok_log, true)?;
        assert!(tlr(&gr, w, &tk).is_some());
        assert_eq!(ipe(&st, hf, w, p1, "t", "d")?, None);
        assert_eq!(erp(&st, &gr, "NRH-2.0.15")?, 0);
        assert!(hec(&cfg, &st, &["--harness-inbox".into()])?);
        assert!(!hec(&cfg, &st, &["--noop".into()])?);
        let mut pg_cfg = cfg.clone();
        pg_cfg.state_backend = StateBackend::Postgres;
        let pg_st = StateStore::new(&pg_cfg);
        assert!(ipe(&pg_st, "", w, p1, "t", "d").is_err());
        assert!(ipe(&pg_st, "p", "BAD", p1, "t", "d").is_err());
        assert!(ipe(&pg_st, "p", w, p1, "", "d").is_err());
        assert!(erp(&pg_st, &gr, "").is_err());
        if std::env::var_os("RUST_TEST_THREADS").is_none() {
            wf(gr.join("harness_invariants.json"), "{\"test_threads\":2}\n")?;
            let has = |v: &[String], p: &str| v.iter().any(|x| x.starts_with(p));
            let mut a = vec!["--nocapture".into()];
            att(&gr, &mut a, false);
            assert!(has(&a, "--test-threads=2") && !a.iter().any(|x| x == "--"));
            a = vec!["--lib".into()];
            att(&gr, &mut a, true);
            assert!(a.iter().any(|x| x == "--") && has(&a, "--test-threads=2"));
            a = vec!["--".into(), "--nocapture".into()];
            att(&gr, &mut a, true);
            assert_eq!(a.iter().filter(|x| x.as_str() == "--").count(), 1);
            a = vec!["--test-threads=2".into()];
            att(&gr, &mut a, false);
            assert_eq!(a.len(), 1);
        }
        fs::remove_dir_all(&tmp).ok();
        fs::remove_dir_all(&gr).ok();
        Ok(())
    }

    #[test]
    fn test_rc4_split_exec_and_doctest() -> Result<()> {
        let tmp = mk_tmp("rc4_exec");
        let rsp = run_cargo_test_split_build_and_exec;
        let (d1, d2) = (tmp.join("rc4_mini"), tmp.join("rc4_doctest"));
        for (d, nm, src) in [
            (
                &d1,
                "rc4_mini",
                "#[cfg(test)] mod t { #[test] fn test_rc4_pass_case(){assert_eq!(2+2,4);} #[test] fn test_rc4_fail_case(){assert_eq!(2+2,5);} }\n",
            ),
            (
                &d2,
                "rc4_doctest",
                "/// ```\n/// assert_eq!(rc4_doctest::add_one(1),99);\n/// ```\npub fn add_one(x:i32)->i32{x+1}\n#[cfg(test)] mod t { #[test] fn u(){assert_eq!(super::add_one(1),2);} }\n",
            ),
        ] {
            fs::create_dir_all(d.join("src"))?;
            fs::write(
                d.join("Cargo.toml"),
                format!("[package]\nname = \"{nm}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
            )?;
            fs::write(d.join("src/lib.rs"), src)?;
        }
        let r1 = rsp(&d1, "cargo test test_rc4_pass_case", 60)?;
        assert!(r1.split_applied);
        assert_eq!(r1.exit_code, 0);
        assert!(!r1.timed_out);
        assert!(r1.build_ms > 0);
        assert!(r1.stdout.contains("test_rc4_pass_case ... ok"));
        let r2 = rsp(&d1, "cargo test test_rc4_fail_case", 60)?;
        assert!(r2.split_applied);
        assert_ne!(r2.exit_code, 0);
        assert!(!r2.timed_out);
        assert!(r2.stdout.contains("test_rc4_fail_case ... FAILED"));
        let r3 = rsp(&d2, "cargo test", 60)?;
        assert!(r3.split_applied);
        assert_ne!(r3.exit_code, 0);
        assert!(!r3.timed_out);
        assert!(r3.stdout.contains("FAILED"));
        let r4 = rsp(&d2, "cargo test --lib", 60)?;
        assert!(r4.split_applied);
        assert_eq!(r4.exit_code, 0);
        assert!(!r4.timed_out);
        fs::remove_dir_all(&tmp).ok();
        Ok(())
    }

    #[test]
    fn test_wt80b_sql_09_idempotent_double_apply_and_state_transition_trigger() -> Result<()> {
        let ms = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../sql/09_harness_escalations_lifecycle.sql"),
        )?;
        for d in [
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
            assert!(ms.contains(d), "missing {d}");
        }

        let exec = crate::pg_store::PgExecutor::new(crate::config::PgConnectionConfig::from_env());
        let probe = exec.exec_sql("SELECT 1;");
        if probe.is_err() && std::env::var("CI").ok().as_deref() == Some("true") {
            return Ok(());
        }
        probe.context("PG :5442 unreachable for SQL-09 canary")?;

        let u = |s: &str| format!("UPDATE harness.escalations SET {s} WHERE esc_id='ESC-999991'");
        let mut ss = String::new();
        for (err, st, lb) in [
            (true, "INSERT INTO harness.escalations (esc_id,project_id,source_wt,severity,title,state,verified_wt,verified_commit_sha) VALUES ('ESC-999990','harness-flow','WT-80B','P1','i','VERIFIED_IN_SEAL','WT-80B','deadbee')".into(), "init"),
            (false, "INSERT INTO harness.escalations (esc_id,project_id,source_wt,severity,title,state) VALUES ('ESC-999991','harness-flow','WT-80B','P1','c','OPEN')".into(), ""),
            (true, u("state='VERIFIED_IN_SEAL',verified_wt='WT-80B',verified_commit_sha='deadbee'"), "O>V"),
            (true, u("state='RELEASED_RESOLVED',released_in='NRH-2.0.15'"), "O>R"),
            (false, u("state='ASSIGNED_TO_WT',assigned_wt='WT-80B'"), ""),
            (false, u("state='ASSIGNED_TO_WT',assigned_wt='WT-80B',details='b'"), ""),
            (true, u("state='OPEN'"), "A>O"),
            (true, u("state='RELEASED_RESOLVED',released_in='NRH-2.0.15'"), "A>R"),
            (true, u("state='VERIFIED_IN_SEAL',verified_wt='WT-99',verified_commit_sha='deadbee'"), "wt"),
            (false, u("state='VERIFIED_IN_SEAL',verified_wt='WT-80B',verified_commit_sha='deadbee'"), ""),
            (true, u("verified_commit_sha='cafebabe'"), "sha"),
            (true, u("verified_wt='WT-99'"), "vwt"),
            (true, u("state='ASSIGNED_TO_WT'"), "V>A"),
            (false, u("state='RELEASED_RESOLVED',released_in='NRH-2.0.15'"), ""),
            (true, u("released_in='NRH-9.9.99'"), "rel"),
            (true, u("state='VERIFIED_IN_SEAL'"), "R>V"),
            (true, "DELETE FROM harness.escalations WHERE esc_id='ESC-999991'".into(), "DEL"),
        ] {
            if err {
                ss.push_str(&format!("b:=FALSE;BEGIN {st};EXCEPTION WHEN invalid_parameter_value THEN b:=TRUE;END;IF NOT b THEN RAISE EXCEPTION '{lb}';END IF;\n"));
            } else {
                ss.push_str(&format!("{st};\n"));
            }
        }
        let bt = |ids: &[&str]| -> Result<String> {
            let v: Vec<String> = ids.iter().map(|s| (*s).into()).collect();
            let s = build_mark_escalations_verified_in_seal_sql("WT-80B", "deadbee", &v)?;
            Ok(s.trim_start_matches("BEGIN;\n")
                .trim_end_matches("COMMIT;\n")
                .trim()
                .into())
        };
        let (se, s0, sm, sok) = (
            bt(&["ESC-999992"])?,
            bt(&[])?,
            bt(&["ESC-999992", "ESC-999993", "ESC-999999"])?,
            bt(&["ESC-999992", "ESC-999993"])?,
        );
        let chk = |sql: &str, exp_st: &str, lb: &str| {
            format!(
                "b:=FALSE;BEGIN EXECUTE $e${sql}$e$;EXCEPTION WHEN invalid_parameter_value THEN b:=TRUE;END;SELECT COUNT(*) INTO c FROM harness.escalations WHERE esc_id IN ('ESC-999992','ESC-999993') AND state='{exp_st}';IF NOT b OR c<>2 THEN RAISE EXCEPTION '{lb}';END IF;"
            )
        };
        let seal_tx = format!(
            "INSERT INTO harness.escalations (esc_id,project_id,source_wt,severity,title,state) VALUES ('ESC-999992','harness-flow','WT-80B','P1','t2','OPEN'),('ESC-999993','harness-flow','WT-80B','P1','t3','OPEN');\n\
             UPDATE harness.escalations SET state='ASSIGNED_TO_WT',assigned_wt='WT-80B' WHERE esc_id IN ('ESC-999992','ESC-999993');\n\
             DO $tx$ DECLARE b BOOLEAN; c INT; BEGIN {}{}{}EXECUTE $e${sok}$e$;SELECT COUNT(*) INTO c FROM harness.escalations WHERE esc_id IN ('ESC-999992','ESC-999993') AND state='VERIFIED_IN_SEAL';IF c<>2 THEN RAISE EXCEPTION 'sc';END IF;EXECUTE $e${s0}$e$;END $tx$;\n",
            chk(&se, "ASSIGNED_TO_WT", "er"),
            chk(&s0, "ASSIGNED_TO_WT", "e0"),
            chk(&sm, "ASSIGNED_TO_WT", "mr"),
        );
        let q = format!(
            "BEGIN;\nSELECT pg_advisory_xact_lock(80009);\n{ms}\n{ms}\nDO $$ DECLARE b BOOLEAN; BEGIN\n{ss}END $$;\n{seal_tx}SELECT 'WT80B_SQL09_CANARY_PASS';\nROLLBACK;\n"
        );
        let out = exec.exec_sql_batch(&q).context("SQL-09 canary")?;
        assert!(out.contains("WT80B_SQL09_CANARY_PASS"), "{out}");
        Ok(())
    }
}
