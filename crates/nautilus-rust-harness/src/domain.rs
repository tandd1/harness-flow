//! @module: NAUTILUS_RUST_NODE
//! @pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure zero-I/O functional core defining LifecycleState, CiVerdict, TreeDigest, CommitSha, AttestationProof, WorktreeHarnessCardState, and fail-closed gate evaluators
//! @q2_coupling: Upstream(lifecycle.rs, runtime_gates.rs, pg_store.rs) -> Downstream(Pure deterministic state transitions and proof verification; zero filesystem or network I/O)
//! @q3_bounds: TreeDigest & CommitSha strictly 40 lowercase hex chars; LifecycleState rank monotonic 0..=4; bare booleans are read-only derived wire projections never consulted as gate truth
//! @q4_test: crates/nautilus-rust-harness/src/domain.rs::test_domain_lifecycle_state_and_proof_invariants

use serde::{Deserialize, Serialize};
use std::fmt;

/// Strictly validated 40-character lowercase hexadecimal Git tree OID (`HEAD^{tree}`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TreeDigest(String);

impl TreeDigest {
    /// Parses and validates a 40-character lowercase hexadecimal Git tree OID (`L5_FAIL_CLOSED`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if !is_valid_40_lower_hex(trimmed) {
            return Err(format!(
                "Invalid TreeDigest `{trimmed}`: expected exactly 40 lowercase hex characters."
            ));
        }
        Ok(Self(trimmed.to_string()))
    }

    /// Returns the validated 40-character lowercase hexadecimal string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TreeDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Strictly validated 40-character lowercase hexadecimal Git commit SHA (`HEAD`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CommitSha(String);

impl CommitSha {
    /// Parses and validates a 40-character lowercase hexadecimal Git commit SHA (`L5_FAIL_CLOSED`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if !is_valid_40_lower_hex(trimmed) {
            return Err(format!(
                "Invalid CommitSha `{trimmed}`: expected exactly 40 lowercase hex characters."
            ));
        }
        Ok(Self(trimmed.to_string()))
    }

    /// Returns the validated 40-character lowercase hexadecimal string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CommitSha {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Strongly-typed deterministic Worktree lifecycle state with monotonic rank ordering (`0..=4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LifecycleState {
    /// Initial unprovisioned card (`rank = 0`).
    Uninitialized,
    /// Worktree provisioned and JIT lessons injected (`rank = 1`).
    PreparedLessonsInjected,
    /// Pre-sign audit passed; awaiting Owner Ed25519 signature (`rank = 2`).
    ReadyForOwnerSign,
    /// Owner Ed25519 signature recorded over `HEAD^{tree}` (`rank = 3`).
    OwnerSigned,
    /// Sealed with full CI/CD + cryptographic evidence (`rank = 4`).
    ClosedWithEvidence,
}

impl LifecycleState {
    /// Parses a wire string into a strongly-typed `LifecycleState` (`L5_FAIL_CLOSED`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "UNINITIALIZED" | "" => Ok(Self::Uninitialized),
            "PREPARED_LESSONS_INJECTED" => Ok(Self::PreparedLessonsInjected),
            "READY_FOR_OWNER_SIGN" => Ok(Self::ReadyForOwnerSign),
            "OWNER_SIGNED" => Ok(Self::OwnerSigned),
            "CLOSED_WITH_EVIDENCE" => Ok(Self::ClosedWithEvidence),
            other => Err(format!("Unknown LifecycleState `{other}`")),
        }
    }

    /// Returns the canonical wire string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Uninitialized => "UNINITIALIZED",
            Self::PreparedLessonsInjected => "PREPARED_LESSONS_INJECTED",
            Self::ReadyForOwnerSign => "READY_FOR_OWNER_SIGN",
            Self::OwnerSigned => "OWNER_SIGNED",
            Self::ClosedWithEvidence => "CLOSED_WITH_EVIDENCE",
        }
    }

    /// Returns the monotonic lifecycle rank (`0..=4`).
    pub fn rank(&self) -> u8 {
        match self {
            Self::Uninitialized => 0,
            Self::PreparedLessonsInjected => 1,
            Self::ReadyForOwnerSign => 2,
            Self::OwnerSigned => 3,
            Self::ClosedWithEvidence => 4,
        }
    }

    /// Returns `true` when transitioning from `self` to `next` obeys forward progression or idempotent re-entry.
    pub fn can_transition_to(&self, next: Self) -> bool {
        next.rank() <= self.rank() + 1 && next.rank() >= self.rank()
    }
}

/// Strongly-typed CI/CD verification verdict (`L5_FAIL_CLOSED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CiVerdict {
    /// Both local gates and remote GitHub Actions succeeded for the current commit.
    RemoteCiPassed,
    /// Local CI parity passed, but remote GitHub Actions is still pending or unpushed.
    LocalGatesPassedAwaitingRemoteCi,
    /// Local or remote CI verification failed (hard failure).
    Fail,
}

impl CiVerdict {
    /// Parses a CI status wire string into a `CiVerdict`; unknown values fail closed to `Fail`.
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "REMOTE_CI_PASSED" | "PASS" => Self::RemoteCiPassed,
            "LOCAL_GATES_PASSED_AWAITING_REMOTE_CI" => Self::LocalGatesPassedAwaitingRemoteCi,
            _ => Self::Fail,
        }
    }

    /// Returns `true` ONLY when remote + local CI passed and the worktree is eligible to seal.
    pub fn is_seal_eligible(&self) -> bool {
        matches!(self, Self::RemoteCiPassed)
    }

    /// Returns `true` when CI verification encountered a hard failure requiring non-zero exit.
    pub fn is_hard_failure(&self) -> bool {
        matches!(self, Self::Fail)
    }

    /// Returns the canonical wire string stored in receipts and database records.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RemoteCiPassed => "REMOTE_CI_PASSED",
            Self::LocalGatesPassedAwaitingRemoteCi => "LOCAL_GATES_PASSED_AWAITING_REMOTE_CI",
            Self::Fail => "FAIL",
        }
    }
}

/// Cryptographic tree-bound attestation proof preventing TOCTOU post-check mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationProof {
    /// Git tree digest (`HEAD^{tree}`) verified at attestation time.
    pub tree_digest: TreeDigest,
    /// Git commit SHA (`HEAD`) verified at attestation time.
    pub head_sha: CommitSha,
    /// Verification timestamp (epoch seconds or ISO-8601).
    pub verified_at: String,
}

impl AttestationProof {
    /// Returns `true` iff this attestation proof matches `current_tree` byte-for-byte.
    pub fn matches_tree(&self, current_tree: &TreeDigest) -> bool {
        &self.tree_digest == current_tree
    }
}

/// Defect / Bug entry persisted in `docs/reports/defect_and_bug_registry.json` and `harness.defect_registry`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefectRegistryEntry {
    /// Worktree ID (`WT-1` .. `WT-N`).
    pub wt_id: String,
    /// Deterministic failure signature hash (`compute_fnv1a64_hex`).
    pub failure_signature_hash: String,
    /// Number of attempts recorded for this exact failure signature (`<= 2` before escalation).
    pub attempt_count: usize,
    /// Symptom observed during build/test/dbtest/audit.
    pub symptom: String,
    /// Root cause analysis.
    pub root_cause: String,
    /// Fix applied.
    pub fix_applied: String,
    /// Lesson extracted for future agents.
    pub lesson_candidate: String,
    /// Pipeline stage where the defect was detected (`WT-57` R2; matches SQL CHECK allowlist).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_stage: Option<String>,
    /// Root-cause taxonomy bucket (`WT-57` R2; matches SQL CHECK allowlist).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cause_bucket: Option<String>,
}

/// Canonical definition of one Worktree Execution Card (`WT-0` .. `WT-N`) in the Harness Pipeline.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorktreeHarnessCardState {
    /// Canonical Worktree ID (`WT-1` .. `WT-N`).
    pub wt_id: String,
    /// Directory name under `.worktrees/`.
    pub worktree_dir_name: String,
    /// Git branch bound to this worktree (`feat/wt1-common-icd`...).
    pub branch_name: String,
    /// Crate path prefix (`crates/common-icd/`, etc.) representing `allowed_paths`.
    pub allowed_crate_prefix: String,
    /// Whether this Worktree touches Database schemas/repositories and MUST pass `--dbtest-verify` first.
    pub requires_db_test: bool,
    /// Current lifecycle state (`UNINITIALIZED`, `PREPARED_LESSONS_INJECTED`, `READY_FOR_OWNER_SIGN`, `OWNER_SIGNED`, `CLOSED_WITH_EVIDENCE`).
    pub lifecycle_state: String,
    /// Read-only derived SQL/JSON wire projection computed from `dbtest_proof` (never gate truth for active WTs).
    pub dbtest_verified: bool,
    /// Read-only derived SQL/JSON wire projection computed from `ci_proof` + `ci_verdict` (never gate truth for active WTs).
    pub cicd_verified: bool,
    /// Number of defects logged for this Worktree in `defect_and_bug_registry.json`.
    pub defects_logged: usize,
    /// Ed25519 signature hex (128 lowercase hex chars) recorded during `--owner-sign`.
    pub owner_signature_hash: String,
    /// Merged `main` commit SHA recorded after landing on `main`.
    pub merged_main_sha: String,
    /// Canonical repository scope (`harness-flow` or `nautilus-rust-v2`) preventing cross-repo DB overwrite.
    #[serde(default)]
    pub project_id: String,
    /// Canonical 20-worktree Epoch bucket (`epoch_01_wt01_wt20`, `epoch_02_wt21_wt40`, ...).
    #[serde(default)]
    pub epoch: String,
    /// Normalized worktree topic extracted from symmetric `SPEC_WT<X>_<TOPIC>.md`.
    #[serde(default)]
    pub topic: String,
    /// Repository-relative path to `docs/specs/SPEC_WT<X>_*.md`.
    #[serde(default)]
    pub spec_path: String,
    /// Repository-relative path to `docs/plans/PLAN_WT<X>_*.md`.
    #[serde(default)]
    pub plan_path: String,
    /// Repository-relative path to `docs/traces/TRACE_WT<X>.md`.
    #[serde(default)]
    pub trace_path: String,
    /// Trace rubric quality score bounded in `[0, 100]` (defaults to `0` until verified).
    #[serde(default)]
    pub rubric_score: u32,
    /// Number of architecture decisions counted in `## [DECISIONS]` of `TRACE_WT<X>.md`.
    #[serde(default)]
    pub decisions_count: usize,
    /// Tree-bound DBTest canary proof persisted in `dbtest_canary_card` JSONB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dbtest_proof: Option<AttestationProof>,
    /// Tree-bound CI/CD attestation proof persisted in `ci_attestation_card` JSONB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_proof: Option<AttestationProof>,
    /// Strongly-typed CI/CD verdict persisted in `ci_attestation_card` JSONB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_verdict: Option<CiVerdict>,
    /// Git tree digest (`HEAD^{tree}`) verified at `--close-prepare`, persisted in `settled_state_card` JSONB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_sign_tree_hash: Option<TreeDigest>,
    /// Deterministic digest of the verified Pre-Flight spec/contract recorded by `--preflight-wt`, persisted in `settled_state_card` JSONB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preflight_spec_hash: Option<String>,
    /// Git tree digest (`HEAD^{tree}`) signed by Owner via Ed25519, persisted in `settled_state_card` JSONB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_signed_tree_hash: Option<TreeDigest>,
    /// Exact Git commit SHA (`HEAD`) sealed at `--complete-seal`, persisted in `settled_state_card` JSONB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_head_sha: Option<CommitSha>,
}

impl WorktreeHarnessCardState {
    /// Parses `self.lifecycle_state` into a strongly-typed `LifecycleState`.
    pub fn parsed_lifecycle_state(&self) -> Result<LifecycleState, String> {
        LifecycleState::parse(&self.lifecycle_state)
    }

    /// Returns `true` iff DBTest is not required OR `dbtest_proof` matches `current_tree` (`L5_FAIL_CLOSED`).
    /// Deliberately ignores bare `self.dbtest_verified`.
    pub fn is_dbtest_valid_for(&self, current_tree: &TreeDigest) -> bool {
        if !self.requires_db_test {
            return true;
        }
        self.dbtest_proof
            .as_ref()
            .is_some_and(|proof| proof.matches_tree(current_tree))
    }

    /// Returns `true` iff `pre_sign_tree_hash` matches `current_tree` byte-for-byte (`L5_FAIL_CLOSED`).
    pub fn is_pre_sign_valid_for(&self, current_tree: &TreeDigest) -> bool {
        self.pre_sign_tree_hash.as_ref() == Some(current_tree)
    }

    /// Returns `true` iff Owner signed `current_tree` with a well-formed 128-char hex Ed25519 signature.
    pub fn is_owner_signed_for(&self, current_tree: &TreeDigest) -> bool {
        self.owner_signed_tree_hash.as_ref() == Some(current_tree)
            && is_valid_128_hex(&self.owner_signature_hash)
    }

    /// Returns `true` iff `ci_proof` matches `current_tree` AND `ci_verdict` is seal-eligible (`L5_FAIL_CLOSED`).
    /// Deliberately ignores bare `self.cicd_verified`.
    pub fn is_cicd_valid_for(&self, current_tree: &TreeDigest) -> bool {
        self.ci_proof
            .as_ref()
            .is_some_and(|proof| proof.matches_tree(current_tree))
            && self
                .ci_verdict
                .as_ref()
                .is_some_and(CiVerdict::is_seal_eligible)
    }

    /// Recomputes derived `dbtest_verified` and `cicd_verified` wire booleans strictly from cryptographic proofs.
    /// Historical already-`CLOSED_WITH_EVIDENCE` cards without WT-39 proofs stay read-only intact.
    pub fn refresh_derived_booleans(&mut self, current_tree: Option<&TreeDigest>) {
        let is_closed_historical = self.lifecycle_state
            == LifecycleState::ClosedWithEvidence.as_str()
            && self.dbtest_proof.is_none()
            && self.ci_proof.is_none()
            && self.owner_signed_tree_hash.is_none();
        if is_closed_historical {
            return;
        }
        if let Some(tree) = current_tree {
            self.dbtest_verified = self
                .dbtest_proof
                .as_ref()
                .is_some_and(|p| p.matches_tree(tree));
            self.cicd_verified = self.is_cicd_valid_for(tree);
        } else {
            self.dbtest_verified = self.dbtest_proof.is_some();
            self.cicd_verified = self.ci_proof.is_some()
                && self
                    .ci_verdict
                    .as_ref()
                    .is_some_and(CiVerdict::is_seal_eligible);
        }
    }
}

/// Builds the canonical Ed25519 Owner approval payload shared by `--owner-sign` and `--complete-seal`.
pub fn canonical_owner_sign_payload(
    wt_id: &str,
    branch_name: &str,
    tree_digest: &TreeDigest,
) -> String {
    format!(
        "OWNER_APPROVED:{wt_id}:{branch_name}:{}",
        tree_digest.as_str()
    )
}

/// Returns `true` when `merged_main_sha` is empty or an unresolved merge placeholder.
pub fn is_placeholder_merged_sha(sha: &str) -> bool {
    matches!(
        sha.trim(),
        "" | "SEALED_AND_READY_FOR_FF_MERGE" | "PENDING_MERGE"
    )
}

/// Pure fail-closed gate evaluator for Pre-Sign Audit (`--close-prepare` and `--pipeline` Pass 1).
pub fn evaluate_pre_sign(
    card: &WorktreeHarnessCardState,
    current_tree: &TreeDigest,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    match card.parsed_lifecycle_state() {
        Ok(LifecycleState::Uninitialized) => errors.push(format!(
            "[PRE_SIGN_BLOCKED] `{}` is UNINITIALIZED; run `--prepare-wt {}` first.",
            card.wt_id, card.wt_id
        )),
        Err(err) => errors.push(format!("[PRE_SIGN_BLOCKED] {err}")),
        Ok(_) => {}
    }
    if card.requires_db_test && !card.is_dbtest_valid_for(current_tree) {
        errors.push(format!(
            "[DBTEST_PROOF_STALE_OR_MISSING] `{}` requires a fresh `--dbtest-verify {}` matching current HEAD^{{tree}} `{}`.",
            card.wt_id,
            card.wt_id,
            current_tree.as_str()
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Pure fail-closed gate evaluator for Owner Ed25519 signoff (`--owner-sign`).
pub fn evaluate_owner_sign(
    card: &WorktreeHarnessCardState,
    current_tree: &TreeDigest,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    match card.parsed_lifecycle_state() {
        Ok(LifecycleState::ReadyForOwnerSign | LifecycleState::OwnerSigned) => {}
        Ok(other) => errors.push(format!(
            "[SIGN_BLOCKED] Worktree `{}` is in state `{}`. Run `--close-prepare {}` and verify `🛑 [AWAITING_OWNER_APPROVAL]` first.",
            card.wt_id,
            other.as_str(),
            card.wt_id
        )),
        Err(err) => errors.push(format!("[SIGN_BLOCKED] {err}")),
    }
    if !card.is_pre_sign_valid_for(current_tree) {
        errors.push(format!(
            "[PRE_SIGN_TREE_DRIFT] `{}` HEAD^{{tree}} `{}` does not match verified pre-sign tree `{:?}`; re-run `--close-prepare {}` before signing.",
            card.wt_id,
            current_tree.as_str(),
            card.pre_sign_tree_hash.as_ref().map(TreeDigest::as_str),
            card.wt_id
        ));
    }
    if card.requires_db_test && !card.is_dbtest_valid_for(current_tree) {
        errors.push(format!(
            "[SIGN_BLOCKED: DBTEST_TOCTOU_MISMATCH] `{}` tree `{}` does not match verified DBTest proof; re-run `--close-prepare {}`.",
            card.wt_id,
            current_tree.as_str(),
            card.wt_id
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Pure fail-closed gate evaluator for final sealing (`--complete-seal` and `--pipeline` Pass 2).
pub fn evaluate_seal(
    card: &WorktreeHarnessCardState,
    current_tree: &TreeDigest,
    ed25519_verified: bool,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    match card.parsed_lifecycle_state() {
        Ok(state) if state.can_transition_to(LifecycleState::ClosedWithEvidence) => {}
        Ok(other) => errors.push(format!(
            "[SEAL_BLOCKED] `{}` is in state `{}`; Owner must run `\\vault\\sign {}` first!",
            card.wt_id,
            other.as_str(),
            card.wt_id
        )),
        Err(err) => errors.push(format!("[SEAL_BLOCKED] {err}")),
    }
    if !card.is_owner_signed_for(current_tree) {
        errors.push(format!(
            "[SEAL_BLOCKED: OWNER_SIGNATURE_TREE_MISMATCH] `{}` Owner signature is missing or bound to a different tree than current `{}`.",
            card.wt_id,
            current_tree.as_str()
        ));
    }
    if !ed25519_verified {
        errors.push(format!(
            "[SEAL_BLOCKED: ED25519_REVERIFY_FAILED] Cryptographic Ed25519 verification failed for `{}` over current tree `{}`.",
            card.wt_id,
            current_tree.as_str()
        ));
    }
    if !card.is_pre_sign_valid_for(current_tree) {
        errors.push(format!(
            "[PRE_SIGN_TREE_DRIFT] `{}` HEAD^{{tree}} `{}` does not match verified pre-sign tree `{:?}`; re-run `--close-prepare {}` before signing.",
            card.wt_id,
            current_tree.as_str(),
            card.pre_sign_tree_hash.as_ref().map(TreeDigest::as_str),
            card.wt_id
        ));
    }
    if card.requires_db_test && !card.is_dbtest_valid_for(current_tree) {
        errors.push(format!(
            "[SEAL_BLOCKED: DBTEST_TOCTOU_MISMATCH] `{}` has no fresh DBTest proof matching current tree `{}`.",
            card.wt_id,
            current_tree.as_str()
        ));
    }
    if !card.is_cicd_valid_for(current_tree) {
        errors.push(format!(
            "[SEAL_BLOCKED: CICD_NOT_ELIGIBLE] `{}` lacks a seal-eligible CI/CD proof matching current tree `{}`.",
            card.wt_id,
            current_tree.as_str()
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn is_valid_40_lower_hex(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_128_hex(s: &str) -> bool {
    let t = s.trim();
    t.len() == 128 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tree(ch: char) -> TreeDigest {
        let raw: String = std::iter::repeat_n(ch, 40).collect();
        TreeDigest::parse(&raw).unwrap_or_else(|_| unreachable!())
    }

    fn sample_sha(ch: char) -> CommitSha {
        let raw: String = std::iter::repeat_n(ch, 40).collect();
        CommitSha::parse(&raw).unwrap_or_else(|_| unreachable!())
    }

    #[test]
    fn test_domain_lifecycle_state_and_proof_invariants() {
        // 1. Monotonic LifecycleState ranking
        assert_eq!(LifecycleState::Uninitialized.rank(), 0);
        assert_eq!(LifecycleState::PreparedLessonsInjected.rank(), 1);
        assert_eq!(LifecycleState::ReadyForOwnerSign.rank(), 2);
        assert_eq!(LifecycleState::OwnerSigned.rank(), 3);
        assert_eq!(LifecycleState::ClosedWithEvidence.rank(), 4);
        assert!(
            LifecycleState::PreparedLessonsInjected
                .can_transition_to(LifecycleState::ReadyForOwnerSign)
        );
        assert!(
            !LifecycleState::PreparedLessonsInjected.can_transition_to(LifecycleState::OwnerSigned)
        );
        assert!(LifecycleState::parse("BOGUS").is_err());

        // 2. CiVerdict semantics
        assert!(CiVerdict::RemoteCiPassed.is_seal_eligible());
        assert!(!CiVerdict::RemoteCiPassed.is_hard_failure());
        assert!(!CiVerdict::LocalGatesPassedAwaitingRemoteCi.is_seal_eligible());
        assert!(!CiVerdict::LocalGatesPassedAwaitingRemoteCi.is_hard_failure());
        assert!(!CiVerdict::Fail.is_seal_eligible());
        assert!(CiVerdict::Fail.is_hard_failure());
        assert_eq!(CiVerdict::parse("UNKNOWN_STATUS"), CiVerdict::Fail);

        // 3. Strict TreeDigest & CommitSha validation
        assert!(TreeDigest::parse("abc").is_err());
        assert!(TreeDigest::parse(&"A".repeat(40)).is_err());
        assert!(TreeDigest::parse(&"a".repeat(40)).is_ok());
        assert!(CommitSha::parse(&"z".repeat(40)).is_err());
        assert!(CommitSha::parse(&"0".repeat(40)).is_ok());

        // 4. Bare booleans CANNOT bypass proof-backed gates (T1 TOCTOU invariant)
        let tree_a = sample_tree('a');
        let tree_b = sample_tree('b');
        let sha_a = sample_sha('1');
        let fake_sig = "f".repeat(128);

        let mut card = WorktreeHarnessCardState {
            wt_id: "WT-39".to_string(),
            branch_name: "feat/wt39-test".to_string(),
            requires_db_test: true,
            lifecycle_state: LifecycleState::OwnerSigned.as_str().to_string(),
            // Bare booleans forced true, but NO proofs!
            dbtest_verified: true,
            cicd_verified: true,
            owner_signature_hash: fake_sig.clone(),
            ..Default::default()
        };
        assert!(!card.is_dbtest_valid_for(&tree_a));
        assert!(!card.is_owner_signed_for(&tree_a));
        assert!(!card.is_cicd_valid_for(&tree_a));
        assert!(evaluate_pre_sign(&card, &tree_a).is_err());
        assert!(evaluate_owner_sign(&card, &tree_a).is_err());
        assert!(evaluate_seal(&card, &tree_a, true).is_err());

        // 5. Populate valid proofs for tree_a -> passes for tree_a, fails immediately on 1-byte tree change (tree_b)
        card.dbtest_proof = Some(AttestationProof {
            tree_digest: tree_a.clone(),
            head_sha: sha_a.clone(),
            verified_at: "1700000000".to_string(),
        });
        card.ci_proof = Some(AttestationProof {
            tree_digest: tree_a.clone(),
            head_sha: sha_a,
            verified_at: "1700000001".to_string(),
        });
        card.ci_verdict = Some(CiVerdict::RemoteCiPassed);
        // Before `--close-prepare` writes `pre_sign_tree_hash`, pre-sign itself is allowed to run,
        // while `--owner-sign` and `--complete-seal` MUST still fail closed (`PRE_SIGN_TREE_DRIFT`).
        assert!(evaluate_pre_sign(&card, &tree_a).is_ok());
        assert!(evaluate_owner_sign(&card, &tree_a).is_err());
        assert!(evaluate_seal(&card, &tree_a, true).is_err());

        card.pre_sign_tree_hash = Some(tree_a.clone());
        card.owner_signed_tree_hash = Some(tree_a.clone());
        card.refresh_derived_booleans(Some(&tree_a));

        assert!(card.dbtest_verified);
        assert!(card.cicd_verified);
        assert!(evaluate_pre_sign(&card, &tree_a).is_ok());
        assert!(evaluate_owner_sign(&card, &tree_a).is_ok());
        assert!(evaluate_owner_sign(&card, &tree_b).is_err());
        assert!(evaluate_seal(&card, &tree_a, true).is_ok());
        assert!(evaluate_seal(&card, &tree_a, false).is_err());

        // 1-byte tree change invalidates every proof and projects false derived booleans!
        assert!(!card.is_dbtest_valid_for(&tree_b));
        assert!(!card.is_owner_signed_for(&tree_b));
        assert!(!card.is_cicd_valid_for(&tree_b));
        assert!(evaluate_seal(&card, &tree_b, true).is_err());

        card.refresh_derived_booleans(Some(&tree_b));
        assert!(!card.dbtest_verified);
        assert!(!card.cicd_verified);

        // 6. Sentinel merged SHA detection
        assert!(is_placeholder_merged_sha(""));
        assert!(is_placeholder_merged_sha("SEALED_AND_READY_FOR_FF_MERGE"));
        assert!(is_placeholder_merged_sha("PENDING_MERGE"));
        assert!(!is_placeholder_merged_sha(&"2".repeat(40)));
    }
}
