//! @module: HARNESS_CORE_PURE
//! @pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure zero-I/O functional core crate hosting domain state machines, secret/error sanitizer, targeted Pass-2 mutation planner, and fail-closed halt-gate release/SSOT rules
//! @q2_coupling: Upstream(nautilus-rust-harness: domain.rs, error_sanitizer.rs, mutation_freeze_gate.rs, quality_audit.rs, learning_release.rs) -> Downstream(std, serde, serde_json; zero filesystem/process/network I/O)
//! @q3_bounds: Zero I/O, zero syn/crypto deps; TreeDigest/CommitSha 40 lower-hex; max_chars >= 1; targeted regex <= max_regex_len; release commit exemption restricted strictly to main/master with verified SLSA_LEVEL_3_VERIFIED FNV-1a64 parity
//! @q4_test: crates/harness-core-pure/src/lib.rs::test_wt62a_harness_core_pure_all_invariants

/// Pure zero-I/O Unified Living Architecture SSOT engine: SQL DDL & `-- @archived` parser,
/// `@doct` lifecycle validator, snapshot diff, dynamic `flowchart TD` Mermaid & 4-marker Atlas renderer (`SPEC_WT75A`).
pub mod architecture_ssot;
/// Pure zero-I/O Universal Aerospace Change Impact Analysis (CIA) engine, VCRM checklist renderer,
/// `ArchitectureColumn` model, and Graphify Rust call-edge extractor (`SPEC_WT79A`).
pub mod cia_engine;
/// Pure zero-I/O GitHub Actions mutation offload mode parser, canonical receipt schema, and fail-closed validator (`SPEC_WT73`).
pub mod mutation_offload;
/// Pure zero-I/O Aerospace DAL-A protection, Google Arid-Node exclusions, Pass-2 decision engine,
/// sccache wrapper resolver, and Windows `rust-lld` Cargo config merger (`SPEC_WT65`).
pub mod mutation_policy;
/// Pure zero-I/O 2-lane policy graduation classifier, declarative AST YAML validator, per-file
/// incremental mutation cache planner, and ephemeral temp-root guard (`SPEC_WT72`).
pub mod policy_graduation;

/// Pure zero-I/O lifecycle state machines, cryptographic proof models, and fail-closed gate evaluators.
pub mod domain {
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
        /// Defect stage (`sql/06` CHECK).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detected_stage: Option<String>,
        /// Root-cause bucket (`sql/06` CHECK).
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
        /// Real rubric score `0..=100` (defaults to `0`).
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
        /// Canonical FNV-1a64 pin hash of `task_contract.json` security/scope bounds (`SPEC_WT75B` R3, `settled_state_card` JSONB).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub config_pin_hash: Option<String>,
        /// Strictly non-increasing runtime budget ceiling persisted across resumes (`SPEC_WT75B` R3, `settled_state_card` JSONB).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub monotonic_budget: Option<u64>,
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
            let reason = if card
                .ci_verdict
                .as_ref()
                .is_some_and(CiVerdict::is_hard_failure)
            {
                "failed CI verification"
            } else {
                "lacks a seal-eligible CI/CD proof"
            };
            errors.push(format!(
                "[SEAL_BLOCKED: CICD_NOT_ELIGIBLE] `{}` {reason} matching current tree `{}`.",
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
}

/// Pure-std fail-closed diagnostic and secret sanitizer stripping DSNs, API/Bearer/Telegram tokens, PEM private keys, and HTML bloat.
pub mod error_sanitizer {
    /// Default maximum character budget for sanitized Harness CLI, C3, and PostgreSQL error messages.
    pub const DEFAULT_AGENT_ERROR_MAX_CHARS: usize = 800;

    /// Canonical suffix appended when a sanitized message exceeds `max_chars`.
    pub const TRUNCATED_SUFFIX: &str = " ...[TRUNCATED]";

    const DSN_SCHEMES: [&str; 11] = [
        "postgresql://",
        "postgres://",
        "rediss://",
        "redis://",
        "mysql://",
        "amqps://",
        "amqp://",
        "mongodb+srv://",
        "mongodb://",
        "https://",
        "http://",
    ];

    const TOKEN_PREFIXES: [&str; 12] = [
        "AIza", "AQ.", "ya29.", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "glpat-", "sk-", "AKIA",
        "xoxb-",
    ];

    const SECRET_KV_KEYS: [&str; 12] = [
        "client_secret",
        "access_token",
        "refresh_token",
        "private_key",
        "auth_token",
        "signature",
        "password",
        "api_key",
        "apikey",
        "secret",
        "token",
        "key",
    ];

    fn is_token_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
    }

    fn is_kv_value_byte(b: u8) -> bool {
        !b.is_ascii_whitespace()
            && !matches!(
                b,
                b'&' | b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'>'
            )
    }

    fn is_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
        if idx == 0 {
            return true;
        }
        let prev = bytes[idx - 1];
        !(prev.is_ascii_alphanumeric() || prev == b'_')
    }

    fn ascii_starts_with_ignore_case(haystack: &str, needle: &str) -> bool {
        haystack
            .as_bytes()
            .get(..needle.len())
            .is_some_and(|slice| slice.eq_ignore_ascii_case(needle.as_bytes()))
    }

    /// Case-insensitive ASCII substring search returning the byte offset of the first match.
    pub fn find_ascii_ignore_case(haystack: &str, needle: &str) -> Option<usize> {
        if needle.is_empty() || haystack.len() < needle.len() {
            return None;
        }
        let h = haystack.as_bytes();
        let n = needle.as_bytes();
        (0..=(h.len() - n.len())).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
    }

    fn strip_html_if_error_page(input: &str) -> String {
        let looks_like_html = find_ascii_ignore_case(input, "<html").is_some()
            || find_ascii_ignore_case(input, "<!doctype").is_some()
            || find_ascii_ignore_case(input, "<body").is_some();
        if !looks_like_html {
            return input.to_string();
        }

        if let Some(open_pos) = find_ascii_ignore_case(input, "<title")
            && let Some(tag_end_rel) = input[open_pos..].find('>')
        {
            let content_start = open_pos + tag_end_rel + 1;
            if let Some(close_rel) = find_ascii_ignore_case(&input[content_start..], "</title>") {
                let raw_title = &input[content_start..content_start + close_rel];
                let clean_title: String =
                    raw_title.split_whitespace().collect::<Vec<_>>().join(" ");
                if !clean_title.is_empty() {
                    return format!("HTTP Error Response: {clean_title}");
                }
            }
        }

        let mut stripped = String::with_capacity(input.len());
        let mut in_tag = false;
        for ch in input.chars() {
            match ch {
                '<' => {
                    in_tag = true;
                    stripped.push(' ');
                }
                '>' => {
                    in_tag = false;
                }
                _ if !in_tag => stripped.push(ch),
                _ => {}
            }
        }
        let clean = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
        if clean.is_empty() {
            "HTTP Error Response".to_string()
        } else {
            format!("HTTP Error Response: {clean}")
        }
    }

    fn redact_pem_blocks(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(begin_pos) = find_ascii_ignore_case(rest, "-----BEGIN ") {
            let after_begin = &rest[begin_pos..];
            let Some(header_end_rel) = after_begin.find("-----") else {
                out.push_str(rest);
                return out;
            };
            let second_dashes_search = &after_begin[header_end_rel + 5..];
            let Some(label_end_rel) = second_dashes_search.find("-----") else {
                out.push_str(rest);
                return out;
            };
            let label = &second_dashes_search[..label_end_rel];
            let is_private_key = find_ascii_ignore_case(label, "PRIVATE KEY").is_some();
            if !is_private_key {
                let advance = begin_pos + header_end_rel + 5 + label_end_rel + 5;
                out.push_str(&rest[..advance]);
                rest = &rest[advance..];
                continue;
            }
            out.push_str(&rest[..begin_pos]);
            out.push_str("[REDACTED_PEM_KEY]");
            let body_after_header = &second_dashes_search[label_end_rel + 5..];
            if let Some(end_marker_rel) = find_ascii_ignore_case(body_after_header, "-----END ") {
                let from_end = &body_after_header[end_marker_rel + 9..];
                if let Some(end_dashes_rel) = from_end.find("-----") {
                    rest = &from_end[end_dashes_rel + 5..];
                    continue;
                }
            }
            return out;
        }
        out.push_str(rest);
        out
    }

    fn redact_dsn_credentials(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let rest = &input[i..];
            let matched_scheme = DSN_SCHEMES
                .iter()
                .copied()
                .find(|scheme| ascii_starts_with_ignore_case(rest, scheme));
            if let Some(scheme) = matched_scheme {
                let after_scheme_idx = i + scheme.len();
                let mut end_authority = after_scheme_idx;
                while end_authority < bytes.len()
                    && !bytes[end_authority].is_ascii_whitespace()
                    && !matches!(
                        bytes[end_authority],
                        b'/' | b'?' | b'#' | b'"' | b'\'' | b')' | b'>'
                    )
                {
                    end_authority += 1;
                }
                let authority = &input[after_scheme_idx..end_authority];
                if let Some(at_rel) = authority.rfind('@') {
                    let userinfo = &authority[..at_rel];
                    if let Some(colon_rel) = userinfo.find(':') {
                        out.push_str(&input[i..after_scheme_idx + colon_rel + 1]);
                        out.push_str("[REDACTED]");
                        out.push_str(&authority[at_rel..]);
                        i = end_authority;
                        continue;
                    }
                }
            }
            let ch = rest.chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn redact_bearer_and_prefixed_tokens(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let rest = &input[i..];

            if is_word_boundary_before(bytes, i)
                && (ascii_starts_with_ignore_case(rest, "Bearer ")
                    || ascii_starts_with_ignore_case(rest, "Basic "))
            {
                let scheme_len = if ascii_starts_with_ignore_case(rest, "Bearer ") {
                    7
                } else {
                    6
                };
                let mut j = i + scheme_len;
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                let tok_start = j;
                while j < bytes.len() && is_token_byte(bytes[j]) {
                    j += 1;
                }
                if j > tok_start {
                    out.push_str(&input[i..tok_start]);
                    out.push_str("[REDACTED]");
                    i = j;
                    continue;
                }
            }

            if is_word_boundary_before(bytes, i) && ascii_starts_with_ignore_case(rest, "bot") {
                let mut j = i + 3;
                let digits_start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j.saturating_sub(digits_start) >= 5 && j < bytes.len() && bytes[j] == b':' {
                    let mut k = j + 1;
                    let secret_start = k;
                    while k < bytes.len() && is_token_byte(bytes[k]) {
                        k += 1;
                    }
                    if k.saturating_sub(secret_start) >= 8 {
                        out.push_str("bot[REDACTED]");
                        i = k;
                        continue;
                    }
                }
            }

            if is_word_boundary_before(bytes, i)
                && let Some(prefix) = TOKEN_PREFIXES.iter().copied().find(|p| rest.starts_with(p))
            {
                let mut j = i + prefix.len();
                while j < bytes.len() && is_token_byte(bytes[j]) {
                    j += 1;
                }
                let min_suffix = if prefix == "AKIA" { 12 } else { 8 };
                if j.saturating_sub(i + prefix.len()) >= min_suffix {
                    out.push_str("[REDACTED]");
                    i = j;
                    continue;
                }
            }

            let ch = rest.chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn redact_secret_kv_pairs(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let rest = &input[i..];
            if is_word_boundary_before(bytes, i)
                && let Some(key) = SECRET_KV_KEYS
                    .iter()
                    .copied()
                    .find(|k| ascii_starts_with_ignore_case(rest, k))
            {
                let mut j = i + key.len();
                let delim_pos = if j < bytes.len() && bytes[j] == b'=' {
                    Some(j)
                } else {
                    None
                };
                if let Some(eq_idx) = delim_pos {
                    j = eq_idx + 1;
                    let val_start = j;
                    while j < bytes.len() && is_kv_value_byte(bytes[j]) {
                        j += 1;
                    }
                    if j > val_start {
                        out.push_str(&input[i..val_start]);
                        out.push_str("[REDACTED]");
                        i = j;
                        continue;
                    }
                }
            }
            let ch = rest.chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn truncate_utf8_chars(normalized: &str, max_chars: usize) -> String {
        let char_count = normalized.chars().count();
        if char_count <= max_chars {
            return normalized.to_string();
        }
        let suffix_len = TRUNCATED_SUFFIX.chars().count();
        if max_chars <= suffix_len {
            return normalized.chars().take(max_chars).collect();
        }
        let keep = max_chars - suffix_len;
        let mut truncated: String = normalized.chars().take(keep).collect();
        truncated.push_str(TRUNCATED_SUFFIX);
        truncated
    }

    /// Sanitizes an error or external tool diagnostic string for safe agent/operator display (`L5_FAIL_CLOSED`).
    pub fn try_sanitize_agent_error(raw: &str, max_chars: usize) -> Result<String, String> {
        if max_chars == 0 {
            return Err(
                "[SANITIZER_INVALID_MAX_CHARS] L5_FAIL_CLOSED: max_chars must be >= 1.".to_string(),
            );
        }
        let step1 = strip_html_if_error_page(raw);
        let step2 = redact_pem_blocks(&step1);
        let step3 = redact_dsn_credentials(&step2);
        let step4 = redact_bearer_and_prefixed_tokens(&step3);
        let step5 = redact_secret_kv_pairs(&step4);
        let normalized = step5.split_whitespace().collect::<Vec<_>>().join(" ");
        Ok(truncate_utf8_chars(&normalized, max_chars))
    }

    /// Convenience wrapper over [`try_sanitize_agent_error`] returning `""` when `max_chars == 0`.
    pub fn sanitize_agent_error(raw: &str, max_chars: usize) -> String {
        try_sanitize_agent_error(raw, max_chars).unwrap_or_default()
    }

    /// Formats a sanitized top-level CLI error line (`Error: ...`) bounded by [`DEFAULT_AGENT_ERROR_MAX_CHARS`].
    pub fn format_sanitized_cli_error_line(raw: &str) -> String {
        let safe = try_sanitize_agent_error(raw, DEFAULT_AGENT_ERROR_MAX_CHARS)
            .unwrap_or_else(|_| "[SANITIZER_ERROR] Redacted CLI error.".to_string());
        format!("Error: {safe}")
    }

    /// Converts a top-level CLI `Result` into a process [`std::process::ExitCode`], printing sanitized diagnostics on failure.
    pub fn exit_code_from_cli_result(res: Result<(), String>) -> std::process::ExitCode {
        match res {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(raw) => {
                eprintln!("{}", format_sanitized_cli_error_line(&raw));
                std::process::ExitCode::FAILURE
            }
        }
    }
}

/// Pure targeted Pass-2 mutation fallback planner and fail-closed mutant-conservation merge math (`SPEC_WT62A` R2).
pub mod mutation_planner {
    use std::collections::BTreeSet;

    /// Conservative cross-platform CLI length cap for `--re <regex>` passed to `cargo mutants`.
    pub const DEFAULT_TARGETED_MUTANT_REGEX_MAX_CHARS: usize = 4000;

    /// Escapes regex metacharacters so a literal `file:line:` locator matches verbatim under `cargo mutants --re`.
    pub fn escape_regex_literal(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len() + 8);
        for ch in raw.chars() {
            if matches!(
                ch,
                '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
            ) {
                out.push('\\');
            }
            out.push(ch);
        }
        out
    }

    /// Extracts canonical `"{file}:{line}:"` prefix from a `missed_details` entry (`"{file}:{line}: replace ..."`).
    /// Returns `None` fail-closed if file is empty, contains control chars, or line number is not a positive integer.
    pub fn extract_missed_mutant_file_line_prefix(detail: &str) -> Option<String> {
        let trimmed = detail.trim();
        let (file_raw, rest) = trimmed.split_once(':')?;
        let file = file_raw.trim().replace('\\', "/");
        if file.is_empty() || file.chars().any(char::is_control) {
            return None;
        }
        let line_raw = rest.split(':').next()?.trim();
        let line_no: usize = line_raw.parse().ok()?;
        if line_no == 0 {
            return None;
        }
        Some(format!("{file}:{line_no}:"))
    }

    /// Builds a deterministic `|`-joined `--re` regex targeting ONLY Pass-1 `missed` mutant locators (`L5_FAIL_CLOSED`).
    /// Returns `None` when empty, when any entry lacks a valid `file:line:`, or when the joined regex exceeds `max_regex_len`.
    pub fn build_targeted_missed_mutants_regex(
        missed_details: &[String],
        max_regex_len: usize,
    ) -> Option<String> {
        if missed_details.is_empty() {
            return None;
        }
        let mut escaped_terms = BTreeSet::new();
        for detail in missed_details {
            let prefix = extract_missed_mutant_file_line_prefix(detail)?;
            escaped_terms.insert(escape_regex_literal(&prefix));
        }
        let joined = escaped_terms.into_iter().collect::<Vec<_>>().join("|");
        if joined.is_empty() || joined.len() > max_regex_len {
            return None;
        }
        Some(joined)
    }

    /// Conservation-preserving merged mutant counts from Pass 1 (`-E` scoped) + Pass 2 (targeted `--re` full `-- --lib`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TargetedMergeSummary {
        /// Combined caught mutants (`pass1.caught + newly_caught_in_pass2`).
        pub caught: usize,
        /// Combined timeout mutants (`pass1.timeout + newly_timed_out_in_pass2`).
        pub timeout: usize,
        /// Surviving missed mutants after full-suite targeted Pass-2 verification.
        pub missed: usize,
        /// Unviable mutant count preserved across both passes.
        pub unviable: usize,
        /// Total viable mutants (`caught + timeout + missed`).
        pub total_viable: usize,
    }

    /// Fail-closed conservation-preserving merge of Pass 1 scoped outcomes with Pass 2 targeted missed-only outcomes (`L5_FAIL_CLOSED`).
    /// Rejects failed Pass-2 baselines, coverage shortfalls (`pass2_viable < pass1_missed`), and non-monotonic regressions (`pass2_missed > pass1_missed`).
    #[allow(clippy::too_many_arguments)]
    pub fn merge_targeted_fallback_counts(
        pass1_caught: usize,
        pass1_timeout: usize,
        pass1_missed: usize,
        pass1_unviable: usize,
        pass2_baseline_ok: bool,
        pass2_caught: usize,
        pass2_timeout: usize,
        pass2_missed: usize,
        pass2_unviable: usize,
    ) -> Result<TargetedMergeSummary, String> {
        if !pass2_baseline_ok {
            return Err(
                "[MUTATION_TARGETED_FALLBACK_BASELINE_FAILED] Pass-2 targeted baseline did not succeed."
                    .to_string(),
            );
        }
        let pass2_viable = pass2_caught
            .saturating_add(pass2_timeout)
            .saturating_add(pass2_missed);
        if pass2_viable < pass1_missed {
            return Err(format!(
                "[MUTATION_TARGETED_FALLBACK_COVERAGE_SHORTFALL] Pass-2 targeted viable count ({pass2_viable}) < Pass-1 missed count ({pass1_missed})."
            ));
        }
        if pass2_missed > pass1_missed {
            return Err(format!(
                "[MUTATION_TARGETED_FALLBACK_NON_MONOTONIC] Pass-2 targeted missed count ({pass2_missed}) > Pass-1 missed count ({pass1_missed})."
            ));
        }
        let newly_killed = pass1_missed - pass2_missed;
        let extra_timeout = pass2_timeout.min(newly_killed);
        let extra_caught = newly_killed - extra_timeout;
        let caught = pass1_caught.saturating_add(extra_caught);
        let timeout = pass1_timeout.saturating_add(extra_timeout);
        let unviable = pass1_unviable.max(pass2_unviable);
        let total_viable = caught.saturating_add(timeout).saturating_add(pass2_missed);
        Ok(TargetedMergeSummary {
            caught,
            timeout,
            missed: pass2_missed,
            unviable,
            total_viable,
        })
    }
}

/// Pure fail-closed rules for Red Line #1 Owner release commits on `main` and Red Line #2 SSOT-version-bump hunks (`SPEC_WT62A` R3).
pub mod halt_gate_rules {
    use serde::{Deserialize, Serialize};

    /// Approved SSOT version token transition declared in `task_contract.json.approved_ssot_version_bumps`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ApprovedSsotVersionBump {
        /// Exact previous version literal or token being replaced in a pre-existing assertion line.
        pub from: String,
        /// Exact replacement version literal or SSOT constant expression.
        pub to: String,
    }

    /// Returns `true` ONLY for auto-synced release/ledger metadata paths allowed above a sealed commit on `main`.
    /// Any source code, Cargo manifest, hook, rule, SQL, or config path returns `false` (`L5_FAIL_CLOSED`).
    pub fn is_release_metadata_only_path(raw_path: &str) -> bool {
        let p = raw_path.trim().trim_start_matches("./").replace('\\', "/");
        if p.starts_with("bin/releases/") {
            return true;
        }
        if let Some(file_name) = p.strip_prefix("docs/reports/")
            && !file_name.contains('/')
            && !file_name.contains("..")
            && let Some(slug) = file_name
                .strip_prefix("handoff_5section_")
                .and_then(|s| s.strip_suffix(".json"))
            && !slug.is_empty()
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return true;
        }
        matches!(
            p.as_str(),
            "docs/reports/rust_binary_release_manifest.json"
                | "docs/reports/worktree_harness_state.json"
                | "docs/reports/harness_eval_scorecard.json"
                | "docs/reports/harness_learning_scorecard.json"
                | "docs/reports/learning_loop_scorecard.json"
                | "docs/reports/rule_graduation_candidates.json"
                | "docs/reports/defect_and_bug_registry.json"
                | "docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"
                | "docs/architecture/living_architecture_tombstones.json"
                | "docs/architecture/living_atlas_status.json"
                | "docs/architecture/migration_ssot_registry.json"
                | "docs/reports/living_architecture_6pillars.html"
                | "docs/reports/living_architecture_dataflow.html"
                | "docs/reports/living_architecture_interactive.html"
                | "docs/reports/living_architecture_snapshot_prev.json"
                | "docs/reports/migration_audit_summary.json"
                | ".agents/harness_runtime_lock.json"
                | "docs/traces/ENGINEERING_LESSONS_LEDGER.md"
                | "docs/traces/HARNESS_OS_LESSONS_LEDGER.md"
                | "docs/traces/HARNESS_INBOX_ESCALATIONS.md"
                | "docs/traces/TRACE_REGISTRY.md"
                | "docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"
                | "harness/config/rust_runtime_registry.json"
                | "runtime_registry.json"
        )
    }

    /// Extracts the single canonical `bin/releases/NRH-<ver>` release directory from `modified_files` (`L5_FAIL_CLOSED`).
    /// Returns `None` if zero or multiple distinct `NRH-*` release directories are present, or on path traversal.
    pub fn extract_release_dir_from_modified_files(modified_files: &[String]) -> Option<String> {
        let mut found: Option<String> = None;
        for raw in modified_files {
            let p = raw.trim().trim_start_matches("./").replace('\\', "/");
            let Some(rest) = p.strip_prefix("bin/releases/") else {
                continue;
            };
            let mut parts = rest.split('/');
            let release_id = parts.next()?;
            let file_name = parts.next()?;
            if parts.next().is_some()
                || !release_id.starts_with("NRH-")
                || release_id.len() <= 4
                || release_id.contains("..")
                || file_name.is_empty()
                || file_name.contains("..")
            {
                return None;
            }
            if file_name == "nautilus-rust-harness.exe" {
                let candidate = format!("bin/releases/{release_id}");
                if let Some(ref existing) = found {
                    if existing != &candidate {
                        return None;
                    }
                } else {
                    found = Some(candidate);
                }
            }
        }
        found
    }

    /// Verifies strict JSON + FNV-1a64 sidecar checksum parity for a packaged `NRH-*` release directory (`L5_FAIL_CLOSED`).
    pub fn verify_release_manifest_parity_contents(
        expected_release_id: &str,
        manifest_json_raw: &str,
        fnv1a64_raw: &str,
    ) -> bool {
        if !expected_release_id.starts_with("NRH-") || expected_release_id.len() <= 4 {
            return false;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(manifest_json_raw) else {
            return false;
        };
        let release_id_ok = val
            .get("release_id")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s == expected_release_id);
        let bin_name_ok = val
            .get("binary_name")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s == "nautilus-rust-harness.exe");
        let bin_size_ok = val
            .get("binary_size_bytes")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|n| n > 0);
        let slsa_ok = val
            .get("verification_status")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s == "SLSA_LEVEL_3_VERIFIED");
        let Some(manifest_hash) = val.get("binary_fnv1a64").and_then(|v| v.as_str()) else {
            return false;
        };
        let hash_shape_ok = manifest_hash.len() == 16
            && manifest_hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !(release_id_ok && bin_name_ok && bin_size_ok && slsa_ok && hash_shape_ok) {
            return false;
        }
        let tokens: Vec<&str> = fnv1a64_raw.split_whitespace().collect();
        tokens.len() == 2 && tokens[0] == manifest_hash && tokens[1] == "nautilus-rust-harness.exe"
    }

    /// Returns `true` ONLY when on `main`/`master`, `manifest_parity_ok` holds, a single valid `NRH-*` release binary
    /// is present, and EVERY modified file belongs exclusively to that release directory or release metadata (`L5_FAIL_CLOSED`).
    pub fn is_authorized_main_release_commit_files(
        branch: &str,
        modified_files: &[String],
        manifest_parity_ok: bool,
    ) -> bool {
        if !manifest_parity_ok
            || !matches!(branch.trim(), "main" | "master")
            || modified_files.is_empty()
        {
            return false;
        }
        let Some(release_dir) = extract_release_dir_from_modified_files(modified_files) else {
            return false;
        };
        let allowed_prefix = format!("{release_dir}/");
        modified_files.iter().all(|raw| {
            let p = raw.trim().trim_start_matches("./").replace('\\', "/");
            if p.contains("..") {
                return false;
            }
            if let Some(rest) = p.strip_prefix(&allowed_prefix) {
                !rest.contains('/')
            } else if p.starts_with("bin/") || p.ends_with(".exe") {
                false
            } else {
                is_release_metadata_only_path(&p)
            }
        })
    }

    /// Closed allowlist of canonical Rust and NautilusTrader-aligned float SSOT test assertion macro calls (`SPEC_WT76B` REQ-WT76B-01).
    pub const CANONICAL_TEST_ASSERTION_MACROS: [&str; 7] = [
        "assert!(",
        "assert_eq!(",
        "assert_ne!(",
        "assert_f64_bits_eq!(",
        "assert_f64_bits_ne!(",
        "assert_f64_approx_eq!(",
        "approx_eq!(",
    ];

    /// Returns `true` when `line` contains any canonical Rust or float SSOT test assertion macro call (`L5_FAIL_CLOSED`).
    pub fn line_contains_test_assertion_macro(line: &str) -> bool {
        CANONICAL_TEST_ASSERTION_MACROS
            .iter()
            .any(|macro_call| line.contains(macro_call))
    }

    /// Returns `true` ONLY when a deleted test assertion line (`-`) is replaced in the same diff hunk by a `+` line
    /// that is structurally identical except for an explicit `from -> to` bump in `approved_bumps` (`L5_FAIL_CLOSED`).
    pub fn is_approved_ssot_version_bump_hunk(
        deleted_line: &str,
        added_lines: &[String],
        approved_bumps: &[ApprovedSsotVersionBump],
    ) -> bool {
        let del = deleted_line.trim();
        if !line_contains_test_assertion_macro(del) {
            return false;
        }
        for bump in approved_bumps {
            let from = bump.from.trim();
            let to = bump.to.trim();
            if from.is_empty() || to.is_empty() {
                continue;
            }
            let expected = del.replace(from, to);
            if expected != del && added_lines.iter().any(|a| a.trim() == expected) {
                return true;
            }
        }
        false
    }

    /// Returns `true` when `file` is a Rust integration test path (`tests/...` or `.../tests/...`).
    pub fn is_rust_test_file_path(file: &str) -> bool {
        file.starts_with("tests/") || file.contains("/tests/")
    }

    /// Scans unified `-U0` diff output for disallowed test assertion mutations, allowing only exact
    /// `approved_ssot_version_bumps` substitutions within the same hunk (`SPEC_WT62A` R3.2, `L5_FAIL_CLOSED`).
    pub fn find_disallowed_test_assertion_mutations(
        diff_text: &str,
        is_test_path: bool,
        base_prod_lines: &std::collections::BTreeSet<usize>,
        approved_bumps: &[ApprovedSsotVersionBump],
    ) -> Vec<String> {
        let mut violations = Vec::new();
        let mut current_line_is_inline_test = is_test_path;
        let mut old_line_cursor: usize = 0;
        let mut hunk_deleted_asserts: Vec<String> = Vec::new();
        let mut hunk_added_lines: Vec<String> = Vec::new();

        let flush_hunk =
            |deleted: &mut Vec<String>, added: &mut Vec<String>, out: &mut Vec<String>| {
                for del in deleted.drain(..) {
                    if !is_approved_ssot_version_bump_hunk(&del, added, approved_bumps) {
                        out.push(del);
                    }
                }
                added.clear();
            };

        for line in diff_text.lines() {
            if let Some(after_at) = line.strip_prefix("@@ -") {
                flush_hunk(
                    &mut hunk_deleted_asserts,
                    &mut hunk_added_lines,
                    &mut violations,
                );
                let old_start = after_at
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                old_line_cursor = old_start;
                if !is_test_path {
                    current_line_is_inline_test = line.contains("mod tests")
                        || line.contains("fn test_")
                        || (!base_prod_lines.is_empty()
                            && old_start > 0
                            && !base_prod_lines.contains(&old_start));
                }
                continue;
            }
            if line.starts_with('-') && !line.starts_with("---") {
                let in_cfg_test = current_line_is_inline_test
                    || (!is_test_path
                        && !base_prod_lines.is_empty()
                        && old_line_cursor > 0
                        && !base_prod_lines.contains(&old_line_cursor));
                old_line_cursor = old_line_cursor.saturating_add(1);
                if in_cfg_test {
                    let content = line[1..].trim();
                    if line_contains_test_assertion_macro(content) {
                        hunk_deleted_asserts.push(content.to_string());
                    }
                }
            } else if line.starts_with('+') && !line.starts_with("+++") {
                hunk_added_lines.push(line[1..].trim().to_string());
            }
        }
        flush_hunk(
            &mut hunk_deleted_asserts,
            &mut hunk_added_lines,
            &mut violations,
        );
        violations
    }

    /// Extracts optional `approved_ssot_version_bumps` (`from` / `to` pairs) from a SPEC Markdown YAML frontmatter block (`SPEC_WT62B` R4).
    /// Supports both `- "0.9.150 -> 0.9.152"` shorthand and `- from: "0.9.150"` / `to: "0.9.152"` YAML list entries.
    pub fn extract_yaml_approved_ssot_bumps_from_spec_str(
        raw: &str,
    ) -> Vec<ApprovedSsotVersionBump> {
        let mut lines = raw.lines();
        let Some(first) = lines.next() else {
            return Vec::new();
        };
        if first.trim() != "---" {
            return Vec::new();
        }
        let mut in_bumps = false;
        let mut out: Vec<ApprovedSsotVersionBump> = Vec::new();
        let mut pending_from: Option<String> = None;

        let clean_yaml_scalar = |s: &str| -> String {
            s.trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string()
        };

        for line in lines {
            let trimmed = line.trim();
            if trimmed == "---" {
                break;
            }
            if trimmed == "approved_ssot_version_bumps:"
                || trimmed.starts_with("approved_ssot_version_bumps:")
            {
                in_bumps = true;
                pending_from = None;
                continue;
            }
            if !in_bumps {
                continue;
            }
            if !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.is_empty() {
                in_bumps = false;
                pending_from = None;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("- ") {
                let item = rest.trim();
                if let Some(from_val) = item.strip_prefix("from:") {
                    let f = clean_yaml_scalar(from_val);
                    pending_from = (!f.is_empty()).then_some(f);
                } else if let Some((lhs, rhs)) = item.split_once("->") {
                    let from = clean_yaml_scalar(lhs);
                    let to = clean_yaml_scalar(rhs);
                    if !from.is_empty() && !to.is_empty() && from != to {
                        out.push(ApprovedSsotVersionBump { from, to });
                    }
                    pending_from = None;
                }
            } else if let Some(to_val) = trimmed.strip_prefix("to:") {
                let to = clean_yaml_scalar(to_val);
                if let Some(from) = pending_from.take()
                    && !to.is_empty()
                    && from != to
                {
                    out.push(ApprovedSsotVersionBump { from, to });
                }
            } else if let Some(from_val) = trimmed.strip_prefix("from:") {
                let f = clean_yaml_scalar(from_val);
                pending_from = (!f.is_empty()).then_some(f);
            }
        }
        out
    }
}

/// Pure-std cross-repo Rust lint, toolchain, supply-chain cooldown, and `deny.toml` SSOT parity engine (`SPEC_WT62B` R1..R3).
pub mod lint_ssot {
    use std::collections::BTreeMap;

    /// Minimum permitted supply-chain cooldown window in days (`SPEC_WT62B` R1 / `L5_FAIL_CLOSED`).
    pub const MIN_REQUIRED_COOLDOWN_DAYS: u64 = 14;

    /// Strict workspace lint enforcement level.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LintLevel {
        /// Compiler hard deny (`deny`).
        Deny,
        /// Compiler warning (`warn`, promoted to error via `-D warnings`).
        Warn,
    }

    impl LintLevel {
        /// Parses `"deny"` or `"warn"` fail-closed.
        pub fn parse(raw: &str) -> Result<Self, String> {
            match raw.trim() {
                "deny" => Ok(Self::Deny),
                "warn" => Ok(Self::Warn),
                other => Err(format!(
                    "[LINT_SSOT_INVALID_LEVEL] Unsupported lint level `{other}` (expected `deny` or `warn`)."
                )),
            }
        }

        /// Canonical lowercase name.
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Deny => "deny",
                Self::Warn => "warn",
            }
        }

        /// Returns `true` when `self` is at least as strict as `required` (`deny >= warn`).
        pub const fn satisfies(self, required: Self) -> bool {
            match (self, required) {
                (Self::Deny, _) => true,
                (Self::Warn, Self::Warn) => true,
                (Self::Warn, Self::Deny) => false,
            }
        }
    }

    /// Parsed central SSOT baseline loaded from `harness/config/lint_ssot_baseline.toml`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LintSsotBaseline {
        /// Schema version string (`1.0.0`).
        pub schema_version: String,
        /// Required Rust toolchain channel (`1.88.0`).
        pub toolchain_channel: String,
        /// Required rustup toolchain profile (`minimal`).
        pub toolchain_profile: String,
        /// Required rustup components (`rustfmt`, `clippy`).
        pub toolchain_components: Vec<String>,
        /// Required rustfmt edition (`2024`).
        pub rustfmt_edition: String,
        /// Required rustfmt max line width (`100`).
        pub rustfmt_max_width: usize,
        /// Required rustfmt newline style (`Auto`).
        pub rustfmt_newline_style: String,
        /// Whether `clippy.toml` permits unwrap in tests.
        pub clippy_allow_unwrap_in_tests: bool,
        /// Whether `clippy.toml` permits expect in tests.
        pub clippy_allow_expect_in_tests: bool,
        /// Whether `clippy.toml` permits panic in tests.
        pub clippy_allow_panic_in_tests: bool,
        /// Maximum cognitive complexity threshold.
        pub clippy_cognitive_complexity: usize,
        /// Maximum function argument count threshold.
        pub clippy_too_many_arguments: usize,
        /// Maximum type complexity threshold.
        pub clippy_type_complexity: usize,
        /// Disallowed method paths that must appear in `clippy.toml`.
        pub clippy_disallowed_methods: Vec<String>,
        /// Minimum required supply-chain cooldown days (`>= 14`).
        pub min_cooldown_days: u64,
        /// Whether `deny.toml` is mandatory.
        pub require_deny_toml: bool,
        /// Expected `[bans] wildcards` value in `deny.toml`.
        pub deny_wildcards: String,
        /// Expected `[sources] unknown-registry` value in `deny.toml`.
        pub deny_unknown_registry: String,
        /// Expected `[sources] unknown-git` value in `deny.toml`.
        pub deny_unknown_git: String,
        /// Required `[workspace.lints.rust]` entries for `[profile.base_rust]`.
        pub base_rust_lints: BTreeMap<String, LintLevel>,
        /// Required `[workspace.lints.clippy]` entries for `[profile.base_rust]`.
        pub base_clippy_lints: BTreeMap<String, LintLevel>,
        /// Financial profile rollout mode (`crate_by_crate`).
        pub financial_rollout_mode: String,
        /// Priority trading crates for crate-by-crate financial lint rollout.
        pub financial_priority_crates: Vec<String>,
        /// Additional financial trading clippy lints.
        pub financial_clippy_lints: BTreeMap<String, LintLevel>,
        /// Optional Windows MSVC linker SSOT parsed from `[build_linker]` (`SPEC_WT65` R1).
        pub build_linker: Option<crate::mutation_policy::BuildLinkerSsot>,
        /// Tiered mutation policy SSOT parsed from `[mutation_policy]` (`SPEC_WT65` R1/R2).
        pub mutation_policy: crate::mutation_policy::MutationPolicySsot,
    }

    /// In-memory file contents loaded for a target repository to verify against [`LintSsotBaseline`].
    #[derive(Debug, Clone, Default)]
    pub struct RepoLintSsotInputs {
        /// Raw `Cargo.toml` contents.
        pub cargo_toml: Option<String>,
        /// Raw `clippy.toml` contents.
        pub clippy_toml: Option<String>,
        /// Raw `rustfmt.toml` contents.
        pub rustfmt_toml: Option<String>,
        /// Raw `rust-toolchain.toml` contents.
        pub rust_toolchain_toml: Option<String>,
        /// Raw `deny.toml` contents.
        pub deny_toml: Option<String>,
        /// Raw `harness/tools.toml` contents.
        pub tools_toml: Option<String>,
        /// Raw `.cargo/config.toml` contents (`SPEC_WT65` R1).
        pub cargo_config_toml: Option<String>,
    }

    /// Summary emitted when a repository satisfies 100% of [`LintSsotBaseline`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LintSsotReport {
        /// Repository identifier or path label.
        pub repo_label: String,
        /// Count of verified `[workspace.lints.rust]` entries.
        pub rust_lints_verified: usize,
        /// Count of verified `[workspace.lints.clippy]` entries.
        pub clippy_lints_verified: usize,
        /// Verified `supply_chain_cooldown_days` value from `harness/tools.toml`.
        pub cooldown_days_verified: u64,
    }

    fn strip_toml_comment(line: &str) -> &str {
        let mut in_quotes = false;
        let mut escaped = false;
        for (idx, ch) in line.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' && in_quotes {
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_quotes = !in_quotes;
                continue;
            }
            if ch == '#' && !in_quotes {
                return &line[..idx];
            }
        }
        line
    }

    fn parse_toml_quoted_string(raw: &str, field: &str) -> Result<String, String> {
        let trimmed = raw.trim();
        if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
            let inner = &trimmed[1..trimmed.len() - 1];
            if inner.trim().is_empty() {
                return Err(format!(
                    "[LINT_SSOT_PARSE_ERROR] Field `{field}` cannot be empty."
                ));
            }
            Ok(inner.to_string())
        } else {
            Err(format!(
                "[LINT_SSOT_PARSE_ERROR] Field `{field}` must be a quoted string (found `{trimmed}`)."
            ))
        }
    }

    fn parse_toml_string_array(raw: &str, field: &str) -> Result<Vec<String>, String> {
        let trimmed = raw.trim();
        if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
            return Err(format!(
                "[LINT_SSOT_PARSE_ERROR] Field `{field}` must be a string array `[...]`."
            ));
        }
        let inner = trimmed[1..trimmed.len() - 1].trim();
        if inner.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for item in inner.split(',') {
            let item_t = item.trim();
            if item_t.is_empty() {
                continue;
            }
            out.push(parse_toml_quoted_string(item_t, field)?);
        }
        Ok(out)
    }

    fn parse_toml_bool(raw: &str, field: &str) -> Result<bool, String> {
        match raw.trim() {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(format!(
                "[LINT_SSOT_PARSE_ERROR] Field `{field}` must be boolean `true`/`false` (found `{other}`)."
            )),
        }
    }

    fn parse_toml_usize(raw: &str, field: &str) -> Result<usize, String> {
        raw.trim().parse::<usize>().map_err(|_| {
            format!(
                "[LINT_SSOT_PARSE_ERROR] Field `{field}` must be an unsigned integer (found `{}`)",
                raw.trim()
            )
        })
    }

    fn parse_toml_u64(raw: &str, field: &str) -> Result<u64, String> {
        raw.trim().parse::<u64>().map_err(|_| {
            format!(
                "[LINT_SSOT_PARSE_ERROR] Field `{field}` must be an unsigned integer (found `{}`)",
                raw.trim()
            )
        })
    }

    fn parse_workspace_lint_level(raw: &str, lint_name: &str) -> Result<LintLevel, String> {
        let trimmed = raw.trim();
        if trimmed.starts_with('"') {
            let val = parse_toml_quoted_string(trimmed, lint_name)?;
            return LintLevel::parse(&val);
        }
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            let inner = &trimmed[1..trimmed.len() - 1];
            for part in inner.split(',') {
                if let Some((k, v)) = part.split_once('=')
                    && k.trim() == "level"
                {
                    let val = parse_toml_quoted_string(v, lint_name)?;
                    return LintLevel::parse(&val);
                }
            }
        }
        Err(format!(
            "[LINT_SSOT_PARSE_ERROR] Lint `{lint_name}` has unsupported level syntax `{trimmed}`."
        ))
    }

    /// Returns `true` when `schema_version` parses as semantic version `>= 1.1.0` (`major > 1 || (major == 1 && minor >= 1)`).
    pub fn requires_v110_lint_ssot_sections(schema_version: &str) -> bool {
        let mut parts = schema_version.trim().split('.');
        let (Some(maj), Some(min), Some(patch), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let (Ok(maj), Ok(min), Ok(_patch)) =
            (maj.parse::<u64>(), min.parse::<u64>(), patch.parse::<u64>())
        else {
            return false;
        };
        maj > 1 || (maj == 1 && min >= 1)
    }

    /// Strictly parses `harness/config/lint_ssot_baseline.toml` (`L5_FAIL_CLOSED`).
    pub fn parse_lint_ssot_baseline(raw: &str) -> Result<LintSsotBaseline, String> {
        let mut section = String::new();
        let mut schema_version: Option<String> = None;
        let mut toolchain_channel: Option<String> = None;
        let mut toolchain_profile: Option<String> = None;
        let mut toolchain_components: Option<Vec<String>> = None;
        let mut rustfmt_edition: Option<String> = None;
        let mut rustfmt_max_width: Option<usize> = None;
        let mut rustfmt_newline_style: Option<String> = None;
        let mut clippy_allow_unwrap_in_tests: Option<bool> = None;
        let mut clippy_allow_expect_in_tests: Option<bool> = None;
        let mut clippy_allow_panic_in_tests: Option<bool> = None;
        let mut clippy_cognitive_complexity: Option<usize> = None;
        let mut clippy_too_many_arguments: Option<usize> = None;
        let mut clippy_type_complexity: Option<usize> = None;
        let mut clippy_disallowed_methods: Option<Vec<String>> = None;
        let mut min_cooldown_days: Option<u64> = None;
        let mut require_deny_toml: Option<bool> = None;
        let mut deny_wildcards: Option<String> = None;
        let mut deny_unknown_registry: Option<String> = None;
        let mut deny_unknown_git: Option<String> = None;
        let mut base_rust_lints = BTreeMap::new();
        let mut base_clippy_lints = BTreeMap::new();
        let mut financial_extends: Option<String> = None;
        let mut financial_rollout_mode: Option<String> = None;
        let mut financial_priority_crates: Option<Vec<String>> = None;
        let mut financial_clippy_lints = BTreeMap::new();
        let mut build_linker_windows_msvc: Option<String> = None;
        let mut mut_max_pass2: Option<usize> = None;
        let mut mut_dal_a_crates: Option<Vec<String>> = None;
        let mut mut_dal_a_subs: Option<Vec<String>> = None;
        let mut mut_arid_globs: Option<Vec<String>> = None;
        let mut mut_arid_regexes: Option<Vec<String>> = None;
        let mut saw_mutation_policy = false;

        for (idx, line) in raw.lines().enumerate() {
            let cleaned = strip_toml_comment(line).trim();
            if cleaned.is_empty() {
                continue;
            }
            if cleaned.starts_with('[') && cleaned.ends_with(']') {
                section = cleaned[1..cleaned.len() - 1].trim().to_string();
                continue;
            }
            let Some((k_raw, v_raw)) = cleaned.split_once('=') else {
                return Err(format!(
                    "[LINT_SSOT_PARSE_ERROR] Line {} missing `=` separator: `{cleaned}`",
                    idx + 1
                ));
            };
            let key = k_raw.trim();
            let val = v_raw.trim();
            match section.as_str() {
                "meta" => match key {
                    "schema_version" => {
                        schema_version = Some(parse_toml_quoted_string(val, key)?);
                    }
                    _ => {
                        return Err(format!(
                            "[LINT_SSOT_PARSE_ERROR] Unknown key `{key}` in [meta]."
                        ));
                    }
                },
                "toolchain" => match key {
                    "channel" => toolchain_channel = Some(parse_toml_quoted_string(val, key)?),
                    "profile" => toolchain_profile = Some(parse_toml_quoted_string(val, key)?),
                    "components" => {
                        toolchain_components = Some(parse_toml_string_array(val, key)?);
                    }
                    _ => {
                        return Err(format!(
                            "[LINT_SSOT_PARSE_ERROR] Unknown key `{key}` in [toolchain]."
                        ));
                    }
                },
                "rustfmt" => match key {
                    "edition" => rustfmt_edition = Some(parse_toml_quoted_string(val, key)?),
                    "max_width" => rustfmt_max_width = Some(parse_toml_usize(val, key)?),
                    "newline_style" => {
                        rustfmt_newline_style = Some(parse_toml_quoted_string(val, key)?);
                    }
                    _ => {
                        return Err(format!(
                            "[LINT_SSOT_PARSE_ERROR] Unknown key `{key}` in [rustfmt]."
                        ));
                    }
                },
                "clippy_config" => match key {
                    "allow_unwrap_in_tests" => {
                        clippy_allow_unwrap_in_tests = Some(parse_toml_bool(val, key)?);
                    }
                    "allow_expect_in_tests" => {
                        clippy_allow_expect_in_tests = Some(parse_toml_bool(val, key)?);
                    }
                    "allow_panic_in_tests" => {
                        clippy_allow_panic_in_tests = Some(parse_toml_bool(val, key)?);
                    }
                    "cognitive_complexity_threshold" => {
                        clippy_cognitive_complexity = Some(parse_toml_usize(val, key)?);
                    }
                    "too_many_arguments_threshold" => {
                        clippy_too_many_arguments = Some(parse_toml_usize(val, key)?);
                    }
                    "type_complexity_threshold" => {
                        clippy_type_complexity = Some(parse_toml_usize(val, key)?);
                    }
                    "disallowed_methods" => {
                        clippy_disallowed_methods = Some(parse_toml_string_array(val, key)?);
                    }
                    _ => {
                        return Err(format!(
                            "[LINT_SSOT_PARSE_ERROR] Unknown key `{key}` in [clippy_config]."
                        ));
                    }
                },
                "supply_chain" => match key {
                    "min_cooldown_days" => {
                        min_cooldown_days = Some(parse_toml_u64(val, key)?);
                    }
                    "require_deny_toml" => {
                        require_deny_toml = Some(parse_toml_bool(val, key)?);
                    }
                    "deny_wildcards" => {
                        deny_wildcards = Some(parse_toml_quoted_string(val, key)?);
                    }
                    "deny_unknown_registry" => {
                        deny_unknown_registry = Some(parse_toml_quoted_string(val, key)?);
                    }
                    "deny_unknown_git" => {
                        deny_unknown_git = Some(parse_toml_quoted_string(val, key)?);
                    }
                    _ => {
                        return Err(format!(
                            "[LINT_SSOT_PARSE_ERROR] Unknown key `{key}` in [supply_chain]."
                        ));
                    }
                },
                "profile.base_rust.rust" => {
                    let lvl = parse_workspace_lint_level(val, key)?;
                    base_rust_lints.insert(key.to_string(), lvl);
                }
                "profile.base_rust.clippy" => {
                    let lvl = parse_workspace_lint_level(val, key)?;
                    base_clippy_lints.insert(key.to_string(), lvl);
                }
                "profile.financial_trading" => match key {
                    "extends" => financial_extends = Some(parse_toml_quoted_string(val, key)?),
                    "rollout_mode" => {
                        financial_rollout_mode = Some(parse_toml_quoted_string(val, key)?);
                    }
                    "priority_crates" => {
                        financial_priority_crates = Some(parse_toml_string_array(val, key)?);
                    }
                    _ => {
                        return Err(format!(
                            "[LINT_SSOT_PARSE_ERROR] Unknown key `{key}` in [profile.financial_trading]."
                        ));
                    }
                },
                "profile.financial_trading.clippy" => {
                    let lvl = parse_workspace_lint_level(val, key)?;
                    financial_clippy_lints.insert(key.to_string(), lvl);
                }
                "build_linker" => match key {
                    "windows_msvc_linker" => {
                        build_linker_windows_msvc = Some(parse_toml_quoted_string(val, key)?);
                    }
                    _ => {
                        return Err(format!(
                            "[LINT_SSOT_PARSE_ERROR] Unknown key `{key}` in [build_linker]."
                        ));
                    }
                },
                "mutation_policy" => {
                    saw_mutation_policy = true;
                    match key {
                        "max_pass2_fallback_mutants" => {
                            mut_max_pass2 = Some(parse_toml_usize(val, key)?);
                        }
                        "dal_a_core_crates" => {
                            mut_dal_a_crates = Some(parse_toml_string_array(val, key)?);
                        }
                        "dal_a_protected_path_substrings" => {
                            mut_dal_a_subs = Some(parse_toml_string_array(val, key)?);
                        }
                        "arid_exclude_file_globs" => {
                            mut_arid_globs = Some(parse_toml_string_array(val, key)?);
                        }
                        "arid_exclude_fn_regexes" => {
                            mut_arid_regexes = Some(
                                parse_toml_string_array(val, key)?
                                    .into_iter()
                                    .map(|s| s.replace("\\\\", "\\"))
                                    .collect(),
                            );
                        }
                        _ => {
                            return Err(format!(
                                "[LINT_SSOT_PARSE_ERROR] Unknown key `{key}` in [mutation_policy]."
                            ));
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "[LINT_SSOT_PARSE_ERROR] Unknown section `[{other}]` in lint_ssot_baseline.toml."
                    ));
                }
            }
        }

        let min_cooldown_days = min_cooldown_days
            .ok_or_else(|| "[LINT_SSOT_PARSE_ERROR] Missing `min_cooldown_days`.".to_string())?;
        if min_cooldown_days < MIN_REQUIRED_COOLDOWN_DAYS {
            return Err(format!(
                "[LINT_SSOT_PARSE_ERROR] `min_cooldown_days` ({min_cooldown_days}) must be >= {MIN_REQUIRED_COOLDOWN_DAYS}."
            ));
        }
        if base_rust_lints.is_empty() || base_clippy_lints.is_empty() {
            return Err(
                    "[LINT_SSOT_PARSE_ERROR] [profile.base_rust.rust] and [profile.base_rust.clippy] must both be non-empty."
                        .to_string(),
                );
        }
        if financial_extends.as_deref() != Some("base_rust") {
            return Err(
                    "[LINT_SSOT_PARSE_ERROR] [profile.financial_trading] must set `extends = \"base_rust\"`."
                        .to_string(),
                );
        }
        let financial_rollout_mode = financial_rollout_mode.ok_or_else(|| {
            "[LINT_SSOT_PARSE_ERROR] Missing `rollout_mode` in [profile.financial_trading]."
                .to_string()
        })?;
        if financial_rollout_mode != "crate_by_crate" && financial_rollout_mode != "workspace" {
            return Err(format!(
                "[LINT_SSOT_PARSE_ERROR] Unsupported financial rollout_mode `{financial_rollout_mode}`."
            ));
        }

        let schema_version = schema_version
            .ok_or_else(|| "[LINT_SSOT_PARSE_ERROR] Missing `schema_version`.".to_string())?;
        if schema_version.trim().is_empty() {
            return Err("[LINT_SSOT_PARSE_ERROR] Empty `schema_version`.".to_string());
        }
        let requires_v110_sections = requires_v110_lint_ssot_sections(&schema_version);
        let build_linker = match build_linker_windows_msvc {
            Some(windows_msvc_linker) => Some(crate::mutation_policy::BuildLinkerSsot {
                windows_msvc_linker,
            }),
            None if requires_v110_sections => {
                return Err(format!(
                    "[LINT_SSOT_PARSE_ERROR] Missing [build_linker] `windows_msvc_linker` for schema_version {schema_version}."
                ));
            }
            None => None,
        };
        let mutation_policy = if saw_mutation_policy || requires_v110_sections {
            crate::mutation_policy::MutationPolicySsot {
                max_pass2_fallback_mutants: mut_max_pass2.ok_or_else(|| {
                    "[LINT_SSOT_PARSE_ERROR] Missing `mutation_policy.max_pass2_fallback_mutants`."
                        .to_string()
                })?,
                dal_a_core_crates: mut_dal_a_crates.ok_or_else(|| {
                    "[LINT_SSOT_PARSE_ERROR] Missing `mutation_policy.dal_a_core_crates`."
                        .to_string()
                })?,
                dal_a_protected_path_substrings: mut_dal_a_subs.ok_or_else(|| {
                    "[LINT_SSOT_PARSE_ERROR] Missing `mutation_policy.dal_a_protected_path_substrings`."
                        .to_string()
                })?,
                arid_exclude_file_globs: mut_arid_globs.ok_or_else(|| {
                    "[LINT_SSOT_PARSE_ERROR] Missing `mutation_policy.arid_exclude_file_globs`."
                        .to_string()
                })?,
                arid_exclude_fn_regexes: mut_arid_regexes.ok_or_else(|| {
                    "[LINT_SSOT_PARSE_ERROR] Missing `mutation_policy.arid_exclude_fn_regexes`."
                        .to_string()
                })?,
            }
        } else {
            crate::mutation_policy::MutationPolicySsot::default()
        };
        crate::mutation_policy::validate_mutation_policy(&mutation_policy)?;

        Ok(LintSsotBaseline {
            schema_version,
            toolchain_channel: toolchain_channel.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `toolchain.channel`.".to_string()
            })?,
            toolchain_profile: toolchain_profile.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `toolchain.profile`.".to_string()
            })?,
            toolchain_components: toolchain_components.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `toolchain.components`.".to_string()
            })?,
            rustfmt_edition: rustfmt_edition
                .ok_or_else(|| "[LINT_SSOT_PARSE_ERROR] Missing `rustfmt.edition`.".to_string())?,
            rustfmt_max_width: rustfmt_max_width.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `rustfmt.max_width`.".to_string()
            })?,
            rustfmt_newline_style: rustfmt_newline_style.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `rustfmt.newline_style`.".to_string()
            })?,
            clippy_allow_unwrap_in_tests: clippy_allow_unwrap_in_tests.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `allow_unwrap_in_tests`.".to_string()
            })?,
            clippy_allow_expect_in_tests: clippy_allow_expect_in_tests.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `allow_expect_in_tests`.".to_string()
            })?,
            clippy_allow_panic_in_tests: clippy_allow_panic_in_tests.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `allow_panic_in_tests`.".to_string()
            })?,
            clippy_cognitive_complexity: clippy_cognitive_complexity.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `cognitive_complexity_threshold`.".to_string()
            })?,
            clippy_too_many_arguments: clippy_too_many_arguments.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `too_many_arguments_threshold`.".to_string()
            })?,
            clippy_type_complexity: clippy_type_complexity.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `type_complexity_threshold`.".to_string()
            })?,
            clippy_disallowed_methods: clippy_disallowed_methods.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `disallowed_methods`.".to_string()
            })?,
            min_cooldown_days,
            require_deny_toml: require_deny_toml.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `require_deny_toml`.".to_string()
            })?,
            deny_wildcards: deny_wildcards
                .ok_or_else(|| "[LINT_SSOT_PARSE_ERROR] Missing `deny_wildcards`.".to_string())?,
            deny_unknown_registry: deny_unknown_registry.ok_or_else(|| {
                "[LINT_SSOT_PARSE_ERROR] Missing `deny_unknown_registry`.".to_string()
            })?,
            deny_unknown_git: deny_unknown_git
                .ok_or_else(|| "[LINT_SSOT_PARSE_ERROR] Missing `deny_unknown_git`.".to_string())?,
            base_rust_lints,
            base_clippy_lints,
            financial_rollout_mode,
            financial_priority_crates: financial_priority_crates
                .ok_or_else(|| "[LINT_SSOT_PARSE_ERROR] Missing `priority_crates`.".to_string())?,
            financial_clippy_lints,
            build_linker,
            mutation_policy,
        })
    }

    fn parse_simple_sections(raw: &str) -> BTreeMap<String, BTreeMap<String, String>> {
        let mut out: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut section = String::new();
        for line in raw.lines() {
            let cleaned = strip_toml_comment(line).trim();
            if cleaned.is_empty() {
                continue;
            }
            if cleaned.starts_with('[') && cleaned.ends_with(']') {
                section = cleaned[1..cleaned.len() - 1].trim().to_string();
                continue;
            }
            if let Some((k, v)) = cleaned.split_once('=') {
                out.entry(section.clone())
                    .or_default()
                    .insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        out
    }

    /// Verifies a repository's `Cargo.toml`, `clippy.toml`, `rustfmt.toml`, `rust-toolchain.toml`,
    /// `deny.toml`, and `harness/tools.toml` against [`LintSsotBaseline`] (`L5_FAIL_CLOSED`).
    pub fn verify_repo_lint_ssot_contents(
        repo_label: &str,
        baseline: &LintSsotBaseline,
        inputs: &RepoLintSsotInputs,
    ) -> Result<LintSsotReport, Vec<String>> {
        let mut violations = Vec::new();
        let mut rust_lints_verified = 0usize;
        let mut clippy_lints_verified = 0usize;
        let mut cooldown_days_verified = 0u64;

        // 1. Cargo.toml ([workspace.lints.rust], [workspace.lints.clippy], optional [workspace.metadata.cooldown])
        if let Some(ref cargo_raw) = inputs.cargo_toml {
            let sections = parse_simple_sections(cargo_raw);
            let rust_map = sections.get("workspace.lints.rust");
            for (lint, req) in &baseline.base_rust_lints {
                match rust_map.and_then(|m| m.get(lint)) {
                        Some(raw_val) => match parse_workspace_lint_level(raw_val, lint) {
                            Ok(actual) if actual.satisfies(*req) => {
                                rust_lints_verified += 1;
                            }
                            Ok(actual) => violations.push(format!(
                                "[LINT_SSOT_DRIFT] `{repo_label}` Cargo.toml [workspace.lints.rust] `{lint}` is `{}` (required `{}`)",
                                actual.as_str(),
                                req.as_str()
                            )),
                            Err(e) => violations.push(format!(
                                "[LINT_SSOT_DRIFT] `{repo_label}` Cargo.toml [workspace.lints.rust] `{lint}` invalid: {e}"
                            )),
                        },
                        None => violations.push(format!(
                            "[LINT_SSOT_DRIFT] `{repo_label}` Cargo.toml missing [workspace.lints.rust] `{lint} = \"{}\"`",
                            req.as_str()
                        )),
                    }
            }
            let clippy_map = sections.get("workspace.lints.clippy");
            for (lint, req) in &baseline.base_clippy_lints {
                match clippy_map.and_then(|m| m.get(lint)) {
                        Some(raw_val) => match parse_workspace_lint_level(raw_val, lint) {
                            Ok(actual) if actual.satisfies(*req) => {
                                clippy_lints_verified += 1;
                            }
                            Ok(actual) => violations.push(format!(
                                "[LINT_SSOT_DRIFT] `{repo_label}` Cargo.toml [workspace.lints.clippy] `{lint}` is `{}` (required `{}`)",
                                actual.as_str(),
                                req.as_str()
                            )),
                            Err(e) => violations.push(format!(
                                "[LINT_SSOT_DRIFT] `{repo_label}` Cargo.toml [workspace.lints.clippy] `{lint}` invalid: {e}"
                            )),
                        },
                        None => violations.push(format!(
                            "[LINT_SSOT_DRIFT] `{repo_label}` Cargo.toml missing [workspace.lints.clippy] `{lint} = \"{}\"`",
                            req.as_str()
                        )),
                    }
            }
            if let Some(cd_map) = sections.get("workspace.metadata.cooldown")
                && let Some(days_raw) = cd_map.get("days")
            {
                match parse_toml_u64(days_raw, "workspace.metadata.cooldown.days") {
                        Ok(days) if days >= baseline.min_cooldown_days => {}
                        Ok(days) => violations.push(format!(
                            "[LINT_SSOT_DRIFT] `{repo_label}` Cargo.toml [workspace.metadata.cooldown] days={days} (< required {})",
                            baseline.min_cooldown_days
                        )),
                        Err(e) => violations.push(format!(
                            "[LINT_SSOT_DRIFT] `{repo_label}` Cargo.toml invalid cooldown days: {e}"
                        )),
                    }
            }
        } else {
            violations.push(format!(
                "[LINT_SSOT_DRIFT] `{repo_label}` missing `Cargo.toml`."
            ));
        }

        // 2. clippy.toml
        if let Some(ref clippy_raw) = inputs.clippy_toml {
            let root_map = parse_simple_sections(clippy_raw)
                .remove("")
                .unwrap_or_default();
            for (key, expected_bool) in [
                (
                    "allow-unwrap-in-tests",
                    baseline.clippy_allow_unwrap_in_tests,
                ),
                (
                    "allow-expect-in-tests",
                    baseline.clippy_allow_expect_in_tests,
                ),
                ("allow-panic-in-tests", baseline.clippy_allow_panic_in_tests),
            ] {
                let ok = root_map
                    .get(key)
                    .and_then(|v| parse_toml_bool(v, key).ok())
                    .is_some_and(|b| b == expected_bool);
                if !ok {
                    violations.push(format!(
                            "[LINT_SSOT_DRIFT] `{repo_label}` clippy.toml must set `{key} = {expected_bool}`."
                        ));
                }
            }
            for (key, expected_num) in [
                (
                    "cognitive-complexity-threshold",
                    baseline.clippy_cognitive_complexity,
                ),
                (
                    "too-many-arguments-threshold",
                    baseline.clippy_too_many_arguments,
                ),
                ("type-complexity-threshold", baseline.clippy_type_complexity),
            ] {
                let ok = root_map
                    .get(key)
                    .and_then(|v| parse_toml_usize(v, key).ok())
                    .is_some_and(|n| n <= expected_num && n > 0);
                if !ok {
                    violations.push(format!(
                            "[LINT_SSOT_DRIFT] `{repo_label}` clippy.toml must set `{key} <= {expected_num}` (positive)."
                        ));
                }
            }
            let clippy_no_comments: String = clippy_raw
                .lines()
                .map(strip_toml_comment)
                .collect::<Vec<_>>()
                .join("\n");
            for method in &baseline.clippy_disallowed_methods {
                let needle = format!("\"{method}\"");
                if !clippy_no_comments.contains("disallowed-methods")
                    || !clippy_no_comments.contains(&needle)
                {
                    violations.push(format!(
                            "[LINT_SSOT_DRIFT] `{repo_label}` clippy.toml missing disallowed method `{method}`."
                        ));
                }
            }
        } else {
            violations.push(format!(
                "[LINT_SSOT_DRIFT] `{repo_label}` missing `clippy.toml`."
            ));
        }

        // 3. rustfmt.toml
        if let Some(ref fmt_raw) = inputs.rustfmt_toml {
            let root_map = parse_simple_sections(fmt_raw)
                .remove("")
                .unwrap_or_default();
            let edition_ok = root_map
                .get("edition")
                .and_then(|v| parse_toml_quoted_string(v, "edition").ok())
                .is_some_and(|s| s == baseline.rustfmt_edition);
            if !edition_ok {
                violations.push(format!(
                    "[LINT_SSOT_DRIFT] `{repo_label}` rustfmt.toml must set `edition = \"{}\"`.",
                    baseline.rustfmt_edition
                ));
            }
            let width_ok = root_map
                .get("max_width")
                .and_then(|v| parse_toml_usize(v, "max_width").ok())
                .is_some_and(|w| w == baseline.rustfmt_max_width);
            if !width_ok {
                violations.push(format!(
                    "[LINT_SSOT_DRIFT] `{repo_label}` rustfmt.toml must set `max_width = {}`.",
                    baseline.rustfmt_max_width
                ));
            }
            let nl_ok = root_map
                .get("newline_style")
                .and_then(|v| parse_toml_quoted_string(v, "newline_style").ok())
                .is_some_and(|s| s == baseline.rustfmt_newline_style);
            if !nl_ok {
                violations.push(format!(
                        "[LINT_SSOT_DRIFT] `{repo_label}` rustfmt.toml must set `newline_style = \"{}\"`.",
                        baseline.rustfmt_newline_style
                    ));
            }
        } else {
            violations.push(format!(
                "[LINT_SSOT_DRIFT] `{repo_label}` missing `rustfmt.toml`."
            ));
        }

        // 4. rust-toolchain.toml
        if let Some(ref tc_raw) = inputs.rust_toolchain_toml {
            let sections = parse_simple_sections(tc_raw);
            let tc_map = sections.get("toolchain");
            let ch_ok = tc_map
                .and_then(|m| m.get("channel"))
                .and_then(|v| parse_toml_quoted_string(v, "channel").ok())
                .is_some_and(|s| s == baseline.toolchain_channel);
            if !ch_ok {
                violations.push(format!(
                        "[LINT_SSOT_DRIFT] `{repo_label}` rust-toolchain.toml must set `channel = \"{}\"`.",
                        baseline.toolchain_channel
                    ));
            }
            let prof_ok = tc_map
                .and_then(|m| m.get("profile"))
                .and_then(|v| parse_toml_quoted_string(v, "profile").ok())
                .is_some_and(|s| s == baseline.toolchain_profile);
            if !prof_ok {
                violations.push(format!(
                        "[LINT_SSOT_DRIFT] `{repo_label}` rust-toolchain.toml must set `profile = \"{}\"`.",
                        baseline.toolchain_profile
                    ));
            }
            let comps = tc_map
                .and_then(|m| m.get("components"))
                .and_then(|v| parse_toml_string_array(v, "components").ok())
                .unwrap_or_default();
            for req_comp in &baseline.toolchain_components {
                if !comps.iter().any(|c| c == req_comp) {
                    violations.push(format!(
                            "[LINT_SSOT_DRIFT] `{repo_label}` rust-toolchain.toml missing component `{req_comp}`."
                        ));
                }
            }
        } else {
            violations.push(format!(
                "[LINT_SSOT_DRIFT] `{repo_label}` missing `rust-toolchain.toml`."
            ));
        }

        // 5. deny.toml
        if baseline.require_deny_toml {
            if let Some(ref deny_raw) = inputs.deny_toml {
                let sections = parse_simple_sections(deny_raw);
                let wildcards_ok = sections
                    .get("bans")
                    .and_then(|m| m.get("wildcards"))
                    .and_then(|v| parse_toml_quoted_string(v, "wildcards").ok())
                    .is_some_and(|s| s == baseline.deny_wildcards);
                if !wildcards_ok {
                    violations.push(format!(
                            "[LINT_SSOT_DRIFT] `{repo_label}` deny.toml [bans] must set `wildcards = \"{}\"`.",
                            baseline.deny_wildcards
                        ));
                }
                let reg_ok = sections
                    .get("sources")
                    .and_then(|m| m.get("unknown-registry"))
                    .and_then(|v| parse_toml_quoted_string(v, "unknown-registry").ok())
                    .is_some_and(|s| s == baseline.deny_unknown_registry);
                if !reg_ok {
                    violations.push(format!(
                            "[LINT_SSOT_DRIFT] `{repo_label}` deny.toml [sources] must set `unknown-registry = \"{}\"`.",
                            baseline.deny_unknown_registry
                        ));
                }
                let git_ok = sections
                    .get("sources")
                    .and_then(|m| m.get("unknown-git"))
                    .and_then(|v| parse_toml_quoted_string(v, "unknown-git").ok())
                    .is_some_and(|s| s == baseline.deny_unknown_git);
                if !git_ok {
                    violations.push(format!(
                            "[LINT_SSOT_DRIFT] `{repo_label}` deny.toml [sources] must set `unknown-git = \"{}\"`.",
                            baseline.deny_unknown_git
                        ));
                }
            } else {
                violations.push(format!(
                    "[LINT_SSOT_DRIFT] `{repo_label}` missing mandatory `deny.toml`."
                ));
            }
        }

        // 6. harness/tools.toml (cooldown >= min_cooldown_days + rust_toolchain parity)
        if let Some(ref tools_raw) = inputs.tools_toml {
            let sections = parse_simple_sections(tools_raw);
            let tc_ok = sections
                .get("tools")
                .and_then(|m| m.get("rust_toolchain"))
                .and_then(|v| parse_toml_quoted_string(v, "rust_toolchain").ok())
                .is_some_and(|s| s == baseline.toolchain_channel);
            if !tc_ok {
                violations.push(format!(
                        "[LINT_SSOT_DRIFT] `{repo_label}` harness/tools.toml [tools] must set `rust_toolchain = \"{}\"`.",
                        baseline.toolchain_channel
                    ));
            }
            match sections
                    .get("supply_chain")
                    .and_then(|m| m.get("supply_chain_cooldown_days"))
                    .and_then(|v| parse_toml_u64(v, "supply_chain_cooldown_days").ok())
                {
                    Some(days) if days >= baseline.min_cooldown_days => {
                        cooldown_days_verified = days;
                    }
                    Some(days) => violations.push(format!(
                        "[LINT_SSOT_DRIFT] `{repo_label}` harness/tools.toml supply_chain_cooldown_days={days} (< required {})",
                        baseline.min_cooldown_days
                    )),
                    None => violations.push(format!(
                        "[LINT_SSOT_DRIFT] `{repo_label}` harness/tools.toml missing `supply_chain_cooldown_days`."
                    )),
                }
        } else {
            violations.push(format!(
                "[LINT_SSOT_DRIFT] `{repo_label}` missing `harness/tools.toml`."
            ));
        }

        // 7. .cargo/config.toml Windows MSVC linker parity (`SPEC_WT65` R1)
        if let Some(ref linker) = baseline.build_linker {
            let linker_ok = inputs.cargo_config_toml.as_deref().is_some_and(|raw| {
                crate::mutation_policy::cargo_config_has_windows_linker(
                    raw,
                    &linker.windows_msvc_linker,
                )
            });
            if !linker_ok {
                violations.push(format!(
                    "[LINT_SSOT_LINKER_DRIFT] `{repo_label}` .cargo/config.toml must set `[target.x86_64-pc-windows-msvc]` `linker = \"{}\"`.",
                    linker.windows_msvc_linker
                ));
            }
        }

        if violations.is_empty() {
            Ok(LintSsotReport {
                repo_label: repo_label.to_string(),
                rust_lints_verified,
                clippy_lints_verified,
                cooldown_days_verified,
            })
        } else {
            Err(violations)
        }
    }

    fn find_advisories_ignore_line_span(lines: &[&str]) -> Result<Option<(usize, usize)>, String> {
        let mut in_advisories = false;
        for (idx, line) in lines.iter().enumerate() {
            let cleaned = strip_toml_comment(line).trim();
            if cleaned.starts_with('[') && cleaned.ends_with(']') {
                in_advisories = cleaned == "[advisories]";
                continue;
            }
            if in_advisories
                && let Some((k, v)) = cleaned.split_once('=')
                && k.trim() == "ignore"
            {
                let v_trim = v.trim();
                if !v_trim.starts_with('[') {
                    return Err(
                        "[DENY_MERGE_INVALID] `[advisories] ignore` must be an array `[...]`."
                            .to_string(),
                    );
                }
                let mut depth = 0i32;
                for (end, scan_line) in lines.iter().enumerate().skip(idx) {
                    let scan = strip_toml_comment(scan_line);
                    let mut in_q = false;
                    let mut esc = false;
                    for ch in scan.chars() {
                        if esc {
                            esc = false;
                            continue;
                        }
                        if ch == '\\' && in_q {
                            esc = true;
                            continue;
                        }
                        if ch == '"' {
                            in_q = !in_q;
                            continue;
                        }
                        if !in_q {
                            if ch == '[' {
                                depth += 1;
                            } else if ch == ']' {
                                depth -= 1;
                            }
                        }
                    }
                    if depth == 0 {
                        return Ok(Some((idx, end)));
                    }
                }
                return Err(
                    "[DENY_MERGE_INVALID] Unclosed `[advisories] ignore = [...]` array."
                        .to_string(),
                );
            }
        }
        Ok(None)
    }

    /// Synchronizes SSOT `deny.toml` (`licenses`, `bans`, `sources`, `advisories.yanked`) while strictly
    /// preserving any existing target repository `[advisories] ignore = [...]` block (`SPEC_WT62B` R2/R3).
    /// For fresh target repositories (`existing_target_raw == None`), emits empty `ignore = []` so
    /// `harness-flow`-specific CVE exemptions never leak into downstream repositories.
    pub fn merge_deny_toml_preserving_advisories_ignore(
        ssot_deny_raw: &str,
        existing_target_raw: Option<&str>,
    ) -> Result<String, String> {
        let ssot_lf = ssot_deny_raw.replace("\r\n", "\n");
        let ssot_lines: Vec<&str> = ssot_lf.lines().collect();
        let Some((ssot_start, ssot_end)) = find_advisories_ignore_line_span(&ssot_lines)? else {
            return Err(
                    "[DENY_MERGE_INVALID_SSOT] SSOT deny.toml missing `[advisories]` `ignore = [...]` block."
                        .to_string(),
                );
        };

        let target_ignore_block: Vec<String> = if let Some(existing_raw) = existing_target_raw {
            let existing_lf = existing_raw.replace("\r\n", "\n");
            let existing_lines: Vec<&str> = existing_lf.lines().collect();
            if let Some((t_start, t_end)) = find_advisories_ignore_line_span(&existing_lines)? {
                existing_lines[t_start..=t_end]
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                vec!["ignore = []".to_string()]
            }
        } else {
            vec!["ignore = []".to_string()]
        };

        let mut merged: Vec<String> = Vec::with_capacity(ssot_lines.len());
        for line in &ssot_lines[..ssot_start] {
            merged.push((*line).to_string());
        }
        merged.extend(target_ignore_block);
        for line in &ssot_lines[(ssot_end + 1)..] {
            merged.push((*line).to_string());
        }
        let mut out = merged.join("\n");
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::domain::*;
    use super::error_sanitizer::*;
    use super::halt_gate_rules::*;
    use super::lint_ssot::*;
    use super::mutation_planner::*;

    fn sample_tree(ch: char) -> TreeDigest {
        let raw: String = std::iter::repeat_n(ch, 40).collect();
        TreeDigest::parse(&raw).unwrap_or_else(|_| unreachable!())
    }

    fn sample_sha(ch: char) -> CommitSha {
        let raw: String = std::iter::repeat_n(ch, 40).collect();
        CommitSha::parse(&raw).unwrap_or_else(|_| unreachable!())
    }

    #[test]
    fn test_wt62a_harness_core_pure_all_invariants() {
        // 1. Domain invariants (lifecycle rank, transitions, Display, CiVerdict, TOCTOU proof checks)
        assert_eq!(LifecycleState::Uninitialized.rank(), 0);
        assert_eq!(LifecycleState::PreparedLessonsInjected.rank(), 1);
        assert_eq!(LifecycleState::ReadyForOwnerSign.rank(), 2);
        assert_eq!(LifecycleState::OwnerSigned.rank(), 3);
        assert_eq!(LifecycleState::ClosedWithEvidence.rank(), 4);
        assert_eq!(
            LifecycleState::parse("UNINITIALIZED").ok(),
            Some(LifecycleState::Uninitialized)
        );
        assert_eq!(
            LifecycleState::parse("").ok(),
            Some(LifecycleState::Uninitialized)
        );
        assert_eq!(
            LifecycleState::parse("PREPARED_LESSONS_INJECTED").ok(),
            Some(LifecycleState::PreparedLessonsInjected)
        );
        assert_eq!(
            LifecycleState::parse("READY_FOR_OWNER_SIGN").ok(),
            Some(LifecycleState::ReadyForOwnerSign)
        );
        assert_eq!(
            LifecycleState::parse("OWNER_SIGNED").ok(),
            Some(LifecycleState::OwnerSigned)
        );
        assert_eq!(
            LifecycleState::parse("CLOSED_WITH_EVIDENCE").ok(),
            Some(LifecycleState::ClosedWithEvidence)
        );
        assert!(LifecycleState::parse("BOGUS").is_err());
        assert!(
            LifecycleState::PreparedLessonsInjected
                .can_transition_to(LifecycleState::PreparedLessonsInjected)
        );
        assert!(
            LifecycleState::PreparedLessonsInjected
                .can_transition_to(LifecycleState::ReadyForOwnerSign)
        );
        assert!(
            !LifecycleState::PreparedLessonsInjected.can_transition_to(LifecycleState::OwnerSigned)
        );
        assert!(
            !LifecycleState::ReadyForOwnerSign
                .can_transition_to(LifecycleState::PreparedLessonsInjected)
        );
        assert_eq!(LifecycleState::Uninitialized.as_str(), "UNINITIALIZED");
        assert_eq!(
            LifecycleState::PreparedLessonsInjected.as_str(),
            "PREPARED_LESSONS_INJECTED"
        );
        assert_eq!(
            LifecycleState::ReadyForOwnerSign.as_str(),
            "READY_FOR_OWNER_SIGN"
        );
        assert_eq!(LifecycleState::OwnerSigned.as_str(), "OWNER_SIGNED");
        assert_eq!(
            LifecycleState::ClosedWithEvidence.as_str(),
            "CLOSED_WITH_EVIDENCE"
        );

        assert_eq!(
            CiVerdict::parse("REMOTE_CI_PASSED"),
            CiVerdict::RemoteCiPassed
        );
        assert_eq!(CiVerdict::parse("PASS"), CiVerdict::RemoteCiPassed);
        assert_eq!(
            CiVerdict::parse("LOCAL_GATES_PASSED_AWAITING_REMOTE_CI"),
            CiVerdict::LocalGatesPassedAwaitingRemoteCi
        );
        assert_eq!(CiVerdict::parse("UNKNOWN"), CiVerdict::Fail);
        assert!(CiVerdict::RemoteCiPassed.is_seal_eligible());
        assert!(!CiVerdict::RemoteCiPassed.is_hard_failure());
        assert!(!CiVerdict::LocalGatesPassedAwaitingRemoteCi.is_seal_eligible());
        assert!(!CiVerdict::LocalGatesPassedAwaitingRemoteCi.is_hard_failure());
        assert!(!CiVerdict::Fail.is_seal_eligible());
        assert!(CiVerdict::Fail.is_hard_failure());
        assert_eq!(CiVerdict::RemoteCiPassed.as_str(), "REMOTE_CI_PASSED");
        assert_eq!(
            CiVerdict::LocalGatesPassedAwaitingRemoteCi.as_str(),
            "LOCAL_GATES_PASSED_AWAITING_REMOTE_CI"
        );
        assert_eq!(CiVerdict::Fail.as_str(), "FAIL");

        let tree_a = sample_tree('a');
        let tree_b = sample_tree('b');
        let sha_a = sample_sha('1');
        assert_eq!(tree_a.as_str(), "a".repeat(40));
        assert_eq!(sha_a.as_str(), "1".repeat(40));
        assert_eq!(format!("{tree_a}"), "a".repeat(40));
        assert_eq!(format!("{sha_a}"), "1".repeat(40));
        assert!(TreeDigest::parse("abc").is_err());
        assert!(TreeDigest::parse(&"A".repeat(40)).is_err());
        assert!(CommitSha::parse(&"g".repeat(40)).is_err());
        assert_eq!(
            canonical_owner_sign_payload("WT-62A", "feat/x", &tree_a),
            format!("OWNER_APPROVED:WT-62A:feat/x:{}", tree_a.as_str())
        );

        let mut card = WorktreeHarnessCardState {
            wt_id: "WT-62A".to_string(),
            branch_name: "feat/wt62a".to_string(),
            requires_db_test: true,
            lifecycle_state: LifecycleState::Uninitialized.as_str().to_string(),
            dbtest_verified: true,
            cicd_verified: true,
            owner_signature_hash: "f".repeat(128),
            ..Default::default()
        };
        assert!(!card.is_dbtest_valid_for(&tree_a));
        assert!(!card.is_pre_sign_valid_for(&tree_a));
        assert!(!card.is_owner_signed_for(&tree_a));
        assert!(evaluate_pre_sign(&card, &tree_a).is_err());
        card.lifecycle_state = "BAD_STATE".to_string();
        assert!(evaluate_pre_sign(&card, &tree_a).is_err());
        assert!(evaluate_owner_sign(&card, &tree_a).is_err());
        assert!(evaluate_seal(&card, &tree_a, true).is_err());

        card.lifecycle_state = LifecycleState::OwnerSigned.as_str().to_string();
        card.dbtest_proof = Some(AttestationProof {
            tree_digest: tree_a.clone(),
            head_sha: sha_a.clone(),
            verified_at: "1700000000".to_string(),
        });
        card.ci_proof = Some(AttestationProof {
            tree_digest: tree_a.clone(),
            head_sha: sha_a.clone(),
            verified_at: "1700000001".to_string(),
        });
        card.ci_verdict = Some(CiVerdict::RemoteCiPassed);
        card.pre_sign_tree_hash = Some(tree_a.clone());
        card.owner_signed_tree_hash = Some(tree_a.clone());
        assert!(card.is_dbtest_valid_for(&tree_a));
        assert!(!card.is_dbtest_valid_for(&tree_b));
        assert!(card.is_pre_sign_valid_for(&tree_a));
        assert!(!card.is_pre_sign_valid_for(&tree_b));
        assert!(card.is_owner_signed_for(&tree_a));
        assert!(!card.is_owner_signed_for(&tree_b));
        card.owner_signature_hash = "f".repeat(127);
        assert!(!card.is_owner_signed_for(&tree_a));
        card.owner_signature_hash = "g".repeat(128);
        assert!(!card.is_owner_signed_for(&tree_a));
        card.owner_signature_hash = "f".repeat(128);
        assert!(evaluate_pre_sign(&card, &tree_a).is_ok());
        assert!(evaluate_owner_sign(&card, &tree_a).is_ok());
        assert!(evaluate_seal(&card, &tree_a, true).is_ok());
        assert!(evaluate_seal(&card, &tree_a, false).is_err());
        assert!(evaluate_seal(&card, &tree_b, true).is_err());
        card.lifecycle_state = LifecycleState::ReadyForOwnerSign.as_str().to_string();
        assert!(evaluate_seal(&card, &tree_a, true).is_err());
        card.lifecycle_state = LifecycleState::OwnerSigned.as_str().to_string();
        card.refresh_derived_booleans(Some(&tree_a));
        assert!(card.dbtest_verified && card.cicd_verified);
        card.refresh_derived_booleans(Some(&tree_b));
        assert!(!card.dbtest_verified && !card.cicd_verified);
        card.refresh_derived_booleans(None);
        assert!(card.dbtest_verified && card.cicd_verified);
        card.ci_verdict = Some(CiVerdict::Fail);
        let fail_ci_errs = evaluate_seal(&card, &tree_a, true)
            .err()
            .unwrap_or_default();
        assert!(
            fail_ci_errs
                .iter()
                .any(|e| e.contains("failed CI verification"))
        );
        card.ci_verdict = Some(CiVerdict::LocalGatesPassedAwaitingRemoteCi);
        let pending_ci_errs = evaluate_seal(&card, &tree_a, true)
            .err()
            .unwrap_or_default();
        assert!(
            pending_ci_errs
                .iter()
                .any(|e| e.contains("lacks a seal-eligible CI/CD proof"))
        );
        card.ci_verdict = Some(CiVerdict::Fail);
        card.refresh_derived_booleans(None);
        assert!(card.dbtest_verified && !card.cicd_verified);

        let mut non_db_card = WorktreeHarnessCardState {
            requires_db_test: false,
            ..Default::default()
        };
        assert!(non_db_card.is_dbtest_valid_for(&tree_a));
        non_db_card.lifecycle_state = LifecycleState::ClosedWithEvidence.as_str().to_string();
        non_db_card.dbtest_verified = true;
        non_db_card.refresh_derived_booleans(Some(&tree_a));
        assert!(non_db_card.dbtest_verified);
        // Closed card WITH a stale proof is NOT historical -> refresh updates derived booleans to false
        let mut closed_with_db = non_db_card.clone();
        closed_with_db.dbtest_proof = Some(AttestationProof {
            tree_digest: tree_b.clone(),
            head_sha: sha_a.clone(),
            verified_at: "1".to_string(),
        });
        closed_with_db.refresh_derived_booleans(Some(&tree_a));
        assert!(!closed_with_db.dbtest_verified);
        let mut closed_with_ci = non_db_card.clone();
        closed_with_ci.ci_proof = Some(AttestationProof {
            tree_digest: tree_b.clone(),
            head_sha: sha_a,
            verified_at: "1".to_string(),
        });
        closed_with_ci.refresh_derived_booleans(Some(&tree_a));
        assert!(!closed_with_ci.dbtest_verified);
        let mut closed_with_owner = non_db_card;
        closed_with_owner.owner_signed_tree_hash = Some(tree_b);
        closed_with_owner.refresh_derived_booleans(Some(&tree_a));
        assert!(!closed_with_owner.dbtest_verified);

        assert!(is_placeholder_merged_sha(""));
        assert!(is_placeholder_merged_sha("SEALED_AND_READY_FOR_FF_MERGE"));
        assert!(is_placeholder_merged_sha("PENDING_MERGE"));
        assert!(!is_placeholder_merged_sha(&"2".repeat(40)));
    }

    #[test]
    fn test_wt62a_error_sanitizer_invariants() {
        assert!(try_sanitize_agent_error("anything", 0).is_err());
        assert_eq!(sanitize_agent_error("anything", 0), "");

        let pg_pw = ["s3cr3t", "_Pass!99"].concat();
        let dsn = format!("{}://u:{pg_pw}@127.0.0.1:5442/db", "postgres");
        let clean = sanitize_agent_error(&dsn, DEFAULT_AGENT_ERROR_MAX_CHARS);
        assert_eq!(
            clean,
            format!("{}://u:[REDACTED]@127.0.0.1:5442/db", "postgres")
        );
        let eos_dsn = format!("{}://u:{pg_pw}@127.0.0.1:5442", "postgres");
        assert_eq!(
            sanitize_agent_error(&eos_dsn, DEFAULT_AGENT_ERROR_MAX_CHARS),
            format!("{}://u:[REDACTED]@127.0.0.1:5442", "postgres")
        );

        let pem_head = ["-----", "BEGIN "].concat();
        let pem_tail = ["-----", "END "].concat();
        let pem_kind = ["PRIVATE ", "KEY-----"].concat();
        let mixed = format!(
            "{pem_head}CERTIFICATE-----\nPUB\n{pem_tail}CERTIFICATE----- {pem_head}{pem_kind}\nPRIV\n{pem_tail}{pem_kind} tail"
        );
        let mixed_clean = sanitize_agent_error(&mixed, DEFAULT_AGENT_ERROR_MAX_CHARS);
        assert!(mixed_clean.contains("PUB"));
        assert!(mixed_clean.contains("[REDACTED_PEM_KEY] tail"));
        assert!(!mixed_clean.contains("PRIV"));

        let unclosed_pem = format!("{pem_head}RSA {pem_kind}\nLEAK");
        assert_eq!(
            sanitize_agent_error(&unclosed_pem, DEFAULT_AGENT_ERROR_MAX_CHARS),
            "[REDACTED_PEM_KEY]"
        );

        assert_eq!(
            sanitize_agent_error(
                "<!doctype html><title>503 Err</title><body>x</body>",
                DEFAULT_AGENT_ERROR_MAX_CHARS
            ),
            "HTTP Error Response: 503 Err"
        );
        assert_eq!(
            sanitize_agent_error("<body>plain body</body>", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "HTTP Error Response: plain body"
        );
        assert_eq!(
            sanitize_agent_error("<html></html>", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "HTTP Error Response"
        );
        assert_eq!(find_ascii_ignore_case("ab", "ab"), Some(0));
        assert_eq!(find_ascii_ignore_case("ab", ""), None);

        let bearer_hdr = ["Bear", "er   myTok123 trailing"].concat();
        assert_eq!(
            sanitize_agent_error(&bearer_hdr, DEFAULT_AGENT_ERROR_MAX_CHARS),
            ["Bear", "er [REDACTED] trailing"].concat()
        );
        assert_eq!(
            sanitize_agent_error(
                &format!("_{}=keep x_{}=keep", "token", "token"),
                DEFAULT_AGENT_ERROR_MAX_CHARS
            ),
            format!("_{}=keep x_{}=keep", "token", "token")
        );
        assert_eq!(
            sanitize_agent_error(&format!("err {}", "token"), DEFAULT_AGENT_ERROR_MAX_CHARS),
            format!("err {}", "token")
        );
        assert_eq!(
            sanitize_agent_error("Basic myTok123", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "Basic [REDACTED]"
        );
        assert_eq!(
            sanitize_agent_error("Basic ", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "Basic"
        );
        assert_eq!(
            sanitize_agent_error("bot12345:abcdefgh", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "bot[REDACTED]"
        );
        assert_eq!(
            sanitize_agent_error("xbot12345:abcdefgh", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "xbot12345:abcdefgh"
        );
        assert_eq!(
            sanitize_agent_error("bot1234:abcdefgh", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "bot1234:abcdefgh"
        );
        let akia_ok = ["AK", "IA123456789012"].concat();
        let akia_short = ["AK", "IA12345678901"].concat();
        assert_eq!(
            sanitize_agent_error(&akia_ok, DEFAULT_AGENT_ERROR_MAX_CHARS),
            "[REDACTED]"
        );
        assert_eq!(
            sanitize_agent_error(&akia_short, DEFAULT_AGENT_ERROR_MAX_CHARS),
            akia_short
        );
        let sk_ok = ["sk", "-12345678"].concat();
        assert_eq!(
            sanitize_agent_error(&sk_ok, DEFAULT_AGENT_ERROR_MAX_CHARS),
            "[REDACTED]"
        );
        assert_eq!(
            sanitize_agent_error(
                &format!("{}=val123 monkey=safe", "token"),
                DEFAULT_AGENT_ERROR_MAX_CHARS
            ),
            format!("{}=[REDACTED] monkey=safe", "token")
        );
        assert_eq!(
            sanitize_agent_error(&format!("{}=", "token"), DEFAULT_AGENT_ERROR_MAX_CHARS),
            format!("{}=", "token")
        );

        let exact_cap = try_sanitize_agent_error(&"a".repeat(100), 40).unwrap_or_default();
        assert_eq!(exact_cap.chars().count(), 40);
        assert!(exact_cap.ends_with(TRUNCATED_SUFFIX));
        assert_eq!(
            try_sanitize_agent_error("abcdefghij", 8).unwrap_or_default(),
            "abcdefgh"
        );
        assert_eq!(
            try_sanitize_agent_error("exact", 5).unwrap_or_default(),
            "exact"
        );
        let cli_line = format_sanitized_cli_error_line(&eos_dsn);
        assert!(cli_line.starts_with("Error: "));
        assert!(!cli_line.contains(&pg_pw));
        assert_eq!(
            exit_code_from_cli_result(Ok(())),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            exit_code_from_cli_result(Err(eos_dsn)),
            std::process::ExitCode::FAILURE
        );
    }

    #[test]
    fn test_wt62a_mutation_planner_targeted_regex_and_merge() {
        assert_eq!(
            escape_regex_literal("crates/a+b/src/x.rs:42:"),
            r"crates/a\+b/src/x\.rs:42:"
        );
        assert_eq!(
            extract_missed_mutant_file_line_prefix(
                "crates\\pkg\\src\\foo.rs:123: replace `bar` -> `true`"
            ),
            Some("crates/pkg/src/foo.rs:123:".to_string())
        );
        assert_eq!(extract_missed_mutant_file_line_prefix(":12: bad"), None);
        assert_eq!(extract_missed_mutant_file_line_prefix("a.rs:0: bad"), None);
        assert_eq!(
            extract_missed_mutant_file_line_prefix("a.rs:abc: bad"),
            None
        );
        assert_eq!(
            extract_missed_mutant_file_line_prefix("a\n.rs:10: bad"),
            None
        );

        let details = vec![
            "crates/p/src/b.rs:20: replace `f` -> `true`".to_string(),
            "crates/p/src/a.rs:10: replace `g` -> `false`".to_string(),
            "crates/p/src/a.rs:10: replace `g` -> `true`".to_string(),
        ];
        let regex =
            build_targeted_missed_mutants_regex(&details, DEFAULT_TARGETED_MUTANT_REGEX_MAX_CHARS);
        assert_eq!(
            regex.as_deref(),
            Some(r"crates/p/src/a\.rs:10:|crates/p/src/b\.rs:20:")
        );
        let exact_len = regex.as_ref().map(String::len).unwrap_or(0);
        assert!(build_targeted_missed_mutants_regex(&details, exact_len).is_some());
        assert!(build_targeted_missed_mutants_regex(&details, exact_len - 1).is_none());
        assert!(build_targeted_missed_mutants_regex(&[], 100).is_none());
        assert!(build_targeted_missed_mutants_regex(&details, 0).is_none());
        assert!(build_targeted_missed_mutants_regex(&["malformed".to_string()], 100).is_none());

        assert_eq!(
            merge_targeted_fallback_counts(200, 2, 10, 5, true, 10, 1, 1, 2),
            Ok(TargetedMergeSummary {
                caught: 208,
                timeout: 3,
                missed: 1,
                unviable: 5,
                total_viable: 212,
            })
        );
        assert_eq!(
            merge_targeted_fallback_counts(10, 0, 3, 1, true, 0, 0, 3, 4),
            Ok(TargetedMergeSummary {
                caught: 10,
                timeout: 0,
                missed: 3,
                unviable: 4,
                total_viable: 13,
            })
        );
        assert!(merge_targeted_fallback_counts(10, 0, 3, 0, false, 3, 0, 0, 0).is_err());
        assert!(merge_targeted_fallback_counts(10, 0, 3, 0, true, 2, 0, 0, 0).is_err());
        assert!(merge_targeted_fallback_counts(10, 0, 3, 0, true, 0, 0, 4, 0).is_err());
    }

    #[test]
    fn test_wt62a_halt_gate_rules_release_and_ssot_bump() {
        let valid_manifest = r#"{
            "release_id": "NRH-1.5.16",
            "binary_name": "nautilus-rust-harness.exe",
            "binary_size_bytes": 9126912,
            "binary_fnv1a64": "b1bbe9798c006cff",
            "verification_status": "SLSA_LEVEL_3_VERIFIED"
        }"#;
        let valid_fnv = "b1bbe9798c006cff  nautilus-rust-harness.exe";
        assert!(verify_release_manifest_parity_contents(
            "NRH-1.5.16",
            valid_manifest,
            valid_fnv
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-",
            r#"{"release_id":"NRH-","binary_name":"nautilus-rust-harness.exe","binary_size_bytes":10,"binary_fnv1a64":"b1bbe9798c006cff","verification_status":"SLSA_LEVEL_3_VERIFIED"}"#,
            valid_fnv
        ));
        assert!(!verify_release_manifest_parity_contents(
            "ABC-1.5.16",
            r#"{"release_id":"ABC-1.5.16","binary_name":"nautilus-rust-harness.exe","binary_size_bytes":10,"binary_fnv1a64":"b1bbe9798c006cff","verification_status":"SLSA_LEVEL_3_VERIFIED"}"#,
            valid_fnv
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-1.5.15",
            valid_manifest,
            valid_fnv
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-1.5.16",
            r#"{"release_id":"NRH-1.5.16","binary_name":"wrong.exe","binary_size_bytes":10,"binary_fnv1a64":"b1bbe9798c006cff","verification_status":"SLSA_LEVEL_3_VERIFIED"}"#,
            valid_fnv
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-1.5.16",
            r#"{"release_id":"NRH-1.5.16","binary_name":"nautilus-rust-harness.exe","binary_size_bytes":10,"binary_fnv1a64":"b1bbe9798c006cff","verification_status":"UNVERIFIED"}"#,
            valid_fnv
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-1.5.16",
            r#"{"release_id":"NRH-1.5.16","binary_name":"nautilus-rust-harness.exe","binary_size_bytes":10,"binary_fnv1a64":"abc","verification_status":"SLSA_LEVEL_3_VERIFIED"}"#,
            "abc  nautilus-rust-harness.exe"
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-1.5.16",
            valid_manifest,
            "b1bbe9798c006cff"
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-1.5.16",
            valid_manifest,
            "b1bbe9798c006cff  nautilus-rust-harness.exe  extra"
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-1.5.16",
            valid_manifest,
            "deadbeefdeadbeef  nautilus-rust-harness.exe"
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-1.5.16",
            valid_manifest,
            "b1bbe9798c006cff  other.exe"
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-1.5.16",
            r#"{"release_id":"NRH-1.5.16","binary_name":"nautilus-rust-harness.exe","binary_size_bytes":0,"binary_fnv1a64":"b1bbe9798c006cff","verification_status":"SLSA_LEVEL_3_VERIFIED"}"#,
            valid_fnv
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-1.5.16",
            r#"{"release_id":"NRH-1.5.16","binary_name":"nautilus-rust-harness.exe","binary_size_bytes":10,"binary_fnv1a64":"B1BBE9798C006CFF","verification_status":"SLSA_LEVEL_3_VERIFIED"}"#,
            "B1BBE9798C006CFF  nautilus-rust-harness.exe"
        ));
        assert!(!verify_release_manifest_parity_contents(
            "NRH-1.5.16",
            "not-json",
            valid_fnv
        ));

        let release_files = vec![
            ".agents/harness_runtime_lock.json".to_string(),
            "bin/releases/NRH-1.5.16/nautilus-rust-harness.exe".to_string(),
            "bin/releases/NRH-1.5.16/runtime_manifest.fnv1a64".to_string(),
            "bin/releases/NRH-1.5.16/runtime_manifest.json".to_string(),
            "docs/reports/rust_binary_release_manifest.json".to_string(),
            "harness/config/rust_runtime_registry.json".to_string(),
        ];
        assert_eq!(
            extract_release_dir_from_modified_files(&release_files).as_deref(),
            Some("bin/releases/NRH-1.5.16")
        );
        assert!(is_authorized_main_release_commit_files(
            "main",
            &release_files,
            true
        ));
        assert!(is_authorized_main_release_commit_files(
            "master",
            &release_files,
            true
        ));
        assert!(!is_authorized_main_release_commit_files(
            "feat/wt62a",
            &release_files,
            true
        ));
        assert!(!is_authorized_main_release_commit_files(
            "main",
            &release_files,
            false
        ));
        assert!(!is_authorized_main_release_commit_files("main", &[], true));
        let mut with_code = release_files.clone();
        with_code.push("crates/nautilus-rust-harness/src/main.rs".to_string());
        assert!(!is_authorized_main_release_commit_files(
            "main", &with_code, true
        ));
        let mut with_other_bin = release_files.clone();
        with_other_bin.push("bin/releases/NRH-1.5.15/extra.txt".to_string());
        assert!(!is_authorized_main_release_commit_files(
            "main",
            &with_other_bin,
            true
        ));
        let mut with_two_exes = release_files.clone();
        with_two_exes.push("bin/releases/NRH-1.5.15/nautilus-rust-harness.exe".to_string());
        assert_eq!(
            extract_release_dir_from_modified_files(&with_two_exes),
            None
        );
        assert_eq!(
            extract_release_dir_from_modified_files(&[
                "bin/releases/BAD-1.0/nautilus-rust-harness.exe".to_string()
            ]),
            None
        );
        assert_eq!(
            extract_release_dir_from_modified_files(&[
                "bin/releases/NRH-/nautilus-rust-harness.exe".to_string()
            ]),
            None
        );
        assert_eq!(
            extract_release_dir_from_modified_files(&[
                "bin/releases/NRH-1..2/nautilus-rust-harness.exe".to_string()
            ]),
            None
        );
        assert_eq!(
            extract_release_dir_from_modified_files(&["bin/releases/NRH-1.5.16/".to_string()]),
            None
        );
        assert_eq!(
            extract_release_dir_from_modified_files(&[
                "bin/releases/NRH-1.5.16/..bad".to_string(),
                "bin/releases/NRH-1.5.16/nautilus-rust-harness.exe".to_string(),
            ]),
            None
        );
        let mut with_nested_in_rel = release_files.clone();
        with_nested_in_rel.push("bin/releases/NRH-1.5.16/sub/extra.json".to_string());
        assert!(!is_authorized_main_release_commit_files(
            "main",
            &with_nested_in_rel,
            true
        ));
        let mut with_empty_in_rel = release_files.clone();
        with_empty_in_rel.push("bin/releases/NRH-1.5.16/".to_string());
        assert!(!is_authorized_main_release_commit_files(
            "main",
            &with_empty_in_rel,
            true
        ));
        let mut with_traversal = release_files;
        with_traversal.push("bin/releases/NRH-1.5.16/../x".to_string());
        assert!(!is_authorized_main_release_commit_files(
            "main",
            &with_traversal,
            true
        ));
        assert!(is_release_metadata_only_path(
            "docs/architecture/living_atlas_status.json"
        ));
        assert!(is_release_metadata_only_path(
            "docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"
        ));
        assert!(is_release_metadata_only_path(
            "docs/architecture/living_architecture_tombstones.json"
        ));
        assert!(is_release_metadata_only_path(
            "docs/reports/handoff_5section_wt77b.json"
        ));
        assert!(is_release_metadata_only_path(
            "./docs/reports/handoff_5section_wt78-a.json"
        ));
        assert!(is_release_metadata_only_path(
            "docs/reports/handoff_5section_wt78a_long_descriptive_slug_2026.json"
        ));
        for bad_handoff in [
            "docs/reports/handoff_5section_.json",
            "docs/reports/handoff_5section_WT77B.json",
            "docs/reports/handoff_5section_../evil.json",
            "docs/reports/sub/handoff_5section_wt77b.json",
            "docs/reports/handoff_5section_wt77b.rs",
            "docs/reports/handoff_5section_a.b.json",
        ] {
            assert!(
                !is_release_metadata_only_path(bad_handoff),
                "fail-closed must reject `{bad_handoff}`"
            );
        }
        assert!(!is_release_metadata_only_path("Cargo.toml"));

        let bumps = vec![ApprovedSsotVersionBump {
            from: "\"0.9.150\"".to_string(),
            to: "\"0.9.152\"".to_string(),
        }];
        assert!(is_approved_ssot_version_bump_hunk(
            "assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.150\");",
            &["assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.152\");".to_string()],
            &bumps
        ));
        assert!(is_approved_ssot_version_bump_hunk(
            "assert!(ver == \"0.9.150\");",
            &["assert!(ver == \"0.9.152\");".to_string()],
            &bumps
        ));
        assert!(is_approved_ssot_version_bump_hunk(
            "assert_ne!(ver, \"0.9.150\");",
            &["assert_ne!(ver, \"0.9.152\");".to_string()],
            &bumps
        ));
        assert!(!is_approved_ssot_version_bump_hunk(
            "assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.150\");",
            &["assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.152\");".to_string()],
            &[]
        ));
        assert!(!is_approved_ssot_version_bump_hunk(
            "assert_eq!(x, \"0.9.150\");",
            &["assert_eq!(x, \"0.9.150\");".replace("", "X")],
            &[ApprovedSsotVersionBump {
                from: "".to_string(),
                to: "X".to_string(),
            }]
        ));
        assert!(!is_approved_ssot_version_bump_hunk(
            "assert_eq!(x, \"0.9.150\");",
            &["assert_eq!(x, );".to_string()],
            &[ApprovedSsotVersionBump {
                from: "\"0.9.150\"".to_string(),
                to: "".to_string(),
            }]
        ));
        assert!(!is_approved_ssot_version_bump_hunk(
            "assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.150\");",
            &["assert_ne!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.152\");".to_string()],
            &bumps
        ));
        assert!(!is_approved_ssot_version_bump_hunk(
            "assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.150\");",
            &[],
            &bumps
        ));
        assert!(!is_approved_ssot_version_bump_hunk(
            "let x = \"0.9.150\";",
            &["let x = \"0.9.152\";".to_string()],
            &bumps
        ));
        assert!(!is_approved_ssot_version_bump_hunk(
            "assert_eq!(other, 1);",
            &["assert_eq!(other, 2);".to_string()],
            &bumps
        ));
        assert!(!is_approved_ssot_version_bump_hunk(
            "assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.150\");",
            &["assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.150\");".to_string()],
            &[ApprovedSsotVersionBump {
                from: "\"0.9.150\"".to_string(),
                to: "\"0.9.150\"".to_string(),
            }]
        ));

        let diff_bump = concat!(
            "--- a/src/foo.rs\n",
            "+++ b/src/foo.rs\n",
            "@@ -20,1 +20,1 @@ fn test_nextest_pin()\n",
            "-        assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.150\");\n",
            "+        assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.152\");\n",
        );
        let base_prod = std::collections::BTreeSet::from([1usize, 2, 3]);
        assert!(
            find_disallowed_test_assertion_mutations(diff_bump, false, &base_prod, &bumps)
                .is_empty()
        );
        assert_eq!(
            find_disallowed_test_assertion_mutations(diff_bump, false, &base_prod, &[]).len(),
            1
        );
        // Inline mod tests header detection and line-cursor boundary checks
        let diff_mod_tests = concat!("@@ -1,1 +1,1 @@ mod tests\n", "-assert_eq!(a, 1);\n",);
        assert_eq!(
            find_disallowed_test_assertion_mutations(diff_mod_tests, false, &base_prod, &[]).len(),
            1
        );
        // Empty base_prod_lines with no test header -> NOT flagged as inline test
        assert_eq!(
            find_disallowed_test_assertion_mutations(
                "@@ -20,1 +20,1 @@\n-assert_eq!(a, 1);\n",
                false,
                &std::collections::BTreeSet::new(),
                &[]
            )
            .len(),
            0
        );
        // Non-empty base_prod_lines with old_start == 0 -> NOT flagged; old_start == 50 (not in prod) -> flagged
        assert_eq!(
            find_disallowed_test_assertion_mutations(
                "@@ -0,0 +1,1 @@\n-assert_eq!(a, 1);\n",
                false,
                &base_prod,
                &[]
            )
            .len(),
            0
        );
        assert_eq!(
            find_disallowed_test_assertion_mutations(
                "@@ -50,1 +50,1 @@\n-assert_eq!(a, 1);\n",
                false,
                &base_prod,
                &[]
            )
            .len(),
            1
        );
        // Hunk starts inside prod lines (line 3) then advances cursor to test line 4
        assert_eq!(
            find_disallowed_test_assertion_mutations(
                "@@ -3,2 +3,0 @@\n-let prod = 1;\n-assert_eq!(inline_test_at_4, 1);\n",
                false,
                &base_prod,
                &[]
            )
            .len(),
            1
        );
        assert_eq!(
            find_disallowed_test_assertion_mutations(
                "@@ -2,1 +2,1 @@\n-assert_eq!(prod, 1);\n",
                false,
                &base_prod,
                &[]
            )
            .len(),
            0
        );
        assert_eq!(
            find_disallowed_test_assertion_mutations(
                "@@ -2,1 +2,1 @@\n-assert_eq!(t, 1);\n",
                true,
                &base_prod,
                &[]
            )
            .len(),
            1
        );
    }

    #[test]
    fn test_wt62b_lint_ssot_baseline_verify_and_deny_merge() {
        assert_eq!(LintLevel::parse("deny").ok(), Some(LintLevel::Deny));
        assert_eq!(LintLevel::parse("warn").ok(), Some(LintLevel::Warn));
        assert!(LintLevel::parse("allow").is_err());
        assert_eq!(LintLevel::Deny.as_str(), "deny");
        assert_eq!(LintLevel::Warn.as_str(), "warn");
        assert!(LintLevel::Deny.satisfies(LintLevel::Deny));
        assert!(LintLevel::Deny.satisfies(LintLevel::Warn));
        assert!(LintLevel::Warn.satisfies(LintLevel::Warn));
        assert!(!LintLevel::Warn.satisfies(LintLevel::Deny));

        let baseline_raw = r#"
[meta]
schema_version = "1.0.0"

[toolchain]
channel = "1.88.0"
profile = "minimal"
components = ["rustfmt", "clippy"]

[rustfmt]
edition = "2024"
max_width = 100
newline_style = "Auto"

[clippy_config]
allow_unwrap_in_tests = true
allow_expect_in_tests = true
allow_panic_in_tests = true
cognitive_complexity_threshold = 25
too_many_arguments_threshold = 8
type_complexity_threshold = 300
disallowed_methods = ["std::thread::sleep"]

[supply_chain]
min_cooldown_days = 14
require_deny_toml = true
deny_wildcards = "deny"
deny_unknown_registry = "deny"
deny_unknown_git = "deny"

[profile.base_rust.rust]
nonstandard_style = "deny"
unused_qualifications = "warn"

[profile.base_rust.clippy]
float_cmp = "deny"
use_self = "warn"

[profile.financial_trading]
extends = "base_rust"
rollout_mode = "crate_by_crate"
priority_crates = ["module-b-strategy-core", "module-e-risk-recon"]

[profile.financial_trading.clippy]
indexing_slicing = "warn"
"#;
        let baseline = parse_lint_ssot_baseline(baseline_raw)
            .unwrap_or_else(|e| panic!("valid baseline failed: {e}"));
        assert_eq!(baseline.schema_version, "1.0.0");
        assert_eq!(baseline.rustfmt_max_width, 100);
        assert_eq!(baseline.clippy_cognitive_complexity, 25);
        assert_eq!(baseline.clippy_too_many_arguments, 8);
        assert_eq!(baseline.clippy_type_complexity, 300);
        assert_eq!(baseline.min_cooldown_days, 14);
        assert_eq!(baseline.financial_rollout_mode, "crate_by_crate");
        assert_eq!(baseline.financial_priority_crates.len(), 2);
        assert_eq!(baseline.financial_clippy_lints.len(), 1);

        let comment_baseline = parse_lint_ssot_baseline(
            &baseline_raw
                .replace(
                    "schema_version = \"1.0.0\"",
                    "schema_version = \"1.0#\\\"a\" # trailing comment",
                )
                .replace(
                    "allow_unwrap_in_tests = true",
                    "allow_unwrap_in_tests = false",
                ),
        )
        .unwrap_or_else(|e| panic!("escaped comment baseline failed: {e}"));
        assert_eq!(comment_baseline.schema_version, "1.0#\\\"a");
        assert!(!comment_baseline.clippy_allow_unwrap_in_tests);

        // Fail-closed baseline parser rejections
        assert!(
            parse_lint_ssot_baseline(
                &baseline_raw.replace("min_cooldown_days = 14", "min_cooldown_days = 3")
            )
            .is_err()
        );
        assert!(
            parse_lint_ssot_baseline(
                &baseline_raw.replace("extends = \"base_rust\"", "extends = \"other\"")
            )
            .is_err()
        );
        assert!(
            parse_lint_ssot_baseline(&baseline_raw.replace(
                "rollout_mode = \"crate_by_crate\"",
                "rollout_mode = \"chaos\""
            ))
            .is_err()
        );
        assert!(
            parse_lint_ssot_baseline(&format!("{baseline_raw}\n[unknown_sec]\nx = \"1\"\n"))
                .is_err()
        );
        assert!(parse_lint_ssot_baseline("[meta]\nschema_version = \"\"\n").is_err());
        assert!(parse_lint_ssot_baseline("[meta]\nschema_version = \"\n").is_err());
        assert!(parse_lint_ssot_baseline("[meta]\nschema_version = \"unclosed\n").is_err());
        assert!(parse_lint_ssot_baseline("[meta]\nschema_version = unopened\"\n").is_err());
        assert!(parse_lint_ssot_baseline("[meta]\nbad_line_without_equals\n").is_err());
        assert!(
            parse_lint_ssot_baseline(&baseline_raw.replace(
                "components = [\"rustfmt\", \"clippy\"]",
                "components = [\"rustfmt\"x"
            ))
            .is_err()
        );
        assert!(
            parse_lint_ssot_baseline(&baseline_raw.replace(
                "components = [\"rustfmt\", \"clippy\"]",
                "components = \"rustfmt\"]"
            ))
            .is_err()
        );
        assert!(is_rust_test_file_path("tests/integration.rs"));
        assert!(is_rust_test_file_path("crates/demo/tests/e2e.rs"));
        assert!(!is_rust_test_file_path("crates/demo/src/lib.rs"));
        assert!(
            parse_lint_ssot_baseline(&baseline_raw.replace(
                "allow_unwrap_in_tests = true",
                "allow_unwrap_in_tests = maybe"
            ))
            .is_err()
        );
        assert!(
            parse_lint_ssot_baseline(&baseline_raw.replace("max_width = 100", "max_width = abc"))
                .is_err()
        );
        assert!(
            parse_lint_ssot_baseline(
                &baseline_raw.replace("float_cmp = \"deny\"\nuse_self = \"warn\"", "")
            )
            .is_err()
        );
        assert!(
            parse_lint_ssot_baseline(
                &baseline_raw.replace("float_cmp = \"deny\"", "float_cmp = { level = \"deny\"")
            )
            .is_err()
        );

        let valid_inputs = RepoLintSsotInputs {
            cargo_toml: Some(
                r#"
[workspace.metadata.cooldown]
days = 14

[workspace.lints.rust]
nonstandard_style = { level = "deny", priority = -1 }
unused_qualifications = "deny"

[workspace.lints.clippy]
float_cmp = "deny"
use_self = "warn"
"#
                .to_string(),
            ),
            clippy_toml: Some(
                r#"
allow-unwrap-in-tests = true
allow-expect-in-tests = true
allow-panic-in-tests = true
cognitive-complexity-threshold = 25
too-many-arguments-threshold = 8
type-complexity-threshold = 300
disallowed-methods = [
    { path = "std::thread::sleep", reason = "no sleep" }
]
"#
                .to_string(),
            ),
            rustfmt_toml: Some(
                "edition = \"2024\"\nmax_width = 100\nnewline_style = \"Auto\"\n".to_string(),
            ),
            rust_toolchain_toml: Some(
                "[toolchain]\nchannel = \"1.88.0\"\ncomponents = [\"rustfmt\", \"clippy\"]\nprofile = \"minimal\"\n"
                    .to_string(),
            ),
            deny_toml: Some(
                "[advisories]\nyanked = \"warn\"\nignore = []\n[bans]\nwildcards = \"deny\"\n[sources]\nunknown-registry = \"deny\"\nunknown-git = \"deny\"\n"
                    .to_string(),
            ),
            tools_toml: Some(
                "[tools]\nrust_toolchain = \"1.88.0\"\n[supply_chain]\nsupply_chain_cooldown_days = 14\n"
                    .to_string(),
            ),
            cargo_config_toml: None,
        };
        let report = verify_repo_lint_ssot_contents("demo-repo", &baseline, &valid_inputs)
            .unwrap_or_else(|errs| panic!("expected pass, got {errs:?}"));
        assert_eq!(report.repo_label, "demo-repo");
        assert_eq!(report.rust_lints_verified, 2);
        assert_eq!(report.clippy_lints_verified, 2);
        assert_eq!(report.cooldown_days_verified, 14);

        // Downgraded lint, short cooldown, wrong profile, missing deny.toml, and missing files fail closed
        let mut drifted = valid_inputs;
        drifted.cargo_toml = Some(
            "[workspace.metadata.cooldown]\ndays = 3\n[workspace.lints.rust]\nnonstandard_style = \"warn\"\n[workspace.lints.clippy]\nfloat_cmp = \"warn\"\n"
                .to_string(),
        );
        drifted.clippy_toml = Some(
            "allow-unwrap-in-tests = false\ncognitive-complexity-threshold = 99\ntoo-many-arguments-threshold = 0\ndisallowed-methods = [\n# { path = \"std::thread::sleep\" }\n]\n"
                .to_string(),
        );
        drifted.rustfmt_toml =
            Some("edition = \"2021\"\nmax_width = 120\nnewline_style = \"Unix\"\n".to_string());
        drifted.rust_toolchain_toml = Some("[toolchain]\nchannel = \"1.85.0\"\nprofile = \"default\"\ncomponents = [\"rustfmt\"]\n".to_string());
        drifted.deny_toml = None;
        drifted.tools_toml = Some("[tools]\nrust_toolchain = \"1.85.0\"\n[supply_chain]\nsupply_chain_cooldown_days = 3\n".to_string());
        let errs = verify_repo_lint_ssot_contents("drifted-repo", &baseline, &drifted)
            .err()
            .unwrap_or_default();
        assert!(
            errs.len() >= 10,
            "expected >= 10 drift errors, got {errs:?}"
        );
        assert!(errs.iter().any(|e| e.contains("nonstandard_style")));
        assert!(errs.iter().any(|e| e.contains("float_cmp")));
        assert!(
            errs.iter()
                .any(|e| e.contains("Cargo.toml [workspace.metadata.cooldown] days=3"))
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("cognitive-complexity-threshold"))
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("too-many-arguments-threshold"))
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("missing disallowed method `std::thread::sleep`"))
        );
        assert!(
            !errs
                .iter()
                .any(|e| e.contains("missing component `rustfmt`"))
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("missing component `clippy`"))
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("missing mandatory `deny.toml`"))
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("supply_chain_cooldown_days=3"))
        );

        let empty_errs =
            verify_repo_lint_ssot_contents("empty-repo", &baseline, &RepoLintSsotInputs::default())
                .err()
                .unwrap_or_default();
        assert_eq!(empty_errs.len(), 6);

        // deny.toml section-preserving merge (fresh repo gets ignore = [], existing keeps its own ignore)
        let ssot_deny = "[advisories]\nyanked = \"warn\"\nignore = [\n  { id = \"RUSTSEC-2026-0620\", reason = \"hf-only\" },\n]\n\n[bans]\nwildcards = \"deny\"\n";
        let fresh = merge_deny_toml_preserving_advisories_ignore(ssot_deny, None)
            .unwrap_or_else(|e| panic!("fresh merge failed: {e}"));
        assert!(fresh.contains("ignore = []"));
        assert!(!fresh.contains("RUSTSEC-2026-0620"));
        assert!(fresh.contains("wildcards = \"deny\""));
        assert!(fresh.ends_with('\n') && !fresh.ends_with("\n\n"));

        let ssot_single = "[advisories]\nignore = []\n[bans]\nwildcards = \"deny\"";
        let merged_single = merge_deny_toml_preserving_advisories_ignore(ssot_single, None)
            .unwrap_or_else(|e| panic!("single merge failed: {e}"));
        assert_eq!(merged_single.matches("ignore =").count(), 1);
        assert!(merged_single.ends_with('\n') && !merged_single.ends_with("\n\n"));

        let existing_target = "[advisories]\nignore = [\n  { id = \"RUSTSEC-2099-0001\", reason = \"trading \\\" ] only\" },\n]\n[bans]\nwildcards = \"allow\"\n";
        let preserved =
            merge_deny_toml_preserving_advisories_ignore(ssot_deny, Some(existing_target))
                .unwrap_or_else(|e| panic!("preserved merge failed: {e}"));
        assert!(preserved.contains("RUSTSEC-2099-0001"));
        assert!(!preserved.contains("RUSTSEC-2026-0620"));
        assert!(preserved.contains("wildcards = \"deny\""));
        assert!(!preserved.contains("wildcards = \"allow\""));

        assert!(
            merge_deny_toml_preserving_advisories_ignore("[bans]\nwildcards = \"deny\"\n", None)
                .is_err()
        );
        assert!(
            merge_deny_toml_preserving_advisories_ignore("[advisories]\nignore = [\n", None)
                .is_err()
        );
        assert!(
            merge_deny_toml_preserving_advisories_ignore("[advisories\nignore = []\n", None)
                .is_err()
        );

        // SPEC YAML frontmatter approved_ssot_version_bumps parser (`SPEC_WT62B` R4)
        let yaml_spec = concat!(
            "---\n",
            "wt_id: WT-99\n",
            "approved_ssot_version_bumps:\n",
            "  - from: \"0.9.150\"\n",
            "    to: \"0.9.152\"\n",
            "  - \"1.88.0 -> 1.89.0\"\n",
            "  - \"0.9.150 -> 0.9.150\"\n",
            "target_files:\n",
            "  - harness/tools.toml\n",
            "---\n",
            "# Body\n",
            "approved_ssot_version_bumps:\n",
            "  - \"9.9.9 -> 9.9.10\"\n",
        );
        let parsed_bumps = extract_yaml_approved_ssot_bumps_from_spec_str(yaml_spec);
        assert_eq!(parsed_bumps.len(), 2);
        assert_eq!(parsed_bumps[0].from, "0.9.150");
        assert_eq!(parsed_bumps[0].to, "0.9.152");
        assert_eq!(parsed_bumps[1].from, "1.88.0");
        assert_eq!(parsed_bumps[1].to, "1.89.0");
        assert!(extract_yaml_approved_ssot_bumps_from_spec_str("# no frontmatter").is_empty());
    }

    #[test]
    fn test_wt65_single_parser_v110_and_linker_drift() {
        let v110_raw = include_str!("../../../harness/config/lint_ssot_baseline.toml");
        let v110_lf = v110_raw.replace("\r\n", "\n");
        let parsed = parse_lint_ssot_baseline(&v110_lf)
            .unwrap_or_else(|e| panic!("real v1.1.0 lint_ssot_baseline.toml failed: {e}"));
        assert_eq!(parsed.schema_version, "1.1.0");
        assert_eq!(
            parsed
                .build_linker
                .as_ref()
                .map(|b| b.windows_msvc_linker.as_str()),
            Some("rust-lld")
        );
        assert_eq!(
            parsed.mutation_policy,
            crate::mutation_policy::MutationPolicySsot::default()
        );

        // Missing [build_linker] or [mutation_policy] on v1.1.0 fails closed
        let missing_linker =
            v110_lf.replace("[build_linker]\nwindows_msvc_linker = \"rust-lld\"", "");
        assert!(parse_lint_ssot_baseline(&missing_linker).is_err());
        let bad_key_linker = v110_lf.replace(
            "windows_msvc_linker = \"rust-lld\"",
            "windows_msvc_linker = \"rust-lld\"\nunknown_k = \"x\"",
        );
        assert!(parse_lint_ssot_baseline(&bad_key_linker).is_err());
        let bad_key_pol = v110_lf.replace(
            "max_pass2_fallback_mutants = 30",
            "max_pass2_fallback_mutants = 30\nunknown_p = 1",
        );
        assert!(parse_lint_ssot_baseline(&bad_key_pol).is_err());
        let invalid_cap = v110_lf.replace(
            "max_pass2_fallback_mutants = 30",
            "max_pass2_fallback_mutants = 0",
        );
        assert!(
            parse_lint_ssot_baseline(&invalid_cap)
                .unwrap_err()
                .contains("MUTATION_POLICY_INVALID")
        );
        // Legacy v1.0.0 with explicit [mutation_policy] still parses custom cap (kills `|| -> &&`)
        let v100_custom_pol = v110_lf
            .replace("schema_version = \"1.1.0\"", "schema_version = \"1.0.0\"")
            .replace(
                "max_pass2_fallback_mutants = 30",
                "max_pass2_fallback_mutants = 12",
            );
        let parsed_v100_pol = parse_lint_ssot_baseline(&v100_custom_pol)
            .unwrap_or_else(|e| panic!("v1.0.0 with custom policy failed: {e}"));
        assert_eq!(
            parsed_v100_pol.mutation_policy.max_pass2_fallback_mutants,
            12
        );

        // verify_repo_lint_ssot_contents enforces LINT_SSOT_LINKER_DRIFT on v1.1.0
        let empty_errs =
            verify_repo_lint_ssot_contents("empty-v110", &parsed, &RepoLintSsotInputs::default())
                .err()
                .unwrap_or_default();
        assert_eq!(empty_errs.len(), 7);
        assert!(
            empty_errs
                .iter()
                .any(|e| e.contains("LINT_SSOT_LINKER_DRIFT"))
        );

        let with_linker = RepoLintSsotInputs {
            cargo_config_toml: Some(
                "[target.x86_64-pc-windows-msvc]\nlinker = \"rust-lld\"\n".to_string(),
            ),
            ..RepoLintSsotInputs::default()
        };
        let with_linker_errs = verify_repo_lint_ssot_contents("linker-ok", &parsed, &with_linker)
            .err()
            .unwrap_or_default();
        assert_eq!(with_linker_errs.len(), 6);
        assert!(
            !with_linker_errs
                .iter()
                .any(|e| e.contains("LINT_SSOT_LINKER_DRIFT"))
        );
    }

    #[test]
    fn test_wt66_schema_version_semver_and_v120_forward_compat() {
        let v110_lf =
            include_str!("../../../harness/config/lint_ssot_baseline.toml").replace("\r\n", "\n");
        let v120 = v110_lf.replace("schema_version = \"1.1.0\"", "schema_version = \"1.2.0\"");
        let parsed = parse_lint_ssot_baseline(&v120)
            .unwrap_or_else(|e| panic!("v1.2.0 baseline should parse cleanly: {e}"));
        assert_eq!(parsed.schema_version, "1.2.0");
        assert_eq!(
            parsed
                .build_linker
                .as_ref()
                .map(|b| b.windows_msvc_linker.as_str()),
            Some("rust-lld")
        );

        let v120_missing_linker =
            v120.replace("[build_linker]\nwindows_msvc_linker = \"rust-lld\"", "");
        assert!(parse_lint_ssot_baseline(&v120_missing_linker).is_err());

        let v200_missing_linker =
            v120_missing_linker.replace("schema_version = \"1.2.0\"", "schema_version = \"2.0.0\"");
        assert!(parse_lint_ssot_baseline(&v200_missing_linker).is_err());

        // Legacy 1.0.x & 0.9.0 remain backward-compatible without [build_linker]
        let v100_no_linker =
            v120_missing_linker.replace("schema_version = \"1.2.0\"", "schema_version = \"1.0.0\"");
        assert!(parse_lint_ssot_baseline(&v100_no_linker).is_ok());
        let v090_no_linker =
            v120_missing_linker.replace("schema_version = \"1.2.0\"", "schema_version = \"0.9.0\"");
        assert!(parse_lint_ssot_baseline(&v090_no_linker).is_ok());

        // Empty/whitespace schema_version fails closed
        let empty_ver = v110_lf.replace("schema_version = \"1.1.0\"", "schema_version = \"   \"");
        assert!(parse_lint_ssot_baseline(&empty_ver).is_err());

        // Direct unit coverage for requires_v110_lint_ssot_sections boundaries
        assert!(!requires_v110_lint_ssot_sections("1.0.0"));
        assert!(!requires_v110_lint_ssot_sections("1.0.9"));
        assert!(!requires_v110_lint_ssot_sections("0.9.9"));
        assert!(!requires_v110_lint_ssot_sections("1.2"));
        assert!(!requires_v110_lint_ssot_sections("1.2.3.4"));
        assert!(!requires_v110_lint_ssot_sections("1.x.0"));
        assert!(requires_v110_lint_ssot_sections("1.1.0"));
        assert!(requires_v110_lint_ssot_sections("1.2.0"));
        assert!(requires_v110_lint_ssot_sections("2.0.0"));
    }

    #[test]
    fn test_wt76b_canonical_test_assertion_macros_and_float_ssot_bump_parity() {
        assert_eq!(CANONICAL_TEST_ASSERTION_MACROS.len(), 7);
        for sample in [
            "assert!(ok);",
            "assert_eq!(a, b);",
            "assert_ne!(a, b);",
            "assert_f64_bits_eq!(a, 0.0);",
            "assert_f64_bits_ne!(a, b);",
            "assert_f64_approx_eq!(a, 1.25);",
            "approx_eq!(f64, a, 1.25, epsilon = 1e-12);",
        ] {
            assert!(
                line_contains_test_assertion_macro(sample),
                "Expected canonical macro recognition for `{sample}`"
            );
        }
        for non_macro in [
            "let x = 1.0;",
            "assert_custom_eq!(a, b);",
            "assert_f64_bits_eq(a, b);",
            "",
        ] {
            assert!(
                !line_contains_test_assertion_macro(non_macro),
                "Unexpected canonical macro recognition for `{non_macro}`"
            );
        }

        let float_bumps = vec![
            ApprovedSsotVersionBump {
                from: "assert_eq!(".to_string(),
                to: "assert_f64_bits_eq!(".to_string(),
            },
            ApprovedSsotVersionBump {
                from: "assert_eq!(".to_string(),
                to: "assert_f64_approx_eq!(".to_string(),
            },
            ApprovedSsotVersionBump {
                from: "assert_ne!(".to_string(),
                to: "assert_f64_bits_ne!(".to_string(),
            },
        ];

        assert!(is_approved_ssot_version_bump_hunk(
            "assert_eq!(val, 0.0);",
            &["assert_f64_bits_eq!(val, 0.0);".to_string()],
            &float_bumps
        ));
        assert!(is_approved_ssot_version_bump_hunk(
            "assert_eq!(val, 0.015);",
            &["assert_f64_approx_eq!(val, 0.015);".to_string()],
            &float_bumps
        ));
        assert!(is_approved_ssot_version_bump_hunk(
            "assert_ne!(lhs, rhs);",
            &["assert_f64_bits_ne!(lhs, rhs);".to_string()],
            &float_bumps
        ));
        // Unapproved float macro deletion or value weakening MUST fail closed
        assert!(!is_approved_ssot_version_bump_hunk(
            "assert_f64_bits_eq!(val, 0.0);",
            &[],
            &float_bumps
        ));
        assert!(!is_approved_ssot_version_bump_hunk(
            "assert_eq!(val, 0.0);",
            &["assert_f64_bits_eq!(val, 1.0);".to_string()],
            &float_bumps
        ));

        let base_prod = std::collections::BTreeSet::from([1usize, 2, 3]);
        let approved_diff = concat!(
            "@@ -20,3 +20,3 @@ fn test_float_parity()\n",
            "-        assert_eq!(a, 0.0);\n",
            "-        assert_eq!(b, 0.015);\n",
            "-        assert_ne!(c, d);\n",
            "+        assert_f64_bits_eq!(a, 0.0);\n",
            "+        assert_f64_approx_eq!(b, 0.015);\n",
            "+        assert_f64_bits_ne!(c, d);\n",
        );
        assert!(
            find_disallowed_test_assertion_mutations(
                approved_diff,
                false,
                &base_prod,
                &float_bumps
            )
            .is_empty()
        );
        assert_eq!(
            find_disallowed_test_assertion_mutations(approved_diff, false, &base_prod, &[]).len(),
            3
        );

        let deleted_float_macros_diff = concat!(
            "@@ -20,4 +20,0 @@ fn test_float_deletions()\n",
            "-        assert_f64_bits_eq!(a, 0.0);\n",
            "-        assert_f64_bits_ne!(a, b);\n",
            "-        assert_f64_approx_eq!(a, 1.25);\n",
            "-        approx_eq!(f64, a, 1.25, epsilon = 1e-12);\n",
        );
        assert_eq!(
            find_disallowed_test_assertion_mutations(
                deleted_float_macros_diff,
                false,
                &base_prod,
                &float_bumps
            )
            .len(),
            4
        );
    }

    #[test]
    fn test_wt81a_harness_eval_scorecard_metadata_whitelist_parity() {
        assert!(is_release_metadata_only_path(
            "docs/reports/harness_eval_scorecard.json"
        ));
        assert!(is_release_metadata_only_path(
            "docs/reports/rule_graduation_candidates.json"
        ));
        assert!(is_release_metadata_only_path(
            "./docs\\reports\\harness_eval_scorecard.json"
        ));
        assert!(!is_release_metadata_only_path(
            "docs/reports/unlisted_eval.json"
        ));
        assert!(!is_release_metadata_only_path(
            "docs/reports/audit_findings_custom.json"
        ));
    }
}
