//! @module: HARNESS_CORE_PURE
//! @pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure zero-I/O functional core crate hosting domain state machines, secret/error sanitizer, targeted Pass-2 mutation planner, and fail-closed halt-gate release/SSOT rules
//! @q2_coupling: Upstream(nautilus-rust-harness: domain.rs, error_sanitizer.rs, mutation_freeze_gate.rs, quality_audit.rs, learning_release.rs) -> Downstream(std, serde, serde_json; zero filesystem/process/network I/O)
//! @q3_bounds: Zero I/O, zero syn/crypto deps; TreeDigest/CommitSha 40 lower-hex; max_chars >= 1; targeted regex <= max_regex_len; release commit exemption restricted strictly to main/master with verified SLSA_LEVEL_3_VERIFIED FNV-1a64 parity
//! @q4_test: crates/harness-core-pure/src/lib.rs::test_wt62a_harness_core_pure_all_invariants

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
        matches!(
            p.as_str(),
            "docs/reports/rust_binary_release_manifest.json"
                | "docs/reports/worktree_harness_state.json"
                | "docs/reports/harness_learning_scorecard.json"
                | "docs/reports/learning_loop_scorecard.json"
                | "docs/reports/defect_and_bug_registry.json"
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

    /// Returns `true` ONLY when a deleted test assertion line (`-`) is replaced in the same diff hunk by a `+` line
    /// that is structurally identical except for an explicit `from -> to` bump in `approved_bumps` (`L5_FAIL_CLOSED`).
    pub fn is_approved_ssot_version_bump_hunk(
        deleted_line: &str,
        added_lines: &[String],
        approved_bumps: &[ApprovedSsotVersionBump],
    ) -> bool {
        let del = deleted_line.trim();
        let has_assert =
            del.contains("assert_eq!(") || del.contains("assert_ne!(") || del.contains("assert!(");
        if !has_assert {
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
                    if content.contains("assert!(")
                        || content.contains("assert_eq!(")
                        || content.contains("assert_ne!(")
                    {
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
}

#[cfg(test)]
mod tests {
    use super::domain::*;
    use super::error_sanitizer::*;
    use super::halt_gate_rules::*;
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
        let mut with_traversal = release_files.clone();
        with_traversal.push("bin/releases/NRH-1.5.16/../x".to_string());
        assert!(!is_authorized_main_release_commit_files(
            "main",
            &with_traversal,
            true
        ));
        assert!(is_release_metadata_only_path(
            "docs/architecture/living_atlas_status.json"
        ));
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
}
