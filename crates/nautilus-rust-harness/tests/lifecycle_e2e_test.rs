use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use nautilus_rust_harness::domain::{
    AttestationProof, CiVerdict, CommitSha, LifecycleState, TreeDigest, WorktreeHarnessCardState,
};
use nautilus_rust_harness::vault_crypto::compute_sha256_hex;
use pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(1);

struct EphemeralOwnerKeys {
    pub_path: PathBuf,
    priv_path: PathBuf,
    pin_sha256: String,
}

struct TempGitWorktreeFixture {
    root: PathBuf,
    main_dir: PathBuf,
    wt_dir: PathBuf,
    vault_dir: PathBuf,
    keys: EphemeralOwnerKeys,
}

impl TempGitWorktreeFixture {
    fn create(label: &str, wt_dir_name: &str, branch_name: &str) -> Result<Self> {
        let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("wt39_e2e_{label}_{}_{}", std::process::id(), seq));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        let main_dir = root.join("harness-flow");
        let vault_dir = root.join("vault");
        fs::create_dir_all(&main_dir)?;
        fs::create_dir_all(&vault_dir)?;

        // Ephemeral Ed25519 keypair + SHA-256 PIN (never touches D:\vault)
        let sk = SigningKey::from_bytes(&[39u8; 32]);
        let vk = sk.verifying_key();
        let priv_pem = sk
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| anyhow::anyhow!("Failed encoding ephemeral private PEM: {e}"))?;
        let pub_pem = vk
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| anyhow::anyhow!("Failed encoding ephemeral public PEM: {e}"))?;
        let priv_path = vault_dir.join("owner_private_key.pem");
        let pub_path = vault_dir.join("owner_public_key.pem");
        fs::write(&priv_path, priv_pem.as_bytes())?;
        fs::write(&pub_path, pub_pem.as_bytes())?;
        let pin_sha256 = compute_sha256_hex(pub_pem.as_bytes());

        // Initialize real Git repository on `main`
        run_git_ok(&main_dir, &["init", "-b", "main"])?;
        run_git_ok(&main_dir, &["config", "user.name", "WT39 E2E Harness"])?;
        run_git_ok(&main_dir, &["config", "user.email", "wt39-e2e@local.test"])?;

        // Minimal baseline docs + .gitignore so worktree stays clean after harness reports
        fs::create_dir_all(main_dir.join("docs").join("specs"))?;
        fs::create_dir_all(main_dir.join("docs").join("plans"))?;
        fs::create_dir_all(main_dir.join("docs").join("traces"))?;
        fs::create_dir_all(main_dir.join("docs").join("reports"))?;
        fs::write(
            main_dir.join(".gitignore"),
            "target/\ndocs/reports/watchdog_cognitive_report_*.json\ndocs/reports/audit_findings_*.json\ndocs/reports/settled_state_card_*.json\ndocs/reports/worktree_defect_registry.json\ndocs/reports/worktree_harness_state.json\ndocs/reports/execution_binding.json\n",
        )?;
        fs::write(
            main_dir.join("docs").join("specs").join("SPEC_WT99_E2E.md"),
            "# SPEC_WT99_E2E\n\nSee [PLAN_WT99_E2E.md](../plans/PLAN_WT99_E2E.md).\n",
        )?;
        fs::write(
            main_dir.join("docs").join("plans").join("PLAN_WT99_E2E.md"),
            "# PLAN_WT99_E2E\n\nReal worktree E2E fixture.\n",
        )?;
        fs::write(
            main_dir.join("docs").join("traces").join("TRACE_WT99.md"),
            "# TRACE_WT99\n\n## Block 1: Task Contract & Intent\n- Worktree: WT-99\n\n## Block 6: Accountability Footer\n- Signed: pending\n",
        )?;
        fs::write(main_dir.join("README.md"), "# Temp E2E Repo\n")?;

        run_git_ok(&main_dir, &["add", "."])?;
        run_git_ok(&main_dir, &["commit", "-m", "chore: baseline main commit"])?;

        // Provision real isolated git worktree under `.worktrees/<wt_dir_name>`
        let wt_rel = format!(".worktrees/{wt_dir_name}");
        run_git_ok(
            &main_dir,
            &["worktree", "add", "-b", branch_name, &wt_rel, "main"],
        )?;
        let wt_dir = main_dir.join(".worktrees").join(wt_dir_name);

        Ok(Self {
            root,
            main_dir,
            wt_dir,
            vault_dir,
            keys: EphemeralOwnerKeys {
                pub_path,
                priv_path,
                pin_sha256,
            },
        })
    }

    fn run_harness(&self, cwd: &Path, args: &[&str]) -> Result<Output> {
        let bin = env!("CARGO_BIN_EXE_nautilus-rust-harness");
        let output = Command::new(bin)
            .current_dir(cwd)
            .args(args)
            .env("HARNESS_STATE_BACKEND", "file")
            .env("HARNESS_FLOW_ROOT", &self.main_dir)
            .env("HARNESS_VAULT_ROOT", &self.vault_dir)
            .env("HARNESS_OWNER_PUBLIC_KEY_PIN", &self.keys.pin_sha256)
            .env("HARNESS_OWNER_PUBLIC_KEY_PATH", &self.keys.pub_path)
            .env("HARNESS_OWNER_PRIVATE_KEY_PATH", &self.keys.priv_path)
            .output()
            .with_context(|| format!("Failed to spawn `{bin}` with args {args:?}"))?;
        Ok(output)
    }

    fn main_state_path(&self) -> PathBuf {
        self.main_dir
            .join("docs")
            .join("reports")
            .join("worktree_harness_state.json")
    }

    fn worktree_shadow_state_path(&self) -> PathBuf {
        self.wt_dir
            .join("docs")
            .join("reports")
            .join("worktree_harness_state.json")
    }

    fn load_cards(&self) -> Result<Vec<WorktreeHarnessCardState>> {
        let raw = fs::read_to_string(self.main_state_path()).with_context(|| {
            format!("Missing state JSON at {}", self.main_state_path().display())
        })?;
        let cards: Vec<WorktreeHarnessCardState> = serde_json::from_str(&raw)?;
        Ok(cards)
    }

    fn save_cards(&self, cards: &[WorktreeHarnessCardState]) -> Result<()> {
        if let Some(parent) = self.main_state_path().parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(self.main_state_path(), serde_json::to_string_pretty(cards)?)?;
        Ok(())
    }

    fn commit_in_wt(
        &self,
        rel_path: &str,
        content: &str,
        msg: &str,
    ) -> Result<(CommitSha, TreeDigest)> {
        let full = self.wt_dir.join(rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, content)?;
        run_git_ok(&self.wt_dir, &["add", rel_path])?;
        run_git_ok(&self.wt_dir, &["commit", "-m", msg])?;
        let head = git_rev_parse(&self.wt_dir, "HEAD")?;
        let tree = git_rev_parse(&self.wt_dir, "HEAD^{tree}")?;
        Ok((
            CommitSha::parse(&head).map_err(anyhow::Error::msg)?,
            TreeDigest::parse(&tree).map_err(anyhow::Error::msg)?,
        ))
    }

    fn write_card(
        &self,
        wt_id: &str,
        wt_dir_name: &str,
        branch_name: &str,
        state: LifecycleState,
        requires_db_test: bool,
    ) -> Result<()> {
        let card = WorktreeHarnessCardState {
            wt_id: wt_id.to_string(),
            branch_name: branch_name.to_string(),
            worktree_dir_name: wt_dir_name.to_string(),
            allowed_crate_prefix: "docs/**".to_string(),
            spec_path: "docs/specs/SPEC_WT99_E2E.md".to_string(),
            plan_path: "docs/plans/PLAN_WT99_E2E.md".to_string(),
            lifecycle_state: state.as_str().to_string(),
            defects_logged: 0,
            owner_signature_hash: String::new(),
            owner_signed_tree_hash: None,
            sealed_head_sha: None,
            requires_db_test,
            dbtest_verified: false,
            dbtest_proof: None,
            cicd_verified: false,
            ci_proof: None,
            ci_verdict: None,
            merged_main_sha: String::new(),
            ..Default::default()
        };
        self.save_cards(&[card])
    }
}

impl Drop for TempGitWorktreeFixture {
    fn drop(&mut self) {
        let _remove_result = fs::remove_dir_all(&self.root);
    }
}

fn run_git_ok(dir: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .with_context(|| format!("Failed to execute git {args:?}"))?;
    if !out.status.success() {
        anyhow::bail!(
            "git {:?} failed (code {:?}): {}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git_rev_parse(dir: &Path, rev: &str) -> Result<String> {
    run_git_ok(dir, &["rev-parse", rev])
}

fn combined_output(out: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// T2: Dirty working tree and `HEAD == main` hard-block `--close-prepare` and `--owner-sign`.
#[test]
fn test_e2e_t2_dirty_tree_and_main_head_rejection() -> Result<()> {
    let fx = TempGitWorktreeFixture::create("t2", "wt99-e2e", "feat/wt99-e2e")?;
    fx.write_card(
        "WT-99",
        "wt99-e2e",
        "feat/wt99-e2e",
        LifecycleState::PreparedLessonsInjected,
        false,
    )?;

    // 1. HEAD == main (zero commits ahead) must block `--close-prepare`
    let out_head_main = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--close-prepare",
            "WT-99",
        ],
    )?;
    let log_head_main = combined_output(&out_head_main);
    assert!(
        !out_head_main.status.success(),
        "Expected --close-prepare to reject HEAD == main, got stdout/stderr:\n{log_head_main}"
    );
    assert!(
        log_head_main.contains("NO_COMMITS_AHEAD_OF_MAIN"),
        "Expected NO_COMMITS_AHEAD_OF_MAIN guard message, got:\n{log_head_main}"
    );

    // 2. Commit a change, then dirty the working tree -> blocks BOTH `--close-prepare` and `--owner-sign`
    fx.commit_in_wt("notes.txt", "clean v1\n", "feat: commit v1")?;
    fs::write(
        fx.wt_dir.join("untracked_dirty.txt"),
        "dirty working tree\n",
    )?;

    let out_dirty_prep = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--close-prepare",
            "WT-99",
        ],
    )?;
    let log_dirty_prep = combined_output(&out_dirty_prep);
    assert!(
        !out_dirty_prep.status.success(),
        "Expected --close-prepare to reject dirty tree, got:\n{log_dirty_prep}"
    );
    assert!(
        log_dirty_prep.contains("DIRTY_WORKTREE"),
        "Expected DIRTY_WORKTREE guard message on --close-prepare, got:\n{log_dirty_prep}"
    );

    fx.write_card(
        "WT-99",
        "wt99-e2e",
        "feat/wt99-e2e",
        LifecycleState::ReadyForOwnerSign,
        false,
    )?;
    let out_dirty_sign = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--owner-sign",
            "WT-99",
        ],
    )?;
    let log_dirty_sign = combined_output(&out_dirty_sign);
    assert!(
        !out_dirty_sign.status.success(),
        "Expected --owner-sign to reject dirty tree, got:\n{log_dirty_sign}"
    );
    assert!(
        log_dirty_sign.contains("DIRTY_WORKTREE"),
        "Expected DIRTY_WORKTREE guard message on --owner-sign, got:\n{log_dirty_sign}"
    );

    Ok(())
}

/// T3: `--close-prepare` and `--pipeline` Pass 1 execute the exact same canonical engine and emit the identical 7-item monitoring contract.
#[test]
fn test_e2e_t3_close_prepare_and_pipeline_pass1_parity() -> Result<()> {
    let fx = TempGitWorktreeFixture::create("t3", "wt99-e2e", "feat/wt99-e2e")?;
    fx.write_card(
        "WT-99",
        "wt99-e2e",
        "feat/wt99-e2e",
        LifecycleState::PreparedLessonsInjected,
        false,
    )?;
    // Commit a contract requiring high_risk reviewer so Pass 1 halts cleanly with full 7-item monitoring table
    fx.commit_in_wt(
        "task_contract.json",
        r#"{
  "task_id": "WT-99",
  "worktree_id": "WT-99",
  "risk_lane": "high_risk",
  "allowed_paths": ["docs/**", "task_contract.json"],
  "requires_db_test": false
}"#,
        "chore: add task_contract.json",
    )?;

    let out_close_prepare = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--close-prepare",
            "WT-99",
        ],
    )?;
    let out_pipeline = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--pipeline",
            "WT-99",
        ],
    )?;

    assert_eq!(
        out_close_prepare.status.code(),
        out_pipeline.status.code(),
        "--close-prepare and --pipeline Pass 1 must return identical exit codes"
    );
    assert!(
        !out_close_prepare.status.success(),
        "Expected Pass 1 to halt on missing high-risk reviewer attestation"
    );

    let log_cp = combined_output(&out_close_prepare);
    let log_pipe = combined_output(&out_pipeline);
    for required_header in [
        "📊 BẢNG GIÁM SÁT TOÀN DIỆN CHO USER (WT-99)",
        "1. [LỖI / DEFECTS ĐÃ GẶP]",
        "2. [KIỂM THỬ DATABASE (DBTEST)]",
        "3. [KIỂM CHỨNG CI/CD CỤC BỘ (LOCAL CI PARITY)]",
        "4. [ĐỘ CHÍN CODE DO-178C (TIER 3)]",
        "5. [CHỈ SỐ ẢO GIÁC C_h]",
        "6. [LEARNING & HANDOVER TABLE]",
        "7. [REVIEWER ATTESTATION GATE]",
    ] {
        assert!(
            log_cp.contains(required_header),
            "--close-prepare missing monitoring header `{required_header}`:\n{log_cp}"
        );
        assert!(
            log_pipe.contains(required_header),
            "--pipeline Pass 1 missing monitoring header `{required_header}`:\n{log_pipe}"
        );
    }

    Ok(())
}

/// T4: TOCTOU tamper resistance across (a) post-dbtest mutation, (b) post-reviewer stale HEAD, and (c) post-sign tree tamper.
#[test]
fn test_e2e_t4_toctou_post_dbtest_post_reviewer_and_post_sign_tamper() -> Result<()> {
    let fx = TempGitWorktreeFixture::create("t4", "wt99-e2e", "feat/wt99-e2e")?;

    // --- (a) Post-DBTest TOCTOU: tree mutates after dbtest_proof ---
    let (head_v1, tree_v1) = fx.commit_in_wt(
        "task_contract.json",
        r#"{
  "task_id": "WT-99",
  "worktree_id": "WT-99",
  "risk_lane": "high_risk",
  "allowed_paths": ["docs/**", "task_contract.json", "payload.txt"],
  "requires_db_test": true
}"#,
        "feat: commit v1 with high_risk contract",
    )?;
    let mut card = WorktreeHarnessCardState {
        wt_id: "WT-99".to_string(),
        branch_name: "feat/wt99-e2e".to_string(),
        worktree_dir_name: "wt99-e2e".to_string(),
        allowed_crate_prefix: "docs/**".to_string(),
        spec_path: "docs/specs/SPEC_WT99_E2E.md".to_string(),
        plan_path: "docs/plans/PLAN_WT99_E2E.md".to_string(),
        lifecycle_state: LifecycleState::ReadyForOwnerSign.as_str().to_string(),
        defects_logged: 0,
        owner_signature_hash: String::new(),
        owner_signed_tree_hash: None,
        sealed_head_sha: None,
        requires_db_test: true,
        dbtest_verified: true, // Legacy bare boolean is true, proof bound to tree_v1!
        dbtest_proof: Some(AttestationProof {
            tree_digest: tree_v1.clone(),
            head_sha: head_v1.clone(),
            verified_at: "2026-12-13T10:00:00Z".to_string(),
        }),
        cicd_verified: false,
        ci_proof: None,
        ci_verdict: None,
        merged_main_sha: String::new(),
        ..Default::default()
    };
    fx.save_cards(&[card.clone()])?;

    // Mutate and commit v2 so live tree_v2 != tree_v1
    let (head_v2, _tree_v2) = fx.commit_in_wt("payload.txt", "post-dbtest tamper\n", "feat: v2")?;
    let out_stale_db = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--owner-sign",
            "WT-99",
        ],
    )?;
    let log_stale_db = combined_output(&out_stale_db);
    assert!(
        !out_stale_db.status.success(),
        "Expected --owner-sign to reject stale dbtest_proof after tree mutation, got:\n{log_stale_db}"
    );
    assert!(
        log_stale_db.contains("DBTEST_TOCTOU_MISMATCH"),
        "Expected DBTEST_TOCTOU_MISMATCH, got:\n{log_stale_db}"
    );

    // --- (b) Post-Reviewer Stale HEAD TOCTOU ---
    let attestation_json = format!(
        r#"{{
  "receipt_type": "REVIEWER_ATTESTATION_RECEIPT",
  "wt_id": "WT-99",
  "reviewer_role": "C3_ARBITER",
  "maker_role": "ANTIGRAVITY_MAKER",
  "reviewer_model": "pro",
  "reviewed_head_sha": "{}",
  "verdict": "APPROVED",
  "findings_summary": "Clean review at head_v2",
  "attested_at": "2026-12-13T10:05:00Z"
}}"#,
        head_v2.as_str()
    );
    fx.commit_in_wt(
        "docs/reports/reviewer_attestation_wt99.json",
        &attestation_json,
        "docs: add reviewer attestation for head_v2",
    )?;
    // Add an unauthorized post-review code commit -> invalidates reviewed_head_sha!
    let (_head_v3, _tree_v3) = fx.commit_in_wt(
        "payload.txt",
        "post-reviewer sneaky edit\n",
        "feat: sneaky v3",
    )?;

    card.lifecycle_state = LifecycleState::PreparedLessonsInjected.as_str().to_string();
    card.requires_db_test = false;
    fx.save_cards(&[card.clone()])?;

    let out_stale_rev = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--close-prepare",
            "WT-99",
        ],
    )?;
    let log_stale_rev = combined_output(&out_stale_rev);
    assert!(
        !out_stale_rev.status.success(),
        "Expected --close-prepare to reject stale reviewer HEAD, got:\n{log_stale_rev}"
    );
    assert!(
        log_stale_rev.contains("REVIEWER_ATTESTATION_STALE_HEAD"),
        "Expected REVIEWER_ATTESTATION_STALE_HEAD, got:\n{log_stale_rev}"
    );

    // --- (c) Post-Sign Ed25519 Tamper TOCTOU ---
    card.lifecycle_state = LifecycleState::ReadyForOwnerSign.as_str().to_string();
    card.requires_db_test = false;
    fx.save_cards(&[card])?;

    let out_sign = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--owner-sign",
            "WT-99",
        ],
    )?;
    let log_sign = combined_output(&out_sign);
    assert!(
        out_sign.status.success(),
        "Expected ephemeral Ed25519 --owner-sign to succeed, got:\n{log_sign}"
    );

    // Now tamper the tree AFTER signing, and even give it a fresh CI proof for the tampered tree
    let (head_tampered, tree_tampered) = fx.commit_in_wt(
        "payload.txt",
        "post-owner-sign tampered payload\n",
        "feat: tamper after owner-sign",
    )?;
    let mut cards_after_sign = fx.load_cards()?;
    cards_after_sign[0].ci_proof = Some(AttestationProof {
        tree_digest: tree_tampered,
        head_sha: head_tampered,
        verified_at: "2026-12-13T10:15:00Z".to_string(),
    });
    cards_after_sign[0].ci_verdict = Some(CiVerdict::RemoteCiPassed);
    cards_after_sign[0].cicd_verified = true;
    fx.save_cards(&cards_after_sign)?;

    let out_seal = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--complete-seal",
            "WT-99",
        ],
    )?;
    let log_seal = combined_output(&out_seal);
    assert!(
        !out_seal.status.success(),
        "Expected --complete-seal to hard-block post-sign tree tamper, got:\n{log_seal}"
    );
    assert!(
        log_seal.contains("OWNER_SIGNATURE_TREE_MISMATCH")
            || log_seal.contains("ED25519_REVERIFY_FAILED"),
        "Expected cryptographic owner sign mismatch error on --complete-seal, got:\n{log_seal}"
    );

    Ok(())
}

/// T5: `--cicd-verify` fails closed printing exact failing findings, and standalone `--complete-seal` runs Living Doct link verification without `--verify`.
#[test]
fn test_e2e_t5_cicd_fail_closed_and_complete_seal_doct_links() -> Result<()> {
    let fx = TempGitWorktreeFixture::create("t5", "wt99-e2e", "feat/wt99-e2e")?;
    fx.write_card(
        "WT-99",
        "wt99-e2e",
        "feat/wt99-e2e",
        LifecycleState::ReadyForOwnerSign,
        false,
    )?;

    // Introduce a broken `file:///` Living Doct link inside `docs/specs/SPEC_WT99_E2E.md`
    let main_uri = fx.main_dir.to_string_lossy().replace('\\', "/");
    let broken_spec = format!(
        "# SPEC_WT99_E2E\n\nBroken ref: [MISSING_PLAN.md](file:///{main_uri}/docs/plans/MISSING_PLAN.md).\n"
    );
    let (head_broken, tree_broken) = fx.commit_in_wt(
        "docs/specs/SPEC_WT99_E2E.md",
        &broken_spec,
        "docs: introduce broken file URI link for T5",
    )?;

    // 1. `--cicd-verify WT-99` must exit non-zero (never `✅`) and surface the failing finding
    let out_cicd = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--cicd-verify",
            "WT-99",
        ],
    )?;
    let log_cicd = combined_output(&out_cicd);
    assert!(
        !out_cicd.status.success(),
        "Expected --cicd-verify to exit non-zero on broken Living Doct link, got:\n{log_cicd}"
    );
    assert!(
        log_cicd.contains("CICD_FAIL"),
        "Expected explicit CICD_FAIL marker, got:\n{log_cicd}"
    );
    assert!(
        !log_cicd.contains("✅ [CICD_REMOTE_CI_PASSED]"),
        "Failing --cicd-verify must never print green pass banner:\n{log_cicd}"
    );

    // 2. Sign the broken tree and run standalone `--complete-seal WT-99` (NO `--verify` flag!)
    let out_sign = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--owner-sign",
            "WT-99",
        ],
    )?;
    assert!(
        out_sign.status.success(),
        "Owner sign setup failed:\n{}",
        combined_output(&out_sign)
    );
    let mut cards = fx.load_cards()?;
    cards[0].ci_proof = Some(AttestationProof {
        tree_digest: tree_broken,
        head_sha: head_broken,
        verified_at: "2026-12-13T10:20:00Z".to_string(),
    });
    cards[0].ci_verdict = Some(CiVerdict::RemoteCiPassed);
    fx.save_cards(&cards)?;

    let out_seal = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--complete-seal",
            "WT-99",
        ],
    )?;
    let log_seal = combined_output(&out_seal);
    assert!(
        !out_seal.status.success(),
        "Standalone --complete-seal MUST verify Doct links and fail on broken link:\n{log_seal}"
    );
    assert!(
        log_seal.contains("LIVING_DOCT_FAILED") || log_seal.contains("BROKEN_FILE_LINK"),
        "Expected LIVING_DOCT_FAILED / BROKEN_FILE_LINK from standalone --complete-seal, got:\n{log_seal}"
    );

    Ok(())
}

/// T6: Single-authority SSOT (zero worktree shadow JSON) + authoritative `--reconcile-main` merge SHA resolution.
#[test]
fn test_e2e_t6_single_authority_zero_shadow_and_reconcile_main() -> Result<()> {
    let fx = TempGitWorktreeFixture::create("t6", "wt99-e2e", "feat/wt99-e2e")?;

    // 1. Run `--prepare-wt WT-99 --no-db-test` from inside the worktree
    let out_prep = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--prepare-wt",
            "WT-99",
            "--no-db-test",
        ],
    )?;
    assert!(
        out_prep.status.success(),
        "--prepare-wt failed:\n{}",
        combined_output(&out_prep)
    );
    assert!(
        fx.main_state_path().exists(),
        "Expected single authoritative state JSON on main_root"
    );
    assert!(
        !fx.worktree_shadow_state_path().exists(),
        "FORBIDDEN shadow state JSON created inside .worktrees/wt99-e2e!"
    );

    // 2. Commit prepared task_contract.json + worktree changes, transition to READY_FOR_OWNER_SIGN, sign with Ed25519, and seal
    if fx.wt_dir.join("task_contract.json").exists() {
        run_git_ok(&fx.wt_dir, &["add", "task_contract.json"])?;
    }
    let (sealed_head, sealed_tree) = fx.commit_in_wt(
        "docs/plans/PLAN_WT99_E2E.md",
        "# PLAN_WT99_E2E\n\nImplemented.\n",
        "feat: wt99 deliverable",
    )?;
    let mut cards = fx.load_cards()?;
    let card = cards
        .iter_mut()
        .find(|c| c.wt_id == "WT-99")
        .context("Missing WT-99 card after --prepare-wt")?;
    card.worktree_dir_name = "wt99-e2e".to_string();
    card.branch_name = "feat/wt99-e2e".to_string();
    card.lifecycle_state = LifecycleState::ReadyForOwnerSign.as_str().to_string();
    fx.save_cards(&cards)?;

    let out_sign = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--owner-sign",
            "WT-99",
        ],
    )?;
    assert!(
        out_sign.status.success(),
        "--owner-sign failed:\n{}",
        combined_output(&out_sign)
    );
    assert!(
        !fx.worktree_shadow_state_path().exists(),
        "Shadow state JSON must NEVER be written during --owner-sign!"
    );

    // Attach valid RemoteCiPassed proof for sealed_tree (temp repo has no remote GitHub Actions)
    let mut cards_signed = fx.load_cards()?;
    cards_signed[0].ci_proof = Some(AttestationProof {
        tree_digest: sealed_tree,
        head_sha: sealed_head.clone(),
        verified_at: "2026-12-13T10:30:00Z".to_string(),
    });
    cards_signed[0].ci_verdict = Some(CiVerdict::RemoteCiPassed);
    fx.save_cards(&cards_signed)?;

    let out_seal = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--complete-seal",
            "WT-99",
        ],
    )?;
    assert!(
        out_seal.status.success(),
        "--complete-seal failed:\n{}",
        combined_output(&out_seal)
    );
    assert!(
        !fx.worktree_shadow_state_path().exists(),
        "Shadow state JSON must NEVER be written during --complete-seal!"
    );

    let cards_sealed = fx.load_cards()?;
    assert_eq!(cards_sealed[0].lifecycle_state, "CLOSED_WITH_EVIDENCE");
    assert_eq!(cards_sealed[0].sealed_head_sha.as_ref(), Some(&sealed_head));
    assert_eq!(
        cards_sealed[0].merged_main_sha,
        "SEALED_AND_READY_FOR_FF_MERGE"
    );

    // 3. Merge feature branch into `main` with a real merge commit and run `--reconcile-main`
    run_git_ok(
        &fx.main_dir,
        &[
            "merge",
            "--no-ff",
            "feat/wt99-e2e",
            "-m",
            "Merge WT-99 into main",
        ],
    )?;
    let expected_merge_sha = git_rev_parse(&fx.main_dir, "HEAD")?;

    let out_reconcile = fx.run_harness(
        &fx.main_dir,
        &[
            "--repo-root",
            &fx.main_dir.to_string_lossy(),
            "--reconcile-main",
        ],
    )?;
    assert!(
        out_reconcile.status.success(),
        "--reconcile-main failed:\n{}",
        combined_output(&out_reconcile)
    );

    let cards_reconciled = fx.load_cards()?;
    assert_eq!(
        cards_reconciled[0].merged_main_sha, expected_merge_sha,
        "--reconcile-main must resolve exact real main merge commit SHA (closing WT-61 bug)"
    );

    Ok(())
}

/// T7: Structural anti-debt self-audit guard enforcing thin `main.rs`, module line ceilings, workspace lint denies, and dead-code deletion.
#[test]
fn test_t7_structural_anti_debt_line_ceilings_and_workspace_lints() -> Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .context("Failed to locate workspace root from CARGO_MANIFEST_DIR")?;
    let src_dir = manifest_dir.join("src");

    // 1. `main.rs` production lines <= 450
    let main_content = fs::read_to_string(src_dir.join("main.rs"))?;
    let main_prod_lines = count_production_lines(&main_content);
    assert!(
        main_prod_lines <= 450,
        "Structural regression: src/main.rs has {main_prod_lines} production lines (ceiling <= 450)"
    );

    // 2. Every extracted module under src/ (except frozen legacy universal_gates.rs) <= 2,500 prod lines
    //    AND zero SPEC_18 dead stub identifiers remain.
    let forbidden_dead_stubs = [
        "fn evaluate_ragas_triad",
        "struct SemanticSecurityFirewall",
        "fn compute_rrf_score",
        "fn convert_gdocs_to_markdown",
    ];
    let mut checked_modules = 0usize;
    let mut quality_audit_prod_lines: Option<usize> = None;
    for entry in fs::read_dir(&src_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let content = fs::read_to_string(&path)?;
        checked_modules += 1;

        for stub in &forbidden_dead_stubs {
            assert!(
                !content.contains(stub),
                "Deleted SPEC_18 dead stub `{stub}` reappeared in `{file_name}`"
            );
        }

        if file_name == "universal_gates.rs" {
            continue;
        }
        let prod_lines = count_production_lines(&content);
        if file_name == "quality_audit.rs" {
            quality_audit_prod_lines = Some(prod_lines);
        }
        assert!(
            prod_lines <= 2500,
            "Structural regression: src/{file_name} has {prod_lines} production lines (ceiling <= 2500)"
        );
    }
    let qa_prod_lines =
        quality_audit_prod_lines.context("Expected src/quality_audit.rs to be scanned in T7")?;
    assert!(
        qa_prod_lines > 1500 && qa_prod_lines <= 2500,
        "Expected quality_audit.rs production line count in (1500, 2500], got {qa_prod_lines}"
    );
    assert!(
        checked_modules >= 12,
        "Expected >= 12 decomposed Rust modules under src/, found {checked_modules}"
    );

    // 3. Workspace `Cargo.toml` enforces compiler-level error discipline lints
    let root_toml = fs::read_to_string(workspace_root.join("Cargo.toml"))?;
    for required_lint in [
        "let_underscore_must_use = \"deny\"",
        "unwrap_used = \"deny\"",
        "expect_used = \"deny\"",
        "panic = \"deny\"",
    ] {
        assert!(
            root_toml.contains(required_lint),
            "Workspace Cargo.toml missing required lint deny `{required_lint}`"
        );
    }

    Ok(())
}

fn count_production_lines(src: &str) -> usize {
    let lines: Vec<&str> = src.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if line.trim() == "#[cfg(test)]" {
            let next_sig = lines[idx + 1..]
                .iter()
                .map(|l| l.trim())
                .find(|l| !l.is_empty() && !l.starts_with("//"));
            if let Some(next_line) = next_sig
                && (next_line.starts_with("mod tests") || next_line.starts_with("pub mod tests"))
            {
                return idx;
            }
        }
    }
    lines.len()
}

/// R2 Regression: `--complete-seal` on an unsigned worktree MUST fail closed immediately BEFORE invoking CI.
#[test]
fn test_e2e_complete_seal_unsigned_fails_closed_before_ci() -> Result<()> {
    let fx = TempGitWorktreeFixture::create("r2_unsigned", "wt99-e2e", "feat/wt99-e2e")?;
    fx.commit_in_wt("feature.txt", "unsigned work\n", "feat: unsigned commit")?;
    fx.write_card(
        "WT-99",
        "wt99-e2e",
        "feat/wt99-e2e",
        LifecycleState::ReadyForOwnerSign,
        false,
    )?;

    let out_seal = fx.run_harness(
        &fx.wt_dir,
        &[
            "--repo-root",
            &fx.wt_dir.to_string_lossy(),
            "--complete-seal",
            "WT-99",
        ],
    )?;
    let log_seal = combined_output(&out_seal);
    assert!(
        !out_seal.status.success(),
        "Unsigned --complete-seal MUST fail closed (non-zero exit), got:\n{log_seal}"
    );
    assert!(
        log_seal.contains("OWNER_SIGNATURE_TREE_MISMATCH")
            || log_seal.contains("ED25519_REVERIFY_FAILED"),
        "Expected owner signature error on unsigned --complete-seal, got:\n{log_seal}"
    );
    assert!(
        !fx.wt_dir
            .join("docs")
            .join("reports")
            .join("ci_attestation_receipt_wt99.json")
            .exists(),
        "run_post_sign_ci must NOT be invoked when Owner signature is missing!"
    );
    Ok(())
}
