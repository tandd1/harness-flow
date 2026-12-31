//! @module: NAUTILUS_RUST_HARNESS
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Crash-window and PostgreSQL-reconciled `--promote-policy` recovery integration proof suite (`REQ-WT78B-02`)
//! @q2_coupling: Upstream(cargo test / cargo-mutants) -> Downstream(nautilus_rust_harness::ast_policy_gate)
//! @q3_bounds: Verifies roll-forward on PG-committed crash window, roll-back on PG-uncommitted crash, fail-closed on unreachable PG, partial state, corrupt journal, invalid rule path, or missing committed rule
//! @q4_test: crates/nautilus-rust-harness/tests/wt78b_policy_reconcile_test.rs::test_wt78b_pg_reconcile_crash_window_and_post_commit_recovery

#![allow(clippy::panic_in_result_fn)]

use anyhow::Result;
use nautilus_rust_harness::ast_policy_gate::{
    AST_RULES_REL_DIR, build_check_graduated_lessons_sql, check_promoted_lessons_graduated_in_pg,
    parse_pg_graduation_status, pending_tx_journal_path, publish_promoted_rule_with_evictor,
    recover_uncommitted_rule_with_reconciler, repo_root_from_ast_rule_path,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn mk_tmp(tag: &str) -> Result<PathBuf> {
    let ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let d = std::env::temp_dir().join(format!("nrh_wt78b_rec_{tag}_{}_{ns}", std::process::id()));
    fs::create_dir_all(&d)?;
    Ok(d)
}

#[test]
fn test_wt78b_pg_reconcile_crash_window_and_post_commit_recovery() -> Result<()> {
    let dir = mk_tmp("pg_tx")?;
    let rd = dir.join(AST_RULES_REL_DIR);
    fs::create_dir_all(&rd)?;
    let yv = "id: d\n";
    let jpg = br#"{"rule_id":"r_pg","linked_lesson_ids":["L-1","L-2"]}"#;
    let ok_t = |_: &str, _: &[String]| Ok(true);
    let ok_f = |_: &str, _: &[String]| Ok(false);
    let pg_err = |_: &str, _: &[String]| anyhow::bail!("pg down");
    let lids = vec!["L-1".to_string()];

    assert_eq!(
        repo_root_from_ast_rule_path(&rd.join("x.yml"))?,
        dir.as_path()
    );
    for bad in [
        Path::new("x.yml"),
        Path::new("wrong/ast_rules/x.yml"),
        Path::new(".agents/wrong/x.yml"),
        Path::new(".agents/ast_rules/x.yml"),
    ] {
        let e = repo_root_from_ast_rule_path(bad).unwrap_err().to_string();
        assert!(e.contains("PROMOTE_POLICY_INVALID_RULE_PATH"));
    }

    let csql = build_check_graduated_lessons_sql(&["L'1".into(), "L2".into()], "r'1")?;
    assert!(csql.contains("SELECT COUNT(*)"));
    assert!(csql.contains("IN ('L''1', 'L2')"));
    assert!(csql.contains("validity_state = 'SUPERSEDED'"));
    assert!(csql.contains("GRADUATED_TO_GATE:r''1"));
    assert!(build_check_graduated_lessons_sql(&[], "r1").is_err());
    assert!(parse_pg_graduation_status("2\n", 2, "r1")?);
    assert!(!parse_pg_graduation_status("0", 2, "r1")?);
    assert!(
        parse_pg_graduation_status("1", 2, "r1")
            .unwrap_err()
            .to_string()
            .contains("PROMOTE_POLICY_RECONCILE_PARTIAL_STATE")
    );
    assert!(
        parse_pg_graduation_status("3", 2, "r1")
            .unwrap_err()
            .to_string()
            .contains("PROMOTE_POLICY_RECONCILE_PARTIAL_STATE")
    );
    assert!(
        parse_pg_graduation_status("bad", 2, "r1")
            .unwrap_err()
            .to_string()
            .contains("PROMOTE_POLICY_RECONCILE_PARSE_FAILED")
    );
    assert!(
        parse_pg_graduation_status("0", 0, "r1")
            .unwrap_err()
            .to_string()
            .contains("PROMOTE_POLICY_RECONCILE_INVALID")
    );

    assert!(!check_promoted_lessons_graduated_in_pg(
        &dir,
        "r1",
        &[" ".into()]
    )?);
    let fdir = mk_tmp("file_only")?;
    fs::create_dir_all(fdir.join(".agents"))?;
    fs::write(
        fdir.join(".agents/harness_runtime_config.json"),
        r#"{"state_backend":"file_only"}"#,
    )?;
    assert!(
        check_promoted_lessons_graduated_in_pg(&fdir, "r1", &lids)
            .unwrap_err()
            .to_string()
            .contains("PROMOTE_POLICY_RECONCILE_PG_REQUIRED")
    );
    let _rm_f = fs::remove_dir_all(&fdir);

    let (cw, cwm, cwu, cwb, pce, pcd, pcr, clf) = (
        rd.join("cw.yml"),
        rd.join("cwm.yml"),
        rd.join("cwu.yml"),
        rd.join("cwb.yml"),
        rd.join("pce.yml"),
        rd.join("pcd.yml"),
        rd.join("pcr.yml"),
        rd.join("clf.yml"),
    );

    // 1. Crash window after PG COMMIT -> roll forward & reject duplicate retry
    let cwj = pending_tx_journal_path(&cw)?;
    fs::write(&cw, yv)?;
    fs::write(&cwj, jpg)?;
    assert!(!recover_uncommitted_rule_with_reconciler(
        &cw,
        |rid, ls| {
            assert_eq!(rid, "r_pg");
            assert_eq!(ls, &["L-1", "L-2"]);
            Ok(true)
        }
    )?);
    assert!(cw.is_file());
    assert!(!cwj.exists());
    fs::write(&cwj, jpg)?;
    let mut ran = false;
    let e_dup = publish_promoted_rule_with_evictor(
        &cw,
        yv,
        "r_pg",
        &lids,
        || {
            ran = true;
            Ok(0)
        },
        ok_t,
    )
    .unwrap_err()
    .to_string();
    assert!(e_dup.contains("PROMOTE_POLICY_DUPLICATE_RULE"));
    assert!(!ran);
    assert!(cw.is_file());
    assert!(!cwj.exists());

    // 2. PG committed but rule missing -> fail closed
    let cwmj = pending_tx_journal_path(&cwm)?;
    fs::write(&cwmj, jpg)?;
    assert!(
        recover_uncommitted_rule_with_reconciler(&cwm, ok_t)
            .unwrap_err()
            .to_string()
            .contains("PROMOTE_POLICY_COMMITTED_RULE_MISSING")
    );
    assert!(cwmj.is_file());

    // 3-4. PG unreachable -> preserve; PG uncommitted -> rollback
    let cwuj = pending_tx_journal_path(&cwu)?;
    fs::write(&cwu, yv)?;
    fs::write(&cwuj, jpg)?;
    assert!(recover_uncommitted_rule_with_reconciler(&cwu, pg_err).is_err());
    assert!(cwu.is_file());
    assert!(cwuj.is_file());
    assert!(recover_uncommitted_rule_with_reconciler(&cwu, ok_f)?);
    assert!(!cwu.exists());
    assert!(!cwuj.exists());

    // 5. Corrupt JSON journal -> fail closed
    let cwbj = pending_tx_journal_path(&cwb)?;
    fs::write(&cwb, yv)?;
    fs::write(&cwbj, b"{corrupt")?;
    assert!(
        recover_uncommitted_rule_with_reconciler(&cwb, ok_f)
            .unwrap_err()
            .to_string()
            .contains("PROMOTE_POLICY_JOURNAL_CORRUPT")
    );
    assert!(cwb.is_file());
    assert!(cwbj.is_file());

    // 6-8. Post-commit net drop / deferred / rollback
    let pcej = pending_tx_journal_path(&pce)?;
    assert!(
        publish_promoted_rule_with_evictor(&pce, yv, "r_pg", &lids, || anyhow::bail!("net"), ok_t)
            .unwrap_err()
            .to_string()
            .contains("PROMOTE_POLICY_POST_COMMIT_CLIENT_ERROR")
    );
    assert!(pce.is_file());
    assert!(!pcej.exists());
    let pcdj = pending_tx_journal_path(&pcd)?;
    assert!(
        publish_promoted_rule_with_evictor(
            &pcd,
            yv,
            "r_pg",
            &lids,
            || anyhow::bail!("net"),
            pg_err
        )
        .unwrap_err()
        .to_string()
        .contains("PROMOTE_POLICY_RECONCILE_DEFERRED")
    );
    assert!(pcd.is_file());
    assert!(pcdj.is_file());
    let pcrj = pending_tx_journal_path(&pcr)?;
    assert!(
        publish_promoted_rule_with_evictor(
            &pcr,
            yv,
            "r_pg",
            &lids,
            || anyhow::bail!("pg abort"),
            ok_f
        )
        .unwrap_err()
        .to_string()
        .contains("pg abort")
    );
    assert!(!pcr.exists());
    assert!(!pcrj.exists());

    // 9. Journal cleanup failure after Ok(ev) -> error & rule preserved
    let clfj = pending_tx_journal_path(&clf)?;
    let clf_ev = || {
        fs::remove_file(&clfj)?;
        fs::create_dir_all(&clfj)?;
        fs::write(clfj.join("k"), "1")?;
        Ok(1)
    };
    assert!(
        publish_promoted_rule_with_evictor(&clf, yv, "r_pg", &lids, clf_ev, ok_t)
            .unwrap_err()
            .to_string()
            .contains("PROMOTE_POLICY_COMMIT_JOURNAL_CLEANUP_FAILED")
    );
    assert!(clf.is_file());

    // 10. Empty linked_lesson_ids (e.g. --rule-file): published file rolls forward without PG; missing file cleans journal; empty rule_id fails closed
    let (nl, nlm, bad_rid) = (rd.join("nl.yml"), rd.join("nlm.yml"), rd.join("brid.yml"));
    let (nlj, nlmj, bridj) = (
        pending_tx_journal_path(&nl)?,
        pending_tx_journal_path(&nlm)?,
        pending_tx_journal_path(&bad_rid)?,
    );
    fs::write(&nl, yv)?;
    fs::write(&nlj, br#"{"rule_id":"r_nl","linked_lesson_ids":["  "]}"#)?;
    assert!(!recover_uncommitted_rule_with_reconciler(&nl, pg_err)?);
    assert!(nl.is_file());
    assert!(!nlj.exists());
    fs::write(&nlmj, br#"{"rule_id":"r_nl","linked_lesson_ids":[]}"#)?;
    assert!(recover_uncommitted_rule_with_reconciler(&nlm, pg_err)?);
    assert!(!nlm.exists());
    assert!(!nlmj.exists());
    fs::write(&bad_rid, yv)?;
    fs::write(&bridj, br#"{"rule_id":"  ","linked_lesson_ids":[]}"#)?;
    assert!(
        recover_uncommitted_rule_with_reconciler(&bad_rid, ok_f)
            .unwrap_err()
            .to_string()
            .contains("PROMOTE_POLICY_JOURNAL_CORRUPT")
    );
    assert!(
        publish_promoted_rule_with_evictor(&nlm, yv, "  ", &[], || Ok(0), ok_f)
            .unwrap_err()
            .to_string()
            .contains("PROMOTE_POLICY_INVALID_RULE_ID")
    );

    let _cleanup = fs::remove_dir_all(&dir);
    Ok(())
}
