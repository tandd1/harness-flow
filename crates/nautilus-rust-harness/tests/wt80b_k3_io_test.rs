#![allow(clippy::panic_in_result_fn)]
use EscalationSeverity::P1;
use anyhow::Result;
use nautilus_rust_harness::{config::*, escalation_gate::*, pg_store::StateStore};
use std::{env, fs};

#[test]
fn k3() -> Result<()> {
    let d = env::temp_dir();
    let f = d.join(format!("k3_{}.json", std::process::id()));
    let mut g = HarnessRuntimeConfig::for_repo_root(d.clone());
    g.state_backend = StateBackend::FileOnly;
    let (st, w) = (StateStore::new(&g), "WT-80B");
    let ef = enforce_contract_file_pg_escalations;
    let ms = mark_pg_escalations_verified_in_seal;
    fs::write(&f, r#"{"deferred_escalations":[]}"#)?;
    assert!(ef(&st, "h", w, &f, false).is_ok());
    let jb = r#"{"deferred_escalations":[{"esc_id":"ESC-001","reason":"r","approved_by_owner":true,"owner_signature_hex":"00"}]}"#;
    fs::write(&f, jb)?;
    let e = ef(&st, "h", w, &f, false).expect_err("d");
    assert!(e[0].contains("VAULT") || e[0].contains("SIG"));
    let rc = r#"{"resolves_escalations":["ESC-999"]}"#;
    fs::write(&f, rc)?;
    assert!(ef(&st, "h", w, &f, true).is_err());
    let s = "a".repeat(40);
    assert_eq!(ms(&st, w, &s, None)?, 0);
    assert!(ms(&st, w, &s, Some(&f)).is_err());
    assert!(load_bound_escalations_c3_context(&d, rc).is_err());
    assert!(insert_pg_escalation(&st, "h", w, P1, "t", "d")?.is_none());
    assert_eq!(enforce_release_pg_escalations(&st, &d, "N")?, 0);
    fs::remove_file(&f).ok();
    Ok(())
}
