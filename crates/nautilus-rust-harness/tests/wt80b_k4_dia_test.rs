#![allow(clippy::panic_in_result_fn)]
mod common;
use anyhow::Result;
use common::{g, setup_diamond};
use nautilus_rust_harness::escalation_gate::*;
use nautilus_rust_harness::pg_store::has_doc_testable_lib_target as hdt;
use std::fs;

#[test]
fn test_wt80b_k4_diamond_and_doctest_killers() -> Result<()> {
    let (r, base, mut cs, vk) = setup_diamond()?;
    let d4 = g(&r, &["rev-parse", "HEAD~1"])?;
    let v = verify_diamond_merge_provenance;
    assert!(is_rev_ancestor_strict(&r, &base, "HEAD")?);
    assert!(!is_rev_ancestor_strict(&r, "HEAD", &base)?);
    assert!(v(&r, &cs, &vk).is_err());
    g(&r, &["reset", "--hard", &d4])?;
    assert!(v(&r, &cs, &vk)?.is_some());
    fs::write(r.join("docs/reports/worktree_harness_state.json"), "{}\n")?;
    g(&r, &["add", "."])?;
    g(&r, &["commit", "-m", "m"])?;
    assert!(v(&r, &cs, &vk)?.is_some());
    fs::write(r.join("x.txt"), "x\n")?;
    g(&r, &["add", "x.txt"])?;
    g(&r, &["commit", "-m", "x"])?;
    assert!(v(&r, &cs, &vk)?.is_none());
    g(&r, &["reset", "--hard", &d4])?;
    cs[1].owner_signature_hash = "00".repeat(64);
    assert!(v(&r, &cs, &vk).is_err());
    assert!(hdt(
        r#"{"reason":"compiler-artifact","target":{"kind":["lib"]}}"#
    ));
    assert!(!hdt(
        r#"{"reason":"compiler-artifact","target":{"kind":["bin"]}}"#
    ));
    fs::remove_dir_all(&r).ok();
    Ok(())
}
