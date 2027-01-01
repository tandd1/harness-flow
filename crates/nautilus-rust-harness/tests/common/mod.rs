#![allow(dead_code)]
pub mod card;
use anyhow::Result;
use card::{Card, SigningKey, VerifyingKey};
use std::{env, fs, path::*, process::Command};

pub fn g(d: &Path, a: &[&str]) -> Result<String> {
    let mut c = Command::new("git");
    c.env(
        "GIT_CONFIG_PARAMETERS",
        "'user.name=a' 'user.email=a' 'commit.gpgsign=false'",
    );
    let o = c.args(a).current_dir(d).output()?;
    anyhow::ensure!(o.status.success(), "{a:?}");
    Ok(String::from_utf8_lossy(&o.stdout).trim().into())
}

fn cm(r: &Path, f: &str, m: &str) -> Result<String> {
    fs::write(r.join(f), "x\n")?;
    g(r, &["add", "."])?;
    g(r, &["commit", "-m", m])?;
    g(r, &["rev-parse", "HEAD"])
}

pub fn setup_diamond() -> Result<(PathBuf, String, Vec<Card>, VerifyingKey)> {
    let r = env::temp_dir().join(format!("hf{}", std::process::id()));
    fs::remove_dir_all(&r).ok();
    fs::create_dir_all(r.join("docs/reports"))?;
    g(&r, &["init", "-b", "main"])?;
    let base = cm(&r, "a", "b")?;
    let sk = SigningKey::from_bytes(&[7; 32]);
    let mut cs = vec![];
    for l in 0..7 {
        let b = format!("f/{l}");
        g(&r, &["checkout", "-b", &b, &base])?;
        let s = cm(&r, &format!("f{l}"), &b)?;
        cs.push(card::mk_card(&r, &sk, &format!("WT-9{l}"), &b, &s)?);
        g(&r, &["checkout", "main"])?;
        let m = if l == 0 { "--ff-only" } else { "--no-ff" };
        g(&r, &["merge", m, &b, "-m", "m"])?;
    }
    Ok((r, base, cs, sk.verifying_key()))
}
