//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure-std `harness/tools.toml` SSOT parser, `Cargo.lock` full-`[[package]]` release-age cooldown verifier, PID/TTL atomic cache lock, and GitHub Actions 40-hex SHA + cooldown gate (`SPEC_WT61B` R1/R2/R3)
//! @q2_coupling: Upstream(lifecycle.rs fast-CLI `--verify-supply-chain`, learning_release.rs `--verify-staged`, tests/skill_ssot_hygiene_test.rs) -> Downstream(learning_loop_engine::write_file_atomic, universal_gates::resolve_git_branch_base)
//! @q3_bounds: Zero new Cargo deps; fail-closed on shallow clones, unresolvable base refs, missing `published_at` without active waiver, unpinned/non-40-hex GHA refs, and live lock contention; <= 900 prod lines
//! @q4_test: crates/nautilus-rust-harness/src/supply_chain_gate.rs::test_wt61b_supply_chain_cooldown_gha_pins_and_pid_lock_invariants

use crate::config::{RepoContext, get_arg_value, resolve_control_plane_policy_file};
use crate::learning_loop_engine::write_file_atomic;
use crate::universal_gates::resolve_git_branch_base;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Relative path to the central toolchain & supply-chain catalog (`SPEC_WT61B` R1).
pub const TOOLS_CATALOG_REL_PATH: &str = "harness/tools.toml";
/// Optional relative path to signed/audited supply-chain waivers (`SPEC_WT61B` R2).
pub const SUPPLY_CHAIN_WAIVERS_REL_PATH: &str = "configs/gates/supply_chain_waivers.json";
const SECS_PER_DAY: u64 = 86_400;
const DEFAULT_LOCK_TTL_SECS: u64 = 120;

/// Parsed representation of `harness/tools.toml` (`SPEC_WT61B` R1/R3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsCatalog {
    /// Pinned Rust toolchain version (e.g. `1.88.0`).
    pub rust_toolchain: String,
    /// Pinned `cargo-nextest` version (e.g. `0.9.152`).
    pub cargo_nextest: String,
    /// Pinned `cargo-deny` version (e.g. `0.22.3`).
    pub cargo_deny: String,
    /// Pinned `cargo-mutants` version (e.g. `27.1.0`).
    pub cargo_mutants: String,
    /// Minimum crates.io release age in days before adoption (`>= 1`).
    pub supply_chain_cooldown_days: u64,
    /// Minimum GitHub Actions commit age in days before adoption (`>= 1`).
    pub gha_cooldown_days: u64,
    /// Verified `"owner/repo@<40-hex>" -> "<RFC-3339 UTC timestamp>"` pins.
    pub gha_pins: BTreeMap<String, String>,
}

/// Single `[[package]]` entry parsed from `Cargo.lock` (`SPEC_WT61B` R2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CargoLockPackage {
    /// Crate package name.
    pub name: String,
    /// Crate version string.
    pub version: String,
    /// Optional package source registry URL (absent for workspace members).
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SupplyChainMetadataCache {
    schema_version: String,
    crates: BTreeMap<String, String>,
}

/// Single time-bounded waiver entry for a newly released crates.io package (`SPEC_WT61B` R2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SupplyChainWaiverEntry {
    /// Crate name covered by the waiver.
    pub crate_name: String,
    /// Exact crate version covered by the waiver.
    pub version: String,
    /// RFC-3339 UTC expiry timestamp (must be strictly greater than `now_utc`).
    pub expires_at_utc: String,
    /// Owner/security ticket reference authorizing the waiver.
    pub owner_ticket: String,
    /// Concise security rationale.
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SupplyChainWaiverFile {
    schema_version: String,
    waivers: Vec<SupplyChainWaiverEntry>,
}

/// Deterministic verdict report produced by [`verify_supply_chain_in_repo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupplyChainReport {
    /// Resolved Git base reference compared against `HEAD`.
    pub base_ref: String,
    /// Active crates.io cooldown threshold in days.
    pub cooldown_days: u64,
    /// Active GitHub Actions cooldown threshold in days.
    pub gha_cooldown_days: u64,
    /// Number of newly added/upgraded crates.io packages checked.
    pub new_crates_checked: usize,
    /// Number of external GitHub Actions `uses:` references checked.
    pub gha_refs_checked: usize,
    /// Crates admitted via an active, non-expired waiver.
    pub waived_crates: Vec<String>,
    /// Blocking fail-closed violations (empty on pass).
    pub violations: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockState {
    Reclaimable,
    LiveContention { owner_pid: u32 },
}

pub(crate) struct PidTtlLockGuard {
    lock_path: PathBuf,
}

impl Drop for PidTtlLockGuard {
    fn drop(&mut self) {
        if self.lock_path.exists()
            && let Err(err) = fs::remove_file(&self.lock_path)
        {
            eprintln!(
                "⚠️ Failed cleaning lock `{}`: {err}",
                self.lock_path.display()
            );
        }
    }
}

pub(crate) fn current_utc_epoch_secs() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("[SYSTEM_CLOCK_ERROR] SystemTime precedes UNIX_EPOCH")?
        .as_secs())
}

pub(crate) fn evaluate_lock_state<F>(
    existing_content: &str,
    now_epoch_secs: u64,
    ttl_secs: u64,
    pid_alive: F,
) -> LockState
where
    F: Fn(u32) -> bool,
{
    let Some((pid_raw, ts_raw)) = existing_content.trim().split_once(':') else {
        return LockState::Reclaimable;
    };
    let (Ok(pid), Ok(ts)) = (pid_raw.trim().parse::<u32>(), ts_raw.trim().parse::<u64>()) else {
        return LockState::Reclaimable;
    };
    if pid == 0 || now_epoch_secs >= ts.saturating_add(ttl_secs) {
        return LockState::Reclaimable;
    }
    if pid_alive(pid) {
        LockState::LiveContention { owner_pid: pid }
    } else {
        LockState::Reclaimable
    }
}

pub(crate) fn is_os_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        let Ok(out) = Command::new("tasklist")
            .args(["/FI", &filter, "/NH", "/FO", "CSV"])
            .output()
        else {
            return false;
        };
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains(&format!(",\"{pid}\","))
    }
    #[cfg(not(windows))]
    {
        // Reject PIDs > i32::MAX so POSIX `kill -0 <pid>` cannot wrap to negative `pid_t` (e.g. `-1` signals all user processes).
        let Ok(posix_pid) = i32::try_from(pid) else {
            return false;
        };
        Command::new("kill")
            .args(["-0", &posix_pid.to_string()])
            .status()
            .is_ok_and(|s| s.success())
    }
}

pub(crate) fn acquire_pid_ttl_lock(
    lock_path: &Path,
    ttl_secs: u64,
    busy_tag: &str,
) -> Result<PidTtlLockGuard> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed creating lock dir `{}`", parent.display()))?;
    }
    let now = current_utc_epoch_secs()?;
    if lock_path.exists() {
        let existing = match fs::read_to_string(lock_path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!(
                    "⚠️ Unreadable lock `{}` (stale): {err}",
                    lock_path.display()
                );
                String::new()
            }
        };
        match evaluate_lock_state(&existing, now, ttl_secs, is_os_pid_alive) {
            LockState::LiveContention { owner_pid } => {
                anyhow::bail!(
                    "[{busy_tag}] Exclusive lock `{}` is held by live PID {owner_pid}.",
                    lock_path.display()
                );
            }
            LockState::Reclaimable => {
                if let Err(err) = fs::remove_file(lock_path) {
                    eprintln!(
                        "⚠️ Failed removing stale lock `{}`: {err}",
                        lock_path.display()
                    );
                }
            }
        }
    }
    let payload = format!("{}:{now}\n", std::process::id());
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_path)
    {
        Ok(mut f) => {
            use std::io::Write;
            f.write_all(payload.as_bytes())?;
            f.sync_all()?;
            Ok(PidTtlLockGuard {
                lock_path: lock_path.to_path_buf(),
            })
        }
        Err(err) => anyhow::bail!(
            "[{busy_tag}] Failed to acquire exclusive lock `{}`: {err}",
            lock_path.display()
        ),
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let (mut in_quotes, mut escaped) = (false, false);
    for (idx, ch) in line.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_toml_string(raw: &str, field_name: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || !trimmed.starts_with('"') || !trimmed.ends_with('"') {
        anyhow::bail!("[TOOLS_TOML_INVALID] `{field_name}` must be double-quoted, got `{trimmed}`");
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    if inner.contains('"') {
        anyhow::bail!("[TOOLS_TOML_INVALID] `{field_name}` contains unescaped quote");
    }
    Ok(inner.to_string())
}

/// Parses `harness/tools.toml` content in pure `std` Rust (`L5_FAIL_CLOSED`).
pub fn parse_tools_catalog_str(content: &str) -> Result<ToolsCatalog> {
    let mut section = String::new();
    let (mut rust_tc, mut nextest, mut mutants, mut deny) = (None, None, None, None);
    let (mut sc_days, mut gha_days) = (None, None);
    let mut gha_pins = BTreeMap::new();

    for (line_idx, raw_line) in content.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.starts_with("[[") {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            anyhow::bail!("[TOOLS_TOML_INVALID] Line {} missing `=`", line_idx + 1);
        };
        let (k, v) = (lhs.trim(), rhs.trim());
        match section.as_str() {
            "tools" => match k {
                "rust_toolchain" => rust_tc = Some(parse_toml_string(v, k)?),
                "cargo_nextest" => nextest = Some(parse_toml_string(v, k)?),
                "cargo_mutants" => mutants = Some(parse_toml_string(v, k)?),
                "cargo_deny" => deny = Some(parse_toml_string(v, k)?),
                other => anyhow::bail!("[TOOLS_TOML_INVALID] Unknown `[tools]` key `{other}`"),
            },
            "supply_chain" => {
                let d = v
                    .parse::<u64>()
                    .with_context(|| format!("[TOOLS_TOML_INVALID] Bad int `{k}`"))?;
                if d == 0 {
                    anyhow::bail!("[TOOLS_TOML_INVALID] `{k}` must be >= 1 day");
                }
                match k {
                    "supply_chain_cooldown_days" => sc_days = Some(d),
                    "gha_cooldown_days" => gha_days = Some(d),
                    other => {
                        anyhow::bail!("[TOOLS_TOML_INVALID] Unknown `[supply_chain]` key `{other}`")
                    }
                }
            }
            "gha_pins" => {
                let pin_ref = parse_toml_string(k, "gha_pins key")?;
                let ts = parse_toml_string(v, &pin_ref)?;
                let _ = parse_rfc3339_utc_epoch(&ts)?;
                if !is_valid_gha_pinned_ref(&pin_ref) {
                    anyhow::bail!("[TOOLS_TOML_INVALID] Invalid `[gha_pins]` SHA pin `{pin_ref}`");
                }
                gha_pins.insert(pin_ref, ts);
            }
            other => anyhow::bail!("[TOOLS_TOML_INVALID] Unknown section `[{other}]`"),
        }
    }

    let req = |opt: Option<String>, name: &str| -> Result<String> {
        let val = opt.with_context(|| format!("[TOOLS_TOML_MISSING_KEY] Missing `{name}`"))?;
        if val.trim().is_empty() {
            anyhow::bail!("[TOOLS_TOML_INVALID] Empty key `{name}`");
        }
        Ok(val)
    };
    Ok(ToolsCatalog {
        rust_toolchain: req(rust_tc, "tools.rust_toolchain")?,
        cargo_nextest: req(nextest, "tools.cargo_nextest")?,
        cargo_mutants: req(mutants, "tools.cargo_mutants")?,
        cargo_deny: req(deny, "tools.cargo_deny")?,
        supply_chain_cooldown_days: sc_days
            .context("[TOOLS_TOML_MISSING_KEY] Missing `supply_chain_cooldown_days`")?,
        gha_cooldown_days: gha_days
            .context("[TOOLS_TOML_MISSING_KEY] Missing `gha_cooldown_days`")?,
        gha_pins,
    })
}

fn load_tools_catalog_from_path(path: &Path) -> Result<ToolsCatalog> {
    if path.symlink_metadata().is_err() {
        anyhow::bail!("[TOOLS_TOML_MISSING] Missing `{}`", path.display());
    }
    let raw = fs::read_to_string(path).with_context(|| {
        format!(
            "[TOOLS_TOML_READ_FAILED] Failed reading `{}`",
            path.display()
        )
    })?;
    parse_tools_catalog_str(&raw)
}

/// Loads and validates `harness/tools.toml` from `repo_root` (`SPEC_WT61B` R1).
pub fn load_tools_catalog(repo_root: &Path) -> Result<ToolsCatalog> {
    load_tools_catalog_from_path(&repo_root.join(TOOLS_CATALOG_REL_PATH))
}

const CUM_DAYS_BEFORE_MONTH: [u64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

fn is_leap_year(year: u64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Parses an RFC-3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac]Z`) into Unix epoch seconds (pure `std`).
pub fn parse_rfc3339_utc_epoch(raw: &str) -> Result<u64> {
    let s = raw.trim();
    let body = s
        .strip_suffix('Z')
        .or_else(|| s.strip_suffix('z'))
        .with_context(|| format!("[INVALID_RFC3339_UTC] `{s}` must end with `Z`"))?;
    let (date_part, time_full) = body
        .split_once('T')
        .or_else(|| body.split_once('t'))
        .with_context(|| format!("[INVALID_RFC3339_UTC] `{s}` missing `T`"))?;
    let db: Vec<&str> = date_part.split('-').collect();
    if db.len() != 3 || db[0].len() != 4 || db[1].len() != 2 || db[2].len() != 2 {
        anyhow::bail!("[INVALID_RFC3339_UTC] Invalid date `{s}`");
    }
    let year: u64 = db[0]
        .parse()
        .context("[INVALID_RFC3339_UTC] Invalid year")?;
    let month: usize = db[1]
        .parse()
        .context("[INVALID_RFC3339_UTC] Invalid month")?;
    let day: u64 = db[2].parse().context("[INVALID_RFC3339_UTC] Invalid day")?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        anyhow::bail!("[INVALID_RFC3339_UTC] Date out of bounds `{s}`");
    }
    let leap = is_leap_year(year);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        _ => 28,
    };
    if day == 0 || day > max_day {
        anyhow::bail!("[INVALID_RFC3339_UTC] Day out of bounds `{s}`");
    }
    let time_no_frac = match time_full.split_once('.') {
        Some((hms, frac)) if !frac.is_empty() && frac.bytes().all(|b| b.is_ascii_digit()) => hms,
        Some(_) => anyhow::bail!("[INVALID_RFC3339_UTC] Invalid fractional seconds `{s}`"),
        None => time_full,
    };
    let tb: Vec<&str> = time_no_frac.split(':').collect();
    if tb.len() != 3 || tb[0].len() != 2 || tb[1].len() != 2 || tb[2].len() != 2 {
        anyhow::bail!("[INVALID_RFC3339_UTC] Invalid time `{s}`");
    }
    let hour: u64 = tb[0]
        .parse()
        .context("[INVALID_RFC3339_UTC] Invalid hour")?;
    let minute: u64 = tb[1]
        .parse()
        .context("[INVALID_RFC3339_UTC] Invalid minute")?;
    let second: u64 = tb[2]
        .parse()
        .context("[INVALID_RFC3339_UTC] Invalid second")?;
    if hour > 23 || minute > 59 || second > 59 {
        anyhow::bail!("[INVALID_RFC3339_UTC] Time out of bounds `{s}`");
    }
    let year_days: u64 = (1970..year)
        .map(|y| if is_leap_year(y) { 366 } else { 365 })
        .sum();
    let leap_extra = u64::from(month > 2 && leap);
    let days = year_days + CUM_DAYS_BEFORE_MONTH[month - 1] + leap_extra + (day - 1);
    Ok(days * SECS_PER_DAY + hour * 3600 + minute * 60 + second)
}

fn flush_lock_pkg(
    in_pkg: bool,
    cur: &mut (Option<String>, Option<String>, Option<String>),
    out: &mut BTreeSet<CargoLockPackage>,
) -> Result<()> {
    if !in_pkg {
        return Ok(());
    }
    let name = cur
        .0
        .take()
        .context("[CARGO_LOCK_INVALID] `[[package]]` missing `name`")?;
    let version = cur
        .1
        .take()
        .context("[CARGO_LOCK_INVALID] `[[package]]` missing `version`")?;
    out.insert(CargoLockPackage {
        name,
        version,
        source: cur.2.take(),
    });
    Ok(())
}

/// Parses all `[[package]]` entries from a `Cargo.lock` document in pure `std` Rust (`SPEC_WT61B` R2).
pub fn parse_cargo_lock_packages(content: &str) -> Result<BTreeSet<CargoLockPackage>> {
    let mut packages = BTreeSet::new();
    let mut in_pkg = false;
    let mut cur = (None, None, None);
    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[package]]" {
            flush_lock_pkg(in_pkg, &mut cur, &mut packages)?;
            in_pkg = true;
        } else if line.starts_with('[') && line.ends_with(']') {
            flush_lock_pkg(in_pkg, &mut cur, &mut packages)?;
            in_pkg = false;
        } else if in_pkg && let Some((lhs, rhs)) = line.split_once('=') {
            match lhs.trim() {
                "name" => cur.0 = Some(parse_toml_string(rhs, "package.name")?),
                "version" => cur.1 = Some(parse_toml_string(rhs, "package.version")?),
                "source" => cur.2 = Some(parse_toml_string(rhs, "package.source")?),
                _ => {}
            }
        }
    }
    flush_lock_pkg(in_pkg, &mut cur, &mut packages)?;
    Ok(packages)
}

/// Computes newly added or upgraded `crates.io` packages by full `[[package]]` set difference (`SPEC_WT61B` R2).
pub fn diff_added_or_upgraded_crates_io_packages(
    base_lock: &str,
    head_lock: &str,
) -> Result<Vec<CargoLockPackage>> {
    let base_pkgs = parse_cargo_lock_packages(base_lock)?;
    let head_pkgs = parse_cargo_lock_packages(head_lock)?;
    Ok(head_pkgs
        .into_iter()
        .filter(|pkg| {
            pkg.source.as_deref().is_some_and(|s| {
                s.starts_with("registry+https://github.com/rust-lang/crates.io-index")
            }) && !base_pkgs.contains(pkg)
        })
        .collect())
}

/// Returns `true` iff `uses_ref` matches `owner/repo[/subpath]@<40-hex>` (`SPEC_WT61B` R3).
pub fn is_valid_gha_pinned_ref(uses_ref: &str) -> bool {
    let Some((repo_part, sha_part)) = uses_ref.trim().split_once('@') else {
        return false;
    };
    if sha_part.len() != 40 || !sha_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let segs: Vec<&str> = repo_part.split('/').collect();
    segs.len() >= 2 && segs.iter().all(|s| !s.trim().is_empty())
}

pub(crate) fn extract_external_gha_uses_refs(yaml_content: &str) -> Vec<(usize, String)> {
    let mut refs = Vec::new();
    for (idx, raw_line) in yaml_content.lines().enumerate() {
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("- ").map_or(trimmed, str::trim_start);
        let Some(rest) = body.strip_prefix("uses:") else {
            continue;
        };
        let without_comment = match rest.split('#').next() {
            Some(s) => s.trim(),
            None => "",
        };
        let unquoted = without_comment.trim_matches('"').trim_matches('\'').trim();
        if !unquoted.is_empty() && !unquoted.starts_with("./") && !unquoted.starts_with("docker://")
        {
            refs.push((idx + 1, unquoted.to_string()));
        }
    }
    refs
}

/// Validates all `.github/workflows/*.yml` & `*.yaml` files against 40-hex SHA pinning and `gha_cooldown_days` (`SPEC_WT61B` R3).
pub fn verify_gha_workflows_pinned_and_aged(
    repo_root: &Path,
    catalog: &ToolsCatalog,
    now_epoch_secs: u64,
) -> Result<(usize, Vec<String>)> {
    let wf_dir = repo_root.join(".github").join("workflows");
    if !wf_dir.is_dir() {
        return Ok((0, Vec::new()));
    }
    let mut files: Vec<PathBuf> = fs::read_dir(&wf_dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                    e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml")
                })
        })
        .collect();
    files.sort();

    let min_age = catalog.gha_cooldown_days.saturating_mul(SECS_PER_DAY);
    let (mut checked, mut violations) = (0usize, Vec::new());
    for wf in files {
        let rel = wf
            .strip_prefix(repo_root)
            .unwrap_or(&wf)
            .to_string_lossy()
            .replace('\\', "/");
        for (line_no, uses_ref) in extract_external_gha_uses_refs(&fs::read_to_string(&wf)?) {
            checked += 1;
            if !is_valid_gha_pinned_ref(&uses_ref) {
                violations.push(format!(
                    "[GHA_UNPINNED_ACTION] {rel}:{line_no} `{uses_ref}` must pin 40-hex SHA."
                ));
                continue;
            }
            let Some(ts_str) = catalog.gha_pins.get(&uses_ref) else {
                violations.push(format!("[GHA_PIN_UNVERIFIED] {rel}:{line_no} `{uses_ref}` missing in `{TOOLS_CATALOG_REL_PATH}`."));
                continue;
            };
            match parse_rfc3339_utc_epoch(ts_str) {
                Ok(committed) if now_epoch_secs < committed => violations.push(format!(
                    "[GHA_COOLDOWN_VIOLATION] {rel}:{line_no} `{uses_ref}` timestamp `{ts_str}` is in the future."
                )),
                Ok(committed) if now_epoch_secs - committed < min_age => violations.push(format!(
                    "[GHA_COOLDOWN_VIOLATION] {rel}:{line_no} `{uses_ref}` age {}d < {}d cooldown.",
                    (now_epoch_secs - committed) / SECS_PER_DAY,
                    catalog.gha_cooldown_days
                )),
                Ok(_) => {}
                Err(err) => violations.push(format!("[GHA_PIN_INVALID_TIMESTAMP] {rel}:{line_no} `{uses_ref}`: {err}")),
            }
        }
    }
    Ok((checked, violations))
}

fn load_waivers(repo_root: &Path) -> Result<Vec<SupplyChainWaiverEntry>> {
    let path = repo_root.join(SUPPLY_CHAIN_WAIVERS_REL_PATH);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let parsed: SupplyChainWaiverFile = serde_json::from_str(&fs::read_to_string(&path)?)
        .with_context(|| {
            format!(
                "[SUPPLY_CHAIN_WAIVER_INVALID] Malformed JSON `{}`",
                path.display()
            )
        })?;
    Ok(parsed.waivers)
}

fn parse_crates_io_created_at_json(bytes: &[u8], name: &str, version: &str) -> Result<String> {
    let v: serde_json::Value = serde_json::from_slice(bytes).with_context(|| {
        format!("[SUPPLY_CHAIN_FETCH_FAILED] Non-JSON crates.io response for `{name}@{version}`")
    })?;
    let created_at = v.get("version").and_then(|ver| ver.get("created_at")).and_then(serde_json::Value::as_str)
        .with_context(|| format!("[SUPPLY_CHAIN_METADATA_MISSING] Missing `version.created_at` for `{name}@{version}`"))?;
    let _ = parse_rfc3339_utc_epoch(created_at)?;
    Ok(created_at.to_string())
}

fn fetch_crates_io_published_at(name: &str, version: &str) -> Result<String> {
    let url = format!("https://crates.io/api/v1/crates/{name}/{version}");
    let out = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "10",
            "-H",
            "User-Agent: nautilus-rust-harness-supply-chain-gate",
            &url,
        ])
        .output()
        .with_context(|| {
            format!("[SUPPLY_CHAIN_FETCH_FAILED] Failed spawning curl for `{name}@{version}`")
        })?;
    if !out.status.success() {
        anyhow::bail!("[SUPPLY_CHAIN_FETCH_FAILED] crates.io lookup failed for `{name}@{version}`");
    }
    parse_crates_io_created_at_json(&out.stdout, name, version)
}

fn git_stdout_checked(repo_root: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .output()
        .with_context(|| format!("Failed running `git {:?}` in {}", args, repo_root.display()))?;
    if !out.status.success() {
        anyhow::bail!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn check_crate_cooldown_against_cache<F>(
    added: &[CargoLockPackage],
    cache: &mut SupplyChainMetadataCache,
    waivers: &[SupplyChainWaiverEntry],
    cooldown_days: u64,
    now_epoch_secs: u64,
    offline: bool,
    fetch_fn: F,
) -> (Vec<String>, Vec<String>, bool)
where
    F: Fn(&str, &str) -> Result<String>,
{
    let min_age = cooldown_days.saturating_mul(SECS_PER_DAY);
    let (mut waived, mut violations, mut dirty) = (Vec::new(), Vec::new(), false);

    for pkg in added {
        let key = format!("{}@{}", pkg.name, pkg.version);
        if let Some(w) = waivers
            .iter()
            .find(|w| w.crate_name == pkg.name && w.version == pkg.version)
        {
            match parse_rfc3339_utc_epoch(&w.expires_at_utc) {
                Ok(exp) if exp > now_epoch_secs && !w.owner_ticket.trim().is_empty() => {
                    waived.push(format!("{key} (ticket={})", w.owner_ticket));
                }
                Ok(_) => violations.push(format!(
                    "[SUPPLY_CHAIN_WAIVER_EXPIRED] Waiver for `{key}` expired or lacks ticket."
                )),
                Err(e) => violations.push(format!(
                    "[SUPPLY_CHAIN_WAIVER_INVALID] Waiver for `{key}`: {e}"
                )),
            }
            continue;
        }
        let ts_opt = if let Some(cached) = cache.crates.get(&key) {
            Some(cached.clone())
        } else if !offline {
            match fetch_fn(&pkg.name, &pkg.version) {
                Ok(ts) => {
                    cache.crates.insert(key.clone(), ts.clone());
                    dirty = true;
                    Some(ts)
                }
                Err(e) => {
                    violations.push(format!("{e}"));
                    None
                }
            }
        } else {
            None
        };
        let Some(ts_str) = ts_opt else {
            if !violations.iter().any(|v| v.contains(&key)) {
                violations.push(format!(
                    "[SUPPLY_CHAIN_METADATA_MISSING] Missing `published_at` for `{key}` (offline={offline})."
                ));
            }
            continue;
        };
        match parse_rfc3339_utc_epoch(&ts_str) {
            Ok(pub_ts) if now_epoch_secs < pub_ts => violations.push(format!(
                "[SUPPLY_CHAIN_COOLDOWN_VIOLATION] `{key}` timestamp in future."
            )),
            Ok(pub_ts) if now_epoch_secs - pub_ts < min_age => violations.push(format!(
                "[SUPPLY_CHAIN_COOLDOWN_VIOLATION] `{key}` age {}d < {cooldown_days}d cooldown.",
                (now_epoch_secs - pub_ts) / SECS_PER_DAY
            )),
            Ok(_) => {}
            Err(e) => violations.push(format!("[SUPPLY_CHAIN_METADATA_INVALID] `{key}`: {e}")),
        }
    }
    (waived, violations, dirty)
}

/// Resolves `--git-common-dir` fail-closed (`SPEC_WT62A` R4.1, `L5_FAIL_CLOSED`).
pub fn resolve_git_common_dir_checked(repo_root: &Path) -> Result<PathBuf> {
    let out = git_stdout_checked(repo_root, &["rev-parse", "--git-common-dir"])
        .context("[SUPPLY_CHAIN_GIT_DIR_ERROR] Failed to resolve `--git-common-dir`")?;
    let trimmed = out.trim();
    if trimmed.is_empty() {
        anyhow::bail!(
            "[SUPPLY_CHAIN_GIT_DIR_ERROR] Empty output from `git rev-parse --git-common-dir`."
        );
    }
    let raw = PathBuf::from(trimmed);
    Ok(if raw.is_absolute() {
        raw
    } else {
        repo_root.join(raw)
    })
}

fn resolve_supply_chain_base_ref(repo_root: &Path, base_ref_opt: Option<&str>) -> Result<String> {
    if let Some(r) = base_ref_opt.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(r.to_string());
    }
    if let Some(b) = resolve_git_branch_base(repo_root) {
        return Ok(b);
    }
    let has_default_base = ["main", "master", "origin/main", "origin/master"]
        .iter()
        .any(|cand| git_stdout_checked(repo_root, &["rev-parse", "--verify", cand]).is_ok());
    if has_default_base
        && git_stdout_checked(repo_root, &["rev-parse", "--verify", "HEAD~1"]).is_ok()
    {
        return Ok("HEAD~1".to_string());
    }
    anyhow::bail!(
        "[SUPPLY_CHAIN_SHALLOW_CLONE] Unable to resolve automatic Git base ref; pass explicit --base-ref or fetch full history."
    )
}

/// Runs the full pure-Rust supply-chain cooldown & GHA SHA pinning verification in `repo_root` (`SPEC_WT61B` R2/R3, `SPEC_WT68` R3).
pub fn verify_supply_chain_in_repo(
    repo_root: &Path,
    control_plane_root: &Path,
    base_ref_opt: Option<&str>,
    cooldown_days_override: Option<u64>,
    offline: bool,
) -> Result<SupplyChainReport> {
    let catalog_path =
        resolve_control_plane_policy_file(repo_root, control_plane_root, TOOLS_CATALOG_REL_PATH);
    let catalog = load_tools_catalog_from_path(&catalog_path)?;
    let cooldown_days = match cooldown_days_override {
        Some(0) => anyhow::bail!("[SUPPLY_CHAIN_INVALID_ARG] `--cooldown-days` must be >= 1"),
        Some(d) => d,
        None => catalog.supply_chain_cooldown_days,
    };
    let shallow_out = git_stdout_checked(repo_root, &["rev-parse", "--is-shallow-repository"])
        .context("[SUPPLY_CHAIN_SHALLOW_CLONE] Failed checking shallow repo")?;
    if shallow_out.trim().eq_ignore_ascii_case("true") {
        anyhow::bail!(
            "[SUPPLY_CHAIN_SHALLOW_CLONE] Shallow clone rejected; full Git history required."
        );
    }
    let base_ref = resolve_supply_chain_base_ref(repo_root, base_ref_opt)?;
    let _ = git_stdout_checked(repo_root, &["rev-parse", "--verify", &base_ref]).with_context(
        || format!("[SUPPLY_CHAIN_SHALLOW_CLONE] Unresolvable base ref `{base_ref}`"),
    )?;

    let head_lock_path = repo_root.join("Cargo.lock");
    let added_crates = if head_lock_path.is_file() {
        let head_lock = fs::read_to_string(&head_lock_path)?;
        let spec = format!("{base_ref}:Cargo.lock");
        let base_has_lock = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["cat-file", "-e", &spec])
            .status()
            .is_ok_and(|s| s.success());
        let base_lock = if base_has_lock {
            git_stdout_checked(repo_root, &["show", &spec])?
        } else {
            String::new()
        };
        diff_added_or_upgraded_crates_io_packages(&base_lock, &head_lock)?
    } else {
        Vec::new()
    };

    let now_epoch_secs = current_utc_epoch_secs()?;
    let (mut all_violations, mut waived_crates) = (Vec::new(), Vec::new());

    if !added_crates.is_empty() {
        let common_dir = resolve_git_common_dir_checked(repo_root)?;
        let state_dir = common_dir.join("harness_state");
        let _guard = acquire_pid_ttl_lock(
            &state_dir.join("supply_chain_cache.lock"),
            DEFAULT_LOCK_TTL_SECS,
            "SUPPLY_CHAIN_LOCK_BUSY",
        )?;
        let cache_path = state_dir.join("supply_chain_cache.json");
        let mut cache = if cache_path.is_file() {
            serde_json::from_str::<SupplyChainMetadataCache>(&fs::read_to_string(&cache_path)?)
                .with_context(|| {
                    format!(
                        "[SUPPLY_CHAIN_CACHE_CORRUPT] Invalid cache `{}`",
                        cache_path.display()
                    )
                })?
        } else {
            SupplyChainMetadataCache {
                schema_version: "1.0.0".to_string(),
                crates: BTreeMap::new(),
            }
        };
        let waivers = load_waivers(repo_root)?;
        let (waived, crate_v, dirty) = check_crate_cooldown_against_cache(
            &added_crates,
            &mut cache,
            &waivers,
            cooldown_days,
            now_epoch_secs,
            offline,
            fetch_crates_io_published_at,
        );
        waived_crates = waived;
        all_violations.extend(crate_v);
        if dirty {
            write_file_atomic(
                &cache_path,
                serde_json::to_string_pretty(&cache)?.as_bytes(),
            )?;
        }
    }

    let (gha_refs_checked, gha_v) =
        verify_gha_workflows_pinned_and_aged(repo_root, &catalog, now_epoch_secs)?;
    all_violations.extend(gha_v);
    let report = SupplyChainReport {
        base_ref,
        cooldown_days,
        gha_cooldown_days: catalog.gha_cooldown_days,
        new_crates_checked: added_crates.len(),
        gha_refs_checked,
        waived_crates,
        violations: all_violations,
    };
    if !report.violations.is_empty() {
        anyhow::bail!(
            "[SUPPLY_CHAIN_GATE_BLOCKED] {} violation(s):\n  - {}",
            report.violations.len(),
            report.violations.join("\n  - ")
        );
    }
    Ok(report)
}

fn parse_supply_chain_cli_args(
    args: &[String],
) -> Result<Option<(Option<String>, Option<u64>, bool)>> {
    if !args.iter().any(|a| a == "--verify-supply-chain") {
        return Ok(None);
    }
    let base_ref = get_arg_value(args, "--base-ref");
    let cooldown_override = get_arg_value(args, "--cooldown-days")
        .map(|raw| {
            raw.parse::<u64>().with_context(|| {
                format!("[SUPPLY_CHAIN_INVALID_ARG] Bad `--cooldown-days` `{raw}`")
            })
        })
        .transpose()?;
    Ok(Some((
        base_ref,
        cooldown_override,
        args.iter().any(|a| a == "--offline"),
    )))
}

/// Fast-CLI dispatcher for `--verify-supply-chain [--cooldown-days <u64>] [--base-ref <ref>] [--offline]` (`SPEC_WT61B` R2, `SPEC_WT68` R3).
pub fn try_handle_supply_chain_cli(repo: &RepoContext, args: &[String]) -> Result<bool> {
    let Some((base_ref, cooldown_override, offline)) = parse_supply_chain_cli_args(args)? else {
        return Ok(false);
    };
    let r = verify_supply_chain_in_repo(
        &repo.repo_root,
        &repo.harness_flow_root,
        base_ref.as_deref(),
        cooldown_override,
        offline,
    )?;
    println!(
        "✅ [SUPPLY_CHAIN_PASS] base={} | new_crates={} (cooldown={}d, waived={}) | gha_refs={} (cooldown={}d)",
        r.base_ref,
        r.new_crates_checked,
        r.cooldown_days,
        r.waived_crates.len(),
        r.gha_refs_checked,
        r.gha_cooldown_days
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> Result<PathBuf> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir =
            std::env::temp_dir().join(format!("nrh_wt61b_sc_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn git_ok(dir: &Path, args: &[&str]) -> Result<()> {
        let _ = git_stdout_checked(dir, args)?;
        Ok(())
    }

    fn sample_tools_toml() -> &'static str {
        r#"
[tools]
rust_toolchain = "1.88.0"
cargo_nextest = "0.9.152"
cargo_mutants = "27.1.0"
cargo_deny = "0.22.3"

[supply_chain]
supply_chain_cooldown_days = 14
gha_cooldown_days = 14

[gha_pins]
"actions/checkout@11d5960a326750d5838078e36cf38b85af677262" = "2026-07-16T19:43:47Z"
"Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0" = "2026-12-15T00:00:00Z"
"#
    }

    #[test]
    fn test_wt61b_supply_chain_cooldown_gha_pins_and_pid_lock_invariants() -> Result<()> {
        // 1. Pure-std tools.toml parser & fail-closed rejection on bad keys/sections/zero cooldown
        let cat = parse_tools_catalog_str(sample_tools_toml())?;
        assert_eq!(
            (
                cat.rust_toolchain.as_str(),
                cat.cargo_nextest.as_str(),
                cat.cargo_mutants.as_str(),
                cat.cargo_deny.as_str()
            ),
            ("1.88.0", "0.9.152", "27.1.0", "0.22.3")
        );
        assert_eq!(
            (cat.supply_chain_cooldown_days, cat.gha_cooldown_days),
            (14, 14)
        );
        assert!(
            parse_tools_catalog_str("[supply_chain]\nsupply_chain_cooldown_days = 0\n").is_err()
        );
        assert!(parse_tools_catalog_str("[tools]\nunknown_key = \"1\"\n").is_err());
        assert!(parse_tools_catalog_str("[unknown_sec]\na = \"1\"\n").is_err());
        assert!(
            parse_tools_catalog_str(
                "[gha_pins]\n\"actions/checkout@v4\" = \"2026-01-01T00:00:00Z\"\n"
            )
            .is_err()
        );
        assert!(parse_tools_catalog_str("[tools]\nrust_toolchain = \"\"\n").is_err());

        // 2. RFC-3339 UTC parser: epoch, leap boundaries (2000/2024/2100), fractional seconds, invalid bounds
        assert_eq!(parse_rfc3339_utc_epoch("1970-01-01T00:00:00Z")?, 0);
        assert_eq!(
            parse_rfc3339_utc_epoch("2000-03-01T00:00:00Z")?,
            951_868_800
        );
        assert_eq!(
            parse_rfc3339_utc_epoch("2100-03-01T00:00:00Z")?,
            4_107_542_400
        );
        assert_eq!(
            parse_rfc3339_utc_epoch("2024-02-29T12:30:45.123Z")?,
            1_709_209_845
        );
        assert_eq!(
            parse_rfc3339_utc_epoch("2024-03-01T00:00:00Z")?,
            1_709_251_200
        );
        assert_eq!(
            parse_rfc3339_utc_epoch("2026-04-30T23:59:59Z")?,
            1_777_593_599
        );
        assert!(parse_rfc3339_utc_epoch("1969-12-31T23:59:59Z").is_err());
        assert!(parse_rfc3339_utc_epoch("2025-02-29T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_epoch("2026-04-31T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_epoch("2026-01-00T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_epoch("2026-13-01T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_epoch("2026-01-01T24:00:00Z").is_err());
        assert!(parse_rfc3339_utc_epoch("2026-01-01T00:60:00Z").is_err());
        assert!(parse_rfc3339_utc_epoch("2026-01-01T00:00:60Z").is_err());
        assert!(parse_rfc3339_utc_epoch("2026-01-01T00:00:00").is_err());
        assert!(parse_rfc3339_utc_epoch("2026-01-01 00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_epoch("2026-01-01T00:00:00.abcZ").is_err());
        assert!(parse_rfc3339_utc_epoch("2026-01-01T00:00:00.Z").is_err());

        // 2b. Pure-std TOML comment stripping, string unquoting, and Cargo.lock error branches
        assert_eq!(
            strip_toml_comment(r#"a = "x#y" # trailing"#).trim(),
            r#"a = "x#y""#
        );
        assert_eq!(
            strip_toml_comment(r##"a = "x\"#y" # c"##).trim(),
            r##"a = "x\"#y""##
        );
        assert!(parse_toml_string("\"", "f").is_err());
        assert!(parse_toml_string("\"a\"b\"", "f").is_err());
        assert!(parse_toml_string("unquoted", "f").is_err());
        assert!(parse_cargo_lock_packages("[[package]]\nversion = \"1.0.0\"\n").is_err());
        assert!(parse_cargo_lock_packages("[[package]]\nname = \"x\"\n").is_err());
        assert_eq!(
            extract_external_gha_uses_refs(
                "# uses: a/b@v1\n- uses: docker://alpine\n- uses: ./local\n- uses: 'a/b@v2' # comment\n"
            ),
            vec![(4, "a/b@v2".to_string())]
        );

        // 3. crates.io JSON created_at parser
        assert_eq!(
            parse_crates_io_created_at_json(
                br#"{"version":{"created_at":"2026-01-01T00:00:00Z"}}"#,
                "demo",
                "1.0.0"
            )?,
            "2026-01-01T00:00:00Z"
        );
        assert!(parse_crates_io_created_at_json(b"{bad", "demo", "1.0.0").is_err());
        assert!(parse_crates_io_created_at_json(br#"{"version":{}}"#, "demo", "1.0.0").is_err());

        // 4. Full `[[package]]` Cargo.lock diff (>100 lines apart -> immune to 3-line diff reset)
        let base_lock = "[[package]]\nname = \"alpha\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let mut head_lock = String::from(base_lock);
        head_lock.push_str("\n[[package]]\nname = \"beta\"\nversion = \"2.3.4\"\n");
        for i in 0..120 {
            head_lock.push_str(&format!("# padding {i}\n"));
        }
        head_lock.push_str("source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"local\"\nversion = \"0.1.0\"\n");
        let added = diff_added_or_upgraded_crates_io_packages(base_lock, &head_lock)?;
        assert_eq!(added.len(), 1);
        assert_eq!(
            (added[0].name.as_str(), added[0].version.as_str()),
            ("beta", "2.3.4")
        );

        // 5. Missing published_at, cooldown boundary (14d - 1s vs exact 14d), future/corrupt ts, waivers, and online fetch
        let now = parse_rfc3339_utc_epoch("2026-12-20T00:00:00Z")?;
        let noop_fetch = |_: &str, _: &str| -> Result<String> { anyhow::bail!("unexpected fetch") };
        let mut empty_cache = SupplyChainMetadataCache {
            schema_version: "1.0.0".to_string(),
            crates: BTreeMap::new(),
        };
        let (_, v_missing, d_missing) = check_crate_cooldown_against_cache(
            &added,
            &mut empty_cache,
            &[],
            14,
            now,
            true,
            noop_fetch,
        );
        assert!(
            !d_missing
                && v_missing
                    .iter()
                    .any(|v| v.contains("SUPPLY_CHAIN_METADATA_MISSING"))
        );

        // Online fetch success -> updates cache & sets dirty=true; online fetch failure -> propagates fetch err without duplicate missing
        let mut fetch_cache = empty_cache.clone();
        let (_, v_fetched, d_fetched) = check_crate_cooldown_against_cache(
            &added,
            &mut fetch_cache,
            &[],
            14,
            now,
            false,
            |_, _| Ok("2026-11-01T00:00:00Z".to_string()),
        );
        assert!(d_fetched && v_fetched.is_empty() && fetch_cache.crates.contains_key("beta@2.3.4"));
        let mut fail_cache = empty_cache.clone();
        let (_, v_fetch_err, d_fetch_err) = check_crate_cooldown_against_cache(
            &added,
            &mut fail_cache,
            &[],
            14,
            now,
            false,
            |n, v| anyhow::bail!("[SUPPLY_CHAIN_FETCH_FAILED] mock fail for {n}@{v}"),
        );
        assert!(
            !d_fetch_err
                && v_fetch_err.len() == 1
                && v_fetch_err[0].contains("SUPPLY_CHAIN_FETCH_FAILED")
        );

        let mut cache_young = empty_cache.clone();
        cache_young
            .crates
            .insert("beta@2.3.4".to_string(), "2026-12-06T00:00:01Z".to_string());
        let (_, v_young, _) = check_crate_cooldown_against_cache(
            &added,
            &mut cache_young,
            &[],
            14,
            now,
            true,
            noop_fetch,
        );
        assert!(
            v_young
                .iter()
                .any(|v| v.contains("SUPPLY_CHAIN_COOLDOWN_VIOLATION") && v.contains("age 13d"))
        );

        let mut cache_same_sec = empty_cache.clone();
        cache_same_sec
            .crates
            .insert("beta@2.3.4".to_string(), "2026-12-20T00:00:00Z".to_string());
        let (_, v_zero_day, _) = check_crate_cooldown_against_cache(
            &added,
            &mut cache_same_sec,
            &[],
            14,
            now,
            true,
            noop_fetch,
        );
        assert!(
            v_zero_day
                .iter()
                .any(|v| v.contains("age 0d") && !v.contains("future"))
        );

        let mut cache_future = empty_cache.clone();
        cache_future
            .crates
            .insert("beta@2.3.4".to_string(), "2026-12-25T00:00:00Z".to_string());
        let (_, v_fut, _) = check_crate_cooldown_against_cache(
            &added,
            &mut cache_future,
            &[],
            14,
            now,
            true,
            noop_fetch,
        );
        assert!(
            v_fut
                .iter()
                .any(|v| v.contains("SUPPLY_CHAIN_COOLDOWN_VIOLATION") && v.contains("future"))
        );

        let mut cache_corrupt = empty_cache.clone();
        cache_corrupt
            .crates
            .insert("beta@2.3.4".to_string(), "not-a-timestamp".to_string());
        let (_, v_corrupt, _) = check_crate_cooldown_against_cache(
            &added,
            &mut cache_corrupt,
            &[],
            14,
            now,
            true,
            noop_fetch,
        );
        assert!(
            v_corrupt
                .iter()
                .any(|v| v.contains("SUPPLY_CHAIN_METADATA_INVALID"))
        );

        let mut cache_exact = empty_cache.clone();
        cache_exact
            .crates
            .insert("beta@2.3.4".to_string(), "2026-12-06T00:00:00Z".to_string());
        let (_, v_exact, _) = check_crate_cooldown_against_cache(
            &added,
            &mut cache_exact,
            &[],
            14,
            now,
            true,
            noop_fetch,
        );
        assert!(v_exact.is_empty());

        // Non-matching waiver (wrong version / wrong crate) must NOT waive beta@2.3.4
        let wrong_w = vec![
            SupplyChainWaiverEntry {
                crate_name: "beta".into(),
                version: "9.9.9".into(),
                expires_at_utc: "2026-12-21T00:00:00Z".into(),
                owner_ticket: "SEC-X".into(),
                reason: "wrong ver".into(),
            },
            SupplyChainWaiverEntry {
                crate_name: "other".into(),
                version: "2.3.4".into(),
                expires_at_utc: "2026-12-21T00:00:00Z".into(),
                owner_ticket: "SEC-Y".into(),
                reason: "wrong name".into(),
            },
        ];
        let (w_wrong, v_wrong, _) = check_crate_cooldown_against_cache(
            &added,
            &mut empty_cache,
            &wrong_w,
            14,
            now,
            true,
            noop_fetch,
        );
        assert!(
            w_wrong.is_empty()
                && v_wrong
                    .iter()
                    .any(|v| v.contains("SUPPLY_CHAIN_METADATA_MISSING"))
        );

        // Exact expiry boundary (`exp == now`), empty ticket, and malformed expiry timestamp
        let exact_exp_w = vec![SupplyChainWaiverEntry {
            crate_name: "beta".into(),
            version: "2.3.4".into(),
            expires_at_utc: "2026-12-20T00:00:00Z".into(),
            owner_ticket: "SEC-1".into(),
            reason: "exact boundary".into(),
        }];
        let (_, v_exp, _) = check_crate_cooldown_against_cache(
            &added,
            &mut empty_cache,
            &exact_exp_w,
            14,
            now,
            true,
            noop_fetch,
        );
        assert!(
            v_exp
                .iter()
                .any(|v| v.contains("SUPPLY_CHAIN_WAIVER_EXPIRED"))
        );

        let blank_ticket_w = vec![SupplyChainWaiverEntry {
            crate_name: "beta".into(),
            version: "2.3.4".into(),
            expires_at_utc: "2026-12-21T00:00:00Z".into(),
            owner_ticket: "   ".into(),
            reason: "no ticket".into(),
        }];
        let (_, v_blank, _) = check_crate_cooldown_against_cache(
            &added,
            &mut empty_cache,
            &blank_ticket_w,
            14,
            now,
            true,
            noop_fetch,
        );
        assert!(
            v_blank
                .iter()
                .any(|v| v.contains("SUPPLY_CHAIN_WAIVER_EXPIRED"))
        );

        let bad_ts_w = vec![SupplyChainWaiverEntry {
            crate_name: "beta".into(),
            version: "2.3.4".into(),
            expires_at_utc: "not-a-date".into(),
            owner_ticket: "SEC-3".into(),
            reason: "bad ts".into(),
        }];
        let (_, v_bad_ts, _) = check_crate_cooldown_against_cache(
            &added,
            &mut empty_cache,
            &bad_ts_w,
            14,
            now,
            true,
            noop_fetch,
        );
        assert!(
            v_bad_ts
                .iter()
                .any(|v| v.contains("SUPPLY_CHAIN_WAIVER_INVALID"))
        );

        let ok_w = vec![SupplyChainWaiverEntry {
            crate_name: "beta".into(),
            version: "2.3.4".into(),
            expires_at_utc: "2026-12-21T00:00:00Z".into(),
            owner_ticket: "SEC-2".into(),
            reason: "cve".into(),
        }];
        let (waived, v_ok, _) = check_crate_cooldown_against_cache(
            &added,
            &mut empty_cache,
            &ok_w,
            14,
            now,
            true,
            noop_fetch,
        );
        assert!(v_ok.is_empty() && waived.len() == 1);

        // 6. PID-liveness + TTL lock evaluation & OS PID probe
        assert!(!is_os_pid_alive(0));
        assert!(is_os_pid_alive(std::process::id()));
        assert!(!is_os_pid_alive(999_999));
        assert!(!is_os_pid_alive(u32::MAX));
        assert_eq!(
            evaluate_lock_state("42:1000", 1050, 120, |p| p == 42),
            LockState::LiveContention { owner_pid: 42 }
        );
        assert_eq!(
            evaluate_lock_state("42:1000", 1050, 120, |_| false),
            LockState::Reclaimable
        );
        assert_eq!(
            evaluate_lock_state("42:1000", 1120, 120, |_| true),
            LockState::Reclaimable
        );
        assert_eq!(
            evaluate_lock_state("0:1000", 1050, 120, |_| true),
            LockState::Reclaimable
        );
        assert_eq!(
            evaluate_lock_state("corrupt", 1050, 120, |_| true),
            LockState::Reclaimable
        );

        // 7. GHA 40-hex SHA validator, young SHA, unverified SHA, future/invalid timestamp, .yaml, missing dir
        assert!(is_valid_gha_pinned_ref(
            "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"
        ));
        assert!(!is_valid_gha_pinned_ref("actions/checkout@v4"));
        assert!(!is_valid_gha_pinned_ref("dtolnay/rust-toolchain@master"));
        assert!(!is_valid_gha_pinned_ref(
            "actions/checkout@11d5960a326750d5838078e36cf38b85af67726"
        ));
        assert!(!is_valid_gha_pinned_ref(
            "actions/checkout@zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
        ));
        assert!(!is_valid_gha_pinned_ref(
            "singleword@11d5960a326750d5838078e36cf38b85af677262"
        ));
        assert!(!is_valid_gha_pinned_ref(
            "owner/@11d5960a326750d5838078e36cf38b85af677262"
        ));
        assert_eq!(
            parse_supply_chain_cli_args(&["bin".into(), "--verify-supply-chain".into()])?,
            Some((None, None, false))
        );
        assert_eq!(
            parse_supply_chain_cli_args(&[
                "bin".into(),
                "--verify-supply-chain".into(),
                "--base-ref".into(),
                "main".into(),
                "--cooldown-days".into(),
                "7".into(),
                "--offline".into(),
            ])?,
            Some((Some("main".into()), Some(7), true))
        );

        let dir = temp_dir("gha_and_git")?;
        // Missing .github/workflows dir returns Ok((0, empty))
        assert_eq!(
            verify_gha_workflows_pinned_and_aged(&dir, &cat, now)?,
            (0, Vec::new())
        );

        fs::create_dir_all(dir.join(".github/workflows"))?;
        fs::create_dir_all(dir.join("harness"))?;
        fs::create_dir_all(dir.join("configs/gates"))?;
        fs::write(dir.join("harness/tools.toml"), sample_tools_toml())?;
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "steps:\n  - uses: actions/checkout@v4\n  - uses: ./local\n  - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0\n  - uses: foo/bar@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n  - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4\n",
        )?;
        // Also test .yaml extension, ignored non-YAML file, ignored .yml directory, exact now==committed, exact 14d boundary, future pin, and malformed pin
        fs::create_dir_all(dir.join(".github/workflows/sub.yml"))?;
        fs::write(
            dir.join(".github/workflows/notes.txt"),
            "steps:\n  - uses: ignored/action@v1\n",
        )?;
        fs::write(
            dir.join(".github/workflows/extra.yaml"),
            "steps:\n  - uses: fut/act@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n  - uses: bad/ts@cccccccccccccccccccccccccccccccccccccccc\n  - uses: eq/now@dddddddddddddddddddddddddddddddddddddddd\n  - uses: eq/age@eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n",
        )?;
        let mut ext_cat = cat.clone();
        ext_cat.gha_pins.insert(
            "fut/act@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            "2026-12-25T00:00:00Z".to_string(),
        );
        ext_cat.gha_pins.insert(
            "bad/ts@cccccccccccccccccccccccccccccccccccccccc".to_string(),
            "not-a-timestamp".to_string(),
        );
        ext_cat.gha_pins.insert(
            "eq/now@dddddddddddddddddddddddddddddddddddddddd".to_string(),
            "2026-12-20T00:00:00Z".to_string(),
        );
        ext_cat.gha_pins.insert(
            "eq/age@eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string(),
            "2026-12-06T00:00:00Z".to_string(),
        );
        let (checked, gha_v) = verify_gha_workflows_pinned_and_aged(&dir, &ext_cat, now)?;
        assert_eq!(checked, 8);
        assert!(!gha_v.iter().any(|v| v.contains("ignored/action")));
        assert!(!gha_v.iter().any(|v| v.contains("eq/age@")));
        assert!(gha_v.iter().any(|v| v.contains("GHA_UNPINNED_ACTION")));
        assert!(
            gha_v
                .iter()
                .any(|v| v.contains("GHA_COOLDOWN_VIOLATION") && v.contains("age 5d"))
        );
        assert!(gha_v.iter().any(|v| {
            v.contains("eq/now@")
                && v.contains("GHA_COOLDOWN_VIOLATION")
                && v.contains("age 0d")
                && !v.contains("future")
        }));
        assert!(
            gha_v
                .iter()
                .any(|v| v.contains("GHA_COOLDOWN_VIOLATION") && v.contains("future"))
        );
        assert!(gha_v.iter().any(|v| v.contains("GHA_PIN_UNVERIFIED")));
        assert!(
            gha_v
                .iter()
                .any(|v| v.contains("GHA_PIN_INVALID_TIMESTAMP"))
        );
        fs::remove_file(dir.join(".github/workflows/extra.yaml"))?;
        fs::remove_file(dir.join(".github/workflows/notes.txt"))?;
        fs::remove_dir_all(dir.join(".github/workflows/sub.yml"))?;

        // Waiver loader valid + corrupt
        fs::write(dir.join(SUPPLY_CHAIN_WAIVERS_REL_PATH), "{bad")?;
        assert!(load_waivers(&dir).is_err());
        fs::write(
            dir.join(SUPPLY_CHAIN_WAIVERS_REL_PATH),
            r#"{"schema_version":"1.0.0","waivers":[]}"#,
        )?;
        assert!(load_waivers(&dir)?.is_empty());

        // Fix workflow & test live Git repo (first WITHOUT Cargo.lock, then adding new Cargo.lock vs base, then cached pass)
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "steps:\n  - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4\n",
        )?;
        git_ok(&dir, &["init", "-b", "main"])?;
        git_ok(&dir, &["config", "user.email", "t@example.com"])?;
        git_ok(&dir, &["config", "user.name", "T"])?;
        git_ok(&dir, &["add", "."])?;
        git_ok(&dir, &["commit", "-m", "init-no-lock"])?;

        // Single-commit main repo without explicit base_ref must fail-closed (no silent HEAD fallback)
        assert!(
            verify_supply_chain_in_repo(&dir, &dir, None, None, true)
                .unwrap_err()
                .to_string()
                .contains("SUPPLY_CHAIN_SHALLOW_CLONE")
        );
        // No Cargo.lock in repo with explicit base_ref -> new_crates_checked == 0, gha_refs_checked == 1
        let no_lock_rep = verify_supply_chain_in_repo(&dir, &dir, Some("main"), None, true)?;
        assert_eq!(
            (no_lock_rep.new_crates_checked, no_lock_rep.gha_refs_checked),
            (0, 1)
        );

        // New Cargo.lock when base_ref has NO Cargo.lock -> must detect crates.io package & fail offline
        fs::write(dir.join("Cargo.lock"), base_lock)?;
        assert!(verify_supply_chain_in_repo(&dir, &dir, Some("main"), None, true).is_err());
        git_ok(&dir, &["add", "Cargo.lock"])?;
        git_ok(&dir, &["commit", "-m", "add-base-lock"])?;

        // 2-commit main repo with omitted base_ref resolves HEAD~1 and catches newly added Cargo.lock crates
        assert!(
            verify_supply_chain_in_repo(&dir, &dir, None, None, true)
                .unwrap_err()
                .to_string()
                .contains("SUPPLY_CHAIN_METADATA_MISSING")
        );
        // Orphan branch with 2 commits (no main/master/origin/*) must fail-closed on omitted base_ref
        let orphan_dir = temp_dir("orphan_no_base")?;
        fs::create_dir_all(orphan_dir.join("harness"))?;
        fs::write(orphan_dir.join("harness/tools.toml"), sample_tools_toml())?;
        git_ok(&orphan_dir, &["init", "-b", "topic"])?;
        git_ok(&orphan_dir, &["config", "user.email", "t@example.com"])?;
        git_ok(&orphan_dir, &["config", "user.name", "T"])?;
        git_ok(&orphan_dir, &["add", "."])?;
        git_ok(&orphan_dir, &["commit", "-m", "c1"])?;
        fs::write(orphan_dir.join("note.txt"), "x")?;
        git_ok(&orphan_dir, &["add", "."])?;
        git_ok(&orphan_dir, &["commit", "-m", "c2"])?;
        assert!(
            verify_supply_chain_in_repo(&orphan_dir, &orphan_dir, None, None, true)
                .unwrap_err()
                .to_string()
                .contains("SUPPLY_CHAIN_SHALLOW_CLONE")
        );
        fs::remove_dir_all(&orphan_dir)?;

        let mut dir_ctx = RepoContext::from_repo_root(dir.clone());
        dir_ctx.harness_flow_root = dir.clone();
        assert!(!try_handle_supply_chain_cli(
            &dir_ctx,
            &["bin".into(), "--wt-status".into()]
        )?);
        assert!(try_handle_supply_chain_cli(
            &dir_ctx,
            &[
                "bin".into(),
                "--verify-supply-chain".into(),
                "--base-ref".into(),
                "main".into(),
                "--offline".into()
            ]
        )?);
        assert!(
            try_handle_supply_chain_cli(
                &dir_ctx,
                &[
                    "bin".into(),
                    "--verify-supply-chain".into(),
                    "--cooldown-days".into(),
                    "0".into()
                ]
            )
            .is_err()
        );
        assert!(
            verify_supply_chain_in_repo(&dir, &dir, Some("nonexistent_ref_xyz"), None, true)
                .is_err()
        );

        // Live Cargo.lock new crate + atomic cache pass/fail + corrupt cache fail-closed
        fs::write(dir.join("Cargo.lock"), &head_lock)?;
        assert!(verify_supply_chain_in_repo(&dir, &dir, Some("main"), None, true).is_err());
        let state_dir = dir.join(".git/harness_state");
        fs::create_dir_all(&state_dir)?;
        let cache_file = state_dir.join("supply_chain_cache.json");
        fs::write(&cache_file, "{bad-cache")?;
        assert!(verify_supply_chain_in_repo(&dir, &dir, Some("main"), None, true).is_err());
        fs::write(
            &cache_file,
            r#"{"schema_version":"1.0.0","crates":{"beta@2.3.4":"2026-01-01T00:00:00Z"}}"#,
        )?;
        let cached_ok = verify_supply_chain_in_repo(&dir, &dir, Some("main"), Some(14), true)?;
        assert_eq!(cached_ok.new_crates_checked, 1);
        fs::write(dir.join("Cargo.lock"), base_lock)?;

        git_ok(&dir, &["commit", "--allow-empty", "-m", "second"])?;
        let shallow_dir = temp_dir("shallow")?;
        let file_url = format!("file:///{}", dir.to_string_lossy().replace('\\', "/"));
        git_ok(
            &shallow_dir,
            &["clone", "--depth", "1", &file_url, "cloned"],
        )?;
        let cloned_dir = shallow_dir.join("cloned");
        let shallow_err =
            verify_supply_chain_in_repo(&cloned_dir, &cloned_dir, Some("HEAD"), None, true)
                .unwrap_err()
                .to_string();
        assert!(shallow_err.contains("SUPPLY_CHAIN_SHALLOW_CLONE"));

        // Downstream repo without local `harness/tools.toml` resolves from Control Plane (`SPEC_WT68` R3)
        let downstream_dir = temp_dir("wt68_downstream")?;
        fs::create_dir_all(downstream_dir.join(".github/workflows"))?;
        fs::write(
            downstream_dir.join(".github/workflows/ci.yml"),
            "steps:\n  - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4\n",
        )?;
        git_ok(&downstream_dir, &["init", "-b", "main"])?;
        git_ok(&downstream_dir, &["config", "user.email", "t@example.com"])?;
        git_ok(&downstream_dir, &["config", "user.name", "T"])?;
        git_ok(&downstream_dir, &["add", "."])?;
        git_ok(&downstream_dir, &["commit", "-m", "init-downstream"])?;
        assert!(!downstream_dir.join("harness").exists());
        let mut ds_ctx = RepoContext::from_repo_root(downstream_dir.clone());
        ds_ctx.harness_flow_root = dir.clone();
        assert!(try_handle_supply_chain_cli(
            &ds_ctx,
            &[
                "bin".into(),
                "--verify-supply-chain".into(),
                "--base-ref".into(),
                "main".into(),
                "--offline".into()
            ]
        )?);
        // Distinct control-plane catalog (`30d`) vs Control Plane worktree catalog (`14d`) vs downstream:
        // - Control Plane worktree (`alt_cp/.worktrees/wt68`) MUST use its own `14d` catalog (local precedence),
        // - `downstream_dir` (even with a rogue local `harness/tools.toml`) MUST ALWAYS use Control Plane `30d` catalog.
        let alt_cp = temp_dir("wt68_alt_cp")?;
        fs::create_dir_all(alt_cp.join("harness"))?;
        fs::write(
            alt_cp.join("harness/tools.toml"),
            sample_tools_toml().replace(
                "supply_chain_cooldown_days = 14",
                "supply_chain_cooldown_days = 30",
            ),
        )?;
        let cp_wt = alt_cp.join(".worktrees").join("wt68");
        fs::create_dir_all(cp_wt.join("harness"))?;
        fs::create_dir_all(cp_wt.join(".github/workflows"))?;
        fs::write(cp_wt.join("harness/tools.toml"), sample_tools_toml())?;
        fs::write(
            cp_wt.join(".github/workflows/ci.yml"),
            "steps:\n  - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4\n",
        )?;
        git_ok(&cp_wt, &["init", "-b", "main"])?;
        git_ok(&cp_wt, &["config", "user.email", "t@example.com"])?;
        git_ok(&cp_wt, &["config", "user.name", "T"])?;
        git_ok(&cp_wt, &["add", "."])?;
        git_ok(&cp_wt, &["commit", "-m", "init-cp-wt"])?;

        let local_prec_rep =
            verify_supply_chain_in_repo(&cp_wt, &alt_cp, Some("main"), None, true)?;
        assert_eq!(local_prec_rep.cooldown_days, 14);
        let cp_fallback_rep =
            verify_supply_chain_in_repo(&downstream_dir, &alt_cp, Some("main"), None, true)?;
        assert_eq!(cp_fallback_rep.cooldown_days, 30);
        // Rogue local `downstream_dir/harness/tools.toml` MUST NOT override Control Plane `30d` policy
        fs::create_dir_all(downstream_dir.join("harness"))?;
        fs::write(
            downstream_dir.join("harness/tools.toml"),
            sample_tools_toml().replace(
                "supply_chain_cooldown_days = 14",
                "supply_chain_cooldown_days = 1",
            ),
        )?;
        let rogue_ds_rep =
            verify_supply_chain_in_repo(&downstream_dir, &alt_cp, Some("main"), None, true)?;
        assert_eq!(rogue_ds_rep.cooldown_days, 30);
        fs::remove_dir_all(downstream_dir.join("harness"))?;

        let empty_cp = temp_dir("wt68_empty_cp")?;
        let missing_cp_err =
            verify_supply_chain_in_repo(&downstream_dir, &empty_cp, Some("main"), None, true)
                .unwrap_err()
                .to_string();
        assert!(missing_cp_err.contains("TOOLS_TOML_MISSING"));
        // Corrupt local non-file entry (directory) in Control Plane worktree (`cp_wt/harness/tools.toml`) MUST fail closed
        // with `TOOLS_TOML_READ_FAILED` instead of silently falling back to valid Control Plane `alt_cp`.
        fs::remove_file(cp_wt.join("harness/tools.toml"))?;
        fs::create_dir_all(cp_wt.join("harness/tools.toml"))?;
        let corrupt_local_err =
            verify_supply_chain_in_repo(&cp_wt, &alt_cp, Some("main"), None, true)
                .unwrap_err()
                .to_string();
        assert!(corrupt_local_err.contains("TOOLS_TOML_READ_FAILED"));
        fs::remove_dir_all(&downstream_dir)?;
        fs::remove_dir_all(&alt_cp)?;
        fs::remove_dir_all(&empty_cp)?;

        let lock_file = dir.join(".git/harness_state/supply_chain_cache.lock");
        fs::create_dir_all(dir.join(".git/harness_state"))?;
        fs::write(
            &lock_file,
            format!("{}:{}\n", std::process::id(), current_utc_epoch_secs()?),
        )?;
        let lock_err = acquire_pid_ttl_lock(&lock_file, 120, "SUPPLY_CHAIN_LOCK_BUSY")
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(lock_err.contains("SUPPLY_CHAIN_LOCK_BUSY"));
        fs::write(&lock_file, format!("{}:1\n", std::process::id()))?;
        {
            let _g = acquire_pid_ttl_lock(&lock_file, 120, "SUPPLY_CHAIN_LOCK_BUSY")?;
            assert!(lock_file.is_file());
        }
        assert!(!lock_file.exists());

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        if let Err(err) = fs::remove_dir_all(&shallow_dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt62a_resolve_git_common_dir_checked_fail_closed() -> Result<()> {
        let non_git =
            std::env::temp_dir().join(format!("wt62a_non_git_common_dir_{}", std::process::id()));
        if non_git.exists() {
            fs::remove_dir_all(&non_git)?;
        }
        fs::create_dir_all(&non_git)?;
        let err = resolve_git_common_dir_checked(&non_git)
            .unwrap_err()
            .to_string();
        assert!(err.contains("SUPPLY_CHAIN_GIT_DIR_ERROR"));

        assert!(
            Command::new("git")
                .current_dir(&non_git)
                .args(["init", "-q"])
                .status()?
                .success()
        );
        let resolved = resolve_git_common_dir_checked(&non_git)?;
        assert!(resolved.is_dir());
        assert!(resolved.ends_with(".git"));

        if let Err(err) = fs::remove_dir_all(&non_git) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }
}
