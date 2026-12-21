//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Automated SSOT hygiene, link integrity, skill line-cap, archive guard, and CI/Rust tool-pin parity proof suite (`SPEC_WT60B` R4)
//! @q2_coupling: Upstream(cargo nextest / CI) -> Downstream(.agents/**, .github/workflows/harness_flow_ci.yml, .config/nextest.toml, .cargo/mutants.toml, mutation_freeze_gate::NAUTILUS_PINNED_NEXTEST_VERSION)
//! @q3_bounds: Zero active legacy Python/nautilus-v2/5432/5433 drift; every SKILL.md <= 150 lines; 100% valid relative links; CI nextest pin == NAUTILUS_PINNED_NEXTEST_VERSION
//! @q4_test: crates/nautilus-rust-harness/tests/skill_ssot_hygiene_test.rs::test_wt60b_agents_ssot_hygiene_links_and_tool_pin_parity

#![allow(clippy::panic_in_result_fn)]

use nautilus_rust_harness::learning_release::verify_lint_ssot_for_repo;
use nautilus_rust_harness::mutation_freeze_gate::NAUTILUS_PINNED_NEXTEST_VERSION;
use nautilus_rust_harness::supply_chain_gate::{
    load_tools_catalog, verify_gha_workflows_pinned_and_aged,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_SKILL_LINES: usize = 150;

const FORBIDDEN_ACTIVE_TOKENS: [&str; 15] = [
    "py_compile",
    "psycopg2",
    "harness-cli",
    "harness.cmd",
    "hsm8_memory_retriever.py",
    "src/v11_portfolio/",
    "src/v7_refactored/",
    "check_nautilus_logger.py",
    "verify_phase_evidence.py",
    "nautilus-harness-runtime.exe",
    "file:///d:/nautilus-v2",
    ":5432",
    ":5433",
    "PostgreSQL 5432",
    "TimescaleDB 5433",
];

const EXEMPT_ARCHIVES: [&str; 3] = [
    "full_legacy_orchestration.md",
    "full_code_intelligence_archive.md",
    "full_hsm8_learning_archive.md",
];

fn repo_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "workspace root two levels above crate manifest".to_string())
}

fn is_explicitly_marked_historical_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("forbidden")
        || lower.contains("retired")
        || lower.contains("never probe")
        || lower.contains("@python_origin")
        || lower.contains("planned (wt-60a2)")
}

fn collect_active_agent_files(root: &Path) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let mut skill_mds = Vec::new();
    let mut active_ref_mds = Vec::new();
    let mut manifests = vec![
        root.join(".agents/plugins/README.md"),
        root.join(".agents/catalog.json"),
        root.join(".agents/governance_command_policy.yaml"),
    ];

    let plugins_dir = root.join(".agents/plugins");
    if let Ok(entries) = fs::read_dir(&plugins_dir) {
        for entry in entries.flatten() {
            let p = entry.path().join("plugin.json");
            if p.is_file() {
                manifests.push(p);
            }
        }
    }

    let skills_dir = root.join(".agents/skills");
    if let Ok(entries) = fs::read_dir(&skills_dir) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let skill_md = dir.join("SKILL.md");
            if skill_md.is_file() {
                skill_mds.push(skill_md);
            }
            let refs_dir = dir.join("references");
            if refs_dir.is_dir()
                && let Ok(ref_entries) = fs::read_dir(&refs_dir)
            {
                for re in ref_entries.flatten() {
                    let rp = re.path();
                    if rp.is_file()
                        && rp.extension().and_then(|e| e.to_str()) == Some("md")
                        && !rp
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| EXEMPT_ARCHIVES.contains(&n))
                    {
                        active_ref_mds.push(rp);
                    }
                }
            }
        }
    }
    skill_mds.sort();
    active_ref_mds.sort();
    manifests.sort();
    (skill_mds, active_ref_mds, manifests)
}

fn extract_relative_markdown_links(content: &str) -> Vec<String> {
    let mut links = Vec::new();
    let mut in_fenced_code = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fenced_code = !in_fenced_code;
            continue;
        }
        if in_fenced_code {
            continue;
        }
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i + 3 < bytes.len() {
            if bytes[i] == b']' && bytes[i + 1] == b'(' {
                let start = i + 2;
                if let Some(close_rel) = line[start..].find(')') {
                    let raw_target = line[start..start + close_rel].trim();
                    let target = raw_target
                        .split('#')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_matches('<')
                        .trim_matches('>');
                    let is_external = target.is_empty()
                        || target.starts_with("http://")
                        || target.starts_with("https://")
                        || target.starts_with("mailto:")
                        || target.starts_with("file://")
                        || target.starts_with("conversation://");
                    if !is_external {
                        links.push(target.to_string());
                    }
                    i = start + close_rel + 1;
                    continue;
                }
            }
            i += 1;
        }
    }
    links
}

#[test]
fn test_wt60b_agents_ssot_hygiene_links_and_tool_pin_parity()
-> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root()?;
    let (skill_mds, active_ref_mds, manifests) = collect_active_agent_files(&root);
    assert!(
        !skill_mds.is_empty(),
        "Expected active .agents/skills/*/SKILL.md files under {}",
        root.display()
    );

    // 1. Complete .agents/ zero legacy drift check (all SKILL.md, active references, and manifests)
    let mut drift_violations = Vec::new();
    for path in skill_mds
        .iter()
        .chain(active_ref_mds.iter())
        .chain(manifests.iter())
    {
        let raw = fs::read_to_string(path)?;
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        for (idx, line) in raw.lines().enumerate() {
            if is_explicitly_marked_historical_line(line) {
                continue;
            }
            for token in FORBIDDEN_ACTIVE_TOKENS {
                if line.contains(token) {
                    drift_violations
                        .push(format!("{rel}:{} contains legacy token `{token}`", idx + 1));
                }
            }
        }
    }
    assert!(
        drift_violations.is_empty(),
        "Legacy SSOT drift detected in .agents/:\n{}",
        drift_violations.join("\n")
    );

    // 2. Skill line cap (<= 150 lines) + mandatory frontmatter & core governance invariants across skills
    let mut combined_skills_text = String::new();
    for skill in &skill_mds {
        let raw = fs::read_to_string(skill)?;
        let rel = skill
            .strip_prefix(&root)
            .unwrap_or(skill)
            .to_string_lossy()
            .replace('\\', "/");
        let line_count = raw.lines().count();
        assert!(
            line_count <= MAX_SKILL_LINES,
            "`{rel}` has {line_count} lines (> {MAX_SKILL_LINES} cap)"
        );
        assert!(
            raw.contains("USE WHEN:") && raw.contains("SKIP WHEN:"),
            "`{rel}` missing mandatory USE WHEN / SKIP WHEN description markers"
        );
        combined_skills_text.push_str(&raw);
        combined_skills_text.push('\n');
    }
    for req_inv in ["harness-rust.cmd", "5442", "2PC", "L5_FAIL_CLOSED"] {
        assert!(
            combined_skills_text.contains(req_inv),
            "Lossless invariant `{req_inv}` missing across .agents/skills/*/SKILL.md"
        );
    }

    // 3. Context Hygiene guards for all 3 oversized (>20 KB) historical archives
    for (skill_rel, archive_name) in [
        (
            ".agents/skills/harness-orchestration/SKILL.md",
            "full_legacy_orchestration.md",
        ),
        (
            ".agents/skills/learning-hsm8-bridge/SKILL.md",
            "full_hsm8_learning_archive.md",
        ),
        (
            ".agents/skills/platform-code-intelligence/SKILL.md",
            "full_code_intelligence_archive.md",
        ),
    ] {
        let content = fs::read_to_string(root.join(skill_rel))?;
        assert!(
            content.contains(archive_name)
                && content.contains("StartLine")
                && content.contains("EndLine"),
            "`{skill_rel}` must guard `{archive_name}` with StartLine/EndLine Context Hygiene instructions"
        );
    }

    // 4. 100% relative markdown link integrity across all SKILL.md and active non-archive references/*.md
    let mut broken_links = Vec::new();
    for md_path in skill_mds.iter().chain(active_ref_mds.iter()) {
        let raw = fs::read_to_string(md_path)?;
        let parent = md_path
            .parent()
            .ok_or_else(|| format!("markdown parent dir missing for {}", md_path.display()))?;
        let rel = md_path
            .strip_prefix(&root)
            .unwrap_or(md_path)
            .to_string_lossy()
            .replace('\\', "/");
        for target in extract_relative_markdown_links(&raw) {
            let resolved = parent.join(&target);
            if !resolved.exists() {
                broken_links.push(format!(
                    "{rel} -> broken relative link `{target}` (resolved `{}`)",
                    resolved.display()
                ));
            }
        }
    }
    assert!(
        broken_links.is_empty(),
        "Broken relative links found in .agents/skills/:\n{}",
        broken_links.join("\n")
    );

    // 5. Tool-pin SSOT parity (`harness_flow_ci.yml` cargo-nextest@VER == NAUTILUS_PINNED_NEXTEST_VERSION)
    let ci_path = root.join(".github/workflows/harness_flow_ci.yml");
    let ci_raw = fs::read_to_string(&ci_path)?;
    let expected_pin = format!("cargo-nextest@{NAUTILUS_PINNED_NEXTEST_VERSION}");
    assert!(
        ci_raw.contains(&expected_pin),
        "CI workflow `{}` must pin `{expected_pin}` matching NAUTILUS_PINNED_NEXTEST_VERSION",
        ci_path.display()
    );
    for (idx, line) in ci_raw.lines().enumerate() {
        if let Some(pos) = line.find("cargo-nextest@") {
            let after = &line[pos + "cargo-nextest@".len()..];
            let ver: String = after
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            assert_eq!(
                ver,
                NAUTILUS_PINNED_NEXTEST_VERSION,
                "CI workflow line {} drifts from pinned nextest version: found `{ver}`, expected `{NAUTILUS_PINNED_NEXTEST_VERSION}`",
                idx + 1
            );
        }
    }

    // 5b. Central `harness/tools.toml` SSOT & GitHub Actions 40-hex SHA pinning + cooldown (`SPEC_WT61B` R1/R3)
    let tools_catalog = load_tools_catalog(&root)?;
    assert_eq!(
        tools_catalog.cargo_nextest, NAUTILUS_PINNED_NEXTEST_VERSION,
        "harness/tools.toml cargo_nextest must match NAUTILUS_PINNED_NEXTEST_VERSION"
    );
    let rust_toolchain_toml = fs::read_to_string(root.join("rust-toolchain.toml"))?;
    assert!(
        rust_toolchain_toml.contains(&format!("\"{}\"", tools_catalog.rust_toolchain)),
        "rust-toolchain.toml must match harness/tools.toml rust_toolchain `{}`",
        tools_catalog.rust_toolchain
    );
    let now_epoch_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (gha_checked, gha_violations) =
        verify_gha_workflows_pinned_and_aged(&root, &tools_catalog, now_epoch_secs)?;
    assert!(
        gha_checked > 0 && gha_violations.is_empty(),
        "CI workflow GitHub Actions SHA pinning/cooldown failed (checked={gha_checked}):\n{}",
        gha_violations.join("\n")
    );

    // 6. `.config/nextest.toml` ([profile.mutants] + fail-fast = true) and `.cargo/mutants.toml` safety invariants
    let nextest_toml = fs::read_to_string(root.join(".config/nextest.toml"))?;
    let mutants_section_start = nextest_toml
        .find("[profile.mutants]")
        .ok_or(".config/nextest.toml must define [profile.mutants]")?;
    let mutants_section = &nextest_toml[mutants_section_start..];
    assert!(
        mutants_section.contains("fail-fast = true"),
        ".config/nextest.toml [profile.mutants] must enable `fail-fast = true`"
    );
    assert!(
        nextest_toml.contains("[test-groups]") && nextest_toml.contains("subprocess-tests"),
        ".config/nextest.toml must define [test-groups] subprocess-tests"
    );

    let mutants_toml = fs::read_to_string(root.join(".cargo/mutants.toml"))?;
    assert!(
        mutants_toml.contains("cap_lints = true")
            && mutants_toml.contains("timeout_multiplier")
            && mutants_toml.contains("minimum_test_timeout"),
        ".cargo/mutants.toml must configure cap_lints, timeout_multiplier, and minimum_test_timeout"
    );
    for line in mutants_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        for forbidden_exclude in [
            "validate_",
            "verify_",
            "audit_",
            "check_",
            "sanitize_",
            "fail_closed",
        ] {
            assert!(
                !lower.contains(forbidden_exclude),
                ".cargo/mutants.toml must NEVER exclude safety guard `{forbidden_exclude}` (found in `{trimmed}`)"
            );
        }
    }
    // 7. Cross-Repo Rust Lint & Toolchain SSOT parity (`SPEC_WT62B` R1/R2)
    let lint_rep = verify_lint_ssot_for_repo(&root, &root)?;
    assert!(
        lint_rep.rust_lints_verified >= 5
            && lint_rep.clippy_lints_verified >= 23
            && lint_rep.cooldown_days_verified >= 14,
        "Cross-repo Lint SSOT report below baseline floor: {lint_rep:?}"
    );
    Ok(())
}
