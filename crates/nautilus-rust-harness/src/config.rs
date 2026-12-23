//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Centralized startup configuration, RepoContext, PostgreSQL coordinates, and StateBackend resolution for Harness OS
//! @q2_coupling: Upstream(main.rs CLI args, process env) -> Downstream(git_worktree.rs, pg_store.rs, doct_scanner.rs, runtime_gates.rs, lifecycle.rs, learning_release.rs)
//! @q3_bounds: Valid ports in 1..=65535; HARNESS_STATE_BACKEND strict allowlist (postgres|file); temp repos default to FileOnly to prevent live DB contamination
//! @q4_test: crates/nautilus-rust-harness/src/config.rs::test_runtime_config_backend_and_repo_context

use crate::git_worktree;
use std::path::{Path, PathBuf};

/// Explicit storage backend governing where authoritative Worktree state lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateBackend {
    /// Production SSOT backed directly by PostgreSQL `:5442` (`harness.worktree_cards`).
    Postgres,
    /// Isolated file-only mode (`main_root/docs/reports/worktree_harness_state.json`) for offline/E2E tests.
    FileOnly,
}

/// Centralized PostgreSQL & isolated DBTest coordinates parsed once at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgConnectionConfig {
    /// Docker container name hosting the primary Harness PostgreSQL instance.
    pub docker_container: String,
    /// PostgreSQL host address for local `psql` fallback.
    pub host: String,
    /// Primary Harness PostgreSQL port (default `5442`).
    pub port: u16,
    /// PostgreSQL username (default `nautilus_user`).
    pub user: String,
    /// Primary Harness database name (default `nautilus_trading_v2_clean`).
    pub database: String,
    /// Isolated DBTest trading database port (default `5433`).
    pub dbtest_trading_port: u16,
    /// Isolated DBTest ticks database port (default `5434`).
    pub dbtest_ticks_port: u16,
}

impl PgConnectionConfig {
    /// Parses PostgreSQL connection settings once from process environment variables with safe defaults.
    pub fn from_env() -> Self {
        Self::from_env_checked().0
    }

    /// Parses PostgreSQL connection settings and collects any invalid/zero port override errors (`L5_FAIL_CLOSED`).
    pub fn from_env_checked() -> (Self, Vec<String>) {
        let mut errors = Vec::new();
        let port = env_port_checked("HARNESS_PG_PORT", 5442, &mut errors);
        let dbtest_trading_port =
            env_port_checked("HARNESS_DBTEST_TRADING_PORT", 5433, &mut errors);
        let dbtest_ticks_port = env_port_checked("HARNESS_DBTEST_TICKS_PORT", 5434, &mut errors);
        (
            Self {
                docker_container: env_non_empty("HARNESS_PG_CONTAINER")
                    .unwrap_or_else(|| "nautilus-rust-v2-postgres".to_string()),
                host: env_non_empty("HARNESS_PG_HOST").unwrap_or_else(|| "127.0.0.1".to_string()),
                port,
                user: env_non_empty("HARNESS_PG_USER")
                    .unwrap_or_else(|| "nautilus_user".to_string()),
                database: env_non_empty("HARNESS_PG_DB")
                    .unwrap_or_else(|| "nautilus_trading_v2_clean".to_string()),
                dbtest_trading_port,
                dbtest_ticks_port,
            },
            errors,
        )
    }
}

/// Resolved repository & cross-repo workspace context derived once at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoContext {
    /// Active working tree or `--repo-root` directory being operated on.
    pub repo_root: PathBuf,
    /// Canonical main repository root resolved via `git rev-parse --git-common-dir`.
    pub main_root: PathBuf,
    /// Canonical project scope (`harness-flow`, `nautilus-rust-v2`, or repo slug).
    pub project_id: String,
    /// Whether this repository is the standalone Harness OS repository (`harness-flow`).
    pub is_harness_flow: bool,
    /// Whether `repo_root` is an isolated git worktree rather than `main_root`.
    pub is_worktree: bool,
    /// Path to frozen legacy Python baseline (`D:\nautilus-v2`, read-only).
    pub legacy_python_root: PathBuf,
    /// Path to standalone Harness OS root (`D:\harness-flow`).
    pub harness_flow_root: PathBuf,
    /// Path to default managed Rust trading workspace (`D:\nautilus-rust-v2`).
    pub nautilus_rust_root: PathBuf,
    /// Path to centralized AK Vault directory (`D:\vault`).
    pub vault_root: PathBuf,
}

impl RepoContext {
    /// Builds a `RepoContext` for the given `repo_root` and current environment.
    pub fn from_repo_root(repo_root: PathBuf) -> Self {
        let main_root = git_worktree::resolve_main_root(&repo_root);
        let project_id = detect_project_slug(&main_root);
        let is_harness_flow = project_id == "harness-flow";
        let is_worktree = normalize_path_key(&repo_root) != normalize_path_key(&main_root);

        let harness_flow_root = env_non_empty("HARNESS_FLOW_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if is_harness_flow {
                    main_root.clone()
                } else {
                    PathBuf::from(default_harness_flow_root())
                }
            });

        let legacy_python_root = env_non_empty("HARNESS_LEGACY_PYTHON_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(default_legacy_python_root()));

        let nautilus_rust_root = env_non_empty("HARNESS_NAUTILUS_RUST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if !is_harness_flow && project_id == "nautilus-rust-v2" {
                    main_root.clone()
                } else {
                    PathBuf::from(default_nautilus_rust_root())
                }
            });

        let vault_root = resolve_vault_root_dir();

        Self {
            repo_root,
            main_root,
            project_id,
            is_harness_flow,
            is_worktree,
            legacy_python_root,
            harness_flow_root,
            nautilus_rust_root,
            vault_root,
        }
    }

    /// Returns the single authoritative derived JSON state path on `main_root` (never inside `.worktrees/*`).
    pub fn main_state_json_path(&self) -> PathBuf {
        self.main_root
            .join("docs")
            .join("reports")
            .join("worktree_harness_state.json")
    }

    /// Returns the canonical `TRACE_REGISTRY.md` path on `main_root`.
    pub fn main_trace_registry_path(&self) -> PathBuf {
        self.main_root
            .join("docs")
            .join("traces")
            .join("TRACE_REGISTRY.md")
    }

    /// Returns the centralized runtime registry path inside `harness_flow_root`.
    pub fn runtime_registry_path(&self) -> PathBuf {
        self.harness_flow_root
            .join("harness")
            .join("config")
            .join("rust_runtime_registry.json")
    }

    /// Returns the centralized releases directory inside `harness_flow_root`.
    pub fn releases_dir(&self) -> PathBuf {
        self.harness_flow_root.join("bin").join("releases")
    }

    /// Returns the centralized Harness inbox escalations ledger path.
    pub fn escalations_inbox_path(&self) -> PathBuf {
        self.harness_flow_root
            .join("docs")
            .join("traces")
            .join("HARNESS_INBOX_ESCALATIONS.md")
    }

    /// Returns the canonical display root formatted with forward slashes for Markdown/URI generation.
    pub fn display_root_uri(&self) -> String {
        self.main_root.to_string_lossy().replace('\\', "/")
    }
}

/// Returns `true` when `repo_root` owns Control-Plane policy files (`harness/**`):
/// either `repo_root` equals `control_plane_root` (Control Plane `main` or self-contained temp repo),
/// lives under `control_plane_root/.worktrees/` (Control Plane worktree), or identifies as `harness-flow`.
fn is_control_plane_policy_owner(repo_root: &Path, control_plane_root: &Path) -> bool {
    let repo_key = normalize_path_key(repo_root);
    let cp_key = normalize_path_key(control_plane_root);
    repo_key == cp_key
        || repo_key.starts_with(&format!("{cp_key}/.worktrees/"))
        || detect_project_id(repo_root) == "harness-flow"
}

/// Resolves a Control-Plane-owned Harness policy file (`harness/tools.toml` or
/// `harness/config/lint_ssot_baseline.toml`) under DO-330 Zero-Copy Control Plane (`SPEC_WT68` R1).
/// - When `repo_root` is the Control Plane (main, worktree, or self-contained test where
///   `repo_root == control_plane_root`), checks `repo_root` first (`symlink_metadata().is_ok()`),
///   falling back to `control_plane_root` ONLY when no local path entry exists so corrupt local
///   non-file / broken symlink entries fail closed.
/// - When `repo_root` is a downstream repo (e.g., `nautilus-rust-v2`), ALWAYS resolves strictly to
///   `control_plane_root.join(rel_path)` so a rogue downstream `harness/` copy can never override
///   Control Plane SSOT policy.
pub fn resolve_control_plane_policy_file(
    repo_root: &Path,
    control_plane_root: &Path,
    rel_path: &str,
) -> PathBuf {
    if is_control_plane_policy_owner(repo_root, control_plane_root) {
        let local = repo_root.join(rel_path);
        if local.symlink_metadata().is_ok() {
            return local;
        }
    }
    control_plane_root.join(rel_path)
}

/// Single runtime configuration object constructed once at CLI startup and passed downward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessRuntimeConfig {
    /// Repository & cross-repo path context.
    pub repo: RepoContext,
    /// PostgreSQL & DBTest coordinates.
    pub pg: PgConnectionConfig,
    /// Active authoritative state backend (`Postgres` in prod, `FileOnly` in temp/E2E mode).
    pub state_backend: StateBackend,
    /// Environment parsing / validation errors captured at startup for fail-closed `validate()`.
    pub config_errors: Vec<String>,
}

impl HarnessRuntimeConfig {
    /// Constructs runtime configuration from CLI arguments and environment variables.
    pub fn from_args(args: &[String]) -> Self {
        let repo_root = get_arg_value(args, "--repo-root")
            .map(PathBuf::from)
            .unwrap_or_else(resolve_default_repo_root);
        Self::for_repo_root(repo_root)
    }

    /// Constructs runtime configuration for an explicit repository root path.
    pub fn for_repo_root(repo_root: PathBuf) -> Self {
        let repo = RepoContext::from_repo_root(repo_root);
        let (pg, mut config_errors) = PgConnectionConfig::from_env_checked();
        let (state_backend, backend_err) =
            resolve_state_backend_checked(&repo.repo_root, &repo.main_root);
        if let Some(err) = backend_err {
            config_errors.push(err);
        }
        Self {
            repo,
            pg,
            state_backend,
            config_errors,
        }
    }

    /// Validates fail-closed runtime configuration bounds (env overrides, project ID, host, and ports > 0).
    pub fn validate(&self) -> Result<(), String> {
        let mut errs = self.config_errors.clone();
        if self.repo.project_id.trim().is_empty() {
            errs.push("project_id must be non-empty".to_string());
        }
        if self.pg.host.trim().is_empty() {
            errs.push("PostgreSQL host must be non-empty".to_string());
        }
        if self.pg.port == 0 {
            errs.push("HARNESS_PG_PORT must be > 0".to_string());
        }
        if self.pg.dbtest_trading_port == 0 {
            errs.push("HARNESS_DBTEST_TRADING_PORT must be > 0".to_string());
        }
        if self.pg.dbtest_ticks_port == 0 {
            errs.push("HARNESS_DBTEST_TICKS_PORT must be > 0".to_string());
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }
}

/// Extracts the value immediately following a CLI `--flag` token.
pub fn get_arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|idx| args.get(idx + 1))
        .cloned()
}

/// Resolves the repository root from the current working directory (or fallback workspace root).
pub fn resolve_default_repo_root() -> PathBuf {
    if let Ok(cwd) = std::env::current_dir()
        && (cwd.join("crates").exists() || cwd.join("docs").exists() || cwd.join(".git").exists())
    {
        return cwd;
    }
    PathBuf::from(default_nautilus_rust_root())
}

/// Auto-detects the canonical project identifier (`harness-flow` or `nautilus-rust-v2`) from a repository root.
pub fn detect_project_id(repo_root: &Path) -> &'static str {
    if repo_root
        .join("crates")
        .join("nautilus-rust-harness")
        .join("Cargo.toml")
        .exists()
    {
        return "harness-flow";
    }
    let lowered = repo_root.to_string_lossy().to_ascii_lowercase();
    if lowered.contains("harness-flow") {
        "harness-flow"
    } else {
        "nautilus-rust-v2"
    }
}

/// Resolves the canonical project slug for any repository root (`HARNESS_PROJECT_ID` ->
/// `harness-flow` -> `nautilus-rust-v2` -> sanitized directory name) without misclassifying unknown repos.
pub fn detect_project_slug(repo_root: &Path) -> String {
    if let Some(explicit) = env_non_empty("HARNESS_PROJECT_ID") {
        return explicit;
    }
    if repo_root
        .join("crates")
        .join("nautilus-rust-harness")
        .join("Cargo.toml")
        .exists()
    {
        return "harness-flow".to_string();
    }
    let lowered = repo_root.to_string_lossy().to_ascii_lowercase();
    if lowered.contains("harness-flow") {
        return "harness-flow".to_string();
    }
    if repo_root
        .join("crates")
        .join("module-b-strategy-core")
        .join("Cargo.toml")
        .exists()
        || lowered.contains("nautilus-rust-v2")
    {
        return "nautilus-rust-v2".to_string();
    }
    let normalized = repo_root.to_string_lossy().replace('\\', "/");
    if let Some(name) = normalized
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
    {
        let slug: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let trimmed = slug.trim_matches('-');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown-repo".to_string()
}

/// Resolves the single authoritative AK Vault root directory (`HARNESS_VAULT_ROOT` or default `D:\vault`).
pub fn resolve_vault_root_dir() -> PathBuf {
    env_non_empty("HARNESS_VAULT_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default_vault_root()))
}

/// Resolves the local observability HTTP probe port (`HARNESS_OBSERVABILITY_PORT`, default `8089`, `1..=65535`).
pub fn resolve_observability_port() -> u16 {
    env_non_empty("HARNESS_OBSERVABILITY_PORT")
        .and_then(|raw| parse_port_str("HARNESS_OBSERVABILITY_PORT", &raw).ok())
        .unwrap_or(8089)
}

/// Strictly parses a `HARNESS_STATE_BACKEND` raw string (`L5_FAIL_CLOSED`).
pub fn parse_state_backend_str(raw: &str) -> Result<StateBackend, String> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "file" | "file_only" | "fileonly" => Ok(StateBackend::FileOnly),
        "postgres" | "pg" => Ok(StateBackend::Postgres),
        other => Err(format!(
            "Invalid HARNESS_STATE_BACKEND `{other}`: expected postgres|pg|file|file_only|fileonly"
        )),
    }
}

/// Strictly parses a TCP port string in `1..=65535` (`L5_FAIL_CLOSED`).
pub fn parse_port_str(key: &str, raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    match trimmed.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(format!(
            "Invalid {key} `{trimmed}`: expected integer port in 1..=65535"
        )),
    }
}

/// Resolves the authoritative `StateBackend` from `HARNESS_STATE_BACKEND` or temp-dir isolation rules.
pub fn resolve_state_backend(repo_root: &Path, main_root: &Path) -> StateBackend {
    resolve_state_backend_checked(repo_root, main_root).0
}

fn resolve_state_backend_checked(
    repo_root: &Path,
    main_root: &Path,
) -> (StateBackend, Option<String>) {
    let mut err_opt = None;
    if let Some(raw) = env_non_empty("HARNESS_STATE_BACKEND") {
        match parse_state_backend_str(&raw) {
            Ok(backend) => return (backend, None),
            Err(err) => err_opt = Some(err),
        }
    }
    let tmp = std::env::temp_dir();
    let default_backend = if repo_root.starts_with(&tmp) || main_root.starts_with(&tmp) {
        StateBackend::FileOnly
    } else {
        StateBackend::Postgres
    };
    (default_backend, err_opt)
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_port_checked(key: &str, default_port: u16, errors: &mut Vec<String>) -> u16 {
    if let Some(raw) = env_non_empty(key) {
        match parse_port_str(key, &raw) {
            Ok(p) => return p,
            Err(err) => {
                errors.push(err);
                return 0;
            }
        }
    }
    default_port
}

fn normalize_path_key(path: &Path) -> String {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let normalized = canonical.to_string_lossy().replace('\\', "/");
    let stripped = normalized
        .strip_prefix("//?/UNC/")
        .map(|rest| format!("//{rest}"))
        .unwrap_or_else(|| {
            normalized
                .strip_prefix("//?/")
                .unwrap_or(&normalized)
                .to_string()
        });
    stripped.trim_end_matches('/').to_ascii_lowercase()
}

fn default_harness_flow_root() -> &'static str {
    r"D:\harness-flow"
}

fn default_nautilus_rust_root() -> &'static str {
    r"D:\nautilus-rust-v2"
}

fn default_legacy_python_root() -> &'static str {
    r"D:\nautilus-v2"
}

fn default_vault_root() -> &'static str {
    r"D:\vault"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_runtime_config_backend_and_repo_context() {
        let tmp_repo = std::env::temp_dir().join("wt39_cfg_repo_test");
        let cfg = HarnessRuntimeConfig::for_repo_root(tmp_repo.clone());
        assert_eq!(cfg.state_backend, StateBackend::FileOnly);
        assert_eq!(cfg.pg.port, 5442);
        assert_eq!(cfg.pg.dbtest_trading_port, 5433);
        assert_eq!(cfg.pg.dbtest_ticks_port, 5434);
        assert_eq!(
            cfg.repo.main_state_json_path(),
            cfg.repo
                .main_root
                .join("docs")
                .join("reports")
                .join("worktree_harness_state.json")
        );
        assert!(!cfg.repo.is_worktree);

        let args = vec![
            "nautilus-rust-harness".to_string(),
            "--repo-root".to_string(),
            tmp_repo.to_string_lossy().to_string(),
        ];
        assert_eq!(
            get_arg_value(&args, "--repo-root"),
            Some(tmp_repo.to_string_lossy().to_string())
        );
    }

    #[test]
    fn test_detect_project_id_distinguishes_harness_and_nautilus() {
        assert_eq!(
            detect_project_id(Path::new(r"D:\harness-flow\.worktrees\wt39-test")),
            "harness-flow"
        );
        assert_eq!(
            detect_project_id(Path::new(r"D:\nautilus-rust-v2")),
            "nautilus-rust-v2"
        );
    }

    #[test]
    fn test_config_validate_fails_closed_on_invalid_backend_and_zero_port() {
        assert!(parse_state_backend_str("sqlite").is_err());
        assert_eq!(parse_state_backend_str("FILE"), Ok(StateBackend::FileOnly));
        assert_eq!(parse_state_backend_str("pg"), Ok(StateBackend::Postgres));
        assert!(parse_port_str("HARNESS_PG_PORT", "0").is_err());
        assert!(parse_port_str("HARNESS_PG_PORT", "abc").is_err());
        assert_eq!(parse_port_str("HARNESS_PG_PORT", "5442"), Ok(5442));

        let tmp_repo = std::env::temp_dir().join("wt40_cfg_fail_closed_test");
        let mut cfg = HarnessRuntimeConfig::for_repo_root(tmp_repo);
        assert!(cfg.validate().is_ok());

        cfg.pg.port = 0;
        let err_zero = cfg.validate().err().unwrap_or_default();
        assert!(err_zero.contains("HARNESS_PG_PORT"));

        cfg.pg.port = 5442;
        if let Err(err) = parse_state_backend_str("invalid_backend") {
            cfg.config_errors.push(err);
        }
        let err_backend = cfg.validate().err().unwrap_or_default();
        assert!(err_backend.contains("HARNESS_STATE_BACKEND"));
    }

    #[test]
    fn test_wt48_normalize_path_key_strips_windows_verbatim_prefix() {
        let verbatim = Path::new(r"\\?\D:\harness-flow\");
        let plain = Path::new(r"D:\harness-flow");
        assert_eq!(normalize_path_key(verbatim), "d:/harness-flow");
        assert_eq!(normalize_path_key(verbatim), normalize_path_key(plain));
    }

    #[test]
    fn test_wt49_config_project_slug_vault_root_and_observability_port() {
        assert_eq!(
            detect_project_slug(Path::new(r"D:\harness-flow")),
            "harness-flow"
        );
        assert_eq!(
            detect_project_slug(Path::new(r"D:\nautilus-rust-v2")),
            "nautilus-rust-v2"
        );
        assert_eq!(
            detect_project_slug(Path::new(r"C:\repos\My Custom Repo")),
            "my-custom-repo"
        );
        assert!(!resolve_vault_root_dir().as_os_str().is_empty());
        assert!(resolve_observability_port() > 0);
    }

    #[test]
    fn test_wt68_resolve_control_plane_policy_file_local_first_and_fallback() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "wt68_policy_resolver_{}_{nanos}",
            std::process::id()
        ));
        if root.exists() {
            assert!(std::fs::remove_dir_all(&root).is_ok());
        }
        assert!(
            !root.exists(),
            "unique per-invocation temp dir must not collide"
        );
        let downstream_root = root.join("downstream");
        let cp_root = root.join("harness-flow");
        let repo_root = cp_root.join(".worktrees").join("wt68");
        assert!(std::fs::create_dir_all(cp_root.join("harness/config")).is_ok());
        assert!(std::fs::create_dir_all(&downstream_root).is_ok());
        assert!(std::fs::create_dir_all(&repo_root).is_ok());

        let rel = "harness/config/lint_ssot_baseline.toml";
        let cp_file = cp_root.join(rel);
        assert!(std::fs::write(&cp_file, "# control plane\n").is_ok());

        // 1. Downstream repo (with or without a rogue local `harness/` file) MUST ALWAYS resolve to Control Plane SSOT
        assert_eq!(
            resolve_control_plane_policy_file(&downstream_root, &cp_root, rel),
            cp_file
        );
        let rogue_downstream_file = downstream_root.join(rel);
        assert!(std::fs::create_dir_all(downstream_root.join("harness/config")).is_ok());
        assert!(std::fs::write(&rogue_downstream_file, "# rogue downstream override\n").is_ok());
        assert_eq!(
            resolve_control_plane_policy_file(&downstream_root, &cp_root, rel),
            cp_file
        );

        // 1b. Control Plane worktree without local policy falls back to Control Plane main SSOT
        assert_eq!(
            resolve_control_plane_policy_file(&repo_root, &cp_root, rel),
            cp_file
        );

        // 2. When local file exists in a Control Plane worktree, local path takes precedence
        let local_file = repo_root.join(rel);
        assert!(std::fs::create_dir_all(repo_root.join("harness/config")).is_ok());
        assert!(std::fs::write(&local_file, "# local override\n").is_ok());
        assert_eq!(
            resolve_control_plane_policy_file(&repo_root, &cp_root, rel),
            local_file
        );

        // 3. Corrupt local non-file entry (e.g. directory) in Control Plane worktree MUST return local path (fail closed, no silent fallback)
        assert!(std::fs::remove_file(&local_file).is_ok());
        assert!(std::fs::create_dir_all(&local_file).is_ok());
        assert_eq!(
            resolve_control_plane_policy_file(&repo_root, &cp_root, rel),
            local_file
        );

        assert!(std::fs::remove_dir_all(&root).is_ok());
    }
}
