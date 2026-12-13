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
        Self {
            docker_container: env_non_empty("HARNESS_PG_CONTAINER")
                .unwrap_or_else(|| "nautilus-rust-v2-postgres".to_string()),
            host: env_non_empty("HARNESS_PG_HOST").unwrap_or_else(|| "127.0.0.1".to_string()),
            port: env_port("HARNESS_PG_PORT", 5442),
            user: env_non_empty("HARNESS_PG_USER").unwrap_or_else(|| "nautilus_user".to_string()),
            database: env_non_empty("HARNESS_PG_DB")
                .unwrap_or_else(|| "nautilus_trading_v2_clean".to_string()),
            dbtest_trading_port: env_port("HARNESS_DBTEST_TRADING_PORT", 5433),
            dbtest_ticks_port: env_port("HARNESS_DBTEST_TICKS_PORT", 5434),
        }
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
        let project_id = detect_project_id(&main_root).to_string();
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

        let vault_root = env_non_empty("HARNESS_VAULT_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(default_vault_root()));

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

/// Single runtime configuration object constructed once at CLI startup and passed downward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessRuntimeConfig {
    /// Repository & cross-repo path context.
    pub repo: RepoContext,
    /// PostgreSQL & DBTest coordinates.
    pub pg: PgConnectionConfig,
    /// Active authoritative state backend (`Postgres` in prod, `FileOnly` in temp/E2E mode).
    pub state_backend: StateBackend,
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
        let pg = PgConnectionConfig::from_env();
        let state_backend = resolve_state_backend(&repo.repo_root, &repo.main_root);
        Self {
            repo,
            pg,
            state_backend,
        }
    }

    /// Validates fail-closed runtime configuration bounds (non-empty project ID, host, and port > 0).
    pub fn validate(&self) -> Result<(), String> {
        if self.repo.project_id.trim().is_empty() {
            return Err("project_id must be non-empty".to_string());
        }
        if self.pg.host.trim().is_empty() || self.pg.port == 0 {
            return Err("PostgreSQL host and port must be configured (> 0)".to_string());
        }
        Ok(())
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

/// Resolves the authoritative `StateBackend` from `HARNESS_STATE_BACKEND` or temp-dir isolation rules.
pub fn resolve_state_backend(repo_root: &Path, main_root: &Path) -> StateBackend {
    if let Some(raw) = env_non_empty("HARNESS_STATE_BACKEND") {
        let normalized = raw.to_ascii_lowercase();
        if normalized == "file" || normalized == "file_only" || normalized == "fileonly" {
            return StateBackend::FileOnly;
        }
        if normalized == "postgres" || normalized == "pg" {
            return StateBackend::Postgres;
        }
    }
    let tmp = std::env::temp_dir();
    if repo_root.starts_with(&tmp) || main_root.starts_with(&tmp) {
        StateBackend::FileOnly
    } else {
        StateBackend::Postgres
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_port(key: &str, default_port: u16) -> u16 {
    env_non_empty(key)
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(default_port)
}

fn normalize_path_key(path: &Path) -> String {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    canonical
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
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
}
