//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Library crate spine exposing decomposed Functional Core / Imperative Shell Harness OS modules
//! @q2_coupling: Upstream(crates/nautilus-rust-harness/src/main.rs, tests/lifecycle_e2e_test.rs) -> Downstream(config, domain, git_worktree, universal_gates, and extracted subsystem modules)
//! @q3_bounds: Zero new external dependencies; compiler-enforced lint denies across all workspace modules
//! @q4_test: crates/nautilus-rust-harness/src/domain.rs::test_domain_lifecycle_state_and_proof_invariants

#![cfg_attr(
    test,
    allow(
        clippy::panic_in_result_fn,
        clippy::redundant_clone,
        unused_qualifications
    )
)]

/// Archify interactive HTML architecture atlas compiler.
pub mod archify_html_compiler;
/// Dual-mode Living Architecture SSOT persistence (`PostgreSQL :5442` & `FileOnly` tombstones) and graph freshness reader.
pub mod architecture_db_sync;
/// Declarative `ast-grep` AST policy engine, `--promote-policy` Tricorder dry-run, and per-file mutation cache I/O.
pub mod ast_policy_gate;
/// Tamper-proof cross-model adversarial C3 Evaluator runner and `ReviewerAttestationReceiptV2` gate.
pub mod c3_evaluator;
/// Universal Aerospace CIA Boundaries 3–6 adapters (Configs, `:8089`/Telegram, Wire/WAL/Redis, Doct SSOT).
pub mod cia_boundary_adapters;
/// Universal Aerospace CIA Engine imperative adapter (`sqlparser` DDL, `syn` Rust SQL/ICD edges, `pg_depend`, `--impact-check`, Gates A & B).
pub mod cia_gate;
/// Centralized startup configuration, repository context, and storage backend resolution.
pub mod config;
/// Living Architecture Doct scanner, link verifier, and Markdown/HTML atlas synchronization.
pub mod doct_scanner;
/// Pure zero-I/O domain state machine, cryptographic proofs, and fail-closed gate evaluators.
pub mod domain;
/// Pure-std fail-closed error and diagnostic sanitizer stripping inline credentials, tokens, PEM keys, and HTML bloat.
pub mod error_sanitizer;
/// Machine-enforced 4-state PG `harness.escalations` lifecycle (`RC-5`), AC build/exec split (`RC-4`), and diamond-merge provenance (`RC-6`).
pub mod escalation_gate;
/// Single Git and Worktree adapter for `--git-common-dir`, readiness guards, and merge ancestry.
pub mod git_worktree;
/// Two-layer Aerospace STPA/FMEA Stage-0 Pre-Flight, `--eval-harness` regression suite, rule retirement advisor, and `--prune-releases` hygiene.
pub mod harness_eval_suite;
/// Closed-loop factory learning engine spine (`json_agg` PG `:5442` ledger export, fail-closed JIT contract injection, graduation).
pub mod learning_loop_engine;
/// Runtime registry, learning loop scorecards, cross-project governance sync, and release packaging.
pub mod learning_release;
/// Canonical single-path Harness lifecycle state engine (`prepare`, `close-prepare`, `owner-sign`, `cicd`, `seal`, `pipeline`, `reconcile`).
pub mod lifecycle;
/// Frozen acceptance tests (`--freeze-tests`), incremental diff mutation gate (`cargo-mutants` + `nextest`), and atomic scope cap.
pub mod mutation_freeze_gate;
/// Fail-closed GitHub Actions diff mutation offload verifier (`HARNESS_MUTATION_OFFLOAD`) and CI receipt emitter (`--emit-mutation-ci-receipt`).
pub mod mutation_offload_gate;
/// Single-authority PostgreSQL/FileOnly StateStore, unified PgExecutor, and card provisioning.
pub mod pg_store;
/// Canonical single-flow file-backed subprocess I/O runner and RAII temp-dir cleanup guard.
pub mod process_io;
/// Quality audit, execution contract binding, cognitive watchdog, and C3 reviewer attestation gates.
pub mod quality_audit;
/// Runtime DBTest canary, CI/CD verification, and bounded SQL/runtime hygiene probes.
pub mod runtime_gates;
/// R1 Staging E2E bounded runtime soak gate (`15..=20s`) for downstream trading repositories.
pub mod runtime_soak_gate;
/// Semantic anti-regression scanners, brace-depth cfg(test) tracking, SSOT uniqueness, and surviving sibling literal detection.
pub mod semantic_gates;
/// Pure-std `harness/tools.toml` SSOT catalog, `Cargo.lock` cooldown verifier, and GitHub Actions 40-hex SHA pinning gate.
pub mod supply_chain_gate;
/// Real rubric/tech-debt telemetry, Always-On budget SSOT & session binding.
pub mod telemetry_soak_gate;
/// Domain-agnostic universal engineering quality gates and local Rust verification suite.
pub mod universal_gates;
/// Pure-Rust ChaCha20 AK Vault encryption and Ed25519 Owner trust-anchor verification.
pub mod vault_crypto;

pub use crate::doct_scanner::RustFileDoctRecord;
pub use crate::git_worktree::resolve_main_root as resolve_project_main_root;
