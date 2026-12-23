---
id: SPEC_WT69_CONCISE_EVIDENCE_USER_MONITOR_TABLE
module: nautilus_rust_harness
pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES, P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-69
status: READY_FOR_WT69
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - docs/specs/SPEC_WT69_CONCISE_EVIDENCE_USER_MONITOR_TABLE.md
  - docs/plans/PLAN_WT69_CONCISE_EVIDENCE_USER_MONITOR_TABLE.md
created_at: 2026-12-23
updated_at: 2026-12-23
commit_binding: dd54ec8
---

# SPEC_WT69 — Concise Inline-Evidence User Monitor Table (`NRH-2.0.6`)

- **1:1 Implementation Plan**: [`PLAN_WT69_CONCISE_EVIDENCE_USER_MONITOR_TABLE.md`](../plans/PLAN_WT69_CONCISE_EVIDENCE_USER_MONITOR_TABLE.md)
- **Baseline**: `D:\harness-flow` `main` (`NRH-2.0.5`), targeting patch release **`NRH-2.0.6`**.
- **Atomic Scope**: `3` Rust source files (`lifecycle.rs`, `quality_audit.rs`, `c3_evaluator.rs`) + `2` SPEC/PLAN docs (`5 <= 10` governed files, `0` waivers, `0` new external crates, `0` pre-existing test mutations).

---

## 1. Empirical Root Cause

In `--close-prepare` (`lifecycle.rs:777-814`), the 7-item `BẢNG GIÁM SÁT TOÀN DIỆN CHO USER` printed summary labels without inline machine proof, causing two concrete problems:
1. **Misleading DBTest boolean**: When `requires_db_test=false`, `is_dbtest_valid_for()` returns `true` (meaning "not blocked"), so the table printed `requires_db_test=false | dbtest_verified=true` while `--complete-seal` printed `DBTest Verified: false`.
2. **Opaque summary labels**: Items 3–7 hid already-computed machine evidence (Layer 1–5 finding counts, Living Doct link count, Tier-3 stub/assertion totals, Watchdog step & transcript binding, actual SHA-256 of `NEXT_AGENT_HANDOVER_BRIEF.md` instead of static `"synced"`, and C3 `reviewed_head_sha` / `P0/P1/P2` / `hmac=VALID` receipt proof).

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT69-01` — Propagate Real Finding Counts on `QualityAuditOutcome` (`crates/nautilus-rust-harness/src/quality_audit.rs`)**:
   - Extend `QualityAuditOutcome` with `verified_count`, `degraded_count`, `unverified_count`, and `blocked_count` populated directly from `AuditFindingsReport`.
2. **`REQ-WT69-02` — Inline Cryptographic Proof in C3 Gate Status (`crates/nautilus-rust-harness/src/c3_evaluator.rs`)**:
   - Update `audit_reviewer_attestation_gate_with_vault_root` verified return string (preserving `starts_with("VERIFIED (C3_ARBITER")` compatibility) to include short `head=<7-hex>`, `P0/P1=<n>, P2=<m>`, `hmac=VALID`, and `docs/reports/reviewer_attestation_<wt>.json`.
3. **`REQ-WT69-03` — Concise Inline-Evidence Monitor Formatter & Complete-Seal DBTest Parity (`crates/nautilus-rust-harness/src/lifecycle.rs`)**:
   - Introduce a cohesive, pure formatter for items 2–7 preserving all existing section headers (`test_e2e_t3_close_prepare_and_pipeline_pass1_parity` invariant):
     - **Item 2 (`DBTEST`)**: `SKIPPED (requires_db_test=false)` when not required; `PASS (tree=<7-hex>, head=<7-hex>, docs/reports/dbtest_canary_<wt>.json)` when required & valid; `FAIL (missing/stale proof for tree=<7-hex>)` when required & invalid.
     - **Item 3 (`LOCAL CI PARITY`)**: `PASS|FAIL | checks=<verified> ok, <blocked> blocked, <unverified> unverified | doct=<links> links | docs/reports/audit_findings_<wt>.json`.
     - **Item 4 (`TIER 3`)**: `<tier3>/<total> files (stubs=<stubs>, assertions=<assertions>) | docs/reports/migration_audit_summary.json`.
     - **Item 5 (`C_h`)**: `<c_h:.4> (<verdict>) | steps=<steps>, loop=<s_loop:.2>, err=<s_err:.2>, churn=<s_churn:.2> | transcript=<BOUND|NONE_DETECTED>`.
     - **Item 6 (`LEARNING & HANDOVER`)**: `+<new_lessons> bài học mới | docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md (sha256=<8-hex>)` computed via `vault_crypto::compute_sha256_hex` from the actual file on disk (or `MISSING` if absent).
     - **Item 7 (`REVIEWER ATTESTATION GATE`)**: prints the enriched `reviewer_gate_status`.
   - In `--complete-seal` summary (`lifecycle.rs`), print `SKIPPED (not_required)` when `!requires_db_test`, `VERIFIED (tree=<7-hex>)` when verified, and `UNVERIFIED` otherwise.

---

## 3. Acceptance Criteria

- **`AC-WT69-01`**: Unit test `test_wt69_concise_user_monitor_table_evidence_and_dbtest_skipped_vs_pass` verifies every single line (items 2–7) across `SKIPPED`/`PASS`/`FAIL` DBTest states, real `sha256=` vs `MISSING` handover digest, `BOUND` vs `NONE_DETECTED` transcript, and finding/link/stub/assertion counts.
- **`AC-WT69-02`**: All existing E2E and unit tests (`test_e2e_t3_close_prepare_and_pipeline_pass1_parity`, `test_wt55_c3_evaluator_v2_gate_and_clean_bundle_invariants`, `test_t7_structural_anti_debt_line_ceilings_and_workspace_lints`) PASS with ZERO assertions modified.
- **`AC-WT69-03`**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --no-fail-fast`, `--sync --verify`, `--verify-halt-gates`, C3 review, and GitHub Actions CI all PASS.

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Direct Owner request following `WT-68` close-prepare review to make items 2–7 concise, clear, and backed by inline machine evidence for `NRH-2.0.6`. | `RESOLVED` |
| **2. Units & Bounds** | Strictly `3` Rust files (`lifecycle.rs`, `quality_audit.rs`, `c3_evaluator.rs`) + `2` SPEC/PLAN docs (`5 <= 10`); `0` new external crates; `quality_audit.rs` stays `<= 2500` prod lines; `crates/harness-core-pure` untouched. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | If `NEXT_AGENT_HANDOVER_BRIEF.md` is missing or unreadable on disk, item 6 explicitly prints `MISSING` (never static `"synced"`). If `requires_db_test=true` and proof is missing/stale, item 2 prints `FAIL (missing/stale proof for tree=...)`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` Harness lane (`crates/nautilus-rust-harness/**`); requires C3 review + Owner `\vault\sign WT-69`; `NRH-2.0.6` binary build remains Owner-executed (`Red Line #1`). | `RESOLVED` |
| **5. Cross-Domain Impact** | Improves operator auditability across both `D:\harness-flow` and `D:\nautilus-rust-v2` immediately upon `NRH-2.0.6` cutover without changing any JSON schema or gate contract. | `RESOLVED` |
