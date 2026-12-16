# PLAN_WT57 — Real `rubric_score` & `known_tech_debt` (`RC-0C`), Rule Budget SSOT & Watchdog Binding (`GAP-H7`), Always-On Slimming (`RC-0A`)

- **Đặc tả kỹ thuật 1:1**: [`SPEC_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md`](../specs/SPEC_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md)
- **Worktree**: `D:\harness-flow\.worktrees\wt57-runtime-soak-real-rubric-and-rule-slimming` (`feat/wt57-runtime-soak-real-rubric-and-rule-slimming`, `high_risk`)
- **Phạm vi khóa cứng (`G1`, `H1`, Owner A1 Split)**: Giữ trọn **R2 + R3 + R4 + R5** trong `WT-57` (tách **R1 Staging Soak Gate** sang micro-WT `WT-58` để C3 Clean Context Bundle luôn `<= 122,880 B` với **0% truncation**). `Atomic Scope Cap <= 15` (`owner_mega_wt_waiver: false`), `T7 <= 2,500` dòng prod/module.
- **Lộ trình tổng thể**: `WT-57 (R2..R5)` -> `WT-58 (R1 Staging Soak Gate)` -> `WT-59 (Pure-Rust nautilus_engineering)` -> `NRH-2.0.0` (chỉ đóng gói sau khi Owner phê duyệt tường minh).

---

## Impact Analysis

- **L1 (AST / Rust & T7 Prod-Line Ceilings)**:
  - Cô lập logic R2..R4 mới trong 1 module P5 `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs` (8-tag `@doct`, `TIER_3_PRODUCTION_VERIFIED`, zero new crates) + thin hooks trong `lib.rs`, `domain.rs`, `runtime_gates.rs`, `pg_store.rs`, `doct_scanner.rs`, `learning_release.rs`, `quality_audit.rs`, `lifecycle.rs` (toàn bộ `<= 2,500` dòng prod).
  - Thêm `#[serde(default, skip_serializing_if = "Option::is_none")]` cho `detected_stage`/`root_cause_bucket` trên `domain::DefectRegistryEntry`; giữ 100% assertion test hiện hữu trong `tests/lifecycle_e2e_test.rs`.
  - Thay trực tiếp `learning_release::find_latest_transcript` thành `find_session_transcript(conversation_id: &str)` (`RC-0A`, 1 `Component::Normal`, từ chối `:`).
- **L2 (Hooks & Live Self-Compliance `NRH-1.5.11`)**:
  - Tuyệt đối không sửa `mutation_freeze_gate.rs` hay `semantic_gates.rs`.
  - Mọi nhánh R2..R4 trong `telemetry_soak_gate.rs` có test dương/âm chặt vượt `cargo-mutants --in-diff --test-tool nextest` (`>= 85%` kill, `0` safety missed).
- **L3 (PostgreSQL `:5442` — `nautilus_trading_v2_clean`)**:
  - `sql/06_harness_v2_escape_telemetry.sql` idempotent 2x: `ALTER COLUMN rubric_score SET DEFAULT 0`, `detected_stage`/`root_cause_bucket` (`CHECK`) trên `harness.defect_registry`, `harness.known_tech_debt` (`UNIQUE` + `project_id CHECK`), `harness.v_defect_escape_scorecard` (`PARTITION BY project_id`, `NULLIF`), làm sạch `title`/`summary` `HL-001..HL-009`.
  - `pg_store::build_sync_defect_registry_sql` dùng `UPDATE + INSERT WHERE NOT EXISTS` bảo toàn `POST_SEAL_ESCAPE`/`LIVE_RUNTIME`; `lifecycle.rs` làm mới `rubric_score` & `defects_logged` trước mọi upsert.
- **L4 (Wire & CLI Contract)**:
  - Cờ `--debt-inventory` tách `In-WT Defects` vs `Known Repo-Wide Tech Debt`; `persist_c3_known_debt_candidates` trả `Result<usize>` fail-closed.
  - Watchdog trả `Ok(WatchdogCognitiveReport)` với `verdict = "DEGRADED: TRANSCRIPT_UNBOUND"` (không `process::exit`) bảo toàn `test_e2e_t3` & `test_e2e_t4`.
- **L5 (Fail-Closed Durability)**:
  - Gate history lưu bền vững vào `<git-dir>/harness_state/gate_history_<wt>.jsonl` (vô hình với `git status`, fail-closed khi lỗi I/O); `evaluate_worktree_real_rubric` trả `0` nếu thiếu/hỏng `audit_findings_<wt>.json`.

---

## Lộ Trình Thực Thi Từng Bước

### Checkpoint 1: Prepare & Preflight `WT-57`
- [x] `harness-rust.cmd --prepare-wt WT-57 --risk-lane high_risk` & `--preflight-wt WT-57` PASS.

### Checkpoint 2: Module P5 `telemetry_soak_gate.rs` & Thin Hooks (R2..R4)
- [x] Triển khai `compute_real_rubric_score`, `evaluate_worktree_real_rubric`, `<git-dir>/harness_state/gate_history_<wt>.jsonl`, `validate_lesson_title_and_summary`, `classify_defect_stage_and_bucket`, `sync_known_tech_debt_sql`, `run_debt_inventory_command`, `persist_c3_known_debt_candidates`, `compute_always_on_budget_tokens`, `resolve_active_conversation_id`.
- [x] Vá toàn bộ P1/P2 từ C3 Round #1 & thực hiện tách R1 Staging Soak sang `WT-58` theo phê duyệt Owner A1.

### Checkpoint 3: Migration `sql/06` & Rút Gọn Always-On Rules (R2, R5)
- [x] Áp dụng `sql/06_harness_v2_escape_telemetry.sql` idempotent 2x trên `:5442`, xác minh `v_defect_escape_scorecard` và `0` dòng `HL-001..009` còn `` `HIGH` ``.
- [x] Rút gọn 9 file Always-On `D:\harness-flow` từ `5,816` tok xuống **`2,255` tok** (`<= 3,500`, 0 dupes, 0 legacy Python).
- [x] Cập nhật `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` và `TRACE_WT57.md`.

### Checkpoint 4: Verification, C3 Round #2, Remote CI & 2PC Closeout
- [ ] `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --cargo-profile nextest`, `--sync --verify`, `--dbtest-verify WT-57`, `--audit-quality WT-57` (`cargo-mutants --in-diff`).
- [ ] `harness-rust.cmd --run-c3-review WT-57 --provider agy-pro --timeout-secs 300` (**0% bundle truncation**, **`APPROVED`**, HMAC V2) -> commit & push -> Remote CI **3/3 GREEN**.
- [ ] `harness-rust.cmd --close-prepare WT-57` -> `🛑 [AWAITING_OWNER_APPROVAL]` -> Owner ký `\vault\sign WT-57` -> `--complete-seal WT-57` -> merge `main`, `--reconcile-main`, push, dọn worktree, rebuild Graphify/CodeGraph.
