# PLAN_WT57 — Staging E2E Runtime Soak Gate (`RC-0B`), Real `rubric_score` & `known_tech_debt` (`RC-0C`), Rule Budget SSOT & Watchdog Session Binding (`GAP-H7`)

- **Đặc tả kỹ thuật 1:1**: [`SPEC_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md`](../specs/SPEC_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md)
- **Worktree dự kiến**: `D:\harness-flow\.worktrees\wt57-soak-real-rubric-rule-slimming` (`feat/wt57-soak-real-rubric-rule-slimming`, `high_risk`)
- **Phạm vi khóa cứng (`G1`, `H1`)**: **`11` file code/SQL** (`telemetry_soak_gate.rs` NEW + 9 Rust hooks mỏng + `sql/06_harness_v2_escape_telemetry.sql` NEW) + `9` Always-On `.md` + `4` docs (`Atlas`, `SPEC`, `PLAN`, `TRACE`) — `owner_mega_wt_waiver: false`, tổng đối tượng đếm bởi `Atomic Scope Cap` (`<= 11` code/SQL + `3..4` report `.json`) luôn **`<= 15`**.
- **Lộ trình tổng thể**: `WT-57 (4/5)` $\to$ `WT-58 (5/5 — Pure-Rust nautilus_engineering)` $\to$ `NRH-2.0.0` (chỉ đóng gói sau khi Owner phê duyệt tường minh).

---

## Impact Analysis

- **L1 (AST / Rust & T7 Prod-Line Ceilings)**:
  - Tạo mới 1 module P5 duy nhất `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs` (8-tag `@doct`, `TIER_3_PRODUCTION_VERIFIED`, zero new crates) chứa toàn bộ logic R1..R5 để không đẩy bất kỳ module cũ nào vượt trần `T7` (`2,500` dòng prod: `doct_scanner = 2,467`, `lifecycle = 2,451`, `pg_store = 2,444`, `quality_audit = 2,390`).
  - Thay trực tiếp chữ ký `learning_release::find_latest_transcript` thành `find_session_transcript(conversation_id: &str)` (1 chữ ký canonical duy nhất theo `RC-0A`, zero wrapper trùng).
  - Mở `runtime_gates::send_bounded_http_request` thành `pub(crate)` để tái sử dụng cho R1 HTTP probe.
  - Thêm `#[serde(default)]` cho 2 field `detected_stage`/`root_cause_bucket` trên `domain::DefectRegistryEntry` và `#[serde(deny_unknown_fields)]` trên mọi `*Config`/`*Params`/`*Limits` mới; chú thích `#[allow(clippy::disallowed_methods)]` kèm lý do timeout cho vòng polling soak có chặn trên.
- **L2 (Hooks & Live Self-Compliance `NRH-1.5.11`)**:
  - Tuyệt đối không sửa `mutation_freeze_gate.rs` hay `semantic_gates.rs`.
  - Mọi nhánh lỗi/biên trong `telemetry_soak_gate.rs` có unit test dương + âm chặt để vượt `cargo-mutants --in-diff --test-tool nextest` (`>= 85%` kill, `0` missed trên 14 từ khóa safety).
- **L3 (PostgreSQL `:5442` — `nautilus_trading_v2_clean`)**:
  - `sql/06_harness_v2_escape_telemetry.sql` idempotent 100% (chạy 2 lần liên tiếp exit 0): `ALTER COLUMN rubric_score SET DEFAULT 0`, thêm `detected_stage`/`root_cause_bucket` + `CHECK` vào `harness.defect_registry`, tạo `harness.known_tech_debt` (`UNIQUE` chống trùng + `project_id CHECK`), tạo `harness.v_defect_escape_scorecard` (`PARTITION BY project_id`, `NULLIF`/`COALESCE`), sửa sạch cả `title` và `summary` của `HL-001..HL-009`.
  - `pg_store::build_sync_defect_registry_sql` nâng cấp `DO UPDATE` đồng bộ đầy đủ; `lifecycle.rs` cập nhật `rubric_score` & `defects_logged` trước cả 2 điểm upsert `L1262`/`L1517` để chống stale-card clobber.
- **L4 (Wire & CLI Contract)**:
  - Thêm cờ CLI `--debt-inventory` (`main.rs` + `lifecycle.rs`).
  - Watchdog trả `Ok(WatchdogCognitiveReport)` với `verdict = "DEGRADED: TRANSCRIPT_UNBOUND"` (không `process::exit`) để bảo toàn `test_e2e_t3` & `test_e2e_t4`.
  - R1 HTTP probe xác minh `/api/health == 200` và `/api/cash_flow` không token trả `401|403` **và** body không chứa `DASHBOARD_UI_DISABLED`.
- **L5 (Fail-Closed Safety & Live Collision Prevention)**:
  - Soak gate KHÓA CỨNG `NAUTILUS_NODE_ROLE=RESEARCH_SHADOW_WORKER`, `NAUTILUS_EXECUTION_MODE=DAEMON`, `NAUTILUS_LIVE_ORDERS_ENABLED=false`, `TELEGRAM_BROADCAST_ENABLED=false`, `NAUTILUS_DASHBOARD_ENABLED=true`, `NAUTILUS_DASHBOARD_UI_ENABLED=true`, `NAUTILUS_OBSERVABILITY_PORT=18089`, nạp Vault chỉ trong RAM, từ chối `LIVE_UNIFIED_HOT_PATH` trên shared DB/Redis, dọn sạch child handle và mọi dòng `harness_soak_<wt>`.
  - `D:\nautilus-rust-v2` giữ nguyên 100% read-only; không đóng gói binary phát hành trong `WT-57`.

---

## Lộ Trình Thực Thi Từng Bước

### Checkpoint 1: Prepare & Preflight `WT-57`
- [ ] Chạy `harness-rust.cmd --prepare-wt WT-57 --risk-lane high_risk`.
- [ ] Đồng bộ `SPEC_WT57` & `PLAN_WT57` vào worktree, kiểm tra `task_contract.json.allowed_paths` & `required_sql_objects` (bổ sung `known_tech_debt`, `v_defect_escape_scorecard`).
- [ ] Chạy `harness-rust.cmd --preflight-wt WT-57` (xác nhận PASS).

### Checkpoint 2: Module P5 `telemetry_soak_gate.rs` & Thin Hooks (R1..R4)
- [ ] Tạo `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs` (8-tag `@doct`, `TIER_3_PRODUCTION_VERIFIED`) gồm:
  - R1 `execute_bounded_runtime_soak_gate` + `SoakRunner` trait + live-collision guard + log/DB/HTTP analyzers + cleanup.
  - R2 `compute_real_rubric_score` (non-overlapping) + `.harness/gate_history_<wt>.jsonl` persistence + `validate_lesson_title_and_summary` + `render_debt_inventory`.
  - R3 `compute_always_on_budget_tokens` (SSOT 1 hàm duy nhất, trần cứng `<= 4,000`, mục tiêu `<= 3,500`).
  - R4 `resolve_active_conversation_id` helper.
  - Bộ unit tests đầy đủ (`AC-WT57-01..04` + negative/boundary tests phủ toàn bộ 14 từ khóa safety).
- [ ] Nối hook mỏng trong 9 file Rust (`lib.rs`, `main.rs`, `domain.rs`, `runtime_gates.rs`, `pg_store.rs`, `doct_scanner.rs`, `learning_release.rs`, `quality_audit.rs`, `lifecycle.rs`):
  - Xóa 8 chỗ hardcode `rubric_score = 100` trong `pg_store.rs`, sửa `build_sync_defect_registry_sql` `DO UPDATE`.
  - Fix stale-card clobber trong `lifecycle.rs` (`L1262`, `L1517`), wired `--debt-inventory` và `--run-c3-review` session fallback.
  - Hợp nhất token budget SSOT trong `doct_scanner.rs` & `learning_release.rs`, xóa auto-waiver `LEGACY_RULES_ENTROPY_OUTSIDE_WT` trong `quality_audit.rs`.
  - Sửa `learning_release::score_single_lesson_row` nhánh `>= 6` vs `4..=5` cột và thay `find_latest_transcript` thành `find_session_transcript(conversation_id)`.
  - Gắn soak gate + DB schema check mới vào `runtime_gates.rs`.

### Checkpoint 3: Migration `sql/06` & Rút Gọn Always-On Rules (R2, R5)
- [ ] Tạo `sql/06_harness_v2_escape_telemetry.sql`, chạy áp dụng idempotent **2 lần liên tiếp** lên `:5442` (`nautilus_trading_v2_clean`), xác minh `v_defect_escape_scorecard` và `0` dòng `HL-001..009` còn `` `HIGH` ``; re-export `docs/traces/HARNESS_OS_LESSONS_LEDGER.md` nếu cần.
- [ ] Rút gọn 9 file Always-On của `D:\harness-flow` từ `23,262 B` xuống `<= 14,000 B` (`<= 3,500` tok), giữ `Interactive Halt Protocol` và `maker_checker_policy.md`, cập nhật 5 Red Lines + `RC-0A` + trần `4,000/3,500`, 0 dupes, 0 legacy refs.
- [ ] Cập nhật `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` đăng ký `telemetry_soak_gate.rs` và hoàn thiện `docs/traces/TRACE_WT57.md`.

### Checkpoint 4: Verification, C3 Arbiter, Remote CI & 2PC Closeout
- [ ] Chạy chuỗi local với `CARGO_TARGET_DIR=%TEMP%\harness-flow-target`: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --cargo-profile nextest` (kiểm tra `T7` pass), `--sync --verify`, `--dbtest-verify WT-57`.
- [ ] Chạy `harness-rust.cmd --audit-quality WT-57` (chạy thật `cargo-mutants --in-diff --test-tool nextest`, 6 `syn` AST gates, Atomic Scope Cap `<= 15`).
- [ ] Chạy `harness-rust.cmd --run-c3-review WT-57` (HMAC V2) + Independent C3 Arbiter (`Model: "pro"`, `<= 3` turns) $\to$ commit & push $\to$ xác minh Remote GitHub CI **3/3 GREEN**.
- [ ] Chạy `harness-rust.cmd --close-prepare WT-57` $\to$ xác nhận `ACCEPTED` & `🛑 [AWAITING_OWNER_APPROVAL]` $\to$ trình Owner ký `\vault\sign WT-57` $\to$ `--complete-seal WT-57` $\to$ merge `main`, `--reconcile-main`, push, dọn worktree, rebuild Graphify/CodeGraph.
