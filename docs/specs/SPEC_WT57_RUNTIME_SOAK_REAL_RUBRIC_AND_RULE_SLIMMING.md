---
wt_id: WT-57
risk_lane: high_risk
target_files:
  - AGENTS.md
  - .agents/AGENTS.md
  - .agents/rules/anti-patchwork-and-symmetry.md
  - .agents/rules/credential-safety.md
  - .agents/rules/graphify.md
  - .agents/rules/living-architecture-doct.md
  - .agents/rules/maker_checker_policy.md
  - .agents/rules/ssot-and-atlas-governance.md
  - .agents/rules/token-efficiency.md
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/domain.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - sql/06_harness_v2_escape_telemetry.sql
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/specs/SPEC_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md
  - docs/plans/PLAN_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md
  - docs/traces/TRACE_WT57.md
---

# SPEC_WT57 — Staging E2E Runtime Soak Gate (`RC-0B`), Xóa Điểm Giả `rubric_score = 100` & `known_tech_debt` (`RC-0C`), Rule Budget SSOT & Watchdog Session Binding (`GAP-H7`)

- **Kế hoạch triển khai 1:1**: [`PLAN_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md`](../plans/PLAN_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md)
- **Báo cáo nguyên nhân gốc**: [`REPORT_HARNESS_V1_ROOT_CAUSE_AUDIT.md`](../reports/REPORT_HARNESS_V1_ROOT_CAUSE_AUDIT.md)
- **Chuỗi Micro-WT**: `4/5` trên `D:\harness-flow` (mở sau khi `WT-56` + `NRH-1.5.11` đã seal lên `main`; sau `WT-57` là `WT-58` kích hoạt Pure-Rust `nautechsystems/nautilus_engineering`, rồi mới trình Owner phê duyệt đóng gói phát hành **`NRH-2.0.0`**).

---

## 0. Kiến Trúc Tách Module & Ngân Sách File (`G1`, `H1`)

- **T7 Prod-Line Ceiling Lock**: Vì các module hiện hữu đã sát trần `2,500` dòng production (`universal_gates.rs = 2,489`, `doct_scanner.rs = 2,467`, `lifecycle.rs = 2,451`, `pg_store.rs = 2,444`, `quality_audit.rs = 2,390`), toàn bộ logic mới cho R1..R5 PHẢI đặt trong **1 module P5 mới** `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs` (đủ 8 tag `@doct`, đạt `TIER_3_PRODUCTION_VERIFIED`, đăng ký trong `lib.rs` và `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`). Các module cũ chỉ thêm hook điều phối mỏng (`5..25` dòng), không bao giờ chạm trần `2,500` dòng.
- **Atomic Scope Cap Hard Budget (`<= 15` files, zero waiver)**: `evaluate_atomic_scope_cap` đếm toàn bộ file `.rs`, `.sql`, `.json`, `.toml` bị sửa/tạo mới (kể cả 3 file report `.json` chưa nằm trong `.gitignore`: `audit_findings_wt57.json`, `reviewer_attestation_wt57.json`, `defect_and_bug_registry.json`). Vì vậy `WT-57` KHÓA ngân sách cứng **`<= 11` file code/SQL** (để tổng `<= 14..15 <= 15`, tuyệt đối không sửa `mutation_freeze_gate.rs` hoặc `semantic_gates.rs`). File `.md` không bị tính vào trần 15 file.

---

## 1. Yêu Cầu Theo Cú Pháp EARS (`R1 .. R5`)

### R1 — Staging E2E Bounded Runtime Soak Gate (`RC-0B`, `telemetry_soak_gate.rs`, `runtime_gates.rs`)
- **WHEN** chạy `--dbtest-verify <WT-X>` hoặc `--close-prepare <WT-X>` trên một target project (`!is_harness_flow`) có diff chạm `crates/nautilus-rust-node/`, `crates/module-a-data-plane/`, `crates/module-d-telemetry/`, `crates/module-e-risk-recon/`, hoặc `sql/`:
  - `execute_bounded_runtime_soak_gate` PHẢI thực thi đầy đủ chuỗi an toàn sau (kèm trait/runner tiêm được cho unit test tất định):
    1. Build debug binary (`cargo build --bin nautilus-rust-node` — **cấm** `--release` để bảo toàn Red Line #1).
    2. **Fail-Closed Live-Collision Guard (`H2`)**: Khi khởi chạy soak tiến trình `15..=20 giây` trên loopback tạm (`NAUTILUS_OBSERVABILITY_PORT=18089`), PHẢI ép:
       - `NAUTILUS_EXECUTION_MODE=DAEMON` (không dùng `OneShotBootVerify`),
       - `NAUTILUS_NODE_ROLE=RESEARCH_SHADOW_WORKER` — **FAIL-CLOSED (`BLOCKED`) nếu cấu hình cố chạy `LIVE_UNIFIED_HOT_PATH` trên shared `:5442/:6389`** để tránh ghi đè `dashboard_command_center_snapshot` / Redis live digest và gọi `sync_cleanup_orphan_positions_ssot`,
       - `TELEGRAM_BROADCAST_ENABLED=false` (0 live Telegram alerts),
       - `NAUTILUS_LIVE_ORDERS_ENABLED=false`,
       - `NAUTILUS_SESSION_ID=harness_soak_<wt_slug>`,
       - `NAUTILUS_DASHBOARD_ENABLED=true` và `NAUTILUS_DASHBOARD_UI_ENABLED=true`,
       - `NAUTILUS_VERIFY_LIVE_TCP=1` kèm nạp credential DB/Redis từ `D:\vault\vault.enc` chỉ trong RAM qua `Command::envs(...)` (`AK_VAULT_ENFORCE_STAGE0=1`, `AK_VAULT_INJECTED=1`, `AK_VAULT_SOURCE=D:\vault\vault.enc`, tuyệt đối không ghi ra đĩa hay in log).
    3. Kiểm tra HTTP sống bằng `runtime_gates::send_bounded_http_request` (`pub(crate)`, 0 dependency mới):
       - `GET /api/health` PHẢI trả `200`,
       - `POST /api/cash_flow` không có unlock token PHẢI trả `401` hoặc `403` **VÀ** body **KHÔNG** chứa `"DASHBOARD_UI_DISABLED"` (chứng minh auth gate thực thi thật chứ không trả 403 do tắt UI).
    4. Quét stdout/stderr của soak process + `docker logs --since <window>` của container `:5442/:5443`: **IF** xuất hiện bất kỳ dấu hiệu `ERROR`, `FATAL`, `ClockDrift`, `password authentication failed`, hoặc synthetic boot alert (`639.90`, `90005.0`) $\to$ **BLOCKED (`RUNTIME_SOAK_ANOMALY_DETECTED`)**.
    5. Đọc ngược `:5442` (`nautilus_trading_v2_clean`, bảng `public.rejected_signals` & `public.strategy_sessions`) trong cửa sổ soak: **IF** có bản ghi mới bị hardcode `session_id = 'live_production'` trong khi soak chạy với `harness_soak_<wt_slug>` $\to$ **BLOCKED (`SOAK_SESSION_ID_HARDCODE_DRIFT`)**.
    6. Dừng sạch tiến trình soak trực tiếp bằng child handle (`child.kill()` + `child.wait()`, không `taskkill /IM` bừa bãi) và xóa sạch mọi bản ghi gắn `session_id = 'harness_soak_<wt_slug>'` (zero pollution).

### R2 — Xóa Hoàn Toàn Hardcode `rubric_score = 100`, Sổ `harness.known_tech_debt` & Sửa Telemetry `:5442` (`RC-0C`, `telemetry_soak_gate.rs`, `pg_store.rs`, `lifecycle.rs`, `domain.rs`, `sql/06_*.sql`)
- **UBIQUITOUS**: Xóa sạch toàn bộ **8 vị trí hardcode `rubric_score = 100`** trong `crates/nautilus-rust-harness/src/pg_store.rs` (`build_sync_worktree_card_sql`, `hydrate_worktree_card_metadata`, `default_worktree_cards` x6, `discover_and_create_worktree_card`). Không có pre-existing test nào assert `rubric_score == 100`.
- **WHEN** `--audit-quality <WT-X>`, `--close-prepare <WT-X>`, hoặc `--complete-seal <WT-X>` tính và ghi `rubric_score`:
  - Công thức máy tất định, **không trừ trùng (`H7`)** `compute_real_rubric_score(metrics) -> u32`:
    - **IF** `!has_verified_audit` (`UNINITIALIZED` / `PREPARED_LESSONS_INJECTED`) $\to$ trả **`0`**.
    - Ngược lại: bắt đầu từ `100`, trừ:
      - `-15 * c3_rejected_rounds` (đọc từ `.harness/c3_rounds_<wt_slug>.jsonl`),
      - `-20` (một lần nếu `mutation_gate_ever_failed == true`, lưu append-only trong `.harness/gate_history_<wt_slug>.jsonl`),
      - `-25` (một lần nếu `soak_gate_ever_failed == true`, lưu append-only trong `.harness/gate_history_<wt_slug>.jsonl`),
      - `-10 * other_late_layer2_4_blocked_count` (chỉ đếm các `BLOCKED` Layer 2–4 **ngoài** mutation/soak để tránh trừ kép),
      - `-5 * remaining_degraded_count`,
      - kẹp kết quả trong `[0, 100]`.
  - **Stale-Card Anti-Clobber (`H3`)**: `lifecycle.rs` (`run_close_prepare` trước `L1262` và `run_complete_seal` trước `L1517`) PHẢI cập nhật lại `card.rubric_score` và `card.defects_logged` từ kết quả vừa tính trước khi `upsert_worktree_card`, tuyệt đối không ghi đè điểm thật bằng bản snapshot cũ đọc đầu hàm.
- **WHEN** áp dụng migration `sql/06_harness_v2_escape_telemetry.sql` lên PostgreSQL `:5442` (`nautilus_trading_v2_clean`):
  1. Override `DEFAULT 100` của `sql/02`: `ALTER TABLE harness.worktree_cards ALTER COLUMN rubric_score SET DEFAULT 0;` và reset các thẻ trạng thái `UNINITIALIZED`/`PREPARED_LESSONS_INJECTED` đang có `rubric_score = 100` về `0`.
  2. Bổ sung 2 cột có `CHECK` vào `harness.defect_registry`:
     - `detected_stage VARCHAR(40) NOT NULL DEFAULT 'LOCAL_AUDIT'` (`PRE_COMMIT` | `LOCAL_AUDIT` | `MUTATION_GATE` | `C3_ARBITER` | `RUNTIME_SOAK` | `POST_SEAL_ESCAPE` | `LIVE_RUNTIME`),
     - `root_cause_bucket VARCHAR(40) NOT NULL DEFAULT 'GOVERNANCE'` (`SSOT_DRIFT` | `SYNTHETIC_FALLBACK` | `HARDCODED_CONST` | `FAIL_OPEN` | `WEAK_TEST` | `UNWIRED_CODE` | `ASYNC_IO` | `GOVERNANCE`).
     - Nâng cấp `pg_store.rs::build_sync_defect_registry_sql` thành `INSERT ... ON CONFLICT ... DO UPDATE` đầy đủ (đồng bộ `attempt_count`, `resolution_status`, `detected_stage`, `root_cause_bucket`, `updated_at`) và thêm `#[serde(default)]` cho `detected_stage`/`root_cause_bucket` trong `domain::DefectRegistryEntry` (`H4`).
  3. Tạo bảng `harness.known_tech_debt` (`debt_id`, `project_id CHECK (IN ('harness-flow','nautilus-rust-v2','shared'))`, `file_path`, `category`, `severity`, `description`, `status`, `planned_wt`, `created_at`, `resolved_at`, kèm `UNIQUE (project_id, file_path, category, description)` để nạp idempotent từ `known_debt_candidates` của C3).
  4. Tạo view `harness.v_defect_escape_scorecard` tính Escape Rate cửa sổ trượt 10 WT gần nhất **`PARTITION BY project_id` / `GROUP BY project_id`** với `NULLIF(..., 0)` + `COALESCE(..., 0.0)` (tuyệt đối không chia cho 0 hay trộn lẫn 2 repo).
  5. Làm sạch **cả `title` lẫn `summary`** đang bị lỗi `` `HIGH` `` của `HL-001..HL-009` trong `harness.lessons_learned` bằng trích xuất tiêu đề thật từ `rule_text`; siết validator fail-closed `validate_lesson_title_and_summary` cấm `HIGH`/`MEDIUM`/`LOW`/`CRITICAL` ở cả `title` & `summary`; và sửa `learning_release.rs::score_single_lesson_row` nhánh `cols.len() >= 6` vs `4..=5` cột (bảo toàn 100% test `test_learning_loop_scorecard_rubric_evaluation`).
  6. Mở rộng `runtime_gates.rs::execute_dbtest_verification` xác minh sự tồn tại của `known_tech_debt`, `SELECT * FROM harness.v_defect_escape_scorecard LIMIT 1`, và 2 cột `detected_stage`/`root_cause_bucket` trong `information_schema.columns`.
  7. Thêm lệnh CLI `harness-rust.cmd --debt-inventory` (`main.rs` + `lifecycle.rs` + `telemetry_soak_gate.rs`) in tách biệt `In-WT Defects` vs `Known Repo-Wide Tech Debt`.

### R3 — Hợp Nhất 1 Công Thức SSOT Cho Always-On Token Budget & Xóa Auto-Waiver Entropy (`GAP-H7`, `G5`, `H5`)
- **UBIQUITOUS**: Hợp nhất `doct_scanner.rs` và `learning_release.rs` gọi chung **1 hàm SSOT duy nhất** `telemetry_soak_gate::compute_always_on_budget_tokens(repo_root)` tính `total_bytes.div_ceil(4)` trên đúng tập `{AGENTS.md, .agents/AGENTS.md, .agents/rules/*.md}` (9 file trong `D:\harness-flow`).
- **UBIQUITOUS**: Hạ trần cứng từ `6,500` xuống **`<= 4,000` tokens** (mục tiêu vận hành **`<= 3,500` tokens**).
- **WHEN** `audit_always_on_rules_entropy` (`quality_audit.rs`) phát hiện `legacy_python_refs > 0` hoặc `duplicate_blocks > 0`: PHẢI trả **`FindingSeverity::Blocked`** (xóa vĩnh viễn auto-waiver `"LEGACY_RULES_ENTROPY_OUTSIDE_WT"`).

### R4 — Sửa Watchdog Gắn Chặt `conversationId` (`GAP-H7`, `G6`, `H6`, `quality_audit.rs`, `learning_release.rs`)
- **UBIQUITOUS (Single Canonical Signature — `RC-0A`)**: Thay trực tiếp `learning_release::find_latest_transcript` bằng `find_session_transcript(conversation_id: &str) -> Option<PathBuf>` (không giữ wrapper cũ song song để tránh `DUAL_PATH_WRAPPER_DRIFT`).
- **WHEN** `execute_watchdog_check` (`quality_audit.rs`) chạy:
  - Phân giải `conversationId` theo thứ tự ưu tiên: CLI `--conversation-id` / env `HARNESS_CONVERSATION_ID` $\to$ `<repo_root>/.harness/session_verify_state.json` $\to$ `task_contract.json.conversation_id` $\to$ `<main_root>/.harness/session_verify_state.json` (bỏ qua giá trị placeholder `"cli-direct"`). Đồng thời cho `--run-c3-review` đọc fallback từ `.harness/session_verify_state.json`.
  - **IF** không có `conversationId` hợp lệ hoặc không tìm thấy transcript cho phiên hiện tại: trả `Ok(WatchdogCognitiveReport)` với `verdict = "DEGRADED: TRANSCRIPT_UNBOUND"` — **KHÔNG gọi `std::process::exit()`** (bảo toàn 100% `test_e2e_t3`/`test_e2e_t4`), và tuyệt đối không chấm `GREEN (c_h = 0.0)`.

### R5 — Rút Gọn Always-On Rules của `D:\harness-flow` (`23,262 B -> <= 14,000 B`) & Cập Nhật Red Line #2 (`RC-0A`, `H5`)
- **UBIQUITOUS**: Tinh gọn toàn bộ 9 file Always-On của `D:\harness-flow` (`AGENTS.md`, `.agents/AGENTS.md`, 7 file `.agents/rules/*.md`) từ `23,262 B` (`5,816` tok) xuống **`<= 14,000 B` (`<= 3,500` tok)**:
  - **Bảo toàn marker bắt buộc (`H5`)**: Giữ chính xác cụm `Interactive Halt Protocol` trong `AGENTS.md` và giữ nguyên đường dẫn file `.agents/rules/maker_checker_policy.md`.
  - Đồng bộ `maker_checker_policy.md`: cập nhật "4 Red Lines" $\to$ "5 Red Lines", xóa tham chiếu cũ `arch_doc_sync`, ghi rõ quy tắc `RC-0A` (sửa thẳng 1 chữ ký canonical duy nhất + cập nhật call-site test cũ khi khai báo trong SPEC, cấm tạo additive wrapper song song để né Red Line #2).
  - Đồng bộ `living-architecture-doct.md`: cập nhật trần Always-On từ `<= 6,500` xuống `<= 4,000` cứng / `<= 3,500` mục tiêu.
  - Zero trùng lặp dòng nội dung `>= 55` ký tự giữa bất kỳ 2 file Always-On nào; zero chuỗi legacy (`"pytest "`, `"psycopg2"`, `"harness.cmd "`, `"harness-cli "`).

---

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS] (5 Trục Khóa Mờ Nhạt — Đã Chốt)

| Trục | Khai Báo Cố Định | Trạng Thái |
| :--- | :--- | :---: |
| **1. Origin** | Bằng chứng trực tiếp từ CodeGraph, Graphify, `:5442` (`nautilus_trading_v2_clean`), `pg_store.rs`, `doct_scanner.rs`, `learning_release.rs`, `quality_audit.rs`, `lifecycle.rs`, và `D:\nautilus-rust-v2\crates\nautilus-rust-node\src\main.rs`. | `RESOLVED` |
| **2. Units & Bounds** | Soak `15..=20s`, port tạm `18089`, trần Always-On `<= 4,000` tok (mục tiêu `<= 3,500` / `<= 14,000 B`), `rubric_score ∈ [0, 100]`, Atomic Scope Cap `<= 15` (code/SQL `<= 11`), T7 prod lines `<= 2,500`/module. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Live-role collision (`LIVE_UNIFIED_HOT_PATH` trên shared DB) / thiếu container `:5442/:5443` / `DASHBOARD_UI_DISABLED` $\to$ `BLOCKED`; thiếu transcript Watchdog $\to$ `DEGRADED: TRANSCRIPT_UNBOUND` (non-exiting); lỗi migration SQL $\to$ fail-closed & `BLOCKED`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | Soak luôn chạy `RESEARCH_SHADOW_WORKER` + `NAUTILUS_LIVE_ORDERS_ENABLED=false` + `TELEGRAM_BROADCAST_ENABLED=false`, Vault chỉ nạp trong RAM; `--build-release-binary` (`NRH-2.0.0`) **bị khóa ngoài phạm vi WT-57**, chỉ chạy sau `WT-58` khi có lệnh tường minh của Owner. | `RESOLVED` |
| **5. Cross-Domain Impact** | Ảnh hưởng PostgreSQL `:5442` (`nautilus_trading_v2_clean`) idempotent 100%; `D:\nautilus-rust-v2` giữ nguyên read-only trong `WT-57` (Always-On rules của `nautilus-rust-v2` sẽ rút gọn ở `WT-70/71` sau `NRH-2.0.0`). | `RESOLVED` |

---

## 3. Tiêu Chí Nghiệm Thu (`Acceptance Criteria`)

1. **AC-WT57-01 (`AC-V2-10`)**: Unit/integration tests của `execute_bounded_runtime_soak_gate` bắt được `ClockDrift`, hardcode `session_id = 'live_production'`, `DASHBOARD_UI_DISABLED` false-403, và live-role collision `LIVE_UNIFIED_HOT_PATH`; đồng thời PASS và dọn sạch `0` bản ghi dư khi soak sạch.
2. **AC-WT57-02 (`AC-V2-11`)**: `pg_store.rs` chứa `0` vị trí hardcode `rubric_score = 100`; WT mới khởi tạo có `rubric_score == 0`; WT có 1 vòng C3 reject (`-15`) + 1 lần Layer 3 fail ngoài mutation/soak (`-10`) có `rubric_score == 75`; không bị clobber bởi stale card trong `lifecycle.rs`.
3. **AC-WT57-03**: Migration `sql/06_harness_v2_escape_telemetry.sql` chạy idempotent **2 lần liên tiếp** trên `:5442` (`nautilus_trading_v2_clean`), `harness.v_defect_escape_scorecard` truy vấn hợp lệ có `PARTITION BY project_id` và chống chia 0, `0` bản ghi `lessons_learned` còn `title` hoặc `summary` là `` `HIGH` ``, và `--debt-inventory` tách rõ `In-WT Defects` vs `Known Repo-Wide Tech Debt`.
4. **AC-WT57-04 (`AC-V2-07` cho `harness-flow`)**: Tổng Always-On 9 file `D:\harness-flow` `<= 3,500` tokens (`<= 14,000 B`) tính bằng đúng 1 hàm SSOT `compute_always_on_budget_tokens` (0 dupes, 0 legacy refs, giữ `Interactive Halt Protocol`); Watchdog trả `DEGRADED: TRANSCRIPT_UNBOUND` (không exit) khi không khớp `conversationId`.
5. **AC-WT57-05**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace` (T7 ceilings PASS), `cargo-mutants --in-diff --test-tool nextest` (`>= 85%` kill, `0` safety missed), `--sync --verify`, `--dbtest-verify WT-57`, `--audit-quality WT-57` (Atomic Scope `<= 15`), `--run-c3-review WT-57` (C3 `APPROVED`), Remote GitHub CI 3/3 GREEN.
