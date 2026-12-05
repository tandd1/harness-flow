---
id: SPEC_WT34_DB_SSOT_PARITY_AND_TRACE_REGISTRY_AUTOMATION
module: enterprise_agent_harness
pillar: P1_THROUGH_P6_FULL_ENTERPRISE_STACK
milestone: WT-34
status: APPROVED_FOR_EXECUTION
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - sql/02_harness_master_schema.sql
  - sql/04_enterprise_platform_rag_and_mcp.sql
  - docs/specs/SPEC_WT34_DB_SSOT_PARITY_AND_TRACE_REGISTRY_AUTOMATION.md
  - docs/plans/PLAN_WT34_DB_SSOT_PARITY_AND_TRACE_REGISTRY_AUTOMATION.md
  - docs/traces/TRACE_WT34.md
created_at: 2026-12-05
updated_at: 2026-12-05
commit_binding: pending
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`WT-34` / `NRH-1.4.7`)
## Hợp Nhất 1 Luồng SSOT Duy Nhất: Cô Lập `project_id` Trên DB `:5442`, Tự Động Hóa `task_execution_ledger`, `session_handovers`, `merged_main_sha` & `TRACE_REGISTRY.md` (`0` Luồng Song Song)

- **Kế hoạch thực thi 1:1**: [`PLAN_WT34_DB_SSOT_PARITY_AND_TRACE_REGISTRY_AUTOMATION.md`](../plans/PLAN_WT34_DB_SSOT_PARITY_AND_TRACE_REGISTRY_AUTOMATION.md)
- **Nguyên tắc kiến trúc cốt lõi**: Tuyệt đối không tạo CLI flag mới song song hay duy trì hai đường ghi Python + Rust trùng lặp; toàn bộ đồng bộ DB/JSON/Markdown gắn trực tiếp vào đúng 3 điểm chạm sẵn có của [`crates/nautilus-rust-harness/src/main.rs`](../../crates/nautilus-rust-harness/src/main.rs) (`--prepare-wt`, `--complete-seal` / `--pipeline`, `--sync` trên `main` + `export-ledger`).

---

## 1. 5 Lỗ Hổng Gốc Đã Xác Minh Bằng Chứng Vật Lý (`RC-1..RC-5`)

1. **`RC-1` — `WorktreeHarnessCardState` & `build_sync_worktree_card_sql` bỏ rơi 7 cột metadata `SPEC_16`**:
   - [`02_harness_master_schema.sql`](../../sql/02_harness_master_schema.sql) định nghĩa `epoch`, `topic`, `spec_path`, `plan_path`, `trace_path`, `rubric_score`, `decisions_count` trên `harness.worktree_cards` (và chiếu qua view `harness.trace_registry`), nhưng [`crates/nautilus-rust-harness/src/main.rs`](../../crates/nautilus-rust-harness/src/main.rs) chỉ struct/upsert `12` cột cũ.
   - Mọi worktree mới (`WT-24`, `WT-31..WT-40`) rơi về giá trị `DEFAULT` (`epoch = 'epoch_01_wt01_wt20'`, `topic / spec_path / plan_path / trace_path = ''`).
2. **`RC-2` — `merged_main_sha` bị kẹt ở `"SEALED_AND_READY_FOR_FF_MERGE"` hậu merge**:
   - `--complete-seal` và `--pipeline` ghi `"SEALED_AND_READY_FOR_FF_MERGE"` trước khi ff-merge lên `main`, sau khi merge lại không có bước nào trong luồng `--sync` trên `main` đối soát tổ tiên Git (`git merge-base --is-ancestor`) để cập nhật SHA thực vào JSON/DB/Registry.
3. **`RC-3` — `NRH` có `0` câu SQL ghi `harness.task_execution_ledger`, `harness.session_handovers` & `harness.defect_registry`**:
   - Dữ liệu `task_execution_ledger` (`31` dòng) và `session_handovers` (`21` dòng) trên `:5442` đều đóng băng từ ngày `2026-11-19` vì chỉ được nạp một lần bằng script cũ.
4. **`RC-4` — Không có trình tự động xuất `docs/traces/TRACE_REGISTRY.md` từ view `harness.trace_registry`**:
   - `export-ledger` chỉ xuất `ENGINEERING_LESSONS_LEDGER.md`, còn `export-state` chỉ xuất `worktree_harness_state.json`, làm `TRACE_REGISTRY.md` bên `D:\nautilus-rust-v2` dừng ở `WT-26` (ngày `2026-11-19`).
5. **`RC-5` — Thiếu `project_id` trên `harness.worktree_cards` và 3 bảng con FK**:
   - `harness.worktree_cards` dùng `PRIMARY KEY (wt_id)` chung cho cả `harness-flow` và `nautilus-rust-v2`, trong khi 3 bảng con (`harness.defect_registry`, `harness.security_audit_events`, `harness.otel_trace_summaries`) trỏ FK tới `wt_id`. Dữ liệu giữa hai repo bị ghi đè chéo khi trùng `WT-ID` (`WT-28`, `WT-29`, `WT-31..WT-33`).

---

## 2. Khung 5-Layer ICD (`NASA/SP-2016-6105`), DO-178C Coupling & Fail-Closed Guarantee

- **L1_AST**: Pure-Rust SSOT trong `crates/nautilus-rust-harness/src/main.rs` (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, 0 `.unwrap()`/`.expect(`/`panic!()` trên production code). `WorktreeHarnessCardState` giữ tương thích ngược JSON bằng `#[serde(default)]` khi thêm `project_id`, `epoch`, `topic`, `spec_path`, `plan_path`, `trace_path`, `rubric_score`, `decisions_count`.
- **L2_CONTAINER_ENV**: Tách rõ điều kiện chạy local (`PG :5442` khả dụng qua Docker `nautilus-rust-v2-postgres` hoặc `HARNESS_PGPASSWORD`/`PGPASSWORD`) với offline Linux CI (`--verify` vẫn pass khi `:5442` không có mặt).
- **L3_DB_SCHEMA**:
  - Mở rộng `project_id VARCHAR(32) NOT NULL DEFAULT 'nautilus-rust-v2' CHECK (project_id IN ('harness-flow', 'nautilus-rust-v2', 'shared'))` và nâng cấp PK thành `PRIMARY KEY (project_id, wt_id)` cho `harness.worktree_cards`; đồng thời nâng cấp `harness.defect_registry`, `harness.security_audit_events`, `harness.otel_trace_summaries` dùng FK ghép `(project_id, wt_id)` `ON DELETE CASCADE`.
  - Cập nhật view `harness.trace_registry` (thêm `project_id`), kèm migration idempotent cho DB `:5442` bảo toàn `24` dòng `defect_registry` (`nautilus-rust-v2`) và `1` dòng `otel_trace_summaries` (`harness-flow` `WT-33`).
  - DO-178C Data & Control Coupling: `epoch` chuẩn `[WT-0..20 -> epoch_01_wt01_wt20, WT-21..40 -> epoch_02_wt21_wt40, WT-41..60 -> epoch_03_wt41_wt60]`; `rubric_score` bị chặn trong `[0, 100]`; `decisions_count` và `defects_logged` $\ge 0$; chuỗi SQL escape dấu nháy đơn trước khi thực thi.
- **L4_JSON_WIRE**: `worktree_harness_state.json` tương thích ngược cả bản ghi cũ lẫn mở rộng; bảng Markdown `TRACE_REGISTRY.md` được xuất tất định theo thứ tự số `WT-ID` tăng dần từ `harness.trace_registry WHERE project_id = ...`.
- **L5_FAIL_CLOSED (Zero Silent Fallback)**:
  - Trên `ON CONFLICT (project_id, wt_id) DO UPDATE`, chỉ cập nhật các cột metadata (`epoch`, `topic`, `spec_path`, `plan_path`, `trace_path`) khi giá trị mới không rỗng (`CASE WHEN EXCLUDED.col <> '' THEN EXCLUDED.col ELSE ... END`) để không bao giờ xóa trắng metadata đã có.
  - Tự động hòa giải `merged_main_sha` trong `--sync` **chỉ chạy khi `repo_root` là nhánh `main`/`master` gốc (ngoài `.worktrees/`)** và xác nhận bằng `git merge-base --is-ancestor` trước khi ghi SHA.

---

## 3. Ma Trận Tác Động Xuyên Phân Hệ (`Mandatory Canonical Domain Blast Radius`)

- **`market_data` (`Module A`)**: `[UNCHANGED]` — Không sửa crate data plane hoặc schema dữ liệu giao dịch (`utif_*`, `market_bars_1m`) của `nautilus-rust-v2`.
- **`strategy_runtime` (`Module B`)**: `[UNCHANGED]` — Không sửa bộ lọc, cổng vào/thoát lệnh hay logic chiến lược trading.
- **`research` (`Module C`)**: `[UNCHANGED]` — Không sửa thuật toán WFO, HMM hoặc HSM8 của `nautilus-rust-v2`.
- **`governance` (`Harness OS / Module D Telemetry`)**: `[AFFECTED]` — Bổ sung `project_id` + khóa ghép `(project_id, wt_id)` trên DB `:5442`, hợp nhất ghi `worktree_cards`, `task_execution_ledger`, `session_handovers`, `defect_registry` và xuất `TRACE_REGISTRY.md` vào đúng luồng `NRH` (`--prepare-wt`, `--complete-seal`, `--sync` trên `main`, `export-ledger`).
- **`portfolio` (`Module E`)**: `[UNCHANGED]` — Không sửa cấu hình danh mục hay kiểm soát phơi nhiễm vốn.
- **`execution` (`Module E`)**: `[UNCHANGED]` — Không sửa cổng rủi ro thực thi hay đặt lệnh trên sàn.
- **`dashboard` (`Presentation`)**: `[UNCHANGED]` — Không sửa giao diện web `:8089` hoặc JSON wire API của dashboard giao dịch.
