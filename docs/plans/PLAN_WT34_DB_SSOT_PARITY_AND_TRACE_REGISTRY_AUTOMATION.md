---
id: PLAN_WT34_DB_SSOT_PARITY_AND_TRACE_REGISTRY_AUTOMATION
spec_id: SPEC_WT34_DB_SSOT_PARITY_AND_TRACE_REGISTRY_AUTOMATION
milestone: WT-34
status: IN_PROGRESS
---

# KẾ HOẠCH THỰC THI `WT-34` (`PLAN_WT34_DB_SSOT_PARITY_AND_TRACE_REGISTRY_AUTOMATION.md`)

> **Ràng buộc kiến trúc (`Zero Parallel Flows`)**: Toàn bộ cơ chế đồng bộ phải chạy tự động trong đúng các lệnh `NRH` hiện hữu (`--prepare-wt`, `--pipeline`/`--complete-seal`, `--sync --verify` trên `main`, `export-ledger`), **tuyệt đối không** tạo CLI flag mới rời rạc hay duy trì script Python nạp song song.

## 1. Hạng Mục A — Schema PostgreSQL `:5442` & Cô Lập `project_id` (`RC-5`)
1. Cập nhật [`sql/02_harness_master_schema.sql`](../../sql/02_harness_master_schema.sql) và [`sql/04_enterprise_platform_rag_and_mcp.sql`](../../sql/04_enterprise_platform_rag_and_mcp.sql):
   - Thêm cột `project_id VARCHAR(32) NOT NULL DEFAULT 'nautilus-rust-v2' CHECK (project_id IN ('harness-flow', 'nautilus-rust-v2', 'shared'))` vào `harness.worktree_cards`, `harness.defect_registry`, `harness.security_audit_events`, `harness.otel_trace_summaries`.
   - Đổi `PRIMARY KEY` của `harness.worktree_cards` thành `(project_id, wt_id)` và nâng cấp 3 FK con thành `FOREIGN KEY (project_id, wt_id) REFERENCES harness.worktree_cards(project_id, wt_id) ON DELETE CASCADE`.
   - Thêm `project_id` vào view `harness.trace_registry` (giữ nguyên các cột hiện có để tương thích đọc).
2. Thực thi khối migration idempotent lên PostgreSQL `:5442` đang chạy (`DO $$ ... END $$;`), gán đúng `project_id` cho các bản ghi đang có (`24` dòng `defect_registry` $\to$ `nautilus-rust-v2`, `1` dòng `otel_trace_summaries` `wt-wt-33-*` $\to$ `harness-flow`).

## 2. Hạng Mục B — Đồng Bộ Đủ 7 Cột `SPEC_16` & Khóa `(project_id, wt_id)` Trong `NRH` (`RC-1`, `RC-5`)
1. Mở rộng `WorktreeHarnessCardState` trong [`crates/nautilus-rust-harness/src/main.rs`](../../crates/nautilus-rust-harness/src/main.rs) với `#[serde(default)]`: `project_id`, `epoch`, `topic`, `spec_path`, `plan_path`, `trace_path`, `rubric_score`, `decisions_count`.
2. Thêm helper chuẩn `derive_epoch_for_wt_id(wt_id)` và `hydrate_card_metadata_from_repo(repo_root, card)` điền tự động `project_id`, `epoch`, `topic` (tách từ `SPEC_WT<X>_<TOPIC>.md`), `spec_path`, `plan_path`, `trace_path` tại `--prepare-wt`, `--pipeline` và `--complete-seal`.
3. Nâng cấp `build_sync_worktree_card_sql`, `persist_watchdog_otel_summary`, `save_worktree_states` và `export_state_to_json` lọc/upsert theo `(project_id, wt_id)` và không ghi đè rỗng lên metadata đã có.

## 3. Hạng Mục C — Hợp Nhất Ghi `task_execution_ledger`, `session_handovers`, `defect_registry` & Hậu Merge (`RC-2`, `RC-3`, `RC-4`)
1. **`--complete-seal` & `--pipeline` Pass 2 (`RC-3`, `RC-4`)**:
   - Tạo SQL builders thuần Rust và upsert idempotent vào `harness.task_execution_ledger`, `harness.session_handovers` và `harness.defect_registry` (từ `defect_and_bug_registry.json`) gắn đúng `project_id`.
   - Khi DB `:5442` sẵn sàng, tự xuất lại `docs/traces/TRACE_REGISTRY.md` từ view `harness.trace_registry WHERE project_id = ...`.
2. **`export-ledger` (`RC-4`)**:
   - Khi chạy `export-ledger`, xuất đồng bộ cả `ENGINEERING_LESSONS_LEDGER.md` (hoặc `HARNESS_OS_LESSONS_LEDGER.md`) và `docs/traces/TRACE_REGISTRY.md` theo đúng `project_id`.
3. **`--sync` trên nhánh `main` gốc (`RC-2`)**:
   - Khi `--sync` chạy trực tiếp trên nhánh `main` (không nằm trong `.worktrees/`), kiểm tra các card `CLOSED_WITH_EVIDENCE` có `merged_main_sha == "SEALED_AND_READY_FOR_FF_MERGE"` (hoặc rỗng): nếu `git merge-base --is-ancestor <branch_name> HEAD` đúng, tự lấy commit SHA thực từ `git log` trên `HEAD`, cập nhật `worktree_harness_state.json`, upsert DB `:5442`, và làm mới `docs/traces/TRACE_REGISTRY.md` (an toàn offline khi CI không có PG `:5442`).

## 4. Hạng Mục D — Kiểm Định, Niêm Phong `WT-34` & Đề Xuất Build Release (Khi Có Lệnh Owner)
1. Bổ sung unit test bao phủ đủ `RC-1..RC-5` (composite PK SQL, JSON backward-compat, epoch/topic derivation, ledger/handover SQL builders, `TRACE_REGISTRY.md` deterministic formatting, `main` ancestor merge SHA resolution).
2. Chạy đầy đủ `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `python scripts/guards/aerospace_icd_guard.py --git-diff`, `--sync --verify`, `--dbtest-verify WT-34`, `--audit-quality WT-34`, `--close-prepare WT-34`.
3. Chờ Owner `\vault\sign WT-34` $\to$ Remote CI xanh $\to$ `--complete-seal WT-34` $\to$ merge `main`; chỉ build **`NRH-1.4.7`** khi được Owner phê duyệt riêng.
