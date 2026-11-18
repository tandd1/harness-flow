---
id: PLAN_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: NRH-1.2.13
status: COMPLETED_VERIFIED
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - Cargo.toml
  - tools/harness/hsm8_memory_retriever.py
  - tools/harness/import_trace.py
  - sql/01_harness_os_services_live_schema.sql
  - docs/traces/ENGINEERING_LESSONS_LEDGER.md
  - docs/traces/HARNESS_OS_LESSONS_LEDGER.md
  - AGENTS.md
  - .agents/rules/maker_checker_policy.md
  - .agents/rules/ssot-and-atlas-governance.md
  - .agents/skills/learning-hsm8-bridge/SKILL.md
  - .agents/skills/learning-hsm8-bridge/references/taxonomy_and_memory_retrieval.md
  - .agents/skills/ops-harness-task-prep/SKILL.md
  - docs/specs/SPEC_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md
  - docs/plans/PLAN_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md
created_at: 2026-11-18
commit_binding: null
---

# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_14` / `NRH-1.2.13`): LỘ TRÌNH 5 GÓI CÔNG VIỆC TRIỂN KHAI VÒNG LẶP HỌC TẬP KHÉP KÍN DỰA TRÊN DATABASE, CHUẨN HÓA SCHEMA QUAN HỆ 3 BẢNG SSOT (FULL PROVENANCE), ĐỒNG BỘ TOÀN DIỆN RULES/SKILLS, NÂNG CẤP NHỊ PHÂN VÀ ĐO LƯỜNG ĐỊNH LƯỢNG

- **Tài liệu Đặc tả (`1:1 Symmetric Pairing`)**: [`docs/specs/SPEC_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md`](file:///D:/harness-flow/docs/specs/SPEC_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md)
- **Kế hoạch Thực thi (`1:1 Symmetric Pairing`)**: [`docs/plans/PLAN_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md`](file:///D:/harness-flow/docs/plans/PLAN_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md)
- **Kho thực thi**: `D:\harness-flow`, `D:\nautilus-rust-v2`
- **Cơ sở dữ liệu SSOT**: PostgreSQL container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`
- **Phiên bản Binary Đích**: `NRH-1.2.13` (Kế thừa và hoàn thiện từ `NRH-1.2.12`)
- **Trạng thái**: `DRAFT_READY_FOR_ANALYSIS`

---

## 1. Phân Rã Các Gói Công Việc (`Work Packages Breakdown`)

Lộ trình thực thi được phân rã thành 5 Work Packages độc lập và đối soát chéo, bảo đảm **xử lý tận gốc (Root Cause First)**, không code chắp vá tạm bợ, có đầy đủ **chứng từ nguồn gốc (Full Provenance)**, lưu vết toàn diện dữ liệu giao dịch của Bot V7 & V11 tại entry/exit, và **đồng bộ triệt để hệ thống văn bản quản trị**:

```mermaid
flowchart TD
    WP1["WP-01: Khởi Tạo Schema Master 3 Bảng Quan Hệ Trên Postgres :5442 (harness.lessons_learned, engineering, trade)"]
    WP2["WP-02: Phân Loại & Seeding Dữ Liệu 3 Tầng Kèm Gắn Chứng Từ Nguồn Gốc (L-001..L-062, HL-001..HL-009, HSM8 Recs)"]
    WP3["WP-03: Đồng Bộ Toàn Bộ Hệ Thống Hiến Pháp, Rules & Skills (AGENTS.md, maker_checker, hsm8-bridge)"]
    WP4["WP-04: Nâng Cấp Logic main.rs Cho NRH-1.2.13 (JIT Scoped Query, Anti-Loosening, Lệnh export-ledger, Auto DB Sink)"]
    WP5["WP-05: Biên Dịch, Test Theo 4 Câu Hỏi Tác Giả, Đóng Gói Nhị Phân & Kiểm Chứng Thực Địa Theo Chỉ Số Quant"]

    WP1 --> WP2
    WP2 --> WP3
    WP3 --> WP4
    WP4 --> WP5
```

---

### WP-01: Khởi Tạo Schema Master Quan Hệ Trên Postgres :5442 (Full Provenance, Control-Plane SSOT)
1. **Thiết lập kết nối PostgreSQL SSOT**:
   - Trỏ vào container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`.
2. **Khởi tạo DDL Schema `harness`**:
   - Chạy lệnh DDL tạo schema: `CREATE SCHEMA IF NOT EXISTS harness;`.
   - Tạo **Bảng 1: `harness.lessons_learned`** (Định danh, project_id, domain, 3-tier lifecycle: `VALID`/`SUPERSEDED`/`DEPRECATED`, `effectiveness_score`, `hit_count`).
   - Tạo **Bảng 2: `harness.lesson_engineering_details`** (1:1 mở rộng code: `affected_crates`, `task_id`, `trace_id`, `commit_sha`, `root_cause_class`, `failing_signature`, `remedy_recipe`, `anti_pattern_ast`).
   - Tạo **Bảng 3: `harness.lesson_trade_contexts`** (1:1 mở rộng giao dịch: `strategy_id` 'V7-RUST'/'V11-RUST', `symbol`, `source_trade_id` FK to `public.utif_trade_snapshot`, `source_recommendation_id` FK to `public.hsm8_recommendations`, `source_signal_id` FK to `public.rejected_signals`).
     - Lưu đầy đủ ngữ cảnh VÀO LỆNH: `entry_ts`, `entry_price`, `direction`, `quantity`, `notional_usd`, `entry_reason`, `entry_regime`, `entry_indicators` (JSONB: CVD, OBI, Hawkes, ADX, Choppy, Vol, KER, Hurst, Absorption), `entry_gates_passed`.
     - Lưu đầy đủ ngữ cảnh THOÁT LỆNH: `exit_ts`, `exit_price`, `hold_duration_seconds`, `exit_reason` (6 từ điển), `exit_regime`, `exit_indicators`.
     - Lưu kết quả lợi nhuận: `realized_pnl_usd`, `realized_pnl_r`, `mfe_r`, `mae_r`, `slippage_usd`, `commission_usd`.
     - Lưu phân tích hối tiếc HSM8: `regret_lesson_kind`, `regret_score`, `parameter_path`, `current_param_value`, `suggested_param_value`, `evidence_math`.
   - Tạo **Bảng 4: `harness.worktree_cards`** (SSOT trạng thái vòng đời Worktree, thay thế file tĩnh `worktree_harness_state.json` và tích hợp 4 trường JSONB chứa chứng từ `settled_state_card`, `watchdog_cognitive_card`, `dbtest_canary_card`, `ci_attestation_card`, xóa bỏ hoàn toàn 85+ file receipt rời rạc).
   - Tạo **Bảng 5: `harness.defect_registry`** (Quản lý khiếm khuyết/defect tự động, thay thế `defect_and_bug_registry.json`).
   - Tạo **View JIT Injection: `harness.v_active_lessons`** (Tự động join 3 bảng bài học và lọc `validity_state = 'VALID'`).
   - Tạo **View Bảng Điểm: `harness.v_learning_scorecard`** (Động hóa toàn bộ chỉ số thẩm định, xóa bỏ hoàn toàn 2 file tĩnh `learning_loop_scorecard.json` và `harness_learning_scorecard.json`).
   - Tạo các chỉ mục tối ưu: `idx_harness_lessons_jit`, `idx_harness_eng_crates` (GIN), `idx_harness_trade_lookup`, `idx_worktree_cards_state`, `idx_defect_sig`.
3. **Cập nhật script công cụ Python sẵn có**:
   - Cập nhật [`tools/harness/hsm8_memory_retriever.py`](file:///D:/harness-flow/tools/harness/hsm8_memory_retriever.py) trỏ đúng cổng 5442 và nhận tham số `--project-id`.

---

### WP-02: Phân Loại, Seeding Dữ Liệu 3 Tầng, Di Chuyển State Cũ & Đối Soát Tính Toàn Vẹn (Full Data Synchronization)
1. **Rà soát & Di trú toàn bộ dữ liệu bài học code hiện hữu (71 bài học)**:
   - Bài học bộ máy công cụ $\rightarrow$ `project_id = 'harness-flow'`, `domain = 'ENGINEERING'` (mã `HL-001..HL-009`).
   - Bài học nghiệp vụ Rust trading $\rightarrow$ `project_id = 'nautilus-rust-v2'`, `domain = 'ENGINEERING'` (mã `L-001..L-062`).
   - Đánh dấu các bài học Cython cũ là `validity_state = 'DEPRECATED'` (Tầng 3).
   - Đánh dấu các luật sống còn của Rust là `validity_state = 'VALID'` (Tầng 1).
2. **Di trú toàn bộ dữ liệu bài học chiến lược giao dịch hiện hữu (27 HSM8 Recommendations)**:
   - Di chuyển 27 khuyến nghị trong `public.hsm8_recommendations` sang `harness.lessons_learned` (`domain = 'QUANT_STRATEGY'`) và `harness.lesson_trade_contexts`, liên kết với các trade tương ứng trong `public.utif_trade_snapshot`.
3. **Di chuyển 25 thẻ Worktree Cards & Defect Registry hiện hữu**:
   - Parse `docs/reports/worktree_harness_state.json` (25 cards WT-1..WT-25) và nạp vào bảng `harness.worktree_cards`.
   - Parse `docs/reports/defect_and_bug_registry.json` và nạp vào bảng `harness.defect_registry`.
4. **Chạy kịch bản nạp dữ liệu ban đầu & Đối soát tính toàn vẹn (Data Parity Verification)**:
   - Thực thi kịch bản `tools/harness/seed_lessons_and_state.py` nạp toàn bộ danh mục bài học, worktree cards, defects vào PostgreSQL cổng 5442.
   - Chạy các truy vấn SQL kiểm toán đối chiếu: Xác nhận đủ 71 bài học kỹ thuật, 27 bài học chiến lược, 25 worktree cards, bảo đảm 100% khớp dữ liệu và không thất thoát bất kỳ bản ghi lịch sử nào.

---

### WP-03: Đồng Bộ Toàn Bộ Hiến Pháp, Rules, Skills & Cập Nhật Doct-as-Code / Architecture-as-Code
1. **Cập nhật [`AGENTS.md`](file:///D:/harness-flow/AGENTS.md) (Hiến pháp trung tâm)**:
   - Sửa Mục 4 (Lifecycle Flow): Trạm 1 (`--prepare-wt`) nạp JIT trực tiếp từ Database PostgreSQL cổng 5442 theo đúng `project_id`. Trạm 7 (`--complete-seal`) tự động đóng gói bài học và cập nhật trạng thái worktree vào DB.
   - Sửa Mục 5 (Maker-Checker): Khẳng định `harness.lessons_learned` và `harness.worktree_cards` là Master SSOT. **Cấm Agent tự ý sửa file `ENGINEERING_LESSONS_LEDGER.md` hoặc `worktree_harness_state.json` bằng tay**.
2. **Cập nhật [`.agents/rules/maker_checker_policy.md`](file:///D:/harness-flow/.agents/rules/maker_checker_policy.md)**:
   - Đưa tiêu chí kiểm tra Anti-Loosening Gate và xác nhận bài học đã được máy nạp từ DB (cờ `db_lessons_injected`) vào checklist nghiệm thu bắt buộc của Checker.
3. **Cập nhật [`.agents/rules/ssot-and-atlas-governance.md`](file:///D:/harness-flow/.agents/rules/ssot-and-atlas-governance.md)**:
   - Quy định rõ: Database :5442 là Master SSOT. Mọi file `.md` về bài học chỉ là Bản Xuất Đọc (Generated Read-Only View) phục vụ con người xem qua lệnh `harness-cli export-ledger`.
4. **Cập nhật [`.agents/skills/learning-hsm8-bridge/SKILL.md`](file:///D:/harness-flow/.agents/skills/learning-hsm8-bridge/SKILL.md) & references**:
   - Chuyển toàn bộ cơ chế từ việc "quét thư mục markdown tĩnh / cổng 5432 cũ" sang "kết nối PostgreSQL cổng 5442, truy vấn có phân vùng theo `project_id` và phân loại 2 vòng lặp `ENGINEERING` vs `QUANT_STRATEGY`".
5. **Cập nhật [`.agents/skills/ops-harness-task-prep/SKILL.md`](file:///D:/harness-flow/.agents/skills/ops-harness-task-prep/SKILL.md)**:
   - Cập nhật Invariant tại bước G-1 PREPARE: Lệnh `harness-cli --prepare-wt` tự động inject Top-3..5 bài học `ACTIVE` từ DB vào file Trace và in console, không cần Agent tự đọc sổ cái markdown.
6. **Cập nhật `.gitignore` trên cả hai kho mã**:
   - Chặn vĩnh viễn việc commit các file receipt rời rạc và scorecard tĩnh:
     ```gitignore
     docs/reports/dbtest_canary_receipt_*.json
     docs/reports/ci_attestation_receipt_*.json
     docs/reports/watchdog_cognitive_report_*.json
     docs/reports/settled_state_card_*.json
     docs/reports/learning_loop_scorecard.json
     docs/reports/harness_learning_scorecard.json
     ```
7. **Cập nhật [`D:\nautilus-rust-v2\AGENTS.md`](file:///D:/nautilus-rust-v2/AGENTS.md)**:
   - Bổ sung quy định: Toàn bộ bài học kỹ thuật Rust, bài học giao dịch Quant và trạng thái Worktree của `nautilus-rust-v2` được quản lý thống nhất trong Database trung tâm với `project_id = 'nautilus-rust-v2'`.
8. **Đồng bộ hóa Doct-as-Code & Architecture-as-Code**:
   - Thực thi `cargo run --manifest-path D:\nautilus-rust-v2\Cargo.toml --bin arch_doc_sync -- --sync --verify` để đồng bộ 8 thẻ `@doct` chuẩn hóa trên các file crate Rust.
   - Cập nhật `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` và `docs/architecture/living_atlas_status.json`.
   - Chạy `graphify update .` trên cả hai kho mã để cập nhật đồ thị kiến trúc tri thức và làm mới `docs/architecture/migration_ssot_registry.json`.

---

### WP-04: Nâng Cấp Logic Mã Nguồn `crates/nautilus-rust-harness/src/main.rs`, Cổng Rà Soát Cuối & Xử Lý Nợ Kỹ Thuật
1. **Tự Động Nhận Diện Dự Án (`auto_detect_project_id`)**:
   - Nhận diện tự động: Nếu thư mục làm việc chứa `harness-flow` $\rightarrow$ `project_id = "harness-flow"`; nếu chứa `nautilus-rust-v2` $\rightarrow$ `project_id = "nautilus-rust-v2"`.
2. **Cải tiến lệnh `--prepare-wt <wt_id>` (Thì 1 - JIT Memory Injection Scoped & Đăng Ký Thẻ Vào DB)**:
   - Truy vấn Top-3..5 bài học `validity_state = 'VALID'` thuộc đúng `project_id` từ view `harness.v_active_lessons` trên DB :5442 và inject vào đầu file `TRACE_WT<X>.md`.
   - Đăng ký thẻ Worktree Card trực tiếp vào bảng `harness.worktree_cards` trên PostgreSQL bằng `INSERT ... ON CONFLICT (wt_id) DO UPDATE`.
3. **Cải tiến việc lưu trữ Attestation Receipts trong `--attest-cicd` và `--canary-db`**:
   - Thay vì mở luồng ghi ra file `ci_attestation_receipt_{wt_slug}.json` và `dbtest_canary_receipt_{wt_slug}.json`, cập nhật trực tiếp trường JSONB `ci_attestation_card` và `dbtest_canary_card` trong `harness.worktree_cards`.
4. **Cài Đặt Cổng Rà Soát Cuối Hậu Thực Thi (Post-Execution Quality, Token & Anti-Slop Audit Gate)**:
   - Thêm lệnh CLI `harness-cli --audit-quality <wt_id>` và tích hợp làm điều kiện tiên quyết bắt buộc trước khi cấp quyền hiển thị `🛑 [AWAITING_OWNER_APPROVAL]` trong `--close-prepare`:
     - **Lớp 1 (Defect & Latent Bug Audit)**: Quét sạch cảnh báo `cargo clippy`, chặn đứng các hàm `.unwrap()` / `.expect()` trái phép vi phạm `L5_FAIL_CLOSED`, phát hiện chia cho 0 và float NaN/Inf.
     - **Lớp 2 (Anti-Slop & Concurrent Duplication Audit)**: So sánh AST và symbol giữa các worktree đang mở; phát hiện các struct, enum, hàm utility bị trùng lặp nghiệp vụ do code song song; gỡ bỏ toàn bộ code scaffolding và synthetic mock slop.
     - **Lớp 3 (SSOT Architecture Taxonomy Audit)**: Đối chiếu tên struct/module/field với `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`; phát hiện và chặn đứng hiện tượng phân mảnh danh pháp giữa 2 kho mã.
     - **Lớp 4 (Token Waste & Repetition Audit)**: Quét log phát hiện vòng lặp thăm dò (polling loop) hoặc thao tác đọc/ghi file lặp lại nhiều lần; cưỡng chế batching command và cảnh báo `/compact` khi token meter $\ge 70\%$.
     - **Lớp 5 (New File Audit & In-Codebase Reuse Gate)**: Quét `git status --porcelain` liệt kê toàn bộ file mới; đối chiếu với catalog mã nguồn hiện hữu; nếu chức năng có thể tích hợp/mở rộng vào file sẵn có thì lập tức từ chối và yêu cầu Agent tối ưu hóa, tái sử dụng file có sẵn (In-Codebase Reuse First — Rung 2 Ponytail Minimalist Ladder).
5. **Tích hợp Cổng Anti-Loosening & Kiểm Toán 6 Khối DO-178C trong `--close-prepare <wt_id>`**:
   - Quét Git Diff chống nới lỏng test/timeout/linter và kiểm toán 6 khối chuẩn DO-178C.
   - Cập nhật trực tiếp `watchdog_cognitive_card` và `settled_state_card` vào bảng `harness.worktree_cards` trên DB thay vì ghi file JSON rời rạc.
6. **Cải tiến lệnh `--complete-seal <wt_id>` (Thì 4 - Auto DB Sink Kèm Provenance)**:
   - Tự động parse khối `[LESSON_CANDIDATES]` từ Trace, sinh mã bài học mới và INSERT thẳng vào bảng `harness.lessons_learned` và `harness.lesson_engineering_details`.
   - Cập nhật `lifecycle_state = 'SEALED'` và `merged_main_sha` vào bảng `harness.worktree_cards`.
7. **Bổ sung lệnh CLI `harness-cli export-ledger` và `harness-cli export-state`**:
   - `harness-cli export-ledger`: Kết xuất danh sách bài học từ DB ra file Markdown khi cần xem.
   - `harness-cli export-state`: Kết xuất trạng thái 25+ worktrees ra file JSON cục bộ khi cần kiểm tra ngoại tuyến.
8. **Thực thi dọn dẹp nợ kỹ thuật (Purge Legacy Receipt Files)**:
   - Thực thi xóa bỏ 85+ file receipt cũ `docs/reports/*_wt*.json` khỏi Git trên `nautilus-rust-v2`.

---

### WP-05: Biên Dịch, Test Theo 4 Câu Hỏi Tác Giả, Đóng Gói Nhị Phân & Đo Lường Định Lượng
1. **Bộ Kiểm Thử Đơn Vị Mới Dựa Trên 4 Câu Hỏi Tác Giả**:
   - `test_project_scoped_jit_retrieval`: Xác minh `harness-flow` không bao giờ nhận nhầm bài học của `nautilus-rust-v2` và ngược lại.
   - `test_dual_domain_classification`: Xác minh phân loại chính xác bài học code kỹ thuật vs bài học lệnh giao dịch quant.
   - `test_full_provenance_integrity`: Xác minh tính toàn vẹn của các trường chứng từ nguồn gốc (`origin_kind`, `trace_id`, `source_trade_id`).
   - `test_worktree_card_db_persistence`: Xác minh đăng ký và chuyển đổi trạng thái thẻ Worktree trong DB loại bỏ hoàn toàn race condition.
   - `test_export_ledger_markdown_fidelity`: Xác minh lệnh xuất Markdown tạo file chuẩn xác từ DB.
   - `test_anti_loosening_detection`: Bắt lỗi nới lỏng test/timeout.
   - `test_post_execution_audit_gate_defect_check`: Xác minh cổng chặn phát hiện và ngắt ngay khi có unwrap hoặc lỗi clippy.
   - `test_in_codebase_reuse_new_file_gate`: Xác minh từ chối tạo file mới nếu chức năng đã tồn tại trong module sẵn có.
2. **Biên Dịch & Đóng Gói Nhị Phân `NRH-1.2.13`**:
   - Tăng phiên bản `Cargo.toml` lên `1.2.13`.
   - Chạy `cargo test` (100% pass) và `cargo clippy` (0 warnings).
   - Biên dịch bản release: `cargo build --release`.
   - Đóng gói vào `bin/releases/NRH-1.2.13/`, tính mã băm FNV1a-64, sinh `runtime_manifest.json` và `.fnv1a64`.
   - Cập nhật `harness/config/rust_runtime_registry.json` và đồng bộ runtime lock sang `D:\nautilus-rust-v2\.agents\harness_runtime_lock.json`.
3. **Thử Nghiệm Thực Địa End-to-End & Đo Lường Chỉ Số Quant**:
   - Chạy thử lệnh `export-ledger` cho cả 2 project.
   - Thử nghiệm JIT nạp bài học trên worktree giả lập và seal tự động vào DB.
   - Xác nhận 6 chỉ số định lượng trong Khung Đánh Giá Quant (WFER $\ge 65\%$, Sim2Real drift $\le 5\%$, $DRR = 0\%$, Token $\le 1,500$).
   - Bàn giao cho Chủ sở hữu.

---

## 2. Ma Trận Kiểm Chứng Cổng Chặn Toàn Diện (`Gate Verification Matrix`)

| Trạm Kiểm Soát | Điều Kiện Vượt Qua | Công Cụ & Tín Hiệu Xác Minh |
| :---: | :--- | :--- |
| **G-1 (DB Schema & Data Parity Gate)** | Schema `harness` có đầy đủ 3 bảng quan hệ và 2 views; 100% dữ liệu 71 bài học, 27 khuyến nghị HSM8 và 25 cards được nạp đầy đủ. | `psql` query đối soát `COUNT(*)` và PK/FK |
| **G-2 (Spec & Governance Gate)** | `SPEC_14` và `PLAN_14` đối xứng 1:1; Toàn bộ 6 văn bản quy tắc và kỹ năng liên quan được cập nhật đồng bộ. | Git diff, file check |
| **G-3 (Source Code & Post-Audit Gate)** | Mã nguồn Rust cài đặt đủ JIT Scoped Query, Anti-Loosening, Auto DB Sink với Provenance, và Cổng Rà Soát Cuối 5 lớp (`--audit-quality`). | `cargo check` & `harness-cli --audit-quality` |
| **G-4 (Unit, Clippy & In-Codebase Reuse Gate)** | 100% unit tests theo 4 câu hỏi tác giả pass; clippy sạch 0 cảnh báo; kiểm tra tái sử dụng mã nguồn đạt chuẩn. | `cargo test`, `cargo clippy` |
| **G-5 (Release Binary Gate)** | Nhị phân `NRH-1.2.13` đóng gói chuẩn, FNV1a-64 hợp lệ, registry và runtime lock đồng bộ hoàn toàn. | `harness-cli --version` |
| **G-6 (Field Verification & Doct Parity Gate)** | Lọc đúng bài học theo project, không bắt sửa file `.md`, 85+ file receipt đã bị xóa sạch khỏi Git, `arch_doc_sync` verified 0 action required, Graphify up to date. | Thực thi Station 1, 4 & 7 + `arch_doc_sync --verify` |
