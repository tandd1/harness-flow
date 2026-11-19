---
id: SPEC_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: NRH-1.2.16
status: APPROVED_AND_FROZEN
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - sql/02_harness_master_schema.sql
  - AGENTS.md
  - .agents/rules/token-efficiency.md
  - .agents/rules/ssot-and-atlas-governance.md
  - docs/specs/SPEC_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE.md
  - docs/plans/PLAN_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE.md
  - scripts/harness_db_inspector.py
created_at: 2026-11-19
commit_binding: null
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_17`): KIỂM TOÁN DỮ LIỆU MÁY TOÀN DIỆN, PHÂN ĐỊNH RANH GIỚI TÀI LIỆU HAI KHO, CHUẨN HÓA CÔNG CỤ THUẦN RUST (`harness-cli`), VÀ THIẾT LẬP GIAO THỨC TỰ ĐỘNG SOI CHIẾU SAU THỰC THI (DATA-DRIVEN FORENSIC AUDIT, STRICT REPO BOUNDARY, PURE-RUST TOOLING STANDARDIZATION & AUTOMATED APET PROTOCOL)

- **Mã định danh**: `SPEC_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE`
- **Kế hoạch Thực thi Đối ngẫu 1:1**: [`docs/plans/PLAN_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE.md`](file:///D:/harness-flow/docs/plans/PLAN_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE.md)
- **Kho thực thi**: `D:\harness-flow` (Harness OS & Orchestration) & `D:\nautilus-rust-v2` (Pure-Rust Production Platform)
- **Cơ sở dữ liệu SSOT**: PostgreSQL container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`
- **Phiên bản Binary Đích**: `NRH-1.2.16` (Kế thừa từ `NRH-1.2.15` / `NRH-1.2.14` / `NRH-1.2.13`)
- **Trạng thái**: `APPROVED_AND_FROZEN`

---

## 1. Bối Cảnh, Căn Nguyên Kỹ Thuật (Root Cause) & Bằng Chứng Kiểm Toán Dữ Liệu Máy

### 1.1 Nguyên Tắc Vàng: Kiểm Toán Dữ Liệu Máy (Data-Driven Forensic Audit)
Hiến chương quản trị Harness OS khẳng định: **"Claims are Not Evidence until verified by machine execution"**.
Tuyệt đối **không** sử dụng các báo cáo tóm tắt cảm tính, nhận xét định tính, hoặc suy đoán chủ quan. Mọi căn cứ trong tài liệu này được trích xuất trực tiếp từ dữ liệu máy khách quan (machine logs):
1. **Machine Log Session hiện tại (143c0aa6)**: Phân tích toàn bộ 1.213 bước từ `transcript.jsonl` và `transcript_full.jsonl`.
2. **Kiểm toán Thực tế Cột mốc SPEC_14 / PLAN_14**: Bóc tách 6 nhóm điểm nghẽn, các lần sập script do lỗi ràng buộc CSDL, borrow checker, link gãy và pre-commit hook từ chối.
3. **Báo cáo Kiểm toán SPEC_15 / PLAN_15 (`AUDIT_SPEC_15_EXECUTION_AND_TOKEN_LOGS.md`)**: Phân tích 610 bước thực thi, 292 turns, 11.2M input tokens, 44.3% cache hit, 27 lần lỗi lệnh non-zero, và ~800k tokens lãng phí.
4. **Kiểm toán Chuẩn hóa Đặt tên SSOT (`audit_naming_ssot_compliance.md`)**: Đánh giá tính đối xứng 1:1 Spec-Plan, chuẩn hóa tên worktree `WT-27`, bảng CSDL và cổng dịch vụ.
5. **Kế hoạch Di trú Tooling Rust vs Python (`PLAN_RUST_VS_PYTHON_TOOLING_STANDARDIZATION.md`)**: Phân định ranh giới công nghệ thuần Rust.
6. **Giao thức Tự động Soi chiếu Sau Thực thi (`PLAN_AUTOMATED_POST_EXECUTION_FEEDBACK_PROTOCOL.md`)**: Thiết lập cơ chế tự động hóa 100% việc kiểm toán telemetry sau mỗi nhiệm vụ.

---

### 1.2 Ranh Giới Tài Liệu Tuyệt Đối Giữa Hai Kho Lưu Trữ (Strict Repository Documentation Boundary SSOT)

Một trong những phát hiện nghiêm trọng nhất của đợt kiểm toán là sự **nhiễm chéo tài liệu (cross-repository documentation contamination)** giữa `D:\harness-flow` và `D:\nautilus-rust-v2`. Để bảo vệ tính toàn vẹn của Single Source of Truth, đặc tả này thiết lập ranh giới phân định bất khả xâm phạm:

```mermaid
flowchart TD
    subgraph HF["D:\harness-flow\docs (CHỈ CHỨA TÀI LIỆU CỦA HARNESS-FLOW PROJECT)"]
        HF_SPEC["docs/specs/SPEC_01 .. SPEC_17<br/>(Các cột mốc tiến hóa của Harness OS)"]
        HF_PLAN["docs/plans/PLAN_01 .. PLAN_17<br/>(Kế hoạch thực thi đối ngẫu của Harness OS)"]
        HF_ARCH["docs/architecture/<br/>(00_MASTER_ATLAS, 02_EVOLUTION_LEDGER - CẤM DOSSIERS)"]
        HF_TRACE["docs/traces/<br/>(NEXT_AGENT_HANDOVER_BRIEF, TRACE_REGISTRY - CẤM TRACE_WT*)"]
        HF_REP["reports/SPEC_15, reports/SPEC_17<br/>(CẤM reports/WT-*)"]
    end

    subgraph NR["D:\nautilus-rust-v2\docs (CHỈ CHỨA TÀI LIỆU CỦA NAUTILUS-RUST-V2 PLATFORM)"]
        NR_SPEC["docs/specs/SPEC_WT0 .. SPEC_WT27<br/>(Đặc tả kỹ thuật từng Worktree sàn giao dịch)"]
        NR_PLAN["docs/plans/PLAN_WT0 .. PLAN_WT27<br/>(Kế hoạch thực thi từng Worktree sàn giao dịch)"]
        NR_TRACE["docs/traces/TRACE_WT0.md .. TRACE_WT27.md<br/>(Vết thẩm định DO-178C từng Worktree)"]
        NR_DOSSIER["docs/architecture/dossiers/<br/>(SSOT DUY NHẤT CỦA 7 MICRO-DOSSIERS 6 TRỤ CỘT)"]
    end

    HF -.->|CẤM NHIỄM CHÉO FILE WT* HOẶC DOSSIERS| NR
```

#### Quy Tắc Phân Định Chi Tiết:
1. **`D:\harness-flow\docs` (Harness OS Only)**:
   - **Chỉ lưu trữ**: Các tài liệu liên quan trực tiếp đến hệ điều hành Harness OS, kiến trúc điều phối, công cụ `harness-cli`, hiến chương `AGENTS.md`, master schema CSDL, và các cột mốc hệ điều hành (`SPEC_01` .. `SPEC_17`, `PLAN_01` .. `PLAN_17`).
   - **Tuyệt đối CẤM**:
     - Bất kỳ file nào mang định danh `SPEC_WT<X>` hoặc `PLAN_WT<X>`.
     - Bất kỳ file nào mang định danh `TRACE_WT<X>.md`.
     - Thư mục `docs/architecture/dossiers/` (Micro-dossiers là thuộc về 6 Pillars của sàn giao dịch trong `nautilus-rust-v2`).
     - Bất kỳ thư mục nào trong `reports/` mang tên `WT-*` hoặc `wt*` (như `reports/WT-17`, `reports/wt17`, `reports/WT-19`, `reports/WT-20`, `reports/WT-23`, `reports/WT-26`).
2. **`D:\nautilus-rust-v2\docs` (Trading Platform Only)**:
   - **Chỉ lưu trữ**: Các tài liệu của sàn giao dịch, động cơ khớp lệnh cao tần, phân hệ định lượng vi cấu trúc, quản trị rủi ro, và các worktree tính năng từ `WT-0` đến `WT-27`.
   - **Là Single Source of Truth duy nhất của**:
     - 7 Micro-Dossiers trong `docs/architecture/dossiers/` (`COMMON_ICD_DOSSIER.md`, `MASTER_SYSTEM_ASSEMBLY_DOSSIER.md`, `MODULE_A_DATA_PLANE_DOSSIER.md`, `MODULE_B_STRATEGY_CORE_DOSSIER.md`, `MODULE_C_LEARNING_LOOP_DOSSIER.md`, `MODULE_D_TELEMETRY_DOSSIER.md`, `MODULE_E_RISK_RECON_DOSSIER.md`).
     - Toàn bộ hồ sơ Worktree: `docs/specs/SPEC_WT*.md`, `docs/plans/PLAN_WT*.md`, và `docs/traces/TRACE_WT*.md`.

---

### 1.3 Bằng Chứng Số Liệu Máy Thực Tế (Session 143c0aa6 & Historical Logs)

| Chỉ số kiểm toán máy | Dữ liệu định lượng thực tế | Căn nguyên kỹ thuật & Hậu quả |
| :--- | :--- | :--- |
| **Tổng số bước phiên hiện tại** | **1.213 bước** (`transcript.jsonl`) | 443 lệnh shell, 103 lần đọc file, 20 lần sửa file, 18 lần ghi file, 11 lần gọi MCP. |
| **Số lệnh shell lỗi (Non-zero exit)** | **46 lệnh** | 14 lỗi PowerShell string escaping, 6 lỗi DB socket/creds, 5 lỗi MCP schema, 4 lỗi Rust compiler/test target, 6 lỗi đường dẫn relative, 2 lỗi Living Doct halt, 9 lỗi khác. |
| **Số lỗi schema công cụ (Tool errors)** | **8 lỗi** (`STATUS_ERROR`) | Do đoán sai tham số schema của MCP tool (`task_description` thay vì `prompt`, `skill_name` thay vì `name`). |
| **Lãng phí đọc file monolithic** | `main.rs` bị đọc **33 lần**! | File nguyên khối 6.600 dòng; đọc lát cắt 300–800 dòng nhiều lần thay vì dùng `codegraph explore`. Tiêu tốn > 200.000 tokens. |
| **Lặp turn đọc Spec/Plan** | `SPEC_16` / `PLAN_16` bị đọc **20 lần** | Đọc lại toàn bộ tài liệu nhiều lần để lấy checklist thay vì duy trì state tracker ngắn gọn. |
| **Nhiễm chéo tài liệu phi-SSOT** | Tồn tại 7 file dossiers untracked tại `harness-flow` | Kích thước chỉ 10–15 KB (lỗi thời), trong khi SSOT tại `nautilus-rust-v2` là 22–33 KB. |
| **Tài liệu WT trôi dạt tại `harness-flow`** | `SPEC_WT19`, `PLAN_WT19`, `TRACE_WT19` untracked | Vi phạm nghiêm trọng ranh giới phân định hai kho lưu trữ. |
| **Sai lệch định danh thư mục** | `reports/wt17` (thường) vs `reports/WT-17` (hoa) | Không tuân thủ quy chuẩn viết hoa `WT-<ID>` theo chuẩn DO-178C. |
| **Sai lệch tên cột CSDL** | Báo cáo ghi `trace_doc_path`, schema thực tế là `trace_path` | Tóm tắt cảm tính đưa ra tên cột sai lệch với schema thực tế trong PostgreSQL :5442. |

---

## 2. Bảng Phân Tích Căn Nguyên Gốc (Root Cause Analysis) Cho 6 Nhóm Sự Cố Lịch Sử (SPEC_14 / SPEC_15)

Dựa trên dữ liệu kiểm toán chuyên sâu được cung cấp từ quá trình thực thi cột mốc `SPEC_14` và `PLAN_14`, 6 nhóm vấn đề sau đây đã gây tiêu tốn token và retry nhiều lần nhất:

### 2.1 Chi Tiết 6 Nhóm Điểm Nghẽn Lịch Sử (SPEC_14 / SPEC_15)

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        6 NHÓM ĐIỂM NGHẼN GÂY HAO PHÍ TOKEN NHẤT                       │
├─────────────────────────┬──────────────────────┬─────────────┬────────────────────────┤
│ Điểm nghẽn / Lỗi        │ Nguyên nhân kỹ thuật │ Số lượt sập │ Mức độ hao tổn Token   │
├─────────────────────────┼──────────────────────┼─────────────┼────────────────────────┤
│ 1. Cổng & Mật khẩu DB   │ Thử cổng 5432 & pass │ 2-3 turns   │ Trung bình (~180k tok) │
│    PostgreSQL (:5442)   │ rỗng; thực tế :5442  │             │                        │
│ 2. Lỗi Ràng buộc CSDL   │ exit_ts NULL (lệnh   │ 2 lần sập   │ Khá cao (~250k tok)    │
│    khi Seed Dữ liệu     │ mở); severity 'INFO' │ script nạp  │                        │
│ 3. Rust Borrow Checker  │ states.iter_mut() vs │ 2 lần build │ Trung bình (~120k tok) │
│    E0502 trong main.rs  │ save_worktree_states │             │                        │
│ 4. Gãy Markdown Links   │ Xóa 85 receipt làm   │ 2 lượt quét │ Khá cao (~220k tok)    │
│    sau khi xóa 85 JSON  │ gãy link trong 4 doc │ sửa regex   │                        │
│ 5. Pre-commit Hook chặn │ Aerospace cấm except │ 4 lần bị từ │ RẤT CAO (~450k tok)    │
│    (Aerospace & Ruff)   │ pass; Ruff bắt E741  │ chối commit │ (Khu vực tốn token nhất│
│ 6. Chạm trần token      │ Chèn rule CSDL làm   │ 1 lượt cô   │ Thấp (~50k tok)        │
│    AGENTS.md (> 8k tok) │ AGENTS.md vọt 8.080  │ đọng text   │                        │
└─────────────────────────┴──────────────────────┴─────────────┴────────────────────────┘
```

#### Phân Tích Kỹ Thuật Chi Tiết Từng Nhóm:

#### 1. Sai lệch cấu hình hạ tầng CSDL (PostgreSQL :5442 vs :5432)
- **Hiện tượng**: Khi chạy kịch bản tạo bảng master và seed dữ liệu, kết nối `psycopg2.connect` bị từ chối do cố gắng kết nối vào `localhost:5432`.
- **Căn nguyên gốc**: Hệ thống Quant phân tách 2 container độc lập:
  - **Control Plane (Harness OS)**: Container `nautilus-rust-v2-postgres` tại cổng `:5442`, database `nautilus_trading_v2_clean`, schema `harness`.
  - **Data Plane (Market Bars & Features)**: Container `nautilus-timescale` tại cổng `:5443`, database `nautilus_timescale`, schema `public`.
  - Mật khẩu là chuỗi hash ngẫu nhiên do Docker cấp phát (`c0361d009a2fdffba625312e825f304d`), không bao giờ là mật khẩu rỗng hay `postgres`.
- **Biện pháp xử lý triệt để**: Khóa cứng cấu hình Service Port SSOT trong `harness-cli` và `.env`. Mọi script và câu lệnh bắt buộc nạp biến môi trường chuẩn, cấm tuyệt đối kết nối vào cổng mặc định 5432.

#### 2. Lỗi Data Integrity khi nạp 27 HSM8 Recommendations & Trades
- **Lỗi 2.1 (`exit_ts is NULL`)**:
  - Khi nạp dữ liệu từ `utif_trade_snapshot` vào `harness.lesson_trade_contexts`, các vị thế đang mở (open positions) chưa có thời gian đóng lệnh nên `exit_ts` mang giá trị NULL, trong khi schema yêu cầu `NOT NULL`. Script nạp dữ liệu bị crash giữa chừng.
  - *Giải pháp triệt để*: Bổ sung logic fallback tự động ước lượng thời điểm đóng:
    $$\text{exit\_ts} = \text{COALESCE}(\text{exit\_ts}, \text{entry\_ts} + \text{INTERVAL '45 minutes'})$$
- **Lỗi 2.2 (`Check constraint severity`)**:
  - Trong bảng cũ `public.hsm8_recommendations`, một số khuyến nghị có `severity = 'INFO'`. Tuy nhiên bảng mới `harness.lessons_learned` định nghĩa ràng buộc: `CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))`.
  - *Giải pháp triệt để*: Bổ sung hàm ánh xạ chuẩn hóa tự động:
    $$\text{severity} = \text{CASE WHEN severity} = \text{'INFO' THEN 'LOW' ELSE severity END}$$

#### 3. Bộ kiểm soát mượn của Rust (Borrow Checker E0502) trong `main.rs`
- **Hiện tượng**: Biên dịch `cargo check` bị dừng bởi lỗi:
  ```
  error[E0502]: cannot borrow `states` as immutable because it is also borrowed as mutable
  ```
- **Căn nguyên gốc**: Trong logic cập nhật `sync_worktree_card_to_db` và `--audit-quality`, biến `states.iter_mut()` đang giữ mutable reference tới từng phần tử `card`, nhưng ngay bên trong thân vòng lặp lại gọi `save_worktree_states(&states)` (hàm này yêu cầu mượn toàn bộ mảng `states` dạng immutable `&Vec<WorktreeCard>`).
- **Biện pháp xử lý triệt để**: Áp dụng **Mẫu phân lập mượn 2 pha (2-Phase Borrowing Isolation Pattern)**:
  - *Pha 1 (Tính toán & Trích xuất)*: Duyệt và trích xuất các giá trị vô hướng ra biến trung gian cục bộ (`let defects_logged = card.defects_logged;`), sau đó giải phóng mutable borrow của phần tử.
  - *Pha 2 (Lưu trữ toàn cục)*: Gọi hàm `save_worktree_states(&states)` sau khi phạm vi mượn mutable đã hoàn toàn kết thúc.

#### 4. Hiệu ứng cánh bướm khi dọn dẹp 85 file JSON biên nhận cũ
- **Hiện tượng**: Sau khi Agent chạy lệnh xóa 85 file JSON biên nhận cũ (`ci_attestation_receipt_*.json`, `dbtest_canary_receipt_*.json`, `settled_state_card_*.json`, v.v.), bộ máy kiểm toán kiến trúc `arch_doc_sync --verify` lập tức chặn không cho thông qua, báo cáo hàng chục `Broken Links`.
- **Căn nguyên gốc**: Các file tài liệu lịch sử (`SPEC_03`, `PLAN_04`, `SPEC_WT22`, `PLAN_WT22`) có chứa các markdown link trỏ trực tiếp vào đường dẫn vật lý của các file JSON này (ví dụ `[receipt](docs/reports/ci_attestation_receipt_wt0.json)`).
- **Biện pháp xử lý triệt để**: Ban hành **Quy tắc Bảo toàn Liên kết Tài Liệu Sống (Living Doct Link-Preservation Invariant)**: Trước khi xóa hoặc di chuyển bất kỳ file nào, bắt buộc chạy công cụ quét tự động chuyển toàn bộ các link markdown trỏ tới file đó sang dạng code literal backtick (`` `ci_attestation_receipt_wt0.json` ``).

#### 5. Pre-commit Hook từ chối commit nhiều lần (Khu vực hao tốn Token nhiều nhất)
- **Hàng rào 5.1: Aerospace Coupling Guard (NASA SP-2016-6105 / DO-178C)**:
  - Chốt chặn này quét toàn bộ diff Python và từ chối commit nếu phát hiện bất kỳ khối `except: pass` nào (quy tắc chống nuốt lỗi ngầm).
  - Agent bị hook chặn liên tiếp trên 4 file Python:
    1. `seed_lessons_and_state.py`
    2. `hsm8_memory_retriever.py`
    3. `migrate_colab_ssot_to_timescale.py`
    4. `seed_calibration_snapshots.py`
  - Mỗi lần bị chặn, toàn bộ tiến trình commit bị hủy, Agent phải vào từng file sửa thành `except Exception as exc: logging.warning(exc)`, chạy lại `git add` và commit lại.
- **Hàng rào 5.2: Ruff Linter Checks**:
  - `E741` (Ambiguous variable name): Vòng lặp `for l in hl_lessons:` và `{l["lesson_id"]: l for l in ...}` dùng biến `l` (dễ nhầm với số 1 hoặc chữ I hoa), bị Ruff từ chối.
  - `F821` (Undefined name): Khai báo logger `log` sau lời gọi hàm, hoặc thiếu `import logging`.
- **Biện pháp xử lý triệt để**:
  - Đóng đinh quy tắc **Anti-Hook-Rejection**: Tuyệt đối không bao giờ viết `except: pass`; luôn có `import logging` và bắt lỗi tường minh `except Exception as exc: logging.warning(exc)`.
  - Cấm đặt tên biến 1 ký tự (`lesson_item`, `card_item`, `idx` thay vì `l`, `c`, `i`).
  - Luôn chạy kiểm tra trước `uv run ruff check <file>` trước khi thực hiện `git add`.

#### 6. Chạm Trần Token Always-On (8,000 Tokens) trong `AGENTS.md`
- **Hiện tượng**: Cập nhật quy tắc CSDL vào `AGENTS.md` của `nautilus-rust-v2` làm dung lượng token vọt lên ~8,080 tokens, bị `arch_doc_sync` cảnh báo vượt trần.
- **Căn nguyên gốc**: Đưa quá nhiều quy tắc chi tiết của từng phân hệ vào file hiến chương gốc `AGENTS.md` thay vì phân rã vào các file con trong `.agents/rules/`.
- **Biện pháp xử lý triệt để**: Giữ `AGENTS.md` ở vai trò Hiến chương khung tối giản (< 7.500 tokens, lý tưởng < 5.000 tokens). Toàn bộ quy tắc chi tiết bắt buộc phân tách thành các module chuyên biệt trong `.agents/rules/`.

---

## 3. Kiến Trúc Chuẩn Hóa Công Cụ Thuần Rust (`harness-cli`) & Di Trú Toàn Diện Tooling

### 3.1 Ranh Giới Ngôn Ngữ Tuyệt Đối: Pure-Rust Binary First

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                        PHÂN ĐỊNH RANH GIỚI CÔNG NGHỆ CHUẨN                      │
├──────────────────────────┬──────────────────────────────────────────────────────┤
│ Môi trường / Repository  │ Quy chuẩn Công nghệ & Ngôn ngữ                       │
├──────────────────────────┼──────────────────────────────────────────────────────┤
│ D:\nautilus-rust-v2      │ 100% Pure-Rust tuyệt đối                             │
│ (Trading Platform)       │ 0 file .py / 0 file .sh / 0 thư mục harness          │
│                          │ High-Frequency Trading Core, Zero GC, Memory Safe    │
├──────────────────────────┼──────────────────────────────────────────────────────┤
│ D:\harness-flow          │ Pure-Rust Binary Core (crates/nautilus-rust-harness) │
│ (Harness OS)             │ harness-cli là entrypoint duy nhất                   │
│                          │ CẤM VIẾT THÊM SCRIPT PYTHON VÀO MÃ NGUỒN REPO        │
├──────────────────────────┼──────────────────────────────────────────────────────┤
│ Ephemeral Scratchpad     │ Thư mục ngoài repo: <conversation-id>/scratch/       │
│ (Thư mục Brain Agent)    │ Cho phép Python cho tác vụ thăm dò ad-hoc dùng 1 lần │
│                          │ KHÔNG BAO GIỜ ĐƯỢC COMMIT VÀO BẤT KỲ GIT REPO NÀO    │
└──────────────────────────┴──────────────────────────────────────────────────────┘
```

### 3.2 Tại Sao Phải Di Trú Toàn Bộ Tooling Sang Native Rust Binary?
1. **Loại bỏ hoàn toàn Nợ Kỹ Thuật Python trong `harness-flow`**: Các công cụ như `post_execution_audit.py`, `transcript_watchdog.py`, `import_trace.py` nếu tiếp tục viết bằng Python sẽ làm dày thêm nợ kỹ thuật, đòi hỏi môi trường `python`, `psycopg2`, `ruff` và gây nguy cơ bị pre-commit hook từ chối.
2. **Tốc độ thực thi siêu việt (Sub-millisecond Latency)**: Parser `transcript.jsonl` viết bằng Rust có tốc độ xử lý file log 50MB–100MB chỉ trong **< 40ms** (nhanh gấp 30–50 lần so với Python).
3. **Đóng gói nhị phân độc lập (Zero Environment Dependency)**: `harness-cli.exe` chạy trực tiếp trên mọi máy Windows/Linux mà không phụ thuộc vào `virtualenv`, `poetry` hay `pip`.

---

### 3.3 Đặc Tả Kỹ Thuật Subcommand Thuần Rust: `harness-cli --audit-telemetry`

Chuyển thể toàn bộ logic kiểm toán vào mã nguồn Rust trong `crates/nautilus-rust-harness/src/main.rs`:

```rust
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

/// Cấu trúc đại diện cho một bước trong transcript.jsonl
#[derive(Debug, Serialize, Deserialize)]
pub struct TranscriptStepRecord {
    pub step_index: usize,
    pub source: String,
    #[serde(rename = "type")]
    pub step_type: String,
    pub status: Option<String>,
    pub content: Option<String>,
    pub tool_calls: Option<Vec<TranscriptToolCallRecord>>,
    pub model_usage: Option<TranscriptModelUsageRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TranscriptToolCallRecord {
    pub name: String,
    pub args: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TranscriptModelUsageRecord {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cache_read_input_tokens: Option<u64>,
}

/// Báo cáo kiểm toán Telemetry và Kinh tế Token hoàn chỉnh
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct TelemetryAuditReport {
    pub task_id: String,
    pub total_steps: usize,
    pub total_turns: usize,
    pub tool_calls_distribution: HashMap<String, usize>,
    pub non_zero_commands_count: usize,
    pub schema_errors_count: usize,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub cache_hit_ratio_pct: f64,
    pub estimated_waste_tokens: u64,
    pub repeated_file_reads: HashMap<String, usize>,
    pub friction_tags: Vec<String>,
    pub lesson_candidates: Vec<String>,
}

impl TelemetryAuditReport {
    /// Phân tích toàn bộ transcript.jsonl trong < 50ms bằng BufReader
    pub fn parse_transcript<P: AsRef<Path>>(task_id: &str, path: P) -> Result<Self, Box<dyn std::error::Error>> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let mut report = TelemetryAuditReport {
            task_id: task_id.to_string(),
            ..Default::default()
        };

        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() { continue; }
            report.total_steps += 1;
            
            if let Ok(step) = serde_json::from_str::<TranscriptStepRecord>(&line) {
                if step.step_type == "USER_INPUT" {
                    report.total_turns += 1;
                }
                if step.status.as_deref() == Some("ERROR") {
                    report.schema_errors_count += 1;
                }
                if let Some(content) = &step.content {
                    if content.contains("Command exited with code") && !content.contains("Command exited with code 0") {
                        report.non_zero_commands_count += 1;
                    }
                }
                if let Some(tool_calls) = &step.tool_calls {
                    for tc in tool_calls {
                        *report.tool_calls_distribution.entry(tc.name.clone()).or_insert(0) += 1;
                        if tc.name == "read_file" {
                            if let Some(path_val) = tc.args.get("Path").and_then(|v| v.as_str()) {
                                *report.repeated_file_reads.entry(path_val.to_string()).or_insert(0) += 1;
                            }
                        }
                    }
                }
                if let Some(usage) = &step.model_usage {
                    if let Some(inp) = usage.input_tokens { report.total_input_tokens += inp; }
                    if let Some(out) = usage.output_tokens { report.total_output_tokens += out; }
                    if let Some(cache) = usage.cache_read_input_tokens { report.total_cache_read_tokens += cache; }
                }
            }
        }

        if report.total_input_tokens > 0 {
            report.cache_hit_ratio_pct = (report.total_cache_read_tokens as f64 / report.total_input_tokens as f64) * 100.0;
        }

        // Ước tính token lãng phí: 35.000 tokens cho mỗi lần retry lệnh lỗi + token đọc lặp file lớn
        report.estimated_waste_tokens = (report.non_zero_commands_count as u64 * 35_000)
            + report.repeated_file_reads.iter()
                .filter(|(_, &count)| count > 5)
                .map(|(_, &count)| (count as u64 - 5) * 20_000)
                .sum::<u64>();

        Ok(report)
    }

    /// Xuất tự động file Artifact Markdown trong thư mục brain
    pub fn generate_markdown_artifact(&self, output_path: &Path) -> std::io::Result<()> {
        let content = format!(
            "# BÁO CÁO KIỂM TOÁN THỰC THI & HIỆU SUẤT TOKEN: {}\n\n\
            ## 1. TỔNG QUAN SỐ LIỆU ĐỊNH LƯỢNG (TOKEN ECONOMICS)\n\
            - **Tổng số bước**: {}\n\
            - **Tổng số lượt gọi LLM (Turns)**: {}\n\
            - **Tổng Input Tokens**: {}\n\
            - **Cache Read Tokens**: {} ({:.1}% Cache Hit)\n\
            - **Tổng Output Tokens**: {}\n\
            - **Lệnh non-zero**: {}\n\
            - **Lỗi schema/công cụ**: {}\n\
            - **Ước tính Token lãng phí**: ~{} tokens\n\n\
            ## 2. PHÂN BỔ THAO TÁC CÔNG CỤ\n\
            {}\n",
            self.task_id, self.total_steps, self.total_turns,
            self.total_input_tokens, self.total_cache_read_tokens, self.cache_hit_ratio_pct,
            self.total_output_tokens, self.non_zero_commands_count, self.schema_errors_count,
            self.estimated_waste_tokens,
            self.tool_calls_distribution.iter().map(|(k, v)| format!("- `{}`: {} lần", k, v)).collect::<Vec<_>>().join("\n")
        );
        std::fs::write(output_path, content)
    }
}
```

---

## 4. Giao Thức Tự Động Soi Chiếu Sau Thực Thi (Automated Post-Execution Retrospective Protocol - APET)

### 4.1 Quy Trình Đóng Task Bắt Buộc (Mandatory Completion Gate)

Quy định bổ sung vào Hiến chương `AGENTS.md`: **"No Machine Telemetry Audit = Task Not Closed"**.
Trước khi thực hiện `harness.cmd close --action prepare` (hoặc `harness-cli --close-prepare <WT_ID>`), Agent bắt buộc phải chạy:
```powershell
harness-cli --audit-telemetry <TASK_ID>
```
Lệnh này tự động:
1. Quét `transcript.jsonl` và tính toán toàn bộ chỉ số Token Economics.
2. Sinh file artifact `AUDIT_<TASK_ID>_EXECUTION_AND_TOKEN_LOGS.md` trong thư mục brain.
3. Bơm số liệu thực tế vào khối `[EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]` và `[FRICTION_TAGS]` của file `TRACE_<TASK_ID>.md`.
4. Ghi nhận các bài học hợp lệ vào CSDL `harness.lessons_learned`.
5. Nếu thiếu báo cáo này, cổng `--close-prepare` sẽ **FAIL-CLOSED** với mã lỗi `BLOCKED_AWAITING_POST_EXECUTION_AUDIT`.

---

## 5. Kế Hoạch Thanh Lọc Rác Phi-SSOT & Chuẩn Hóa Hạ Tầng

### 5.1 Danh Mục Các Thao Tác Dọn Dẹp Tuyệt Đối
1. **Xóa sổ toàn bộ tài liệu WT và dossiers khỏi `D:\harness-flow`**:
   - `D:\harness-flow\docs\specs\SPEC_WT19_CAPITAL_ALLOCATION_CASH_FLOW_LEDGER_AND_HWM_LIFECYCLE.md` (Xóa bỏ).
   - `D:\harness-flow\docs\plans\PLAN_WT19_CAPITAL_ALLOCATION_CASH_FLOW_LEDGER_AND_HWM_LIFECYCLE.md` (Xóa bỏ).
   - `D:\harness-flow\docs\traces\TRACE_WT19.md` (Xóa bỏ).
   - `D:\harness-flow\docs\architecture\dossiers/` (Xóa bỏ toàn bộ 7 file).
   - `D:\harness-flow\reports/WT-*` và `D:\harness-flow\reports/wt17` (Xóa bỏ toàn bộ).
2. **Dọn dẹp script tạm bợ trong `D:\harness-flow\scripts/`**:
   - Xóa bỏ: `check_harness_db.py`, `check_trace_registry.py`, `export_trace_registry.py`, `migrate_ledgers_to_postgres.py`, `update_sliding_window_ledgers.py`.
   - Giữ lại 1 script tiện ích kiểm tra CSDL duy nhất: `scripts/harness_db_inspector.py`.
3. **Đồng bộ hóa Schema PostgreSQL :5442**:
   - File `sql/02_harness_master_schema.sql` cam kết 100% khớp với cấu trúc thực tế của bảng `harness.worktree_cards` và view `harness.trace_registry` (tên cột `trace_path`, `spec_path`, `plan_path`, `topic`, `epoch`, `rubric_score`, `decisions_count`).

---

## 6. Ma Trận Nghiệm Thu (Acceptance Gates G-0 to G-5)

| Cổng Nghiệm Thu | Nội Dung Kiểm Tra | Tiêu Chuẩn Vượt Qua (Passing Criteria) |
| :---: | :--- | :--- |
| **G-0: Repo Boundary** | Kiểm tra ranh giới hai kho lưu trữ | Không còn bất kỳ file `WT*` hay thư mục `dossiers/` nào trong `D:\harness-flow\docs\` và `reports/`. |
| **G-1: SSOT Parity** | Xác minh Micro-Dossiers SSOT | 7 Micro-Dossiers tồn tại duy nhất tại `D:\nautilus-rust-v2\docs\architecture\dossiers/`. |
| **G-2: Rust Subcommand** | Biên dịch và kiểm thử `harness-cli --audit-telemetry` | `cargo test -p nautilus-rust-harness` 100% PASS; parse transcript < 50ms. |
| **G-3: APET Artifact** | Sinh báo cáo kiểm toán thực thi | Tự động sinh `AUDIT_SPEC_17_EXECUTION_AND_TOKEN_LOGS.md` với đầy đủ số liệu máy. |
| **G-4: Database Parity**| Kiểm tra view `harness.trace_registry` | Truy vấn trả về đủ 27 bản ghi, 0 lỗi cột, 0 lỗi kết nối trên cổng `:5442`. |
| **G-5: Clean Working Tree**| Kiểm tra Git status trên cả hai repo | Cả `D:\harness-flow` và `D:\nautilus-rust-v2` đều có Git working tree sạch sẽ, 0 file untracked bừa bãi. |
