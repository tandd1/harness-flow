---
id: SPEC_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: NRH-1.2.15
status: APPROVED_AND_FROZEN
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - sql/01_harness_os_services_live_schema.sql
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/architecture/02_PHASE_TASK_EVOLUTION_LEDGER.md
  - docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md
  - docs/traces/ENGINEERING_LESSONS_LEDGER.md
  - docs/traces/archive/
  - docs/specs/archive/
  - docs/plans/archive/
  - AGENTS.md
  - .agents/rules/ssot-and-atlas-governance.md
  - .agents/rules/token-efficiency.md
  - docs/specs/SPEC_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING.md
  - docs/plans/PLAN_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING.md
created_at: 2026-11-18
commit_binding: null
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_16`): KIẾN TRÚC LƯU TRỮ PHÂN TẦNG TÀI LIỆU SỐNG, THU GỌN MASTER ATLAS, ĐÁNH CHỈ MỤC VẾT THẨM ĐỊNH VÀ ĐỊNH TUYẾN MICRO-DOSSIER (TIERED LIVING DOCUMENTATION ARCHIVAL, SLIM MASTER ATLAS, TRACE REGISTRY & MICRO-DOSSIER ROUTING)

- **Mã định danh**: `SPEC_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING`
- **Kế hoạch Thực thi Đối ngẫu 1:1**: [`docs/plans/PLAN_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING.md`](file:///D:/harness-flow/docs/plans/PLAN_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING.md)
- **Kho thực thi**: `D:\harness-flow` & `D:\nautilus-rust-v2`
- **Cơ sở dữ liệu SSOT**: PostgreSQL container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`
- **Phiên bản Binary Đích**: `NRH-1.2.15` (hoàn thiện tiếp nối từ `NRH-1.2.13` và `NRH-1.2.14`)
- **Trạng thái**: `APPROVED_AND_FROZEN`

---

## 1. Bối Cảnh, Căn Nguyên Kỹ Thuật (Root Cause) & Bài Toán Quá Tải Markdown

### 1.1 Thực Trạng Tích Tụ Dữ Liệu Văn Bản & Căn Nguyên Từ Mã Nguồn (Root Cause via CodeGraph & Graphify)
Qua rà soát thực địa và phân tích sâu bằng **CodeGraph** và **Graphify** trên hai kho mã `D:\nautilus-rust-v2` và `D:\harness-flow`, hệ thống hiện có **hơn 150 tệp tin Markdown** đang tích tụ dữ liệu theo thời gian, trong đó nguyên nhân gốc rễ (Root Cause) được bóc tách cụ thể như sau:
1. **Master Living Architecture Atlas phình to khổng lồ (187 KB ~ 45,000 tokens)**:
   - File [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/nautilus-rust-v2/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md) đã đạt dung lượng **187 KB**. Một lần Agent đọc file này ngốn mất **30% trần an toàn 150,000 tokens** của ngữ cảnh.
   - **Phát hiện chí mạng từ CodeGraph AST**: Trong `crates/nautilus-rust-harness/src/main.rs` (dòng 5658–5679), hàm `run_arch_doc_sync_pass` gọi `build_auto_inventory_markdown(&records)` sinh ra một bảng markdown khổng lồ chứa toàn bộ 34+ file Rust, hàng trăm struct, enum và hàm với kích thước **133,384 bytes (~133 KB)**, rồi ghi đè vào khối `<!-- AUTO-GENERATED-DOCT-INVENTORY:START -->` bên trong Master Atlas. Đồng thời, hàm `build_auto_mindmap_mermaid(&records)` tiêm thêm khối Mermaid **~25 KB**.
   - **Hệ quả**: Nếu chỉ sửa tay file Markdown mà không tái cấu trúc mã nguồn trong `main.rs`, thì mỗi lần chạy `arch_doc_sync` hoặc `harness.cmd atlas --sync`, `main.rs` sẽ tự động tiêm lại 133 KB vào Master Atlas, làm vô hiệu hóa mọi nỗ lực thu gọn!
2. **Sổ Cái Nối Dài Vô Tận Do Tự Động Append (Append-Only Ledgers via Harness Runtime)**:
   - [`docs/architecture/02_PHASE_TASK_EVOLUTION_LEDGER.md`](file:///D:/nautilus-rust-v2/docs/architecture/02_PHASE_TASK_EVOLUTION_LEDGER.md) (**66 KB ~ 16,000 tokens**): Nối đuôi liên tục qua từng phase/task.
   - `ENGINEERING_LESSONS_LEDGER.md` (**41 KB ~ 10,000 tokens**) và `NEXT_AGENT_HANDOVER_BRIEF.md` (**32 KB ~ 8,000 tokens**):
     - **Phát hiện từ CodeGraph**: Hàm `sync_lessons_and_handover_from_trace` tại dòng 3910 của `crates/nautilus-rust-harness/src/main.rs` tự động trích xuất các mục từ `TRACE_WT<X>.md` và append vô hạn vào cả hai file này trên toàn bộ các target intra-project (`collect_intra_project_targets`). Do không có cơ chế cắt tỉa (pruning) hay chuyển tầng DB, file phình to theo cấp số cộng sau mỗi worktree.
3. **Phân Mảnh Tệp Tin Theo Worktree (Flat Worktree Clutter & Unconstrained Fan-Out via Graphify)**:
   - 25 Worktrees hiện tại đã sản sinh **75+ tệp tin** (`SPEC_WT*.md`, `PLAN_WT*.md`, `TRACE_WT*.md`) nằm phẳng lỳ trong các thư mục `docs/specs/`, `docs/plans/`, `docs/traces/`.
   - Phân tích đồ thị tri thức Graphify (`graphify-out/graph.json`, 9,441 nodes) cho thấy sự bùng nổ quan hệ phụ thuộc không kiểm soát (unconstrained fan-out), gây nhiễu loạn công cụ tìm kiếm và làm chậm thao tác Git.
4. **Bảng Đối Chiếu Di Trú 34 File Python Dài Dằng Dặc**:
   - [`docs/architecture/01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md`](file:///D:/nautilus-rust-v2/docs/architecture/01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md) (**118 KB ~ 28,000 tokens**).

### 1.2 Ba Rủi Ro Chí Mạng
1. **Context Dilution & Attention Drift**: Agent đọc các file lớn sẽ bị ngập tràn token không liên quan, dẫn đến việc quên các chỉ dẫn cốt lõi của Owner và vi phạm các Red Lines.
2. **Git Merge Conflicts Không Thể Tránh Khỏi**: Khi 2 hay nhiều Worktree chạy song song, cả hai cùng append kết quả vào cuối các file sổ cái nối dài, dẫn đến xung đột Git merge bắt buộc phải giải quyết thủ công.
3. **Documentation Drift vs Machine Truth**: Các file Markdown nối dài thủ công không có ràng buộc toàn vẹn cơ sở dữ liệu (FK, unique constraints), dễ dẫn đến sai lệch dữ liệu lịch sử.

---

## 2. Kiến Trúc 4 Nhóm Phân Loại & Đóng Băng Tự Động (4-Tier Lifecycle Architecture)

```mermaid
flowchart TD
    subgraph S1["NHÓM 1: SỔ CÁI NỐI DÀI (Append-Only Ledgers)"]
        L1["Evolution & Handover Ledgers"] --> DB1["Master State lưu vào PostgreSQL :5442\n(harness.task_execution_ledger)"]
        L1 --> RW1["File .md trên Git chỉ giữ\nRolling Window <= 5 Tasks (< 10 KB)"]
        DB1 --> EXP1["Xuất báo cáo khi cần qua CLI\n'harness-cli export-history'"]
    end

    subgraph S2["NHÓM 2: CHỨNG TỪ WORKTREE ĐÃ ĐÓNG (Frozen WT Artifacts)"]
        WT1["Worktree Hoàn Tất\n(SEALED & MERGED)"] --> ARC1["Di chuyển vào Kỷ nguyên Lưu trữ\n'docs/traces/archive/epoch_01_wt01_wt20/'"]
        WT1 --> REG1["Đánh Chỉ Mục Vào DB\n(harness.trace_registry)"]
        REG1 --> SQL1["Agent tra cứu 1 dòng SQL (~50 tokens)\nthay vì grep 50 file .md"]
    end

    subgraph S3["NHÓM 3: BẢN ĐỒ KIẾN TRÚC SỐNG (Living Atlas 187 KB)"]
        ATLAS["00_MASTER_LIVING_ARCHITECTURE_ATLAS.md\n(187 KB)"] --> SLIM["Thu gọn Master Atlas <= 20 KB\n(Chỉ giữ High-Level SSOT & Sitemap)"]
        ATLAS --> DOSSIERS["Phân rã chi tiết vào 7 Micro-Dossiers\n(Mỗi file 9-15 KB: Module A..E, ICD, Assembly)"]
        DOSSIERS --> CG["Cưỡng chế tra cứu qua CodeGraph & Graphify\n(Mỗi lần tra cứu tốn < 500 tokens)"]
    end

    subgraph S4["NHÓM 4: BÁO CÁO KIỂM THỬ TẠM THỜI (Temporary Receipts)"]
        REP["Canary Receipts & Attestation Cards"] --> DB4["Ghi nhận JSONB vào DB\n(harness.worktree_cards)"]
        REP --> PURGE["Xóa sạch khỏi Git tracking\nChặn vĩnh viễn bằng .gitignore"]
    end
```

---

## 3. Thiết Kế Chi Tiết Từng Nhóm

### 3.1 Nhóm 1: Sổ Cái Nối Dài & Cơ Chế Cửa Sổ Trượt (Rolling Window $\le 5$ Tasks)

#### 1. Nguyên Tắc Cốt Lõi
- **PostgreSQL cổng `:5442` (schema `harness`) là Master SSOT cho toàn bộ lịch sử tiến hóa.**
- Các file Markdown trên Git (`02_PHASE_TASK_EVOLUTION_LEDGER.md` và `NEXT_AGENT_HANDOVER_BRIEF.md`) **tuyệt đối không được dài vô tận**, mà bị giới hạn nghiêm ngặt bởi **Cửa Sổ Trượt (Rolling Window $\le 5$ tasks gần nhất)**.
- Khi Task thứ 6 xuất hiện: Dữ liệu của task cũ nhất đã được bảo toàn trong PostgreSQL, file Markdown tự động cắt bỏ phần cũ để giữ dung lượng luôn $< 10$ KB (~2,000 tokens).

#### 2. DDL Bảng Tiến Hóa Nhiệm Vụ Trên PostgreSQL `:5442`
```sql
CREATE TABLE IF NOT EXISTS harness.task_execution_ledger (
    task_id             VARCHAR(32) PRIMARY KEY, -- 'WT-25', 'TASK-014'
    wt_id               VARCHAR(32) NOT NULL,
    epoch               VARCHAR(32) NOT NULL DEFAULT 'EPOCH_01',
    milestone           VARCHAR(32) NOT NULL,    -- 'NRH-1.2.13'
    story_id            VARCHAR(64),
    commit_sha          VARCHAR(40) NOT NULL,
    title               VARCHAR(255) NOT NULL,
    summary             TEXT NOT NULL,
    decisions           JSONB NOT NULL DEFAULT '[]'::jsonb,
    friction_tags       TEXT[] NOT NULL DEFAULT '{}',
    lessons_produced    TEXT[] NOT NULL DEFAULT '{}',
    rubric_score        INTEGER NOT NULL DEFAULT 100,
    executed_by         VARCHAR(64) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_task_ledger_epoch ON harness.task_execution_ledger(epoch);
CREATE INDEX IF NOT EXISTS idx_task_ledger_wt ON harness.task_execution_ledger(wt_id);
```

#### 3. Bảng Biên Bản Bàn Giao Ca (Handovers)
```sql
CREATE TABLE IF NOT EXISTS harness.session_handovers (
    handover_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id          VARCHAR(64) NOT NULL,
    outgoing_agent      VARCHAR(64) NOT NULL,
    incoming_role       VARCHAR(64) NOT NULL,
    current_focus       TEXT NOT NULL,
    pending_blockers    TEXT[] NOT NULL DEFAULT '{}',
    recommended_action  TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

---

### 3.2 Nhóm 2: Hồ Sơ Worktree Đã Đóng Băng & Lưu Trữ Phân Tầng Kỷ Nguyên (Epoch-Based Archival)

#### 1. Nguyên Tắc Cốt Lõi
- Khi một Worktree hoàn tất quá trình kiểm chứng máy và được Owner ký duyệt Ed25519 (`SEALED & MERGED`), bộ ba tài liệu `SPEC_WT<X>.md`, `PLAN_WT<X>.md`, `TRACE_WT<X>.md` trở thành **Chứng từ bất biến (Frozen Audit Records)**.
- Thư mục gốc `docs/specs/`, `docs/plans/`, `docs/traces/` **chỉ được phép lưu giữ các Worktree đang mở hoặc trong Sprint hiện tại (tối đa $\le 20$ worktrees)**.
- Khi một kỷ nguyên kết thúc (đủ 20 worktrees), Harness CLI tự động kích hoạt tiến trình lưu trữ (Archival Procedure).

#### 2. Cấu Trúc Thư Mục Phân Tầng
```
docs/
├── specs/
│   ├── SPEC_WT21_CLOSED_LOOP_SIM2REAL.md       <-- Active Sprint Worktrees
│   ├── SPEC_WT25_V11_RISK_PARITY.md
│   └── archive/                                 <-- Frozen Historical Epochs
│       ├── epoch_01_wt01_wt20/
│       │   ├── SPEC_WT1_COMMON_ICD.md
│       │   └── SPEC_WT20_OPENMARKET_CHART.md
│       └── epoch_02_wt21_wt40/
├── plans/
│   ├── PLAN_WT21_CLOSED_LOOP_SIM2REAL.md
│   └── archive/
│       └── epoch_01_wt01_wt20/
│           ├── PLAN_WT1_COMMON_ICD.md
│           └── PLAN_WT20_OPENMARKET_CHART.md
└── traces/
    ├── TRACE_WT25.md
    └── archive/
        └── epoch_01_wt01_wt20/
            ├── TRACE_WT1.md
            └── TRACE_WT20.md
```

#### 3. Bảng Sổ Bộ Chỉ Mục Vết Thẩm Định (`harness.trace_registry`)
Thay vì để Agent đọc hoặc grep hàng chục file Trace gây tốn kém token, bảng `trace_registry` cho phép tra cứu trong $O(1)$:

```sql
CREATE TABLE IF NOT EXISTS harness.trace_registry (
    wt_id               VARCHAR(32) PRIMARY KEY,
    epoch               VARCHAR(32) NOT NULL,
    topic               VARCHAR(128) NOT NULL,
    spec_path           TEXT NOT NULL,
    plan_path           TEXT NOT NULL,
    trace_path          TEXT NOT NULL,
    rubric_score        INTEGER NOT NULL CHECK (rubric_score >= 0 AND rubric_score <= 100),
    decisions_count     INTEGER NOT NULL DEFAULT 0,
    bugs_fixed_count    INTEGER NOT NULL DEFAULT 0,
    owner_signature     VARCHAR(128) NOT NULL,
    merged_sha          VARCHAR(40) NOT NULL,
    sealed_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_trace_registry_topic ON harness.trace_registry USING gin (to_tsvector('english', topic));
CREATE INDEX IF NOT EXISTS idx_trace_registry_epoch ON harness.trace_registry(epoch);
```

---

### 3.3 Nhóm 3: Thu Gọn Master Living Architecture Atlas & Định Tuyến Micro-Dossiers

#### 1. Nguyên Tắc Cốt Lõi & Giải Pháp Tái Cấu Trúc Mã Nguồn (`main.rs`)
- `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` (187 KB) phải được **thu gọn xuống $\le 20$ KB**.
- **Giải pháp căn cơ trong `crates/nautilus-rust-harness/src/main.rs`**:
  - Tái cấu trúc hàm `build_auto_inventory_markdown(&records)` (dòng 1677) và `run_arch_doc_sync_pass` (dòng 5650):
    - **CHẤM DỨT** việc tiêm toàn bộ bảng kiểm kê 133 KB vào `master_atlas`.
    - Phân tách bảng kiểm kê theo trường `@module` / thư mục `crates/` thành **7 lát cắt cục bộ (Scoped Inventory Slices)** và tự động cập nhật vào khối `<!-- AUTO-GENERATED-DOCT-INVENTORY:START -->` của từng hồ sơ tương ứng trong `docs/architecture/dossiers/MODULE_*_DOSSIER.md`.
    - Trong `master_atlas`, hàm `build_master_atlas_sitemap_markdown(&records)` chỉ sinh ra **Bảng Chỉ Mục Hồ Sơ & Ngân Sách Token (Dossier Master Sitemap Table)** kích thước $< 3$ KB (tên module, pillar, crate path, link dossier, số lượng public symbols).
- File Master đóng vai trò là **Hiến Pháp Kiến Trúc & Bản Đồ Chỉ Mục (Constitution & Navigation Sitemap)**:
  - Khung 6 Trụ Cột Kiến Trúc (`P1..P6`).
  - Hợp đồng 5 Tầng ICD Hàng Không Vũ Trụ (`L1..L5`).
  - Sơ đồ Topo Tổng Thể (System Topology Mermaid Diagram $\le 5$ KB).
  - Bảng chỉ dẫn liên kết (Hyperlink Index) trỏ trực tiếp tới 7 Micro-Dossiers chuyên biệt.

#### 2. Định Tuyến Micro-Dossier (Targeted Dossier Routing)
Tất cả các định nghĩa chi tiết về struct, hàm, luồng dữ liệu, tham số cấu hình được phân bổ về đúng 7 hồ sơ có sẵn trong `docs/architecture/dossiers/`:

| Tên Dossier | Phạm Vi Phụ Trách | Dung Lượng Mục Tiêu | Ngân Sách Token |
| :--- | :--- | :---: | :---: |
| **`COMMON_ICD_DOSSIER.md`** | Wire Structs, Enums, Time Serialization, Fail-Closed bounds | 11 KB | ~2,500 tokens |
| **`MODULE_A_DATA_PLANE_DOSSIER.md`** | Nến 1m, Orderbook L5, Hawkes Intensity, TimescaleDB :5443 | 15 KB | ~3,500 tokens |
| **`MODULE_B_STRATEGY_CORE_DOSSIER.md`** | 8 Cổng V7, FSM V11, Trailing Ratchet, Choppy Filter | 10 KB | ~2,300 tokens |
| **`MODULE_C_LEARNING_LOOP_DOSSIER.md`** | Calibrator HMM, HSM8 Regret Engine, Walk-Forward, Credit Scoring | 13 KB | ~3,000 tokens |
| **`MODULE_D_TELEMETRY_DOSSIER.md`** | Redis Streams (:6380), Microstructure OBI, Telegram Router | 10 KB | ~2,300 tokens |
| **`MODULE_E_RISK_RECON_DOSSIER.md`** | Fail-Closed Equity Guard, Position Reconciler, Balance Safety | 12 KB | ~2,800 tokens |
| **`MASTER_SYSTEM_ASSEMBLY_DOSSIER.md`** | Container Wiring, Hot Loop Tokio, Docker Compose, Port Matrix | 14 KB | ~3,200 tokens |

#### 3. Quy Tắc Định Tuyến Ngữ Cảnh Bắt Buộc (Strict Scoped Context Rule)
- **Cấm Tuyệt Đối**: Cấm Agent tự ý nạp toàn bộ file Master Atlas hoặc nạp nhiều Dossier cùng lúc vào ngữ cảnh.
- **Quy tắc 1 Task - 1 Dossier**: Nếu Task tác động vào `module-b-strategy-core`, Agent **CHỈ ĐƯỢC PHÉP ĐỌC** `MODULE_B_STRATEGY_CORE_DOSSIER.md` ($\le 2,500$ tokens).
- **Tra cứu liên module bằng CodeGraph & Graphify**: Nếu cần kiểm tra quan hệ giữa Module B và Module A, Agent dùng MCP tool `codegraph_explore` hoặc lệnh `graphify path "<A>" "<B>"`, tiêu tốn không quá **500 tokens**.

---

### 3.4 Nhóm 4: Báo Cáo Kiểm Thử Tạm Thời (Temporary Run Receipts & Reports)

- Toàn bộ các file receipt sinh ra trong quá trình chạy kiểm thử (`ci_attestation_receipt_*.json`, `dbtest_canary_receipt_*.json`, `watchdog_cognitive_report_*.json`, `settled_state_card_*.json`, v.v.) được ghi nhận vào các trường JSONB của bảng `harness.worktree_cards` trên PostgreSQL cổng 5442.
- Toàn bộ các file đĩa này được xóa vĩnh viễn khỏi Git tracking và chặn bởi `.gitignore`.

---

## 4. Luồng Tự Động Hóa Trong Harness CLI (`NRH-1.2.15`)

```mermaid
sequenceDiagram
    autonumber
    Agent->>CLI: 1. harness-cli --complete-seal WT-X
    CLI->>DB: 2. INSERT thông tin vết vào bảng harness.trace_registry
    CLI->>DB: 3. INSERT tóm tắt nhiệm vụ vào harness.task_execution_ledger
    CLI->>Git: 4. Cắt tỉa 02_PHASE_TASK_EVOLUTION_LEDGER.md giữ đúng Rolling Window <= 5 tasks
    CLI->>Git: 5. Đếm số lượng active worktrees trong docs/traces/
    alt Số lượng active worktrees > 20
        CLI->>Git: 6. Tự động kích hoạt Epoch Archival: di chuyển WT cũ vào docs/{traces,specs,plans}/archive/epoch_NN/
        CLI->>Console: Hiển thị thông báo 📦 [EPOCH_ARCHIVED]
    else Số lượng <= 20
        CLI->>Console: Giữ nguyên worktree trong active set
    end
    CLI-->>Agent: Hoàn tất seal và dọn dẹp tài liệu gọn gàng
```

### Lệnh CLI Bổ Sung:
1. `harness-cli archive-epoch`: Kích hoạt thủ công việc đóng gói các worktree đã seal vào thư mục lưu trữ `archive/epoch_<NN>`.
2. `harness-cli export-history [--epoch <NAME>] [--limit <N>]`: Kết xuất toàn bộ lịch sử tiến hóa từ bảng `harness.task_execution_ledger` ra file Markdown báo cáo.
3. `harness-cli query-trace <keyword>`: Tra cứu siêu nhanh các bài học và quyết định của các worktree quá khứ qua bảng `harness.trace_registry` mà không cần đọc file.

---

## 5. Ranh Giới 5 Tầng ICD Hàng Không Vũ Trụ (`NASA SP-2016-6105 5-Layer ICD`)

| Tầng ICD | Thành Phần Phân Định | Hợp Đồng Kỹ Thuật Bắt Buộc | Cơ Chế Kiểm Chứng & Chế Tài |
| :---: | :--- | :--- | :--- |
| **L1: AST Call-Graph** | `nautilus-rust-harness` CLI $\leftrightarrow$ Archival & Doct Engine | • `build_auto_inventory_markdown` phân rã theo `@module` thành 7 lát cắt nạp vào 7 Dossiers.<br>• `sync_lessons_and_handover_from_trace` cắt tỉa Rolling Window $\le 5$ tasks.<br>• Mọi hàm I/O và SQL trả về `Result<T, HarnessError>`, cấm tuyệt đối `unwrap()` hay `panic!`. | CodeGraph AST exploration, 0 unhandled panics, `cargo clippy` 0 warnings. |
| **L2: Process & Storage** | Windows Host Process $\leftrightarrow$ Docker Container & File System | • Rust CLI chạy trên Host OS giao tiếp với PostgreSQL container qua loopback `127.0.0.1:5442`.<br>• Cấu trúc đĩa `docs/{traces,specs,plans}/archive/epoch_*/` tự động tạo nếu chưa có.<br>• Quyền ghi file atomic write qua temp file (`.tmp`) rồi rename. | Kiểm tra đường dẫn tồn tại trước khi di chuyển; xác thực port 5442 TCP reachable. |
| **L3: Live DB Schema** | PostgreSQL :5442 (`harness` schema) | • Bảng `harness.task_execution_ledger` (PK `task_id`, `rubric_score` CHECK `[0, 100]`).<br>• Bảng `harness.trace_registry` (PK `wt_id`, `owner_signature` VARCHAR(128) hex).<br>• Bảng `harness.session_handovers` (UUID PK).<br>• Chỉ mục GIN FTS `idx_trace_registry_topic` và B-Tree `idx_task_ledger_epoch`. | Migration script đối chiếu `information_schema.columns` trước khi thực thi DDL. |
| **L4: Serialization** | JSONB Payloads, Frontmatter & RFC 8785 | • Frontmatter YAML Header chuẩn (`id`, `module`, `pillar`, `status`, `created_at`).<br>• Serialization RFC 8785 JSONB determinism cho cột `decisions` và `friction_tags`.<br>• Đối chiếu cấu trúc dict/JSON giữa Producer và Consumer. | Trình phân tích cú pháp xác thực schema trước khi nạp; JSON schema validator. |
| **L5: Fail-Closed Boundary** | An Toàn Dữ Liệu Lịch Sử & Giao Dịch Nguyên Tử | • **`ATOMIC_ARCHIVE_OR_FAIL`**: Bản ghi DB bắt buộc COMMIT thành công trước khi di chuyển file trên đĩa.<br>• Nếu DB không thể kết nối hoặc báo lỗi: CLI **dừng ngay lập tức (`FAIL-CLOSED`)**, cấm xóa file hay cắt tỉa Markdown khi chưa sink vào DB.<br>• Directory Traversal Guard: Cấm mọi thao tác file vượt ra ngoài ranh giới `docs/`. | Transactional rollback; SHA-256 pre/post move parity check. |

---

## 6. Bốn Câu Hỏi Tác Giả (The 4 Mandatory Authoring Questions — `platform-test-audit`)

1. **Q1: Observable Behavior (Hành vi quan sát được bảo vệ là gì?)**:
   - Khi chạy `harness-cli --complete-seal WT-X`, nếu số task trong `02_PHASE_TASK_EVOLUTION_LEDGER.md` vượt quá 5, task thứ 6 cũ nhất bị cắt tỉa khỏi file Git nhưng toàn bộ dữ liệu lịch sử được chứng minh tồn tại vĩnh viễn trong `harness.task_execution_ledger`.
   - File `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` sau khi chạy `arch_doc_sync` hoặc `atlas --sync` luôn có dung lượng $\le 20,000$ bytes (chỉ chứa High-Level SSOT & Sitemap).
   - Truy vấn `harness.trace_registry` bằng SQL trả về thông tin vết của bất kỳ worktree nào trong $< 10$ ms.
2. **Q2: Credible Regression (Tình huống hồi quy thực tế nào làm test FAIL?)**:
   - *Hồi quy 1*: Lệnh `atlas --sync` bị sửa vô tình gọi lại hàm tiêm toàn bộ bảng inventory 133 KB vào Master Atlas $\to$ Test `test_master_atlas_size_ceiling` lập tức FAIL vì dung lượng $> 20$ KB.
   - *Hồi quy 2*: Tiến trình archive di chuyển file trên đĩa nhưng DB bị timeout, làm thất thoát chứng từ audit DO-178C $\to$ Test `test_epoch_archival_fail_closed_on_db_error` bắt đúng và FAIL nếu file bị di chuyển trước khi DB commit.
   - *Hồi quy 3*: Hàm cắt tỉa làm mất khối header hoặc làm hỏng cú pháp markdown $\to$ Test `test_evolution_ledger_header_intact` FAIL.
3. **Q3: Existing Coverage (Tại sao bộ test hiện có chưa bắt được?)**:
   - Bộ test hiện tại chỉ kiểm tra file có tồn tại (`exists()`) và kiểm tra doct tags (`@q1..@q4`), hoàn toàn không kiểm tra giới hạn trần kích thước (Size Ceiling) và trần số lượng task (Rolling Window). Do đó, sự phình to tích lũy không bị bất kỳ bài test nào ngăn chặn.
4. **Q4: Wiring & Seam Check (Có tạo test-only seam, mock giả tạo hay wrapper mồ côi không?)**:
   - Zero test seams: Toàn bộ các bài test sử dụng đường dẫn file thực tế trên workspace và kết nối trực tiếp đến PostgreSQL container (:5442). Không dùng Mock DB, không dùng mock filesystem, không tạo cờ `if is_testing` trong mã nguồn CLI.

---

## 7. Cổng Rà Soát Cuối Hậu Thực Thi (Post-Execution Quality, Token & Anti-Slop Audit Gate)

Khi hoàn thành việc tái cấu trúc tài liệu, hệ thống kích hoạt Cổng Rà Soát Cuối 5 lớp:
1. **Lớp 1 (Defect & Latent Bug Audit)**: Mã nguồn Rust của CLI biên dịch sạch, 0 cảnh báo `cargo clippy`, xử lý ngoại lệ file I/O an toàn fail-closed.
2. **Lớp 2 (Anti-Slop & Redundancy Audit)**: Loại bỏ toàn bộ các đoạn văn bản trùng lặp giữa Master Atlas và các Micro-Dossiers. Không sao chép nguyên văn nội dung giữa 2 nơi.
3. **Lớp 3 (SSOT Architecture Taxonomy Audit)**: Danh pháp các module, crate, pillar trong Master Atlas và 7 Micro-Dossiers đồng nhất 100%.
4. **Lớp 4 (Token Waste Elimination)**: Kiểm tra dung lượng toàn bộ các file markdown cửa ngõ: Master Atlas $\le 20$ KB, Evolution Ledger $\le 10$ KB, mỗi Dossier $\le 15$ KB. Ngăn chặn triệt để tình trạng Agent đọc 1 file mất quá $4,000$ tokens.
5. **Lớp 5 (New File Audit & In-Codebase Reuse Gate)**: Quét `git status --porcelain`. Không tạo thêm bất kỳ thư mục hay file tài liệu rác nào ngoài cấu trúc lưu trữ đã định nghĩa.

---

## 8. Tiêu Chuẩn Nghiệm Thu Đo Lường Được (`Acceptance Criteria`)

1. **Slim Master Atlas ($< 20$ KB)**: [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/nautilus-rust-v2/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md) giảm dung lượng từ 187 KB xuống $\le 20$ KB, chỉ giữ vai trò Hiến pháp và Mục lục điều hướng.
2. **7 Micro-Dossiers Hoàn Chỉnh**: Cả 7 dossier trong `docs/architecture/dossiers/` có đầy đủ thông tin chi tiết của từng module, dung lượng mỗi file $\le 15$ KB.
3. **Rolling Window Evolution Ledger ($< 10$ KB)**: [`docs/architecture/02_PHASE_TASK_EVOLUTION_LEDGER.md`](file:///D:/nautilus-rust-v2/docs/architecture/02_PHASE_TASK_EVOLUTION_LEDGER.md) chỉ lưu tối đa 5 tasks gần nhất. Toàn bộ lịch sử cũ được lưu toàn vẹn trong bảng `harness.task_execution_ledger`.
4. **Epoch Archival Implemented**: Tạo thành công cấu trúc `docs/{traces,specs,plans}/archive/epoch_01_wt01_wt20/` và di chuyển các worktree từ WT1 đến WT20 vào khu vực lưu trữ an toàn.
5. **Trace Registry Database Ingestion**: Nạp toàn bộ thông tin chỉ mục của 25 worktrees hiện hữu vào bảng `harness.trace_registry`. Tra cứu SQL hoạt động chính xác.
6. **CLI Tooling Integration**: Lệnh `harness-cli --complete-seal` tự động duy trì Rolling Window và hỗ trợ lệnh `harness-cli archive-epoch` cùng `harness-cli export-history`.
7. **Token Consumption Reduction**: Mức tiêu thụ token trung bình khi Agent nạp tài liệu kiến trúc giảm **$> 85\%$** (từ ~45,000 tokens xuống $< 3,500$ tokens).
8. **Code Invariance**: Không làm gãy bất kỳ bài kiểm thử đơn vị hoặc API nào của hệ thống.
