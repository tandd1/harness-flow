# ĐẶC TẢ KỸ THUẬT TOÀN DIỆN (`SPEC_02`): KHUNG SẮT 8 TRẠM (`8-STAGE PIPELINE`), CỔNG KIỂM THỬ DATABASE ĐỘC LẬP (`DBTEST FIRST`), CỔNG `GIT CI/CD` & 4 VÒNG LẶP KHÉP KÍN

- **Tài liệu**: [`docs/specs/SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md`](file:///D:/harness-flow/docs/specs/SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md)
- **Phiên bản**: `v5.0 — Full 8-Stage Pipeline + Mandatory DBTest-First Gate + Git CI/CD Attestation Gate + 4 Closed Feedback Loops + Live User Telemetry`
- **Kho quản trị gốc (`Harness OS`)**: [`D:\harness-flow\AGENTS.md`](file:///D:/harness-flow/AGENTS.md) | [`D:\harness-flow\tools\harness\ci_db_canary.py`](file:///D:/harness-flow/tools/harness/ci_db_canary.py) | [`D:\harness-flow\scripts\guards\cicd_attestation_guard.py`](file:///D:/harness-flow/scripts/guards/cicd_attestation_guard.py) | [`D:\harness-flow\scripts\guards\transcript_watchdog.py`](file:///D:/harness-flow/scripts/guards/transcript_watchdog.py)
- **Kho thực thi đích (`Target Pure-Rust Repo`)**: [`D:\nautilus-rust-v2\AGENTS.md`](file:///D:/nautilus-rust-v2/AGENTS.md) | [`D:\nautilus-rust-v2\crates\nautilus-rust-node\src\bin\arch_doc_sync.rs`](file:///D:/nautilus-rust-v2/crates/nautilus-rust-node/src/bin/arch_doc_sync.rs)
- **Liên kết SSOT trong `D:\harness-flow\docs\`**:
  - [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/harness-flow/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md)
  - [`docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md`](file:///D:/harness-flow/docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md) *(Bản nâng cấp v6.0: Hợp nhất SSOT 1 luồng `--pipeline`, Phát hiện Ảo giác $C_h$ & `/compact`, Kho Binary Trung Tâm `NRH-1.0.0` & Tự động đồng bộ 2 chiều)*
  - [`docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md`](file:///D:/harness-flow/docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md)
  - [`docs/plans/PLAN_03_BUILD_RUST_HARNESS_BINARY_AND_AUTO_SYNC_EXECUTION.md`](file:///D:/harness-flow/docs/plans/PLAN_03_BUILD_RUST_HARNESS_BINARY_AND_AUTO_SYNC_EXECUTION.md)
  - [`docs/decisions/ADR_001_STANDALONE_HARNESS_OS_AND_6_FOLDER_DOCT_STANDARD.md`](file:///D:/harness-flow/docs/decisions/ADR_001_STANDALONE_HARNESS_OS_AND_6_FOLDER_DOCT_STANDARD.md)
  - [`docs/traces/ENGINEERING_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md)
  - [`docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md`](file:///D:/harness-flow/docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md)

---

## 1. Tổng Quan Kiến Trúc: 8 Trạm Gác Tuần Tự (`Prepare -> Code & Telemetry -> DBTest Gate -> 7-Layer Audit -> Owner Sign -> Git CI/CD Gate -> Learning & Handover -> Merge/Push/Close`)

```mermaid
flowchart TB
    subgraph S1["TRẠM 1: PREPARE, TIÊM BÀI HỌC & XÁC ĐỊNH CỜ DBTEST (--prepare-wt)"]
        P1["1. Đồng bộ nhánh Worktree với main & khóa cứng allowed_paths<br/>2. Nạp ENGINEERING_LESSONS_LEDGER.md + NEXT_AGENT_HANDOVER_BRIEF.md<br/>3. Kiểm tra Task Card có liên quan Database không (requires_db_test: true/false)"]
    end

    subgraph S2["TRẠM 2: CODE TRONG WORKTREE + VÒNG LẶP BẮT BUG & ĐO TELEMETRY / TOKEN"]
        C1["Agent viết code & chạy unit test trong .worktrees/wtX"]
        B1["Ghi nhận lỗi (--log-defect) & Quét transcript.jsonl (transcript_watchdog):<br/>• Lỗi/Bug & Lệnh trượt ngầm (<= 2 lần sửa / chữ ký lỗi)<br/>• Thao tác lặp lại (File Churn >= 3x) & Bước chạy lâu (>= 30s/60s)<br/>• Thao tác tốn token (đọc lẻ < 120 dòng, không batch lệnh)"]
        C1 --> B1
    end

    subgraph S3["TRẠM 3: CỔNG KIỂM THỬ DATABASE TRÊN DBTEST TRƯỚC (--dbtest-verify)"]
        D1{"Card có chạm Database / SQL?<br/>(requires_db_test == true)"}
        D2["CHẠY KIỂM THỬ TRÊN DBTEST CÔ LẬP (CẤM CHẠM LIVE DB!):<br/>1. Nạp schema SQL vào DBTest (nautilus_trading_v2_test / nautilus_ticks_v2_test / port 5433)<br/>2. Kiểm tra khớp 100% bảng/cột/kiểu dữ liệu giữa Rust struct & file .sql<br/>3. Chạy тест ghi/đọc + Layer-4 Transaction Rollback Canary (before_hash == after_hash)<br/>4. Xuất biên lai docs/reports/dbtest_canary_receipt_wtX.json"]
        D1 -->|"Có (WT-2, WT-4, WT-6)"| D2
        D1 -->|"Không (Pure In-Memory)"| S4
        D2 --> S4
    end

    subgraph S4["TRẠM 4: VÒNG LẶP KIỂM TOÁN ĐỘC LẬP 7 TẦNG (--close-prepare -> MAKER STOP)"]
        A1["Kiểm toán 7 tầng bằng máy:<br/>1. State Audit (đã prepare)<br/>2. Boundary Audit (0 file ngoài allowed_paths)<br/>3. DO-178C TRL Tier-3 Audit (0 stub)<br/>4. DBTest Canary Receipt Audit (bắt buộc PASS nếu requires_db_test=true)<br/>5. Defect Reconciliation Audit (mọi bug đã vào TRACE)<br/>6. Telemetry & Token Dashboard (in bảng cho User xem + sinh NEXT_AGENT_HANDOVER_BRIEF.md)<br/>7. Score-Trace >= 5/5"]
        A2["🛑 MAKER STOP: [AWAITING_OWNER_APPROVAL]"]
        A1 --> A2
    end

    subgraph S5["TRẠM 5: CHỦ SỞ HỮU XEM DASHBOARD & KÝ DUYỆT (--owner-sign)"]
        O1["Owner xem Bảng Telemetry + Kết quả DBTest & ký duyệt (OWNER_SIGNED)"]
    end

    subgraph S6["TRẠM 6: CỔNG KIỂM ĐỊNH GIT CI/CD TRÊN NHÁNH (--cicd-verify)"]
        G1["1. Push nhánh feat/wtX lên Git remote & kích hoạt GitHub Actions (.github/workflows/rust_aerospace_ci.yml)<br/>2. Chạy 4 Job CI/CD trên Git (Build/Clippy/Test + Doct/Mindmap + Ephemeral DBTest Service + Security Pin)<br/>3. Kiểm chứng trạng thái CI xanh (CICD_PASS) & xuất docs/reports/ci_attestation_receipt_wtX.json"]
    end

    subgraph S7["TRẠM 7: VÒNG LẶP HỌC TẬP & BÀN GIAO CHO AGENT TIẾP THEO (LEARNING & HANDOVER)"]
        L1["1. Ghi nối bài học & lỗi mới vào ENGINEERING_LESSONS_LEDGER.md (cả 2 kho)<br/>2. Cập nhật NEXT_AGENT_HANDOVER_BRIEF.md & đồng bộ vào PostgreSQL HSM8"]
    end

    subgraph S8["TRẠM 8: MERGE MAIN, PUSH, ĐỒNG BỘ DÂY CHUYỀN & ĐÓNG TASK (--complete-seal)"]
        T1["1. git merge --ff-only feat/wtX vào nhánh main gốc (chỉ khi DBTest + Git CI/CD đều PASS)<br/>2. git push origin main & xác nhận CI nhánh main xanh<br/>3. Cascade Sync: Đồng bộ main + Bài học + Phiếu bàn giao sang các Worktree còn lại<br/>4. Đóng Task (CLOSED_WITH_EVIDENCE)"]
    end

    S1 --> S2 --> S3
    S4 --> S5 --> S6 --> S7 --> S8
    S8 -.->|"Truyền Bài Học + Bàn Giao Tối Ưu + Schema DBTest đã chuẩn hóa cho Worktree kế tiếp"| S1
```

---

## 2. Đặc Tả Trạm 3: Cổng Kiểm Thử Database Trên `DBTest` Trước Khi Nghiệm Thu (`DBTest-First & Layer 4 Canary Gate`)

> [!CAUTION]
> **Quy tắc bất biến về An Toàn Cơ Sở Dữ Liệu (`Layer 4 Persistence Isolation`)**:
> Trong suốt quá trình Agent viết code và chạy thử nghiệm ở các Worktree, Agent **TUYỆT ĐỐI CẤM** kết nối hoặc ghi dữ liệu thử nghiệm trực tiếp vào Database Production/Live (`nautilus_trading_v2_clean` cổng `5442`, `nautilus_ticks_v2_clean` cổng `5443`, `os_services_v2_clean`). Mọi Phase/Task Card có liên quan đến Database **BẮT BUỘC phải được kiểm thử trên môi trường `dbtest` cô lập trước**!

### 2.1. Phân Loại Các Worktree Card Có Liên Quan Đến Database (`requires_db_test` Matrix)

Mỗi gói Worktree Card trong `worktree_harness_state.json` và `PLAN_01` được gắn cờ `requires_db_test` rõ ràng ngay từ bước `--prepare-wt`:

| Mã Card | Phân Hệ Phụ Trách | `requires_db_test` | Các File & Bảng Database Liên Quan Phải Test Trên `dbtest` Trước |
| :---: | :--- | :---: | :--- |
| **`WT-1`** | `crates/common-icd` | `false` *(Pure Struct/ICD)* | Kiểm tra tương thích kiểu dữ liệu (`UtifTradeSnapshot`, `OrderIntent`) ở tầng bộ nhớ. |
| **`WT-2`** | `crates/module-a-data-plane` | **`true` (BẮT BUỘC)** | • **`F06` (`shared_postgres_trade_logger.rs`)**: Test trên `nautilus_trading_v2_test` với schema [`01_nautilus_trading_live_schema.sql`](file:///D:/nautilus-rust-v2/sql/postgres_trading/01_nautilus_trading_live_schema.sql) (bảng `utif_trade_snapshot`, `canonical_position_state`).<br>• **`F07` (`shared_timescale_tick_bar_writer.rs`)**: Test trên `nautilus_ticks_v2_test` với schema [`01_nautilus_ticks_live_schema.sql`](file:///D:/nautilus-rust-v2/sql/timescale_ticks/01_nautilus_ticks_live_schema.sql) (bảng `market_ticks`, `market_bars_1m`, `cvd_1m`).<br>• **`F10` (`shared_runtime_policy_store.rs`)**: Test trên `nautilus_trading_v2_test` với schema [`02_runtime_control_live_schema.sql`](file:///D:/nautilus-rust-v2/sql/postgres_trading/02_runtime_control_live_schema.sql) (bảng `control_requests`, `effective_policies`, hàm `enqueue_internal_control_request`). |
| **`WT-3`** | `crates/module-b-strategy-core` | `false` *(Pure Filter/Gate)* | Chuỗi `shared_step00..06_*` chạy 100% Zero-Allocation trong bộ nhớ (`in-memory`). |
| **`WT-4`** | `crates/module-c-learning-loop` | **`true` (BẮT BUỘC)** | • **`F18` (`shared_hsm8_post_trade_learner.rs`)** & **`F22` (`shared_sim2real_onboarding_worker.rs`)**: Test đọc/ghi kết quả học máy HSM8 và nhật ký `v11_symbol_onboarding_log` / `shadow_candidate_outcomes` trên `dbtest` trước. |
| **`WT-5`** | `crates/module-d-telemetry` | `false` *(Sensor/Redis/Tele)* | Kiểm thử cảm biến OBI/CVD/Volume Profile và hàng đợi vòng `BoundedTelemetrySpooler` cô lập. |
| **`WT-6`** | `crates/module-e-risk-recon` & `nautilus-rust-node` | **`true` (BẮT BUỘC)** | • **`F30` (`shared_risk_gate04_exchange_position_reconciler.rs`)** & **`F34` (`shared_e2e_pipeline_integration.rs`)**: Test đối soát 3 bên (`Memory <-> DBTest Postgres <-> Mock Exchange`) và chạy luồng E2E ghi vào `dbtest` trước khi lên Live. |

### 2.2. 3 Bước Kiểm Định Bắt Buộc Khi Chạy Lệnh `--dbtest-verify <WT-X>`

Đối với mọi Card có `requires_db_test: true` (`WT-2`, `WT-4`, `WT-6`), Agent bắt buộc phải chạy lệnh:
```powershell
cargo run --manifest-path D:\nautilus-rust-v2\Cargo.toml --bin arch_doc_sync -- --dbtest-verify <WT-X>
```
Lệnh này thực hiện 3 tầng kiểm định tự động (kế thừa [`D:\harness-flow\tools\harness\ci_db_canary.py`](file:///D:/harness-flow/tools/harness/ci_db_canary.py)):
1. **Tầng 3.1 — Kiểm Định Khớp Schema DDL Tĩnh & Động (`SQL Schema Parity & DDL Load on DBTest`)**:
   - Đọc trực tiếp các file `.sql` chuẩn trong [`D:\nautilus-rust-v2\sql\postgres_trading\`](file:///D:/nautilus-rust-v2/sql/postgres_trading) và [`D:\nautilus-rust-v2\sql\timescale_ticks\`](file:///D:/nautilus-rust-v2/sql/timescale_ticks).
   - Đối chiếu từng tên bảng (`CREATE TABLE`), tên cột, kiểu dữ liệu (`TIMESTAMPTZ`, `DOUBLE PRECISION`, `NUMERIC`, `JSONB`), ràng buộc `CHECK` và hàm PL/pgSQL được gọi trong code Rust của `WT-X`.
2. **Tầng 3.2 — Thực Thi Giao Dịch Thử Nghiệm & Rollback Canary Trên `dbtest` (`Layer 4 Transaction Rollback Canary`)**:
   - Kết nối vào cơ sở dữ liệu kiểm thử cô lập (`PGDATABASE=nautilus_trading_v2_test` / `test_canary_db` trên cổng `5433` hoặc schema tạm `pg_temp` / transaction cô lập).
   - Chụp mã băm trạng thái trước khi test (`state_before_hash`), thực thi câu lệnh `INSERT / UPDATE / SELECT` thật với dữ liệu Golden Vector của `WT-X`, kiểm tra kết quả trả về, sau đó thực hiện **`ROLLBACK`** và chụp lại `state_after_hash`.
   - Khẳng định bất biến: **`state_before_hash == state_after_hash`** và **`canary_leaked == false`** (`0` rò rỉ dữ liệu rác sang môi trường thật).
3. **Tầng 3.3 — Xuất Biên Lai Chứng Thực `dbtest` (`dbtest_canary_receipt_wtX.json`)**:
   - Ghi biên lai máy đọc được tại `D:\nautilus-rust-v2\docs\reports\dbtest_canary_receipt_<wt>.json`.
   - Khi chạy `--close-prepare <WT-X>`, nếu `requires_db_test == true` mà chưa có biên lai `dbtest_canary_receipt_<wt>.json` đạt `PASS`, cổng kiểm toán sẽ chặn đứng với lỗi **`[AUDIT_FAIL: DBTEST_NOT_VERIFIED_BEFORE_CLOSE]`**!

---

## 3. Đặc Tả Trạm 6: Cổng Kiểm Định Tự Động `CI/CD` Trên Git (`Git Remote CI/CD Pipeline & Attestation Gate`)

> [!IMPORTANT]
> **Không một nhánh Worktree nào được phép gộp (`merge`) vào nhánh `main` nếu chưa vượt qua bước kiểm định `CI/CD` trên Git!**
> Hệ thống kế thừa trực tiếp [`D:\harness-flow\scripts\guards\cicd_attestation_guard.py`](file:///D:/harness-flow/scripts/guards/cicd_attestation_guard.py) và chuẩn hóa workflow GitHub Actions tại [`.github/workflows/rust_aerospace_ci.yml`](file:///D:/nautilus-rust-v2/.github/workflows/rust_aerospace_ci.yml).

### 3.1. Kiến Trúc Workflow `CI/CD` Trên Git (`.github/workflows/rust_aerospace_ci.yml`)

Mỗi khi đẩy nhánh Worktree (`git push origin feat/wtX-*`), tạo Pull Request hoặc gộp vào `main`, GitHub Actions tự động kích hoạt 4 Job kiểm định độc lập trên máy chủ CI:

| Thứ Tự Job Trên Git CI/CD | Dịch Vụ Đi Kèm (`Services`) | Các Lệnh Máy Chủ Git CI/CD Tự Động Chạy | Điều Kiện Đạt (`PASS`) |
| :--- | :--- | :--- | :--- |
| **Job 1: `rust-build-clippy-test`** | Rust Stable Toolchain + Cargo Cache | 1. `cargo fmt --all -- --check`<br>2. `cargo clippy --workspace --all-targets -- -D warnings`<br>3. `cargo test --workspace` | `0` lỗi biên dịch, `0` cảnh báo Clippy, `100%` Unit & Integration Tests xanh. |
| **Job 2: `doct-and-pipeline-order-guard`** | Binary `arch_doc_sync` | `cargo run --bin arch_doc_sync -- --sync --verify` | • `0` file thành phần chứa nhãn `v7`/`v11`<br>• Đúng thứ tự `shared_step00..06_` & `shared_risk_gate01..04_`<br>• `0` broken Markdown links. |
| **Job 3: `dbtest-postgres-timescale-canary`** | • `postgres:16-alpine` (`nautilus_trading_v2_test:5433`)<br>• `timescale/timescaledb:latest-pg16` (`nautilus_ticks_v2_test:5434`)<br>• `redis:7-alpine` (`6379`) | 1. Tự động nạp [`01_nautilus_trading_live_schema.sql`](file:///D:/nautilus-rust-v2/sql/postgres_trading/01_nautilus_trading_live_schema.sql), [`02_runtime_control_live_schema.sql`](file:///D:/nautilus-rust-v2/sql/postgres_trading/02_runtime_control_live_schema.sql), [`01_nautilus_ticks_live_schema.sql`](file:///D:/nautilus-rust-v2/sql/timescale_ticks/01_nautilus_ticks_live_schema.sql) vào container `dbtest` sạch.<br>2. Chạy `arch_doc_sync -- --dbtest-verify ALL` & kiểm tra Transaction Rollback Canary (`before_hash == after_hash`). | Schema SQL nạp sạch `100%` trên Postgres/TimescaleDB thật và mọi bài test DB chạy xanh trên `dbtest`. |
| **Job 4: `governance-and-signature-attestation`** | Harness Verifier | Kiểm tra chữ ký phê duyệt của Owner, kiểm tra `0` file sửa ngoài `allowed_paths`, và tải lên Artifact biên lai chứng thực (`ci_attestation_receipt.json`). | Xác nhận niêm phong 2PC hợp lệ. |

### 3.2. Lệnh Kiểm Chứng `CI/CD` Trước Khi Gộp Nhánh `main` (`--cicd-verify <WT-X>`)

Tại **Trạm 6** (và được tích hợp tự động bên trong bước `--complete-seal <WT-X>` trước khi `git merge main`):
1. Hệ thống chạy lệnh kiểm chứng CI/CD:
   ```powershell
   cargo run --manifest-path D:\nautilus-rust-v2\Cargo.toml --bin arch_doc_sync -- --cicd-verify <WT-X>
   ```
2. Cơ chế hoạt động của `--cicd-verify <WT-X>` (đồng bộ với [`cicd_attestation_guard.py`](file:///D:/harness-flow/scripts/guards/cicd_attestation_guard.py)):
   - Kiểm tra sự tồn tại và tính hợp lệ của file cấu hình `.github/workflows/rust_aerospace_ci.yml`.
   - Nếu kho đã kết nối `remote origin` và có `gh` CLI: tự động đẩy nhánh `feat/wtX-*` lên remote và truy vấn `gh run list --branch feat/wtX-* --limit 1 --json databaseId,status,conclusion,url,headSha`.
   - Nếu kết quả CI trên Git là `failure`, `cancelled`, hoặc `timed_out` $\to$ **Chặn đứng quá trình gộp nhánh `main` (`[CICD_FAIL: REMOTE_WORKFLOW_FAILED]`)**!
   - Đồng thời thực thi bộ kiểm tra tương đương Stage 1..3 của CI ngay tại máy cục bộ (`Local CI Parity Check`: `cargo test`, `cargo clippy`, `arch_doc_sync --verify`, `--dbtest-verify`) và xuất biên lai **`docs/reports/ci_attestation_receipt_<wt>.json`**.
   - Chỉ khi `ci_attestation_receipt_<wt>.json` có `status == "PASS"` thì **Trạm 8 (`--complete-seal`)** mới được phép thực hiện `git merge --ff-only feat/wtX-*` vào `main` và `git push origin main`!

---

## 4. Đặc Tả Chi Tiết 4 Vòng Lặp Khép Kín & 7 Tầng Kiểm Toán (`7-Layer Audit Loop`)

### 4.1. Vòng Lặp 1: Ghi Nhận Lỗi & Bug Sai Ngay Trong Quá Trình Làm (`In-Task Defect / Bug Loop`)
- Lệnh `--log-defect <WT> --kind <KIND> --symptom "<SYMPTOM>" --root-cause "<CAUSE>" --fix "<FIX>" --lesson "<LESSON>"` ghi mọi lỗi biên dịch, lỗi công thức, lỗi SQL trên `dbtest` hoặc lỗi CI/CD vào `docs/reports/defect_and_bug_registry.json` (và đồng bộ sang `D:\harness-flow\harness\defects\registry.yaml`).
- Giới hạn tối đa **2 lần thử sửa trên cùng một chữ ký lỗi (`failure_signature_hash <= 2`)**. Quá 2 lần $\to$ tự động `ESCALATED` báo Chủ sở hữu.

### 4.2. Vòng Lặp 2: Giám Sát Thao Tác Lặp, Bước Chạy Lâu, Tốn Token & Hiển Thị Cho User Xem (`Execution Telemetry & Token-Waste Loop`)
- Kết hợp [`transcript_watchdog.py`](file:///D:/harness-flow/scripts/guards/transcript_watchdog.py) và `arch_doc_sync.rs` để tự động đo và **hiển thị Bảng Dashboard 6 hạng mục trực tiếp cho User xem** khi chạy `--close-prepare <WT-X>`:
  1. **Lỗi / Bug sai & Lệnh trượt ngầm (`Defects & Silent Command Failures`)**
  2. **Kết quả kiểm thử Database trên `dbtest` (`DBTest Schema & Canary Rollback Status`)**
  3. **Thao tác lặp đi lặp lại (`High File Edit Churn >= 3x` & Lệnh gọi lặp)**
  4. **Thao tác chạy lâu gây nghẽn (`Latency Bottlenecks >= 30s/60s`)**
  5. **Thao tác gây tốn Token (`Small-Slice Reads < 120 dòng`, `Single-Read Turns`, `Contamination Index C_h`)**
  6. **Tối ưu đã áp dụng & Chỉ dẫn bàn giao cho Agent tiếp theo (`NEXT_AGENT_HANDOVER_BRIEF.md`)**

### 4.3. Vòng Lặp 3: Kiểm Toán Độc Lập 7 Tầng (`7-Layer Audit Loop` Khi Chạy `--close-prepare <WT-X>`)

| Tầng Kiểm Toán (`Audit Layer`) | Nội Dung Máy Tự Động Kiểm Tra | Mã Lỗi Chặn Cứng Nếu Vi Phạm (`Fail-Closed`) |
| :--- | :--- | :--- |
| **Audit 1: Trạng Thái Tuần Tự (`Lifecycle State Audit`)** | Kiểm tra `WT-X` đã chạy qua bước `--prepare-wt` (đã nạp bài học cũ & phiếu bàn giao từ Agent trước) chưa. | `[AUDIT_FAIL: WORKTREE_NOT_PREPARED]` |
| **Audit 2: Biên Giới Sửa File (`Mutation Boundary Audit`)** | Chạy `git status --porcelain` trong `.worktrees/wtX-*`, đối chiếu từng file thay đổi với `allowed_paths` của `WT-X`. | `[AUDIT_FAIL: OUT_OF_BOUNDS_FILE_MUTATION]` |
| **Audit 3: Độ Chín Code & Test (`DO-178C TRL Tier-3 Audit`)** | Mọi file `.rs` thuộc `WT-X` phải đạt `TIER_3_PRODUCTION_VERIFIED` (`>= 45` dòng thực thi, `>= 1` chốt chặn an toàn, `0` stub/todo, `>= 2` lệnh `assert!`, đủ 8 thẻ `@doct`). | `[AUDIT_FAIL: BELOW_TIER_3_MATURITY]` |
| **Audit 4: Kiểm Chứng Database Trên `dbtest` (`DBTest-First Canary Audit`)** | Nếu `WT-X` có `requires_db_test == true` (`WT-2`, `WT-4`, `WT-6`), bắt buộc phải có biên lai `docs/reports/dbtest_canary_receipt_<wt>.json` đạt `PASS` (`before_hash == after_hash`, khớp 100% schema SQL). | `[AUDIT_FAIL: DBTEST_NOT_VERIFIED_BEFORE_CLOSE]` |
| **Audit 5: Đối Soát Lỗi Đã Gặp (`Defect-to-Trace Reconciliation Audit`)** | Đối chiếu danh sách lỗi trong `defect_and_bug_registry.json` của `WT-X` với mục `## [DEFECTS_AND_BUGS_FIXED]` trong `docs/traces/TRACE_<WT>.md`. | `[AUDIT_FAIL: UNREPORTED_DEFECT_IN_TRACE]` |
| **Audit 6: Đối Soát Telemetry Token & Phiếu Bàn Giao (`Telemetry & Handover Audit`)** | Kiểm tra đã trích xuất báo cáo Telemetry/Token (`execution_telemetry_audit.json`), in bảng cho User xem và cập nhật `docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md` cho Agent tiếp theo chưa. | `[AUDIT_FAIL: MISSING_TELEMETRY_OR_HANDOVER_BRIEF]` |
| **Audit 7: Chấm Điểm Hồ Sơ Nghiệm Thu (`Score-Trace >= 5/5 Audit`)** | Kiểm tra file `docs/traces/TRACE_<WT>.md` có đủ **5 phần bắt buộc**:<br>1. `## [DECISIONS]`<br>2. `## [DEFECTS_AND_BUGS_FIXED]`<br>3. `## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]`<br>4. `## [FRICTION_TAGS]`<br>5. `## [LESSON_CANDIDATES]` | `[AUDIT_FAIL: SCORE_TRACE_INCOMPLETE]` |

### 4.4. Vòng Lặp 4: Học Tập Liên Tục, Kiểm Chứng `Git CI/CD`, Gộp `main`, `git push` & Truyền Bàn Giao (`--complete-seal <WT-X>`)
Sau khi bạn ký duyệt (`--owner-sign <WT-X>`), lệnh `--complete-seal <WT-X>` thực thi tuần tự 7 bước khóa sổ:
1. **Bước 8.1**: Kiểm tra chữ ký `OWNER_SIGNED` và mã băm cây thư mục (`tree_hash`).
2. **Bước 8.2 (`Git CI/CD Gate`)**: Chạy `--cicd-verify <WT-X>` kiểm tra workflow `.github/workflows/rust_aerospace_ci.yml` và trạng thái GitHub Actions CI (`ci_attestation_receipt_<wt>.json == PASS`). Nếu CI đỏ $\to$ Dừng ngay, tuyệt đối không merge vào `main`!
3. **Bước 8.3 (`Learning & Handover Sync`)**: Trích xuất bài học, bug (kể cả bug SQL phát hiện ở `dbtest`) và chỉ dẫn tối ưu token/thao tác từ `TRACE_<WT>.md` ghi nối vào `ENGINEERING_LESSONS_LEDGER.md` và cập nhật `NEXT_AGENT_HANDOVER_BRIEF.md` ở cả 2 kho (`D:\nautilus-rust-v2` và `D:\harness-flow`).
4. **Bước 8.4 (`Worktree Seal Commit`)**: Commit niêm phong trên nhánh Worktree (`feat/wtX-*`).
5. **Bước 8.5 (`Merge to Main & Full Atlas Sync`)**: Gộp `git merge --ff-only feat/wtX-*` vào nhánh `main` gốc và chạy lại `arch_doc_sync --sync --verify`.
6. **Bước 8.6 (`Git Push & Cascade Worktree Sync`)**: Chạy `git push origin main` và đồng bộ `git -C .worktrees/<other_wt> merge --ff-only main` sang toàn bộ các Worktree còn lại.
7. **Bước 8.7 (`Task Closure`)**: Khóa trạng thái `WT-X` sang **`CLOSED_WITH_EVIDENCE`**.
