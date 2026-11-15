---
id: SPEC_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: ESC-009
status: READY_FOR_EXECUTION
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - docs/traces/HARNESS_INBOX_ESCALATIONS.md
  - docs/specs/SPEC_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md
  - docs/plans/PLAN_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md
created_at: 2026-11-15
commit_binding: null
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_11` / `ESC-009` / `NRH-1.2.10`): CƯỠNG CHẾ KIỂM THỬ DBTEST CANARY TRỰC TIẾP TRÊN POSTGRES THẬT & ĐỐI SOÁT CI/CD GITHUB ACTIONS THỰC TẾ TRONG HARNESS FLOW

- **Tài liệu Đặc tả (`1:1 Symmetric Pairing`)**: [`docs/specs/SPEC_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md`](file:///D:/harness-flow/docs/specs/SPEC_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md)
- **Kế hoạch Thực thi (`1:1 Symmetric Pairing`)**: [`docs/plans/PLAN_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md`](file:///D:/harness-flow/docs/plans/PLAN_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md)
- **Phiếu Bàn Giao (`HARNESS_INBOX_ESCALATIONS.md`)**: [`ESC-009`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md)
- **Kho thực thi**: `D:\harness-flow`
- **Phiên bản Binary Đích**: `NRH-1.2.10` (Kế thừa và thay thế `NRH-1.2.9`)
- **Trạng thái**: `READY_FOR_EXECUTION`

---

## 1. Bối Cảnh Nghiệp Vụ & Root Cause ("Pass Tĩnh Hình Thức" & Thiếu Chạy CI/CD Khi Thực Hiện Flow)

Qua đợt kiểm toán thực tế tại **`WT-19`** (`nautilus-rust-v2`), Chủ sở hữu phát hiện 3 lỗ hổng nghiêm trọng khiến quy trình kiểm chứng Database và CI/CD bị bỏ qua ngầm trong chu trình `harness flow` / `execute_pipeline_ssot`:

1. **Lỗ hổng 1 — `execute_dbtest_verification` (`--dbtest-verify <WT-X>`) tự động lùi về `PASS_STATIC_SCHEMA_ONLY`**:
   - Tại dòng `4558` (`crates/nautilus-rust-harness/src/main.rs`), bảng đối chiếu SQL chỉ định nghĩa cứng cho `WT-2`, `WT-4`, `WT-6`, còn mọi Worktree từ `WT-7..WT-21` rơi vào nhánh mặc định `_ => &["utif_trade_snapshot", "canonical_position_state"]` (bỏ sót hoàn toàn các bảng như `portfolio_cash_flows`, `portfolio_state`, `portfolio_state_log` của `WT-19`).
   - Tại dòng `4576`, hàm chỉ thăm dò TCP cổng `5433` (cổng CI giả lập), không thăm dò cổng `5442` (`nautilus-rust-v2-postgres` đang chạy thật trên Docker local) và cũng **không thực thi câu lệnh SQL `BEGIN; INSERT/UPSERT ...; SELECT ...; ROLLBACK;`** trên Postgres thật.
   - Nghiêm trọng nhất: Khi không kết nối được cổng `5433`, hàm không báo lỗi `FAIL` mà tự gán `verdict = "PASS_STATIC_SCHEMA_ONLY"` và vẫn ghi `card.dbtest_verified = true`!
2. **Lỗ hổng 2 — `execute_cicd_verification` (`--cicd-verify <WT-X>`) chỉ đọc chuỗi tĩnh trong `.github/workflows/rust_aerospace_ci.yml`**:
   - Tại dòng `4638..4691`, hàm chỉ kiểm tra file `.github/workflows/rust_aerospace_ci.yml` có chứa 4 tên job hay không, gán `remote_ci_status: "STATIC_WORKFLOW_SYNTAX_VERIFIED"`, rồi lập tức đánh dấu `c.cicd_verified = true`.
   - Hàm không hề kiểm tra xem commit `HEAD` hiện tại đã được push lên remote và chạy pass thực tế trên GitHub Actions (`gh run list --commit <HEAD_SHA>`) hay chưa.
3. **Lỗ hổng 3 — `harness flow` / `execute_pipeline_ssot` không chạy CI/CD kiểm chứng trong chu trình thực thi**:
   - Trong Pass 1 (`PREPARED_LESSONS_INJECTED`) tại dòng `4201..4285`: Luồng 1-Flow chỉ chạy `execute_dbtest_verification`, `execute_watchdog_check`, và `audit_worktree_maturity_and_trace`, **hoàn toàn không gọi bất kỳ kiểm chứng CI nào** trước khi chuyển sang `READY_FOR_OWNER_SIGN`. Bảng giám sát phát ra cho User không có dòng kiểm chứng CI/CD.
   - Trong Pass 2 (`OWNER_SIGNED`) và lệnh `--complete-seal`: Chỉ gọi `execute_cicd_verification` (vốn dĩ chỉ đọc chuỗi tĩnh). Vì commit local chưa được đẩy lên GitHub remote trong luồng flow, nên nếu kiểm tra GitHub Actions thật mà không có bước push & watch thì pipeline sẽ bị nghẽn (chicken-and-egg deadlock).
   - Trong `scripts/guards/cicd_attestation_guard.py` tại `D:\harness-flow`: Khi gọi không có cờ `--push`, `gh_run` trả về `None`, script tự động lùi về Stage 1 offline check và báo pass mà không hề kiểm tra CI thật trên GitHub Actions.

---

## 2. Kiến Trúc Giải Pháp: 2-Tier CI/CD Gate & 5 Tầng ICD Hàng Không Vũ Trụ (`DO-178C DAL-A`)

### 2.1. Tầng 1 (`L1_AST` — Call-Graph, CLI Flags & 2-Tier CI/CD Flow Integration)
- Tích hợp CI/CD kiểm chứng vào đúng 2 thời điểm của chu trình 8 Trạm trong `crates/nautilus-rust-harness/src/main.rs`:
  - **Trạm 4 (Pass 1 — Pre-Sign Local CI Parity Gate)**:
    - Trước khi yêu cầu Owner ký duyệt Ed25519, bắt buộc thực thi kiểm chứng CI cục bộ: `cargo test`, `cargo clippy --all-targets -- -D warnings`, `arch_doc_sync --verify`, và transactional DBTest rollback canary.
    - Hiển thị mục `3. [KIỂM CHỨNG CI/CD CỤC BỘ (LOCAL CI PARITY)]` trong `📊 BẢNG GIÁM SÁT TOÀN DIỆN CHO USER`. Nếu kiểm chứng local fail, chặn không cho chuyển sang `READY_FOR_OWNER_SIGN`.
  - **Trạm 6 (Pass 2 / Post-Sign — Remote GitHub Actions Attestation Gate)**:
    - Sau khi Owner ký duyệt (Trạm 5), cung cấp cơ chế kiểm chứng remote qua `execute_cicd_verification`:
      1. Đọc commit SHA của nhánh worktree: `git rev-parse HEAD`.
      2. Truy vấn GitHub Actions: `gh run list --commit <HEAD_SHA> --json databaseId,status,conclusion,url,workflowName`.
      3. Nếu chưa có run (chưa push): Thông báo hướng dẫn rõ ràng: `👉 Cần chạy git push origin <branch> để kích hoạt GitHub Actions`.
      4. Nếu run đang chạy (`status: "in_progress"` hoặc `"queued"`): Hướng dẫn hoặc hỗ trợ `gh run watch <run_id>`.
      5. Chỉ khi `conclusion == "success"`, ghi `remote_ci_status = "GITHUB_ACTIONS_RUN_<ID>_SUCCESS"` và ghi nhận `cicd_verified = true`.
- Bổ sung bảng ánh xạ đầy đủ `required_sql_objects_for_wt(wt_id: &str)` cho toàn bộ `WT-2`, `WT-4`, `WT-6`, `WT-7..WT-21` (trong đó `WT-19` bắt buộc kiểm tra `portfolio_cash_flows`, `portfolio_state`, `portfolio_state_log`, `allocations`).
- Cưỡng chế quy tắc đặt tên đối xứng `1:1` giữa `docs/specs/SPEC_<ID>_<TOPIC>.md` và `docs/plans/PLAN_<ID>_<TOPIC>.md` (`<ID>` và `<TOPIC>` phải khớp nhau 100%).

### 2.2. Tầng 2 (`L2_CONTAINER_ENV` — Dual-Port Live Container & CI Service Discovery)
- Tự động phát hiện Postgres/Timescale theo thứ tự ưu tiên:
  1. Biến môi trường `PGPORT` / `PGHOST` (trên GitHub Actions runner: `127.0.0.1:5433` & `5434`).
  2. Container Docker local đang chạy (`nautilus-rust-v2-postgres` trên cổng `5442` và `nautilus-rust-v2-timescale` trên cổng `5443`).
- Thực thi trực tiếp transactional canary script qua `psql -v ON_ERROR_STOP=1` (trên host hoặc qua `docker exec -i nautilus-rust-v2-postgres psql -p 5442 -U nautilus_user -d nautilus_trading_v2_clean -v ON_ERROR_STOP=1`).

### 2.3. Tầng 3 (`L3_DB_SCHEMA` — Live Transactional Rollback Canary & Read-Back)
- Bắt buộc thực thi chu trình 4 bước trên engine PostgreSQL thật:
  1. `BEGIN;`
  2. `INSERT` / `UPSERT` bản ghi Canary hợp lệ vào các bảng mục tiêu của `WT-X`.
  3. `SELECT` đọc ngược (`Read-Back`) xác nhận dữ liệu và kiểu cột khớp 100%.
  4. `ROLLBACK;` và kiểm tra `SELECT COUNT(*) = 0` để chứng minh `canary_leaked: false` và `zero_live_db_mutation: true`.

### 2.4. Tầng 4 (`L4_JSON_WIRE` — Attestation Receipts Có Bằng Chứng Thực Thi Thật)
- Trong `dbtest_canary_receipt_<wt>.json`:
  - Ghi rõ `live_pg_endpoint`, `executed_sql_statements_count`, `readback_rows_verified`, `post_rollback_leak_count: 0`, và `verdict: "PASS_LIVE_POSTGRES_TRANSACTION_ROLLBACK_VERIFIED"`.
- Trong `ci_attestation_receipt_<wt>.json`:
  - Ghi nhận `local_ci_parity_passed: true`, `remote_run_id`, `remote_run_url`, và `remote_ci_status: "GITHUB_ACTIONS_RUN_<ID>_SUCCESS"`.

### 2.5. Tầng 5 (`L5_FAIL_CLOSED` — Cấm Tuyệt Đối "Pass Tĩnh" Ngầm)
- Nếu `card.requires_db_test == true` mà không kết nối được Postgres thật (`5442` hoặc `5433`) hoặc câu lệnh SQL trong `BEGIN..ROLLBACK` báo lỗi: **BẮT BUỘC `anyhow::bail!("[DBTEST_LIVE_REQUIRED_FAIL] ...")`**, giữ `card.dbtest_verified = false`. Cấm tự động lùi về `PASS_STATIC_SCHEMA_ONLY`.
- Nếu commit `HEAD` chưa có workflow run `completed / success` trên GitHub Actions khi chạy Trạm 6:
  - Mặc định **CHẶN CỨNG (`FAIL`)** không cho đóng dấu Trạm 8 (`--complete-seal`), hướng dẫn chạy `git push` + `gh run watch`.

---

## 3. Ranh Giới Đa Kho (`Cross-Repo Boundary`) & Đóng Gói Binary `NRH-1.2.10`

- **Kho `D:\harness-flow`**:
  - Chịu trách nhiệm nâng cấp mã nguồn `crates/nautilus-rust-harness/src/main.rs`.
  - Biên dịch và đóng gói release binary `NRH-1.2.10` vào Central Binary Vault (`D:\harness-flow\bin\releases\NRH-1.2.10\nautilus-rust-harness.exe`).
  - Cập nhật `harness/config/rust_runtime_registry.json` và `docs/reports/rust_binary_release_manifest.json` lên `NRH-1.2.10`.
- **Kho `D:\nautilus-rust-v2`**:
  - Tự động tiếp nhận `NRH-1.2.10` qua `arch_doc_sync` proxy delegator.
  - File `.github/workflows/rust_aerospace_ci.yml` được cấu hình nạp đầy đủ schema SQL vào service container `5433` trước khi chạy `--dbtest-verify`.
