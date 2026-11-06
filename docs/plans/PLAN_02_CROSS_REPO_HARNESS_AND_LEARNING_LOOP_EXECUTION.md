# KẾ HOẠCH THỰC THI KHUNG SẮT 8 TRẠM, CỔNG `DBTEST-FIRST`, CỔNG `GIT CI/CD` & 4 VÒNG LẶP KHÉP KÍN (`PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md`)
## Lộ Trình Thực Thi `Prepare -> Code & Telemetry -> DBTest Gate -> 7-Layer Audit (Hiển Thị Dashboard Cho User) -> Owner Sign -> Git CI/CD Gate -> Learning & Handover -> Merge/Push/Close`

- **Tài liệu**: [`docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md`](file:///D:/harness-flow/docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md)
- **Đặc tả tham chiếu**: [`docs/specs/SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md`](file:///D:/harness-flow/docs/specs/SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md)
- **Bộ kiểm thử DB Canary gốc**: [`tools/harness/ci_db_canary.py`](file:///D:/harness-flow/tools/harness/ci_db_canary.py)
- **Bộ kiểm chứng Git CI/CD gốc**: [`scripts/guards/cicd_attestation_guard.py`](file:///D:/harness-flow/scripts/guards/cicd_attestation_guard.py)
- **Bộ quét Telemetry & Token**: [`scripts/guards/transcript_watchdog.py`](file:///D:/harness-flow/scripts/guards/transcript_watchdog.py)

---

## 1. Bảng 8 Lệnh Điều Khiển Vòng Đời Khép Kín Được Biên Dịch Vào Binary (`arch_doc_sync.rs`)

| Thứ Tự Trạm | Câu Lệnh Thực Thi | Cổng / Vòng Lặp Kích Hoạt | Tác Động Lên Trạng Thái, `DBTest`, `Git CI/CD`, Hiển Thị User & Bàn Giao Agent Sau |
| :---: | :--- | :--- | :--- |
| **Trạm 1** | `cargo run --bin arch_doc_sync -- --prepare-wt <WT-X>` | **Learning & Handover Loop (Nạp Vào) + Cờ `requires_db_test`** | Đồng bộ `main` vào `.worktrees/wtX`, in Bài học (`ENGINEERING_LESSONS_LEDGER.md`) + Phiếu Bàn Giao (`NEXT_AGENT_HANDOVER_BRIEF.md`), thông báo rõ Card này có bắt buộc test trên `dbtest` trước không (`requires_db_test: true/false`), mở khóa **`PREPARED_LESSONS_INJECTED`**. |
| **Trạm 2** | `cargo run --bin arch_doc_sync -- --log-defect <WT-X> ...` / `--log-telemetry <WT-X> ...` | **Defect Loop + Telemetry/Token Loop** | Ghi lỗi/bug sai vào `defect_and_bug_registry.json` (`<= 2` lần sửa / chữ ký lỗi) và quét `transcript.jsonl` đo thao tác lặp (`>= 3x` sửa 1 file), bước chạy lâu (`>= 30s/60s`), đọc lẻ tốn token (`< 120` dòng). |
| **Trạm 3** *(Nếu Card chạm DB)* | `cargo run --bin arch_doc_sync -- --dbtest-verify <WT-X>` | **DBTest-First & Layer-4 Canary Rollback Gate** | **CẤM chạm Live DB!** Tự động kiểm tra khớp 100% bảng/cột/hàm giữa code Rust của `WT-X` với [`sql/postgres_trading/*.sql`](file:///D:/nautilus-rust-v2/sql/postgres_trading) & [`sql/timescale_ticks/*.sql`](file:///D:/nautilus-rust-v2/sql/timescale_ticks), chạy giao dịch thử nghiệm + Rollback Canary (`state_before_hash == state_after_hash`) trên môi trường `dbtest` cô lập và xuất **`docs/reports/dbtest_canary_receipt_<wt>.json`**. |
| **Trạm 4** | `cargo run --bin arch_doc_sync -- --close-prepare <WT-X>` | **7-Layer Audit Loop + Hiển Thị Dashboard Cho User Xem** | Kiểm toán 7 tầng: (1) Đã `prepare`, (2) `0` file ngoài `allowed_paths`, (3) `100%` file đạt `TIER_3_PRODUCTION_VERIFIED`, (4) **Đã có biên lai `dbtest_canary_receipt_<wt>.json == PASS` nếu `requires_db_test=true`**, (5) Mọi bug đã vào `TRACE`, (6) **In Bảng Dashboard Lỗi + DBTest + Thao Tác Lặp + Token ra màn hình cho User xem** & sinh `NEXT_AGENT_HANDOVER_BRIEF.md`, (7) `TRACE_<WT>.md` đạt `5/5` $\to$ Dừng ở **`🛑 [AWAITING_OWNER_APPROVAL]`**. |
| **Trạm 5** | `cargo run --bin arch_doc_sync -- --owner-sign <WT-X>` | **Maker-Checker Gate (Chủ Sở Hữu Ký)** | Sau khi User xem Bảng Dashboard (Lỗi / DBTest / Thao tác lặp / Token / Tối ưu) và đồng ý, lệnh này cấp mã băm phê duyệt của Chủ sở hữu $\to$ Chuyển sang **`OWNER_SIGNED`**. |
| **Trạm 6** | `cargo run --bin arch_doc_sync -- --cicd-verify <WT-X>` | **Git Remote CI/CD Attestation Gate** | Kiểm tra workflow [`.github/workflows/rust_aerospace_ci.yml`](file:///D:/nautilus-rust-v2/.github/workflows/rust_aerospace_ci.yml), đẩy nhánh `feat/wtX` lên remote, kiểm chứng trạng thái GitHub Actions CI (`gh run list` + Local CI Parity Check: Build + Clippy + Test + Doct + DBTest Canary) và xuất biên lai **`docs/reports/ci_attestation_receipt_<wt>.json` (`[CICD_PASS]`)**. |
| **Trạm 7 & 8** | `cargo run --bin arch_doc_sync -- --complete-seal <WT-X>` | **Learning/Handover Sync + Merge Main + Git Push + Close** | 1. Xác nhận `OWNER_SIGNED` + `dbtest` PASS + `ci_attestation_receipt` PASS<br>2. Ghi nối bài học & bug mới vào `ENGINEERING_LESSONS_LEDGER.md` và cập nhật `NEXT_AGENT_HANDOVER_BRIEF.md` (cả 2 kho)<br>3. Commit niêm phong trên nhánh Worktree (`feat/wtX`)<br>4. **Gộp (`git merge --ff-only`) vào nhánh `main`**<br>5. **Đẩy (`git push origin main`)** & đồng bộ dây chuyền (`Cascade Sync`) sang các Worktree còn lại<br>6. Đóng Task với trạng thái **`CLOSED_WITH_EVIDENCE`**. |

---

## 2. Bảng Phân Loại Chi Tiết Yêu Cầu `DBTest` & `Git CI/CD` Cho Từng Gói Worktree (`WT-1` $\longrightarrow$ `WT-6`)

| Gói Worktree | Nhánh Git (`Branch`) | `requires_db_test` | Môi Trường `DBTest` Cô Lập Cần Chạy Trước Khi Đóng Gói | Các Job `Git CI/CD` Bắt Buộc Xanh Trước Khi Merge `main` |
| :---: | :--- | :---: | :--- | :--- |
| **`WT-1`** | `feat/wt1-common-icd` | `false` | Không chạm DB trực tiếp (chỉ kiểm tra cấu trúc JSON/Struct dùng chung). | `rust-build-clippy-test` + `doct-and-pipeline-order-guard` + `governance-attestation` |
| **`WT-2`** | `feat/wt2-module-a-data` | **`true` (BẮT BUỘC)** | • `nautilus_trading_v2_test` (`01_nautilus_trading_live_schema.sql`, `02_runtime_control_live_schema.sql`)<br>• `nautilus_ticks_v2_test` (`01_nautilus_ticks_live_schema.sql`)<br>• Kiểm thử `F06`, `F07`, `F10` + Rollback Canary (`before_hash == after_hash`). | Cả 4 Job (Bao gồm **`dbtest-postgres-timescale-canary`** trên GitHub Actions). |
| **`WT-3`** | `feat/wt3-module-b-strategy` | `false` | Chuỗi 7 tầng `shared_step00..06_*` chạy 100% trong bộ nhớ. | `rust-build-clippy-test` + `doct-and-pipeline-order-guard` + `governance-attestation` |
| **`WT-4`** | `feat/wt4-module-c-learning` | **`true` (BẮT BUỘC)** | • `nautilus_trading_v2_test` & `nautilus_ticks_v2_test`<br>• Kiểm thử `F18` (`shared_hsm8_post_trade_learner.rs`) & `F22` (`shared_sim2real_onboarding_worker.rs`) ghi/đọc bảng `shadow_candidate_outcomes`, `v11_symbol_onboarding_log` kèm Rollback Canary. | Cả 4 Job (Bao gồm **`dbtest-postgres-timescale-canary`** trên GitHub Actions). |
| **`WT-5`** | `feat/wt5-module-d-telemetry` | `false` | Kiểm thử cảm biến OBI/CVD/VP và `BoundedTelemetrySpooler` cô lập. | `rust-build-clippy-test` + `doct-and-pipeline-order-guard` + `governance-attestation` |
| **`WT-6`** | `feat/wt6-module-e-and-node` | **`true` (BẮT BUỘC)** | • `nautilus_trading_v2_test` & `nautilus_ticks_v2_test`<br>• Kiểm thử `F30` (`shared_risk_gate04_exchange_position_reconciler.rs`) đối soát 3 bên với `dbtest` và bài kiểm thử tích hợp toàn luồng `F34` (`shared_e2e_pipeline_integration.rs`). | Cả 4 Job (Bao gồm **`dbtest-postgres-timescale-canary`** + E2E Integration trên GitHub Actions). |
