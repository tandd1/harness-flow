# KẾ HOẠCH THỰC THI (`PLAN_03`): ĐỒNG BỘ 100% CHỨC NĂNG LEGACY, HỢP NHẤT SSOT 1 LUỒNG (`--pipeline`), TÍCH HỢP WATCHDOG ẢO GIÁC (`C_h` & `/compact`) & XÂY DỰNG KHO BINARY RUST TRUNG TÂM TỰ ĐỘNG ĐỒNG BỘ (`NRH-1.0.0`)

- **Tài liệu**: [`docs/plans/PLAN_03_BUILD_RUST_HARNESS_BINARY_AND_AUTO_SYNC_EXECUTION.md`](file:///D:/harness-flow/docs/plans/PLAN_03_BUILD_RUST_HARNESS_BINARY_AND_AUTO_SYNC_EXECUTION.md)
- **Đặc tả kỹ thuật tham chiếu**: [`docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md`](file:///D:/harness-flow/docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md)
- **Phiên bản**: `v6.0 — Ready for Immediate Execution from D:\harness-flow`

---

## 1. Mục Tiêu Khi Bạn Mở Project `D:\harness-flow` Lên Làm Việc

Khi bạn chuyển sang workspace **`D:\harness-flow`**, chỉ cần yêu cầu Agent thực thi theo đúng **5 Pha (Phase 1 $\to$ Phase 5)** trong tài liệu `PLAN_03` này để hoàn tất:
1. Đồng bộ 100% các chốt chặn còn thiếu từ `D:\nautilus-v2` (`ContaminationWatchdog C_h` + `/compact`, `Anti-Cheat`, `Anti-Patchwork`, `Unslop`, `4-Layer Boundary & Zero-Secrets`, `Accountability Footer 6/6`, `Observability Probe`).
2. Gom toàn bộ về **1 Luồng SSOT Duy Nhất (`--pipeline <WT-X>`)**.
3. Chuẩn hóa cấu hình Build Binary Rust cấp tập đoàn (`target-dir` dùng chung, `overflow-checks = true`, `--locked`).
4. Đóng gói bản Binary **`NRH-1.0.0`** vào **Kho Binary Trung Tâm** tại `D:\harness-flow\bin\releases\NRH-1.0.0\nautilus-rust-harness.exe` và kích hoạt **Đồng Bộ Tự Động 100% (`Zero-Touch Auto-Sync`)** sang `D:\nautilus-rust-v2` cùng toàn bộ 6 Git Worktrees (`.worktrees/wt1..wt6`).

---

## 2. Lộ Trình Thực Thi Tuần Tự 5 Pha (`Checklist Thực Thi Cho Agent Tại D:\harness-flow`)

### Pha 1: Chuẩn Hóa Cấu Hình Biên Dịch Rust Cấp Tập Đoàn (`D:\nautilus-rust-v2`)
- [ ] **Bước 1.1**: Cập nhật [`D:\nautilus-rust-v2\.cargo\config.toml`](file:///D:/nautilus-rust-v2/.cargo/config.toml):
  - Khóa cứng `target-dir = "D:/nautilus-rust-v2/target"` trong mục `[build]` để cả nhánh `main` và 6 Git Worktrees (`.worktrees/wt1..wt6`) dùng chung 1 thư mục `target/` duy nhất, không bao giờ sinh `target/` riêng trong từng worktree.
- [ ] **Bước 1.2**: Cập nhật [`D:\nautilus-rust-v2\Cargo.toml`](file:///D:/nautilus-rust-v2/Cargo.toml):
  - Trong `[profile.release]`, bật `overflow-checks = true` (chuẩn an toàn tài chính/hàng không Ariane-5 chống tràn số nguyên âm thầm ở bản Release), giữ nguyên `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`.

---

### Pha 2: Nâng Cấp Engine Rust Hợp Nhất SSOT 1 Luồng (`arch_doc_sync.rs` $\longrightarrow$ `nautilus-rust-harness.exe`)
Nâng cấp file [`D:\nautilus-rust-v2\crates\nautilus-rust-node\src\bin\arch_doc_sync.rs`](file:///D:/nautilus-rust-v2/crates/nautilus-rust-node/src/bin/arch_doc_sync.rs) để tích hợp đầy đủ 6 mô-đun còn thiếu vào cùng **1 Luồng SSOT Duy Nhất**:

- [ ] **Bước 2.1 — Mô-đun `Zero-Touch Two-Way Auto-Sync` (`ensure_runtime_binary_auto_synced` & `--build-release-binary`)**:
  - Hỗ trợ cờ `--repo-root <PATH>` để Binary đặt tại `D:\harness-flow\bin\releases\NRH-1.0.0\nautilus-rust-harness.exe` có thể điều khiển bất kỳ project nào (`D:\nautilus-rust-v2`, hoặc các project tương lai).
  - Khi chạy `--build-release-binary`:
    1. Chạy `cargo build --release --locked --manifest-path D:\nautilus-rust-v2\Cargo.toml --bin arch_doc_sync --bin nautilus-rust-node`.
    2. Sao chép `D:\nautilus-rust-v2\target\release\arch_doc_sync.exe` vào Kho Trung Tâm:
       `D:\harness-flow\bin\releases\NRH-1.0.0\nautilus-rust-harness.exe`.
    3. Tính mã băm `binary_fnv1a64` và `source_code_fnv1a64`, ghi vào:
       - `D:\harness-flow\bin\releases\NRH-1.0.0\runtime_manifest.json`
       - `D:\harness-flow\bin\releases\NRH-1.0.0\runtime_manifest.fnv1a64`
       - `D:\harness-flow\harness\config\rust_runtime_registry.json` (chứa `latest_active_runtime: "NRH-1.0.0"` và danh sách `registered_projects`).
    4. **Tự động đẩy (`Auto-Push`) ngay lập tức**: Quét mọi project trong `registered_projects` và toàn bộ `.worktrees/wt1..wt6`, tự động ghi/cập nhật `<PROJECT>\configs\runtime\runtime_registry.json` (`1 KB`) và `<PROJECT>\docs\reports\rust_binary_release_manifest.json`.
  - Ở đầu mọi lệnh chạy (`--pipeline`, `--wt-status`, `--prepare-wt`, `--sync`, `--verify`):
    - Tự động chạy `ensure_runtime_binary_auto_synced()` (`< 5ms`): nếu Project hoặc Worktree chưa có hoặc đang lệch phiên bản với Kho Trung Tâm `D:\harness-flow`, **tự động đồng bộ ngay lập tức (`Auto-Pull`)**.

- [ ] **Bước 2.2 — Mô-đun Phát Hiện Sắp Ảo Giác / Mơ Hồ (`ContaminationWatchdog` $C_h$) & Tự Động Nhắc `/compact` (`--watchdog-check <WT-X>`)**:
  - Tự động tìm file `transcript.jsonl` mới nhất trong `~/.gemini/antigravity-cli/brain/*/.system_generated/logs/transcript.jsonl` kết hợp với `docs/reports/defect_and_bug_registry.json`.
  - Tính toán:
    $$C_h = 0.35 \cdot S_{\text{loop}} + 0.30 \cdot S_{\text{err}} + 0.20 \cdot S_{\text{churn}} + 0.15 \cdot S_{\text{stag}}$$
  - Phát hiện `silent_command_failures` (lệnh lỗi ngầm trong bước `DONE`), `latency_bottlenecks` ($\ge 60\text{s}$), `small_slice_reads` ($< 120$ dòng), và `high_churn_files` ($\ge 3$ lần sửa).
  - Xuất báo cáo `docs/reports/watchdog_cognitive_report_<wt>.json`.
  - Tự động gấp gọn trạng thái vào `docs/reports/settled_state_card_<wt>.json` ($\le 2048\text{ bytes}$) hoặc xuất `docs/reports/aerr_checkpoint_<wt>.json` ($\le 2048\text{ bytes}$) khi $C_h \ge 0.75$.
  - Hiển thị hộp cảnh báo nhắc User chạy **`/compact`** khi $C_h \ge 0.45$, `steps >= 120`, hoặc khi hoàn tất 1 Worktree.

- [ ] **Bước 2.3 — Mô-đun Quét AST Chống Test Giả Tạo (`Anti-Cheat`), Chống Chắp Vá (`Anti-Patchwork`), Chống Nuốt Lỗi (`Unslop`) & Ranh Giới 4 Lớp (`4-Layer Boundary & Zero-Secrets`)**:
  - Quét toàn bộ file `.rs` trong `crates/`:
    - Chặn test giả tạo: `assert!(true)`, `assert_eq!(1, 1)`, `#[ignore]` không gắn mã Issue.
    - Chặn nợ kỹ thuật & nuốt lỗi: `todo!()`, `unimplemented!()`, comment `// TODO`, `// FIXME`, `// HACK` không gắn Issue.
    - Chặn `GAP-08`: hardcode `TASK-`, `story-auto-`, `NHR-` trong code logic chiến thuật.
    - Chặn Layer-1 Destructive SQL/Redis (`DROP TABLE`, `DROP DATABASE`, `TRUNCATE`, `FLUSHALL`) và Layer-2 Zero-Secrets (`BEGIN PRIVATE KEY`, ` custom token` rò rỉ).

- [ ] **Bước 2.4 — Mô-đun Kiểm Định Observability (`Module D Probe`) & `Score-Trace 6/6` (`Mandatory Accountability Footer`)**:
  - Kiểm tra tính hợp lệ của `configs/telemetry/telegram_routing.json` và cân bằng dấu Markdown Telegram.
  - Nâng cấp kiểm tra `docs/traces/TRACE_<WT>.md` lên **6/6 mục bắt buộc**:
    1. `## [DECISIONS]`
    2. `## [DEFECTS_AND_BUGS_FIXED]`
    3. `## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]`
    4. `## [FRICTION_TAGS]`
    5. `## [LESSON_CANDIDATES]`
    6. `## [ACCOUNTABILITY_FOOTER]` (bắt buộc khai báo rõ `SKIPPED`, `UNCHECKED`, `RISKS`).

- [ ] **Bước 2.5 — Lệnh Điều Phối SSOT 1 Luồng Duy Nhất (`--pipeline <WT-X>`)**:
  - Hợp nhất toàn bộ 8 Trạm vào duy nhất lệnh `--pipeline <WT-X>`:
    - Tự động chuyển từ `UNINITIALIZED` $\to$ `PREPARED_LESSONS_INJECTED` (Trạm 1).
    - Tự động chạy Pass 1 (`DBTest` + `Anti-Cheat/4-Layer Boundary` + `Watchdog C_h` + `Score-Trace 6/6` + `Close-Prepare`) $\to$ Dừng tại `🛑 [AWAITING_OWNER_APPROVAL]`.
    - Sau khi `--owner-sign <WT-X>`, chạy lại `--pipeline <WT-X>` sẽ tự động chạy Pass 2 (`Git CI/CD Verify` + `Complete-Seal` + `Auto-/compact Prompt`).

---

### Pha 3: Tạo Wrapper Toàn Cục `harness-rust.cmd` & Đóng Gói Bản `NRH-1.0.0` Tại `D:\harness-flow`
- [ ] **Bước 3.1**: Tạo file `D:\harness-flow\harness-rust.cmd` định tuyến thẳng tới binary đang kích hoạt trong `D:\harness-flow\bin\releases\NRH-1.0.0\nautilus-rust-harness.exe`.
- [ ] **Bước 3.2**: Chạy lệnh `--build-release-binary` để biên dịch và tự động xuất bản `NRH-1.0.0` vào `D:\harness-flow\bin\releases\NRH-1.0.0\` đồng thời tự động đồng bộ sang `D:\nautilus-rust-v2` (cả `main` và 6 Worktrees).

---

### Pha 4: Kiểm Thử Toàn Diện Bằng Máy (`Machine Verification`)
- [ ] **Bước 4.1**: Chạy `cargo test --workspace` và `cargo clippy --workspace --all-targets -- -D warnings` tại `D:\nautilus-rust-v2` (`0` warnings, `100%` tests pass).
- [ ] **Bước 4.2**: Chạy trực tiếp bằng Binary từ Kho Trung Tâm `D:\harness-flow`:
  ```powershell
  D:\harness-flow\bin\releases\NRH-1.0.0\nautilus-rust-harness.exe --repo-root D:\nautilus-rust-v2 --wt-status
  D:\harness-flow\bin\releases\NRH-1.0.0\nautilus-rust-harness.exe --repo-root D:\nautilus-rust-v2 --watchdog-check WT-1
  ```
- [ ] **Bước 4.3**: Kiểm tra xác nhận `D:\nautilus-rust-v2` giữ nguyên đúng **5 Thư Mục Gốc** (`crates/`, `configs/`, `sql/`, `data/`, `docs/`) và **6 Thư Mục Con `docs/`** (`0` broken links).

---

### Pha 5: Commit & Đồng Bộ Git Trên Cả 2 Kho (`D:\harness-flow` & `D:\nautilus-rust-v2`)
- [ ] **Bước 5.1**: Commit toàn bộ Spec, Plan, Registry và Binary Release `NRH-1.0.0` vào nhánh `main` của `D:\harness-flow`.
- [ ] **Bước 5.2**: Commit toàn bộ code nâng cấp và Registry Pin (`1 KB`) vào nhánh `main` của `D:\nautilus-rust-v2` và fast-forward đồng bộ cả 6 Git Worktrees (`wt1..wt6`).
