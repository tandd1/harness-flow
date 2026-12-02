# ĐẶC TẢ KỸ THUẬT TOÀN DIỆN (`SPEC_03`): ĐỐI CHIẾU 100% CHỨC NĂNG LEGACY, HỢP NHẤT SSOT 1 LUỒNG DUY NHẤT (`--pipeline`), PHÁT HIỆN ẢO GIÁC (`C_h` & `/compact`) & KHO BINARY RUST TRUNG TÂM TỰ ĐỘNG ĐỒNG BỘ (`NRH-1.0.0`)

- **Tài liệu**: [`docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md`](file:///D:/harness-flow/docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md)
- **Phiên bản**: `v6.0 — 100% Legacy Parity + Anti-Hallucination C_h & Auto-/compact + Single-Flow SSOT (--pipeline) + Central Rust Binary Vault & Zero-Touch Auto-Sync`
- **Kho quản trị gốc (`Harness OS`)**: [`D:\harness-flow\AGENTS.md`](file:///D:/harness-flow/AGENTS.md)
- **Kho thực thi đích đầu tiên (`Target Project 1`)**: [`D:\nautilus-rust-v2\AGENTS.md`](file:///D:/nautilus-rust-v2/AGENTS.md)
- **Kho tham chiếu gốc (`Frozen Legacy Reference`)**: `D:\nautilus-v2`
- **Liên kết SSOT trong `D:\harness-flow\docs\`**:
  - [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/harness-flow/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md)
  - [`docs/specs/SPEC_01_NAUTILUS_RUST_V2_AND_HARNESS_FLOW_SEPARATION.md`](file:///D:/harness-flow/docs/specs/SPEC_01_NAUTILUS_RUST_V2_AND_HARNESS_FLOW_SEPARATION.md)
  - [`docs/specs/SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md`](file:///D:/harness-flow/docs/specs/SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md)
  - [`docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md`](file:///D:/harness-flow/docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md)
  - [`docs/plans/PLAN_03_BUILD_RUST_HARNESS_BINARY_AND_AUTO_SYNC_EXECUTION.md`](file:///D:/harness-flow/docs/plans/PLAN_03_BUILD_RUST_HARNESS_BINARY_AND_AUTO_SYNC_EXECUTION.md)
  - [`docs/decisions/ADR_001_STANDALONE_HARNESS_OS_AND_6_FOLDER_DOCT_STANDARD.md`](file:///D:/harness-flow/docs/decisions/ADR_001_STANDALONE_HARNESS_OS_AND_6_FOLDER_DOCT_STANDARD.md)
  - [`docs/traces/ENGINEERING_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md)
  - [`docs/traces/HARNESS_OS_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/HARNESS_OS_LESSONS_LEDGER.md)

---

## 1. Bảng Đối Chiếu Toàn Diện 100% Chức Năng Từ `D:\nautilus-v2` Sang Hệ Điều Hành `D:\harness-flow` (`NRH-1.0.0`)

Qua rà soát toàn bộ `34` scripts trong `tools/harness/`, `3` engines trong `harness/engine/`, `12` guards trong `scripts/guards/`, và `6` rules trong `.agents/rules/` của `D:\nautilus-v2`, toàn bộ 11 nhóm chức năng bắt buộc phải được biên dịch hợp nhất vào **Binary Rust duy nhất (`nautilus-rust-harness.exe` / `arch_doc_sync.exe`)**:

| STT | Nhóm Chức Năng Quản Trị & Bảo Vệ | Công Cụ Gốc Ở `D:\nautilus-v2` (Python) | Cơ Chế Hợp Nhất Trong Binary Rust (`NRH-1.0.0`) |
| :-: | :--- | :--- | :--- |
| **1** | **Đồng Bộ Tự Động 2 Chiều Binary & Registry (`Zero-Touch Auto-Sync`)** | `runtime_sync_guard.py` + `verify_release_package.py` | Chạy tự động ở **Bước 0** của mọi lệnh (`ensure_runtime_binary_auto_synced()`): tự động đăng ký project mới vào `registered_projects`, tự động đẩy khi vừa build xong (`Auto-Push`), và tự động kéo khi project/worktree bị trôi lệch (`Auto-Pull`). |
| **2** | **Quản Lý Worktree & Khóa Phạm Vi Sửa (`allowed_paths`)** | `orchestrator_guard.py` + `verify_candidate_diff.py` | Trạm 1 (`--prepare-wt <WT-X>`): khóa `allowed_crate_prefix`, kiểm tra `git status --porcelain` chặn sửa file ngoài phạm vi. |
| **3** | **Đồng Bộ Tài Liệu Sống, `Mindmap-as-Code` & 745 Links** | `context_manifest_generator.py` + `living_spec_registry.py` | Tự động quét AST `.rs`, cập nhật sơ đồ `Mindmap-as-Code`, kiểm tra và tự động vá (`auto-heal`) toàn bộ liên kết Markdown. |
| **4** | **Kiểm Thử Database Cô Lập (`DBTest-First` & Layer-4 Canary)** | `ci_db_canary.py` + `verify_schema_parity.py` | Trạm 3 (`--dbtest-verify <WT-X>`): kiểm tra khớp 100% bảng/cột/hàm SQL với `sql/postgres_trading/*.sql` & `sql/timescale_ticks/*.sql`, chạy Rollback Canary (`state_before_hash == state_after_hash`) và xuất `dbtest_canary_receipt_<wt>.json`. |
| **5** | **Cổng Kiểm Định `Git CI/CD` 4 Jobs Trên Nhánh** | `cicd_attestation_guard.py` + `.github/workflows/rust_aerospace_ci.yml` | Trạm 6 (`--cicd-verify <WT-X>`): kiểm chứng 4 jobs CI (`rust-build-clippy-test`, `doct-and-pipeline-order-guard`, `dbtest-postgres-timescale-canary`, `governance-and-signature-attestation`) và xuất `ci_attestation_receipt_<wt>.json`. |
| **6** | **Vòng Lặp Học Tập (`Learning Loop`) & Phiếu Bàn Giao Agent Kế Tiếp** | `hsm8_memory_retriever.py` + `import_trace.py` + `resume_cards.py` | Tự động tiêm bài học từ [`ENGINEERING_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md) + [`HARNESS_OS_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/HARNESS_OS_LESSONS_LEDGER.md) ở Trạm 1 và tự động ghi nối bài học mới ở Trạm 8. |
| **7** | **Phát Hiện Sắp Ảo Giác / Mơ Hồ ($C_h$) & Tự Động Nhắc `/compact`** | `contamination_watchdog.py` + `transcript_watchdog.py` + `handoff_broker.py` + `aerr_runtime.py` | Quét trực tiếp `transcript.jsonl` của phiên Antigravity, tính chỉ số nhiễm bẩn nhận thức $C_h \in [0, 1]$, gấp gọn `settled_state_card_<wt>.json` ($\le 2\text{ KB}$), xuất `aerr_checkpoint_<wt>.json` ($\le 2\text{ KB}$) và tự động hiển thị hộp cảnh báo nhắc User chạy `/compact`. |
| **8** | **Chống Test Giả Tạo, Chống Chắp Vá, Chống Nuốt Lỗi & `GAP-08`** | `anti_cheat_audit_guard.py` + `anti_patchwork_diff_scanner.py` + `unslop_guard.py` | Quét AST/Source toàn bộ file `.rs` chặn: <br/>• Test giả tạo (`assert!(true)`, `assert_eq!(1, 1)`, `#[ignore]` không gắn Issue);<br/>• Nuốt lỗi & nợ kỹ thuật (`todo!()`, `unimplemented!()`, `// TODO`, `// FIXME`, `// HACK`, `.unwrap()` trần trong code chạy thật ngoài `#[cfg(test)]`);<br/>• Hardcode `TASK-*` / `story-*` / `NHR-*` (`GAP-08`). |
| **9** | **Ranh Giới An Toàn 4 Lớp (`4-Layer Boundary & Zero-Secrets`)** | `capability_boundary_verifier.py` + `credential-safety.md` | • **Layer 1**: Chặn câu lệnh phá hủy `DROP TABLE`, `DROP DATABASE`, `TRUNCATE`, `FLUSHALL`, `FLUSHDB`.<br/>• **Layer 2**: Quét Zero-Secrets chặn lộ `PRIVATE KEY`, password, Telegram Bot Token.<br/>• **Layer 3**: Chặn kết nối trực tiếp tới sàn thật (`fapi.binance.com`) trong bài test.<br/>• **Layer 4**: DBTest Rollback Canary. |
| **10** | **Chân Trang Trách Nhiệm Bắt Buộc (`Mandatory Accountability Footer` 6/6)** | `anti-patchwork-and-symmetry.md` (Mục 5) | Nâng `Score-Trace` lên **6/6 mục bắt buộc**, yêu cầu mọi `docs/traces/TRACE_<WT>.md` phải có `## [ACCOUNTABILITY_FOOTER]` liệt kê rõ `SKIPPED`, `UNCHECKED`, `RISKS`. |
| **11** | **Kiểm Định Observability, Telegram Markdown & Dashboard (`Module D Probe`)** | `observability_probe.py` | Kiểm tra cân bằng dấu Markdown Telegram (`` ` ``, ` ``` `, `[]`), kiểm tra bộ lọc che mật khẩu và kiểm tra cấu hình 3 kênh `configs/telemetry/telegram_routing.json`. |

---

## 2. Đặc Tả Bộ Phát Hiện Sắp Ảo Giác / Mơ Hồ (`ContaminationWatchdog` $C_h$) & Cơ Chế Nén Ngữ Cảnh `/compact` (`Context-Folding`)

### 2.1. Công Thức Toán Học Tính Chỉ Số Ảo Giác / Nhiễm Bẩn Ngữ Cảnh ($C_h \in [0.0, 1.0]$)

Kế thừa chính xác [`contamination_watchdog.py`](file:///D:/harness-flow/harness/engine/contamination_watchdog.py) (`INV-MASTER-9`) và [`transcript_watchdog.py`](file:///D:/harness-flow/scripts/guards/transcript_watchdog.py), hệ thống tự động tìm file log phiên làm việc mới nhất tại `~/.gemini/antigravity-cli/brain/*/.system_generated/logs/transcript.jsonl` và tính:

$$C_h = 0.35 \cdot S_{\text{loop}} + 0.30 \cdot S_{\text{err}} + 0.20 \cdot S_{\text{churn}} + 0.15 \cdot S_{\text{stag}}$$

Trong đó:
1. **$S_{\text{loop}} \in [0, 1]$ (Điểm lặp lệnh vô hướng)**:
   - Xét cửa sổ 6 lệnh công cụ (`tool_calls`) gần nhất:
   - Lặp $\ge 4$ lần cùng tên công cụ + cùng tham số $\to S_{\text{loop}} = 1.0$.
   - Lặp $3$ lần $\to S_{\text{loop}} = 0.75$.
   - Lặp $2$ lần $\to S_{\text{loop}} = 0.40$; không lặp $\to 0.0$.
2. **$S_{\text{err}} \in [0, 1]$ (Điểm chuỗi lỗi liên tiếp & lệnh trượt ngầm)**:
   - Đếm số bước lỗi liên tiếp (bao gồm cả `silent_command_failures` — lệnh trả về `Command exited with code [1-9]` bên trong bước `status == "DONE"`):
   - $\ge 3$ lỗi liên tiếp $\to S_{\text{err}} = 1.0$; $2$ lỗi liên tiếp $\to 0.65$; $1$ lỗi $\to 0.30$; $0$ lỗi $\to 0.0$.
3. **$S_{\text{churn}} \in [0, 1]$ (Điểm sửa đi sửa lại 1 file — File Thrashing)**:
   - Đếm số lần gọi `edit_file` / `write_file` trên cùng 1 đường dẫn file:
   - $\ge 5$ lần $\to S_{\text{churn}} = 1.0$; $3\text{--}4$ lần $\to 0.60$; $2$ lần $\to 0.25$; $\le 1$ lần $\to 0.0$.
4. **$S_{\text{stag}} \in [0, 1]$ (Điểm dậm chân tại chỗ / Mơ hồ không ra tiến độ)**:
   - $S_{\text{stag}} = \min\left(1.0, \frac{\text{consecutive\_stagnant\_turns}}{15}\right)$.

### 2.2. Ba Ngưỡng Cảnh Báo Nhận Thức & Tự Động Gấp Ngữ Cảnh (`Context-Folding <= 2KB`)

```mermaid
flowchart TD
    SCAN["🔍 Quét transcript.jsonl + defect_and_bug_registry.json"] --> CALC["Tính C_h = 0.35*S_loop + 0.30*S_err + 0.20*S_churn + 0.15*S_stag<br/>+ Đếm Session Steps & Small-Slice Reads (< 120 dòng)"]
    CALC --> VERDICT{"Phân loại Sức khỏe Nhận thức<br/>(Cognitive Health Verdict)"}

    VERDICT -- "🟢 GREEN: CLEAN_FOCUS<br/>(C_h < 0.45 VÀ Steps < 120)" --> V_GREEN["Tiếp tục thực thi bình thường<br/>Xuất docs/reports/watchdog_cognitive_report_<wt>.json"]
    VERDICT -- "🟡 YELLOW: COMPACT_RECOMMENDED<br/>(0.45 <= C_h < 0.75 HOẶC Steps >= 120<br/>HOẶC Vừa hoàn tất 1 Worktree)" --> V_YELLOW["💡 CẢNH BÁO SẮP MƠ HỒ / ĐẦY CONTEXT:<br/>1. Tự động nén docs/reports/settled_state_card_<wt>.json (<= 2KB)<br/>2. Cập nhật NEXT_AGENT_HANDOVER_BRIEF.md<br/>3. In Banner nhắc User gõ `/compact` ngay!"]
    VERDICT -- "🔴 RED: CIRCUIT_BREAKER_TRIPPED<br/>(C_h >= 0.75 HOẶC Lỗi lặp >= 3<br/>HOẶC AMBIGUOUS_SPEC_CONFLICT)" --> V_RED["🛑 DỪNG KHẨN CẤP (FAIL-CLOSED):<br/>1. Xuất docs/reports/aerr_checkpoint_<wt>.json (<= 2KB)<br/>2. Chặn --close-prepare / --complete-seal<br/>3. Bắt buộc chạy `/compact` để khôi phục Agent sạch!"]
```

- **Cấu trúc thẻ `settled_state_card_<wt>.json` ($\le 2048\text{ bytes}$ — dùng khi `/compact` ở mức Vàng hoặc chuyển Worktree)**:
  - Lưu: `wt_id`, `lifecycle_state`, `verified_tier3_files`, `dbtest_verified`, `cicd_verified`, `c_h_score`, `active_lessons_digest`, `next_exact_command`.
- **Cấu trúc thẻ `aerr_checkpoint_<wt>.json` ($\le 2048\text{ bytes}$ — dùng khi ngắt mạch Đỏ $C_h \ge 0.75$)**:
  - Lưu đúng 12 trường chuẩn AERR (`schema_version`, `task_id`, `run_id`, `stage_id`, `subagent_id`, `candidate_commit_sha`, `candidate_tree_hash`, `contract_hash`, `completed_units`, `in_flight_unit`, `retry_counts`, `created_at`).
- Khi bắt đầu lại sau `/compact`, lệnh `--prepare-wt <WT-X>` (hoặc `--pipeline <WT-X>`) tự động đọc `settled_state_card_<wt>.json` / `aerr_checkpoint_<wt>.json` để nạp lại 100% trạng thái bền vững mà không cần đọc lại lịch sử chat cũ!

---

## 3. Bản Chất Khác Biệt Giữa Build Binary Rust vs Python & 7 Tiêu Chuẩn Của Các Công Ty Lớn

### 3.1. So Sánh Kỹ Thuật: Python (`PyInstaller`) vs Rust (`LLVM AOT Native Machine Code`)

| Tiêu Chí | Python (`PyInstaller --onefile` cũ) | Rust (`cargo build --release --locked` mới) |
| :--- | :--- | :--- |
| **Bản chất file `.exe`** | File nén tự giải nén chứa `python312.dll` + hàng trăm file `.pyc`. | **100% Mã máy CPU gốc (`x86_64/AVX2`)** liên kết tĩnh (`+crt-static`). |
| **Tốc độ khởi động mỗi lần gọi** | `800ms – 2.500ms` (phải giải nén ra `%TEMP%\_MEIxxxxxx`). | **`< 5ms – 15ms`** (nạp thẳng vào RAM qua `mmap`, không giải nén tạm). |
| **Kích thước file `.exe`** | `35 MB – 80 MB`. | **`1.5 MB – 4 MB`** (`strip = "symbols"`, `lto = "fat"`). |
| **Độ an toàn lúc Build** | Không phát hiện được lỗi kiểu dữ liệu hay thiếu hàm cho tới khi chạy thật. | Kiểm tra kiểu tĩnh 100%, Borrow Checker, `clippy -D warnings` và `overflow-checks = true` ngay lúc biên dịch. |

### 3.2. 7 Tiêu Chuẩn Build Binary Rust Cấp Tập Đoàn (Cloudflare, AWS Firecracker, Jump Trading, Astral, Google SLSA L3)

1. **`Workspace Single-Target Cache`**: Khóa cứng `target-dir = "D:/nautilus-rust-v2/target"` trong `.cargo/config.toml` để `main` và toàn bộ 6 Git Worktrees dùng chung 1 bộ nhớ đệm biên dịch duy nhất.
2. **`Deterministic Lockfile Build (--locked)`**: Luôn biên dịch với `cargo build --release --locked` để đảm bảo 100% thư viện khớp tuyệt đối với `Cargo.lock`.
3. **`Fat LTO + Single Codegen Unit + Static CRT + Overflow Checks`**:
   - `[profile.release]` bật `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`, và **`overflow-checks = true`** (chống tràn số âm thầm theo chuẩn Ariane-5 / DO-178C).
   - `.cargo/config.toml` bật `rustflags = ["-C", "target-feature=+crt-static"]`.
4. **`Multi-Profile Separation`**: Phát triển dùng `[profile.dev]` (`incremental = true`), xuất xưởng dùng `[profile.release]`.
5. **`Central Binary Vault (1 Kho Lưu Trữ Binary Trung Tâm Duy Nhất Tại D:\harness-flow)`**:
   - Tuyệt đối không copy file `.exe` rải rác sang các project con.
   - Mọi bản build Binary của Harness (`NRH-1.0.0`, `NRH-1.1.0`...) chỉ lưu tại **`D:\harness-flow\bin\releases\<VERSION>\nautilus-rust-harness.exe`**.
6. **`Cryptographic Source-to-Binary Provenance (SLSA Level 3)`**:
   - Ghi nhận đồng thời `source_code_fnv1a64`, `binary_fnv1a64`, `git_commit_sha`, `binary_size_bytes` vào `runtime_manifest.json`.
7. **`Zero-Touch Two-Way Auto-Sync`**:
   - Tự động đẩy (`Auto-Push`) sang toàn bộ `registered_projects` và mọi Worktree ngay khi build xong, đồng thời tự động kiểm tra/kéo (`Auto-Pull`) ở đầu mỗi lệnh chạy.

---

## 4. Quy Hoạch Tuyệt Đối Vị Trí Từng Thư Mục & Cơ Chế Đồng Bộ Tự Động 100%

```mermaid
flowchart TB
    subgraph VAULT["🏛️ KHO BINARY TRUNG TÂM DUY NHẤT (D:\\harness-flow\\)"]
        direction TB
        G_REG["D:\\harness-flow\\harness\\config\\rust_runtime_registry.json<br/>• latest_active_runtime: 'NRH-1.0.0'<br/>• registered_projects: ['D:/nautilus-rust-v2', ...]"]
        G_BIN["D:\\harness-flow\\bin\\releases\\NRH-1.0.0\\<br/>├── nautilus-rust-harness.exe (Binary thực thi duy nhất)<br/>├── runtime_manifest.json (Source Hash + Binary Hash)<br/>└── runtime_manifest.fnv1a64"]
        G_CMD["D:\\harness-flow\\harness-rust.cmd<br/>(Điểm vào CLI toàn cục cho mọi Project)"]
    end

    subgraph TARGET_CACHE["⚙️ VÙNG BIÊN DỊCH CARGO DÙNG CHUNG (D:\\nautilus-rust-v2\\target\\release\\)"]
        T_EXE["arch_doc_sync.exe & nautilus-rust-node.exe & shared_sim2real_onboarding_worker.exe"]
    end

    subgraph PROJ_CON["📦 CÁC PROJECT CON & WORKTREES (D:\\nautilus-rust-v2 + .worktrees/wt1..wt6)"]
        P_PIN["configs/runtime/runtime_registry.json (1 KB)<br/>(Tự động đồng bộ 100% — Không chứa file .exe)"]
        P_REP["docs/reports/rust_binary_release_manifest.json<br/>+ watchdog_cognitive_report_<wt>.json<br/>+ settled_state_card_<wt>.json (<= 2KB)"]
    end

    T_EXE -- "1. --build-release-binary<br/>Đóng gói & Niêm phong mã băm" --> G_BIN
    G_BIN -- "2. AUTO-PUSH TỨC THÌ<br/>Cập nhật tự động mọi Project & 6 Worktrees" --> P_PIN
    G_BIN -- "3. AUTO-PULL Ở ĐẦU MỌI LỆNH<br/>(ensure_runtime_binary_auto_synced < 5ms)" --> P_REP
```

| STT | Thành Phần | Đường Dẫn Tuyệt Đối Cố Định | Quy Tắc & Cơ Chế Tự Động |
| :-: | :--- | :--- | :--- |
| **1** | **Kho Lưu Trữ Binary Trung Tâm (`Central Binary Vault`)** | `D:\harness-flow\bin\releases\NRH-1.0.0\nautilus-rust-harness.exe` | Nơi duy nhất lưu file `.exe` đã đóng gói của Harness OS. Đi kèm `runtime_manifest.json` và `runtime_manifest.fnv1a64`. |
| **2** | **Sổ Đăng Ký Toàn Cục Đa Dự Án (`Global Registry`)** | `D:\harness-flow\harness\config\rust_runtime_registry.json` | Lưu `latest_active_runtime`, mã băm chuẩn và danh sách `registered_projects` (`["D:/nautilus-rust-v2"]`). Tự động thêm project mới khi chạy lần đầu. |
| **3** | **Wrapper CLI Toàn Cục Tại `harness-flow`** | `D:\harness-flow\harness-rust.cmd` | Cho phép gọi `D:\harness-flow\harness-rust.cmd --repo-root <PATH> --pipeline <WT-X>` từ bất kỳ đâu. |
| **4** | **Vùng Build Cargo Dùng Chung Của `nautilus-rust-v2`** | `D:\nautilus-rust-v2\target\release\` | Được khóa cứng bởi `target-dir = "D:/nautilus-rust-v2/target"` trong `D:\nautilus-rust-v2\.cargo\config.toml`. |
| **5** | **File Khóa Phiên Bản Nhẹ `1 KB` Ở Từng Project & Worktree** | `<PROJECT_ROOT>\configs\runtime\runtime_registry.json` | Tự động cập nhật 100% ở cả `main` và `.worktrees/wt1..wt6` ngay khi build hoặc ở đầu mỗi lệnh chạy. |
| **6** | **Thư Mục Báo Cáo Kiểm Định & Checkpoint `/compact`** | `<PROJECT_ROOT>\docs\reports\` | Chứa `rust_binary_release_manifest.json`, `watchdog_cognitive_report_<wt>.json`, `settled_state_card_<wt>.json` ($\le 2\text{ KB}$), `aerr_checkpoint_<wt>.json` ($\le 2\text{ KB}$). |

---

## 5. Đặc Tả Lệnh SSOT 1 Luồng Duy Nhất (`--pipeline <WT-X>`)

Thay vì phải gọi rời rạc từng lệnh, lệnh **`--pipeline <WT-X>`** tự động điều phối toàn bộ vòng đời theo mô hình **2-Pass Deterministic State Machine**:

1. **Bước 0 (Luôn chạy tự động đầu tiên — `Zero-Touch Auto-Sync & Doct Audit`)**:
   - Chạy `ensure_runtime_binary_auto_synced()` kiểm tra và đồng bộ tức thì `runtime_registry.json` + `rust_binary_release_manifest.json` giữa `D:\harness-flow` và Project/Worktree hiện tại.
   - Quét AST `.rs`, đồng bộ `Mindmap-as-Code`, kiểm tra 745 liên kết Markdown, và chạy bộ quét **Anti-Cheat + Anti-Patchwork + Unslop + 4-Layer Boundary + Zero-Secrets**.
2. **Nếu `<WT-X>` đang ở trạng thái `UNINITIALIZED` $\longrightarrow$ Tự động chạy `Trạm 1 (--prepare-wt)`**:
   - Khôi phục trạng thái từ `settled_state_card` / `aerr_checkpoint` (nếu vừa chạy `/compact`).
   - In Bài học (`ENGINEERING_LESSONS_LEDGER.md`) + Phiếu bàn giao (`NEXT_AGENT_HANDOVER_BRIEF.md`) + Cờ `requires_db_test` và chuyển sang `PREPARED_LESSONS_INJECTED`.
3. **Nếu `<WT-X>` đang ở trạng thái `PREPARED_LESSONS_INJECTED` $\longrightarrow$ Tự động chạy `Pass 1 (Pre-Sign Full Audit)`**:
   - Tự động chạy `--dbtest-verify <WT-X>` (nếu `requires_db_test == true`).
   - Tự động chạy `--watchdog-check <WT-X>` (quét `transcript.jsonl`, tính $C_h$, gấp gọn `settled_state_card_<wt>.json` $\le 2\text{ KB}$).
   - Tự động chạy Kiểm toán 8 tầng (gồm cả kiểm tra `Score-Trace 6/6` có `## [ACCOUNTABILITY_FOOTER]`).
   - In **Bảng Giám Sát Toàn Diện Cho User Xem** (Lỗi + DBTest + Anti-Cheat/4-Layer Boundary + Chỉ số Ảo giác $C_h$ + Hiệu suất Token) và dừng tại **`🛑 [AWAITING_OWNER_APPROVAL]`** (kèm lời nhắc chạy `/compact` nếu $C_h \ge 0.45$).
4. **Nếu `<WT-X>` đang ở trạng thái `OWNER_SIGNED` $\longrightarrow$ Tự động chạy `Pass 2 (Post-Sign Fast-Resume)`**:
   - Tự động chạy `--cicd-verify <WT-X>` (kiểm định 4 jobs Git CI/CD).
   - Tự động chạy `--complete-seal <WT-X>` (cập nhật bài học & phiếu bàn giao, niêm phong `CLOSED_WITH_EVIDENCE`, gấp gọn `settled_state_card_<wt>.json` và nhắc chạy `/compact` trước khi sang Worktree tiếp theo).
