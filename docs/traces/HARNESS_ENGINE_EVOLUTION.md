---
id: HARNESS_ENGINE_EVOLUTION
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
status: ACTIVE
created_at: 2026-11-08
---

# SỔ CÁI TIẾN HÓA BỘ MÁY HARNESS TẬP TRUNG (`D:\harness-flow`)

Tài liệu này thuộc quyền quản lý độc quyền của **`D:\harness-flow` (`Central Harness OS`)**, tách biệt 100% khỏi trạng thái các Milestone nghiệp vụ (`WT-1..WT-6`) của từng Project con (`D:\nautilus-rust-v2`).

| Phiên Bản Runtime (`NRH-*`) | Nguồn Build Duy Nhất (`Origin Lock`) | Cải Tiến Cốt Lõi Trong Bộ Máy Harness | Trạng Thái Vault |
| :---: | :--- | :--- | :---: |
| **`NRH-1.0.0` $\to$ `NRH-1.2.0`** | `D:\harness-flow` | Khởi tạo 8-Stage Worktree Pipeline, `DBTest` Canary Gate, `Git CI/CD` Attestation, và `Contamination Watchdog` (`C_h`). | `ARCHIVED` |
| **`NRH-1.2.1`** | `D:\harness-flow` | Sửa lỗi ghi đè `cicd_verified` ở Pass 2; thêm `sync_lessons_and_handover_from_trace` và chỉ thị bắt buộc in Báo cáo 4 Mục ra chat (`L-017`). | `SUPERSEDED` |
| **`NRH-1.2.2`** | [`D:\harness-flow\crates\nautilus-rust-harness\src\main.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs) | **Tách bạch tuyệt đối Central Harness OS vs Target Project**:<br>1. Chuyển toàn bộ mã nguồn bộ máy về `D:\harness-flow\crates\nautilus-rust-harness\`, khóa cứng `--build-release-binary` chỉ chạy tại `D:\harness-flow`.<br>2. Biến `arch_doc_sync.rs` trong project con thành **Thin Delegator Proxy** (`~140 dòng`).<br>3. Cấm tạo `configs/runtime/` trong project con (chuyển về `.agents/harness_runtime_lock.json`).<br>4. Tự động đồng bộ nội bộ (`Intra-Project Fan-Out`) `NEXT_AGENT_HANDOVER_BRIEF.md`, `ENGINEERING_LESSONS_LEDGER.md`, và `worktree_harness_state.json` giữa gốc project và các `.worktrees\wt*` của chính project đó, không ghi tràn sang `D:\harness-flow`. | `SUPERSEDED` |
| **`NRH-1.2.3`** | [`D:\harness-flow\crates\nautilus-rust-harness\src\main.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs) | **Khép kín Bàn Giao Liên Tầng & 2 Vòng Learning Loop Chấm Điểm Tự Động (`0..100`)**:<br>1. Thiết lập hộp thư nhận bàn giao nâng cấp Harness [`HARNESS_INBOX_ESCALATIONS.md`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md) (`--escalate-harness` & `## [HARNESS_ESCALATION]`) và tự động đóng phiếu (`RESOLVED_BY_<NRH-VER>`) khi chạy `--build-release-binary`.<br>2. Tự động sinh [`POST_RELEASE_MAINTENANCE_BACKLOG.md`](file:///D:/nautilus-rust-v2/docs/plans/POST_RELEASE_MAINTENANCE_BACKLOG.md) khi đóng Milestone cuối cùng (`WT-6`).<br>3. Chấm điểm độc lập trên thang `100 điểm` cho cả `HARNESS_OS_LESSONS_LEDGER.md` (`harness_learning_scorecard.json`) và `ENGINEERING_LESSONS_LEDGER.md` (`learning_loop_scorecard.json`). | `ACTIVE_SSOT` |
