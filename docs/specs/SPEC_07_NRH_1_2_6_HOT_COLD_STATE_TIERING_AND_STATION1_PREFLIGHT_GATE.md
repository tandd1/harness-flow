---
id: SPEC_07_NRH_1_2_6_HOT_COLD_STATE_TIERING_AND_STATION1_PREFLIGHT_GATE
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: NRH-1.2.6
status: READY_FOR_EXECUTION
superseded_by: null
target_files:
  - D:\harness-flow\crates\nautilus-rust-harness\src\main.rs
  - D:\harness-flow\docs\traces\HARNESS_INBOX_ESCALATIONS.md
  - D:\harness-flow\docs\traces\HARNESS_OS_LESSONS_LEDGER.md
created_at: 2026-11-10
commit_binding: null
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_07`): PHIÊN BẢN `NRH-1.2.6` — KIẾN TRÚC PHÂN TẦNG STATE NÓNG/LẠNH, DYNAMIC ONBOARDING & STATION 1 PRE-FLIGHT GATE

- **Tài liệu**: [`docs/specs/SPEC_07_NRH_1_2_6_HOT_COLD_STATE_TIERING_AND_STATION1_PREFLIGHT_GATE.md`](file:///D:/harness-flow/docs/specs/SPEC_07_NRH_1_2_6_HOT_COLD_STATE_TIERING_AND_STATION1_PREFLIGHT_GATE.md)
- **Kế hoạch triển khai**: [`docs/plans/PLAN_09_NRH_1_2_6_HOT_COLD_STATE_TIERING_AND_STATION1_PREFLIGHT_GATE.md`](file:///D:/harness-flow/docs/plans/PLAN_09_NRH_1_2_6_HOT_COLD_STATE_TIERING_AND_STATION1_PREFLIGHT_GATE.md)
- **Hộp thư tiếp nhận**: [`docs/traces/HARNESS_INBOX_ESCALATIONS.md`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md) (`ESC-008`)
- **Kho thực thi**: `D:\harness-flow`
- **Phiên bản nâng cấp**: `NRH-1.2.5` $\longrightarrow$ **`NRH-1.2.6`**
- **Trạng thái**: `READY_FOR_EXECUTION`

---

## 1. Bối Cảnh Kỹ Thuật & Vấn Đề Cần Giải Quyết

Trong quá trình vận hành từ `WT-1` đến `WT-7` tại `D:\nautilus-rust-v2`:
1. **Phình to Trạng thái (`Unbounded State Bloat`)**: File `worktree_harness_state.json` lưu trữ phẳng toàn bộ danh sách worktree trong quá khứ. Càng nhiều worktree, kích thước file càng lớn, gây lãng phí token ngữ cảnh và tăng nguy cơ xung đột đọc/ghi giữa các worktree song song.
2. **Nghẽn Task Mới Phát Sinh (`Static Hardcoding`)**: Mã nguồn Harness OS hiện chỉ hardcode `WT-1..WT-6` trong `default_worktree_cards()` và chặn cứng bằng `(expected WT-1..WT-6)`. Khi phát sinh `WT-7` (hoặc các gói bảo trì, hotfix), hệ thống không tự động onboard được.
3. **Thiếu Khóa Tiền Điều Kiện (`Pre-Flight Gate Missing`)**: Agent có thể nhảy thẳng vào viết code hoặc chạy `arch_doc_sync` mà không cần chạy Trạm 1 (`--prepare-wt`) và không kiểm tra sự tồn tại của `SPEC` / `PLAN`, dẫn đến tình trạng bỏ sót Trạm 4 (`--close-prepare`) và Trạm 5 (`--owner-sign`).

---

## 2. Đặc Tả Chi Tiết 3 Phân Hệ Nâng Cấp (`NRH-1.2.6`)

### 2.1. Phân Hệ 1: Kiến Trúc Phân Tầng Trạng Thái Nóng – Lạnh (`Hot-Cold State Tiering`)

Thay thế mảng JSON phẳng đơn lẻ bằng kiến trúc 2 tầng độc lập:

1. **Vùng Nóng (`worktree_active_state.json`)**:
   - Chỉ lưu các Worktree đang trong vòng đời thực thi:
     $$\text{Active States} \in \{\text{UNINITIALIZED}, \text{PREPARED\_LESSONS\_INJECTED}, \text{IN\_PROGRESS}, \text{READY\_FOR\_OWNER\_SIGN}, \text{OWNER\_SIGNED}\}$$
   - Số lượng phần tử luôn dao động trong khoảng $1 \le N \le 3$, đảm bảo kích thước file cố định **$O(1) \le 2\text{ KB}$**.
   - Agent đọc file này với chi phí token tối thiểu ($< 150\text{ tokens}$), không bao giờ bị lag/treo.

2. **Vùng Lạnh (`worktree_archive_ledger.jsonl`)**:
   - Khi một Worktree hoàn tất Trạm 6 (`--complete-seal`), bản ghi trạng thái (kèm `owner_signature_hash`, `merged_main_sha`, `git_tree_hash`, `defects_logged`) được tự động cắt khỏi Vùng Nóng và ghi nối (*Append-Only*) vào `docs/reports/worktree_archive_ledger.jsonl`.
   - Lưu trữ song song bản snapshot tĩnh [`docs/reports/settled_state_card_wt<N>.json`](file:///D:/nautilus-rust-v2/docs/reports/) để phục vụ kiểm toán độc lập.

3. **Bộ Tương Thích Ngược (`Backward Compatibility Layer`)**:
   - Tiếp tục duy trì file ảo `worktree_harness_state.json` bằng cách hợp nhất:
     $$\text{Legacy View} = \text{Active Cards} \cup \text{Archived Cards}$$
     giúp các script cũ và dashboard vẫn đọc được dữ liệu mà không làm gãy công cụ hiện có.

---

### 2.2. Phân Hệ 2: Tự Động Khai Báo & Nhận Diện Task Phát Sinh (`Dynamic Onboarding Hook`)

Loại bỏ hoàn toàn việc giới hạn cứng `WT-1..WT-6`:

1. **Hàm Nhận Diện Động (`detect_or_onboard_worktree`)**:
   ```rust
   pub fn detect_or_onboard_worktree(
       repo_root: &Path,
       wt_id: &str,
       active_states: &mut Vec<WorktreeHarnessCardState>,
   ) -> Result<WorktreeHarnessCardState>
   ```
2. **Quy Trình Tự Động Onboard Khi Chạy `--prepare-wt <ID>`**:
   - Bước 1: Tra cứu `<ID>` trong `active_states`. Nếu đã có, nạp trực tiếp.
   - Bước 2: Nếu chưa có trong `active_states`, tự động truy vấn Git:
     - Lấy nhánh hiện tại: `git branch --show-current`.
     - Lấy thư mục worktree tương ứng từ danh sách `git worktree list`.
     - Tự động phát hiện các crate liên quan dựa trên các file thay đổi hoặc mặc định toàn bộ workspace.
   - Bước 3: Tạo thẻ mới với `lifecycle_state: "PREPARED_LESSONS_INJECTED"`, ghi vào `worktree_active_state.json` và đồng bộ tức thì.
   - Hỗ trợ mọi quy ước định danh: `WT-7`, `WT-8`, `HOTFIX-01`, `MAINTENANCE-v40`.

---

### 2.3. Phân Hệ 3: Chốt Chặn Tiền Điều Kiện Trạm 1 (`Station 1 Pre-Flight Gate`)

Cưỡng chế quy tắc: **Không thể code hoặc test nếu chưa chuẩn bị hợp đồng Trạm 1.**

1. **Khóa Biên Dịch & Kiểm Thử (`Pre-Flight Compiler Lock`)**:
   - Trong [`crates/nautilus-rust-node/src/bin/arch_doc_sync.rs`](file:///D:/nautilus-rust-node/src/bin/arch_doc_sync.rs) và các lệnh kiểm định:
     - Kiểm tra trạng thái của worktree hiện hành.
     - Nếu thẻ worktree chưa ở trạng thái $\ge \text{PREPARED\_LESSONS\_INJECTED}$:
       $$\textbf{HALT NGAY LẬP TỨC — EXIT CODE 2}$$
       In thông báo lỗi:
       ```text
       🛑 [STATION_1_PREFLIGHT_LOCK_BREACH] Worktree chưa hoàn thành Station 1: Prepare!
       👉 BẮT BUỘC CHẠY: harness-rust.cmd --prepare-wt <WT_ID>
       ```

2. **Cổng Thẩm Định Hợp Đồng Bắt Buộc (`Dual-Artifact Invariant Gate`)**:
   - Khi chạy `harness-rust.cmd --prepare-wt <WT_ID>`:
     - Quét thư mục `docs/specs/` tìm `SPEC_<WT_ID>_*.md`.
     - Quét thư mục `docs/plans/` tìm `PLAN_<WT_ID>_*.md`.
     - Nếu thiếu: Tự động khởi tạo template khung mẫu và yêu cầu Agent/Owner phê duyệt trước khi mở khóa trạng thái sang `READY_FOR_CODING`.

3. **Cơ Chế Tự Động Kích Hoạt Trạm 4 (`Auto-Chaining Close-Prepare Trigger`)**:
   - Khi `arch_doc_sync --verify` phát hiện tất cả source code đã đạt `TIER_3_PRODUCTION_VERIFIED` và `cargo test` vượt qua 100%:
     - Tự động gọi ngầm hoặc hiển thị rõ ràng hướng dẫn chuyển tiếp Trạm 4:
       ```text
       ✅ TIER-3 VERIFIED & TEST SUITE PASS (100%)!
       🛑 [AWAITING_OWNER_APPROVAL] Run `--owner-sign <WT_ID>` to cryptographically sign and approve!
       ```
     - Ngăn ngừa triệt để việc Agent bỏ quên Trạm Ký và kết thúc sớm phiên làm việc.

---

## 3. Tiêu Chí Nghiệm Thu Bản Nâng Cấp `NRH-1.2.6`

1. **Acceptance Test 1 (Hot-Cold Partitioning)**:
   - `worktree_active_state.json` chỉ chứa các worktree active.
   - Các worktree cũ (`WT-1..WT-6`) được chuyển vào `worktree_archive_ledger.jsonl`.
   - File active state có kích thước $\le 2\text{ KB}$.
2. **Acceptance Test 2 (Dynamic Onboarding)**:
   - Chạy `harness-rust.cmd --prepare-wt WT-7` (hoặc `WT-8`) thành công 100% mà không bị lỗi `Unknown Worktree ID`.
3. **Acceptance Test 3 (Station 1 Lock Enforcement)**:
   - Nếu cố tình xóa thẻ hoặc chưa chạy `--prepare-wt`, lệnh `arch_doc_sync --verify` từ chối thực thi với mã lỗi `EXIT 2`.
4. **Acceptance Test 4 (Binary Packaging & Release)**:
   - Đóng gói thành công binary `NRH-1.2.6` vào Central Vault `D:\harness-flow\bin\releases\NRH-1.2.6\nautilus-rust-harness.exe`.
   - Cập nhật `.agents/harness_runtime_lock.json` trên các dự án con lên `NRH-1.2.6`.
