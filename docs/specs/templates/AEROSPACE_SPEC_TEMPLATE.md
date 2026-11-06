# SPEC: [Module/Feature Title] (`WP-1` to `WP-N`)

- **Document ID**: `YYYY-MM-DD-SPEC-ISSUE-[ID]-[SHORT-SLUG]`
- **Status**: `DRAFT` (Chờ Soi Chiếu / Clarification) | `APPROVED_FOR_EXECUTION` (Đã soi chiếu & đóng băng để code)
- **Issue / Branch**: `ISSUE-[ID]` / `harness/story-auto-YYYYMMDD-issue-[ID]-[slug]`
- **Canonical Task ID**: `story-auto-YYYYMMDD-issue-[ID]-[slug]`
- **Target Worktree**: `.worktrees/task-[TASK_ID]`
- **Parent Specs**: [References to parent or prerequisite specs]
- **Risk Classification (OpenJev SemIf)**: `R0` (Read-only) | `R1` (Scoped <= 2 files) | `R2` (Swarm Worktree >= 3 files) | `R3` (2PC Critical)
- **Capability Tier**: `C1` (Throughput) | `C2` (Delivery) | `C3` (Judgment / Arbiter)
- **Target Runtime**: `NHR-1.3.35` (`ACTIVE`)

---

## 0. Nguyên Tắc Bất Biến & Ranh Giới An Toàn (Core Invariants)
1. **SSOT Duy Nhất (Single Source of Truth)**: Không sinh luồng song song, không tạo thư mục rác (như `.specify/`), mọi artifact nằm trọn trong 7 thư mục SSOT.
2. **Thang Quyết Định Tối Giản (Ponytail Invariant)**: Áp dụng 5 nấc quyết định: YAGNI $\to$ Tái sử dụng in-codebase $\to$ Stdlib $\to$ Zero new deps $\to$ Shortest Working Diff tại Canonical Owner.
3. **Kỷ Luật Trong Worktree (`pstack` Engine)**: Khi thực thi, tuân thủ Chesterton's Fence (`/why`), Boundary Discipline (parse at edge), `/unslop` (sạch AST), và `/interrogate` (test biên).
4. **Đối Xứng Đa Chiều (Bidirectional Symmetry)**: Thiết kế và kiểm thử công bằng giữa `LONG` $\leftrightarrow$ `SHORT`, `BULL` $\leftrightarrow$ `BEAR`.
5. **Thỏa Thuận Ghép Nối Song Phương (Bilateral Contract Symmetry)**: Đồng bộ cả Producer và Consumer trong cùng một task, cấm thay đổi đơn phương.
6. **Bất Biến Đơn Vị & Giới Hạn (Unit & Range Invariants)**: Khai báo tường minh đơn vị vật lý và dải `[min, max]`, cấm ép kiểu mất an toàn.

---

## 1. Yêu Cầu Nghiệp Vụ & Bối Cảnh (Spec Kit — WHAT & WHY)
- **Vấn đề Cốt lõi & Bối cảnh**: [Mô tả ngắn gọn nguyên nhân gốc rễ và lý do cần thực hiện]
- **Kịch bản Người dùng (User Scenarios / Behavioral Flow)**:
  - *Kịch bản 1 (Happy Path)*: Khi [Điều kiện A] $\to$ Hệ thống phải [Xử lý B] $\to$ Kỳ vọng [Kết quả C].
  - *Kịch bản 2 (Failure / Timeout Path)*: Khi [Mạng chậm/Disconnect] $\to$ Hệ thống phải [Safe Hold, không đặt lệnh mù].
- **Điều Kiện Biên & Ngoại Lệ (Edge Cases)**:
  - Hành vi khi nhận `NaN`, `Null`, số âm hoặc giá trị ngoài dải biên `[min, max]`.

---

## 2. Kết Quả Phản Biện & Điểm Mờ (Clarify Gate & Reflection Loop)
*(Điền trong giai đoạn soi chiếu bản nháp giữa Owner và Agent)*
- **Giả định ban đầu của Agent**:
  1. [Giả định 1]: ...
  2. [Giả định 2]: ...
- **Quyết định đã chốt từ Owner**:
  1. *[Điểm mờ 1]*: Đã chốt phương án [Phương án chọn] thay vì [Phương án loại].
  2. *[Điểm mờ 2]*: Ngưỡng chấp nhận rủi ro / timeout chốt ở mức [Giá trị].

---

## 3. Cắt Giảm YAGNI & Thang Tối Giản (Ponytail Invariant Pruning)
- **Intentional YAGNI Cuts (Chủ động KHÔNG LÀM để triệt tiêu Scope Creep)**:
  - *Cắt giảm 1*: [Ví dụ: Không tạo bảng config mới, tái sử dụng settings hiện có]
  - *Cắt giảm 2*: [Ví dụ: Không tạo wrapper adapter thừa, sửa in-place tại Canonical Owner]
- **Canonical Owner**:
  - File sở hữu logic duy nhất được chỉnh sửa: `[Đường dẫn file chính]`

---

## 4. Kết Quả Kiểm Toán Thực Nghiệm (Empirical Audit Findings)
| Thực thể / Phân hệ | Hiện tượng & Bằng chứng DB / Log | Nguyên nhân Gốc rễ trong Code | Work Package Giải quyết |
| :--- | :--- | :--- | :--- |
| `[Entity A]` | [Số liệu DB, query chứng minh, log cảnh báo] | [Đường dẫn file:dòng code, nguyên nhân cốt lõi] | `WP-1` |
| `[Entity B]` | [Hiện tượng, số lượng tín hiệu bị nghẽn] | [Lệch schema, sai tham số, logic bất đối xứng] | `WP-2` |

---

## 5. Ma Trận Hợp Đồng Giao Diện 5 Tầng (NASA SP-2016-6105 5-Layer ICD)
| Tầng ICD | Ranh giới Giao diện | Bằng chứng Hiện trạng | Hợp đồng Chuẩn hóa Bắt buộc |
| :--- | :--- | :--- | :--- |
| **Layer 1: Code / AST Call-Graph** | `Producer` $\to$ `Consumer` | Chữ ký hàm hiện tại, kiểu trả về | Giữ nguyên hoặc mở rộng tương thích ngược; type annotations đầy đủ. |
| **Layer 2: Container, Volume & Env** | `container-A` $\leftrightarrow$ `container-B` | Host mounts, biến `.env`, RAM cache | Volume mount đồng bộ, cơ chế hot-reload `mtime` khi file cấu hình thay đổi. |
| **Layer 3: Database Schema & Types** | `DB: table_name.column_name` | Tên cột vật lý thực tế từ `information_schema` | Cột SQL chính xác, kiểu dữ liệu (BIGINT, TIMESTAMPTZ, NUMERIC, JSONB), index. |
| **Layer 4: Data Format & JSON Envelope** | `JSON / Redis / Queue payload` | Cấu trúc payload xuất từ Producer | Schema JSON/Dict chuẩn hóa theo RFC 8785 (JCS), normalized keys. |
| **Layer 5: Fault Containment & Zero Silent Fallback** | `Error handling boundaries` | Xử lý khi lỗi ranh giới xảy ra | Cấm `try...except` nuốt lỗi hoặc gán `0.0`/`True` giả. Bắt buộc ghi log và Safe Hold. |

---

## 6. Kiểm Chứng Khớp Nối Dữ Liệu & Điều Khiển (DO-178C §6.4.4.2 Data & Control Coupling)

### 6.1. Hợp Đồng Đơn Vị Vật Lý & Giới Hạn Biên (Data Coupling Invariants)
| Tên Trường (Field) | Đơn Vị Vật Lý (Physical Unit) | Dải Hợp Lệ [Min, Max] | Quy Tắc Xử Lý Khi Vi Phạm (Out-of-Bounds / NaN / Null) |
| :--- | :--- | :--- | :--- |
| `price` | USD | `[0.0001, 1,000,000.0]` | Reject tín hiệu, cảnh báo `DATA_COUPLING_CORRUPT_PRICE`. |
| `quantity` | Base Asset Qty | `[0.00001, 10,000.0]` | Từ chối đặt lệnh, Safe Hold. |
| `slippage_bps` | Basis Points (1 bps = 0.01%) | `[0.0, 500.0]` | Kẹp trần `500.0` bps và ghi log cảnh báo biến động. |
| `latency_ns` | Nanoseconds | `[0, 60,000,000,000]` | Đánh dấu stale feed nếu vượt quá threshold. |

### 6.2. Ràng Buộc Điều Khiển & Vòng Đời (Control Coupling Invariants)
- **Cờ Môi Trường (Control Flags)**: Các biến `.env` kích hoạt/vô hiệu hóa logic, giá trị mặc định fail-closed.
- **Chu Kỳ Đồng Bộ (Cadence / Intervals)**: Tần suất chạy daemon, chu kỳ quét worker, timeout tối đa.
- **Tính Bất Biến Về Tuần Tự (State Transition Sequencing)**: Thứ tự chuyển trạng thái bắt buộc, cơ chế khóa Idempotency Key chống race condition.

---

## 7. Phân Rã Danh Mục Tasks & Work Packages (Spec Kit Tasks with [P] & pstack Protocol)
*Toàn bộ danh sách paths dưới đây sẽ được chiếu tự động vào `task_contract.json.allowed_paths` khi chạy `harness.cmd prepare`.*

### `WP-1`: [Tên Gói Công Việc 1]
- **Mục tiêu**:
- **Tập tin được phép sửa (`allowed_paths`)**:
- **Tasks Checklist**:
  - [ ] **T001**: [P] [Mô tả task nguyên tử 1] | Path: `src/...`
    - *pstack gate*: `python tools/harness/unslop_guard.py --diff-only`
  - [ ] **T002**: [P] [Mô tả task test tương ứng] | Path: `tests/...` (Depends on: none)
    - *pstack gate*: `pytest tests/...`
- **Lệnh kiểm thử xác thực (`verification_command_ids`)**:

### `WP-2`: [Tên Gói Công Việc 2]
- **Mục tiêu**:
- **Tập tin được phép sửa (`allowed_paths`)**:
- **Tasks Checklist**:
  - [ ] **T003**: [Mô tả task ghép nối] | Path: `src/...` (Depends on: T001, T002)
    - *pstack gate*: `python tools/harness/interrogate_adversary.py --target ...`

---

## 8. Tiêu Chí Nghiệm Thu (Acceptance Criteria & Machine Verification Gates)
1. **ICD Preflight Gate**: Đạt 100% kiểm tra chéo ICD 5 tầng trước khi release candidate commit (`python scripts/guards/aerospace_icd_guard.py --spec <THIS_FILE>`).
2. **DO-178C Integration Contract Tests**: Đạt bộ test ghép nối với payload thật (`pytest tests/...`).
3. **Shift-Left Preflight Self-Check**: Đạt `8/8` PASS (`python scripts/guards/preflight_self_check.py --task <TASK_ID>`).
4. **Architecture Guard**: Chạy `python scripts/architecture_guard.py --verify` đạt `12/12` PASS.

---

## 9. Spec Audit Card (Dành Cho Owner Soi Chiếu Trước Khi Chuyển Sang APPROVED)
*(Owner và Agent rà soát trước khi đóng băng Spec)*
- [ ] **Mục tiêu đúng gốc rễ**: Giải quyết nguyên nhân cốt lõi, không vá víu triệu chứng.
- [ ] **Bán kính nổ an toàn**: `allowed_paths` tối giản, không chạm vào files ngoài phạm vi.
- [ ] **Bất biến đối xứng**: Long $\leftrightarrow$ Short, Bull $\leftrightarrow$ Bear đã được kiểm chứng đối xứng.
- [ ] **Thang Ponytail**: Đã cắt giảm triệt để YAGNI, không đẻ thêm wrapper/file thừa.
- [ ] **Thực chứng mã nguồn**: Đã kiểm tra qua `codegraph_explore` và database thật, không có hallucination.
- [ ] **Quyết định phê duyệt**: Đổi trạng thái lên **`APPROVED_FOR_EXECUTION`**.
