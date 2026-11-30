---
id: SPEC_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES
module: enterprise_agent_harness
pillar: P1_THROUGH_P6_FULL_ENTERPRISE_STACK
milestone: NRH-1.4.0
status: PROPOSED_FOR_OWNER_APPROVAL
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/Cargo.toml
  - Cargo.toml
  - harness/config/rust_runtime_registry.json
  - AGENTS.md
  - docs/specs/SPEC_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES.md
  - docs/plans/PLAN_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES.md
created_at: 2026-11-29
updated_at: 2026-11-29
commit_binding: pending
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_20` / `NRH-1.4.0`): BỘ MÁY KIỂM TOÁN PHỔ QUÁT THUẦN RUST (`0` PYTHON), VERDICT 4 TRẠNG THÁI, CÔNG KHAI LỖI & FAIL-CLOSED TUYỆT ĐỐI

- **Mã định danh**: `SPEC_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES`
- **Kế hoạch Thực thi Đối ngẫu 1:1**: [`PLAN_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES.md`](../plans/PLAN_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES.md)
- **Kho thực thi chính**: `D:\harness-flow` (`crates/nautilus-rust-harness`), đóng vai trò **Universal Pure-Rust Verification Engine (`0` Python)** không chứa luật hardcode của riêng bất kỳ repo con nào
- **Phiên bản Binary hiện tại $\to$ đích**: `NRH-1.3.3` ([`rust_runtime_registry.json`](../../harness/config/rust_runtime_registry.json)) $\to$ **`NRH-1.4.0`**
- **Trạng thái**: `PROPOSED_FOR_OWNER_APPROVAL`

---

## 1. Căn Nguyên Gốc Của Tình Trạng "Sau Mọi Phase/WT Đều Báo `PASS` Dù Còn Bug Nặng"

Đối chiếu trực tiếp [`crates/nautilus-rust-harness/src/main.rs`](../../crates/nautilus-rust-harness/src/main.rs) với các lỗ hổng kiểm chứng tại `WT-36` cho thấy **2 lớp nguyên nhân gốc**:

1. **Các cổng Fail-Open & Chỉ Số Hình Thức trong `nautilus-rust-harness`**:
   - **Thiếu script Python $\implies$ `PASS`** (`L5700-5756`): `execute_quality_audit` tìm `scripts/guards/*.py` trong `repo_root` (`D:\nautilus-rust-v2` có `0` file `.py`) rồi nhảy nhánh `else { ✅ PASS }`.
   - **Cảnh báo không chặn đóng gói** (`L5647-5672`, `L5759-5778`): `.unwrap()`, `.expect()`, `silent_error_risks` chỉ in `⚠️`, `audit_pass` vẫn `true`; Layer 5 luôn in `✅ PASS`.
   - **Contract Fallback & Boilerplate ACs** (`L4962-4988`, `L5462-5600`): thiếu contract thì fallback về `WP-19`/`WT-29`; 3 AC mặc định chỉ kiểm file `.md`/`.json` tồn tại và `len > 0`.
   - **Goodhart Proxy ở `TIER_3` & `TRACE`** (`L1231-1293`, `L1453-1463`, `L3958-3990`): chỉ đếm dòng code, đếm substring `.is_finite()`, `assert!(`, và từ khóa `SKIPPED`/`UNCHECKED`/`RISKS` mà không chạy kiểm chứng hay đối soát xem có bug nào bị giấu không.
   - **`--cicd-verify` không chạy `cargo test` / `clippy`** (`L6558-6650`): vẫn gắn `overall_status = "PASS"` khi chưa push CI và chưa chạy test suite tại chỗ.
   - **Tách rời Python `execution_binding_verifier.py`**: Bộ verifier chặt nằm bên Python nên Rust CLI không bao giờ chạy.

2. **Tư duy Hardcode Case-by-Case trong Harness OS**:
   - Ngay trong `main.rs` hiện tại đã tồn tại các hardcode đặc thù dự án (`FROM public.rejected_signals` ở `L7576`, tên container `nautilus-rust-live-node` ở `L7645`, `WP-19`/`WT-29` ở `L5465`). Nếu tiếp tục vá từng tên struct hay tên lỗi cụ thể của `WT-36` vào `D:\harness-flow`, mọi lỗi kiểu mới ở `WT-37+` vẫn sẽ lọt qua.

---

## 2. Kiến Trúc Phổ Quát (`Universal Pure-Rust Engine`): 6 Bất Biến Độc Lập Miền

`nautilus-rust-harness` **KHÔNG** hardcode nghiệp vụ giao dịch hay tên struct của `nautilus-rust-v2`. Thay vào đó, `SPEC_20` thiết lập **6 bất biến phổ quát** áp dụng đồng nhất cho mọi dự án & mọi Worktree tương lai:

### Bất biến `U1`: Hệ Thống Chẩn Đoán 4 Trạng Thái & Báo Cáo Lỗi Bắt Buộc (`audit_findings.json`)
- Mọi bước kiểm tra trong `--sync --verify`, `--audit-quality`, `--close-prepare`, `--cicd-verify`, `--runtime-verify` không trả về `bool` mơ hồ hay in `⚠️` trôi nổi, mà phải trả về danh sách **`Finding`**:
  - `VERIFIED`: Đã chạy thật và đạt 100%.
  - `DEGRADED`: Lỗi nhẹ / nợ kỹ thuật có mã quy tắc, vị trí `file:line`, và lý do rõ ràng.
  - `UNVERIFIED`: Chưa kiểm chứng được (thiếu tool, check bị skip, test `#[ignore]`, thiếu dữ liệu chứng minh `NOT_OBSERVED`).
  - `BLOCKED`: Vi phạm nghiêm trọng (`.unwrap()`, dead code mới, compiler/test fail, sửa ngoài scope, vi phạm bất biến repo).
- **Quy tắc Chặn Cứng**:
  - `BLOCKED > 0 || UNVERIFIED > 0` $\implies$ **FAIL CỨNG** (`--close-prepare` & `--owner-sign` bị khóa, `exit != 0`).
  - Nếu `DEGRADED > 0` (đã được Owner phê duyệt hoãn): WT **CẤM** kết thúc bằng `PASS`/`ACCEPTED`, bắt buộc chuyển trạng thái **`ACCEPTED_WITH_DEFERRED_FINDINGS`** kèm `ticket_id` + lý do, xuất ra `reports/<WT-X>/audit_findings.json` và in chi tiết trên **Bảng Giám Sát 4 Mục** trước `\vault\sign`.

### Bất biến `U2`: Tách `Universal Rule Engine` khỏi `Repo Invariant Manifest` (`harness_invariants.json`)
- Mỗi repo target tự khai báo các bất biến kiến trúc riêng trong file manifest JSON (`configs/gates/harness_invariants.json` hoặc `harness_invariants.json` ở root repo).
- `nautilus-rust-harness` thực thi **3 bộ kiểm tra tổng quát thuần Rust** trên manifest đó:
  1. **Context-Aware Pattern Scanner**: Quét `production_only` (`!cfg(test)` & ngoài `/tests/`), `sql_only`, `config_only`, hoặc `all` theo regex/token khai báo trong manifest.
  2. **Call-Edge & Reachability Checker**: Xác minh mọi cặp `(source_path -> must_reference_symbol)` khai báo trong manifest đều có tham chiếu thật ở production code (triệt tiêu Split-Brain / hàm mồ côi).
  3. **Config Bounds & Key Parity Checker**: Kiểm tra các quy tắc ràng buộc số học/schema giữa các trường trong JSON/YAML (ví dụ `lhs >= rhs * factor`, trường bắt buộc, tách profile).
- *Kết quả*: Bất kỳ dự án hay WT mới nào chỉ cần thêm 1 dòng luật vào `harness_invariants.json`, Harness OS tự động chặn ở mọi WT tiếp theo mà **không phải sửa lại nhị phân Harness**.

### Bất biến `U3`: Linter Tầng Trình Biên Dịch & AST Thuần Rust (`0` Python)
- Loại bỏ **100% lệnh `Command::new("python")`** (`dead_code_ast_guard.py`, `anti_patchwork_diff_scanner.py`, `ast_blast_radius_guard.py`, `execution_binding_verifier.py`).
- Harness dùng trực tiếp công cụ chuẩn hệ sinh thái Rust:
  1. **`cargo fmt --check`** (nếu bật trong config CI/Harness).
  2. **`cargo clippy --workspace --all-targets --message-format=json -- -D warnings`** + ép tôn trọng **`clippy.toml`** (`disallowed-methods` / `disallowed-types`) và các lint chặt (`unwrap_used`, `expect_used`, `let_underscore_must_use`, `todo`, `unimplemented`, `await_holding_lock`).
  3. **Diff-Bound Dead Code AST Analyzer (Thuần Rust)**: Parse JSON compiler diagnostics của `cargo clippy` (`dead_code`, `unused_*`) giao với `git diff -U0 HEAD` để bắt dead code mới phát sinh trong đúng phần code vừa viết.
  4. **Scope & Surgical Blast Radius Guard (Thuần Rust)**: Đối soát `git status --porcelain -uall` & `git diff --name-only` với `task_contract.json.allowed_paths`/`forbidden_paths`; chạm `> 7` file source `.rs` bắt buộc có `## Impact Analysis` trong `PLAN_WT*.md`.

### Bất biến `U4`: Đối Soát Trung Thực `TRACE_WT*.md` (Cấm Che Giấu Lỗi / Ghi `None` Giả)
- `audit_worktree_maturity_and_trace` không chỉ kiểm tra sự tồn tại của tiêu đề hay từ khóa `SKIPPED` / `UNCHECKED` / `RISKS`.
- Parse nội dung có cấu trúc và đối chiếu với `audit_findings.json` + telemetry failure trong WT:
  - Nếu có bất kỳ check `UNVERIFIED`/`DEGRADED`, `#[ignore]`, hoặc defect từng xuất hiện trong quá trình chạy `cargo test`/`clippy`/DB mà `TRACE` ghi `SKIPPED: None`, `UNCHECKED: None`, hoặc `Defects: 0` $\implies$ **`BLOCKED` (`[DISHONEST_TRACE_RECONCILIATION]`)**.

### Bất biến `U5`: Không Tin File Tĩnh — Chỉ Tin `HEAD^{tree}`-Bound Execution Receipts & Behavioral Contract
- **Xóa sạch fallback contract** sang `WP-19`/`WT-29` (`L5465-5466`). Thiếu contract khớp đúng `wt_id` $\implies$ `BLOCKED`.
- **Cấm Contract 3 AC Boilerplate**: Mọi WT chạm `crates/**` hoặc `configs/**` bắt buộc khai báo trong contract:
  1. `wt_kind`: `"feature" | "bugfix" | "parity" | "infra" | "docs"`. Với `"bugfix"` hoặc `"parity"`, bắt buộc có ít nhất 1 **`regression_or_parity_test`** cố định trong workspace test suite.
  2. **`behavioral_acs`**: Tối thiểu 1 AC hành vi gắn lệnh chạy thật (`cargo test <exact_filter>`, DB rollback query, hoặc API probe), không chấp nhận chỉ kiểm file `.md`/`.json` `> 0 bytes`.
- **`--close-prepare` & `--cicd-verify` thực thi thật**:
  - Chạy (hoặc xác minh receipt gắn đúng `git rev-parse HEAD^{tree}`) `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace` (xác minh từng `@q4_test` & `behavioral_acs` thực sự chạy và pass, `0 failed`, `0` test `#[ignore]` chưa được waive).
  - Tách rạch ròi **`LOCAL_GATES_PASSED_AWAITING_REMOTE_CI`** khỏi **`REMOTE_CI_PASSED`** (chấm dứt gắn nhãn `PASS` chung chung khi chưa push GitHub Actions).

### Bất biến `U6`: Ma Trận Tác Động Đa-Binary & Phát Hiện Chức Năng Chết (`Cross-Binary & Unwired Matrix`)
- Tự động đọc `Cargo.toml` của repo target để liệt kê toàn bộ `[[bin]]` targets và các crate dùng chung (`workspace.members`).
- Khi `git diff` chạm vào bất kỳ crate thư viện dùng chung hoặc thư mục `configs/`:
  1. **Multi-Binary Checklist Enforcement**: `task_contract.json` bắt buộc khai báo trạng thái kiểm tra cho **tất cả** `[[bin]]` targets (`UPDATED_AND_TESTED` hoặc `NOT_APPLICABLE + reason`). Thiếu bất kỳ binary nào $\implies$ `BLOCKED`.
  2. **Zero-Caller New Public Symbol Check**: Mọi `pub fn`/`pub struct` hoặc file config mới sinh ra trong diff có **`0` tham chiếu ngoài module/test** $\implies$ `DEGRADED`/`BLOCKED` (`[UNWIRED_DEAD_ARTIFACT]`).
- Port toàn bộ bộ kiểm tra 26-field `ExecutionBinding` (RFC8785 hashes, OIDs, path-traversal safety) sang thuần Rust chạy ở `--close-prepare` / `--complete-seal`.
