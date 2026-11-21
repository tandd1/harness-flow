---
id: PLAN_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE
module: enterprise_agent_harness
pillar: P1_THROUGH_P6_FULL_ENTERPRISE_STACK
milestone: NRH-1.3.1
status: APPROVED_AND_FROZEN
superseded_by: null
target_files:
  - scripts/guards/plan_quality_guard.py
  - scripts/guards/anti_patchwork_diff_scanner.py
  - scripts/guards/ast_blast_radius_guard.py
  - scripts/guards/dead_code_ast_guard.py
  - crates/nautilus-rust-harness/src/main.rs
  - sql/05_execution_contract_and_evidence_ledger.sql
  - AGENTS.md
  - .agents/rules/living-architecture-doct.md
  - docs/specs/SPEC_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md
  - docs/plans/PLAN_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md
created_at: 2026-11-21
commit_binding: null
---

# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_19` / `NRH-1.3.1`): LỘ TRÌNH 5 GÓI CÔNG VIỆC HIỆN THỰC HÓA HỢP ĐỒNG THỰC THI KHÓA CỨNG (EXECUTION CONTRACT), BÃI BỎ CHẤM ĐIỂM TỪ KHÓA VÀ RÀNG BUỘC BẰNG CHỨNG VẬT LÝ

- **Mã định danh**: `PLAN_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE`
- **Tài liệu Đặc tả Đối ngẫu 1:1**: [`docs/specs/SPEC_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md`](file:///D:/harness-flow/docs/specs/SPEC_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md)
- **Kho thực thi**: `D:\harness-flow` (Harness OS Platform) & `D:\nautilus-rust-v2` (Pure-Rust Trading Engine)
- **Cơ sở dữ liệu SSOT**: PostgreSQL container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`
- **Phiên bản Binary Đích**: `NRH-1.3.1`
- **Trạng thái**: `APPROVED_AND_FROZEN`

---

## 1. Phân Rã Các Gói Công Việc (`Work Packages Breakdown`)

Lộ trình thực hiện `PLAN_19` được phân chia thành 5 Work Packages khép kín, tuyệt đối không sửa đổi tràn lan, giải quyết tận gốc nguyên nhân Agent né việc hoặc fake PASS:

```mermaid
flowchart TD
    WP1["WP-01: Triển Khai DDL Schema harness.execution_contracts Trên Postgres :5442"]
    WP2["WP-02: Tái Cấu Trúc Hoàn Toàn plan_quality_guard.py (Bãi Bỏ Quét Từ Khóa, Khóa AC->Verify)"]
    WP3["WP-03: Nâng Cấp anti_patchwork_diff_scanner.py & ast_blast_radius_guard.py (Surgical Diff & 7-File Alert)"]
    WP4["WP-04: Xây Dựng Dead Code Guard Dựa Trên Cargo Clippy JSON AST & Lập Ma Trận Test Theo WP Type"]
    WP5["WP-05: Nâng Cấp Station 5 nautilus-rust-harness (Xóa Hardcoded PASS, Chốt 4 Trạng Thái & Đóng Gói NRH-1.3.1)"]

    WP1 --> WP2
    WP2 --> WP3
    WP3 --> WP4
    WP4 --> WP5
```

---

## 2. Chi Tiết Từng Gói Công Việc (Actionable Work Packages)

### 2.1 WP-01: Triển Khai DDL Schema Bảng `harness.execution_contracts` Trên PostgreSQL :5442
* **Mục tiêu**: Thiết lập SSOT bảng cơ sở dữ liệu để lưu trữ trạng thái khóa hợp đồng, danh sách files được phép chạm vào, danh mục AC và hash bằng chứng (Evidence SHA-256).
* **File đích**: `sql/05_execution_contract_and_evidence_ledger.sql`
* **Nội dung kỹ thuật cụ thể**:
  1. Tạo bảng `harness.execution_contracts` với các ràng buộc:
     - `work_package_id VARCHAR(32) PRIMARY KEY`
     - `status VARCHAR(32) NOT NULL CHECK (status IN ('DRAFT', 'LOCKED', 'ACCEPTED', 'ACCEPTED_WITH_DEFERRED_FINDINGS', 'BLOCKED', 'REJECTED'))`
     - `allowed_source_files JSONB NOT NULL DEFAULT '[]'::jsonb`
     - `permitted_dependencies JSONB NOT NULL DEFAULT '[]'::jsonb`
     - `locked_by VARCHAR(64) NOT NULL`
     - `locked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
     - `impact_analysis TEXT`
  2. Tạo bảng `harness.ac_verifications`:
     - `ac_id VARCHAR(32) NOT NULL`
     - `work_package_id VARCHAR(32) REFERENCES harness.execution_contracts(work_package_id) ON DELETE CASCADE`
     - `description TEXT NOT NULL`
     - `target_file VARCHAR(255) NOT NULL`
     - `verification_method VARCHAR(32) NOT NULL CHECK (verification_method IN ('automated_test', 'reproducing_regression_test', 'api_schema_validation', 'database_readback', 'ui_dom_render', 'structural_lint', 'doct_link_verify'))`
     - `verification_command TEXT NOT NULL`
     - `expected_exit_code INTEGER NOT NULL DEFAULT 0`
     - `evidence_path VARCHAR(255) NOT NULL`
     - `evidence_sha256 VARCHAR(64)`
     - `verified_at TIMESTAMPTZ`
     - `PRIMARY KEY (work_package_id, ac_id)`
  3. Tạo view `harness.v_unverified_ac_audit` để truy vấn tức thời các AC chưa có bằng chứng trước khi Station 5 ký duyệt.
* **Lệnh xác minh**:
  ```powershell
  Get-Content sql/05_execution_contract_and_evidence_ledger.sql | docker exec -i nautilus-rust-v2-postgres psql -U postgres -d nautilus_trading_v2_clean
  docker exec -i nautilus-rust-v2-postgres psql -U postgres -d nautilus_trading_v2_clean -c "\d harness.execution_contracts"
  ```
* **Bằng chứng nghiệm thu**: `reports/WP-19/evidence_wp01_db_schema.json`

---

### 2.2 WP-02: Tái Cấu Trúc Hoàn Toàn `plan_quality_guard.py` (Bãi Bỏ Quét Từ Khóa, Khóa AC $\to$ Verify)
* **Mục tiêu**: Xóa sổ hoàn toàn các phép kiểm tra từ khóa hình thức (`"hsm8" in text`, `"secret" in text`, `"vấn đề" in text`). Thay bằng parser Markdown bóc tách từng Acceptance Criteria và kiểm tra tính toàn vẹn 4 trường bắt buộc.
* **File đích**: `scripts/guards/plan_quality_guard.py`
* **Nội dung kỹ thuật cụ thể**:
  1. Xóa bỏ dictionary `CRITERIA_WEIGHTS` và hàm tính điểm `total_score >= 80`.
  2. Cài đặt lớp `PlanAcParser`:
     - Phân tích cú pháp bảng Markdown trong mục `## Acceptance Criteria & Verification Matrix` của `PLAN.md`.
     - Nhận dạng 6 cột: `| AC ID | Yêu Cầu Nghiệp Vụ | File / Module Đích | Phương Pháp Kiểm Chứng | Lệnh Kiểm Chứng Thực Tế | Bằng Chứng Lưu Tại |`.
  3. Cài đặt các quy tắc kiểm tra Fail-Closed (`PlanQualityGuard.evaluate_plan`):
     - **Rule 1 (Zero Empty ACs)**: Tổng số AC phát hiện phải $\ge 1$.
     - **Rule 2 (Executable Command Check)**: Cột lệnh kiểm chứng không được chứa từ ngữ chung chung ("manual check", "verify later", "todo", "n/a"); bắt buộc phải bắt đầu bằng một trong các lệnh hệ thống hợp lệ (`cargo test`, `python -m pytest`, `docker exec`, `curl`, `arch_doc_sync`, `Get-Content`).
     - **Rule 3 (Evidence File Specified)**: Cột bằng chứng bắt buộc phải trỏ vào đường dẫn cụ thể `reports/<WP_ID>/<filename>.json` hoặc `.txt`.
     - **Rule 4 (Allowed Paths Containment)**: Mọi `target_file` của từng AC phải nằm trong danh sách `allowed_paths` đã khai báo ở đầu Plan.
  4. Xuất báo cáo cấu trúc JSON và in thông báo lỗi chi tiết trỏ đích danh dòng bị vi phạm nếu Plan không đạt chuẩn.
* **Lệnh xác minh**:
  ```powershell
  python -m pytest tests/test_plan_quality_guard.py -v
  python scripts/guards/plan_quality_guard.py docs/plans/PLAN_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md --json
  ```
* **Bằng chứng nghiệm thu**: `reports/WP-19/evidence_wp02_plan_quality_guard.json`

---

### 2.3 WP-03: Nâng Cấp `anti_patchwork_diff_scanner.py` & `ast_blast_radius_guard.py` (Surgical Diff & 7-File Alert)
* **Mục tiêu**: Đảm bảo Agent không thể chạm vào các file ngoài hợp đồng và kiểm soát bán kính phẫu thuật.
* **Files đích**:
  - `scripts/guards/anti_patchwork_diff_scanner.py`
  - `scripts/guards/ast_blast_radius_guard.py`
* **Nội dung kỹ thuật cụ thể**:
  1. Trong `anti_patchwork_diff_scanner.py`:
     - Bổ sung hàm `verify_scope_containment(repo_root: Path, execution_contract_path: Path) -> ScopeAuditResult`.
     - Đọc danh sách file thay đổi từ `git diff --name-only HEAD` (hoặc `git status --porcelain`).
     - Chuẩn hóa đường dẫn dạng forward slash (`/`).
     - So khớp với `allowed_source_files` và `permitted_dependencies` từ `execution_contract.json`.
     - Nếu phát hiện file lạ $\to$ chặn cứng với mã lỗi `[DIFF_VIOLATION: FILE_OUT_OF_SCOPE]`, không cho phép tiếp tục quy trình đóng gói.
  2. Trong `ast_blast_radius_guard.py`:
     - Đếm số source files (`.rs`, `.py`, `.sql`) có trong danh sách sửa đổi (không tính files trong `docs/`, `tests/`, `reports/`).
     - Nếu số lượng $> 7$:
       - Quét nội dung `PLAN.md` tìm tiêu đề `## Impact Analysis`.
       - Kiểm tra các trường con bắt buộc: `### 1. Architectural Justification`, `### 2. Downstream Callers & AST Blast Radius`, `### 3. Owner Approval Flag`.
       - Nếu thiếu 1 trong 3 trường $\to$ Chặn với mã lỗi `[BLAST_RADIUS_EXCEEDED_WITHOUT_IMPACT_ANALYSIS]`.
* **Lệnh xác minh**:
  ```powershell
  python scripts/guards/anti_patchwork_diff_scanner.py --verify-contract
  python scripts/guards/ast_blast_radius_guard.py --check-threshold
  ```
* **Bằng chứng nghiệm thu**: `reports/WP-19/evidence_wp03_scope_guards.json`

---

### 2.4 WP-04: Xây Dựng Dead Code Guard Dựa Trên Cargo Clippy JSON AST & Lập Ma Trận Test Theo WP Type
* **Mục tiêu**: Bãi bỏ hoàn toàn phán đoán dead code bằng regex. Phân loại chuẩn xác giữa mã chết do Agent mới thêm vào (BLOCK) và mã cũ ngoài scope (DEFERRED FINDINGS). Cập nhật quy chế Test-first theo từng miền nghiệp vụ.
* **Files đích**:
  - `scripts/guards/dead_code_ast_guard.py` (tạo mới)
  - `.agents/rules/living-architecture-doct.md` (cập nhật progressive disclosure & test matrix)
* **Nội dung kỹ thuật cụ thể**:
  1. Tạo script `scripts/guards/dead_code_ast_guard.py`:
     - Thực thi lệnh: `cargo clippy --workspace --all-targets --message-format=json` (cho Rust) hoặc AST Reachability (cho Python).
     - Phân tích cú pháp stream JSON từ trình biên dịch: lọc các thông điệp có `code.code IN ("dead_code", "unused_variables", "unused_imports")`.
     - Trích xuất `spans[0].file_name` và khoảng dòng `[line_start, line_end]`.
     - Đọc `git diff -U0 HEAD` để trích xuất các dải dòng mới được thêm vào (`+line`).
     - Phân loại:
       - Nếu cảnh báo rơi vào đúng dòng mới thêm vào $\to$ Vi phạm YAGNI $\to$ Trả về mã lỗi `[DEAD_CODE_DETECTED_IN_NEW_CHANGES]` và **BLOCK**.
       - Nếu cảnh báo rơi vào dòng code cũ sẵn có $\to$ Ghi nhận cảnh báo dưới dạng `[DEFERRED_FINDING: PRE_EXISTING_DEAD_CODE]`, không chặn commit.
  2. Cập nhật `.agents/rules/living-architecture-doct.md`:
     - Đưa Ma trận Nghiệm thu 7 Miền vào quy tắc cưỡng chế (Behavioral logic, Bug fix, API, SQL/Migration, Dashboard/UI, Architecture/Config, Documentation).
     - Đưa bảng Lộ trình Đọc Tài liệu theo Giai đoạn (Progressive Disclosure Matrix) để giảm tiêu hao token.
* **Lệnh xác minh**:
  ```powershell
  python scripts/guards/dead_code_ast_guard.py --verify
  cargo run --manifest-path crates/nautilus-rust-harness/Cargo.toml --bin arch_doc_sync -- --sync --verify
  ```
* **Bằng chứng nghiệm thu**: `reports/WP-19/evidence_wp04_dead_code_and_rules.json`

---

### 2.5 WP-05: Nâng Cấp Station 5 `nautilus-rust-harness` (Xóa Hardcoded PASS, Chốt 4 Trạng Thái & Đóng Gói NRH-1.3.1)
* **Mục tiêu**: Xóa bỏ vĩnh viễn các dòng in giả `println!(" ✅ PASS: ...")` trong `crates/nautilus-rust-harness/src/main.rs`. Tích hợp kiểm tra bắt buộc tính toàn vẹn của Execution Contract và files bằng chứng trước khi xuất thông báo `🛑 [AWAITING_OWNER_APPROVAL]`.
* **Files đích**:
  - `crates/nautilus-rust-harness/src/main.rs`
  - `AGENTS.md` (đồng bộ cả ở `D:\harness-flow` và `D:\nautilus-rust-v2`)
* **Nội dung kỹ thuật cụ thể**:
  1. Trong `crates/nautilus-rust-harness/src/main.rs`:
     - Khai báo struct Rust `ExecutionContract`:
       ```rust
       #[derive(Debug, Clone, Serialize, Deserialize)]
       pub struct ExecutionContract {
           pub work_package_id: String,
           pub status: String,
           pub scope: ScopeDefinition,
           pub acceptance_criteria: Vec<AcceptanceCriterion>,
       }
       ```
     - Cài đặt hàm `audit_execution_contract_and_evidence(repo_root: &Path, wt_id: &str, errors: &mut Vec<String>) -> Result<()>`:
       - Tìm file `execution_contract.json` tại thư mục gốc worktree hoặc `reports/{wt_id}/execution_contract.json`. Nếu không có $\to$ Báo lỗi `[AUDIT_FAIL: MISSING_EXECUTION_CONTRACT]`.
       - Duyệt qua từng `AcceptanceCriterion`: kiểm tra file `evidence_path` trên đĩa.
       - Nếu file không tồn tại hoặc rỗng (`filesize == 0`) $\to$ Báo lỗi `[AUDIT_FAIL: MISSING_EVIDENCE_FOR_AC: {ac_id}]`.
       - Tính mã băm SHA-256 của file bằng chứng và so sánh với hash được lưu.
     - Thay thế Lớp 2, Lớp 3, Lớp 4 trong `execute_quality_audit`:
       - Thay vì in chuỗi cứng `PASS`, gọi trực tiếp hàm kiểm tra Execution Contract và gọi lệnh `cargo clippy --message-format=json`.
     - Chốt cứng 4 trạng thái kết thúc hợp đồng: `ACCEPTED`, `ACCEPTED_WITH_DEFERRED_FINDINGS`, `BLOCKED`, `REJECTED`. Bất kỳ chuỗi trạng thái nào khác đều bị từ chối.
  2. Biên dịch và đóng gói release binary `NRH-1.3.1` qua Station 8 (`--build-release-binary --release-id NRH-1.3.1`).
  3. Cập nhật `AGENTS.md`: Tinh giản độ dài ngữ cảnh nhưng giữ vững 100% uy quyền và các chốt chặn bất biến (Scope lock, Zero unapproved diff, Zero dropped ACs, Halt on blocker, 4 terminal states).
* **Lệnh xác minh**:
  ```powershell
  cargo test --manifest-path crates/nautilus-rust-harness/Cargo.toml
  cargo clippy --manifest-path crates/nautilus-rust-harness/Cargo.toml --all-targets -- -D warnings
  cargo run --manifest-path crates/nautilus-rust-harness/Cargo.toml --bin nautilus-rust-harness -- --build-release-binary --release-id NRH-1.3.1
  ```
* **Bằng chứng nghiệm thu**: `reports/WP-19/evidence_wp05_nrh131_vault_binary.json`

---

## 3. Ma Trận Nghiệm Thu & Kiểm Chứng Chéo (Traceability Matrix)

| Gói Công Việc | File Thay Đổi Chính | Tiêu Chuẩn Nghiệm Thu (AC) | Lệnh Kiểm Chứng Vật Lý | File Bằng Chứng Yêu Cầu |
| :--- | :--- | :--- | :--- | :--- |
| **WP-01** | `sql/05_execution_contract_and_evidence_ledger.sql` | AC-01: Schema bảng hợp đồng và kiểm chứng AC khởi tạo thành công trên DB :5442. | `psql -c "\dt harness.execution_contracts"` | `reports/WP-19/evidence_wp01_db_schema.json` |
| **WP-02** | `scripts/guards/plan_quality_guard.py` | AC-02: Từ chối 100% plan dùng từ khóa lừa dối; chỉ chấp nhận plan có đủ 4 trường AC $\to$ Verify. | `pytest tests/test_plan_quality_guard.py` | `reports/WP-19/evidence_wp02_plan_quality_guard.json` |
| **WP-03** | `scripts/guards/anti_patchwork_diff_scanner.py`, `ast_blast_radius_guard.py` | AC-03: Chặn file ngoài scope; chặn kế hoạch $> 7$ files thiếu Impact Analysis. | `python scripts/guards/anti_patchwork_diff_scanner.py` | `reports/WP-19/evidence_wp03_scope_guards.json` |
| **WP-04** | `scripts/guards/dead_code_ast_guard.py`, `living-architecture-doct.md` | AC-04: Phân biệt chính xác mã chết mới (Block) và mã cũ (Deferred); áp dụng ma trận test 7 miền. | `python scripts/guards/dead_code_ast_guard.py` | `reports/WP-19/evidence_wp04_dead_code_and_rules.json` |
| **WP-05** | `crates/nautilus-rust-harness/src/main.rs`, `AGENTS.md` | AC-05: Station 5 kiểm tra bằng chứng thực tế (zero fake PASS); đóng gói thành công `NRH-1.3.1`. | `nautilus-rust-harness --build-release-binary` | `reports/WP-19/evidence_wp05_nrh131_vault_binary.json` |

---

## 4. Kế Hoạch Ứng Phó Rủi Ro & Phục Hồi (Rollback & Fail-Closed Strategy)

1. **Rủi ro Database Migration**: Nếu script `sql/05_execution_contract_and_evidence_ledger.sql` gặp lỗi cú pháp hoặc xung đột schema:
   - *Biện pháp*: Chạy script rollback `DROP TABLE IF EXISTS harness.ac_verifications CASCADE; DROP TABLE IF EXISTS harness.execution_contracts CASCADE;` đã được kiểm thử trước.
2. **Rủi ro Binary NRH-1.3.1 Không Tương Thích**: Nếu nhị phân mới gặp lỗi crash khi kiểm tra các worktree cũ:
   - *Biện pháp*: Giữ nguyên nhị phân `NRH-1.3.0` trong `bin/releases/` và chỉ cần sửa trường `latest_active_runtime` trong `harness/config/rust_runtime_registry.json` quay về `NRH-1.3.0` để phục hồi ngay lập tức trong 5 giây.
3. **Rủi ro False Positive Của Dead Code Guard**: Nếu Clippy cảnh báo sai trên các Public API hoặc Trait dynamic dispatch:
   - *Biện pháp*: Có cơ chế cho phép gắn thẻ `#[allow(dead_code)]` kèm chú thích dẫn chiếu mã task ID cụ thể, được ghi nhận vào `Deferred Findings` thay vì chặn đứng tiến trình.
