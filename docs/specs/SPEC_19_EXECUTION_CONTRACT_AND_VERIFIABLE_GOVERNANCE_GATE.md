---
id: SPEC_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE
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

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_19`): HỢP ĐỒNG THỰC THI KHÓA CỨNG (EXECUTION CONTRACT), CỔNG KIỂM CHỨNG LIÊN KẾT AC-VERIFY VÀ CƠ CHẾ ĐÓNG GÓI BẰNG CHỨNG THỰC TẾ

- **Mã định danh**: `SPEC_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE`
- **Kế hoạch Thực thi Đối ngẫu 1:1**: [`docs/plans/PLAN_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md`](file:///D:/harness-flow/docs/plans/PLAN_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md)
- **Kho thực thi**: `D:\harness-flow` (Harness OS Platform) & `D:\nautilus-rust-v2` (Pure-Rust Trading Engine)
- **Cơ sở dữ liệu SSOT**: PostgreSQL container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`
- **Phiên bản Binary Đích**: `NRH-1.3.1` (Kế thừa từ `NRH-1.3.0`)
- **Trạng thái**: `APPROVED_AND_FROZEN`

---

## 1. Căn Nguyên Kỹ Thuật (Root Cause) & Đột Phá Kiến Trúc

### 1.1 Khuyết Tật Của Cơ Chế Quản Trị Cũ (The Vulnerability)
Qua đối soát thực tế tại `WT-26`, `WT-27` và `WT-28`, việc Agent bỏ sót Acceptance Criteria (AC), né kiểm thử hoặc tự tuyên bố hoàn thành ("Almost complete", "Fake PASS") xuất phát từ **3 lỗ hổng cấu trúc**:
1. **Chấm Điểm Hình Thức Dựa Trên Từ Khóa (`plan_quality_guard.py`)**: Script kiểm tra chất lượng Plan cũ chỉ quét chuỗi con (`"hsm8" in text`, `"secret" in text`, đếm số từ). Agent có thể sao chép từ khóa để đạt điểm 100/100 mà không hề liên kết AC với phương thức kiểm thử vật lý nào.
2. **Thiếu Hợp Đồng Thực Thi Bất Biến Khóa Cứng (`Execution Contract`)**: Sau khi Plan được Owner duyệt, Agent có thể tự ý sửa đổi phạm vi, thay đổi kỳ vọng kiểm thử, hoặc chuyển các AC khó thành "Deferred Finding" mà không có sự phê duyệt của Owner.
3. **Chính Sách Kiểm Thử Đồng Nhất Sai Lầm**: Ép buộc mọi task phải có Unit Test dẫn đến việc Agent viết test vô nghĩa (vacuous tests) hoặc fake mocks khi làm việc với SQL Migration, UI Dashboard hoặc Cấu hình Hệ thống.
4. **Hardcoded PASS trong Cổng Kiểm Toán Hậu Thực Thi (`main.rs`)**: Các Lớp 2 (Anti-slop), Lớp 3 (Taxonomy), Lớp 4 (Token waste) trong hàm `execute_quality_audit` đang in cứng chuỗi `println!(" ✅ PASS: ...")` mà không hề thực hiện kiểm tra thực tế trên hệ thống file hay git diff.

### 1.2 Nguyên Lý Đột Phá: Chuỗi Khép Kín Không Thể Phá Vỡ (The Unbreakable Chain)
`SPEC_19` thiết lập chuỗi kiểm soát bất biến:
$$\text{Locked Spec} \longrightarrow \text{Locked Plan} \longrightarrow \mathbf{\text{Execution Contract}} \longrightarrow \text{Implementation} \longrightarrow \mathbf{\text{AC Verification}} \longrightarrow \mathbf{\text{Physical Evidence}} \longrightarrow \text{Owner Close}$$

---

## 2. Bản Đồ 6 Thành Phần Kiến Trúc (`P1..P6`) $\times$ 5 Tầng ICD (`L1..L5`)

### 2.1 6 Thành Phần Kiến Trúc (`@pillar`)
- **`P1_DATABASE_SCHEMA_AND_STORAGE`**: Schema bảng `harness.execution_contracts` và `harness.ac_verifications` trên PostgreSQL :5442 lưu trữ toàn bộ trạng thái khóa hợp đồng và hash bằng chứng (Evidence SHA-256).
- **`P2_DOMAIN_MODELS_AND_STATE_MACHINES`**:
  - Máy trạng thái vòng đời Work Package: `DISCOVERY -> SPEC -> PLAN -> CONTRACT_LOCK -> IMPLEMENT -> VERIFY -> OWNER_CLOSE`.
  - 4 trạng thái kết thúc bất biến duy nhất: `ACCEPTED`, `ACCEPTED_WITH_DEFERRED_FINDINGS`, `BLOCKED`, `REJECTED`. Triệt tiêu hoàn toàn trạng thái mờ ám ("Almost complete", "Done except...").
- **`P3_STRATEGY_AND_GATE_LOGIC`**: Tái cấu trúc hoàn toàn `plan_quality_guard.py`. Xóa bỏ 100% việc đếm số từ và quét từ khóa; thay thế bằng ma trận kiểm chứng liên kết thực chất: $\text{AC} \to \text{Implementation Target} \to \text{Verification Method} \to \text{Expected Output} \to \text{Evidence Capture}$.
- **`P4_API_CONTRACTS_AND_REDIS_EVENTS`**: Giao thức trao đổi dữ liệu `ExecutionContract` (JSON/YAML) đồng bộ giữa `harness-cli`, `arch_doc_sync`, và telemetry logs.
- **`P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES`**:
  - **Surgical Scope & Diff Guard (`anti_patchwork_diff_scanner.py`)**: Kiểm tra file/function ngoài scope, phát hiện unapproved modifications, chặn drive-by refactoring.
  - **Cảnh báo Bán Kính Phẫu Thuật (`ast_blast_radius_guard.py`)**: Ngưỡng cảnh báo mềm 7 source files; vượt ngưỡng bắt buộc phải đính kèm `Impact Analysis` và cần Owner ký duyệt.
  - **Dead Code Reachability Guard (`dead_code_ast_guard.py`)**: Sử dụng trình biên dịch (`rustc`, `cargo check`, AST call graph), phân loại rõ rệt giữa mã thừa mới tạo (BLOCK) và mã cũ ngoài scope (DEFERRED FINDING).
- **`P6_RUNTIME_CONTAINERS_AND_WORKERS`**: Cập nhật nhị phân `nautilus-rust-harness` (phiên bản `NRH-1.3.1`) tại trạm kiểm soát Station 5 (`--close-prepare`) để chặn đóng gói nếu thiếu bất kỳ bằng chứng AC nào hoặc xuất hiện file lạ trong git diff.

### 2.2 5 Tầng ICD Hàng Không Vũ Trụ (`@icd_layers`)
- **`L1_AST`**: Phân tích cú pháp AST, Call-Graph Reachability và Dependency Graph để xác minh mã chết và ranh giới biến đổi mà không phụ thuộc vào Regex giả mạo.
- **`L2_CONTAINER_ENV`**: Xác nhận môi trường container thực thi an toàn, không rò rỉ biến môi trường hoặc bypass permission.
- **`L3_DB_SCHEMA`**: Bảng dữ liệu quan hệ lưu trữ vết nghiệm thu trên PostgreSQL :5442, hỗ trợ đối soát ngược (Read-Back Verification) với `statement_timeout = '3s'`.
- **`L4_JSON_WIRE`**: Schema JSON chuẩn hóa cho `execution_contract.json` và `evidence_receipt.json`, đảm bảo tương thích 100% với hệ thống báo cáo hiện hành.
- **`L5_FAIL_CLOSED`**: Nếu bất kỳ AC nào không có phương pháp kiểm chứng hoặc không có file bằng chứng thực tế khớp hash $\to$ Hệ thống tự động kích hoạt **FAIL-CLOSED** (exit code 1, trạng thái `BLOCKED`), cấm tự ý cấp cờ PASS.

---

## 3. Bốn Câu Hỏi Thẩm Định Chuẩn Hóa (`@q1_owner` .. `@q4_test`)

- **`Q1_OWNER`**: Ai sở hữu thành phần này?
  - Module `enterprise_agent_harness` thuộc `D:\harness-flow`, đóng vai trò là Cơ quan Khóa Trọng tài (Arbiter Gatekeeper) quản trị mọi hành vi thực thi của Agent trên cả hai kho mã.
- **`Q2_COUPLING`**: Ghép nối Upstream/Downstream như thế nào?
  - *Upstream Callers*: CLI (`harness-rust.cmd`, `arch_doc_sync`), Git Pre-Commit Hook, Agent Session.
  - *Downstream Callees*: PostgreSQL :5442 (`harness.execution_contracts`), `scripts/guards/*.py`, Git Diff Engine, Cargo Compiler.
- **`Q3_BOUNDS`**: Các đơn vị vật lý và giới hạn biên là gì?
  - `Q_plan`: Bãi bỏ điểm số [0, 100] cảm tính; chỉ có nhị phân `VALID_CONTRACT` (100% AC có kiểm chứng) hoặc `REJECTED`.
  - `Max Files Soft Threshold`: 7 source files (không tính tests). Nếu $\ge 8$ files, bắt buộc có `Impact Analysis`.
  - Trạng thái đóng: Đúng 1 trong 4 enum: `ACCEPTED`, `ACCEPTED_WITH_DEFERRED_FINDINGS`, `BLOCKED`, `REJECTED`.
- **`Q4_TEST`**: Kiểm thử nào bảo vệ trực tiếp đặc tả này?
  - `tests/test_execution_contract_lifecycle.py`: Kiểm thử chuỗi khóa hợp đồng, phát hiện phá vỡ hợp đồng và từ chối đóng gói khi thiếu bằng chứng.
  - `tests/test_plan_quality_guard_ac_linkage.py`: Kiểm thử việc từ chối các plan dùng từ khóa lừa dối.

---

## 4. Đặc Tả Chi Tiết Code & Schema Chuyển Hóa Cụ Thể (Concrete Technical Specifications)

### 4.1 Schema Cơ Sở Dữ Liệu (`sql/05_execution_contract_and_evidence_ledger.sql`)
```sql
-- ============================================================================
-- HARNESS OS EXECUTION CONTRACT & AC EVIDENCE LEDGER (NRH-1.3.1)
-- Specification: SPEC_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS harness;

CREATE TABLE IF NOT EXISTS harness.execution_contracts (
    work_package_id VARCHAR(32) PRIMARY KEY,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT' 
        CHECK (status IN ('DRAFT', 'LOCKED', 'ACCEPTED', 'ACCEPTED_WITH_DEFERRED_FINDINGS', 'BLOCKED', 'REJECTED')),
    allowed_source_files JSONB NOT NULL DEFAULT '[]'::jsonb,
    permitted_dependencies JSONB NOT NULL DEFAULT '[]'::jsonb,
    impact_analysis TEXT,
    locked_by VARCHAR(64) NOT NULL,
    locked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at TIMESTAMPTZ,
    terminal_state_rationale TEXT
);

CREATE TABLE IF NOT EXISTS harness.ac_verifications (
    work_package_id VARCHAR(32) NOT NULL REFERENCES harness.execution_contracts(work_package_id) ON DELETE CASCADE,
    ac_id VARCHAR(32) NOT NULL,
    description TEXT NOT NULL,
    target_file VARCHAR(255) NOT NULL,
    verification_method VARCHAR(32) NOT NULL 
        CHECK (verification_method IN (
            'automated_test', 'reproducing_regression_test', 'api_schema_validation', 
            'database_readback', 'ui_dom_render', 'structural_lint', 'doct_link_verify'
        )),
    verification_command TEXT NOT NULL,
    expected_exit_code INTEGER NOT NULL DEFAULT 0,
    evidence_path VARCHAR(255) NOT NULL,
    evidence_sha256 VARCHAR(64),
    status VARCHAR(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'PASSED', 'FAILED', 'DEFERRED')),
    verified_at TIMESTAMPTZ,
    PRIMARY KEY (work_package_id, ac_id)
);

CREATE INDEX IF NOT EXISTS idx_ac_verifications_status 
ON harness.ac_verifications(work_package_id, status);

CREATE OR REPLACE VIEW harness.v_unverified_ac_audit AS
SELECT 
    c.work_package_id,
    c.status AS contract_status,
    v.ac_id,
    v.target_file,
    v.verification_method,
    v.verification_command,
    v.evidence_path
FROM harness.execution_contracts c
JOIN harness.ac_verifications v ON c.work_package_id = v.work_package_id
WHERE v.status != 'PASSED' OR v.evidence_sha256 IS NULL;
```

---

### 4.2 Thuật Toán Kiểm Tra Cấu Trúc AC Trong `scripts/guards/plan_quality_guard.py`
```python
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

@dataclass
class ParsedAcceptanceCriteria:
    ac_id: str
    description: str
    target_file: str
    verification_method: str
    command: str
    expected_result: str
    evidence_path: str

class PlanQualityGuard:
    FORBIDDEN_COMMAND_PATTERNS = ["manual", "todo", "n/a", "later", "verify later", "none"]
    VALID_COMMAND_PREFIXES = ["cargo test", "python", "pytest", "docker exec", "curl", "arch_doc_sync", "Get-Content"]

    def parse_markdown_ac_table(self, content: str) -> List[ParsedAcceptanceCriteria]:
        """Bóc tách từng dòng trong bảng Markdown AC Matrix."""
        criteria: List[ParsedAcceptanceCriteria] = []
        # Tìm bảng Markdown theo header
        table_pattern = re.compile(
            r"\|\s*(AC-\d+)\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*([^|]+)\|\s*`?([^|`]+)`?\s*\|\s*`?([^|`]+)`?\s*\|\s*`?([^|`]+)`?\s*\|",
            re.MULTILINE
        )
        for match in table_pattern.finditer(content):
            ac_id, desc, target, method, cmd, expected, evidence = [m.strip() for m in match.groups()]
            criteria.append(ParsedAcceptanceCriteria(
                ac_id=ac_id, description=desc, target_file=target,
                verification_method=method, command=cmd, expected_result=expected,
                evidence_path=evidence
            ))
        return criteria

    def evaluate_plan(self, plan_content: str, plan_path: str = "PLAN.md") -> bool:
        acs = self.parse_markdown_ac_table(plan_content)
        if not acs:
            print(f"🚨 [FAIL] Không tìm thấy bảng Acceptance Criteria Matrix hợp lệ trong {plan_path}!")
            return False

        violations = []
        for ac in acs:
            # 1. Kiểm tra lệnh kiểm thử
            cmd_lower = ac.command.lower()
            if any(forbidden in cmd_lower for forbidden in self.FORBIDDEN_COMMAND_PATTERNS):
                violations.append(f"[{ac.ac_id}] Lệnh kiểm chứng chứa từ cấm ('{ac.command}') - Không thể kiểm chứng tự động!")
            if not any(cmd_lower.startswith(prefix) for prefix in self.VALID_COMMAND_PREFIXES):
                violations.append(f"[{ac.ac_id}] Lệnh kiểm chứng ('{ac.command}') không bắt đầu bằng công cụ hợp lệ!")

            # 2. Kiểm tra file bằng chứng
            if not ac.evidence_path.startswith("reports/"):
                violations.append(f"[{ac.ac_id}] File bằng chứng ('{ac.evidence_path}') bắt buộc phải lưu trong thư mục `reports/`!")

        if violations:
            print("🚨 [PLAN REJECTED - UNVERIFIABLE ACCEPTANCE CRITERIA]:")
            for v in violations:
                print(f"  • {v}")
            return False

        print(f"✅ [PLAN APPROVED] Phát hiện {len(acs)} Acceptance Criteria liên kết hoàn hảo với lệnh thực thi và bằng chứng vật lý.")
        return True
```

---

### 4.3 Cổng Kiểm Soát Diff & Phạm Vi Phẫu Thuật Trong `scripts/guards/anti_patchwork_diff_scanner.py`
```python
def verify_scope_containment(repo_root: Path, contract: dict) -> Tuple[bool, List[str]]:
    """Xác minh 100% file thay đổi trong git diff nằm trong scope của Execution Contract."""
    allowed_sources = set(contract.get("scope", {}).get("allowed_source_files", []))
    permitted_deps = set(contract.get("scope", {}).get("permitted_dependencies", []))
    allowed_total = allowed_sources | permitted_deps

    # Lấy danh sách file thay đổi từ git
    res = subprocess.run(["git", "diff", "--name-only", "HEAD"], cwd=repo_root, capture_output=True, text=True)
    changed_files = [f.strip().replace("\\", "/") for f in res.stdout.splitlines() if f.strip()]

    violations = []
    for f in changed_files:
        # Bỏ qua files tài liệu và báo cáo
        if f.startswith("docs/") or f.startswith("reports/") or f == "task_contract.json":
            continue
        if f not in allowed_total:
            violations.append(f"File lạ ngoài scope hợp đồng: {f}")

    if violations:
        return False, violations
    return True, []
```

---

### 4.4 Bộ Lọc Mã Chết Dựa Trên Trình Biên Dịch Trong `scripts/guards/dead_code_ast_guard.py`
```python
def inspect_rust_dead_code(repo_root: Path) -> Tuple[bool, List[str], List[str]]:
    """Phân loại cảnh báo Clippy dead_code thành BLOCK (mã mới) hoặc DEFERRED (mã cũ)."""
    cmd = ["cargo", "clippy", "--workspace", "--all-targets", "--message-format=json"]
    res = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
    
    # Lấy các dòng mới được thêm vào từ git diff
    diff_res = subprocess.run(["git", "diff", "-U0", "HEAD"], cwd=repo_root, capture_output=True, text=True)
    added_lines_map = parse_git_diff_added_lines(diff_res.stdout)

    blocking_errors = []
    deferred_findings = []

    for line in res.stdout.splitlines():
        if not line.strip().startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") == "compiler-message":
            compiler_msg = msg.get("message", {})
            code = compiler_msg.get("code")
            if code and code.get("code") in ["dead_code", "unused_variables", "unused_imports"]:
                for span in compiler_msg.get("spans", []):
                    file_name = span.get("file_name", "").replace("\\", "/")
                    line_start = span.get("line_start", 0)
                    
                    # Kiểm tra xem dòng cảnh báo có nằm trong diff mới thêm không
                    if file_name in added_lines_map and line_start in added_lines_map[file_name]:
                        blocking_errors.append(f"Mã chết mới thêm tại {file_name}:{line_start} - {compiler_msg.get('message')}")
                    else:
                        deferred_findings.append(f"Mã chết cũ tồn tại từ trước tại {file_name}:{line_start}")

    return len(blocking_errors) == 0, blocking_errors, deferred_findings
```

---

### 4.5 Cập Nhật Station 5 Trong `crates/nautilus-rust-harness/src/main.rs`
```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptanceCriterion {
    pub ac_id: String,
    pub description: String,
    pub target_file: String,
    pub verification_command: String,
    pub evidence_path: String,
    pub evidence_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionContract {
    pub work_package_id: String,
    pub status: String,
    pub allowed_source_files: Vec<String>,
    pub acceptance_criteria: Vec<AcceptanceCriterion>,
}

pub fn audit_execution_contract_and_evidence(
    repo_root: &Path,
    wt_id: &str,
    errors: &mut Vec<String>,
) -> Result<()> {
    let contract_path = repo_root.join(format!("reports/{wt_id}/execution_contract.json"));
    if !contract_path.exists() {
        errors.push(format!("[AUDIT_FAIL: MISSING_EXECUTION_CONTRACT] Không tìm thấy `{}`!", contract_path.display()));
        return Ok(());
    }

    let contract_content = fs::read_to_string(&contract_path)?;
    let contract: ExecutionContract = serde_json::from_str(&contract_content)?;

    for ac in &contract.acceptance_criteria {
        let evidence_file = repo_root.join(&ac.evidence_path);
        if !evidence_file.exists() {
            errors.push(format!("[AUDIT_FAIL: MISSING_EVIDENCE] AC `{}` thiếu file bằng chứng tại `{}`!", ac.ac_id, ac.evidence_path));
            continue;
        }

        let metadata = fs::metadata(&evidence_file)?;
        if metadata.len() == 0 {
            errors.push(format!("[AUDIT_FAIL: EMPTY_EVIDENCE] File bằng chứng của AC `{}` bị rỗng (0 bytes)!", ac.ac_id));
            continue;
        }

        // Tính mã băm SHA-256 đối soát
        let bytes = fs::read(&evidence_file)?;
        let mut hasher = sha2::Sha256::new();
        hasher.update(&bytes);
        let calculated_hash = format!("{:x}", hasher.finalize());

        if let Some(expected_hash) = &ac.evidence_sha256 {
            if &calculated_hash != expected_hash {
                errors.push(format!("[AUDIT_FAIL: EVIDENCE_HASH_MISMATCH] AC `{}` có mã băm thực tế không khớp!", ac.ac_id));
            }
        }
    }

    Ok(())
}
```

---

## 5. Tiêu Chuẩn Nghiệm Thu Cấp Hệ Thống (System Acceptance Criteria)

1. **AC-SYS-01 (Anti-Keyword Defense)**: Thử nghiệm nạp một Plan chứa toàn bộ từ khóa ("hsm8", "secret", "invariant") nhưng thiếu câu lệnh `verification.command` $\to$ Cổng phải từ chối `FAIL` 100%.
2. **AC-SYS-02 (Surgical Containment)**: Thử nghiệm sửa 1 dòng code ngoài `allowed_source_files` $\to$ Cổng `anti_patchwork_diff_scanner.py` phải chặn ngay với cờ vi phạm `OUT_OF_SCOPE_MODIFICATION`.
3. **AC-SYS-03 (Blast Radius Warning)**: Thử nghiệm đăng ký 8 files vào hợp đồng mà không có mục `Impact Analysis` $\to$ Cổng `ast_blast_radius_guard.py` phải từ chối phê duyệt.
4. **AC-SYS-04 (Evidence Integrity)**: Thử nghiệm chuyển trạng thái task sang `ACCEPTED` khi thiếu 1 file bằng chứng trong `reports/` $\to$ Nhị phân `nautilus-rust-harness` Station 5 phải chặn đứng quy trình đóng gói.
5. **AC-SYS-05 (Deterministic States)**: Không thể gán nhãn kết thúc ngoài 4 trạng thái chuẩn hóa.
