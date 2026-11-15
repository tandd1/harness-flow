---
id: SPEC_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: ESC-010
status: COMPLETED_VERIFIED
superseded_by: null
target_files:
  - .agents/catalog.json
  - .agents/skills.json
  - .agents/plugins/platform-engineering-pack/plugin.json
  - .agents/plugins/harness-governance-pack/plugin.json
  - .agents/plugins/quant-research-pack/plugin.json
  - .agents/skills/harness-core/SKILL.md
  - .agents/skills/harness-orchestration/SKILL.md
  - .agents/skills/ops-harness-task-prep/SKILL.md
  - .agents/skills/learning-product-orchestration/SKILL.md
  - .agents/skills/platform-aerospace-assurance/SKILL.md
  - .agents/skills/platform-infra-readiness/SKILL.md
  - .agents/skills/platform-test-audit/SKILL.md
  - .agents/skills/quant-alpha-research/SKILL.md
  - .agents/skills/quant-diagnostic-triage/SKILL.md
  - .agents/skills/quant-strategy-engine/SKILL.md
  - .agents/skills/quant-symbol-onboarding/SKILL.md
  - .agents/rules/maker_checker_policy.md
  - .agents/hooks/pre_tool_guard.ps1
  - .agents/hooks/post_tool_lint.ps1
  - scripts/sync_spec_worktree.py
  - crates/nautilus-rust-harness/src/main.rs
  - docs/traces/HARNESS_INBOX_ESCALATIONS.md
  - docs/specs/SPEC_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md
  - docs/plans/PLAN_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md
created_at: 2026-11-15
commit_binding: null
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_12` / `ESC-010` / `NRH-1.2.11`): KHẮC PHỤC ĐỊNH TUYẾN SKILL/PLUGIN, KHÓA ĐỊNH DANH `task_contract.json`, CỔNG NGHIỆM THU BẰNG CHỨNG ĐỘNG (`WT-22+`) & ĐỒNG BỘ COGNITIVE WATCHDOG (`H-GOV-01..04`)

- **Tài liệu Đặc tả (`1:1 Symmetric Pairing`)**: [`docs/specs/SPEC_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md`](file:///D:/harness-flow/docs/specs/SPEC_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md)
- **Kế hoạch Thực thi (`1:1 Symmetric Pairing`)**: [`docs/plans/PLAN_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md`](file:///D:/harness-flow/docs/plans/PLAN_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md)
- **Bản Đối Ứng Tại Project (`D:\nautilus-rust-v2`)**: [`docs/specs/SPEC_03_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md`](file:///D:/nautilus-rust-v2/docs/specs/SPEC_03_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md)
- **Phiếu Bàn Giao (`HARNESS_INBOX_ESCALATIONS.md`)**: [`ESC-010`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md)
- **Kho thực thi chính**: `D:\harness-flow`, `D:\nautilus-rust-v2`, `C:\Users\daodu\.gemini\config`
- **Phiên bản Binary Đích**: `NRH-1.2.11` (Kế thừa và thay thế `NRH-1.2.10`)
- **Trạng thái**: `COMPLETED_VERIFIED` (`RESOLVED_BY_NRH-1.2.11`)

---

## 1. Bối Cảnh Kiểm Toán Thực Chứng & 7 Nguyên Nhân Gốc Cấp Mã Nguồn (`Root Cause Matrix`)

Qua kiểm toán trực tiếp mã nguồn `D:\harness-flow`, `D:\nautilus-rust-v2`, `C:\Users\daodu\.gemini`, `D:\tools\cloud-harness-mcp` và đối chiếu nhật ký thực thi thật (`transcript_full.jsonl`) của **WT19** (`488` steps) và **WT21** (`937` steps), đã xác minh Agent **có đọc** `SPEC_WT19..21` và `PLAN_WT19..21` ở đầu phiên (`step 6..11`), nhưng hệ thống Harness tồn tại **7 lỗ hổng cấp mã nguồn** cho phép bỏ qua quy trình mà vẫn đóng được trạng thái `CLOSED_WITH_EVIDENCE`:

| Mã Gốc | Tên Lỗ Hổng | Tọa Độ Mã Nguồn Đã Xác Minh | Bằng Chứng Thực Nghiệm (`Observed Evidence`) |
| :---: | :--- | :--- | :--- |
| **`RC-01`**<br>*(A1 / C1)* | **Đứt gãy Discovery Path & Trigger của Skills/Plugins** | • [`D:\harness-flow\.agents\catalog.json`](file:///D:/harness-flow/.agents/catalog.json)<br>• [`D:\harness-flow\.agents\skills.json`](file:///D:/harness-flow/.agents/skills.json)<br>• [`D:\nautilus-rust-v2\.agents\skills\rust-aerospace-porting\SKILL.md`](file:///D:/nautilus-rust-v2/.agents/skills/rust-aerospace-porting/SKILL.md) | • Trong `937` bước của WT21, Maker đọc **`0` file `SKILL.md`**.<br>• `ops-harness-task-prep` bị khóa trong `manual_invocation_only`.<br>• 3 plugin packs đặt `autoload: false` và thiếu `crates/**`, `docs/{specs,plans,traces,reports}/**`.<br>• `rust-aerospace-porting` giới hạn cứng `across WT-1..WT-6`; `harness-orchestration` có `SKIP WHEN: Pure Rust crate coding inside nautilus-rust-v2`. |
| **`RC-02`**<br>*(A2 / A5)* | **Lỗ hổng Whitelist cho phép Maker tự sửa `task_contract.json` & Lây nhiễm chéo Contract** | • [`crates/nautilus-rust-harness/src/main.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs)<br>• [`scripts/sync_spec_worktree.py`](file:///D:/harness-flow/scripts/sync_spec_worktree.py) | • `main.rs#L2928-L2937` miễn trừ cứng `file != "task_contract.json"` và `!file.starts_with("docs/reports/")`, cho phép Maker ở WT21 tự gọi `write_file` (`step 97`) & `edit_file` (`step 878`) sửa `task_contract.json`.<br>• `sync_spec_worktree.py#L360-L383` gộp `task_contract.json` giữa `main` và worktree mà không kiểm tra `tc_m["task_id"] == tc_w["task_id"]`, làm `wt19/task_contract.json` bị ghi đè thành `"task_id": "WT-20"`.<br>• `main.rs#L2874` không kiểm tra `contract.task_id == wt_id`. |
| **`RC-03`**<br>*(A3 / 1.3)* | **Hook Rỗng ở Global, Mù Rust ở Harness, và Thiếu `.cloud-harness/hooks.json`** | • [`C:\Users\daodu\.gemini\config\hooks.json`](file:///C:/Users/daodu/.gemini/config/hooks.json)<br>• [`.agents/hooks/post_tool_lint.ps1`](file:///D:/harness-flow/.agents/hooks/post_tool_lint.ps1)<br>• [`.agents/rules/maker_checker_policy.md`](file:///D:/harness-flow/.agents/rules/maker_checker_policy.md) | • `C:\Users\daodu\.gemini\config\hooks.json#L71` có `"nautilus-phase-evidence-gate": {}` rỗng.<br>• `post_tool_lint.ps1` chỉ kiểm tra `.py` và luôn `exit 0`.<br>• CloudHarness MCP chỉ tìm `.cloud-harness/hooks.json` (chưa tồn tại $\to$ `0 hooks`).<br>• `maker_checker_policy.md` dòng 24 ghi sai `workspaceId`. |
| **`RC-04`**<br>*(A4)* | **Cổng Nghiệm Thu (`TIER_3`, `--dbtest-verify`, `--cicd-verify`, GitHub Actions) Hình Thức** | • [`crates/nautilus-rust-harness/src/main.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs) | • `main.rs#L1447` chấm `TIER_3` chỉ bằng `exec_lines >= 45 && guards >= 1 && asserts >= 2`.<br>• `main.rs#L4848` cho `overall_status = "PASS"` ngay cả khi commit chưa push (`LOCAL_CI_PARITY_VERIFIED_PENDING_REMOTE_PUSH`).<br>• `arch_doc_sync.rs#L167` trên GitHub Actions chỉ đọc chuỗi text `.sql` mà không kết nối vào DB container. |
| **`RC-05`**<br>*(A6)* | **Ghi Đè Cứng `c_h_score: 0.0` Khi Đóng Worktree ở Pass 2** | • [`crates/nautilus-rust-harness/src/main.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs) | • Tại `main.rs#L4321` & `L4336`, Pass 2 (`OWNER_SIGNED` $\to$ `CLOSED_WITH_EVIDENCE`) hardcode `c_h_score: 0.0`, xóa mất kết quả `0.20 (YELLOW)` và `silent_command_failures` (`13` ở WT19, `27` ở WT21) từ `watchdog_cognitive_report_wt*.json`. |
| **`RC-06`**<br>*(Extensibility)* | **Điểm Nghẽn Hardcode `match wt_id` Khi Mở Rộng Sang `WT-22+`** | • [`crates/nautilus-rust-harness/src/main.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs) | • Tại `main.rs#L4537-L4598` và `L4643-L4650`, các bảng SQL cần kiểm tra được hardcode theo `match wt_id` (thậm chí `table_checks` quên cả `WT-20` và `WT-21`), khiến mọi task tương lai `WT-22+` rơi vào nhánh mặc định `_ => vec!["canonical_position_state"]`. |
| **`RC-07`**<br>*(Branch Rule)* | **Mâu Thuẫn Quy Ước Tên Nhánh Giữa Skill và CI/Guard** | • [`.agents/skills/ops-harness-task-prep/SKILL.md`](file:///D:/harness-flow/.agents/skills/ops-harness-task-prep/SKILL.md) | • `pre_mutation_guard.py#L106` thực chất kiểm tra `current_branch == manifest.worktree_branch`, nhưng `ops-harness-task-prep/SKILL.md` lại ghi cấm `feat/wt*` dù `rust_aerospace_ci.yml` và `worktree_harness_state.json` dùng `feat/wt*`. |

---

## 2. Kiến Trúc Khắc Phục Theo 4 Gói Công Việc Độc Lập (`H-GOV-01` $\to$ `H-GOV-04`)

### 2.1. Gói `H-GOV-01`: Chuẩn Hóa Định Tuyến Skill/Plugin, Cặp `USE WHEN`/`SKIP WHEN` & Đồng Bộ Rule/MCP
1. **Gỡ chặn tự động kích hoạt Prepare**: Xóa `"ops-harness-task-prep"` khỏi `"manual_invocation_only"` trong `.agents/skills.json`.
2. **Mở rộng phạm vi Plugin & Catalog cho Rust Crates**:
   - Cập nhật `.agents/catalog.json` và 3 file `plugin.json` (`platform-engineering-pack`, `harness-governance-pack`, `quant-research-pack`) bao phủ `crates/**`, `sql/**`, `configs/**`, `docs/specs/**`, `docs/plans/**`, `docs/traces/**`, `docs/reports/**`, `task_contract.json`.
3. **Chuẩn hóa 100% Frontmatter `USE WHEN:` / `SKIP WHEN:` (Không khóa cứng theo số thứ tự WT)**:
   - Sửa `D:\nautilus-rust-v2\.agents\skills\rust-aerospace-porting\SKILL.md`: bỏ giới hạn `across WT-1..WT-6`, mở rộng cho mọi `WT-1..WT-N` khi sửa `.rs`, `.sql`, `configs/`, API/UI `:8089`.
   - Sửa `D:\harness-flow\.agents\skills\harness-orchestration\SKILL.md`: xóa `SKIP WHEN: Pure Rust crate coding inside nautilus-rust-v2`.
   - Sửa `D:\harness-flow\.agents\skills\ops-harness-task-prep\SKILL.md`: chuẩn hóa quy ước nhánh `current_branch == contract.branch_name` (hỗ trợ cả `feat/wt*` cho Worktree Rust và `harness/<task_id>` cho `story-auto-*`).
   - Bổ sung đầy đủ `USE WHEN:` và `SKIP WHEN:` ($\le 150$ dòng/file) cho 9 skills còn lại trong `D:\harness-flow\.agents\skills\`.
4. **Bảng Mandatory Skill Routing Matrix & CloudHarness Workspace ID**:
   - Cập nhật `.agents/rules/maker_checker_policy.md` ở cả 2 kho với **Bảng Định Tuyến Skill Bắt Buộc Theo 6 Loại Task** và sửa `workspaceId` thành `"ws_local_bvP7Sv9RZkFsxNjV5F495YOR3k7P9xBo"`.

### 2.2. Gói `H-GOV-02`: Khóa Cổng Prepare, Chống Tự Sửa `task_contract.json` & Hỗ Trợ Mở Rộng `WT-22+`
1. **Chặn Maker tự sửa `task_contract.json` & Báo cáo nghiệm thu (`main.rs#L2928-L2937`)**:
   - Xóa `file != "task_contract.json"`, `!file.starts_with("docs/specs/")`, `!file.starts_with("docs/plans/")`, `!file.starts_with("docs/reports/")` khỏi danh sách miễn trừ tự do khi kiểm tra diff của Maker.
2. **Kiểm tra Định danh Chéo (`Task Identity & Branch Binding`)**:
   - Trong `verify_candidate_diff_and_halt_gates()` và `execute_pipeline_ssot()`, bắt buộc kiểm tra:
     - `contract.task_id == wt_id` (ví dụ trong `wt19` thì `task_id` phải là `"WT-19"`).
     - `contract.worktree == current_worktree_dir_name`.
   - Trong `scripts/sync_spec_worktree.py#L360-L383`: Tuyệt đối **KHÔNG** ghi đè `task_contract.json` giữa `main` và worktree nếu `tc_m.get("task_id") != tc_w.get("task_id")`.
   - Khôi phục `wt19/task_contract.json` về đúng `"task_id": "WT-19"`.
3. **Mở rộng động cho `WT-22+` (`Zero Hardcode Extensibility`)**:
   - Cho phép khai báo `required_sql_objects`, `verification_command_ids`, và `acceptance_criteria` trực tiếp trong `task_contract.json`. `nautilus-rust-harness` sẽ ưu tiên đọc từ `task_contract.json` của `WT-X` trước khi fallback về bảng `match wt_id` của `WT-1..WT-21`.

### 2.3. Gói `H-GOV-03`: Phân Tách Trách Nhiệm 5 Tầng Hook/Gate & Nghiệm Thu Gắn Bằng Chứng Thực Tế
1. **Nâng cấp `pre_tool_guard.ps1` & `post_tool_lint.ps1`**:
   - `pre_tool_guard.ps1`: Đưa `task_contract.json` vào `$immutablePatterns`; nếu JSON lỗi hoặc lệch `task_id` thì `exit 4` (Fail-Closed).
   - `post_tool_lint.ps1`: Bổ sung kiểm tra `.rs` (8 thẻ `//! @doct`, chặn `todo!()`, `unimplemented!()`, `// TODO`, `// STUB`, `.unwrap()` trần).
2. **Đăng ký Hook thực tế trên CloudHarness MCP & Global Antigravity**:
   - Tạo `.cloud-harness/hooks.json` tại `D:\nautilus-rust-v2` và `D:\harness-flow` để `hooks_list` nhận diện đầy đủ.
   - Kích hoạt `"nautilus-phase-evidence-gate"` trong `C:\Users\daodu\.gemini\config\hooks.json`.
3. **Evidence-Bound Completion Gate (`main.rs`, `arch_doc_sync.rs`, `rust_aerospace_ci.yml`)**:
   - Trong `execute_cicd_verification()`: Không trả `"PASS"` nếu `remote_ci_status` còn là `LOCAL_CI_PARITY_VERIFIED_PENDING_REMOTE_PUSH`.
   - Trong `execute_dbtest_verification()`: Bổ sung `"WT-20"` và `"WT-21"` vào `table_checks` live canary, cộng với đọc động `required_sql_objects` từ `task_contract.json` cho `WT-22+`.
   - Trên GitHub Actions (`rust_aerospace_ci.yml` & `arch_doc_sync.rs`): Nạp schema `.sql` thật vào Postgres/Timescale service containers (`5433`/`5434`) và chạy truy vấn `psql` thật thay vì chỉ đọc file text `.sql`.

### 2.4. Gói `H-GOV-04`: Đồng Bộ Cognitive Watchdog (`C_h`) Với `SettledStateCard` & Completion Gate
1. **Xóa bỏ hardcode `c_h_score: 0.0` ở Pass 2 (`main.rs#L4321-L4346`)**:
   - Đọc trực tiếp `c_h_score`, `verdict`, `silent_command_failures_count`, `small_slice_reads_count` từ `watchdog_cognitive_report_{wt_slug}.json` (hoặc gọi `execute_watchdog_check`) khi ghi `settled_state_card_{wt_slug}.json` ở trạng thái `CLOSED_WITH_EVIDENCE`.
2. **Bổ sung trường `watchdog_verdict` và `silent_command_failures_count` vào `SettledStateCard`**:
   - Bảo đảm `settled_state_card_wt19.json` và `settled_state_card_wt21.json` khớp 100% với `watchdog_cognitive_report_wt*.json`.
