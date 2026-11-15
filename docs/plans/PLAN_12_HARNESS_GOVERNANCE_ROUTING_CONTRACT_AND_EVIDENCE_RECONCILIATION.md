---
id: PLAN_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION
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

# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_12` / `ESC-010` / `NRH-1.2.11`): LỘ TRÌNH 4 WORK PACKAGES (`H-GOV-01` .. `H-GOV-04`) KHẮC PHỤC SKILL ROUTING, TASK CONTRACT BINDING, HOOK/COMPLETION GATE & WATCHDOG RECONCILIATION

- **Tài liệu Đặc tả (`1:1 Symmetric Pairing`)**: [`docs/specs/SPEC_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md`](file:///D:/harness-flow/docs/specs/SPEC_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md)
- **Kế hoạch Thực thi (`1:1 Symmetric Pairing`)**: [`docs/plans/PLAN_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md`](file:///D:/harness-flow/docs/plans/PLAN_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md)
- **Bản Đối Ứng Tại Project (`D:\nautilus-rust-v2`)**: [`docs/plans/PLAN_04_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md`](file:///D:/nautilus-rust-v2/docs/plans/PLAN_04_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md)
- **Phiếu Bàn Giao (`HARNESS_INBOX_ESCALATIONS.md`)**: [`ESC-010`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md)
- **Kho thực thi chính**: `D:\harness-flow`, `D:\nautilus-rust-v2`, `C:\Users\daodu\.gemini\config`
- **Phiên bản Binary Đích**: `NRH-1.2.11`

---

## 1. Sơ Đồ Luồng Thực Thi Tuần Tự 4 Gói Công Việc (`H-GOV-01` $\to$ `H-GOV-04`)

```mermaid
flowchart LR
    HGOV01["H-GOV-01: Mandatory Skill & Plugin Routing\n(skills.json, catalog.json, plugin.json,\n13 SKILL.md frontmatters, maker_checker_policy.md)"] --> HGOV02["H-GOV-02: Prepare Gate & Task Contract Lock\n(Chặn tự sửa task_contract.json, kiểm tra task_id==wt_id,\nsửa sync_spec_worktree.py, đọc động SQL objects cho WT-22+)"]
    HGOV02 --> HGOV03["H-GOV-03: Hook & Evidence-Bound Completion Gate\n(pre_tool_guard.ps1, post_tool_lint.ps1, .cloud-harness/hooks.json,\nGlobal hooks.json, Live DB/CI Gate)"]
    HGOV03 --> HGOV04["H-GOV-04: Cognitive Watchdog Reconciliation\n(Xóa hardcode c_h_score=0.0 ở Pass 2,\nđồng bộ SettledStateCard với Watchdog Report)"]
```

---

## 2. Chi Tiết Các Gói Công Việc & Tiêu Chí Nghiệm Thu (`H-GOV-01` .. `H-GOV-04`)

| Mã WP | Mục Tiêu Trọng Tâm | Danh Sách File Trong Phạm Vi (`Allowed Paths`) | Lệnh Kiểm Chứng & Tiêu Chí Nghiệm Thu (`AC`) |
| :---: | :--- | :--- | :--- |
| **`H-GOV-01`**<br>*(Thực thi đầu tiên)* | **Sửa định tuyến Skill/Plugin, điều kiện `USE WHEN`/`SKIP WHEN` & đồng bộ Rule/MCP** | • `D:\harness-flow\.agents\skills.json`<br>• `D:\harness-flow\.agents\catalog.json`<br>• `D:\harness-flow\.agents\plugins\*\plugin.json`<br>• `D:\harness-flow\.agents\skills\*\SKILL.md`<br>• `D:\nautilus-rust-v2\.agents\skills\rust-aerospace-porting\SKILL.md`<br>• `D:\harness-flow\.agents\rules\maker_checker_policy.md`<br>• `D:\nautilus-rust-v2\.agents\rules\maker_checker_policy.md` | • `ops-harness-task-prep` được gỡ khỏi `manual_invocation_only`.<br>• `catalog.json` & 3 `plugin.json` bao phủ `crates/**`, `sql/**`, `configs/**`, `docs/{specs,plans,traces,reports}/**`.<br>• 100% `SKILL.md` có đủ `USE WHEN:` & `SKIP WHEN:`, $\le 150$ dòng, không khóa cứng `WT-1..WT-6` hay `SKIP` pure Rust.<br>• `arch_doc_sync -- --sync --verify` đạt `PASS`. |
| **`H-GOV-02`** | **Khóa Prepare Gate, chống Maker tự sửa `task_contract.json` & hỗ trợ mở rộng `WT-22+`** | • `D:\harness-flow\crates\nautilus-rust-harness\src\main.rs`<br>• `D:\harness-flow\scripts\sync_spec_worktree.py`<br>• `D:\nautilus-rust-v2\.worktrees\wt19-capital-allocation-cash-flow-hwm-config-hub\task_contract.json` | • Xóa `task_contract.json`, `docs/specs/`, `docs/plans/`, `docs/reports/` khỏi whitelist tự do trong `verify_candidate_diff_and_halt_gates`.<br>• Kiểm tra `contract.task_id == wt_id` và `contract.worktree == worktree_dir_name` (sửa `wt19/task_contract.json` về `WT-19`).<br>• Sửa `sync_spec_worktree.py` không ghi đè `task_contract.json` khi khác `task_id`.<br>• Hỗ trợ đọc động `required_sql_objects` & `verification_command_ids` từ `task_contract.json` cho `WT-22+`. |
| **`H-GOV-03`** | **Nâng cấp Hook Local/Global, CloudHarness Hook Manifest & Completion Gate** | • `D:\harness-flow\.agents\hooks\pre_tool_guard.ps1`<br>• `D:\harness-flow\.agents\hooks\post_tool_lint.ps1`<br>• `D:\nautilus-rust-v2\.cloud-harness\hooks.json`<br>• `D:\harness-flow\.cloud-harness\hooks.json`<br>• `C:\Users\daodu\.gemini\config\hooks.json`<br>• `D:\nautilus-rust-v2\crates\nautilus-rust-node\src\bin\arch_doc_sync.rs`<br>• `D:\nautilus-rust-v2\.github\workflows\rust_aerospace_ci.yml` | • `pre_tool_guard.ps1` chặn sửa `task_contract.json` và fail-closed khi JSON/task_id lỗi.<br>• `post_tool_lint.ps1` kiểm tra cú pháp/doct/anti-stub cho file `.rs`.<br>• CloudHarness MCP `hooks_list` trả về $> 0$ hooks.<br>• `--cicd-verify` không trả `PASS` khi chưa push remote; GitHub Actions nạp schema `.sql` thật vào Postgres/Timescale container trước khi chạy `--dbtest-verify`. |
| **`H-GOV-04`** | **Đồng bộ Cognitive Watchdog (`C_h`) với `SettledStateCard` & Completion Gate** | • `D:\harness-flow\crates\nautilus-rust-harness\src\main.rs`<br>• `D:\nautilus-rust-v2\docs\reports\settled_state_card_wt19.json`<br>• `D:\nautilus-rust-v2\docs\reports\settled_state_card_wt21.json` | • Xóa hardcode `c_h_score: 0.0` ở dòng `4321` & `4336` của `main.rs`.<br>• `SettledStateCard` lưu đúng `c_h_score`, `watchdog_verdict` và `silent_command_failures_count` từ `watchdog_cognitive_report_wt*.json`. |

---

## 3. Danh Sách Kiểm Tra Nghiệm Thu (`Acceptance Criteria Checklist`)

- [x] `AC-01` (**H-GOV-01**): `skills.json`, `catalog.json`, 3 `plugin.json` và toàn bộ 15 `SKILL.md` (13 tại `D:\harness-flow` + 2 tại `D:\nautilus-rust-v2`) định tuyến đầy đủ `crates/**`, có `USE WHEN:` / `SKIP WHEN:` hợp lệ, không còn mâu thuẫn tự loại trừ công việc Rust hoặc giới hạn `WT-1..WT-6`.
- [x] `AC-02` (**H-GOV-01**): `maker_checker_policy.md` ở cả 2 kho đồng bộ bảng **Mandatory Skill Routing Matrix** và đúng `workspaceId` của CloudHarness MCP (`ws_local_bvP7Sv9RZkFsxNjV5F495YOR3k7P9xBo`).
- [x] `AC-03` (**H-GOV-02**): `verify_candidate_diff_and_halt_gates()` chặn Maker tự sửa `task_contract.json`, kiểm tra `contract.task_id == wt_id`, `sync_spec_worktree.py` không ghi đè chéo `task_contract.json` khác `task_id`, và `wt19/task_contract.json` mang đúng `"task_id": "WT-19"`.
- [x] `AC-04` (**H-GOV-02 / Extensibility**): `execute_dbtest_verification()` đọc động `required_sql_objects` từ `task_contract.json` cho mọi Worktree tương lai (`WT-22+`) mà không cần sửa code Rust hay build lại binary.
- [x] `AC-05` (**H-GOV-03**): `.cloud-harness/hooks.json`, `C:\Users\daodu\.gemini\config\hooks.json`, `pre_tool_guard.ps1`, `post_tool_lint.ps1` và `rust_aerospace_ci.yml` hoạt động thực chất, không pass tĩnh.
- [x] `AC-06` (**H-GOV-04**): `SettledStateCard` giữ nguyên `c_h_score` thực tế từ `WatchdogCognitiveReport` thay vì ghi đè `0.0`.
