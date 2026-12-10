---
id: PLAN_WT35_ALWAYS_ON_HYGIENE_SELF_AUDIT_AND_SINGLE_ENGINE
module: nautilus-rust-harness, governance, hooks
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-35
status: DRAFT_AWAITING_OWNER_APPROVAL
target_files:
  - docs/specs/SPEC_WT35_ALWAYS_ON_HYGIENE_SELF_AUDIT_AND_SINGLE_ENGINE.md
  - docs/plans/PLAN_WT35_ALWAYS_ON_HYGIENE_SELF_AUDIT_AND_SINGLE_ENGINE.md
  - README.md
  - CLAUDE.md
  - .agents/rules/anti-patchwork-and-symmetry.md
  - .agents/rules/token-efficiency.md
  - .agents/rules/context-hygiene.md
  - .agents/rules/maker_checker_policy.md
  - .agents/hooks/pre_tool_guard.ps1
  - .cloud-harness/hooks.json
  - crates/nautilus-rust-harness/src/main.rs
  - scripts/bin/dispatch-wt.ps1
created_at: 2026-12-09
updated_at: 2026-12-09
commit_binding: pending
---

# KẾ HOẠCH THỰC THI `WT-35` (`PLAN_WT35_ALWAYS_ON_HYGIENE_SELF_AUDIT_AND_SINGLE_ENGINE.md`)

- **Đặc tả 1:1**: [`SPEC_WT35_ALWAYS_ON_HYGIENE_SELF_AUDIT_AND_SINGLE_ENGINE.md`](../specs/SPEC_WT35_ALWAYS_ON_HYGIENE_SELF_AUDIT_AND_SINGLE_ENGINE.md)
- **Trạng thái**: `DRAFT_AWAITING_OWNER_APPROVAL` (Thực hiện theo thứ tự `P0` $\to$ `P1` $\to$ `P2` sau khi hoàn tất `P0` của `nautilus-rust-v2`).

---

## 1. Checklist Thực Thi (`T001` $\to$ `T008`)

| Bước | Gói | Thành Phần Đích | Hành Động Cụ Thể | Tiêu Chuẩn Nghiệm Thu |
| :--- | :---: | :--- | :--- | :--- |
| **`T001`** | `P0` | `.worktrees/wt31..wt34`, `reports/WT-30/`, `harness/config/rust_runtime_registry.json` | Kiểm tra `git log main..<branch>` cho 4 worktree cũ; chỉ gỡ worktree đã merge đủ commit; dọn `reports/WT-30/`; đồng bộ `TASK_STATE_CARD.txt`; tạo worktree sạch `WT-35`. | `git worktree list` sạch; không mất bất kỳ commit nào. |
| **`T002`** | `P0` | `.agents/rules/*.md`, `CLAUDE.md`, `README.md` + Patch cho Owner (`AGENTS.md`, `ssot-and-atlas-governance.md`) | Xóa tham chiếu Python legacy (`pytest`, `ruff`, `5432/5433`, `import_trace.py`), hợp nhất shim, viết `README.md` chính xác; xuất patch rút gọn `AGENTS.md` + `ssot-and-atlas-governance.md` để Always-On `< 6,000` tokens. | Always-On `< 6,000` tokens; 0 mâu thuẫn `CLAUDE.md` vs `AGENTS.md`. |
| **`T003`** | `P0` | `crates/nautilus-rust-harness/src/main.rs` | Gỡ bypass self-audit cho `project_id == "harness-flow"` (`#L9357-L9367`, `#L1109`) với luật phù hợp kiến trúc Harness OS; thêm unit test xác nhận self-audit chạy thật. | `cargo test` PASS + `harness-rust.cmd --sync --verify` chạy thật trên `D:\harness-flow` và `D:\nautilus-rust-v2`. |
| **`T004`** | `P1` | `harness.cmd`, `bin/releases/`, `tools/harness/` | Gắn chuyển hướng/deprecate `harness.cmd` $\to$ `harness-rust.cmd`; lập danh sách tỉa `bin/releases/` (giữ 3 bản `NRH-*` mới nhất) & archive Python legacy sau khi Owner xác nhận. | Không còn split-brain SQLite/Python; `harness-rust.cmd` PASS trên cả 2 repo. |
| **`T005`** | `P1` | `crates/nautilus-rust-harness/src/main.rs` | Thêm kiểm tra `reviewer_attestation_receipt` (Independent Reviewer / C3 Arbiter) trong `execute_pipeline_ssot` cho Risk Lane cao trước khi mở `\vault\sign`. | Unit test chứng minh thiếu receipt bị chặn Fail-Closed (`DENY`), đủ receipt mới cho ký. |
| **`T006`** | `P1` | `.cloud-harness/hooks.json`, `.agents/hooks/pre_tool_guard.ps1` | Đấu nối `post_tool_lint.ps1` vào `hooks.json`; đọc `$ManagedRoots` động từ `rust_runtime_registry.json` (bao gồm `D:/ldap-hrm-sync`). | Test dry-run `pre_tool_guard.ps1` PASS trên cả 3 repo đăng ký. |
| **`T007`** | `P2` | `scripts/bin/dispatch-wt.ps1` | Gỡ hardcode `D:\nautilus-rust-v2` / `wt1..wt7` / `Read-Host`; thêm tham số `--repo`, `--wt-id`, `--risk-lane`, `--non-interactive`. | Chạy dry-run không cần nhập tay (AFK-ready). |
| **`T008`** | `P2` | `crates/nautilus-rust-harness/src/*.rs` | Tách `main.rs` (`11,609` dòng) theo domain (`cli_router`, `pg_ssot`, `pipeline_ssot`, `runtime_probe`, `doct_auditor`) và gỡ hardcode riêng `nautilus-rust-v2`. | `cargo clippy -- -D warnings`, `cargo test --workspace`, và smoke check trên `D:\nautilus-rust-v2` PASS 100%. |

---

## 2. Hành Động Riêng Của Owner (`IMMUTABLE_ROOT_BOUNDARY`)
- Áp patch rút gọn cho `D:\harness-flow\AGENTS.md`, `D:\harness-flow\.agents\rules\ssot-and-atlas-governance.md`, và `D:\harness-flow\task_contract.json` (bị chặn sửa tự động bởi `pre_tool_guard.ps1`).
