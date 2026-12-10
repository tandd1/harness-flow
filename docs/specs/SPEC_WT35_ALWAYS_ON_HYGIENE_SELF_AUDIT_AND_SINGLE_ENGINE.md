---
id: SPEC_WT35_ALWAYS_ON_HYGIENE_SELF_AUDIT_AND_SINGLE_ENGINE
module: nautilus-rust-harness, governance, hooks
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-35
status: DRAFT_AWAITING_OWNER_APPROVAL
created_at: 2026-12-09
updated_at: 2026-12-09
---

# ĐẶC TẢ KỸ THUẬT `WT-35` — HARNESS-FLOW ALWAYS-ON HYGIENE, SELF-AUDIT & SINGLE-ENGINE CONSOLIDATION

## 1. Sự Thật Kỹ Thuật Đã Đo Đạc Tại `D:\harness-flow` (`G-1 DISCOVER`)
1. **Always-On Tier-0 bloat gấp `2.2x` trần (`~17,918 / 8,000` tokens)**:
   - `AGENTS.md` (`14.3 KB`) + 7 file `.agents/rules/*.md` (`ssot-and-atlas-governance.md` `20.4 KB`, `anti-patchwork-and-symmetry.md` `11.4 KB`, `token-efficiency.md` `8.8 KB`...) đang chứa nhiều luật legacy của `nautilus-v2` Python (`pytest`, `ruff`, port `5432/5433`, `orchestrator_guard.py`, `V7/V11`).
2. **Self-Audit đang bị tắt cho chính `harness-flow`**:
   - Tại `crates/nautilus-rust-harness/src/main.rs#L9357-L9367` và `#L1109`, khi `project_id == "harness-flow"`, chương trình bỏ qua `verify_workspace_directory_and_file_placement`, `audit_context_and_skill_taxonomy`, và `audit_code_hygiene_and_safety_boundaries`.
3. **Mâu thuẫn tài liệu & trạng thái root/worktrees tồn đọng**:
   - `CLAUDE.md#L9` cấm `import_trace.py` trong khi `AGENTS.md#L54` chỉ dẫn chạy `python tools/harness/import_trace.py docs/Traces/...` (viết hoa sai chuẩn `docs/traces/`).
   - `task_contract.json` kẹt ở `WT-34` (trỏ nhầm `forbidden_paths` sang `nautilus-rust-node`), trong khi `TASK_STATE_CARD.txt` kẹt ở `WT-29`.
   - `README.md` chỉ là stub 2 dòng (`30 bytes`); 4 worktree `.worktrees/wt31..wt34` vẫn còn tồn đọng diff CRLF trên `maker_checker_policy.md`; `harness/config/rust_runtime_registry.json` đang modified chưa chốt; `reports/WT-30/` untracked.
4. **Dual-Engine Split-Brain & Legacy Bloat**:
   - Song song `harness.cmd` (`harness.ps1`, `NHR-1.3.38`, SQLite `harness.db` rỗng `0` dòng ở 8/9 bảng) vs `harness-rust.cmd` (`NRH-1.4.7`, Rust + PostgreSQL `:5442`).
   - `~2.5 MB` Python legacy (`tools/harness/`, `scripts/`, `harness/src/`) và `bin/releases/` tích 30 phiên bản (`~96.3 MB`).
5. **Khoảng trống Maker–Checker & Hooks**:
   - `execute_pipeline_ssot` (`main.rs#L4774-L5150`) chưa yêu cầu `reviewer_attestation_receipt` độc lập trước khi cho phép `\vault\sign` ở Risk Lane cao.
   - `.cloud-harness/hooks.json` chưa đăng ký `post_tool` (dù `.agents/hooks/post_tool_lint.ps1` đã có sẵn); `pre_tool_guard.ps1` hardcode `$ManagedRoots = @("D:/nautilus-rust-v2", "D:/harness-flow")` (bỏ sót `D:/ldap-hrm-sync`), và **bug thực tế phát hiện trong `WT-50`**: `pre_tool_guard.ps1#L288-L302` chưa parse mảng `toolArgs.Edits[].Replacement` khi gọi `edit_file(Edits=...)`, khiến `$ProposedContent` rỗng và fallback quét toàn bộ file trên đĩa gây báo giả `ZERO_SECRETS_LEAK` trên `main.rs`.
6. **Khả năng chạy Parallel/AFK & Monolith `main.rs` (`11,609` dòng)**:
   - `scripts/bin/dispatch-wt.ps1` hardcode `D:\nautilus-rust-v2`, `wt1..wt7` và chặn bởi `Read-Host`.
   - `crates/nautilus-rust-harness/src/main.rs` (`11,609` dòng) cần tách module và gỡ hardcode riêng `nautilus-rust-v2` khỏi `probe_bounded_runtime_status`.

---

## 2. Phân Tầng Triển Khai (`P0` → `P1` → `P2`)
- **`P0` (Ưu tiên cao nhất — Khôi phục vệ sinh & tự kiểm soát)**:
  1. Dọn sạch trạng thái tồn đọng (`wt31..wt34` sau kiểm tra không mất commit, `reports/WT-30/`, đồng bộ `TASK_STATE_CARD.txt`, viết `README.md` thật).
  2. Rút gọn `.agents/rules/*.md` (trừ file `IMMUTABLE_ROOT_BOUNDARY` bàn giao patch cho Owner) + sửa mâu thuẫn `CLAUDE.md` vs `AGENTS.md` → đưa Always-On về `< 6,000` tokens.
  3. Gỡ bypass self-audit cho `project_id == "harness-flow"` trong `crates/nautilus-rust-harness/src/main.rs` với profile chuẩn của Harness OS (không bắt buộc 5 thư mục trading của `nautilus-rust-v2`).
- **`P1` (Single-Engine, C3 Reviewer Gate & Hooks)**:
  1. Chuyển hướng/deprecate `harness.cmd` sang `harness-rust.cmd`; dọn/tỉa `bin/releases/` giữ tối đa 3 bản gần nhất; tách danh mục Python legacy cần archive.
  2. Bổ sung kiểm tra `reviewer_attestation_receipt` (Independent Reviewer / C3 Arbiter) trong `execute_pipeline_ssot` cho Risk Lane cao.
  3. Đấu nối `post_tool_lint.ps1` trong `.cloud-harness/hooks.json` và đọc `$ManagedRoots` động từ `harness/config/rust_runtime_registry.json`.
- **`P2` (Parallel/AFK & Refactor Monolith)**:
  1. Nâng cấp `scripts/bin/dispatch-wt.ps1` hỗ trợ `--repo`, `--wt-id`, `--risk-lane`, `--non-interactive`.
  2. Tách `crates/nautilus-rust-harness/src/main.rs` thành các module theo domain và gỡ hardcode `nautilus-rust-v2` trong `probe_bounded_runtime_status`.

---

## 3. Ranh Giới An Toàn (`L5_FAIL_CLOSED`)
1. **Không phá vỡ `D:\nautilus-rust-v2`**: Sau mỗi thay đổi trên `harness-flow`, bắt buộc chạy smoke check `arch_doc_sync -- --sync --verify` trên `D:\nautilus-rust-v2` để chứng minh tương thích ngược 100%.
2. **Không tự xóa commit chưa merge**: Trước khi `git worktree remove` các worktree `wt31..wt34`, bắt buộc kiểm tra `git log main..<branch>` trống.
3. **Không vượt rào `IMMUTABLE_ROOT_BOUNDARY`**: Các file `AGENTS.md`, `.agents/rules/ssot-and-atlas-governance.md`, `task_contract.json` do Owner duyệt/cập nhật theo patch chuẩn.
