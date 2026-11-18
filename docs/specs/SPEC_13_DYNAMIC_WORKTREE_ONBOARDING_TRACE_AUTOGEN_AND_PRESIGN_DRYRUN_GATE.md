---
id: SPEC_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: ESC-011
status: COMPLETED_VERIFIED
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - Cargo.toml
  - docs/traces/HARNESS_INBOX_ESCALATIONS.md
  - docs/traces/ENGINEERING_LESSONS_LEDGER.md
  - AGENTS.md
  - .agents/rules/maker_checker_policy.md
  - .agents/rules/ssot-and-atlas-governance.md
  - .agents/skills/ops-harness-task-prep/SKILL.md
  - .agents/skills/harness-orchestration/SKILL.md
  - docs/specs/SPEC_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md
  - docs/plans/PLAN_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md
created_at: 2026-11-18
commit_binding: null
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_13` / `ESC-011` / `NRH-1.2.12`): CHUẨN HÓA 4 NGUYÊN TẮC BẤT BIẾN, DYNAMIC ONBOARDING CARD & TRACE TEMPLATE TRONG `--prepare-wt`, VÀ CỔNG PRE-SIGN DRY-RUN (`L-062`)

- **Tài liệu Đặc tả (`1:1 Symmetric Pairing`)**: [`docs/specs/SPEC_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md`](file:///D:/harness-flow/docs/specs/SPEC_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md)
- **Kế hoạch Thực thi (`1:1 Symmetric Pairing`)**: [`docs/plans/PLAN_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md`](file:///D:/harness-flow/docs/plans/PLAN_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md)
- **Phiếu Bàn Giao (`HARNESS_INBOX_ESCALATIONS.md`)**: [`ESC-011`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md#L27)
- **Kho thực thi**: `D:\harness-flow`, `D:\nautilus-rust-v2`
- **Phiên bản Binary Đích**: `NRH-1.2.12` (Kế thừa và thay thế `NRH-1.2.11`)
- **Trạng thái**: `IMPLEMENTED_AWAITING_VERIFICATION`

---

## 1. Bối Cảnh Thực Tế & Phân Tích Nguyên Nhân Gốc (`Root Cause Analysis`)

Trong quá trình khởi tạo và thực thi các Worktree mới phát sinh tại `nautilus-rust-v2` (từ `WT-7` đến `WT-25`), hệ thống Harness OS đã phát sinh 4 điểm nghẽn nghiêm trọng:

1. **Lỗi Bail Hardcoded Khi Chuẩn Bị Worktree Mới**:
   Lệnh `nautilus-rust-harness --prepare-wt WT-X` trước đây chỉ tìm kiếm `card` trong danh sách đã tồn tại của `worktree_harness_state.json`. Nếu Card `WT-X` chưa có trong file (hoặc file bị khởi tạo lại), binary lập tức `bail!("Unknown Worktree ID {wt_id} (expected WT-1..WT-6)")`. Đồng thời hàm `load_or_init_worktree_states` fallback về `default_worktree_cards()`, vô tình xóa sạch các Card `WT-7..WT-N` nếu file không tìm thấy tại vị trí gọi cục bộ.
2. **Thiếu Tự Động Hóa Template Trace Khiến Cổng Kiểm Toán Thất Bại**:
   Cổng `--close-prepare WT-X` (Trạm 4) yêu cầu bắt buộc phải tồn tại `docs/traces/TRACE_WT<X>.md` với đủ 6 block chuẩn (`[DECISIONS]`, `[DEFECTS_AND_BUGS_FIXED]`, `[EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]`, `[FRICTION_TAGS]`, `[LESSON_CANDIDATES]`, `[ACCOUNTABILITY_FOOTER]`). Khi tạo Worktree mới, Agent thường quên tạo file này hoặc đặt tên sai (dùng tên dài thay vì cú pháp ngắn `TRACE_WT<X>.md`), dẫn đến việc bị trượt kiểm toán ngay trước khi đóng.
3. **Lệch Quy Chuẩn Đặt Tên Không Đối Xứng (Symmetry Drift)**:
   Hiện tượng phân mảnh tên tài liệu (ví dụ: `SPEC_25_...md` nhưng plan lại là `PLAN_WT25_...md` hoặc thiếu số Worktree đồng nhất) làm đứt gãy tính liên kết 1:1 và gây khó khăn cho việc tra cứu tự động bằng máy.
4. **Bỏ Qua Bước Chạy Thử Kiểm Toán Trước Khi Báo Chủ Sở Hữu Ký (`Premature Owner Sign Call`)**:
   Agent đưa lệnh ký cho Chủ sở hữu khi chưa thực sự chạy thử `--close-prepare WT-X`. Hậu quả là Chủ sở hữu phải ký lại nhiều lần hoặc lệnh ký bị vô hiệu do trượt cổng Station 4 (thiếu attestation, thiếu trace, hoặc lỗi DO-178C).

---

## 2. Bốn (4) Nguyên Tắc Bất Biến Chuẩn Hóa Cần Cưỡng Chế

### Nguyên Tắc 1: Bắt Buộc Checklist Đăng Ký Card Tại G-1 PREPARE
Khi khởi tạo bất kỳ Worktree mới nào (`WT-X`), Agent bắt buộc phải đăng ký Card của Worktree đó vào `docs/reports/worktree_harness_state.json` trước khi làm bất kỳ thao tác nào khác:
```json
{
  "wt_id": "WT-X",
  "worktree_dir_name": "wtX-<slug>",
  "branch_name": "feat/wtX-<slug>",
  "allowed_crate_prefix": "<crates_list>",
  "requires_db_test": true,
  "lifecycle_state": "PREPARED_LESSONS_INJECTED",
  "dbtest_verified": false,
  "cicd_verified": false,
  "defects_logged": 0,
  "owner_signature_hash": "",
  "merged_main_sha": ""
}
```

### Nguyên Tắc 2: Quy Chuẩn Đặt Tên Bất Biến 1:1 Ngay Từ Đầu
- Đặc tả: `docs/specs/SPEC_WT<X>_<TOPIC>.md`
- Kế hoạch: `docs/plans/PLAN_WT<X>_<TOPIC>.md`
- Nhật ký thực thi: `docs/traces/TRACE_WT<X>.md` (Bắt buộc dùng đúng cú pháp ngắn `TRACE_WT<X>.md` kèm đủ 6 block để Harness OS nhận diện tự động).

### Nguyên Tắc 3: Nâng Cấp Binary Harness OS (`NRH-1.2.12` / `ESC-011`)
Nâng cấp lệnh `--prepare-wt WT-X` trong phiên bản `NRH-1.2.12`:
- Tự động phát hiện Git Branch và thư mục `.worktrees/wtX-*`.
- Nếu Card `WT-X` chưa tồn tại trong `worktree_harness_state.json`, tự động sinh Card với cấu trúc chuẩn từ Git Branch và hợp đồng `task_contract.json` (nếu có), loại bỏ hoàn toàn hành vi báo lỗi `Unknown Worktree ID` hoặc reset về `WT-1..WT-6`.
- Tự động sinh file template `docs/traces/TRACE_WT<X>.md` với đủ 6 khối chuẩn nếu file này chưa tồn tại.
- Đồng bộ đa điểm (`intra-project targets`) tới cả Main Repository và thư mục con của Worktree.

### Nguyên Tắc 4: Quy Tắc Pre-Sign Dry-Run Trước Khi Gửi Owner (`L-062`)
- Agent bắt buộc phải chạy thử `--close-prepare WT-X` thành công hiển thị `🛑 [AWAITING_OWNER_APPROVAL]` thì mới được phép thông báo lệnh ký cho Owner.
- Lệnh `--owner-sign WT-X` trong Harness OS bổ sung chốt chặn bảo vệ: Nếu `lifecycle_state != "READY_FOR_OWNER_SIGN"` (chưa chạy `--close-prepare`), lệnh ký sẽ fail-closed và chặn không cho ký trước khi dry-run.
- Bài học này được lưu vĩnh viễn vào `ENGINEERING_LESSONS_LEDGER.md` tại mục `L-062`.

---

## 3. Kiến Trúc Sửa Đổi Mã Nguồn (`NRH-1.2.12`)

### 3.1 Cải tiến `load_or_init_worktree_states`
- Tìm kiếm `worktree_harness_state.json` trước hết tại `repo_root`, nếu không có thì tìm tại `resolve_project_main_root(repo_root)`.
- Khi parse thành công, giữ nguyên toàn bộ mảng `Vec<WorktreeHarnessCardState>` (bao gồm cả `WT-1` đến `WT-N`).
- Tuyệt đối không tự ý ghi đè `default_worktree_cards()` nếu file đã tồn tại và chứa dữ liệu hợp lệ.

### 3.2 Tự động Onboard Card Động trong `--prepare-wt WT-X`
Khi nhận cờ `--prepare-wt <wt_id>`:
```rust
let card = if let Some(idx) = states.iter().position(|c| c.wt_id == wt_id) {
    &mut states[idx]
} else {
    // Dynamic Onboarding
    let card = discover_and_create_worktree_card(repo_root, &wt_id)?;
    states.push(card);
    states.last_mut().unwrap()
};
card.lifecycle_state = "PREPARED_LESSONS_INJECTED".to_string();
```
Hàm `discover_and_create_worktree_card`:
- Quét nhánh git hiện tại (`git branch --show-current` / `git rev-parse --abbrev-ref HEAD`).
- Quét thư mục `resolve_project_main_root(repo_root).join(".worktrees")` tìm thư mục khớp tiền tố `wt{N}-` hoặc `wt-{N}-`.
- Nếu tìm thấy, lấy tên thư mục và tên nhánh. Nếu không, tạo tên chuẩn `wt{N}-task` và `feat/wt{N}-task`.
- Đọc `task_contract.json` (nếu có) để lấy `allowed_paths` và `requires_db_test`. Nếu không có, mặc định `requires_db_test: true` và `allowed_crate_prefix: "crates/,docs/"`.

### 3.3 Tự động Tạo Template `TRACE_WT<X>.md`
- Tính slug: `wt_slug = wt_id.replace('-', "")`.
- Tên file: `TRACE_{wt_slug}.md`.
- Nếu chưa có trên đĩa, tự động ghi file template với 6 tiêu đề cấp 2 (`## [DECISIONS]`, `## [DEFECTS_AND_BUGS_FIXED]`, `## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]`, `## [FRICTION_TAGS]`, `## [LESSON_CANDIDATES]`, `## [ACCOUNTABILITY_FOOTER]`).

### 3.4 Khóa Chặn Ký Chưa Qua Dry-Run trong `--owner-sign`
- Trong khối `--owner-sign`, kiểm tra trạng thái thẻ:
  ```rust
  if card.lifecycle_state != "READY_FOR_OWNER_SIGN" && card.lifecycle_state != "OWNER_SIGNED" {
      anyhow::bail!(
          "[SIGN_BLOCKED] Worktree `{wt_id}` is in state `{}`. Agent MUST dry-run `--close-prepare {wt_id}` and verify `🛑 [AWAITING_OWNER_APPROVAL]` (Rule 4 / Lesson L-062) before requesting Owner signature!",
          card.lifecycle_state
      );
  }
  ```

---

## 4. Bằng Chứng Nghiệm Thu Cần Đạt (`Acceptance Criteria`)

1. **Biên dịch & Kiểm thử sạch sẽ**:
   - `cargo test --manifest-path crates/nautilus-rust-harness/Cargo.toml` vượt qua 100%.
   - `cargo clippy --manifest-path crates/nautilus-rust-harness/Cargo.toml --all-targets -- -D warnings` đạt 0 cảnh báo.
2. **Đóng gói Binary `NRH-1.2.12`**:
   - Nhị phân `bin/releases/NRH-1.2.12/nautilus-rust-harness.exe` được tạo, tính FNV1a-64, sinh `runtime_manifest.json`, cập nhật `rust_runtime_registry.json`.
   - Khóa runtime tự động đồng bộ sang `D:\nautilus-rust-v2\.agents\harness_runtime_lock.json`.
3. **Kiểm chứng Dynamic Onboarding & Trace Autogen**:
   - Chạy thử `--prepare-wt WT-99` trên mock/test hoặc thư mục mẫu để xác minh card mới được tạo mà không làm mất `WT-1..WT-25`, và file `TRACE_WT99.md` được sinh tự động.
4. **Kiểm chứng Cổng Pre-Sign Dry-Run**:
   - Chạy thử `--owner-sign` khi chưa chạy `--close-prepare` chứng minh bị chặn fail-closed theo đúng `L-062`.
5. **Cập nhật Governance & Sổ Cái**:
   - Cập nhật `HARNESS_INBOX_ESCALATIONS.md` chuyển `ESC-011` sang `RESOLVED_BY_NRH-1.2.12`.
   - Cập nhật bài học `L-062` vào `ENGINEERING_LESSONS_LEDGER.md` tại cả 2 kho.
   - Cập nhật `AGENTS.md` và `.agents/rules/` để ghi nhận 4 nguyên tắc bất biến.
