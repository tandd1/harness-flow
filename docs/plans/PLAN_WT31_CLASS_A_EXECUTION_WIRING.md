---
id: PLAN_WT31_CLASS_A_EXECUTION_WIRING
spec_ref: docs/specs/SPEC_WT31_CLASS_A_EXECUTION_WIRING.md
milestone: WT-31
status: PROPOSED_CLASS_A_WIRING
created_at: 2026-12-01
updated_at: 2026-12-01
---

# KẾ HOẠCH THỰC THI `WT-31` (`PLAN_WT31_CLASS_A_EXECUTION_WIRING.md`)

- **Đặc tả kỹ thuật 1:1**: [`SPEC_WT31_CLASS_A_EXECUTION_WIRING.md`](../specs/SPEC_WT31_CLASS_A_EXECUTION_WIRING.md)
- **Worktree đích**: `D:\harness-flow\.worktrees\wt31-class-a-execution-wiring` (nhánh `feat/wt31-class-a-execution-wiring`)
- **Worktree đối tác bên Nautilus**: `D:\nautilus-rust-v2\.worktrees\wt39-class-a-invariant-wiring` (`WT-39`)

---

## Ma Trận Hạng Mục Thực Thi (`WP-A1`..`WP-A3` — Phía `D:\harness-flow`)

| Bước | Hạng Mục | File Tác Động | Lệnh Kiểm Chứng | Tiêu Chí Pass |
| :-: | :--- | :--- | :--- | :--- |
| **1** | Bổ sung `cargo fmt --check` theo `--repo-root` trong `execute_local_rust_verification_suite` (`WP-A1`) | `crates/nautilus-rust-harness/src/universal_gates.rs` | `cargo test --manifest-path D:\harness-flow\Cargo.toml` + test trên fixture drift | Chặn được repo target có formatting drift |
| **2** | Vá `LDD-A01` trong `pre_tool_guard.ps1` (canonical path containment, `..`/symlink, proposed-content secrets, worktree contract lookup, adapter `stdin/stdout` JSON) & dọn `.cloud-harness/hooks.json` (`WP-A2`) | `.agents/hooks/pre_tool_guard.ps1`, `.cloud-harness/hooks.json` | Pester / PowerShell unit tests (chặn `crates/module-a-evil/file.rs`, `..`, secret trong payload mới, missing contract) | 100% test biên boundary pass, fail-closed `exit != 0` / JSON `deny` |
| **3** | Đóng fail-open `P4` (`UNVERIFIED` khi container Down) trong `main.rs` & thêm behavioral SQL query runner cho `--dbtest-verify` (`WP-A3`) | `crates/nautilus-rust-harness/src/main.rs` | `cargo test --manifest-path D:\harness-flow\Cargo.toml` + `cargo clippy --all-targets -- -D warnings` | Container Down trả `UNVERIFIED` (không silent PASS); `--dbtest-verify` chạy query thật trong transaction rollback |
| **4** | Kiểm chứng chéo trên `D:\nautilus-rust-v2` (`WT-39`) & kiểm tra Trace/Close Gate | `docs/traces/TRACE_WT31.md`, `docs/**` | `cargo test` + `cargo clippy --all-targets -- -D warnings` + `--audit-quality WT-31` | `0` warnings, `0` skipped tests, `BLOCKED = 0` |
