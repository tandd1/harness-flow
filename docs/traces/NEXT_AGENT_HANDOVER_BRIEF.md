# NEXT AGENT HANDOVER BRIEF (SSOT)

| Milestone Đã Đóng | 1. Lỗi / Bug & Ma Sát (`Defects & Nuances`) | 2. Kiểm Soát Độ Lệch SSOT (`SSOT Drift & Bridges`) | 3. Hiệu Suất Token & Context (`C_h`, `S_churn`) | 4. Đề Xuất Cải Tiến Bắt Buộc Chuyển Giao Cho Agent Kế Tiếp (`Actionable Handover Directives`) |
| :--- | :--- | :--- | :--- | :--- |
| **`WT-71`** | `11` defects (`TRACE_WT71.md`). | `0` lạ (`22` Tier-3). | `C_h=0.2000`. | **`HL-068`** (`HARNESS_OS` / `HIGH`): Never Pass `--lib` (Even Combined With `--bins`) to Cargo/Nextest on Bin-Only Crates -> Nguyên nhân: `cargo nextest run --package <bin-only> --lib` (và cả `--lib --bins`) thoát lỗi `error: no library targets found` với crate chỉ có `[[bin]]` như `nautilus-rust-node`. Quy tắc: Dùng `select_mutation_cargo_target_filter` (`crates/harness-core-pure/src/mutation_policy.rs`) để truyền `--bins` khi toàn bộ crate chạm tới là bin-only và bỏ cờ target (`DefaultTargets`) khi trộn crate lib và bin-only. |
| **`WT-72`** | `47` defects (`TRACE_WT72.md`). | `0` lạ (`22` Tier-3). | `C_h=0.0500`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-73`** | `8` defects (`TRACE_WT73.md`). | `0` lạ (`24` Tier-3). | `C_h=0.0500`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-75A`** | `30` defects (`TRACE_WT75A.md`). | `0` lạ (`26` Tier-3). | `C_h=0.0500`. | NO_NEW_LESSON_CANDIDATES |
