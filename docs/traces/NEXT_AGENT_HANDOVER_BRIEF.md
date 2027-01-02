# NEXT AGENT HANDOVER BRIEF (SSOT)

| Milestone Đã Đóng | 1. Lỗi / Bug & Ma Sát (`Defects & Nuances`) | 2. Kiểm Soát Độ Lệch SSOT (`SSOT Drift & Bridges`) | 3. Hiệu Suất Token & Context (`C_h`, `S_churn`) | 4. Đề Xuất Cải Tiến Bắt Buộc Chuyển Giao Cho Agent Kế Tiếp (`Actionable Handover Directives`) |
| :--- | :--- | :--- | :--- | :--- |
| **`WT-71`** | `11` defects (`TRACE_WT71.md`). | `0` lạ (`22` Tier-3). | `C_h=0.2000`. | **`HL-068`** (`HARNESS_OS` / `HIGH`): Never Pass `--lib` (Even Combined With `--bins`) to Cargo/Nextest on Bin-Only Crates -> Nguyên nhân: `cargo nextest run --package <bin-only> --lib` (và cả `--lib --bins`) thoát lỗi `error: no library targets found` với crate chỉ có `[[bin]]` như `nautilus-rust-node`. Quy tắc: Dùng `select_mutation_cargo_target_filter` (`crates/harness-core-pure/src/mutation_policy.rs`) để truyền `--bins` khi toàn bộ crate chạm tới là bin-only và bỏ cờ target (`DefaultTargets`) khi trộn crate lib và bin-only. |
| **`WT-72`** | `47` defects (`TRACE_WT72.md`). | `0` lạ (`22` Tier-3). | `C_h=0.0500`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-73`** | `8` defects (`TRACE_WT73.md`). | `0` lạ (`24` Tier-3). | `C_h=0.0500`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-75A`** | `30` defects (`TRACE_WT75A.md`). | `0` lạ (`26` Tier-3). | `C_h=0.0500`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-75C`** | `20` defects (`TRACE_WT75C.md`). | `0` lạ (`28` Tier-3). | `C_h=0.0000`. | **LC-WT75C-01 (Windows File-Captured Subprocess I/O SSOT)**: Never use `Stdio::piped()` + blocking reader threads or `Command::output()` for Cargo/Nextest/Mutants/toolchain subprocesses on Windows because compiler helper grandchildren (`vctip.exe`, `mspdbsrv.exe`, `sccache.exe`) inherit write handles and block EOF forever. Route all long-running or toolchain subprocesses through the single canonical `crate::process_io::run_command_file_captured` with per-run `scratch_tmp_dir` file redirection and immediate parent handle clearing (`cmd.stdout(Stdio::null()).stderr(Stdio::null())` right after `spawn()`).<br>**LC-WT75C-02 (Single Canonical Function Over Convenience Wrapper)**: Avoid pairing `foo` and `foo_with_tick` as sibling `pub fn`s in Rust; expose one canonical `pub fn` with an options constructor (`FileCaptureOptions::simple(...)`) to satisfy `DUAL_PATH_WRAPPER_DRIFT` and `RC-0A`. |
| **`WT-75B`** | `17` defects (`TRACE_WT75B.md`). | `0` lạ (`28` Tier-3). | `C_h=0.1200`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-76A`** | `7` defects (`TRACE_WT76A.md`). | `0` lạ (`29` Tier-3). | `C_h=0.1200`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-76B`** | `4` defects (`TRACE_WT76B.md`). | `0` lạ (`29` Tier-3). | `C_h=0.0500`. | **LC-WT76B-01 (Deduplicate Case-Insensitive PowerShell `PSObject.Properties.Match` Lists)**: In Windows PowerShell 5.1 hooks (`.agents/hooks/*.ps1`), `PSObject.Properties.Match($name)` matches property names case-insensitively. Never include both `"Target"` and `"target"` (or `"Replacement"` and `"replacement"`) inside an additive `foreach` collector without `break`/dedup, or `Target` snippets will be duplicated and fail exact substring matching in `Test-EditTouchesInlineRustTest`. |
| **`WT-77A`** | `15` defects (`TRACE_WT77A.md`). | `0` lạ (`29` Tier-3). | `C_h=0.1200`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-77B`** | `27` defects (`TRACE_WT77B.md`). | `0` lạ (`25` Tier-3). | `C_h=0.2000`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-78A`** | `19` defects (`TRACE_WT78A.md`). | `0` lạ (`29` Tier-3). | `C_h=0.0500`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-79`** | `4` defects (`TRACE_WT79.md`). | `0` lạ (`25` Tier-3). | `C_h=0.1200`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-78C`** | `0` defects (`TRACE_WT78C.md`). | `0` lạ (`29` Tier-3). | `C_h=0.1200`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-79B`** | `15` defects (`TRACE_WT79B.md`). | `0` lạ (`32` Tier-3). | `C_h=0.1200`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-80C`** | `2` defects (`TRACE_WT80C.md`). | `0` lạ (`32` Tier-3). | `C_h=0.1200`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-80D`** | `5` defects (`TRACE_WT80D.md`). | `0` lạ (`33` Tier-3). | `C_h=0.0500`. | NO_NEW_LESSON_CANDIDATES |
| **`WT-81A`** | `15` defects (`TRACE_WT81A.md`). | `0` lạ (`33` Tier-3). | `C_h=0.2000`. | NO_NEW_LESSON_CANDIDATES |
