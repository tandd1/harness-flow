# SSOT, CODE ATLAS & MULTI-AGENT GOVERNANCE POLICY (`ssot-and-atlas-governance.md`)

Quy tắc quản trị cưỡng chế (`Always-On`) cho `D:\harness-flow`.

## 1. Quy Tắc Test Suite & Anti-Junk Gate
- Unit test nằm trong `#[cfg(test)] mod tests` cuối file `.rs`; integration test nằm trong `crates/<crate>/tests/<name>_test.rs`. Cấm đặt file `test_*.rs` rời trong `src/` hoặc hậu tố rác (`_v2.rs`, `_new.rs`, `_temp.rs`, `_copy.rs`, `_old.rs`).
- Bổ sung case vào test hiện hữu trước khi tạo file test mới; cấm tuyệt đối `Orphan Production Code`, `Self-Fulfilling Mocks`, `Assertion-free Probes`.
- Tuân thủ **Red-Green Protocol**: chứng minh bug fail trước khi sửa và `cargo test` + `clippy` pass (`exit 0`) sau khi sửa.

## 2. Reuse-First & Zero Redundant Files
- Trước khi tạo file/struct mới, bắt buộc tra cứu **CodeGraph** (`codegraph_explore`) và **Graphify** (`graphify query`). Nếu đã tồn tại, mở rộng trực tiếp file canonical hiện hữu.
- Chỉ tạo file mới khi nằm trong `task_contract.json.allowed_paths`. File nháp/script tạm bắt buộc đặt ngoài repo tại `<appDataDir>/brain/<conversation-id>/scratch/`.

## 3. 6 Thư Mục `docs/` Bất Biến & Đặt Tên Đối Xứng 1:1
Chỉ lưu tài liệu trong 6 thư mục con chữ thường của `docs/` (cấm tạo `docs/Specs/`, `docs/Traces/`, `docs/Stories/`):

| Thư mục SSOT | Quy tắc đặt tên chuẩn |
| :--- | :--- |
| `docs/specs/` | `SPEC_<NN>_<TOPIC>.md` hoặc `SPEC_<WT_ID>_<TOPIC>.md` (khớp 1:1 với `PLAN`) |
| `docs/plans/` | `PLAN_<NN>_<TOPIC>.md` hoặc `PLAN_<WT_ID>_<TOPIC>.md` (cấm lệch chỉ số với `SPEC`) |
| `docs/architecture/` | `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, `<NN>_<TOPIC>.md`, `dossiers/*_DOSSIER.md` |
| `docs/decisions/` | `ADR_<NNN>_<TITLE>.md` |
| `docs/traces/` | `TRACE_<WT_ID>.md` đủ 6 block DO-178C (`DECISIONS`, `DEFECTS_AND_BUGS_FIXED`, `EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION`, `FRICTION_TAGS`, `LESSON_CANDIDATES`, `ACCOUNTABILITY_FOOTER`) |
| `docs/reports/` | `<report>.json`, `REPORT_<TOPIC>.md` (receipts runtime lưu JSONB trên PostgreSQL `:5442`, không commit receipt rời rác) |

## 4. 6 Trụ Cột, ICD 5 Tầng & Phân Vai Maker–Checker
- **6 Trụ cột (`P1..P6`)**: DB Schema & Storage, Domain Models & State Machines, Strategy & Gate Logic, API & Wire Contracts, Security & Capability Boundaries, Runtime & Workers.
- **5 Tầng Aerospace ICD (`L1..L5`)**: `L1_AST` (CodeGraph/Graphify), `L2_CONTAINER_ENV` (Docker/env), `L3_DB_SCHEMA` (PostgreSQL `:5442` / TimescaleDB `:5443` live schema), `L4_JSON_WIRE` (payload parity), `L5_FAIL_CLOSED` (cấm nuốt lỗi trả giá trị giả). Nếu phát hiện lệch thực tế so với Spec $\to$ **HALT (`[SPEC_AMENDMENT_REQUIRED]`)**.
- **Breaking Change**: Nếu `d=1 WILL BREAK` ở caller upstream $\to$ HALT báo Owner.
- **Phân vai Orchestrator / Worker / C3 Arbiter**: Tuân thủ [`.agents/rules/maker_checker_policy.md`](maker_checker_policy.md) và [`.agents/rules/token-efficiency.md`](token-efficiency.md).
- **Bộ nhớ lịch sử**: Tra cứu bài học lặp lại qua PostgreSQL `:5442` (`harness.lessons_learned`) và `chat_history_list` trước khi phân tích lại lỗi cũ.

## 5. Git Workflow, Clean Main & 4-Tier Worktree Slicing
- **Clean Main**: Nhánh `main` luôn sạch; mọi sửa đổi code/schema/binary phải chạy trong worktree cô lập `.worktrees/<wt>` sinh qua `harness-rust.cmd --prepare-wt <WT-ID>`.
- **4-Tier Slicing**: Tái sử dụng junction cho `.codegraph`/`graphify-out`; không copy toàn bộ `bin/releases/` hay archive vào worktree.
- **Atomic Commits & Zero Secrets**: Commit theo Conventional Commits; mọi mật khẩu/DSN chỉ qua env/Vault (`***`), không hardcode.
- **Additive-Only Spec Sync**: Khi cập nhật Spec/Plan, đồng bộ cả Main và Worktree theo phép hội (không tự ý xóa yêu cầu đã duyệt).
