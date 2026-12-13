---
id: HARNESS_INBOX_ESCALATIONS
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
scope: CROSS_PLANE_ESCALATION_INBOX
status: ACTIVE
created_at: 2026-11-08
---

# HỘP THƯ NHẬN BÀN GIAO NÂNG CẤP & BUILD LẠI HARNESS (`HARNESS_INBOX_ESCALATIONS.md`)

Mọi yêu cầu sửa lỗi công cụ, bổ sung Gate/Hook, hoặc build lại Binary `NRH-*` phát sinh sau mỗi Task/Milestone từ các Project con (`D:\nautilus-rust-v2`, ...) được bàn giao tự động về bảng này (qua mục `## [HARNESS_ESCALATION]` trong `TRACE_WT<X>.md` hoặc lệnh `--escalate-harness`).
- Khi một phiếu đang ở trạng thái **`RESOLVED_BY_NRH-1.2.3`**, bộ máy sẽ nhắc/chặn ở đầu Milestone kế tiếp để Agent tại `D:\harness-flow` xử lý và chạy `--build-release-binary`.
- Ngay khi `--build-release-binary` đóng gói thành công phiên bản `NRH-*` mới vào Central Vault, mọi phiếu `RESOLVED_BY_NRH-1.2.3` sẽ tự động chuyển sang **`RESOLVED_BY_<NRH-VER>`**.

| Mã Phiếu (`ESC-ID`) | Nguồn Bàn Giao (`Project / Milestone`) | Nội Dung Lỗi Công Cụ / Đề Xuất Nâng Cấp Harness (`Issue & Action`) | Trạng Thái Xử Lý (`Status`) |
| :---: | :---: | :--- | :---: |
| **`ESC-001`** | `nautilus-rust-v2 / WT-1` | Sửa lỗi ghi đè `cicd_verified` ở Pass 2; bổ sung bắt buộc in Báo cáo 4 Mục ra chat (`L-017`) và nén `maker_checker_policy.md`. | `RESOLVED_BY_NRH-1.2.1` |
| **`ESC-002`** | `nautilus-rust-v2 / WT-1` | Tách bạch tuyệt đối mã nguồn `D:\harness-flow` vs Project con (`Thin Proxy arch_doc_sync.rs`), xóa `configs/runtime/` khỏi project con, và thêm `.codegraph` vào `ALLOWED_ROOT_DIRS`. | `RESOLVED_BY_NRH-1.2.2` |
| **`ESC-003`** | `nautilus-rust-v2 / WT-1` | Bổ sung hộp thư nhận bàn giao `HARNESS_INBOX_ESCALATIONS.md`, bàn giao cuối kỳ `WT-6` (`POST_RELEASE_MAINTENANCE_BACKLOG.md`), và chấm điểm `0..100` cho 2 vòng Learning Loop độc lập. | `RESOLVED_BY_NRH-1.2.3` |
| **`ESC-004`** | `nautilus-rust-v2 / WT-3` | Nâng cấp Harness OS lên `NRH-1.2.4`: Bắt buộc ký số Ed25519 qua ak vault (`D:\vault\vault.enc` / `D:\vault\owner_private_key.pem`) trong lệnh `--owner-sign` trước khi đóng dấu WT-3 (thay thế hoàn toàn FNV1a-64 dummy hash). | `RESOLVED_BY_NRH-1.2.4` |
| **`ESC-006`** | `nautilus-rust-v2 / WT-5` | Auto-detect Git Worktrees root (.worktrees/..) via git rev-parse --git-common-dir in resolve_project_main_root so --repo-root is not required | `RESOLVED_BY_NRH-1.2.5` |
| **`ESC-007`** | `nautilus-rust-v2 / WT-5` | Complete-seal and dbtest-verify must write attestation receipts into candidate worktree directory as well as main repo root to prevent untracked collisions and avoid manual copy steps | `RESOLVED_BY_NRH-1.2.5` |
| **`ESC-008`** | `nautilus-rust-v2 / WT-7` | Khắc phục phình to file `worktree_harness_state.json` và chống treo Agent: Triển khai Hot-Cold State Tiering (Vùng Nóng $O(1) \le 2\text{KB}$; Vùng Lạnh JSONL Archive); Dynamic Onboarding cho task phát sinh (`WT-7..WT-N`); và Station 1 Pre-Flight Lock (Hard Gate chặn biên dịch/test nếu chưa chạy `--prepare-wt` và chưa có SPEC/PLAN). | `RESOLVED_BY_NRH-1.2.6` |
| **`ESC-009`** | `nautilus-rust-v2 / WT-19` | Nâng cấp NRH-1.2.10 (`SPEC_11` / `PLAN_11` — đối xứng 1:1): (1) Chặn lùi tĩnh `PASS_STATIC_SCHEMA_ONLY` trong `--dbtest-verify` khi `requires_db_test=true`, hỗ trợ cổng `5442`/`5443` & `5433`/`5434` và chạy `BEGIN..INSERT/UPSERT..SELECT..ROLLBACK` thật trên Postgres cho `WT-1..WT-21` (gồm `portfolio_cash_flows`, `portfolio_state`, `portfolio_state_log`); (2) Nâng cấp luồng `harness flow` tích hợp 2-Tier CI/CD: Tier 1 Local CI Parity trước khi Owner ký, Tier 2 Remote GitHub Actions Attestation (`gh run list --commit <SHA>`) sau khi push thay vì chỉ đọc chuỗi tĩnh trong YAML; (3) Cưỡng chế quy tắc đặt tên đối xứng 1:1 `SPEC_<ID>_<TOPIC>.md` ⟷ `PLAN_<ID>_<TOPIC>.md`. | `RESOLVED_BY_NRH-1.2.10` |
| **`ESC-010`** | `nautilus-rust-v2 / WT-19..WT-21` | Nâng cấp NRH-1.2.11 (`SPEC_12` / `PLAN_12` & `H-GOV-01..04`): (1) Sửa định tuyến Skill/Plugin (`skills.json`, `catalog.json`, `plugin.json`, 15 `SKILL.md` frontmatters) bao phủ `crates/**` và gỡ giới hạn `WT-1..WT-6`; (2) Khóa `task_contract.json` khỏi whitelist tự sửa của Maker, kiểm tra `contract.task_id == wt_id`, sửa `sync_spec_worktree.py` chống ghi đè chéo contract, và đọc động `required_sql_objects` từ `task_contract.json` cho `WT-22+`; (3) Đăng ký `.cloud-harness/hooks.json` & Global `hooks.json`, chặn pass tĩnh CI/DBTest; (4) Xóa hardcode `c_h_score: 0.0` ở Pass 2 để đồng bộ `SettledStateCard` với `WatchdogCognitiveReport`. | `RESOLVED_BY_NRH-1.2.11` |
| **`ESC-011`** | `nautilus-rust-v2 / WT-25` | Nâng cấp NRH-1.2.12: Tự động Dynamic Onboarding cho Worktree mới (`WT-X`) trong `--prepare-wt`: nếu Card `WT-X` chưa tồn tại trong `worktree_harness_state.json`, tự động sinh Card với cấu trúc chuẩn từ Git Branch thay vì bail lỗi `Unknown Worktree ID` hoặc fallback về `default_worktree_cards()` (reset WT-1..WT-6). Tự động sinh template `TRACE_WT<X>.md` chuẩn 6 blocks nếu chưa có. Cưỡng chế quy tắc Pre-Sign Dry-Run (`L-062`) trong `--owner-sign`. | `RESOLVED_BY_NRH-1.2.12` |
| **`ESC-012`** | `nautilus-rust-v2 / WT-61` | NRH-1.4.12 flow gaps: (1) no dirty-tree/HEAD==main guard before --close-prepare/--owner-sign; (2) --close-prepare vs --pipeline Pass1 divergence; (3) unbound dbtest_verified boolean; (4) main vs worktree state drift; (5) --complete-seal omitted from should_verify_links and silent local_suite_findings drop; (6) reviewed_head_sha not checked vs HEAD, hardcoded (0,100.0) in --complete-seal, no post-sign Ed25519 tree re-verify, and HARNESS_TEST_THREADS=1 required for local CI parity | `OPEN_NEEDS_HARNESS_BUILD` |
