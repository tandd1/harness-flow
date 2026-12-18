-- sql/07_harness_closed_loop_learning.sql (WT-60, Forward-Only Idempotent DDL on :5442)
-- WT-60 Stage 1: Idempotent PostgreSQL :5442 closed-loop learning schema upgrade & backfill.
-- Widens lesson_id to VARCHAR(64) across lessons_learned, lesson_engineering_details, and
-- lesson_trade_contexts (and superseded_by on lessons_learned, the only table defining it).
-- Backfills the 24 engineering lessons (HL-001..HL-014, HL-048..HL-057) into lessons_learned and
-- lesson_engineering_details (lesson_trade_contexts stores REC-* trade lessons populated in WT-60A).
BEGIN;

DO $$
BEGIN
    IF to_regclass('harness.lessons_learned') IS NULL
       OR to_regclass('harness.lesson_engineering_details') IS NULL
       OR to_regclass('harness.lesson_trade_contexts') IS NULL THEN
        RAISE EXCEPTION '[MIGRATION_PREREQ_MISSING] Apply sql/02_harness_master_schema.sql before sql/07_harness_closed_loop_learning.sql';
    END IF;
END $$;

DROP VIEW IF EXISTS harness.v_active_lessons;

ALTER TABLE harness.lessons_learned
    ALTER COLUMN lesson_id TYPE VARCHAR(64),
    ALTER COLUMN superseded_by TYPE VARCHAR(64);
ALTER TABLE harness.lesson_engineering_details
    ALTER COLUMN lesson_id TYPE VARCHAR(64);
ALTER TABLE harness.lesson_trade_contexts
    ALTER COLUMN lesson_id TYPE VARCHAR(64);

ALTER TABLE harness.lessons_learned
    ADD COLUMN IF NOT EXISTS deprecated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS source_anchors TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS last_verified_sha VARCHAR(40),
    ADD COLUMN IF NOT EXISTS bayesian_skill_mu DOUBLE PRECISION NOT NULL DEFAULT 1500.0,
    ADD COLUMN IF NOT EXISTS bayesian_uncertainty_sigma DOUBLE PRECISION NOT NULL DEFAULT 350.0,
    ADD COLUMN IF NOT EXISTS volatility_decay DOUBLE PRECISION NOT NULL DEFAULT 0.06,
    ADD COLUMN IF NOT EXISTS last_scored_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE INDEX IF NOT EXISTS idx_harness_lessons_source_anchors
ON harness.lessons_learned USING GIN (source_anchors);

CREATE OR REPLACE VIEW harness.v_active_lessons AS
SELECT
    l.lesson_id, l.domain, l.project_id, l.category, l.severity,
    l.title, l.summary, l.rule_text, l.lesson_tier, l.effectiveness_score, l.hit_count,
    e.affected_crates, e.root_cause_class, e.remedy_recipe,
    t.strategy_id, t.symbol, t.entry_price, t.exit_price, t.direction,
    t.entry_regime, t.exit_reason, t.realized_pnl_r, t.mfe_r, t.mae_r,
    t.parameter_path, t.suggested_param_value, t.evidence_math
FROM harness.lessons_learned l
LEFT JOIN harness.lesson_engineering_details e ON l.lesson_id = e.lesson_id
LEFT JOIN harness.lesson_trade_contexts t ON l.lesson_id = t.lesson_id
WHERE l.validity_state = 'VALID';

INSERT INTO harness.lessons_learned (
    lesson_id, domain, project_id, category, severity, title, summary, rule_text,
    validity_state, lesson_tier, effectiveness_score, source_anchors
)
VALUES
('HL-001','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Isolate Harness Engine Source in D:\harness-flow','Nguyên nhân: Đặt mã nguồn bộ máy `arch_doc_sync.rs` bên trong project con (`nautilus-rust-v2`) gây lẫn lộn `git diff` và phải mở ngoại lệ `Red Line 1`.','Chuyển toàn bộ mã nguồn về `crates/nautilus-rust-harness/src/main.rs`; chặn cứng `[BOUNDARY_VIOLATION]` nếu gọi `--build-release-binary` ngoài `D:\harness-flow`.','VALID','TIER_A_HARDENED',0.95,ARRAY['arch_doc_sync.rs']),
('HL-002','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Pin Runtime Lock in .agents/harness_runtime_lock.json','Nguyên nhân: Lưu file khóa phiên bản runtime vào `configs/runtime/` của project con làm vi phạm quy tắc 5 ngăn `configs/` nghiệp vụ.','Lưu khóa phiên bản tại `.agents/harness_runtime_lock.json` và thêm chốt chặn `[FORBIDDEN_CONFIGS_SUBFOLDER]` trong `verify_workspace_directory_and_file_placement`.','VALID','TIER_A_HARDENED',0.95,ARRAY['.agents/harness_runtime_lock.json','verify_workspace_directory_and_file_placement']),
('HL-003','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Isolate Intra-Project State Sync Across Worktrees','Nguyên nhân: Ghi đè `worktree_harness_state.json` và `NEXT_AGENT_HANDOVER_BRIEF.md` của project con vào `D:\harness-flow\docs\`, nhưng quên đồng bộ sang `.worktrees\wt2..wt6`.','Dùng hàm `collect_intra_project_targets` để đồng bộ nội bộ giữa `<PROJECT_ROOT>` và `<PROJECT_ROOT>\.worktrees\wt*`, cấm ghi state project vào `D:\harness-flow`.','VALID','TIER_A_HARDENED',0.95,ARRAY['collect_intra_project_targets','crates/nautilus-rust-harness/src/learning_release.rs']),
('HL-004','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Preserve cicd_verified Across Pass-2 State Reloads','Nguyên nhân: Ở Pass 2 (`OWNER_SIGNED`) của `execute_pipeline_ssot`, biến `states` nạp lại từ đĩa làm ghi đè mất cờ `cicd_verified = true`.','Gán tường minh `states[card_idx].cicd_verified = cicd_receipt.status == "PASS"` trước khi gọi `save_worktree_states` trong `execute_pipeline_ssot`.','VALID','TIER_A_HARDENED',0.90,ARRAY['execute_pipeline_ssot','save_worktree_states']),
('HL-005','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Keep Always-On Rule Files Within Token Budget','Nguyên nhân: File quy tắc `maker_checker_policy.md` dài quá 200 dòng khi đồng bộ qua `--sync-governance` làm tổng token `Tier-0 Always-On` vượt trần.','Nén `.agents/rules/maker_checker_policy.md` xuống `<= 40 dòng` và kiểm toán tự động ngân sách Always-On bằng `audit_always_on_rules_entropy`.','VALID','TIER_A_HARDENED',0.95,ARRAY['.agents/rules/maker_checker_policy.md','audit_always_on_rules_entropy']),
('HL-006','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Route Downstream Harness Upgrades Through Escalation Inbox','Nguyên nhân: Khi phát sinh yêu cầu nâng cấp Harness cuối một Milestone ở Project con, thiếu kênh nhận bàn giao chính thức về `D:\harness-flow`.','Thiết lập hộp thư `docs/traces/HARNESS_INBOX_ESCALATIONS.md` (`--escalate-harness` & `## [HARNESS_ESCALATION]`) và tự động đóng phiếu khi build `NRH-*` mới.','VALID','TIER_A_HARDENED',0.95,ARRAY['docs/traces/HARNESS_INBOX_ESCALATIONS.md','append_harness_escalation_ticket']),
('HL-007','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Emit Post-Release Maintenance Backlog on Terminal Milestone','Nguyên nhân: Ở Milestone cuối cùng (`WT-6`), nếu còn đề xuất cải tiến hậu triển khai thì không còn `WT-7` kế tiếp để nhận bàn giao.','Cấm đóng `WT-6` nếu còn bug (`Defects > 0`); tự động xuất `docs/plans/POST_RELEASE_MAINTENANCE_BACKLOG.md` bàn giao cho `OWNER_FINAL_ACCEPTANCE & PHASE_NEXT_AGENT`.','VALID','TIER_A_HARDENED',0.90,ARRAY['sync_lessons_and_handover_from_trace']),
('HL-008','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Split Active Worktree State From Cold Archive Ledger','Nguyên nhân: File `worktree_harness_state.json` lưu trữ phẳng toàn bộ lịch sử các worktree đã đóng làm phình ngữ cảnh và lag deserialization.','Phân tách `worktree_active_state.json` và `worktree_archive_ledger.jsonl`; tự động nhận diện git branch và tạo thẻ trạng thái khi gọi `--prepare-wt`.','VALID','TIER_A_HARDENED',0.90,ARRAY['worktree_active_state.json','worktree_archive_ledger.jsonl']),
('HL-009','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Enforce Station 1 Pre-Flight Lock Before Coding','Nguyên nhân: Agent bỏ qua Station 1 (`--prepare-wt`) và nhảy thẳng vào viết code, bỏ quên Station 4 (`--close-prepare`) và không kích hoạt cờ duyệt Station 5.','Gắn chốt chặn Station 1 Pre-Flight Lock trong `run_preflight_wt` và pre-commit hook; bắt buộc có `SPEC_<WT>` và `PLAN_<WT>` hợp lệ trước khi viết code.','VALID','TIER_A_HARDENED',0.95,ARRAY['run_preflight_wt','crates/nautilus-rust-harness/src/lifecycle.rs']),
('HL-010','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Parse Codex JSONL Stream Line-by-Line in Reverse','Nguyên nhân: Khi bật cờ `--json` trên `codex exec`, stdout là chuỗi JSONL nhiều dòng (`thread.started`, `item.completed`, `turn.completed`) nên parser 1-JSON sẽ vỡ.','Luôn parse JSONL theo từng dòng từ cuối về đầu trong `c3_evaluator.rs` và tách `thread_id` để kiểm chứng ngữ cảnh độc lập (`fresh-context check`).','VALID','TIER_A_HARDENED',0.95,ARRAY['crates/nautilus-rust-harness/src/c3_evaluator.rs']),
('HL-011','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Isolate cargo-mutants Target Dir and Scope Unit Tests','Nguyên nhân: Dùng chung `%TEMP%\harness-mutants-target` gây khóa `.pdb`/`.exe` trên Windows và chạy lại E2E integration tests cho từng mutant kéo dài ~72 phút.','Luôn truyền `-- --lib` và `CARGO_TARGET_DIR` tách biệt trong `mutation_freeze_gate.rs`, sau đó dọn sạch thư mục tạm ngay khi đọc xong `outcomes.json`.','VALID','TIER_A_HARDENED',0.95,ARRAY['crates/nautilus-rust-harness/src/mutation_freeze_gate.rs']),
('HL-012','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Persist Gate History Telemetry Under Git Dir','Nguyên nhân: Ghi file runtime vào `.harness/` chưa được gitignore gây `DIRTY_WORKTREE`, còn bỏ qua khi không ignore lại làm rơi lịch sử `rubric_score` im lặng.','Lưu lịch sử cổng vào `git rev-parse --git-dir` + `/harness_state/` trong `telemetry_soak_gate.rs` để vừa vô hình với `git status` vừa fail-closed khi lỗi I/O.','VALID','TIER_A_HARDENED',0.95,ARRAY['crates/nautilus-rust-harness/src/telemetry_soak_gate.rs','record_gate_history_event']),
('HL-013','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Separate Pure Poll State Loops From Live I/O Shells','Nguyên nhân: Đặt vòng lặp retry/timeout inline bên trong hàm gọi `Command`/`docker` trực tiếp làm tỷ lệ diệt mutant của `cargo-mutants` tụt dưới `85%`.','Luôn tách state machine vòng lặp thuần (`run_soak_poll_loop` trong `runtime_soak_gate.rs`) với closure tiêm phụ thuộc để unit test diệt `>= 90%` mutant.','VALID','TIER_A_HARDENED',0.95,ARRAY['crates/nautilus-rust-harness/src/runtime_soak_gate.rs','run_soak_poll_loop']),
('HL-014','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Drain Child Process Pipes Concurrently in Watchdogs','Nguyên nhân: Spawn tiến trình con chạy dài với `Stdio::piped()` mà không đọc song song `stdout`/`stderr` sẽ gây deadlock trên bộ đệm pipe 4 KB của Windows.','Luôn spawn luồng đọc giới hạn bộ nhớ (`drain_pipe_bounded` trong `runtime_soak_gate.rs`) ngay trong RAII guard và join đầy đủ khi `finish` hoặc `Drop`.','VALID','TIER_A_HARDENED',0.95,ARRAY['crates/nautilus-rust-harness/src/runtime_soak_gate.rs','drain_pipe_bounded']),
('HL-048','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Strip Managed JSONB Keys Before Shallow Merge','Nguyên nhân: Hợp nhất trường chứng thực JSONB tùy chọn chỉ bằng toán tử `||` (`COALESCE(col, ''{}'') || EXCLUDED.col`) làm chứng chỉ cũ (`None`) tồn dư trong PG SSOT.','Luôn xóa các khóa được quản lý bằng toán tử `- ''key''` trước khi `||` trong `build_sync_worktree_card_sql` (`pg_store.rs`) để bằng chứng bị thu hồi không tồn dư.','VALID','TIER_A_HARDENED',0.95,ARRAY['crates/nautilus-rust-harness/src/pg_store.rs','build_sync_worktree_card_sql']),
('HL-049','ENGINEERING','harness-flow','HARNESS_OS','CRITICAL','Decrypt Legacy Vault Entries Before Writing New Key','Nguyên nhân: Khi di trú kho mã hóa từ dẫn xuất khóa v1 sang v2 HKDF-SHA256 + HMAC-SHA256, tạo `.vault.key` mới trước khi giải mã sẽ làm hỏng dẫn xuất v1.','Luôn giải mã toàn bộ bản ghi legacy vào bộ nhớ và ghi bản sao lưu `.bak` bất biến trước khi tạo tệp `.vault.key` mới trong `vault_crypto.rs`.','VALID','TIER_A_HARDENED',0.98,ARRAY['crates/nautilus-rust-harness/src/vault_crypto.rs']),
('HL-050','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Author SPEC YAML target_files Before --prepare-wt','Nguyên nhân: Chạy `--prepare-wt` trước khi khai báo đầy đủ YAML `target_files` trong `SPEC_WT<X>` làm `task_contract.json.allowed_paths` bị thiếu phạm vi.','Luôn soạn `SPEC_WT<X>_<TOPIC>.md` với danh sách YAML `target_files` chuẩn xác trước khi chạy `--prepare-wt <WT-X> --force-contract`.','VALID','TIER_A_HARDENED',0.95,ARRAY['extract_yaml_target_files_from_spec','crates/nautilus-rust-harness/src/pg_store.rs']),
('HL-051','ENGINEERING','harness-flow','HARNESS_OS','MEDIUM','Write Exact - NONE Under HARNESS_ESCALATION When Idle','Nguyên nhân: Ghi thêm chú thích sau `- NONE` trong mục `## [HARNESS_ESCALATION]` làm parser tạo phiếu `OPEN_NEEDS_HARNESS_BUILD` giả.','Luôn ghi chính xác `- NONE` (không kèm bình luận trong ngoặc) dưới `## [HARNESS_ESCALATION]` khi worktree không có yêu cầu nâng cấp Harness.','VALID','TIER_A_HARDENED',0.95,ARRAY['sync_lessons_and_handover_from_trace','docs/traces/HARNESS_INBOX_ESCALATIONS.md']),
('HL-052','ENGINEERING','shared','HARNESS_OS','HIGH','Resolve Release Executables via Cargo JSON Artifacts','Nguyên nhân: Hardcode đường dẫn `<repo>/target/release/<bin>` khi đóng gói gây sai tệp nhị phân khi máy cấu hình `target-dir` tùy chỉnh.','Luôn gọi `cargo build --message-format=json-render-diagnostics` và phân giải `compiler-artifact.executable` qua `parse_cargo_artifact_executable` (`learning_release.rs`).','VALID','TIER_A_HARDENED',0.95,ARRAY['crates/nautilus-rust-harness/src/learning_release.rs','parse_cargo_artifact_executable']),
('HL-053','ENGINEERING','shared','HARNESS_OS','CRITICAL','Require Explicit Opt-In Flag for Legacy Crypto Migration','Nguyên nhân: Loại bỏ định dạng mã hóa legacy mà không có cờ di trú tường minh làm gián đoạn hoặc cho phép tự động hạ cấp mật mã âm thầm.','Bắt buộc cung cấp cờ opt-in một lần (`--allow-legacy-v1-ct-tag` trong `vault_crypto.rs`), vẫn fail-closed khi dữ liệu lỗi và kiểm chứng đọc lại 100% dưới v2.','VALID','TIER_A_HARDENED',0.98,ARRAY['crates/nautilus-rust-harness/src/vault_crypto.rs']),
('HL-054','ENGINEERING','shared','HARNESS_OS','HIGH','Check git check-ignore Before Emitting Gate Receipts','Nguyên nhân: Ghi biên lai telemetry (`.harness/last_verify_receipt.json`) trong quá trình `--close-prepare` trên repo chưa gitignore gây lỗi `DIRTY_WORKTREE`.','Luôn kiểm tra `git check-ignore -q` trước khi ghi biên lai tạm trong `lifecycle.rs` để không bao giờ làm bẩn cây làm việc sạch ở các cổng hạ nguồn.','VALID','TIER_A_HARDENED',0.95,ARRAY['crates/nautilus-rust-harness/src/lifecycle.rs','write_last_verify_receipt']),
('HL-055','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Scrub NEXTEST_PROFILE Before Spawning Nested Cargo Runs','Nguyên nhân: Biến môi trường `NEXTEST_PROFILE=ci` lọt vào tiến trình con `cargo-mutants` chạy trên repo tạm không có `.config/nextest.toml`, gây lỗi baseline.','Luôn gọi `.env_remove("NEXTEST_PROFILE")` (và `HARNESS_MUTATION_*`) trong `mutation_freeze_gate.rs` trước khi spawn `cargo nextest` hoặc `cargo mutants`.','VALID','TIER_A_HARDENED',0.95,ARRAY['crates/nautilus-rust-harness/src/mutation_freeze_gate.rs','build_cargo_mutants_invocation']),
('HL-056','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Emit Non-Evictable REQUIRED_PATHS_CHECKED Manifest in C3','Nguyên nhân: Đưa `task_contract.json` đã inline vào ghi chú `OMITTED_FROM_DIFF` khiến C3 Arbiter hiểu nhầm tệp bắt buộc bị bỏ sót.','Luôn xuất bảng `=== REQUIRED_PATHS_CHECKED ===` không thể bị cắt trước `GIT_DIFF` trong `c3_evaluator.rs`, gắn nhãn `[INLINED_ABOVE]` vs `[IN_GIT_DIFF]`.','VALID','TIER_A_HARDENED',0.95,ARRAY['crates/nautilus-rust-harness/src/c3_evaluator.rs']),
('HL-057','ENGINEERING','harness-flow','HARNESS_OS','HIGH','Use Relative CARGO_TARGET_DIR=target for Parallel Mutants','Nguyên nhân: Truyền một đường dẫn `CARGO_TARGET_DIR` tuyệt đối dùng chung cho `cargo-mutants --jobs > 1` khiến các worker song song ghi đè nhị phân test của nhau.','Luôn dùng `CARGO_TARGET_DIR=target` tương đối khi `jobs > 1` trong `build_cargo_mutants_invocation` (`mutation_freeze_gate.rs`) để mỗi worker biên dịch tách biệt.','VALID','TIER_A_HARDENED',0.95,ARRAY['crates/nautilus-rust-harness/src/mutation_freeze_gate.rs','build_cargo_mutants_invocation'])
ON CONFLICT (lesson_id) DO UPDATE SET
    domain = EXCLUDED.domain, project_id = EXCLUDED.project_id, category = EXCLUDED.category,
    severity = EXCLUDED.severity, title = EXCLUDED.title, summary = EXCLUDED.summary,
    rule_text = EXCLUDED.rule_text,
    validity_state = CASE WHEN harness.lessons_learned.validity_state = 'VALID' THEN EXCLUDED.validity_state ELSE harness.lessons_learned.validity_state END,
    lesson_tier = EXCLUDED.lesson_tier, source_anchors = EXCLUDED.source_anchors, updated_at = NOW();

INSERT INTO harness.lesson_engineering_details (lesson_id, affected_crates, task_id, trace_id, root_cause_class, remedy_recipe)
VALUES
('HL-001',ARRAY['nautilus-rust-harness'],'WT-01','HARNESS_OS_LESSONS_LEDGER','BOUNDARY_VIOLATION','Keep Harness OS source exclusively in D:\harness-flow\crates\nautilus-rust-harness.'),
('HL-002',ARRAY['nautilus-rust-harness'],'WT-02','HARNESS_OS_LESSONS_LEDGER','SSOT_DRIFT','Pin runtime version in .agents/harness_runtime_lock.json instead of configs/runtime/.'),
('HL-003',ARRAY['nautilus-rust-harness'],'WT-03','HARNESS_OS_LESSONS_LEDGER','SSOT_DRIFT','Sync state only across intra-project targets via collect_intra_project_targets.'),
('HL-004',ARRAY['nautilus-rust-harness'],'WT-04','HARNESS_OS_LESSONS_LEDGER','STATE_CLOBBER','Persist cicd_verified explicitly before saving worktree state.'),
('HL-005',ARRAY['nautilus-rust-harness'],'WT-05','HARNESS_OS_LESSONS_LEDGER','CONTEXT_BLOAT','Keep Always-On rules within budget and verify via audit_always_on_rules_entropy.'),
('HL-006',ARRAY['nautilus-rust-harness'],'WT-06','HARNESS_OS_LESSONS_LEDGER','GOVERNANCE','Track cross-repo harness upgrade requests in HARNESS_INBOX_ESCALATIONS.md.'),
('HL-007',ARRAY['nautilus-rust-harness'],'WT-06','HARNESS_OS_LESSONS_LEDGER','GOVERNANCE','Generate POST_RELEASE_MAINTENANCE_BACKLOG.md on terminal milestone closure.'),
('HL-008',ARRAY['nautilus-rust-harness'],'WT-07','HARNESS_OS_LESSONS_LEDGER','CONTEXT_BLOAT','Separate active worktree state from historical archive ledgers.'),
('HL-009',ARRAY['nautilus-rust-harness'],'WT-09','HARNESS_OS_LESSONS_LEDGER','GOVERNANCE','Require --prepare-wt and --preflight-wt before writing source code.'),
('HL-010',ARRAY['nautilus-rust-harness'],'WT-58','TRACE_WT58','JSON_WIRE_PARSE','Parse Codex JSONL output line-by-line in reverse and verify thread_id.'),
('HL-011',ARRAY['nautilus-rust-harness'],'WT-58','TRACE_WT58','MUTATION_GATE','Run cargo-mutants with -- --lib and isolated target directory cleanup.'),
('HL-012',ARRAY['nautilus-rust-harness'],'WT-57','TRACE_WT57','DIRTY_WORKTREE','Persist gate history JSONL under git-dir/harness_state/ with fail-closed I/O.'),
('HL-013',ARRAY['nautilus-rust-harness'],'WT-58B','TRACE_WT58B','WEAK_TEST','Extract pure poll loops (run_soak_poll_loop) for fast deterministic mutation testing.'),
('HL-014',ARRAY['nautilus-rust-harness'],'WT-58B','TRACE_WT58B','ASYNC_IO','Drain child stdout/stderr concurrently via drain_pipe_bounded in RAII guards.'),
('HL-048',ARRAY['nautilus-rust-harness'],'WT-48','TRACE_WT48','JSONB_MERGE','Strip managed JSONB keys with `-` before `||` merge in build_sync_worktree_card_sql.'),
('HL-049',ARRAY['nautilus-rust-harness'],'WT-49','TRACE_WT49','CRYPTO_MIGRATION','Decrypt legacy vault entries and write .bak backup before writing new .vault.key.'),
('HL-050',ARRAY['nautilus-rust-harness'],'WT-50','TRACE_WT50','CONTRACT_SCOPE','Author SPEC YAML target_files before invoking --prepare-wt --force-contract.'),
('HL-051',ARRAY['nautilus-rust-harness'],'WT-51','TRACE_WT51','GOVERNANCE','Write exact `- NONE` under ## [HARNESS_ESCALATION] when no harness changes apply.'),
('HL-052',ARRAY['nautilus-rust-harness'],'WT-52','TRACE_WT52','RELEASE_BUILD','Resolve Cargo build executables from --message-format=json-render-diagnostics.'),
('HL-053',ARRAY['nautilus-rust-harness'],'WT-53','TRACE_WT53','CRYPTO_MIGRATION','Gate legacy v1 crypto migration behind explicit opt-in flag with v2 read-back.'),
('HL-054',ARRAY['nautilus-rust-harness'],'WT-54','TRACE_WT54','DIRTY_WORKTREE','Check git check-ignore -q before writing ephemeral gate receipts.'),
('HL-055',ARRAY['nautilus-rust-harness'],'WT-59','TRACE_WT59','ENV_LEAKAGE','Scrub NEXTEST_PROFILE and HARNESS_MUTATION_* env vars in child cargo commands.'),
('HL-056',ARRAY['nautilus-rust-harness'],'WT-59','TRACE_WT59','C3_AUDIT_DRIFT','Emit non-evictable REQUIRED_PATHS_CHECKED manifest before GIT_DIFF in C3 bundle.'),
('HL-057',ARRAY['nautilus-rust-harness'],'WT-59','TRACE_WT59','PARALLEL_RACE','Use relative CARGO_TARGET_DIR=target for parallel cargo-mutants workers.')
ON CONFLICT (lesson_id) DO UPDATE SET
    affected_crates = EXCLUDED.affected_crates, task_id = EXCLUDED.task_id,
    trace_id = EXCLUDED.trace_id, root_cause_class = EXCLUDED.root_cause_class,
    remedy_recipe = EXCLUDED.remedy_recipe;

COMMIT;
