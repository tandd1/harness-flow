-- ============================================================================
-- HARNESS OS & NAUTILUS QUANT CLOSED-LOOP MEMORY & STATE DDL (NRH-1.2.13)
-- Specification: SPEC_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md
-- Database: nautilus_trading_v2_clean (PostgreSQL 127.0.0.1:5442)
-- Schema: harness
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS harness;

-- 1. BẢNG GỐC: harness.lessons_learned
CREATE TABLE IF NOT EXISTS harness.lessons_learned (
    lesson_id VARCHAR(32) PRIMARY KEY,
    domain VARCHAR(20) NOT NULL CHECK (domain IN ('ENGINEERING', 'QUANT_STRATEGY')),
    project_id VARCHAR(32) NOT NULL CHECK (project_id IN ('harness-flow', 'nautilus-rust-v2', 'shared')),
    category VARCHAR(32) NOT NULL,
    severity VARCHAR(16) NOT NULL DEFAULT 'MEDIUM' CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    title VARCHAR(255) NOT NULL,
    summary TEXT NOT NULL,
    rule_text TEXT NOT NULL,
    validity_state VARCHAR(16) NOT NULL DEFAULT 'VALID' CHECK (validity_state IN ('VALID', 'SUPERSEDED', 'DEPRECATED')),
    lesson_tier VARCHAR(24) NOT NULL DEFAULT 'TIER_A_HARDENED' CHECK (lesson_tier IN ('TIER_A_HARDENED', 'TIER_B_VERIFIED', 'TIER_C_CANDIDATE')),
    superseded_by VARCHAR(32) REFERENCES harness.lessons_learned(lesson_id),
    deprecation_reason TEXT,
    effectiveness_score DOUBLE PRECISION NOT NULL DEFAULT 1.0 CHECK (effectiveness_score >= 0.0 AND effectiveness_score <= 1.0),
    hit_count INTEGER NOT NULL DEFAULT 1 CHECK (hit_count >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Idempotent SSOT column alignment for databases bootstrapped from legacy 01_harness_os_services_live_schema.sql
ALTER TABLE harness.lessons_learned
    ADD COLUMN IF NOT EXISTS domain VARCHAR(20) NOT NULL DEFAULT 'ENGINEERING',
    ADD COLUMN IF NOT EXISTS project_id VARCHAR(32) NOT NULL DEFAULT 'shared',
    ADD COLUMN IF NOT EXISTS summary TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS rule_text TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS lesson_tier VARCHAR(24) NOT NULL DEFAULT 'TIER_A_HARDENED',
    ADD COLUMN IF NOT EXISTS superseded_by VARCHAR(32),
    ADD COLUMN IF NOT EXISTS deprecation_reason TEXT,
    ADD COLUMN IF NOT EXISTS effectiveness_score DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    ADD COLUMN IF NOT EXISTS hit_count INTEGER NOT NULL DEFAULT 1;

CREATE INDEX IF NOT EXISTS idx_harness_lessons_jit 
ON harness.lessons_learned (project_id, domain, validity_state, effectiveness_score DESC);

-- 2. BẢNG MỞ RỘNG CODE: harness.lesson_engineering_details
CREATE TABLE IF NOT EXISTS harness.lesson_engineering_details (
    lesson_id VARCHAR(32) PRIMARY KEY REFERENCES harness.lessons_learned(lesson_id) ON DELETE CASCADE,
    affected_crates TEXT[] NOT NULL DEFAULT '{}',
    task_id VARCHAR(32),
    trace_id VARCHAR(64),
    commit_sha VARCHAR(40),
    root_cause_class VARCHAR(48) NOT NULL,
    failing_signature TEXT,
    remedy_recipe TEXT NOT NULL,
    anti_pattern_ast JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_harness_eng_crates 
ON harness.lesson_engineering_details USING GIN (affected_crates);

-- 3. BẢNG MỞ RỘNG TRADE: harness.lesson_trade_contexts
CREATE TABLE IF NOT EXISTS harness.lesson_trade_contexts (
    lesson_id VARCHAR(32) PRIMARY KEY REFERENCES harness.lessons_learned(lesson_id) ON DELETE CASCADE,
    strategy_id VARCHAR(32) NOT NULL,
    symbol VARCHAR(32) NOT NULL,
    source_trade_id VARCHAR(64),
    source_recommendation_id VARCHAR(64),
    source_signal_id VARCHAR(64),
    
    -- Ngữ cảnh lúc vào lệnh (Entry)
    entry_ts TIMESTAMPTZ NOT NULL,
    entry_price NUMERIC(18, 8) NOT NULL CHECK (entry_price > 0),
    direction VARCHAR(10) NOT NULL CHECK (direction IN ('LONG', 'SHORT')),
    quantity NUMERIC(18, 8) NOT NULL CHECK (quantity >= 0),
    notional_usd NUMERIC(18, 2) NOT NULL CHECK (notional_usd >= 0),
    entry_reason VARCHAR(64) NOT NULL,
    entry_regime VARCHAR(32) NOT NULL,
    entry_indicators JSONB NOT NULL DEFAULT '{}'::jsonb,
    entry_gates_passed JSONB DEFAULT '{}'::jsonb,
    
    -- Ngữ cảnh lúc thoát lệnh (Exit)
    exit_ts TIMESTAMPTZ NOT NULL,
    exit_price NUMERIC(18, 8) NOT NULL CHECK (exit_price > 0),
    hold_duration_seconds BIGINT NOT NULL CHECK (hold_duration_seconds >= 0),
    exit_reason VARCHAR(32) NOT NULL,
    exit_regime VARCHAR(32) NOT NULL,
    exit_indicators JSONB DEFAULT '{}'::jsonb,
    
    -- Lợi nhuận & Vi cấu trúc thực thi
    realized_pnl_usd NUMERIC(18, 4) NOT NULL,
    realized_pnl_r DOUBLE PRECISION NOT NULL,
    mfe_r DOUBLE PRECISION NOT NULL,
    mae_r DOUBLE PRECISION NOT NULL,
    slippage_usd NUMERIC(18, 4) DEFAULT 0.0,
    commission_usd NUMERIC(18, 4) NOT NULL DEFAULT 0.0,
    
    -- Phân tích tối ưu hóa HSM8 Regret
    regret_lesson_kind VARCHAR(32) NOT NULL,
    regret_score DOUBLE PRECISION NOT NULL CHECK (regret_score >= 0.0 AND regret_score <= 1.0),
    parameter_path VARCHAR(128) NOT NULL,
    current_param_value JSONB NOT NULL DEFAULT '{}'::jsonb,
    suggested_param_value JSONB NOT NULL DEFAULT '{}'::jsonb,
    evidence_math TEXT NOT NULL,
    
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_harness_trade_lookup 
ON harness.lesson_trade_contexts (strategy_id, symbol, regret_lesson_kind);

CREATE INDEX IF NOT EXISTS idx_harness_trade_indicators 
ON harness.lesson_trade_contexts USING GIN (entry_indicators);

-- 4. VIEW TỔNG HỢP CHO JIT AGENT INJECTION: harness.v_active_lessons
CREATE OR REPLACE VIEW harness.v_active_lessons AS
SELECT 
    l.lesson_id,
    l.domain,
    l.project_id,
    l.category,
    l.severity,
    l.title,
    l.summary,
    l.rule_text,
    l.lesson_tier,
    l.effectiveness_score,
    l.hit_count,
    e.affected_crates,
    e.root_cause_class,
    e.remedy_recipe,
    t.strategy_id,
    t.symbol,
    t.entry_price,
    t.exit_price,
    t.direction,
    t.entry_regime,
    t.exit_reason,
    t.realized_pnl_r,
    t.mfe_r,
    t.mae_r,
    t.parameter_path,
    t.suggested_param_value,
    t.evidence_math
FROM harness.lessons_learned l
LEFT JOIN harness.lesson_engineering_details e ON l.lesson_id = e.lesson_id
LEFT JOIN harness.lesson_trade_contexts t ON l.lesson_id = t.lesson_id
WHERE l.validity_state = 'VALID';

-- 5. BẢNG 4: harness.worktree_cards
CREATE TABLE IF NOT EXISTS harness.worktree_cards (
    wt_id                   VARCHAR(32) NOT NULL,
    project_id              VARCHAR(32) NOT NULL DEFAULT 'nautilus-rust-v2' CHECK (project_id IN ('harness-flow', 'nautilus-rust-v2', 'shared')),
    worktree_dir_name       VARCHAR(128) NOT NULL,
    branch_name             VARCHAR(128) NOT NULL,
    allowed_crate_prefix    TEXT NOT NULL,
    requires_db_test        BOOLEAN NOT NULL DEFAULT FALSE,
    lifecycle_state         VARCHAR(64) NOT NULL,
    dbtest_verified         BOOLEAN NOT NULL DEFAULT FALSE,
    cicd_verified           BOOLEAN NOT NULL DEFAULT FALSE,
    defects_logged          INTEGER NOT NULL DEFAULT 0,
    owner_signature_hash    VARCHAR(128) DEFAULT '',
    merged_main_sha         VARCHAR(64) DEFAULT '',
    settled_state_card      JSONB DEFAULT '{}',
    watchdog_cognitive_card JSONB DEFAULT '{}',
    dbtest_canary_card      JSONB DEFAULT '{}',
    ci_attestation_card     JSONB DEFAULT '{}',
    epoch                   VARCHAR(32) NOT NULL DEFAULT 'epoch_01_wt01_wt20',
    topic                   VARCHAR(128) NOT NULL DEFAULT '',
    spec_path               TEXT NOT NULL DEFAULT '',
    plan_path               TEXT NOT NULL DEFAULT '',
    trace_path              TEXT NOT NULL DEFAULT '',
    rubric_score            INTEGER NOT NULL DEFAULT 100 CHECK (rubric_score >= 0 AND rubric_score <= 100),
    decisions_count         INTEGER NOT NULL DEFAULT 0,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (project_id, wt_id)
);

CREATE INDEX IF NOT EXISTS idx_worktree_cards_state ON harness.worktree_cards(lifecycle_state);
CREATE INDEX IF NOT EXISTS idx_worktree_cards_branch ON harness.worktree_cards(branch_name);
CREATE INDEX IF NOT EXISTS idx_worktree_cards_epoch ON harness.worktree_cards(epoch);
CREATE INDEX IF NOT EXISTS idx_worktree_cards_proj_epoch ON harness.worktree_cards(project_id, epoch);

-- 5.1 VIEW: harness.trace_registry (Chiếu từ SSOT worktree_cards phục vụ tra cứu O(1))
CREATE OR REPLACE VIEW harness.trace_registry AS
SELECT 
    wt_id,
    epoch,
    topic,
    spec_path,
    plan_path,
    trace_path,
    rubric_score,
    decisions_count,
    defects_logged AS bugs_fixed_count,
    owner_signature_hash AS owner_signature,
    merged_main_sha AS merged_sha,
    lifecycle_state,
    updated_at AS sealed_at,
    project_id
FROM harness.worktree_cards;

-- 6. BẢNG 5: harness.defect_registry
CREATE TABLE IF NOT EXISTS harness.defect_registry (
    defect_id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id              VARCHAR(32) NOT NULL DEFAULT 'nautilus-rust-v2' CHECK (project_id IN ('harness-flow', 'nautilus-rust-v2', 'shared')),
    wt_id                   VARCHAR(32) NOT NULL,
    failure_signature_hash  VARCHAR(64) NOT NULL,
    attempt_count           INTEGER NOT NULL DEFAULT 1,
    failure_class           VARCHAR(64) NOT NULL,
    last_error_summary      TEXT NOT NULL,
    resolution_status       VARCHAR(32) NOT NULL DEFAULT 'UNRESOLVED',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT defect_registry_project_wt_fkey
        FOREIGN KEY (project_id, wt_id) REFERENCES harness.worktree_cards(project_id, wt_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_defect_sig ON harness.defect_registry(failure_signature_hash);
CREATE INDEX IF NOT EXISTS idx_defect_wt ON harness.defect_registry(project_id, wt_id);

-- 7. VIEW BẢNG ĐIỂM: harness.v_learning_scorecard
CREATE OR REPLACE VIEW harness.v_learning_scorecard AS
SELECT 
    project_id,
    COUNT(*) AS total_lessons,
    COUNT(*) FILTER (WHERE lesson_tier = 'TIER_A_HARDENED') AS hardened_lessons_count,
    COUNT(*) FILTER (WHERE lesson_tier = 'TIER_B_VERIFIED') AS verified_lessons_count,
    COUNT(*) FILTER (WHERE lesson_tier = 'TIER_C_CANDIDATE') AS candidate_lessons_count,
    ROUND(AVG(effectiveness_score)::numeric, 4) AS avg_effectiveness_score,
    COUNT(*) FILTER (WHERE validity_state = 'VALID') AS active_valid_lessons,
    COUNT(*) FILTER (WHERE validity_state = 'DEPRECATED') AS deprecated_lessons,
    MAX(updated_at) AS last_compounding_timestamp
FROM harness.lessons_learned
GROUP BY project_id;

-- 8. BẢNG 6: harness.session_handovers
CREATE TABLE IF NOT EXISTS harness.session_handovers (
    handover_id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id              VARCHAR(32) NOT NULL CHECK (project_id IN ('harness-flow', 'nautilus-rust-v2', 'shared')),
    wt_id                   VARCHAR(32) NOT NULL,
    task_id                 VARCHAR(64),
    defects_count           INTEGER NOT NULL DEFAULT 0,
    verified_tier3_files    INTEGER NOT NULL DEFAULT 0,
    c_h_score               DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    directives_summary      TEXT NOT NULL,
    trace_path              VARCHAR(255),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_handovers_proj_wt ON harness.session_handovers (project_id, wt_id);
CREATE INDEX IF NOT EXISTS idx_handovers_created ON harness.session_handovers (created_at DESC);

-- 9. BẢNG 7: harness.task_execution_ledger
CREATE TABLE IF NOT EXISTS harness.task_execution_ledger (
    task_id                 VARCHAR(64) PRIMARY KEY,
    project_id              VARCHAR(32) NOT NULL CHECK (project_id IN ('harness-flow', 'nautilus-rust-v2', 'shared')),
    wt_id                   VARCHAR(32),
    task_title              VARCHAR(255) NOT NULL,
    risk_lane               VARCHAR(24) NOT NULL DEFAULT 'standard',
    objective               TEXT NOT NULL,
    lifecycle_state         VARCHAR(64) NOT NULL,
    commit_sha              VARCHAR(40),
    files_changed_count     INTEGER DEFAULT 0,
    test_suite_passed       BOOLEAN DEFAULT FALSE,
    owner_sign_hash         VARCHAR(128) DEFAULT '',
    execution_time_seconds  INTEGER DEFAULT 0,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tasks_proj_wt ON harness.task_execution_ledger (project_id, wt_id);
CREATE INDEX IF NOT EXISTS idx_tasks_lifecycle ON harness.task_execution_ledger (lifecycle_state);

