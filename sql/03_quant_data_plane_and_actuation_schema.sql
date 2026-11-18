-- ============================================================================
-- HARNESS OS & NAUTILUS QUANT DATA PLANE & SAFE ACTUATION DDL (SPEC_15 / PLAN_15)
-- Database: nautilus_trading_v2_clean (PostgreSQL 127.0.0.1:5442)
-- Schema: harness
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS harness;

-- 1. BẢNG MASTER MA TRẬN HIỆU CHUẨN LỊCH SỬ & ACTIVE (WP-02)
CREATE TABLE IF NOT EXISTS harness.calibration_snapshots (
    snapshot_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    matrix_kind         VARCHAR(64) NOT NULL, -- 'MARKET_STATE_HMM', 'MICROSTRUCTURE_180', 'CROSS_ASSET'
    calibrated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sample_start_ts     TIMESTAMPTZ NOT NULL,
    sample_end_ts       TIMESTAMPTZ NOT NULL,
    sample_bar_count    BIGINT NOT NULL,
    audit_hash          VARCHAR(64) NOT NULL,
    sharpe_projected    NUMERIC(8, 4),
    matrix_payload      JSONB NOT NULL,
    is_active           BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_calib_active 
ON harness.calibration_snapshots(matrix_kind, is_active);

CREATE INDEX IF NOT EXISTS idx_calib_audit_hash 
ON harness.calibration_snapshots(audit_hash);

-- 2. BẢNG CỔNG KÍCH HOẠT AN TOÀN ĐA CHIỀU (WP-03)
CREATE TABLE IF NOT EXISTS harness.safe_actuation_audit (
    audit_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    proposed_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    symbol              VARCHAR(16) NOT NULL,
    parameter_name      VARCHAR(64) NOT NULL,
    baseline_value      NUMERIC(18, 8) NOT NULL,
    proposed_value      NUMERIC(18, 8) NOT NULL,
    delta_theta_pct     NUMERIC(8, 4) NOT NULL,
    jensen_shannon_div  NUMERIC(8, 6) NOT NULL,
    replay_trade_count  INTEGER NOT NULL,
    counterfactual_wfer NUMERIC(6, 4) NOT NULL,
    baseline_max_dd     NUMERIC(8, 4) NOT NULL,
    replay_max_dd       NUMERIC(8, 4) NOT NULL,
    canary_ramp_factor  NUMERIC(4, 2) NOT NULL DEFAULT 0.25,
    decision            VARCHAR(32) NOT NULL CHECK (decision IN ('ACTUATED', 'REJECTED', 'PASSIVE_SAFE_HOLD')),
    rejection_reason    TEXT,
    ed25519_signature   VARCHAR(128)
);

CREATE INDEX IF NOT EXISTS idx_actuation_symbol 
ON harness.safe_actuation_audit(symbol, decision, proposed_at DESC);

-- 3. MỞ RỘNG BẢNG harness.lessons_learned VỚI ĐỘNG CƠ BAYESIAN TRUESKILL / GLICKO-2 (WP-04)
ALTER TABLE harness.lessons_learned 
    ADD COLUMN IF NOT EXISTS bayesian_skill_mu DOUBLE PRECISION NOT NULL DEFAULT 1500.0,
    ADD COLUMN IF NOT EXISTS bayesian_uncertainty_sigma DOUBLE PRECISION NOT NULL DEFAULT 350.0,
    ADD COLUMN IF NOT EXISTS volatility_decay DOUBLE PRECISION NOT NULL DEFAULT 0.06,
    ADD COLUMN IF NOT EXISTS last_scored_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE INDEX IF NOT EXISTS idx_harness_lessons_bayesian 
ON harness.lessons_learned(validity_state, (bayesian_skill_mu - 2 * bayesian_uncertainty_sigma) DESC);
