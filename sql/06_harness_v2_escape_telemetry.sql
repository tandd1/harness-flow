-- =============================================================================
-- Migration: sql/06_harness_v2_escape_telemetry.sql (WT-57 — Harness v2)
-- Target DB : PostgreSQL :5442 (`nautilus_trading_v2_clean`, schema `harness`)
-- Guarantees: 100% idempotent (safe to execute 2+ times consecutively)
-- =============================================================================

BEGIN;

-- 1. Eliminate fake default rubric_score = 100 on harness.worktree_cards (`RC-0C`)
ALTER TABLE harness.worktree_cards
    ALTER COLUMN rubric_score SET DEFAULT 0;

UPDATE harness.worktree_cards
SET rubric_score = 0,
    updated_at = NOW()
WHERE lifecycle_state IN ('UNINITIALIZED', 'PREPARED_LESSONS_INJECTED')
  AND rubric_score = 100;

-- 2. Extend harness.defect_registry with stage & root-cause taxonomy (`RC-0C`)
ALTER TABLE harness.defect_registry
    ADD COLUMN IF NOT EXISTS detected_stage VARCHAR(40) NOT NULL DEFAULT 'LOCAL_AUDIT',
    ADD COLUMN IF NOT EXISTS root_cause_bucket VARCHAR(40) NOT NULL DEFAULT 'GOVERNANCE';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'defect_registry_detected_stage_check'
          AND conrelid = 'harness.defect_registry'::regclass
    ) THEN
        ALTER TABLE harness.defect_registry
            ADD CONSTRAINT defect_registry_detected_stage_check
            CHECK (
                detected_stage IN (
                    'PRE_COMMIT',
                    'LOCAL_AUDIT',
                    'MUTATION_GATE',
                    'C3_ARBITER',
                    'RUNTIME_SOAK',
                    'POST_SEAL_ESCAPE',
                    'LIVE_RUNTIME'
                )
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'defect_registry_root_cause_bucket_check'
          AND conrelid = 'harness.defect_registry'::regclass
    ) THEN
        ALTER TABLE harness.defect_registry
            ADD CONSTRAINT defect_registry_root_cause_bucket_check
            CHECK (
                root_cause_bucket IN (
                    'SSOT_DRIFT',
                    'SYNTHETIC_FALLBACK',
                    'HARDCODED_CONST',
                    'FAIL_OPEN',
                    'WEAK_TEST',
                    'UNWIRED_CODE',
                    'ASYNC_IO',
                    'GOVERNANCE'
                )
            );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_defect_registry_proj_wt_sig
    ON harness.defect_registry (project_id, wt_id, failure_signature_hash);

-- 3. Create harness.known_tech_debt isolated from In-WT defect registry (`RC-0C`)
CREATE TABLE IF NOT EXISTS harness.known_tech_debt (
    debt_id SERIAL PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL DEFAULT 'harness-flow'
        CHECK (project_id IN ('harness-flow', 'nautilus-rust-v2', 'shared')),
    file_path TEXT NOT NULL,
    category VARCHAR(64) NOT NULL DEFAULT 'TECH_DEBT',
    severity VARCHAR(16) NOT NULL DEFAULT 'P2'
        CHECK (severity IN ('P0', 'P1', 'P2', 'LOW', 'MEDIUM', 'HIGH')),
    description TEXT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'OPEN'
        CHECK (status IN ('OPEN', 'PLANNED', 'RESOLVED', 'DEFERRED')),
    planned_wt VARCHAR(32) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    CONSTRAINT uq_known_tech_debt_identity
        UNIQUE (project_id, file_path, category, description)
);

CREATE INDEX IF NOT EXISTS idx_known_tech_debt_project_status
    ON harness.known_tech_debt (project_id, status);

-- 4. Rolling 10-WT Escape Rate Scorecard View partitioned strictly by project_id (`H4`)
CREATE OR REPLACE VIEW harness.v_defect_escape_scorecard AS
WITH ranked_wts AS (
    SELECT
        wc.project_id,
        wc.wt_id,
        wc.rubric_score,
        ROW_NUMBER() OVER (
            PARTITION BY wc.project_id
            ORDER BY
                NULLIF(regexp_replace(wc.wt_id, '[^0-9]', '', 'g'), '')::INT DESC NULLS LAST,
                wc.wt_id DESC
        ) AS wt_rank
    FROM harness.worktree_cards wc
    WHERE wc.lifecycle_state = 'CLOSED_WITH_EVIDENCE'
),
rolling_10 AS (
    SELECT project_id, wt_id, rubric_score
    FROM ranked_wts
    WHERE wt_rank <= 10
),
defect_stats AS (
    SELECT
        r.project_id,
        COUNT(dr.defect_id) AS total_defects_10wt,
        COUNT(dr.defect_id) FILTER (
            WHERE dr.detected_stage IN ('POST_SEAL_ESCAPE', 'LIVE_RUNTIME')
        ) AS escaped_defects_10wt,
        COUNT(dr.defect_id) FILTER (
            WHERE dr.detected_stage IN (
                'PRE_COMMIT',
                'LOCAL_AUDIT',
                'MUTATION_GATE',
                'C3_ARBITER',
                'RUNTIME_SOAK'
            )
        ) AS caught_pre_seal_10wt
    FROM rolling_10 r
    LEFT JOIN harness.defect_registry dr
        ON dr.project_id = r.project_id AND dr.wt_id = r.wt_id
    GROUP BY r.project_id
)
SELECT
    r.project_id,
    COUNT(DISTINCT r.wt_id)::INT AS rolling_window_wts,
    ROUND(COALESCE(AVG(r.rubric_score), 0.0)::NUMERIC, 2) AS avg_rubric_score_10wt,
    COALESCE(ds.total_defects_10wt, 0)::INT AS total_defects_10wt,
    COALESCE(ds.caught_pre_seal_10wt, 0)::INT AS caught_pre_seal_10wt,
    COALESCE(ds.escaped_defects_10wt, 0)::INT AS escaped_defects_10wt,
    ROUND(
        COALESCE(
            (ds.escaped_defects_10wt::NUMERIC * 100.0)
                / NULLIF(ds.total_defects_10wt::NUMERIC, 0),
            0.0
        ),
        2
    ) AS escape_rate_pct
FROM rolling_10 r
LEFT JOIN defect_stats ds ON ds.project_id = r.project_id
GROUP BY
    r.project_id,
    ds.total_defects_10wt,
    ds.caught_pre_seal_10wt,
    ds.escaped_defects_10wt;

-- 5. Repair corrupted severity-literal title & summary rows (`HL-001..HL-009` etc.)
UPDATE harness.lessons_learned
SET
    title = CASE
        WHEN UPPER(TRIM(BOTH '`' FROM TRIM(title))) IN ('HIGH', 'MEDIUM', 'LOW', 'CRITICAL')
          OR ((length(title) - length(replace(title, '`', ''))) % 2 = 1 AND lesson_id LIKE 'HL-%') THEN
            LEFT(
                COALESCE(
                    NULLIF(
                        TRIM(
                            regexp_replace(
                                split_part(rule_text, '. ', 1),
                                '^Nguyên nhân:\s*',
                                '',
                                'i'
                            )
                        ),
                        ''
                    ),
                    lesson_id || ' — Engineering Guardrail'
                ),
                120
            )
        ELSE title
    END,
    summary = CASE
        WHEN UPPER(TRIM(BOTH '`' FROM TRIM(summary))) IN ('HIGH', 'MEDIUM', 'LOW', 'CRITICAL') THEN
            LEFT(
                COALESCE(
                    NULLIF(TRIM(rule_text), ''),
                    lesson_id || ' — Engineering Guardrail'
                ),
                320
            )
        ELSE summary
    END,
    updated_at = NOW()
WHERE UPPER(TRIM(BOTH '`' FROM TRIM(title))) IN ('HIGH', 'MEDIUM', 'LOW', 'CRITICAL')
   OR UPPER(TRIM(BOTH '`' FROM TRIM(summary))) IN ('HIGH', 'MEDIUM', 'LOW', 'CRITICAL')
   OR ((length(title) - length(replace(title, '`', ''))) % 2 = 1 AND lesson_id LIKE 'HL-%');

COMMIT;
