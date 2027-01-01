-- ============================================================================
-- HARNESS OS 4-STATE ESCALATIONS LIFECYCLE SSOT DDL (`WT-80B` / `RC-5`)
-- Specification: SPEC_WT80B_SHIFT_LEFT_LINT_ESCALATIONS_AND_RELEASE_PROVENANCE.md
-- Database: nautilus_trading_v2_clean (PostgreSQL 127.0.0.1:5442)
-- Schema: harness
-- Invariants:
--   * Strictly additive 1 table + 1 index + 1 view; 0 edits to legacy tables
--   * Enforces FK `REFERENCES harness.project_registry(project_id)` (sql/08 convention)
--   * Enforces 4-state machine: OPEN -> ASSIGNED_TO_WT -> VERIFIED_IN_SEAL -> RELEASED_RESOLVED
--   * Idempotent across repeated executions (`L5_FAIL_CLOSED`)
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS harness;

CREATE TABLE IF NOT EXISTS harness.escalations (
    esc_id              VARCHAR(32) PRIMARY KEY
                        CHECK (esc_id ~ '^ESC-[0-9]{3,6}$'),
    project_id          VARCHAR(32) NOT NULL
                        REFERENCES harness.project_registry(project_id),
    source_wt           VARCHAR(32) NOT NULL DEFAULT '',
    severity            VARCHAR(8) NOT NULL DEFAULT 'P1'
                        CHECK (severity IN ('P0', 'P1', 'P2')),
    title               TEXT NOT NULL
                        CHECK (length(trim(title)) > 0),
    details             TEXT NOT NULL DEFAULT '',
    state               VARCHAR(24) NOT NULL DEFAULT 'OPEN'
                        CHECK (state IN (
                            'OPEN',
                            'ASSIGNED_TO_WT',
                            'VERIFIED_IN_SEAL',
                            'RELEASED_RESOLVED'
                        )),
    assigned_wt         VARCHAR(32),
    verified_wt         VARCHAR(32),
    verified_commit_sha VARCHAR(64),
    released_in         VARCHAR(64),
    deferred_reason     TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_escalations_assigned_wt CHECK (
        state <> 'ASSIGNED_TO_WT'
        OR (assigned_wt IS NOT NULL AND length(trim(assigned_wt)) > 0)
    ),
    CONSTRAINT chk_escalations_verified_seal CHECK (
        state <> 'VERIFIED_IN_SEAL'
        OR (
            verified_wt IS NOT NULL
            AND length(trim(verified_wt)) > 0
            AND verified_commit_sha IS NOT NULL
            AND verified_commit_sha ~ '^[0-9a-fA-F]{7,40}$'
        )
    ),
    CONSTRAINT chk_escalations_released CHECK (
        state <> 'RELEASED_RESOLVED'
        OR (released_in IS NOT NULL AND length(trim(released_in)) > 0)
    )
);

CREATE INDEX IF NOT EXISTS idx_harness_escalations_state_sev
    ON harness.escalations (state, severity, project_id);

CREATE OR REPLACE FUNCTION harness.enforce_escalation_state_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'IMMUTABLE_ESCALATION_DELETE_FORBIDDEN: Escalation % cannot be deleted',
            OLD.esc_id
            USING ERRCODE = '22023';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'OPEN' THEN
            RAISE EXCEPTION
                'ILLEGAL_ESCALATION_INITIAL_STATE: Escalation % must start in OPEN (got %)',
                NEW.esc_id, NEW.state
                USING ERRCODE = '22023';
        END IF;
        IF NEW.verified_wt IS NOT NULL
            OR NEW.verified_commit_sha IS NOT NULL
            OR NEW.released_in IS NOT NULL
        THEN
            RAISE EXCEPTION
                'ILLEGAL_ESCALATION_INITIAL_PROVENANCE: Escalation % cannot pre-populate seal/release provenance on INSERT',
                NEW.esc_id
                USING ERRCODE = '22023';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.esc_id IS DISTINCT FROM OLD.esc_id
        OR NEW.project_id IS DISTINCT FROM OLD.project_id
        OR NEW.source_wt IS DISTINCT FROM OLD.source_wt
        OR NEW.created_at IS DISTINCT FROM OLD.created_at
    THEN
        RAISE EXCEPTION
            'IMMUTABLE_ESCALATION_IDENTITY: Escalation % identity columns cannot be modified',
            OLD.esc_id
            USING ERRCODE = '22023';
    END IF;

    IF OLD.state = 'RELEASED_RESOLVED' THEN
        RAISE EXCEPTION
            'IMMUTABLE_ESCALATION_RELEASED: Escalation % is terminal RELEASED_RESOLVED and cannot be modified',
            OLD.esc_id
            USING ERRCODE = '22023';
    END IF;

    IF OLD.state = 'VERIFIED_IN_SEAL' THEN
        IF NEW.verified_wt IS DISTINCT FROM OLD.verified_wt
            OR NEW.verified_commit_sha IS DISTINCT FROM OLD.verified_commit_sha
            OR NEW.assigned_wt IS DISTINCT FROM OLD.assigned_wt
            OR NEW.severity IS DISTINCT FROM OLD.severity
        THEN
            RAISE EXCEPTION
                'IMMUTABLE_ESCALATION_SEAL_PROVENANCE: Escalation % sealed provenance cannot be modified after VERIFIED_IN_SEAL',
                OLD.esc_id
                USING ERRCODE = '22023';
        END IF;
    END IF;

    IF NEW.state IS DISTINCT FROM OLD.state THEN
        IF NOT (
            (OLD.state = 'OPEN' AND NEW.state = 'ASSIGNED_TO_WT')
            OR (OLD.state = 'ASSIGNED_TO_WT' AND NEW.state = 'VERIFIED_IN_SEAL')
            OR (OLD.state = 'VERIFIED_IN_SEAL' AND NEW.state = 'RELEASED_RESOLVED')
        ) THEN
            RAISE EXCEPTION
                'ILLEGAL_ESCALATION_STATE_TRANSITION: Escalation % cannot transition from % to %',
                OLD.esc_id, OLD.state, NEW.state
                USING ERRCODE = '22023';
        END IF;
        IF OLD.state = 'ASSIGNED_TO_WT'
            AND NEW.state = 'VERIFIED_IN_SEAL'
            AND NEW.verified_wt IS DISTINCT FROM OLD.assigned_wt
        THEN
            RAISE EXCEPTION
                'ILLEGAL_ESCALATION_SEAL_WT_MISMATCH: Escalation % verified_wt (%) must match assigned_wt (%)',
                OLD.esc_id, NEW.verified_wt, OLD.assigned_wt
                USING ERRCODE = '22023';
        END IF;
    END IF;

    IF NEW.state IN ('OPEN', 'ASSIGNED_TO_WT')
        AND (
            NEW.verified_wt IS NOT NULL
            OR NEW.verified_commit_sha IS NOT NULL
            OR NEW.released_in IS NOT NULL
        )
    THEN
        RAISE EXCEPTION
            'ILLEGAL_ESCALATION_PREMATURE_PROVENANCE: Escalation % cannot set seal/release columns in state %',
            OLD.esc_id, NEW.state
            USING ERRCODE = '22023';
    END IF;

    IF NEW.state = 'VERIFIED_IN_SEAL' AND NEW.released_in IS NOT NULL THEN
        RAISE EXCEPTION
            'ILLEGAL_ESCALATION_PREMATURE_PROVENANCE: Escalation % cannot set released_in before RELEASED_RESOLVED',
            OLD.esc_id
            USING ERRCODE = '22023';
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER trg_harness_escalations_state_transition
    BEFORE INSERT OR UPDATE OR DELETE ON harness.escalations
    FOR EACH ROW
    EXECUTE FUNCTION harness.enforce_escalation_state_transition();

CREATE OR REPLACE VIEW harness.v_open_harness_escalations AS
SELECT
    esc_id,
    project_id,
    source_wt,
    severity,
    title,
    details,
    state,
    assigned_wt,
    verified_wt,
    verified_commit_sha,
    released_in,
    deferred_reason,
    created_at,
    updated_at
FROM harness.escalations
WHERE state <> 'RELEASED_RESOLVED'
ORDER BY
    CASE severity WHEN 'P0' THEN 0 WHEN 'P1' THEN 1 ELSE 2 END,
    created_at ASC,
    esc_id ASC;
