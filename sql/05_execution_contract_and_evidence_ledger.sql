-- ============================================================================
-- HARNESS OS EXECUTION CONTRACT & AC EVIDENCE LEDGER (NRH-1.3.1)
-- Specification: SPEC_19_EXECUTION_CONTRACT_AND_VERIFIABLE_GOVERNANCE_GATE.md
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS harness;

CREATE TABLE IF NOT EXISTS harness.execution_contracts (
    work_package_id VARCHAR(32) PRIMARY KEY,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT' 
        CHECK (status IN ('DRAFT', 'LOCKED', 'ACCEPTED', 'ACCEPTED_WITH_DEFERRED_FINDINGS', 'BLOCKED', 'REJECTED')),
    allowed_source_files JSONB NOT NULL DEFAULT '[]'::jsonb,
    permitted_dependencies JSONB NOT NULL DEFAULT '[]'::jsonb,
    impact_analysis TEXT,
    locked_by VARCHAR(64) NOT NULL,
    locked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at TIMESTAMPTZ,
    terminal_state_rationale TEXT
);

CREATE TABLE IF NOT EXISTS harness.ac_verifications (
    work_package_id VARCHAR(32) NOT NULL REFERENCES harness.execution_contracts(work_package_id) ON DELETE CASCADE,
    ac_id VARCHAR(32) NOT NULL,
    description TEXT NOT NULL,
    target_file VARCHAR(255) NOT NULL,
    verification_method VARCHAR(32) NOT NULL 
        CHECK (verification_method IN (
            'automated_test', 'reproducing_regression_test', 'api_schema_validation', 
            'database_readback', 'ui_dom_render', 'structural_lint', 'doct_link_verify'
        )),
    verification_command TEXT NOT NULL,
    expected_exit_code INTEGER NOT NULL DEFAULT 0,
    evidence_path VARCHAR(255) NOT NULL,
    evidence_sha256 VARCHAR(64),
    status VARCHAR(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'PASSED', 'FAILED', 'DEFERRED')),
    verified_at TIMESTAMPTZ,
    PRIMARY KEY (work_package_id, ac_id)
);

CREATE INDEX IF NOT EXISTS idx_ac_verifications_status 
ON harness.ac_verifications(work_package_id, status);

CREATE OR REPLACE VIEW harness.v_unverified_ac_audit AS
SELECT 
    c.work_package_id,
    c.status AS contract_status,
    v.ac_id,
    v.target_file,
    v.verification_method,
    v.verification_command,
    v.evidence_path
FROM harness.execution_contracts c
JOIN harness.ac_verifications v ON c.work_package_id = v.work_package_id
WHERE v.status != 'PASSED' OR v.evidence_sha256 IS NULL;
