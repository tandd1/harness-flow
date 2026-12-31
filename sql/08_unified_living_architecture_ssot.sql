-- ============================================================================
-- HARNESS OS UNIFIED LIVING ARCHITECTURE SSOT & MULTI-PROJECT REGISTRY DDL
-- Specification: SPEC_WT75A_UNIFIED_LIVING_ARCHITECTURE_SSOT_CORE.md
-- Database: nautilus_trading_v2_clean (PostgreSQL 127.0.0.1:5442)
-- Schema: harness
-- Invariants:
--   * Strictly 3 new tables + 2 new views; 0 column changes on 17 legacy tables
--   * Preserves VARCHAR(32) on project_id so 5 pre-existing views remain untouched
--   * Idempotent across repeated executions; L5_FAIL_CLOSED retired_wt constraint
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS harness;

-- 1. MULTI-PROJECT REGISTRY (replaces 8 hardcoded project_id IN (...) CHECKs)
CREATE TABLE IF NOT EXISTS harness.project_registry (
    project_id      VARCHAR(32) PRIMARY KEY
                    CHECK (project_id ~ '^[a-z0-9][a-z0-9_-]{1,31}$'),
    language_stack  VARCHAR(24) NOT NULL DEFAULT 'rust'
                    CHECK (language_stack IN ('rust', 'python', 'ts', 'go', 'polyglot')),
    status          VARCHAR(16) NOT NULL DEFAULT 'ACTIVE'
                    CHECK (status IN ('ACTIVE', 'ARCHIVED')),
    last_synced_sha VARCHAR(64),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed canonical baseline projects idempotently BEFORE attaching FKs
INSERT INTO harness.project_registry (project_id, language_stack, status)
VALUES
    ('harness-flow', 'rust', 'ACTIVE'),
    ('nautilus-rust-v2', 'rust', 'ACTIVE'),
    ('shared', 'polyglot', 'ACTIVE')
ON CONFLICT (project_id) DO NOTHING;

-- Replace the 8 hardcoded project_id CHECK constraints with FKs to project_registry
DO $$
DECLARE
    rec RECORD;
BEGIN
    FOR rec IN
        SELECT * FROM (VALUES
            ('defect_registry',       'defect_registry_project_id_check',       'fk_defect_registry_project_id'),
            ('known_tech_debt',       'known_tech_debt_project_id_check',       'fk_known_tech_debt_project_id'),
            ('lessons_learned',       'lessons_learned_project_id_check',       'fk_lessons_learned_project_id'),
            ('otel_trace_summaries',  'otel_trace_summaries_project_id_check',  'fk_otel_trace_summaries_project_id'),
            ('security_audit_events', 'security_audit_events_project_id_check', 'fk_security_audit_events_project_id'),
            ('session_handovers',     'session_handovers_project_id_check',     'fk_session_handovers_project_id'),
            ('task_execution_ledger', 'task_execution_ledger_project_id_check', 'fk_task_execution_ledger_project_id'),
            ('worktree_cards',        'worktree_cards_project_id_check',        'fk_worktree_cards_project_id')
        ) AS t(tbl_name, check_name, fk_name)
    LOOP
        IF to_regclass('harness.' || rec.tbl_name) IS NOT NULL THEN
            EXECUTE format(
                'ALTER TABLE harness.%I DROP CONSTRAINT IF EXISTS %I',
                rec.tbl_name, rec.check_name
            );

            IF NOT EXISTS (
                SELECT 1
                FROM pg_constraint c
                JOIN pg_class cl ON c.conrelid = cl.oid
                JOIN pg_namespace ns ON cl.relnamespace = ns.oid
                WHERE ns.nspname = 'harness'
                  AND cl.relname = rec.tbl_name
                  AND c.conname = rec.fk_name
            ) THEN
                EXECUTE format(
                    'ALTER TABLE harness.%I ADD CONSTRAINT %I FOREIGN KEY (project_id) REFERENCES harness.project_registry(project_id)',
                    rec.tbl_name, rec.fk_name
                );
            END IF;
        END IF;
    END LOOP;
END $$;

-- 2. AUTHORITATIVE ARCHITECTURE NODES (Code AST + PG :5442 + Timescale :5443 + Configs + Tombstones)
CREATE TABLE IF NOT EXISTS harness.architecture_nodes (
    project_id        VARCHAR(32) NOT NULL
                      REFERENCES harness.project_registry(project_id),
    node_key          VARCHAR(255) NOT NULL,
    node_kind         VARCHAR(24) NOT NULL
                      CHECK (node_kind IN (
                          'RUST_MODULE', 'DB_TABLE', 'DB_VIEW', 'DB_MATVIEW',
                          'CONFIG_FILE', 'CONTAINER', 'WORKFLOW_FLOW', 'SPEC_DOC'
                      )),
    storage_engine    VARCHAR(20) NOT NULL DEFAULT 'none'
                      CHECK (storage_engine IN (
                          'none', 'postgres_5442', 'timescale_5443',
                          'redis_6389', 'sqlite', 'other'
                      )),
    pillar            VARCHAR(64),
    source_path       TEXT NOT NULL,
    status            VARCHAR(16) NOT NULL DEFAULT 'ACTIVE'
                      CHECK (status IN ('ACTIVE', 'ARCHIVED', 'SUPERSEDED', 'DROPPED')),
    introduced_wt     VARCHAR(32),
    retired_wt        VARCHAR(32),
    superseded_by_key VARCHAR(255),
    archive_reason    TEXT,
    source_hash       VARCHAR(64) NOT NULL,
    last_commit_sha   VARCHAR(64) NOT NULL,
    metadata          JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (project_id, node_key),
    CONSTRAINT chk_arch_nodes_retired_wt_fail_closed
        CHECK (status = 'ACTIVE' OR (retired_wt IS NOT NULL AND length(trim(retired_wt)) > 0))
);

CREATE INDEX IF NOT EXISTS idx_arch_nodes_project_status
    ON harness.architecture_nodes (project_id, status);

CREATE INDEX IF NOT EXISTS idx_arch_nodes_project_engine_kind
    ON harness.architecture_nodes (project_id, storage_engine, node_kind);

-- 3. AUTHORITATIVE ARCHITECTURE EDGES (Dynamic Mermaid & Archify Graph SSOT)
CREATE TABLE IF NOT EXISTS harness.architecture_edges (
    project_id      VARCHAR(32) NOT NULL
                    REFERENCES harness.project_registry(project_id),
    from_node_key   VARCHAR(255) NOT NULL,
    to_node_key     VARCHAR(255) NOT NULL,
    edge_kind       VARCHAR(24) NOT NULL
                    CHECK (edge_kind IN (
                        'CALLS', 'READS_DB', 'WRITES_DB',
                        'DEPENDS_ON_VIEW', 'FOREIGN_KEY', 'SUPERSEDES', 'CONFIGURES'
                    )),
    evidence_path   TEXT NOT NULL,
    last_commit_sha VARCHAR(64) NOT NULL,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (project_id, from_node_key, to_node_key, edge_kind),
    CONSTRAINT fk_arch_edges_from_node
        FOREIGN KEY (project_id, from_node_key)
        REFERENCES harness.architecture_nodes (project_id, node_key) ON DELETE CASCADE,
    CONSTRAINT fk_arch_edges_to_node
        FOREIGN KEY (project_id, to_node_key)
        REFERENCES harness.architecture_nodes (project_id, node_key) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_arch_edges_project_active
    ON harness.architecture_edges (project_id, is_active);

-- 3b. AUTHORITATIVE ARCHITECTURE COLUMNS (WT-79A Boundary 2 Column-Level DB SSOT)
CREATE TABLE IF NOT EXISTS harness.architecture_columns (
    project_id       VARCHAR(32) NOT NULL
                     REFERENCES harness.project_registry(project_id),
    table_node_key   VARCHAR(255) NOT NULL,
    column_name      VARCHAR(128) NOT NULL,
    data_type        VARCHAR(128) NOT NULL,
    is_nullable      BOOLEAN NOT NULL DEFAULT TRUE,
    ordinal_position INTEGER NOT NULL CHECK (ordinal_position >= 1),
    source_path      TEXT NOT NULL,
    last_commit_sha  VARCHAR(64) NOT NULL,
    is_active        BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (project_id, table_node_key, column_name),
    CONSTRAINT fk_arch_columns_table_node
        FOREIGN KEY (project_id, table_node_key)
        REFERENCES harness.architecture_nodes (project_id, node_key) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_arch_columns_project_table
    ON harness.architecture_columns (project_id, table_node_key, is_active);

-- 4. VIEW 1: ARCHIVED / SUPERSEDED / DROPPED TOMBSTONES WITH REPLACEMENT PATH
CREATE OR REPLACE VIEW harness.v_archived_tombstones AS
SELECT
    n.project_id,
    n.node_key,
    n.node_kind,
    n.storage_engine,
    n.pillar,
    n.source_path,
    n.status,
    n.introduced_wt,
    n.retired_wt,
    n.superseded_by_key,
    repl.source_path AS replacement_source_path,
    n.archive_reason,
    n.last_commit_sha,
    n.updated_at
FROM harness.architecture_nodes n
LEFT JOIN harness.architecture_nodes repl
    ON repl.project_id = n.project_id
   AND repl.node_key = n.superseded_by_key
WHERE n.status <> 'ACTIVE';

-- 5. VIEW 2: HSM8 & ENGINEERING STALE LESSON CANDIDATES ANCHORED TO TOMBSTONES
CREATE OR REPLACE VIEW harness.v_hsm8_stale_lesson_candidates AS
SELECT DISTINCT
    l.lesson_id,
    l.domain,
    l.project_id AS lesson_project_id,
    l.category,
    l.severity,
    l.title,
    l.validity_state,
    n.project_id AS node_project_id,
    n.node_key,
    n.node_kind,
    n.storage_engine,
    n.source_path,
    n.status AS node_status,
    n.retired_wt,
    n.superseded_by_key,
    n.archive_reason,
    n.project_id AS project_id
FROM harness.lessons_learned l
JOIN harness.architecture_nodes n
    ON (l.project_id = n.project_id OR l.project_id = 'shared')
WHERE l.validity_state = 'VALID'
  AND n.status <> 'ACTIVE'
  AND EXISTS (
      SELECT 1
      FROM unnest(COALESCE(l.source_anchors, ARRAY[]::TEXT[])) AS a(anchor)
      WHERE length(trim(a.anchor)) > 0
        AND (
            lower(trim(a.anchor)) = lower(n.source_path)
            OR lower(trim(a.anchor)) = lower(n.node_key)
            OR (
                position(':' IN n.node_key) > 0
                AND length(split_part(n.node_key, ':', 2)) > 0
                AND lower(trim(a.anchor)) = lower(split_part(n.node_key, ':', 2))
            )
            OR (
                position(':' IN n.node_key) > 0
                AND position('.' IN split_part(n.node_key, ':', 2)) > 0
                AND length(split_part(split_part(n.node_key, ':', 2), '.', 2)) > 0
                AND lower(trim(a.anchor)) = lower(split_part(split_part(n.node_key, ':', 2), '.', 2))
            )
        )
  );
