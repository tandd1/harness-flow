--
-- PostgreSQL database dump
--

\restrict Fl3I6AFZNnvul8FMNUinI0A0SWJRBmm8EAnTDFGq0HjsLrYX9GPLcQKfaghH7h1

-- Dumped from database version 14.22 (Debian 14.22-1.pgdg13+1)
-- Dumped by pg_dump version 14.22 (Debian 14.22-1.pgdg13+1)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: harness; Type: SCHEMA; Schema: -; Owner: -
--

CREATE SCHEMA harness;


--
-- Name: SCHEMA harness; Type: COMMENT; Schema: -; Owner: -
--

COMMENT ON SCHEMA harness IS 'Harness OS durable trace database.';


--
-- Name: ops; Type: SCHEMA; Schema: -; Owner: -
--

CREATE SCHEMA ops;


--
-- Name: fn_sync_work_artifact_state(); Type: FUNCTION; Schema: harness; Owner: -
--

CREATE FUNCTION harness.fn_sync_work_artifact_state() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.lifecycle_state IS DISTINCT FROM OLD.lifecycle_state AND NEW.state IS NOT DISTINCT FROM OLD.state THEN
            NEW.state := NEW.lifecycle_state;
        ELSIF NEW.state IS DISTINCT FROM OLD.state AND NEW.lifecycle_state IS NOT DISTINCT FROM OLD.lifecycle_state THEN
            NEW.lifecycle_state := NEW.state;
        END IF;
    ELSE -- INSERT
        IF NEW.lifecycle_state IS NOT NULL AND (NEW.state IS NULL OR NEW.state = 'PLANNED') THEN
            NEW.state := NEW.lifecycle_state;
        ELSIF NEW.state IS NOT NULL AND (NEW.lifecycle_state IS NULL OR NEW.lifecycle_state = 'PLANNED') THEN
            NEW.lifecycle_state := NEW.state;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;


--
-- Name: prevent_ledger_modification(); Type: FUNCTION; Schema: harness; Owner: -
--

CREATE FUNCTION harness.prevent_ledger_modification() RETURNS trigger
    LANGUAGE plpgsql
    AS $$BEGIN RAISE EXCEPTION 'CANONICAL_LEDGER_IMMUTABILITY_VIOLATION: UPDATE, DELETE, or TRUNCATE operations are strictly forbidden on harness.canonical_ledger.'; END;$$;


--
-- Name: prevent_worm_record_modification(); Type: FUNCTION; Schema: harness; Owner: -
--

CREATE FUNCTION harness.prevent_worm_record_modification() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION 'WORM_STORAGE_VIOLATION: Table % is strictly append-only (SEC Rule 17a-4 / ISO 27040 / NASA-STD-8739.8B). UPDATE and DELETE operations are forbidden.', TG_TABLE_NAME
        USING ERRCODE = '55000';
    RETURN NULL;
END;
$$;


--
-- Name: runtime_ack_projection_event_v2(bigint, uuid); Type: FUNCTION; Schema: harness; Owner: -
--

CREATE FUNCTION harness.runtime_ack_projection_event_v2(p_event_id bigint, p_claim_token uuid) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'harness'
    AS $$
DECLARE rows_updated INT;
BEGIN
    IF p_event_id IS NULL THEN RAISE EXCEPTION 'p_event_id must not be NULL'; END IF;
    IF p_claim_token IS NULL THEN RAISE EXCEPTION 'p_claim_token must not be NULL'; END IF;

    UPDATE harness.projection_outbox
    SET processed_at     = clock_timestamp(),
        claim_token      = NULL,
        claimed_by       = NULL,
        claimed_at       = NULL,
        claim_expires_at = NULL
    WHERE event_id       = p_event_id
      AND claim_token    = p_claim_token
      AND processed_at   IS NULL
      AND dead_lettered_at IS NULL;

    GET DIAGNOSTICS rows_updated = ROW_COUNT;
    RETURN rows_updated > 0;
END;
$$;


--
-- Name: runtime_claim_projection_batch_v2(integer, uuid, text); Type: FUNCTION; Schema: harness; Owner: -
--

CREATE FUNCTION harness.runtime_claim_projection_batch_v2(p_limit integer, p_claim_token uuid, p_worker_id text) RETURNS TABLE(event_id bigint, aggregate_type character varying, aggregate_id character varying, event_type character varying, event_kind text, payload_schema_version text, payload jsonb, occurred_at timestamp with time zone, claim_token uuid, failure_count integer)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'harness'
    AS $$
DECLARE
    v_head_id      BIGINT;
    v_head_status  TEXT;
BEGIN
    -- Input validation
    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 100 THEN
        RAISE EXCEPTION 'p_limit must be between 1 and 100, got %', p_limit;
    END IF;
    IF p_claim_token IS NULL THEN
        RAISE EXCEPTION 'p_claim_token must not be NULL';
    END IF;
    IF p_worker_id IS NULL OR length(trim(p_worker_id)) = 0 THEN
        RAISE EXCEPTION 'p_worker_id must not be empty';
    END IF;
    IF length(p_worker_id) > 500 THEN
        RAISE EXCEPTION 'p_worker_id too long (max 500 chars), got %', length(p_worker_id);
    END IF;

    -- Find head-of-line: minimum unresolved event
    SELECT
        o.event_id,
        CASE
            WHEN o.dead_lettered_at IS NOT NULL THEN 'DEAD_LETTER'
            WHEN o.claim_expires_at IS NOT NULL
                 AND o.claim_expires_at > clock_timestamp() THEN 'LEASED'
            WHEN o.next_attempt_at IS NOT NULL
                 AND o.next_attempt_at > clock_timestamp() THEN 'BACKOFF'
            ELSE 'ELIGIBLE'
        END
    INTO v_head_id, v_head_status
    FROM harness.projection_outbox o
    WHERE o.processed_at IS NULL
    ORDER BY o.event_id ASC
    LIMIT 1;

    -- No unresolved events
    IF v_head_id IS NULL THEN
        RETURN;
    END IF;

    -- Head-of-line blocking: any blocked head stops the entire stream
    IF v_head_status != 'ELIGIBLE' THEN
        RETURN;
    END IF;

    -- Claim eligible events starting from head
    RETURN QUERY
    WITH candidates AS (
        SELECT o.event_id
        FROM harness.projection_outbox o
        WHERE o.processed_at IS NULL
          AND o.dead_lettered_at IS NULL
          AND (o.claim_expires_at IS NULL OR o.claim_expires_at < clock_timestamp())
          AND (o.next_attempt_at IS NULL OR o.next_attempt_at <= clock_timestamp())
          AND o.event_id >= v_head_id
        ORDER BY o.event_id ASC
        LIMIT p_limit
        FOR UPDATE SKIP LOCKED
    )
    UPDATE harness.projection_outbox o
    SET claim_token      = p_claim_token,
        claimed_by       = p_worker_id,
        claimed_at       = clock_timestamp(),
        claim_expires_at = clock_timestamp() + INTERVAL '2 minutes'
    FROM candidates
    WHERE o.event_id = candidates.event_id
    RETURNING
        o.event_id, o.aggregate_type, o.aggregate_id,
        o.event_type, o.event_kind, o.payload_schema_version,
        o.payload, o.occurred_at, o.claim_token, o.failure_count;
END;
$$;


--
-- Name: runtime_dead_letter_projection_event_v2(bigint, uuid, text); Type: FUNCTION; Schema: harness; Owner: -
--

CREATE FUNCTION harness.runtime_dead_letter_projection_event_v2(p_event_id bigint, p_claim_token uuid, p_error text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'harness'
    AS $$
DECLARE rows_updated INT;
BEGIN
    IF p_event_id IS NULL THEN RAISE EXCEPTION 'p_event_id must not be NULL'; END IF;
    IF p_claim_token IS NULL THEN RAISE EXCEPTION 'p_claim_token must not be NULL'; END IF;

    UPDATE harness.projection_outbox
    SET failure_count    = failure_count + 1,
        last_error       = left(COALESCE(p_error, ''), 2000),
        dead_lettered_at = clock_timestamp(),
        claim_token      = NULL,
        claimed_by       = NULL,
        claimed_at       = NULL,
        claim_expires_at = NULL
    WHERE event_id       = p_event_id
      AND claim_token    = p_claim_token
      AND processed_at   IS NULL
      AND dead_lettered_at IS NULL;

    GET DIAGNOSTICS rows_updated = ROW_COUNT;
    RETURN rows_updated > 0;
END;
$$;


--
-- Name: runtime_extend_projection_lease_v2(uuid, text, integer); Type: FUNCTION; Schema: harness; Owner: -
--

CREATE FUNCTION harness.runtime_extend_projection_lease_v2(p_claim_token uuid, p_worker_id text, p_extension_secs integer DEFAULT 120) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'harness'
    AS $$
DECLARE rows_extended INT;
BEGIN
    IF p_claim_token IS NULL THEN RAISE EXCEPTION 'p_claim_token must not be NULL'; END IF;
    IF p_worker_id IS NULL OR length(trim(p_worker_id)) = 0 THEN
        RAISE EXCEPTION 'p_worker_id must not be empty';
    END IF;
    IF p_extension_secs IS NULL OR p_extension_secs < 1 OR p_extension_secs > 600 THEN
        RAISE EXCEPTION 'p_extension_secs must be 1-600, got %', p_extension_secs;
    END IF;

    UPDATE harness.projection_outbox
    SET claim_expires_at = clock_timestamp() + (p_extension_secs || ' seconds')::INTERVAL
    WHERE claim_token     = p_claim_token
      AND claimed_by      = p_worker_id
      AND processed_at    IS NULL
      AND dead_lettered_at IS NULL
      AND claim_expires_at > clock_timestamp();

    GET DIAGNOSTICS rows_extended = ROW_COUNT;
    RETURN rows_extended;
END;
$$;


--
-- Name: runtime_nack_projection_event_v2(bigint, uuid, text, integer); Type: FUNCTION; Schema: harness; Owner: -
--

CREATE FUNCTION harness.runtime_nack_projection_event_v2(p_event_id bigint, p_claim_token uuid, p_error text, p_backoff_seconds integer DEFAULT 30) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'harness'
    AS $$
DECLARE rows_updated INT;
BEGIN
    IF p_event_id IS NULL THEN RAISE EXCEPTION 'p_event_id must not be NULL'; END IF;
    IF p_claim_token IS NULL THEN RAISE EXCEPTION 'p_claim_token must not be NULL'; END IF;
    IF p_backoff_seconds IS NULL OR p_backoff_seconds < 0 OR p_backoff_seconds > 3600 THEN
        RAISE EXCEPTION 'p_backoff_seconds must be 0-3600, got %', p_backoff_seconds;
    END IF;

    UPDATE harness.projection_outbox
    SET failure_count    = failure_count + 1,
        last_error       = left(COALESCE(p_error, ''), 2000),
        next_attempt_at  = clock_timestamp() + (p_backoff_seconds || ' seconds')::INTERVAL,
        claim_token      = NULL,
        claimed_by       = NULL,
        claimed_at       = NULL,
        claim_expires_at = NULL
    WHERE event_id       = p_event_id
      AND claim_token    = p_claim_token
      AND processed_at   IS NULL
      AND dead_lettered_at IS NULL;

    GET DIAGNOSTICS rows_updated = ROW_COUNT;
    RETURN rows_updated > 0;
END;
$$;


--
-- Name: trg_projection_outbox_event_id_default(); Type: FUNCTION; Schema: harness; Owner: -
--

CREATE FUNCTION harness.trg_projection_outbox_event_id_default() RETURNS trigger
    LANGUAGE plpgsql
    AS $_$
BEGIN
    IF NEW.event_id IS NULL OR NEW.event_id !~ '^[0-9]+$' THEN
        NEW.event_id := nextval('harness.projection_outbox_event_id_seq')::text;
    END IF;
    RETURN NEW;
END;
$_$;


--
-- Name: validate_vnext_task_state_transition(); Type: FUNCTION; Schema: harness; Owner: -
--

CREATE FUNCTION harness.validate_vnext_task_state_transition() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.current_state IS DISTINCT FROM NEW.current_state THEN
        IF OLD.current_state = 'COMPLETED' THEN
            RAISE EXCEPTION 'ILLEGAL_STATE_TRANSITION: Task % is in terminal state COMPLETED and cannot transition to % (INV-16)',
                OLD.task_id, NEW.current_state USING ERRCODE = '22023';
        END IF;

        IF OLD.current_state IN ('BOOTSTRAPPED', 'DRAFT') AND NEW.current_state IN ('READY_FOR_OWNER_REVIEW', 'CLOSED_WITH_EVIDENCE', 'COMPLETED') THEN
            RAISE EXCEPTION 'ILLEGAL_STATE_TRANSITION: Cannot jump directly from % to % for task % (INV-16 bypass prevention)',
                OLD.current_state, NEW.current_state, OLD.task_id USING ERRCODE = '22023';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;


--
-- Name: vnext_prevent_binding_mutation(); Type: FUNCTION; Schema: harness; Owner: -
--

CREATE FUNCTION harness.vnext_prevent_binding_mutation() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION 'DB_BINDING_IMMUTABLE: UPDATE or DELETE on vnext_execution_bindings is strictly forbidden.';
END;
$$;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: decisions; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.decisions (
    decision_id text NOT NULL,
    trace_id text,
    status text DEFAULT 'accepted'::text NOT NULL,
    project text NOT NULL,
    decision_type text NOT NULL,
    context text,
    decision text NOT NULL,
    reason text,
    impact text[],
    review_path text,
    review_after_days integer DEFAULT 14,
    target_review_date timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    review_outcome text,
    reviewed_at timestamp with time zone,
    confidence_after numeric(5,2),
    CONSTRAINT decisions_decision_type_check CHECK ((decision_type = ANY (ARRAY['architecture'::text, 'refactor'::text, 'bugfix'::text, 'process'::text, 'testing'::text, 'infra'::text]))),
    CONSTRAINT decisions_status_check CHECK ((status = ANY (ARRAY['proposed'::text, 'accepted'::text, 'superseded'::text, 'deprecated'::text, 'rejected'::text])))
);


--
-- Name: TABLE decisions; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.decisions IS 'Architecture and workflow decisions registry.';


--
-- Name: architecture_decisions; Type: VIEW; Schema: harness; Owner: -
--

CREATE VIEW harness.architecture_decisions AS
 SELECT decisions.decision_id,
    COALESCE(decisions.decision, 'Decision'::text) AS title,
    decisions.status
   FROM harness.decisions;


--
-- Name: bootstrap_operations; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.bootstrap_operations (
    operation_id character varying(64) NOT NULL,
    task_id character varying(191) NOT NULL,
    plan_path character varying(256) NOT NULL,
    plan_sha256 character varying(64) NOT NULL,
    state character varying(32) NOT NULL,
    git_head character varying(40),
    tree_hash character varying(40),
    error_message text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT bootstrap_operations_state_check CHECK (((state)::text = ANY ((ARRAY['PENDING'::character varying, 'STAGING'::character varying, 'DB_REGISTERED'::character varying, 'PACKAGE_PUBLISHED'::character varying, 'FILESYSTEM_PUBLISHED'::character varying, 'COMPLETE'::character varying, 'COMPLETED'::character varying, 'FAILED'::character varying, 'FAILED_COMPENSATION_REQUIRED'::character varying, 'COMPENSATED'::character varying, 'RECOVERED'::character varying, 'ROLLED_BACK'::character varying])::text[])))
);


--
-- Name: canonical_ledger; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.canonical_ledger (
    ledger_seq integer NOT NULL,
    task_id character varying(255) NOT NULL,
    run_id character varying(255) NOT NULL,
    stage character varying(100) NOT NULL,
    event_type character varying(100) NOT NULL,
    artifact_kind character varying(100) NOT NULL,
    artifact_path text NOT NULL,
    file_sha256 character varying(64) NOT NULL,
    payload_sha256 character varying(64) NOT NULL,
    previous_event_sha256 character varying(64),
    actor_id character varying(100),
    runtime_release_id character varying(50),
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL
);


--
-- Name: canonical_ledger_ledger_seq_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.canonical_ledger_ledger_seq_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: canonical_ledger_ledger_seq_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.canonical_ledger_ledger_seq_seq OWNED BY harness.canonical_ledger.ledger_seq;


--
-- Name: capabilities; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.capabilities (
    name character varying(191) NOT NULL
);


--
-- Name: context_snapshots; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.context_snapshots (
    snapshot_id text NOT NULL,
    snapshot_type text,
    git_commit text,
    payload jsonb,
    created_at timestamp with time zone DEFAULT now()
);


--
-- Name: external_references; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.external_references (
    reference_id character varying(128) NOT NULL,
    provider character varying(32) NOT NULL,
    reference_type character varying(32) NOT NULL,
    external_key character varying(255) NOT NULL,
    url text,
    title text,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    updated_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT chk_ext_ref_provider CHECK (((provider)::text = ANY ((ARRAY['GITHUB'::character varying, 'OBSIDIAN'::character varying, 'ADR'::character varying, 'SPEC'::character varying, 'GIT'::character varying, 'MANUAL'::character varying, 'EXTERNAL'::character varying])::text[]))),
    CONSTRAINT chk_ext_ref_type CHECK (((reference_type)::text = ANY ((ARRAY['ISSUE'::character varying, 'PULL_REQUEST'::character varying, 'COMMIT'::character varying, 'DOCUMENT'::character varying, 'SPECIFICATION'::character varying, 'DECISION_RECORD'::character varying, 'NOTE'::character varying, 'INCIDENT'::character varying])::text[])))
);


--
-- Name: TABLE external_references; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.external_references IS 'Catalog of external entities linked to work items.';


--
-- Name: frictions; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.frictions (
    id integer NOT NULL,
    trace_id text,
    tag text NOT NULL,
    pain text NOT NULL,
    candidate_fix text,
    predicted_impact text,
    actual_outcome text,
    status text DEFAULT 'open'::text NOT NULL,
    evidence text,
    review_decision text,
    review_after_days integer DEFAULT 14,
    target_review_date timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    resolved_at timestamp with time zone,
    CONSTRAINT frictions_review_decision_check CHECK ((review_decision = ANY (ARRAY['continue'::text, 'revert'::text, 'revise'::text, 'unknown'::text, NULL::text]))),
    CONSTRAINT frictions_status_check CHECK ((status = ANY (ARRAY['open'::text, 'in_progress'::text, 'resolved'::text, 'rejected'::text])))
);


--
-- Name: frictions_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.frictions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: frictions_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.frictions_id_seq OWNED BY harness.frictions.id;


--
-- Name: governance_lineage; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.governance_lineage (
    lineage_id integer NOT NULL,
    entity_name character varying(100) NOT NULL,
    parent_entity character varying(100),
    relationship character varying(50),
    created_at timestamp with time zone DEFAULT now()
);


--
-- Name: governance_lineage_lineage_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.governance_lineage_lineage_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: governance_lineage_lineage_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.governance_lineage_lineage_id_seq OWNED BY harness.governance_lineage.lineage_id;


--
-- Name: learning_attribution_ledger; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.learning_attribution_ledger (
    ledger_id character varying(64) NOT NULL,
    trace_id text NOT NULL,
    origin_system character varying(32) NOT NULL,
    subsystem_tier character varying(64) NOT NULL,
    improvement_axis character varying(64) NOT NULL,
    lesson_id character varying(64),
    title text NOT NULL,
    problem_summary text NOT NULL,
    root_cause text NOT NULL,
    remediation_guidance text NOT NULL,
    impact_severity character varying(16) DEFAULT 'MEDIUM'::character varying,
    recorded_at timestamp with time zone DEFAULT now(),
    CONSTRAINT learning_attribution_ledger_improvement_axis_check CHECK (((improvement_axis)::text = ANY ((ARRAY['STRATEGY_QUANT_LOGIC'::character varying, 'DATA_PLANE_STORAGE'::character varying, 'OBSERVABILITY_TELEMETRY'::character varying, 'RISK_GATE_EXECUTION'::character varying, 'PRESENTATION_API_UI'::character varying, 'HARNESS_PROCESS_GOVERNANCE'::character varying, 'HARNESS_VERIFIERS_PREFLIGHT'::character varying, 'INFRA_CICD_AUTOMATION'::character varying])::text[]))),
    CONSTRAINT learning_attribution_ledger_origin_system_check CHECK (((origin_system)::text = ANY ((ARRAY['NAUTILUS_V2'::character varying, 'HARNESS_FLOW'::character varying])::text[])))
);


--
-- Name: lesson_candidates; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.lesson_candidates (
    id integer NOT NULL,
    trace_id text,
    title text NOT NULL,
    description text,
    status text DEFAULT 'candidate'::text NOT NULL,
    skill_path text,
    capability text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    promoted_at timestamp with time zone,
    CONSTRAINT lesson_candidates_status_check CHECK ((status = ANY (ARRAY['candidate'::text, 'promoted'::text, 'rejected'::text])))
);


--
-- Name: TABLE lesson_candidates; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.lesson_candidates IS 'Reusable insights pending promotion to Skill Library.';


--
-- Name: lesson_candidates_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.lesson_candidates_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: lesson_candidates_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.lesson_candidates_id_seq OWNED BY harness.lesson_candidates.id;


--
-- Name: lessons; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.lessons (
    id integer NOT NULL,
    title text NOT NULL,
    category character varying(50),
    lesson_type character varying(50),
    content text,
    created_at timestamp with time zone DEFAULT now()
);


--
-- Name: lessons_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.lessons_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: lessons_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.lessons_id_seq OWNED BY harness.lessons.id;


--
-- Name: lessons_learned; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE IF NOT EXISTS harness.lessons_learned (
    lesson_id character varying(191) NOT NULL,
    domain character varying(20) NOT NULL DEFAULT 'ENGINEERING'::character varying,
    project_id character varying(32) NOT NULL DEFAULT 'shared'::character varying,
    title character varying(255),
    category character varying(100),
    subcategory character varying(100),
    severity character varying(32) DEFAULT 'MEDIUM'::character varying,
    status character varying(32) DEFAULT 'ACTIVE'::character varying,
    summary text NOT NULL DEFAULT ''::text,
    rule_text text NOT NULL DEFAULT ''::text,
    validity_state character varying(32) DEFAULT 'VALID'::character varying,
    lesson_tier character varying(24) NOT NULL DEFAULT 'TIER_A_HARDENED'::character varying,
    superseded_by character varying(32),
    deprecation_reason text,
    effectiveness_score double precision NOT NULL DEFAULT 1.0,
    hit_count integer NOT NULL DEFAULT 1,
    confidence_score numeric(5,2) DEFAULT 0.75,
    elo_rating numeric(6,4) DEFAULT 0.7500,
    usage_count integer DEFAULT 0,
    success_count integer DEFAULT 0,
    fail_count integer DEFAULT 0,
    tags jsonb DEFAULT '[]'::jsonb,
    role_tags jsonb DEFAULT '[]'::jsonb,
    component_ids jsonb DEFAULT '[]'::jsonb,
    updated_at timestamp with time zone DEFAULT now(),
    trace_id text,
    story_id text,
    lesson_type character varying(64) DEFAULT 'RULE'::character varying,
    problem text,
    root_cause text,
    decision text,
    impact text,
    guidance text,
    obsidian_path text,
    created_at timestamp with time zone DEFAULT now()
);


--
-- Name: outbox; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.outbox (
    outbox_id bigint NOT NULL,
    task_id character varying(191) NOT NULL,
    event_type character varying(128) NOT NULL,
    payload jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: outbox_outbox_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.outbox_outbox_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: outbox_outbox_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.outbox_outbox_id_seq OWNED BY harness.outbox.outbox_id;


--
-- Name: post_ready_incidents; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.post_ready_incidents (
    incident_id character varying(128) NOT NULL,
    task_id character varying(191) NOT NULL,
    run_id character varying(128) NOT NULL,
    candidate_commit character varying(128) NOT NULL,
    incident_type character varying(128) NOT NULL,
    summary text NOT NULL,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    terminal_state_preserved character varying(64) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: projection_generation; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.projection_generation (
    projection_name character varying(64) NOT NULL,
    generation_id character varying(128) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: projection_outbox; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.projection_outbox (
    event_id bigint NOT NULL,
    aggregate_type character varying(100) NOT NULL,
    aggregate_id character varying(255) NOT NULL,
    event_type character varying(100) DEFAULT 'EVENT'::character varying,
    aggregate_version integer DEFAULT 1 NOT NULL,
    payload jsonb NOT NULL,
    processed_at timestamp with time zone,
    attempt_count integer DEFAULT 0 NOT NULL,
    last_error text,
    idempotency_key character varying(255) NOT NULL,
    event_kind text NOT NULL,
    payload_schema_version text DEFAULT '1.0'::text NOT NULL,
    claim_token uuid,
    claimed_by text,
    claimed_at timestamp with time zone,
    claim_expires_at timestamp with time zone,
    next_attempt_at timestamp with time zone,
    dead_lettered_at timestamp with time zone,
    failure_count integer DEFAULT 0 NOT NULL,
    outbox_sequence bigint NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    available_at timestamp with time zone DEFAULT now() NOT NULL,
    lease_owner text,
    lease_expires_at timestamp with time zone,
    published_at timestamp with time zone,
    quarantined_at timestamp with time zone,
    last_error_code text,
    last_error_message text,
    occurred_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT projection_outbox_event_kind_check CHECK ((event_kind = ANY (ARRAY['SNAPSHOT'::text, 'PARTIAL_UPDATE'::text])))
);


--
-- Name: projection_outbox_event_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.projection_outbox_event_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: projection_outbox_event_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.projection_outbox_event_id_seq OWNED BY harness.projection_outbox.event_id;


--
-- Name: projection_outbox_outbox_sequence_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

ALTER TABLE harness.projection_outbox ALTER COLUMN outbox_sequence ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME harness.projection_outbox_outbox_sequence_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: recommendation_queues; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.recommendation_queues (
    id integer NOT NULL,
    recommendation text NOT NULL,
    priority character varying(10) DEFAULT 'NORMAL'::character varying,
    status character varying(20) DEFAULT 'OPEN'::character varying,
    created_at timestamp with time zone DEFAULT now()
);


--
-- Name: recommendation_queues_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.recommendation_queues_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: recommendation_queues_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.recommendation_queues_id_seq OWNED BY harness.recommendation_queues.id;


--
-- Name: research_job_contracts; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.research_job_contracts (
    job_id character varying(100) NOT NULL,
    status character varying(20) NOT NULL,
    config jsonb,
    created_at timestamp with time zone DEFAULT now()
);


--
-- Name: retrieval_audits; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.retrieval_audits (
    audit_id integer NOT NULL,
    query_text text NOT NULL,
    results_meta jsonb,
    created_at timestamp with time zone DEFAULT now()
);


--
-- Name: retrieval_audits_audit_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.retrieval_audits_audit_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: retrieval_audits_audit_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.retrieval_audits_audit_id_seq OWNED BY harness.retrieval_audits.audit_id;


--
-- Name: story_lifecycle; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.story_lifecycle (
    story_id character varying(191) NOT NULL,
    state character varying(64) DEFAULT 'open'::character varying NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: story_packets; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.story_packets (
    story_id text NOT NULL,
    title text,
    project text NOT NULL,
    github_issue text,
    risk_lane text NOT NULL,
    risk_flags text[],
    objective text NOT NULL,
    acceptance_criteria text[],
    proof_required text[],
    required_skills text[],
    rollback_plan text,
    obsidian_path text,
    verify_commands text[],
    last_verified_at timestamp with time zone,
    last_verified_result text,
    status text DEFAULT 'open'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    closed_at timestamp with time zone,
    CONSTRAINT story_packets_last_verified_result_check CHECK ((last_verified_result = ANY (ARRAY['pass'::text, 'fail'::text, 'skipped'::text, 'not_run'::text, NULL::text]))),
    CONSTRAINT story_packets_risk_lane_check CHECK ((risk_lane = ANY (ARRAY['tiny'::text, 'normal'::text, 'high_risk'::text]))),
    CONSTRAINT story_packets_status_check CHECK ((status = ANY (ARRAY['open'::text, 'in_progress'::text, 'completed'::text, 'cancelled'::text, 'PREPARED'::text, 'READY_FOR_OWNER_REVIEW'::text, 'CLOSED_WITH_EVIDENCE'::text, 'MERGED_PENDING_CLOSEOUT'::text, 'implemented'::text])))
);


--
-- Name: TABLE story_packets; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.story_packets IS 'Execution specifications for normal/high_risk missions.';


--
-- Name: sync_support; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.sync_support (
    id integer NOT NULL,
    registry_key character varying(100) NOT NULL,
    last_sync_at timestamp with time zone
);


--
-- Name: sync_support_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.sync_support_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: sync_support_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.sync_support_id_seq OWNED BY harness.sync_support.id;


--
-- Name: task_identity_aliases; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.task_identity_aliases (
    alias_id character varying(191) NOT NULL,
    canonical_task_id character varying(191) NOT NULL,
    phase_id character varying(64) DEFAULT ''::character varying,
    plan_sha256 character varying(64) DEFAULT ''::character varying,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    namespace character varying(64) DEFAULT 'phase'::character varying,
    alias_task_id character varying(191),
    alias_type character varying(64),
    provenance character varying(255) DEFAULT 'SYSTEM_RECONCILIATION'::character varying,
    metadata jsonb DEFAULT '{}'::jsonb,
    registered_at timestamp with time zone DEFAULT now()
);


--
-- Name: task_lifecycle_events; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.task_lifecycle_events (
    event_id bigint NOT NULL,
    task_id character varying(191) NOT NULL,
    command character varying(64) DEFAULT ''::character varying NOT NULL,
    source_state character varying(64) DEFAULT ''::character varying NOT NULL,
    target_state character varying(64) DEFAULT ''::character varying NOT NULL,
    idempotency_key character varying(191) DEFAULT ''::character varying NOT NULL,
    payload_hash character varying(128) DEFAULT ''::character varying NOT NULL,
    command_generation integer DEFAULT 1 NOT NULL,
    result_code integer DEFAULT 0 NOT NULL,
    result_payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    state_version_before integer DEFAULT 0 NOT NULL,
    state_version_after integer DEFAULT 1 NOT NULL,
    completed_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: task_lifecycle_events_event_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.task_lifecycle_events_event_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: task_lifecycle_events_event_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.task_lifecycle_events_event_id_seq OWNED BY harness.task_lifecycle_events.event_id;


--
-- Name: tasks; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.tasks (
    task_id character varying(191) NOT NULL,
    state character varying(64) NOT NULL,
    state_version integer DEFAULT 1 NOT NULL,
    contract_hash character varying(128) DEFAULT ''::character varying NOT NULL,
    plan_hash character varying(128) DEFAULT ''::character varying NOT NULL,
    command_generation integer DEFAULT 1 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: traces; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.traces (
    trace_id text NOT NULL,
    project text NOT NULL,
    story_id text,
    github_issue text,
    agent text,
    risk_lane text NOT NULL,
    trace_tier text DEFAULT 'standard'::text NOT NULL,
    outcome text NOT NULL,
    summary text,
    rollback_path text,
    risk_flags text[],
    affected_files text[],
    affected_symbols text[],
    commands_run text[],
    tools_used text[],
    proof_artifacts text[],
    errors text[],
    decisions text[],
    friction_tags text[],
    lesson_candidates text[],
    started_at timestamp with time zone,
    ended_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT traces_outcome_check CHECK ((outcome = ANY (ARRAY['completed'::text, 'partial'::text, 'blocked'::text, 'rolled_back'::text]))),
    CONSTRAINT traces_risk_lane_check CHECK ((risk_lane = ANY (ARRAY['tiny'::text, 'normal'::text, 'high_risk'::text]))),
    CONSTRAINT traces_trace_tier_check CHECK ((trace_tier = ANY (ARRAY['minimal'::text, 'standard'::text, 'detailed'::text])))
);


--
-- Name: TABLE traces; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.traces IS 'One record per agent/human task execution.';


--
-- Name: work_context_manifests; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.work_context_manifests (
    manifest_id uuid DEFAULT gen_random_uuid() NOT NULL,
    work_id character varying(128) NOT NULL,
    manifest_sha256 character varying(64) NOT NULL,
    manifest_content jsonb NOT NULL,
    generation integer DEFAULT 1 NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL
);


--
-- Name: TABLE work_context_manifests; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.work_context_manifests IS 'Authoritative immutable snapshots of Context Manifests sealed by RFC 8785 SHA256.';


--
-- Name: work_leases; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.work_leases (
    lease_id uuid DEFAULT gen_random_uuid() NOT NULL,
    work_id character varying(128) NOT NULL,
    worktree_id character varying(128) NOT NULL,
    agent_id character varying(128) NOT NULL,
    session_id character varying(128) NOT NULL,
    generation integer DEFAULT 1 NOT NULL,
    lease_owner character varying(128) DEFAULT 'SYSTEM'::character varying NOT NULL,
    acquired_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    heartbeat_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    released_at timestamp with time zone,
    status character varying(32) DEFAULT 'ACTIVE'::character varying NOT NULL,
    CONSTRAINT chk_work_lease_status CHECK (((status)::text = ANY ((ARRAY['ACTIVE'::character varying, 'ACQUIRED'::character varying, 'RENEWED'::character varying, 'EXPIRED'::character varying, 'RELEASED'::character varying, 'REVOKED'::character varying])::text[])))
);


--
-- Name: TABLE work_leases; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.work_leases IS 'Atomic lease registry granting single-agent mutation rights within an assigned dedicated worktree.';


--
-- Name: work_nodes; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.work_nodes (
    work_id character varying(128) NOT NULL,
    canonical_key character varying(255) NOT NULL,
    project_id character varying(64) DEFAULT 'nautilus-v2'::character varying NOT NULL,
    phase_id character varying(128),
    task_id character varying(128),
    work_kind character varying(32) NOT NULL,
    title text NOT NULL,
    status character varying(32) DEFAULT 'DRAFT'::character varying NOT NULL,
    classification character varying(32) DEFAULT 'BUSINESS'::character varying NOT NULL,
    evidence_level character varying(32) DEFAULT 'PROPOSED'::character varying NOT NULL,
    generation integer DEFAULT 1 NOT NULL,
    system_key character varying(64),
    domain_key character varying(64),
    workstream_key character varying(64),
    phase_key character varying(64),
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    updated_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT chk_work_nodes_classification CHECK (((classification)::text = ANY ((ARRAY['BUSINESS'::character varying, 'FIXTURE_E2E'::character varying, 'FIXTURE_PYTEST'::character varying, 'INFRASTRUCTURE'::character varying, 'RESEARCH'::character varying, 'GOVERNANCE'::character varying])::text[]))),
    CONSTRAINT chk_work_nodes_evidence_level CHECK (((evidence_level)::text = ANY ((ARRAY['EXPLICIT'::character varying, 'PROVEN'::character varying, 'DERIVED'::character varying, 'PROPOSED'::character varying, 'HEURISTIC'::character varying])::text[]))),
    CONSTRAINT chk_work_nodes_kind CHECK (((work_kind)::text = ANY ((ARRAY['SYSTEM'::character varying, 'DOMAIN'::character varying, 'WORKSTREAM'::character varying, 'PHASE'::character varying, 'TASK'::character varying, 'SUBTASK'::character varying])::text[]))),
    CONSTRAINT chk_work_nodes_status CHECK (((status)::text = ANY ((ARRAY['DRAFT'::character varying, 'ACTIVE'::character varying, 'IN_PROGRESS'::character varying, 'COMPLETED'::character varying, 'SUPERSEDED'::character varying, 'CANCELLED'::character varying, 'DEPRECATED'::character varying, 'GHOST_UNEXECUTED'::character varying])::text[])))
);


--
-- Name: TABLE work_nodes; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.work_nodes IS 'Canonical work identity plane holding opaque work identifiers from System down to Subtask.';


--
-- Name: COLUMN work_nodes.work_id; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON COLUMN harness.work_nodes.work_id IS 'Opaque immutable work identifier (e.g. wrk_ISSUE131_P7_a83f91). Context must never be parsed from string tokens.';


--
-- Name: COLUMN work_nodes.canonical_key; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON COLUMN harness.work_nodes.canonical_key IS 'Canonical path key for display and path tracing.';


--
-- Name: COLUMN work_nodes.generation; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON COLUMN harness.work_nodes.generation IS 'Monotonically increasing version counter incremented on state or context mutation.';


--
-- Name: work_worktrees; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.work_worktrees (
    worktree_id character varying(128) NOT NULL,
    work_id character varying(128) NOT NULL,
    worktree_path text NOT NULL,
    branch_name character varying(255) NOT NULL,
    base_sha character varying(64) NOT NULL,
    head_sha character varying(64),
    is_ephemeral boolean DEFAULT true NOT NULL,
    status character varying(32) DEFAULT 'ACTIVE'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    teardown_at timestamp with time zone,
    CONSTRAINT chk_worktree_status CHECK (((status)::text = ANY ((ARRAY['ACTIVE'::character varying, 'MERGED'::character varying, 'TEARDOWN'::character varying, 'ABANDONED'::character varying])::text[])))
);


--
-- Name: TABLE work_worktrees; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.work_worktrees IS 'Registry of allocated git worktrees ensuring execution isolation and preventing repo root pollution.';


--
-- Name: v_active_work_leases; Type: VIEW; Schema: harness; Owner: -
--

CREATE VIEW harness.v_active_work_leases AS
 SELECT w.work_id,
    w.project_id,
    w.phase_id,
    w.task_id,
    w.generation,
    wt.worktree_id,
    wt.worktree_path,
    wt.branch_name,
    wt.base_sha,
    wt.status AS worktree_status,
    l.lease_id,
    l.agent_id,
    l.session_id,
    l.lease_owner,
    l.status AS lease_status,
    l.acquired_at,
    l.expires_at,
    l.heartbeat_at,
    m.manifest_sha256
   FROM (((harness.work_nodes w
     JOIN harness.work_worktrees wt ON ((((wt.work_id)::text = (w.work_id)::text) AND ((wt.status)::text = 'ACTIVE'::text))))
     JOIN harness.work_leases l ON ((((l.work_id)::text = (w.work_id)::text) AND ((l.status)::text = ANY ((ARRAY['ACTIVE'::character varying, 'ACQUIRED'::character varying, 'RENEWED'::character varying])::text[])))))
     LEFT JOIN harness.work_context_manifests m ON ((((m.work_id)::text = (w.work_id)::text) AND (m.generation = w.generation))));


--
-- Name: VIEW v_active_work_leases; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON VIEW harness.v_active_work_leases IS 'Real-time view of active leases, assigned worktrees, and sealed context manifests.';


--
-- Name: v_learning_segmented_lessons; Type: VIEW; Schema: harness; Owner: -
--

CREATE VIEW harness.v_learning_segmented_lessons AS
 SELECT l.ledger_id,
    l.trace_id,
    l.origin_system,
    l.subsystem_tier,
    l.improvement_axis,
    l.lesson_id,
    l.title,
    l.problem_summary,
    l.root_cause,
    l.remediation_guidance,
    l.impact_severity,
    l.recorded_at
   FROM harness.learning_attribution_ledger l;


--
-- Name: v_projection_status; Type: VIEW; Schema: harness; Owner: -
--

CREATE VIEW harness.v_projection_status AS
 SELECT COALESCE(max(o.event_id), (0)::bigint) AS high_water_event_id,
    count(*) FILTER (WHERE ((o.processed_at IS NULL) AND (o.dead_lettered_at IS NULL))) AS pending_count,
    min(o.event_id) FILTER (WHERE ((o.processed_at IS NULL) AND (o.dead_lettered_at IS NULL))) AS oldest_pending_event_id,
    count(*) FILTER (WHERE (o.dead_lettered_at IS NOT NULL)) AS dead_letter_count,
    '1.0'::text AS projection_schema_version,
    (( SELECT g.generation_id
           FROM harness.projection_generation g
          WHERE ((g.projection_name)::text = 'harness_sqlite'::text)
         LIMIT 1))::text AS generation_id
   FROM harness.projection_outbox o;


--
-- Name: v_proof_coverage; Type: VIEW; Schema: harness; Owner: -
--

CREATE VIEW harness.v_proof_coverage AS
 SELECT traces.project,
    traces.risk_lane,
    count(*) AS total_traces,
    count(*) FILTER (WHERE (array_length(traces.proof_artifacts, 1) > 0)) AS traces_with_proof,
    round((((count(*) FILTER (WHERE (array_length(traces.proof_artifacts, 1) > 0)))::numeric / (NULLIF(count(*), 0))::numeric) * (100)::numeric), 1) AS proof_coverage_pct
   FROM harness.traces
  GROUP BY traces.project, traces.risk_lane
  ORDER BY traces.project, traces.risk_lane;


--
-- Name: v_recent_traces; Type: VIEW; Schema: harness; Owner: -
--

CREATE VIEW harness.v_recent_traces AS
 SELECT traces.trace_id,
    traces.project,
    traces.risk_lane,
    traces.trace_tier,
    traces.outcome,
    array_length(traces.friction_tags, 1) AS friction_count,
    array_length(traces.proof_artifacts, 1) AS proof_count,
    array_length(traces.lesson_candidates, 1) AS lesson_count,
    traces.created_at
   FROM harness.traces
  ORDER BY traces.created_at DESC;


--
-- Name: v_runtime_story; Type: VIEW; Schema: harness; Owner: -
--

CREATE VIEW harness.v_runtime_story WITH (security_barrier='true') AS
 SELECT story_packets.story_id AS id,
    story_packets.title,
    story_packets.status,
    story_packets.risk_lane,
    story_packets.objective,
    story_packets.obsidian_path,
    story_packets.created_at,
    story_packets.closed_at
   FROM harness.story_packets;


--
-- Name: VIEW v_runtime_story; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON VIEW harness.v_runtime_story IS 'Runtime-safe read view for Completion Gate and harness-cli status. Does not expose: github_issue, risk_flags, proof_required, verify_commands, acceptance_criteria, required_skills, rollback_plan, last_verified_result.';


--
-- Name: v_runtime_trace; Type: VIEW; Schema: harness; Owner: -
--

CREATE VIEW harness.v_runtime_trace WITH (security_barrier='true') AS
 SELECT traces.trace_id,
    traces.story_id,
    traces.agent,
    traces.risk_lane,
    traces.trace_tier,
    traces.outcome,
    traces.summary,
    traces.started_at,
    traces.ended_at,
    traces.created_at
   FROM harness.traces;


--
-- Name: VIEW v_runtime_trace; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON VIEW harness.v_runtime_trace IS 'Runtime-safe read view for score-trace and Completion Gate. Does not expose: rollback_path, risk_flags, affected_files, affected_symbols, commands_run, tools_used, proof_artifacts, errors, decisions, friction_tags, lesson_candidates.';


--
-- Name: work_artifacts; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.work_artifacts (
    artifact_id character varying(128) DEFAULT (gen_random_uuid())::text NOT NULL,
    work_id character varying(128) NOT NULL,
    worktree_id character varying(128) NOT NULL,
    relative_path text NOT NULL,
    sha256 character varying(64),
    git_blob_sha character varying(64),
    kind character varying(64) DEFAULT 'DELIVERABLE'::character varying NOT NULL,
    lifecycle_state character varying(32) DEFAULT 'PLANNED'::character varying NOT NULL,
    state character varying(32) DEFAULT 'PLANNED'::character varying NOT NULL,
    created_by_agent character varying(128),
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    updated_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT chk_artifact_lifecycle_state CHECK (((lifecycle_state)::text = ANY ((ARRAY['PLANNED'::character varying, 'PRODUCED'::character varying, 'CREATED'::character varying, 'CHECKPOINTED'::character varying, 'COMMITTED'::character varying, 'VERIFIED'::character varying, 'PERSISTED'::character varying, 'MISSING'::character varying, 'ORPHANED'::character varying, 'CONFLICTED'::character varying])::text[]))),
    CONSTRAINT chk_artifact_state CHECK (((state)::text = ANY ((ARRAY['PLANNED'::character varying, 'PRODUCED'::character varying, 'CREATED'::character varying, 'CHECKPOINTED'::character varying, 'COMMITTED'::character varying, 'VERIFIED'::character varying, 'PERSISTED'::character varying, 'MISSING'::character varying, 'ORPHANED'::character varying, 'CONFLICTED'::character varying])::text[])))
);


--
-- Name: TABLE work_artifacts; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.work_artifacts IS 'Tracks the full lifecycle and provenance of files created within an execution context.';


--
-- Name: v_work_artifact_provenance; Type: VIEW; Schema: harness; Owner: -
--

CREATE VIEW harness.v_work_artifact_provenance AS
 SELECT a.artifact_id,
    a.work_id,
    w.project_id,
    w.phase_id,
    w.task_id,
    a.worktree_id,
    wt.worktree_path,
    wt.branch_name,
    a.relative_path,
    a.sha256,
    a.git_blob_sha,
    a.kind,
    a.lifecycle_state,
    a.state,
    a.created_by_agent,
    a.created_at,
    a.updated_at
   FROM ((harness.work_artifacts a
     JOIN harness.work_nodes w ON (((w.work_id)::text = (a.work_id)::text)))
     JOIN harness.work_worktrees wt ON (((wt.worktree_id)::text = (a.worktree_id)::text)));


--
-- Name: VIEW v_work_artifact_provenance; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON VIEW harness.v_work_artifact_provenance IS 'Unified artifact provenance tracking allowing instant detection of ARTIFACT_CONTEXT_MISMATCH vs ARTIFACT_MISSING.';


--
-- Name: work_relationships; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.work_relationships (
    relation_id bigint NOT NULL,
    source_work_id character varying(128) NOT NULL,
    target_work_id character varying(128) NOT NULL,
    relation_type character varying(32) NOT NULL,
    status character varying(32) DEFAULT 'ACTIVE'::character varying NOT NULL,
    evidence_source character varying(64),
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT chk_work_relationships_no_self_loop CHECK (((source_work_id)::text <> (target_work_id)::text)),
    CONSTRAINT chk_work_relationships_status CHECK (((status)::text = ANY ((ARRAY['ACTIVE'::character varying, 'PROPOSED'::character varying, 'DEPRECATED'::character varying, 'SUPERSEDED'::character varying])::text[]))),
    CONSTRAINT chk_work_relationships_type CHECK (((relation_type)::text = ANY ((ARRAY['PARENT_OF'::character varying, 'DEPENDS_ON'::character varying, 'BLOCKS'::character varying, 'IMPLEMENTS'::character varying, 'VALIDATES'::character varying, 'DUPLICATE_OF'::character varying, 'SUPERSEDES'::character varying, 'RELATED_TO'::character varying])::text[])))
);


--
-- Name: TABLE work_relationships; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.work_relationships IS 'Authoritative directed graph connecting work nodes. Single source of truth for hierarchy and dependency.';


--
-- Name: COLUMN work_relationships.relation_type; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON COLUMN harness.work_relationships.relation_type IS 'Edge type: PARENT_OF (single active parent enforced via uq_work_relationships_one_active_parent), DEPENDS_ON/BLOCKS, DUPLICATE_OF, SUPERSEDES.';


--
-- Name: v_work_hierarchy; Type: VIEW; Schema: harness; Owner: -
--

CREATE VIEW harness.v_work_hierarchy AS
 WITH RECURSIVE work_tree AS (
         SELECT n.work_id,
            n.canonical_key,
            n.project_id,
            n.phase_id,
            n.task_id,
            n.title,
            n.work_kind,
            n.system_key,
            n.domain_key,
            n.workstream_key,
            n.phase_key,
            NULL::character varying(128) AS parent_work_id,
            n.work_id AS root_work_id,
            1 AS depth,
            ARRAY[(n.canonical_key)::text] AS lineage_path,
            n.status,
            n.classification,
            n.evidence_level,
            n.generation,
            n.created_at,
            n.updated_at
           FROM harness.work_nodes n
          WHERE (NOT (EXISTS ( SELECT 1
                   FROM harness.work_relationships r
                  WHERE (((r.target_work_id)::text = (n.work_id)::text) AND ((r.relation_type)::text = 'PARENT_OF'::text) AND ((r.status)::text = 'ACTIVE'::text)))))
        UNION ALL
         SELECT child.work_id,
            child.canonical_key,
            child.project_id,
            child.phase_id,
            child.task_id,
            child.title,
            child.work_kind,
            child.system_key,
            child.domain_key,
            child.workstream_key,
            child.phase_key,
            parent.work_id AS parent_work_id,
            parent.root_work_id,
            (parent.depth + 1) AS depth,
            (parent.lineage_path || (child.canonical_key)::text) AS lineage_path,
            child.status,
            child.classification,
            child.evidence_level,
            child.generation,
            child.created_at,
            child.updated_at
           FROM ((harness.work_nodes child
             JOIN harness.work_relationships r ON ((((r.target_work_id)::text = (child.work_id)::text) AND ((r.relation_type)::text = 'PARENT_OF'::text) AND ((r.status)::text = 'ACTIVE'::text))))
             JOIN work_tree parent ON (((parent.work_id)::text = (r.source_work_id)::text)))
          WHERE (NOT ((child.canonical_key)::text = ANY (parent.lineage_path)))
        )
 SELECT work_tree.work_id,
    work_tree.canonical_key,
    work_tree.project_id,
    work_tree.phase_id,
    work_tree.task_id,
    work_tree.title,
    work_tree.work_kind,
    work_tree.system_key,
    work_tree.domain_key,
    work_tree.workstream_key,
    work_tree.phase_key,
    work_tree.parent_work_id,
    work_tree.root_work_id,
    work_tree.depth,
    array_to_string(work_tree.lineage_path, ' > '::text) AS lineage_display_path,
    work_tree.lineage_path,
    work_tree.status,
    work_tree.classification,
    work_tree.evidence_level,
    work_tree.generation,
    work_tree.created_at,
    work_tree.updated_at
   FROM work_tree;


--
-- Name: VIEW v_work_hierarchy; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON VIEW harness.v_work_hierarchy IS 'Authoritative recursive lineage projection computed dynamically from harness.work_relationships.';


--
-- Name: work_external_refs; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.work_external_refs (
    link_id bigint NOT NULL,
    work_id character varying(128) NOT NULL,
    reference_id character varying(128) NOT NULL,
    relation_role character varying(32) DEFAULT 'TRACKS'::character varying NOT NULL,
    is_primary boolean DEFAULT false NOT NULL,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT chk_work_ext_refs_role CHECK (((relation_role)::text = ANY ((ARRAY['TRACKS'::character varying, 'RESOLVES'::character varying, 'SPECIFIES'::character varying, 'ORIGINATES_FROM'::character varying, 'VERIFIES'::character varying, 'REFERENCES'::character varying])::text[])))
);


--
-- Name: TABLE work_external_refs; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON TABLE harness.work_external_refs IS 'Many-to-many associative junction linking work nodes to external references.';


--
-- Name: v_work_issue_mapping; Type: VIEW; Schema: harness; Owner: -
--

CREATE VIEW harness.v_work_issue_mapping AS
 SELECT e.external_key AS github_issue,
    w.work_id,
    w.canonical_key,
    w.project_id,
    w.phase_id,
    w.task_id,
    w.work_kind,
    w.title,
    w.status AS work_status,
    w.classification,
    w.evidence_level,
    we.relation_role,
    we.is_primary,
    e.url AS issue_url,
    we.created_at AS linked_at
   FROM ((harness.external_references e
     JOIN harness.work_external_refs we ON (((we.reference_id)::text = (e.reference_id)::text)))
     JOIN harness.work_nodes w ON (((w.work_id)::text = (we.work_id)::text)))
  WHERE (((e.provider)::text = 'GITHUB'::text) AND ((e.reference_type)::text = 'ISSUE'::text));


--
-- Name: VIEW v_work_issue_mapping; Type: COMMENT; Schema: harness; Owner: -
--

COMMENT ON VIEW harness.v_work_issue_mapping IS 'N:M resolution view mapping GitHub issues to canonical work nodes with cardinality and role.';


--
-- Name: vnext_execution_bindings; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.vnext_execution_bindings (
    run_id character varying(128) NOT NULL,
    task_id character varying(191) NOT NULL,
    binding_json jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: vnext_lifecycle_event_log; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.vnext_lifecycle_event_log (
    event_id character varying(128) NOT NULL,
    aggregate_type character varying(32) NOT NULL,
    aggregate_id character varying(191) NOT NULL,
    from_state character varying(64) NOT NULL,
    to_state character varying(64) NOT NULL,
    payload jsonb NOT NULL,
    idempotency_key character varying(256) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: vnext_lifecycle_idempotency_log; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.vnext_lifecycle_idempotency_log (
    idempotency_key character varying(256) NOT NULL,
    action character varying(128) NOT NULL,
    target_id character varying(191) NOT NULL,
    payload_hash character varying(64) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: vnext_runs; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.vnext_runs (
    run_id character varying(128) NOT NULL,
    task_id character varying(191) NOT NULL,
    current_state character varying(64) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_vnext_runs_current_state CHECK (((current_state)::text = ANY ((ARRAY['BOOTSTRAPPED'::character varying, 'PREPARED'::character varying, 'EXECUTING'::character varying, 'VERIFIED'::character varying, 'FINALIZING'::character varying, 'READY'::character varying, 'INVALIDATED'::character varying, 'FAILED'::character varying, 'CANCELLED'::character varying, 'COMPLETED'::character varying])::text[]))),
    CONSTRAINT chk_vnext_runs_timestamps CHECK ((created_at <= updated_at))
);


--
-- Name: vnext_tasks; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.vnext_tasks (
    task_id character varying(191) NOT NULL,
    current_state character varying(64) NOT NULL,
    selected_run_id character varying(128),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_vnext_tasks_current_state CHECK (((current_state)::text = ANY ((ARRAY['BOOTSTRAPPED'::character varying, 'DRAFT'::character varying, 'ANALYZED'::character varying, 'SPECIFIED'::character varying, 'SPECIFIED_AWAITING_APPROVAL'::character varying, 'OWNER_APPROVED'::character varying, 'ACTIVE'::character varying, 'PREPARED'::character varying, 'EXECUTING'::character varying, 'VERIFYING'::character varying, 'READY_FOR_OWNER_REVIEW'::character varying, 'CLOSED_WITH_EVIDENCE'::character varying, 'COMPLETED'::character varying, 'EXECUTION_FAILED'::character varying, 'FAILED'::character varying, 'BLOCKED'::character varying])::text[]))),
    CONSTRAINT chk_vnext_tasks_timestamps CHECK ((created_at <= updated_at))
);


--
-- Name: vnext_transactional_outbox; Type: TABLE; Schema: harness; Owner: -
--

CREATE TABLE harness.vnext_transactional_outbox (
    event_id character varying(128) NOT NULL,
    destination character varying(128) NOT NULL,
    payload jsonb NOT NULL,
    status character varying(32) DEFAULT 'PENDING'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: work_external_refs_link_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.work_external_refs_link_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: work_external_refs_link_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.work_external_refs_link_id_seq OWNED BY harness.work_external_refs.link_id;


--
-- Name: work_relationships_relation_id_seq; Type: SEQUENCE; Schema: harness; Owner: -
--

CREATE SEQUENCE harness.work_relationships_relation_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: work_relationships_relation_id_seq; Type: SEQUENCE OWNED BY; Schema: harness; Owner: -
--

ALTER SEQUENCE harness.work_relationships_relation_id_seq OWNED BY harness.work_relationships.relation_id;


--
-- Name: canonical_baseline_metadata; Type: TABLE; Schema: ops; Owner: -
--

CREATE TABLE ops.canonical_baseline_metadata (
    baseline_version text NOT NULL,
    git_commit_sha text NOT NULL,
    target_manifest_sha256 text NOT NULL,
    baseline_manifest_sha256 text NOT NULL,
    applied_at_utc timestamp with time zone NOT NULL,
    applied_by text NOT NULL,
    provisioning_run_id uuid NOT NULL,
    provisioning_status text NOT NULL,
    baseline_scope text NOT NULL,
    functional_completeness boolean NOT NULL,
    runtime_connect_allowed boolean NOT NULL,
    data_migration_allowed boolean NOT NULL,
    rb1c_eligible boolean NOT NULL,
    cutover_eligible boolean NOT NULL
);


--
-- Name: schema_migrations; Type: TABLE; Schema: ops; Owner: -
--

CREATE TABLE ops.schema_migrations (
    version character varying(64) NOT NULL,
    filename character varying(255) NOT NULL,
    target_db character varying(64) NOT NULL,
    checksum character varying(64) NOT NULL,
    applied_at timestamp with time zone DEFAULT now() NOT NULL,
    status character varying(32) NOT NULL
);


--
-- Name: canonical_ledger ledger_seq; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.canonical_ledger ALTER COLUMN ledger_seq SET DEFAULT nextval('harness.canonical_ledger_ledger_seq_seq'::regclass);


--
-- Name: frictions id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.frictions ALTER COLUMN id SET DEFAULT nextval('harness.frictions_id_seq'::regclass);


--
-- Name: governance_lineage lineage_id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.governance_lineage ALTER COLUMN lineage_id SET DEFAULT nextval('harness.governance_lineage_lineage_id_seq'::regclass);


--
-- Name: lesson_candidates id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.lesson_candidates ALTER COLUMN id SET DEFAULT nextval('harness.lesson_candidates_id_seq'::regclass);


--
-- Name: lessons id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.lessons ALTER COLUMN id SET DEFAULT nextval('harness.lessons_id_seq'::regclass);


--
-- Name: outbox outbox_id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.outbox ALTER COLUMN outbox_id SET DEFAULT nextval('harness.outbox_outbox_id_seq'::regclass);


--
-- Name: projection_outbox event_id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.projection_outbox ALTER COLUMN event_id SET DEFAULT nextval('harness.projection_outbox_event_id_seq'::regclass);


--
-- Name: recommendation_queues id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.recommendation_queues ALTER COLUMN id SET DEFAULT nextval('harness.recommendation_queues_id_seq'::regclass);


--
-- Name: retrieval_audits audit_id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.retrieval_audits ALTER COLUMN audit_id SET DEFAULT nextval('harness.retrieval_audits_audit_id_seq'::regclass);


--
-- Name: sync_support id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.sync_support ALTER COLUMN id SET DEFAULT nextval('harness.sync_support_id_seq'::regclass);


--
-- Name: task_lifecycle_events event_id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.task_lifecycle_events ALTER COLUMN event_id SET DEFAULT nextval('harness.task_lifecycle_events_event_id_seq'::regclass);


--
-- Name: work_external_refs link_id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_external_refs ALTER COLUMN link_id SET DEFAULT nextval('harness.work_external_refs_link_id_seq'::regclass);


--
-- Name: work_relationships relation_id; Type: DEFAULT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_relationships ALTER COLUMN relation_id SET DEFAULT nextval('harness.work_relationships_relation_id_seq'::regclass);


--
-- Name: bootstrap_operations bootstrap_operations_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.bootstrap_operations
    ADD CONSTRAINT bootstrap_operations_pkey PRIMARY KEY (operation_id);


--
-- Name: canonical_ledger canonical_ledger_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.canonical_ledger
    ADD CONSTRAINT canonical_ledger_pkey PRIMARY KEY (ledger_seq);


--
-- Name: capabilities capabilities_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.capabilities
    ADD CONSTRAINT capabilities_pkey PRIMARY KEY (name);


--
-- Name: context_snapshots context_snapshots_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.context_snapshots
    ADD CONSTRAINT context_snapshots_pkey PRIMARY KEY (snapshot_id);


--
-- Name: decisions decisions_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.decisions
    ADD CONSTRAINT decisions_pkey PRIMARY KEY (decision_id);


--
-- Name: external_references external_references_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.external_references
    ADD CONSTRAINT external_references_pkey PRIMARY KEY (reference_id);


--
-- Name: frictions frictions_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.frictions
    ADD CONSTRAINT frictions_pkey PRIMARY KEY (id);


--
-- Name: governance_lineage governance_lineage_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.governance_lineage
    ADD CONSTRAINT governance_lineage_pkey PRIMARY KEY (lineage_id);


--
-- Name: learning_attribution_ledger learning_attribution_ledger_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.learning_attribution_ledger
    ADD CONSTRAINT learning_attribution_ledger_pkey PRIMARY KEY (ledger_id);


--
-- Name: lesson_candidates lesson_candidates_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.lesson_candidates
    ADD CONSTRAINT lesson_candidates_pkey PRIMARY KEY (id);


--
-- Name: lessons_learned lessons_learned_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.lessons_learned
    ADD CONSTRAINT lessons_learned_pkey PRIMARY KEY (lesson_id);


--
-- Name: lessons lessons_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.lessons
    ADD CONSTRAINT lessons_pkey PRIMARY KEY (id);


--
-- Name: outbox outbox_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.outbox
    ADD CONSTRAINT outbox_pkey PRIMARY KEY (outbox_id);


--
-- Name: post_ready_incidents post_ready_incidents_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.post_ready_incidents
    ADD CONSTRAINT post_ready_incidents_pkey PRIMARY KEY (incident_id);


--
-- Name: projection_generation projection_generation_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.projection_generation
    ADD CONSTRAINT projection_generation_pkey PRIMARY KEY (projection_name);


--
-- Name: projection_outbox projection_outbox_idempotency_key_key; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.projection_outbox
    ADD CONSTRAINT projection_outbox_idempotency_key_key UNIQUE (idempotency_key);


--
-- Name: projection_outbox projection_outbox_outbox_sequence_key; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.projection_outbox
    ADD CONSTRAINT projection_outbox_outbox_sequence_key UNIQUE (outbox_sequence);


--
-- Name: projection_outbox projection_outbox_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.projection_outbox
    ADD CONSTRAINT projection_outbox_pkey PRIMARY KEY (event_id);


--
-- Name: recommendation_queues recommendation_queues_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.recommendation_queues
    ADD CONSTRAINT recommendation_queues_pkey PRIMARY KEY (id);


--
-- Name: research_job_contracts research_job_contracts_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.research_job_contracts
    ADD CONSTRAINT research_job_contracts_pkey PRIMARY KEY (job_id);


--
-- Name: retrieval_audits retrieval_audits_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.retrieval_audits
    ADD CONSTRAINT retrieval_audits_pkey PRIMARY KEY (audit_id);


--
-- Name: story_lifecycle story_lifecycle_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.story_lifecycle
    ADD CONSTRAINT story_lifecycle_pkey PRIMARY KEY (story_id);


--
-- Name: story_packets story_packets_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.story_packets
    ADD CONSTRAINT story_packets_pkey PRIMARY KEY (story_id);


--
-- Name: sync_support sync_support_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.sync_support
    ADD CONSTRAINT sync_support_pkey PRIMARY KEY (id);


--
-- Name: task_identity_aliases task_identity_aliases_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.task_identity_aliases
    ADD CONSTRAINT task_identity_aliases_pkey PRIMARY KEY (alias_id);


--
-- Name: task_lifecycle_events task_lifecycle_events_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.task_lifecycle_events
    ADD CONSTRAINT task_lifecycle_events_pkey PRIMARY KEY (event_id);


--
-- Name: tasks tasks_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.tasks
    ADD CONSTRAINT tasks_pkey PRIMARY KEY (task_id);


--
-- Name: traces traces_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.traces
    ADD CONSTRAINT traces_pkey PRIMARY KEY (trace_id);


--
-- Name: canonical_ledger unique_evidence; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.canonical_ledger
    ADD CONSTRAINT unique_evidence UNIQUE (task_id, run_id, stage, artifact_path);


--
-- Name: external_references uq_external_references; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.external_references
    ADD CONSTRAINT uq_external_references UNIQUE (provider, reference_type, external_key);


--
-- Name: work_artifacts uq_work_artifacts; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_artifacts
    ADD CONSTRAINT uq_work_artifacts UNIQUE (work_id, relative_path);


--
-- Name: work_context_manifests uq_work_context_manifests; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_context_manifests
    ADD CONSTRAINT uq_work_context_manifests UNIQUE (work_id, generation);


--
-- Name: work_external_refs uq_work_external_refs; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_external_refs
    ADD CONSTRAINT uq_work_external_refs UNIQUE (work_id, reference_id, relation_role);


--
-- Name: work_nodes uq_work_nodes_canonical_key; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_nodes
    ADD CONSTRAINT uq_work_nodes_canonical_key UNIQUE (canonical_key);


--
-- Name: work_relationships uq_work_relationships; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_relationships
    ADD CONSTRAINT uq_work_relationships UNIQUE (source_work_id, target_work_id, relation_type);


--
-- Name: work_worktrees uq_worktrees_branch; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_worktrees
    ADD CONSTRAINT uq_worktrees_branch UNIQUE (branch_name);


--
-- Name: work_worktrees uq_worktrees_path; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_worktrees
    ADD CONSTRAINT uq_worktrees_path UNIQUE (worktree_path);


--
-- Name: vnext_execution_bindings vnext_execution_bindings_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.vnext_execution_bindings
    ADD CONSTRAINT vnext_execution_bindings_pkey PRIMARY KEY (run_id);


--
-- Name: vnext_lifecycle_event_log vnext_lifecycle_event_log_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.vnext_lifecycle_event_log
    ADD CONSTRAINT vnext_lifecycle_event_log_pkey PRIMARY KEY (event_id);


--
-- Name: vnext_lifecycle_idempotency_log vnext_lifecycle_idempotency_log_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.vnext_lifecycle_idempotency_log
    ADD CONSTRAINT vnext_lifecycle_idempotency_log_pkey PRIMARY KEY (idempotency_key);


--
-- Name: vnext_runs vnext_runs_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.vnext_runs
    ADD CONSTRAINT vnext_runs_pkey PRIMARY KEY (run_id);


--
-- Name: vnext_tasks vnext_tasks_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.vnext_tasks
    ADD CONSTRAINT vnext_tasks_pkey PRIMARY KEY (task_id);


--
-- Name: vnext_transactional_outbox vnext_transactional_outbox_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.vnext_transactional_outbox
    ADD CONSTRAINT vnext_transactional_outbox_pkey PRIMARY KEY (event_id);


--
-- Name: work_artifacts work_artifacts_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_artifacts
    ADD CONSTRAINT work_artifacts_pkey PRIMARY KEY (artifact_id);


--
-- Name: work_context_manifests work_context_manifests_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_context_manifests
    ADD CONSTRAINT work_context_manifests_pkey PRIMARY KEY (manifest_id);


--
-- Name: work_external_refs work_external_refs_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_external_refs
    ADD CONSTRAINT work_external_refs_pkey PRIMARY KEY (link_id);


--
-- Name: work_leases work_leases_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_leases
    ADD CONSTRAINT work_leases_pkey PRIMARY KEY (lease_id);


--
-- Name: work_nodes work_nodes_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_nodes
    ADD CONSTRAINT work_nodes_pkey PRIMARY KEY (work_id);


--
-- Name: work_relationships work_relationships_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_relationships
    ADD CONSTRAINT work_relationships_pkey PRIMARY KEY (relation_id);


--
-- Name: work_worktrees work_worktrees_pkey; Type: CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_worktrees
    ADD CONSTRAINT work_worktrees_pkey PRIMARY KEY (worktree_id);


--
-- Name: canonical_baseline_metadata canonical_baseline_metadata_pkey; Type: CONSTRAINT; Schema: ops; Owner: -
--

ALTER TABLE ONLY ops.canonical_baseline_metadata
    ADD CONSTRAINT canonical_baseline_metadata_pkey PRIMARY KEY (baseline_version);


--
-- Name: schema_migrations schema_migrations_pkey; Type: CONSTRAINT; Schema: ops; Owner: -
--

ALTER TABLE ONLY ops.schema_migrations
    ADD CONSTRAINT schema_migrations_pkey PRIMARY KEY (version);


--
-- Name: idx_bootstrap_ops_state; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_bootstrap_ops_state ON harness.bootstrap_operations USING btree (state);


--
-- Name: idx_bootstrap_ops_task_id; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_bootstrap_ops_task_id ON harness.bootstrap_operations USING btree (task_id);


--
-- Name: idx_decisions_status; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_decisions_status ON harness.decisions USING btree (status);


--
-- Name: idx_decisions_type; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_decisions_type ON harness.decisions USING btree (decision_type);


--
-- Name: idx_ext_refs_key; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_ext_refs_key ON harness.external_references USING btree (external_key);


--
-- Name: idx_ext_refs_lookup; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_ext_refs_lookup ON harness.external_references USING btree (provider, reference_type, external_key);


--
-- Name: idx_governance_lineage_edge_unique; Type: INDEX; Schema: harness; Owner: -
--

CREATE UNIQUE INDEX idx_governance_lineage_edge_unique ON harness.governance_lineage USING btree (entity_name, parent_entity, relationship);


--
-- Name: idx_learning_attr_origin_tier; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_learning_attr_origin_tier ON harness.learning_attribution_ledger USING btree (origin_system, subsystem_tier);


--
-- Name: idx_learning_attr_trace_id; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_learning_attr_trace_id ON harness.learning_attribution_ledger USING btree (trace_id);


--
-- Name: idx_lesson_status; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_lesson_status ON harness.lesson_candidates USING btree (status);


--
-- Name: idx_manifest_sha; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_manifest_sha ON harness.work_context_manifests USING btree (manifest_sha256);


--
-- Name: idx_outbox_claim_expires; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_outbox_claim_expires ON harness.projection_outbox USING btree (claim_expires_at) WHERE ((processed_at IS NULL) AND (dead_lettered_at IS NULL));


--
-- Name: idx_outbox_dead_letter; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_outbox_dead_letter ON harness.projection_outbox USING btree (dead_lettered_at) WHERE (dead_lettered_at IS NOT NULL);


--
-- Name: idx_outbox_min_unresolved; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_outbox_min_unresolved ON harness.projection_outbox USING btree (event_id) WHERE (processed_at IS NULL);


--
-- Name: idx_outbox_next_attempt; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_outbox_next_attempt ON harness.projection_outbox USING btree (next_attempt_at) WHERE ((processed_at IS NULL) AND (dead_lettered_at IS NULL));


--
-- Name: idx_outbox_publish_queue; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_outbox_publish_queue ON harness.projection_outbox USING btree (published_at, quarantined_at, available_at, created_at, outbox_sequence);


--
-- Name: idx_projection_outbox_processed_at; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_projection_outbox_processed_at ON harness.projection_outbox USING btree (processed_at) WHERE (processed_at IS NULL);


--
-- Name: idx_story_project; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_story_project ON harness.story_packets USING btree (project);


--
-- Name: idx_story_status; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_story_status ON harness.story_packets USING btree (status);


--
-- Name: idx_sync_support_registry_key_unique; Type: INDEX; Schema: harness; Owner: -
--

CREATE UNIQUE INDEX idx_sync_support_registry_key_unique ON harness.sync_support USING btree (registry_key);


--
-- Name: idx_task_identity_aliases_canonical; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_task_identity_aliases_canonical ON harness.task_identity_aliases USING btree (canonical_task_id);


--
-- Name: idx_task_identity_aliases_plan_hash; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_task_identity_aliases_plan_hash ON harness.task_identity_aliases USING btree (plan_sha256);


--
-- Name: idx_traces_created_at; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_traces_created_at ON harness.traces USING btree (created_at DESC);


--
-- Name: idx_traces_outcome; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_traces_outcome ON harness.traces USING btree (outcome);


--
-- Name: idx_traces_project; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_traces_project ON harness.traces USING btree (project);


--
-- Name: idx_traces_risk_lane; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_traces_risk_lane ON harness.traces USING btree (risk_lane);


--
-- Name: idx_work_artifacts_lookup; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_artifacts_lookup ON harness.work_artifacts USING btree (work_id, lifecycle_state);


--
-- Name: idx_work_artifacts_path; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_artifacts_path ON harness.work_artifacts USING btree (relative_path);


--
-- Name: idx_work_artifacts_worktree; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_artifacts_worktree ON harness.work_artifacts USING btree (worktree_id);


--
-- Name: idx_work_ext_ref_id; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_ext_ref_id ON harness.work_external_refs USING btree (reference_id);


--
-- Name: idx_work_ext_work_id; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_ext_work_id ON harness.work_external_refs USING btree (work_id);


--
-- Name: idx_work_leases_agent_session; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_leases_agent_session ON harness.work_leases USING btree (agent_id, session_id);


--
-- Name: idx_work_leases_expires; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_leases_expires ON harness.work_leases USING btree (expires_at) WHERE ((status)::text = ANY ((ARRAY['ACTIVE'::character varying, 'ACQUIRED'::character varying, 'RENEWED'::character varying])::text[]));


--
-- Name: idx_work_nodes_classification; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_nodes_classification ON harness.work_nodes USING btree (classification);


--
-- Name: idx_work_nodes_evidence_level; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_nodes_evidence_level ON harness.work_nodes USING btree (evidence_level);


--
-- Name: idx_work_nodes_kind; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_nodes_kind ON harness.work_nodes USING btree (work_kind);


--
-- Name: idx_work_nodes_metadata_gin; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_nodes_metadata_gin ON harness.work_nodes USING gin (metadata);


--
-- Name: idx_work_nodes_project_phase; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_nodes_project_phase ON harness.work_nodes USING btree (project_id, phase_id);


--
-- Name: idx_work_nodes_status; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_nodes_status ON harness.work_nodes USING btree (status);


--
-- Name: idx_work_nodes_sys_domain; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_nodes_sys_domain ON harness.work_nodes USING btree (system_key, domain_key);


--
-- Name: idx_work_nodes_task_id; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_nodes_task_id ON harness.work_nodes USING btree (task_id);


--
-- Name: idx_work_rel_parent_lookup; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_rel_parent_lookup ON harness.work_relationships USING btree (target_work_id, source_work_id) WHERE ((relation_type)::text = 'PARENT_OF'::text);


--
-- Name: idx_work_rel_source; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_rel_source ON harness.work_relationships USING btree (source_work_id);


--
-- Name: idx_work_rel_target; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_rel_target ON harness.work_relationships USING btree (target_work_id);


--
-- Name: idx_work_rel_type; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_work_rel_type ON harness.work_relationships USING btree (relation_type);


--
-- Name: idx_worktrees_status; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_worktrees_status ON harness.work_worktrees USING btree (status);


--
-- Name: idx_worktrees_work_id; Type: INDEX; Schema: harness; Owner: -
--

CREATE INDEX idx_worktrees_work_id ON harness.work_worktrees USING btree (work_id);


--
-- Name: uq_work_external_refs_one_primary; Type: INDEX; Schema: harness; Owner: -
--

CREATE UNIQUE INDEX uq_work_external_refs_one_primary ON harness.work_external_refs USING btree (work_id) WHERE (is_primary = true);


--
-- Name: uq_work_leases_active_work; Type: INDEX; Schema: harness; Owner: -
--

CREATE UNIQUE INDEX uq_work_leases_active_work ON harness.work_leases USING btree (work_id) WHERE ((status)::text = ANY ((ARRAY['ACTIVE'::character varying, 'ACQUIRED'::character varying, 'RENEWED'::character varying])::text[]));


--
-- Name: uq_work_leases_active_worktree; Type: INDEX; Schema: harness; Owner: -
--

CREATE UNIQUE INDEX uq_work_leases_active_worktree ON harness.work_leases USING btree (worktree_id) WHERE ((status)::text = ANY ((ARRAY['ACTIVE'::character varying, 'ACQUIRED'::character varying, 'RENEWED'::character varying])::text[]));


--
-- Name: uq_work_relationships_one_active_parent; Type: INDEX; Schema: harness; Owner: -
--

CREATE UNIQUE INDEX uq_work_relationships_one_active_parent ON harness.work_relationships USING btree (target_work_id) WHERE (((relation_type)::text = 'PARENT_OF'::text) AND ((status)::text = 'ACTIVE'::text));


--
-- Name: uq_work_worktrees_active_work; Type: INDEX; Schema: harness; Owner: -
--

CREATE UNIQUE INDEX uq_work_worktrees_active_work ON harness.work_worktrees USING btree (work_id) WHERE ((status)::text = 'ACTIVE'::text);


--
-- Name: canonical_ledger enforce_ledger_immutability_delete; Type: TRIGGER; Schema: harness; Owner: -
--

CREATE TRIGGER enforce_ledger_immutability_delete BEFORE DELETE ON harness.canonical_ledger FOR EACH ROW EXECUTE FUNCTION harness.prevent_ledger_modification();


--
-- Name: canonical_ledger enforce_ledger_immutability_update; Type: TRIGGER; Schema: harness; Owner: -
--

CREATE TRIGGER enforce_ledger_immutability_update BEFORE UPDATE ON harness.canonical_ledger FOR EACH ROW EXECUTE FUNCTION harness.prevent_ledger_modification();


--
-- Name: work_artifacts trg_sync_work_artifact_state; Type: TRIGGER; Schema: harness; Owner: -
--

CREATE TRIGGER trg_sync_work_artifact_state BEFORE INSERT OR UPDATE ON harness.work_artifacts FOR EACH ROW EXECUTE FUNCTION harness.fn_sync_work_artifact_state();


--
-- Name: vnext_execution_bindings trg_vnext_prevent_binding_mutation; Type: TRIGGER; Schema: harness; Owner: -
--

CREATE TRIGGER trg_vnext_prevent_binding_mutation BEFORE DELETE OR UPDATE ON harness.vnext_execution_bindings FOR EACH ROW EXECUTE FUNCTION harness.vnext_prevent_binding_mutation();


--
-- Name: vnext_tasks trg_vnext_validate_task_state_transition; Type: TRIGGER; Schema: harness; Owner: -
--

CREATE TRIGGER trg_vnext_validate_task_state_transition BEFORE UPDATE ON harness.vnext_tasks FOR EACH ROW EXECUTE FUNCTION harness.validate_vnext_task_state_transition();


--
-- Name: canonical_ledger trg_worm_canonical_ledger; Type: TRIGGER; Schema: harness; Owner: -
--

CREATE TRIGGER trg_worm_canonical_ledger BEFORE DELETE OR UPDATE ON harness.canonical_ledger FOR EACH ROW EXECUTE FUNCTION harness.prevent_worm_record_modification();


--
-- Name: task_lifecycle_events trg_worm_task_lifecycle_events; Type: TRIGGER; Schema: harness; Owner: -
--

CREATE TRIGGER trg_worm_task_lifecycle_events BEFORE DELETE OR UPDATE ON harness.task_lifecycle_events FOR EACH ROW EXECUTE FUNCTION harness.prevent_worm_record_modification();


--
-- Name: vnext_lifecycle_idempotency_log trg_worm_vnext_idemp_log; Type: TRIGGER; Schema: harness; Owner: -
--

CREATE TRIGGER trg_worm_vnext_idemp_log BEFORE DELETE OR UPDATE ON harness.vnext_lifecycle_idempotency_log FOR EACH ROW EXECUTE FUNCTION harness.prevent_worm_record_modification();


--
-- Name: vnext_lifecycle_event_log trg_worm_vnext_lifecycle_event_log; Type: TRIGGER; Schema: harness; Owner: -
--

CREATE TRIGGER trg_worm_vnext_lifecycle_event_log BEFORE DELETE OR UPDATE ON harness.vnext_lifecycle_event_log FOR EACH ROW EXECUTE FUNCTION harness.prevent_worm_record_modification();


--
-- Name: decisions decisions_trace_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.decisions
    ADD CONSTRAINT decisions_trace_id_fkey FOREIGN KEY (trace_id) REFERENCES harness.traces(trace_id) ON DELETE SET NULL;


--
-- Name: frictions frictions_trace_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.frictions
    ADD CONSTRAINT frictions_trace_id_fkey FOREIGN KEY (trace_id) REFERENCES harness.traces(trace_id) ON DELETE SET NULL;


--
-- Name: learning_attribution_ledger learning_attribution_ledger_lesson_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.learning_attribution_ledger
    ADD CONSTRAINT learning_attribution_ledger_lesson_id_fkey FOREIGN KEY (lesson_id) REFERENCES harness.lessons_learned(lesson_id);


--
-- Name: learning_attribution_ledger learning_attribution_ledger_trace_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.learning_attribution_ledger
    ADD CONSTRAINT learning_attribution_ledger_trace_id_fkey FOREIGN KEY (trace_id) REFERENCES harness.traces(trace_id) ON DELETE CASCADE;


--
-- Name: lesson_candidates lesson_candidates_trace_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.lesson_candidates
    ADD CONSTRAINT lesson_candidates_trace_id_fkey FOREIGN KEY (trace_id) REFERENCES harness.traces(trace_id) ON DELETE SET NULL;


--
-- Name: traces traces_story_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.traces
    ADD CONSTRAINT traces_story_id_fkey FOREIGN KEY (story_id) REFERENCES harness.story_packets(story_id) ON DELETE SET NULL;


--
-- Name: vnext_execution_bindings vnext_execution_bindings_run_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.vnext_execution_bindings
    ADD CONSTRAINT vnext_execution_bindings_run_id_fkey FOREIGN KEY (run_id) REFERENCES harness.vnext_runs(run_id);


--
-- Name: vnext_execution_bindings vnext_execution_bindings_task_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.vnext_execution_bindings
    ADD CONSTRAINT vnext_execution_bindings_task_id_fkey FOREIGN KEY (task_id) REFERENCES harness.vnext_tasks(task_id);


--
-- Name: work_artifacts work_artifacts_work_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_artifacts
    ADD CONSTRAINT work_artifacts_work_id_fkey FOREIGN KEY (work_id) REFERENCES harness.work_nodes(work_id) ON DELETE RESTRICT;


--
-- Name: work_artifacts work_artifacts_worktree_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_artifacts
    ADD CONSTRAINT work_artifacts_worktree_id_fkey FOREIGN KEY (worktree_id) REFERENCES harness.work_worktrees(worktree_id) ON DELETE RESTRICT;


--
-- Name: work_context_manifests work_context_manifests_work_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_context_manifests
    ADD CONSTRAINT work_context_manifests_work_id_fkey FOREIGN KEY (work_id) REFERENCES harness.work_nodes(work_id) ON DELETE RESTRICT;


--
-- Name: work_external_refs work_external_refs_reference_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_external_refs
    ADD CONSTRAINT work_external_refs_reference_id_fkey FOREIGN KEY (reference_id) REFERENCES harness.external_references(reference_id) ON DELETE CASCADE;


--
-- Name: work_external_refs work_external_refs_work_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_external_refs
    ADD CONSTRAINT work_external_refs_work_id_fkey FOREIGN KEY (work_id) REFERENCES harness.work_nodes(work_id) ON DELETE CASCADE;


--
-- Name: work_leases work_leases_work_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_leases
    ADD CONSTRAINT work_leases_work_id_fkey FOREIGN KEY (work_id) REFERENCES harness.work_nodes(work_id) ON DELETE RESTRICT;


--
-- Name: work_leases work_leases_worktree_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_leases
    ADD CONSTRAINT work_leases_worktree_id_fkey FOREIGN KEY (worktree_id) REFERENCES harness.work_worktrees(worktree_id) ON DELETE RESTRICT;


--
-- Name: work_relationships work_relationships_source_work_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_relationships
    ADD CONSTRAINT work_relationships_source_work_id_fkey FOREIGN KEY (source_work_id) REFERENCES harness.work_nodes(work_id) ON DELETE CASCADE;


--
-- Name: work_relationships work_relationships_target_work_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_relationships
    ADD CONSTRAINT work_relationships_target_work_id_fkey FOREIGN KEY (target_work_id) REFERENCES harness.work_nodes(work_id) ON DELETE CASCADE;


--
-- Name: work_worktrees work_worktrees_work_id_fkey; Type: FK CONSTRAINT; Schema: harness; Owner: -
--

ALTER TABLE ONLY harness.work_worktrees
    ADD CONSTRAINT work_worktrees_work_id_fkey FOREIGN KEY (work_id) REFERENCES harness.work_nodes(work_id) ON DELETE RESTRICT;


--
-- PostgreSQL database dump complete
--

\unrestrict Fl3I6AFZNnvul8FMNUinI0A0SWJRBmm8EAnTDFGq0HjsLrYX9GPLcQKfaghH7h1

