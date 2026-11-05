-- target_db: os_services / os_services_v2_clean
-- Migration: 003_story_packets_status_lifecycle_expansion.sql
-- Description: Expand harness.story_packets_status_check constraint to accept vNext Harness lifecycle states.

BEGIN;

ALTER TABLE harness.story_packets 
    DROP CONSTRAINT IF EXISTS story_packets_status_check;

ALTER TABLE harness.story_packets 
    ADD CONSTRAINT story_packets_status_check 
    CHECK (status = ANY (ARRAY[
        'open'::text, 
        'in_progress'::text, 
        'completed'::text, 
        'cancelled'::text,
        'PREPARED'::text,
        'READY_FOR_OWNER_REVIEW'::text,
        'CLOSED_WITH_EVIDENCE'::text,
        'MERGED_PENDING_CLOSEOUT'::text,
        'implemented'::text
    ]));

COMMIT;
