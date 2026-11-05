-- target_db: os_services / os_services_v2_clean
-- Rollback: rollback_003_story_packets_status_lifecycle_expansion.sql
-- Description: Revert harness.story_packets_status_check constraint back to baseline 4 states.

BEGIN;

-- Map non-baseline states back to standard before applying strict constraint
UPDATE harness.story_packets 
SET status = 'open' 
WHERE status NOT IN ('open', 'in_progress', 'completed', 'cancelled');

ALTER TABLE harness.story_packets 
    DROP CONSTRAINT IF EXISTS story_packets_status_check;

ALTER TABLE harness.story_packets 
    ADD CONSTRAINT story_packets_status_check 
    CHECK (status = ANY (ARRAY[
        'open'::text, 
        'in_progress'::text, 
        'completed'::text, 
        'cancelled'::text
    ]));

COMMIT;
