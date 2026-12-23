BEGIN;

DROP INDEX idx_detection_pending;

ALTER TABLE detection_jobs
    DROP CONSTRAINT valid_attempts,
    DROP COLUMN attempts,
    DROP COLUMN next_attempt_at;

CREATE INDEX idx_detection_pending
    ON detection_jobs (created_at, event_id)
    WHERE status = 'pending';

COMMIT;
