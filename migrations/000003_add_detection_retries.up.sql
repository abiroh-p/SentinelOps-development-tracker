BEGIN;

ALTER TABLE detection_jobs
    ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0,

    ADD COLUMN next_attempt_at TIMESTAMPTZ
        NOT NULL DEFAULT NOW(),

    ADD CONSTRAINT valid_attempts
        CHECK (attempts >= 0);

DROP INDEX idx_detection_pending;

CREATE INDEX idx_detection_pending
    ON detection_jobs (
        next_attempt_at,
        created_at,
        event_id
    )
    WHERE status = 'pending';

COMMIT;

