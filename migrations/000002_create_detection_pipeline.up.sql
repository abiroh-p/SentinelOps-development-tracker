BEGIN;

LOCK TABLE security_events
    IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE detection_jobs (
    event_id TEXT PRIMARY KEY
        REFERENCES security_events(id)
        ON DELETE CASCADE,

    status TEXT NOT NULL DEFAULT 'pending',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    finished_at TIMESTAMPTZ,

    failure_reason TEXT,

    CONSTRAINT valid_detection_status
        CHECK (
            status IN (
                'pending',
                'completed',
                'failed'
            )
        )
);

CREATE INDEX idx_detection_pending
    ON detection_jobs (created_at, event_id)
    WHERE status = 'pending';

CREATE TABLE detection_findings (
    id TEXT PRIMARY KEY,

    event_id TEXT NOT NULL
        REFERENCES security_events(id)
        ON DELETE CASCADE,

    rule_id TEXT NOT NULL,

    rule_version TEXT NOT NULL,

    title TEXT NOT NULL,

    description TEXT NOT NULL,

    severity TEXT NOT NULL,

    detected_at TIMESTAMPTZ NOT NULL,

    UNIQUE (
        event_id,
        rule_id,
        rule_version
    )
);

CREATE INDEX idx_findings_event
    ON detection_findings (event_id);

CREATE INDEX idx_findings_severity_timestamp
    ON detection_findings (
        severity,
        detected_at DESC
    );

CREATE FUNCTION enqueue_detection_job()
RETURNS TRIGGER AS $$
BEGIN
    INSERT INTO detection_jobs (event_id)
    VALUES (NEW.id)
    ON CONFLICT (event_id) DO NOTHING;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER security_event_detection_trigger
AFTER INSERT ON security_events
FOR EACH ROW
EXECUTE FUNCTION enqueue_detection_job();

-- Backfill existing security events

INSERT INTO detection_jobs (event_id)
SELECT id FROM security_events
ON CONFLICT (event_id) DO NOTHING;

COMMIT;
