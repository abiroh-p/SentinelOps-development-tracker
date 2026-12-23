BEGIN;

CREATE TABLE security_events (
    id TEXT PRIMARY KEY,

    schema_version TEXT NOT NULL,

    event_timestamp TIMESTAMPTZ NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL,

    source TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,

    cluster_id TEXT,

    action TEXT NOT NULL,
    outcome TEXT NOT NULL,

    payload JSONB NOT NULL,

    CONSTRAINT valid_payload
        CHECK (jsonb_typeof(payload) = 'object')
);

CREATE INDEX idx_events_timestamp
    ON security_events (event_timestamp DESC);

CREATE INDEX idx_events_source_timestamp
    ON security_events (source, event_timestamp DESC);

CREATE INDEX idx_events_severity_timestamp
    ON security_events (severity, event_timestamp DESC);

CREATE INDEX idx_events_cluster_timestamp
    ON security_events (cluster_id, event_timestamp DESC);

COMMIT;