BEGIN;

CREATE TABLE incidents (
    id TEXT PRIMARY KEY,

    correlation_rule_id TEXT NOT NULL,
    correlation_rule_version TEXT NOT NULL,

    anchor_finding_id TEXT NOT NULL
        REFERENCES detection_findings(id)
        ON DELETE CASCADE,

    title TEXT NOT NULL,

    cluster_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    pod_uid TEXT NOT NULL,
    container_name TEXT NOT NULL,

    status TEXT NOT NULL DEFAULT 'open'
        CHECK (
            status IN (
                'open',
                'investigating',
                'contained',
                'resolved',
                'false_positive'
            )
        ),

    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (last_seen >= first_seen),

    UNIQUE (
        correlation_rule_id,
        correlation_rule_version,
        anchor_finding_id
    )
);

CREATE TABLE incident_findings (
    incident_id TEXT NOT NULL
        REFERENCES incidents(id)
        ON DELETE CASCADE,

    finding_id TEXT NOT NULL
        REFERENCES detection_findings(id)
        ON DELETE CASCADE,

    position INTEGER NOT NULL
        CHECK (position > 0),

    PRIMARY KEY (incident_id, finding_id),

    UNIQUE (incident_id, position)
);

CREATE INDEX idx_incidents_status
    ON incidents (status, created_at DESC);

CREATE INDEX idx_events_workload_window
    ON security_events (
        cluster_id,
        (payload #>> '{workload,namespace}'),
        (payload #>> '{workload,pod_uid}'),
        (payload #>> '{workload,container_name}'),
        event_timestamp
    );

COMMIT;
