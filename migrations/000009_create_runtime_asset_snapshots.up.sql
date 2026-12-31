
BEGIN;

CREATE TABLE runtime_asset_snapshots (
    id TEXT PRIMARY KEY
        CHECK (id ~ '^[0-9a-f]{64}$'),

    schema_version TEXT NOT NULL
        CHECK (schema_version = '1.1'),

    cluster_id TEXT NOT NULL,
    cluster_uid TEXT NOT NULL,

    namespace TEXT NOT NULL,
    namespace_uid TEXT NOT NULL,

    pod_name TEXT NOT NULL,
    pod_uid TEXT NOT NULL,

    container_name TEXT NOT NULL,
    container_id TEXT NOT NULL
        CHECK (
            container_id ~ '^containerd://[0-9a-f]{64}$'
        ),

    resource_version TEXT NOT NULL,

    captured_at TIMESTAMPTZ NOT NULL,
    event_observed_at TIMESTAMPTZ NOT NULL,

    payload JSONB NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (jsonb_typeof(payload) = 'object'),

    CHECK (
        event_observed_at
        <= captured_at + INTERVAL '5 seconds'
    ),

    CHECK (
        payload->>'schema_version'
        IS NOT DISTINCT FROM schema_version
    ),

    CHECK (
        payload->>'cluster_uid'
        IS NOT DISTINCT FROM cluster_uid
    ),

    CHECK (
        payload->>'pod_uid'
        IS NOT DISTINCT FROM pod_uid
    ),

    CHECK (
        payload->>'container_id'
        IS NOT DISTINCT FROM container_id
    )
);

CREATE INDEX idx_runtime_assets_workload
    ON runtime_asset_snapshots (
        cluster_uid,
        cluster_id,
        namespace_uid,
        pod_uid,
        container_name,
        container_id,
        captured_at DESC
    );

CREATE INDEX idx_runtime_assets_captured_at
    ON runtime_asset_snapshots (
        captured_at DESC
    );

COMMIT;
