BEGIN;

ALTER TABLE security_events
ADD COLUMN runtime_asset_snapshot_id TEXT
    REFERENCES runtime_asset_snapshots(id);

ALTER TABLE security_events
ADD CONSTRAINT runtime_asset_native_source_only
CHECK (
    runtime_asset_snapshot_id IS NULL
    OR source = 'kubearmor-native'
);

ALTER TABLE risk_assessments
ADD COLUMN runtime_asset_snapshot_id TEXT
    REFERENCES runtime_asset_snapshots(id);

CREATE INDEX idx_events_runtime_asset_snapshot
    ON security_events (runtime_asset_snapshot_id)
    WHERE runtime_asset_snapshot_id IS NOT NULL;

CREATE INDEX idx_risk_runtime_asset_snapshot
    ON risk_assessments (runtime_asset_snapshot_id)
    WHERE runtime_asset_snapshot_id IS NOT NULL;

COMMIT;
