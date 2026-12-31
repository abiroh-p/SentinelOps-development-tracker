BEGIN;

DROP INDEX idx_risk_runtime_asset_snapshot;

DROP INDEX idx_events_runtime_asset_snapshot;

ALTER TABLE risk_assessments
DROP COLUMN runtime_asset_snapshot_id;

ALTER TABLE security_events
DROP CONSTRAINT runtime_asset_native_source_only;

ALTER TABLE security_events
DROP COLUMN runtime_asset_snapshot_id;

COMMIT;
