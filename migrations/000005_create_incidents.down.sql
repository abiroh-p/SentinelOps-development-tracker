BEGIN;

DROP TABLE incident_findings;
DROP TABLE incidents;
DROP INDEX idx_events_workload_window;

COMMIT;
