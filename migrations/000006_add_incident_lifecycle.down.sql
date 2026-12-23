BEGIN;

DROP TRIGGER incident_creation_audit ON incidents;
DROP FUNCTION record_incident_creation();

DROP TABLE incident_audit_log;

ALTER TABLE incidents
    DROP COLUMN version,
    DROP COLUMN updated_at;

COMMIT;
