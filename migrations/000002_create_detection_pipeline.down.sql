BEGIN;

DROP TRIGGER security_event_detection_trigger
    ON security_events;

DROP FUNCTION enqueue_detection_job();

DROP TABLE detection_findings;

DROP TABLE detection_jobs;

COMMIT;
