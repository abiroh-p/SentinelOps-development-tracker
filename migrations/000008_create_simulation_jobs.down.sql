BEGIN;

DROP TABLE IF EXISTS simulation_job_audit;

DROP TABLE IF EXISTS simulation_jobs;

DROP FUNCTION IF EXISTS record_simulation_job_enqueue();

COMMIT;
