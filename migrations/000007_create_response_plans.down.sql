BEGIN;

DROP TRIGGER response_plan_creation_audit ON response_plans;
DROP FUNCTION record_response_plan_creation();

DROP TABLE response_plan_audit;
DROP TABLE response_plans;

COMMIT;
