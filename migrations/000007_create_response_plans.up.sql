BEGIN;

CREATE TABLE response_plans (
    id TEXT PRIMARY KEY,

    incident_id TEXT NOT NULL
        REFERENCES incidents(id)
        ON DELETE CASCADE,

    incident_version BIGINT NOT NULL
        CHECK (incident_version >= 1),

    policy_version TEXT NOT NULL,

    status TEXT NOT NULL DEFAULT 'pending_approval'
        CHECK (
            status IN (
                'pending_approval',
                'approved',
                'rejected',
                'stale'
            )
        ),

    version BIGINT NOT NULL DEFAULT 1
        CHECK (version >= 1),

    requested_by TEXT NOT NULL,

    reviewed_by TEXT,
    review_reason TEXT,
    reviewed_at TIMESTAMPTZ,

    plan JSONB NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (jsonb_typeof(plan) = 'object'),

    CHECK (
        (plan->>'id') IS NOT DISTINCT FROM id
    ),

    CHECK (
        (plan->>'mode') IS NOT DISTINCT FROM 'dry_run'
    ),

    CHECK (
        (plan->>'execution_allowed')
        IS NOT DISTINCT FROM 'false'
    ),

    CHECK (
        (
            status = 'pending_approval'
            AND reviewed_by IS NULL
            AND review_reason IS NULL
            AND reviewed_at IS NULL
        )
        OR
        (
            status <> 'pending_approval'
            AND reviewed_by IS NOT NULL
            AND review_reason IS NOT NULL
            AND reviewed_at IS NOT NULL
        )
    )
);

CREATE INDEX idx_response_plans_incident
    ON response_plans (incident_id, created_at DESC);

CREATE INDEX idx_response_plans_status
    ON response_plans (status, created_at DESC);

CREATE TABLE response_plan_audit (
    id BIGSERIAL PRIMARY KEY,

    plan_id TEXT NOT NULL
        REFERENCES response_plans(id)
        ON DELETE CASCADE,

    action TEXT NOT NULL
        CHECK (
            action IN (
                'requested',
                'approved',
                'rejected',
                'stale'
            )
        ),

    actor_id TEXT NOT NULL,
    reason TEXT NOT NULL,

    plan_version BIGINT NOT NULL,

    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_response_audit_plan
    ON response_plan_audit (plan_id, id);

CREATE FUNCTION record_response_plan_creation()
RETURNS TRIGGER AS $$
BEGIN
    INSERT INTO response_plan_audit (
        plan_id,
        action,
        actor_id,
        reason,
        plan_version
    )
    VALUES (
        NEW.id,
        'requested',
        NEW.requested_by,
        'Dry-run remediation plan requested',
        NEW.version
    );

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER response_plan_creation_audit
AFTER INSERT ON response_plans
FOR EACH ROW
EXECUTE FUNCTION record_response_plan_creation();

COMMIT;
