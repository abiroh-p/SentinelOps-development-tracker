BEGIN;

CREATE TABLE simulation_jobs (
    id TEXT PRIMARY KEY,

    plan_id TEXT NOT NULL
        REFERENCES response_plans(id) ON DELETE CASCADE,

    plan_version BIGINT NOT NULL CHECK (plan_version > 0),

    mode TEXT NOT NULL DEFAULT 'simulation'
        CHECK (mode = 'simulation'),

    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'running',
                'simulated',
                'blocked',
                'failed'
            )
        ),

    version BIGINT NOT NULL DEFAULT 1
        CHECK (version > 0),

    attempts INTEGER NOT NULL DEFAULT 0
        CHECK (attempts BETWEEN 0 AND 5),

    requested_by TEXT NOT NULL
        CHECK (BTRIM(requested_by) <> ''),

    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    lease_owner TEXT,
    lease_token TEXT,
    leased_until TIMESTAMPTZ,

    receipt JSONB,
    failure_reason TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,

    UNIQUE (plan_id, plan_version),

    CHECK (id ~ '^[a-f0-9]{64}$'),

    CHECK (
        (
            status = 'running'
            AND lease_owner IS NOT NULL
            AND lease_token IS NOT NULL
            AND leased_until IS NOT NULL
        )
        OR
        (
            status <> 'running'
            AND lease_owner IS NULL
            AND lease_token IS NULL
            AND leased_until IS NULL
        )
    ),

    CHECK (
        (status IN ('simulated', 'blocked', 'failed'))
        = (finished_at IS NOT NULL)
    ),

    CHECK (
        (status = 'simulated') = (receipt IS NOT NULL)
    ),

    CHECK (
        status <> 'pending' OR attempts < 5
    ),

    CHECK (
        status = 'pending' OR attempts > 0
    ),

    CHECK (
        status NOT IN ('blocked', 'failed')
        OR (
            failure_reason IS NOT NULL
            AND BTRIM(failure_reason) <> ''
        )
    ),

    CHECK (
        status <> 'simulated' OR failure_reason IS NULL
    ),

    CHECK (
        receipt IS NULL
        OR (
            jsonb_typeof(receipt) = 'object'
            AND receipt->>'simulation_id' = id
            AND receipt->>'plan_id' = plan_id
            AND receipt->'plan_version' = TO_JSONB(plan_version)
            AND receipt->>'mode' = 'simulation'
            AND receipt->>'status' = 'simulated'
            AND receipt->'mutation_performed' = 'false'::jsonb
            AND receipt->'containment_verified' = 'false'::jsonb
        ) IS TRUE
    )
);

CREATE INDEX simulation_jobs_pending_idx
    ON simulation_jobs (
        next_attempt_at,
        created_at,
        id
    )
    WHERE status = 'pending';

CREATE INDEX simulation_jobs_expired_lease_idx
    ON simulation_jobs (leased_until)
    WHERE status = 'running';

CREATE TABLE simulation_job_audit (
    id BIGSERIAL PRIMARY KEY,

    job_id TEXT NOT NULL
        REFERENCES simulation_jobs(id) ON DELETE CASCADE,

    action TEXT NOT NULL
        CHECK (
            action IN (
                'queued',
                'claimed',
                'retry_scheduled',
                'lease_expired',
                'simulated',
                'blocked',
                'failed'
            )
        ),

    actor_id TEXT NOT NULL
        CHECK (BTRIM(actor_id) <> ''),

    reason TEXT NOT NULL,

    job_version BIGINT NOT NULL
        CHECK (job_version > 0),

    attempt INTEGER NOT NULL
        CHECK (attempt BETWEEN 0 AND 5),

    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (job_id, job_version)
);

CREATE FUNCTION record_simulation_job_enqueue()
RETURNS TRIGGER AS $$
BEGIN
    INSERT INTO simulation_job_audit (
        job_id,
        action,
        actor_id,
        reason,
        job_version,
        attempt
    )
    VALUES (
        NEW.id,
        'queued',
        NEW.requested_by,
        'Simulation job requested',
        NEW.version,
        NEW.attempts
    );

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER simulation_job_enqueue_audit
AFTER INSERT ON simulation_jobs
FOR EACH ROW
EXECUTE FUNCTION record_simulation_job_enqueue();

COMMIT;
