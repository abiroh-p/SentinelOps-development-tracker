BEGIN;

CREATE TABLE risk_assessments (
    finding_id TEXT NOT NULL
        REFERENCES detection_findings(id)
        ON DELETE CASCADE,

    model_version TEXT NOT NULL,
    inventory_version TEXT NOT NULL,

    asset_id TEXT,
    asset_matched BOOLEAN NOT NULL,
    resolution_reason TEXT NOT NULL,

    score INTEGER NOT NULL
        CHECK (score BETWEEN 0 AND 100),

    raw_score INTEGER NOT NULL,

    risk_level TEXT NOT NULL
        CHECK (
            risk_level IN (
                'low',
                'medium',
                'high',
                'critical'
            )
        ),

    provisional BOOLEAN NOT NULL,

    asset_context JSONB NOT NULL,
    factors JSONB NOT NULL,
    missing_context JSONB NOT NULL,

    assessed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (
        finding_id,
        model_version,
        inventory_version
    ),

    CHECK (jsonb_typeof(asset_context) = 'object'),
    CHECK (jsonb_typeof(factors) = 'array'),
    CHECK (jsonb_typeof(missing_context) = 'array'),

    CHECK (
        (asset_matched AND asset_id IS NOT NULL)
        OR
        (NOT asset_matched AND asset_id IS NULL)
    )
);

CREATE INDEX idx_risk_score
    ON risk_assessments (
        score DESC,
        assessed_at DESC
    );

CREATE INDEX idx_risk_level
    ON risk_assessments (
        risk_level,
        assessed_at DESC
    );

COMMIT;
