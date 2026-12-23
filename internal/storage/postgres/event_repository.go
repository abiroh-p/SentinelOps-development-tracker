package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage"
)

type EventRepository struct {
	pool *pgxpool.Pool
}

var _ storage.EventRepository = (*EventRepository)(nil)

func NewEventRepository(
	pool *pgxpool.Pool,
) *EventRepository {
	return &EventRepository{
		pool: pool,
	}
}

func (r *EventRepository) Save(
	ctx context.Context,
	e event.Event,
) (bool, error) {

	if err := e.Validate(); err != nil {
		return false, fmt.Errorf(
			"invalid event: %w", err,
		)
	}

	payload, err := json.Marshal(e)

	if err != nil {
		return false, fmt.Errorf(
			"encode event payload: %w", err,
		)
	}

	const query = `
        INSERT INTO security_events (
            id,
            schema_version,
            event_timestamp,
            ingested_at,
            source,
            category,
            severity,
            cluster_id,
            action,
            outcome,
            payload
        )
        VALUES (
            $1, $2, $3, $4, $5, $6,
            $7, NULLIF($8::text, ''),
            $9, $10, $11::jsonb
        )
        ON CONFLICT (id) DO NOTHING
    `

	result, err := r.pool.Exec(
		ctx,
		query,
		e.ID,
		e.SchemaVersion,
		e.Timestamp,
		e.IngestedAt,
		e.Source,
		string(e.Category),
		string(e.Severity),
		e.ClusterID,
		e.Action,
		string(e.Outcome),
		string(payload),
	)

	if err != nil {
		return false, fmt.Errorf(
			"insert security event: %w", err,
		)
	}

	return result.RowsAffected() == 1, nil
}
