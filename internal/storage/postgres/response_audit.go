package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

func (r *ResponseRepository) ListAudit(
	ctx context.Context,
	planID string,
) ([]response.AuditEntry, error) {

	const query = `
        SELECT
            p.id,
            a.id,
            a.action,
            a.actor_id,
            COALESCE(a.reason, ''),
            a.plan_version,
            a.occurred_at
        FROM response_plans p
        LEFT JOIN response_plan_audit a
            ON a.plan_id = p.id
        WHERE p.id = $1
        ORDER BY a.id DESC
    `

	rows, err := r.pool.Query(
		ctx,
		query,
		planID,
	)

	if err != nil {
		return nil, fmt.Errorf(
			"query response audit: %w", err,
		)
	}

	defer rows.Close()

	entries := make([]response.AuditEntry, 0)

	for rows.Next() {
		var entry response.AuditEntry

		var id *int64
		var action *string
		var actorID *string
		var version *int64
		var occurredAt *time.Time

		err := rows.Scan(
			&entry.PlanID,
			&id,
			&action,
			&actorID,
			&entry.Reason,
			&version,
			&occurredAt,
		)

		if err != nil {
			return nil, fmt.Errorf(
				"scan response audit: %w", err,
			)
		}

		if id == nil ||
			action == nil ||
			actorID == nil ||
			version == nil ||
			occurredAt == nil {

			return nil, errors.New(
				"response plan audit integrity violation",
			)
		}

		entry.ID = *id
		entry.Action = *action
		entry.ActorID = *actorID
		entry.PlanVersion = *version
		entry.OccurredAt = *occurredAt

		entries = append(entries, entry)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf(
			"read response audit: %w", err,
		)
	}

	if len(entries) == 0 {
		return nil, response.ErrPlanNotFound
	}

	return entries, nil
}
