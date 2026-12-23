package postgres

import (
	"context"
	"fmt"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/execution"
)

func (r *SimulationJobRepository) ListAudit(
	ctx context.Context,
	jobID string,
) ([]execution.AuditEntry, error) {

	const query = `
		SELECT
		    a.id,
		    a.job_id,
		    a.action,
		    a.actor_id,
		    a.reason,
		    a.job_version,
		    a.attempt,
		    a.occurred_at
		FROM simulation_job_audit a
		JOIN simulation_jobs j
		    ON j.id = a.job_id
		WHERE j.id = $1
		ORDER BY a.job_version ASC
	`

	rows, err := r.pool.Query(
		ctx,
		query,
		jobID,
	)

	if err != nil {
		return nil, fmt.Errorf(
			"query simulation audit: %w", err,
		)
	}

	defer rows.Close()

	entries := make([]execution.AuditEntry, 0)

	for rows.Next() {
		var entry execution.AuditEntry

		err := rows.Scan(
			&entry.ID,
			&entry.JobID,
			&entry.Action,
			&entry.ActorID,
			&entry.Reason,
			&entry.JobVersion,
			&entry.Attempt,
			&entry.OccurredAt,
		)

		if err != nil {
			return nil, fmt.Errorf(
				"scan simulation audit: %w", err,
			)
		}

		entries = append(entries, entry)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	if len(entries) == 0 {
		return nil, execution.ErrJobNotFound
	}

	return entries, nil
}
