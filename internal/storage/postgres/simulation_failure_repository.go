package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/execution"
)

func (r *SimulationJobRepository) Fail(
	ctx context.Context,
	lease execution.Lease,
	code execution.FailureCode,
) (execution.Job, error) {

	if lease.Job.ID == "" ||
		lease.Job.LeaseOwner == nil ||
		lease.Job.Version < 1 ||
		len(lease.Token) != 64 {

		return execution.Job{}, execution.ErrInvalidLease
	}

	tx, err := r.pool.BeginTx(
		ctx,
		pgx.TxOptions{
			IsoLevel: pgx.ReadCommitted,
		},
	)

	if err != nil {
		return execution.Job{}, err
	}

	defer rollbackSimulationLease(tx)

	var attempts int

	err = tx.QueryRow(
		ctx,
		`SELECT attempts
		 FROM simulation_jobs
		 WHERE id = $1
		 FOR UPDATE`,
		lease.Job.ID,
	).Scan(&attempts)

	if errors.Is(err, pgx.ErrNoRows) {
		return execution.Job{}, execution.ErrLeaseLost
	}

	if err != nil {
		return execution.Job{}, err
	}

	status, err := code.Outcome(attempts)

	if err != nil {
		return execution.Job{}, err
	}

	action := "retry_scheduled"

	switch status {
	case execution.JobBlocked:
		action = "blocked"

	case execution.JobFailed:
		action = "failed"
	}

	delay := int(
		execution.RetryDelay(attempts).Seconds(),
	)

	const query = `
		UPDATE simulation_jobs
		SET status = $5,
		    version = version + 1,
		    failure_reason = $6,
		    lease_owner = NULL,
		    lease_token = NULL,
		    leased_until = NULL,
		    updated_at = clock_timestamp(),
		    next_attempt_at = CASE
		        WHEN $5 = 'pending'
		        THEN clock_timestamp()
		             + $7::integer * INTERVAL '1 second'
		        ELSE next_attempt_at
		    END,
		    finished_at = CASE
		        WHEN $5 = 'pending'
		        THEN NULL
		        ELSE clock_timestamp()
		    END
		WHERE id = $1
		  AND status = 'running'
		  AND lease_owner = $2
		  AND lease_token = $3
		  AND version = $4
		  AND plan_id = $8
		  AND plan_version = $9
		  AND leased_until > clock_timestamp()
		RETURNING version, attempts
	`

	var version int64

	err = tx.QueryRow(
		ctx,
		query,
		lease.Job.ID,
		*lease.Job.LeaseOwner,
		lease.Token,
		lease.Job.Version,
		string(status),
		string(code),
		delay,
		lease.Job.PlanID,
		lease.Job.PlanVersion,
	).Scan(
		&version,
		&attempts,
	)

	if errors.Is(err, pgx.ErrNoRows) {
		return execution.Job{}, execution.ErrLeaseLost
	}

	if err != nil {
		return execution.Job{},
			fmt.Errorf("persist simulation failure: %w", err)
	}

	return commitSimulationLeaseChange(
		ctx,
		tx,
		lease.Job.ID,
		action,
		*lease.Job.LeaseOwner,
		string(code),
		version,
		attempts,
	)
}
