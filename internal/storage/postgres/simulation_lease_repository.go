package postgres

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/execution"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
)

func rollbackSimulationLease(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		2*time.Second,
	)
	defer cancel()

	_ = tx.Rollback(ctx)
}

func validSimulationWorker(workerID string) bool {
	return strings.TrimSpace(workerID) != "" &&
		len(workerID) <= 128
}

func newSimulationLeaseToken() (string, error) {
	var randomBytes [32]byte

	if _, err := rand.Read(randomBytes[:]); err != nil {
		return "", err
	}

	return hex.EncodeToString(randomBytes[:]), nil
}

func (r *SimulationJobRepository) Claim(
	ctx context.Context,
	workerID string,
	duration time.Duration,
) (execution.Lease, bool, error) {

	if !validSimulationWorker(workerID) ||
		duration < 15*time.Second ||
		duration > 120*time.Second ||
		duration%time.Second != 0 {

		return execution.Lease{}, false,
			execution.ErrInvalidLease
	}

	token, err := newSimulationLeaseToken()
	if err != nil {
		return execution.Lease{}, false, err
	}

	tx, err := r.pool.BeginTx(
		ctx,
		pgx.TxOptions{IsoLevel: pgx.ReadCommitted},
	)
	if err != nil {
		return execution.Lease{}, false, err
	}
	defer rollbackSimulationLease(tx)

	const query = `
		WITH candidate AS (
			SELECT id
			FROM simulation_jobs
			WHERE status = 'pending'
			  AND next_attempt_at <= clock_timestamp()
			  AND attempts < $3
			ORDER BY next_attempt_at, created_at, id
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE simulation_jobs j
		SET status = 'running',
		    version = j.version + 1,
		    attempts = j.attempts + 1,
		    lease_owner = $1,
		    lease_token = $2,
		    leased_until = clock_timestamp()
		        + $4::integer * INTERVAL '1 second',
		    failure_reason = NULL,
		    updated_at = clock_timestamp()
		FROM candidate
		WHERE j.id = candidate.id
		RETURNING j.id, j.version, j.attempts
	`

	var jobID string
	var version int64
	var attempts int

	err = tx.QueryRow(
		ctx,
		query,
		workerID,
		token,
		execution.MaxAttempts,
		int(duration.Seconds()),
	).Scan(&jobID, &version, &attempts)

	if errors.Is(err, pgx.ErrNoRows) {
		return execution.Lease{}, false, nil
	}

	if err != nil {
		return execution.Lease{}, false,
			fmt.Errorf("claim simulation job: %w", err)
	}

	job, err := commitSimulationLeaseChange(
		ctx, tx, jobID, "claimed",
		workerID, "Worker acquired lease",
		version, attempts,
	)
	if err != nil {
		return execution.Lease{}, false, err
	}

	return execution.Lease{
		Job:   job,
		Token: token,
	}, true, nil
}

func (r *SimulationJobRepository) RecoverExpired(
	ctx context.Context,
	workerID string,
) (execution.Job, bool, error) {

	if !validSimulationWorker(workerID) {
		return execution.Job{}, false,
			execution.ErrInvalidLease
	}

	tx, err := r.pool.BeginTx(
		ctx,
		pgx.TxOptions{IsoLevel: pgx.ReadCommitted},
	)
	if err != nil {
		return execution.Job{}, false, err
	}
	defer rollbackSimulationLease(tx)

	const query = `
		WITH candidate AS (
			SELECT id
			FROM simulation_jobs
			WHERE status = 'running'
			  AND leased_until <= clock_timestamp()
			ORDER BY leased_until, id
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE simulation_jobs j
		SET status = CASE
		        WHEN j.attempts >= $1 THEN 'failed'
		        ELSE 'pending'
		    END,
		    version = j.version + 1,
		    lease_owner = NULL,
		    lease_token = NULL,
		    leased_until = NULL,
		    next_attempt_at = clock_timestamp(),
		    failure_reason = 'lease_expired',
		    updated_at = clock_timestamp(),
		    finished_at = CASE
		        WHEN j.attempts >= $1
		        THEN clock_timestamp()
		        ELSE NULL
		    END
		FROM candidate
		WHERE j.id = candidate.id
		RETURNING j.id, j.status, j.version, j.attempts
	`

	var jobID, status string
	var version int64
	var attempts int

	err = tx.QueryRow(
		ctx,
		query,
		execution.MaxAttempts,
	).Scan(&jobID, &status, &version, &attempts)

	if errors.Is(err, pgx.ErrNoRows) {
		return execution.Job{}, false, nil
	}

	if err != nil {
		return execution.Job{}, false,
			fmt.Errorf("recover expired simulation lease: %w", err)
	}

	action := "lease_expired"

	if status == "failed" {
		action = "failed"
	}

	job, err := commitSimulationLeaseChange(
		ctx, tx, jobID, action,
		workerID, "Previous worker lease expired",
		version, attempts,
	)

	if err != nil {
		return execution.Job{}, false, err
	}

	return job, true, nil
}

func (r *SimulationJobRepository) Complete(
	ctx context.Context,
	lease execution.Lease,
	receipt execution.Receipt,
) (execution.Job, error) {

	if lease.Job.ID == "" ||
		lease.Job.LeaseOwner == nil ||
		lease.Job.Version < 1 ||
		len(lease.Token) != 64 {

		return execution.Job{}, execution.ErrInvalidLease
	}

	if receipt.SimulationID != lease.Job.ID ||
		receipt.PlanID != lease.Job.PlanID ||
		receipt.PlanVersion != lease.Job.PlanVersion ||
		receipt.Action != policy.ActionIsolatePod ||
		receipt.Mode != execution.ModeSimulation ||
		receipt.Status != execution.StatusSimulated ||
		receipt.MutationPerformed ||
		receipt.ContainmentVerified ||
		receipt.CompletedAt.IsZero() {

		return execution.Job{}, execution.ErrInvalidReceipt
	}

	payload, err := json.Marshal(receipt)
	if err != nil {
		return execution.Job{}, err
	}

	tx, err := r.pool.BeginTx(
		ctx,
		pgx.TxOptions{IsoLevel: pgx.ReadCommitted},
	)
	if err != nil {
		return execution.Job{}, err
	}
	defer rollbackSimulationLease(tx)

	// Acquire the lock before evaluating lease expiration.
	var lockedID string

	err = tx.QueryRow(
		ctx,
		`SELECT id FROM simulation_jobs
		 WHERE id = $1 FOR UPDATE`,
		lease.Job.ID,
	).Scan(&lockedID)

	if errors.Is(err, pgx.ErrNoRows) {
		return execution.Job{}, execution.ErrLeaseLost
	}

	if err != nil {
		return execution.Job{}, err
	}

	const query = `
		UPDATE simulation_jobs
		SET status = 'simulated',
		    version = version + 1,
		    receipt = $7::jsonb,
		    lease_owner = NULL,
		    lease_token = NULL,
		    leased_until = NULL,
		    failure_reason = NULL,
		    updated_at = clock_timestamp(),
		    finished_at = clock_timestamp()
		WHERE id = $1
		  AND status = 'running'
		  AND lease_owner = $2
		  AND lease_token = $3
		  AND version = $4
		  AND plan_id = $5
		  AND plan_version = $6
		  AND leased_until > clock_timestamp()
		RETURNING version, attempts
	`

	var version int64
	var attempts int

	err = tx.QueryRow(
		ctx,
		query,
		lease.Job.ID,
		*lease.Job.LeaseOwner,
		lease.Token,
		lease.Job.Version,
		lease.Job.PlanID,
		lease.Job.PlanVersion,
		payload,
	).Scan(&version, &attempts)

	if errors.Is(err, pgx.ErrNoRows) {
		return execution.Job{}, execution.ErrLeaseLost
	}

	if err != nil {
		return execution.Job{}, err
	}

	return commitSimulationLeaseChange(
		ctx, tx, lease.Job.ID, "simulated",
		*lease.Job.LeaseOwner,
		"Simulation receipt persisted",
		version, attempts,
	)
}

func commitSimulationLeaseChange(
	ctx context.Context,
	tx pgx.Tx,
	jobID string,
	action string,
	actorID string,
	reason string,
	version int64,
	attempts int,
) (execution.Job, error) {

	_, err := tx.Exec(
		ctx,
		`INSERT INTO simulation_job_audit (
			job_id,
			action,
			actor_id,
			reason,
			job_version,
			attempt
		)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		jobID,
		action,
		actorID,
		reason,
		version,
		attempts,
	)

	if err != nil {
		return execution.Job{},
			fmt.Errorf("record simulation job audit: %w", err)
	}

	job, err := loadSimulationJob(ctx, tx, jobID)
	if err != nil {
		return execution.Job{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return execution.Job{},
			fmt.Errorf("commit simulation job change: %w", err)
	}

	return job, nil
}
