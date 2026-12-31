package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/execution"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

type SimulationJobRepository struct {
	pool *pgxpool.Pool
}

func NewSimulationJobRepository(
	pool *pgxpool.Pool,
) *SimulationJobRepository {

	return &SimulationJobRepository{
		pool: pool,
	}
}

func (r *SimulationJobRepository) Enqueue(
	ctx context.Context,
	req execution.Request,
	actorID string,
) (execution.Job, error) {

	var empty execution.Job

	if err := req.Validate(); err != nil {
		return empty, err
	}

	actorID = strings.TrimSpace(actorID)

	if actorID == "" || len(actorID) > 256 {
		return empty, execution.ErrInvalidActor
	}

	tx, err := r.pool.BeginTx(
		ctx,
		pgx.TxOptions{
			IsoLevel: pgx.ReadCommitted,
		},
	)

	if err != nil {
		return empty, fmt.Errorf(
			"begin simulation enqueue: %w", err,
		)
	}

	defer func() {
		rollbackCtx, cancel := context.WithTimeout(
			context.Background(),
			2*time.Second,
		)
		defer cancel()

		_ = tx.Rollback(rollbackCtx)
	}()

	// Serialize enqueue requests against response plan reviews.
	var lockedPlanID string

	err = tx.QueryRow(
		ctx,
		`SELECT id
         FROM response_plans
         WHERE id = $1
         FOR UPDATE`,
		req.PlanID,
	).Scan(&lockedPlanID)

	if errors.Is(err, pgx.ErrNoRows) {
		return empty, response.ErrPlanNotFound
	}

	if err != nil {
		return empty, fmt.Errorf(
			"lock response plan: %w", err,
		)
	}

	record, err := loadResponseRecord(
		ctx,
		tx,
		req.PlanID,
	)

	if err != nil {
		return empty, err
	}

	if err := execution.ValidateApprovedPlan(
		req,
		record,
	); err != nil {

		return empty, err
	}

	jobID := execution.SimulationID(
		req.PlanID,
		req.ExpectedVersion,
	)

	const insertQuery = `
        INSERT INTO simulation_jobs (
            id,
            plan_id,
            plan_version,
            requested_by
        )
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (plan_id, plan_version)
        DO NOTHING
    `

	_, err = tx.Exec(
		ctx,
		insertQuery,
		jobID,
		req.PlanID,
		req.ExpectedVersion,
		actorID,
	)

	if err != nil {
		return empty, fmt.Errorf(
			"insert simulation job: %w", err,
		)
	}

	job, err := loadSimulationJob(
		ctx,
		tx,
		jobID,
	)

	if err != nil {
		return empty, err
	}

	if err := tx.Commit(ctx); err != nil {
		return empty, fmt.Errorf(
			"commit simulation enqueue: %w", err,
		)
	}

	return job, nil
}

func (r *SimulationJobRepository) Get(
	ctx context.Context,
	jobID string,
) (execution.Job, error) {

	return loadSimulationJob(
		ctx,
		r.pool,
		jobID,
	)
}

func loadSimulationJob(
	ctx context.Context,
	querier summaryQuerier,
	jobID string,
) (execution.Job, error) {

	var job execution.Job
	var status string
	var receiptJSON []byte

	const query = `
        SELECT
            id,
            plan_id,
            plan_version,
            mode,
            status,
            version,
            attempts,
            requested_by,
            next_attempt_at,
            lease_owner,
            leased_until,
            receipt,
            failure_reason,
            created_at,
            updated_at,
            finished_at
        FROM simulation_jobs
        WHERE id = $1
    `

	err := querier.QueryRow(
		ctx,
		query,
		jobID,
	).Scan(
		&job.ID,
		&job.PlanID,
		&job.PlanVersion,
		&job.Mode,
		&status,
		&job.Version,
		&job.Attempts,
		&job.RequestedBy,
		&job.NextAttemptAt,
		&job.LeaseOwner,
		&job.LeasedUntil,
		&receiptJSON,
		&job.FailureReason,
		&job.CreatedAt,
		&job.UpdatedAt,
		&job.FinishedAt,
	)

	if errors.Is(err, pgx.ErrNoRows) {
		return execution.Job{}, execution.ErrJobNotFound
	}

	if err != nil {
		return execution.Job{}, fmt.Errorf(
			"retrieve simulation job: %w", err,
		)
	}

	job.Status = execution.JobStatus(status)

	if len(receiptJSON) > 0 {

		var receipt execution.Receipt

		if err := json.Unmarshal(
			receiptJSON,
			&receipt,
		); err != nil {

			return execution.Job{}, fmt.Errorf(
				"decode simulation receipt: %w", err,
			)
		}

		if receipt.SimulationID != job.ID ||
			receipt.PlanID != job.PlanID ||
			receipt.PlanVersion != job.PlanVersion ||
			receipt.MutationPerformed ||
			receipt.ContainmentVerified {

			return execution.Job{}, execution.ErrInvalidReceipt
		}

		job.Receipt = &receipt
	}

	return job, nil
}
