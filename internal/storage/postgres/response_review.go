package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

func (r *ResponseRepository) Review(
	ctx context.Context,
	req response.ReviewRequest,
	actorID string,
) (response.Record, error) {

	var empty response.Record

	if err := req.Validate(); err != nil {
		return empty, err
	}

	actorID = strings.TrimSpace(actorID)

	if actorID == "" {
		return empty, fmt.Errorf(
			"%w: actor ID is required",
			response.ErrInvalidReview,
		)
	}

	tx, err := r.pool.BeginTx(
		ctx,
		pgx.TxOptions{
			IsoLevel: pgx.ReadCommitted,
		},
	)

	if err != nil {
		return empty, fmt.Errorf(
			"begin response review: %w", err,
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

	// Identify the incident associated with the plan.
	var incidentID string

	err = tx.QueryRow(
		ctx,
		`SELECT incident_id
         FROM response_plans
         WHERE id = $1`,
		req.PlanID,
	).Scan(&incidentID)

	if errors.Is(err, pgx.ErrNoRows) {
		return empty, response.ErrPlanNotFound
	}

	if err != nil {
		return empty, fmt.Errorf(
			"locate response plan: %w", err,
		)
	}

	// Lock the incident before locking the response plan.
	var incidentVersion int64

	err = tx.QueryRow(
		ctx,
		`SELECT version
         FROM incidents
         WHERE id = $1
         FOR UPDATE`,
		incidentID,
	).Scan(&incidentVersion)

	if errors.Is(err, pgx.ErrNoRows) {
		return empty, response.ErrPlanNotFound
	}

	if err != nil {
		return empty, fmt.Errorf(
			"lock incident: %w", err,
		)
	}

	// Serialize concurrent reviews of the same plan.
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

	if record.Plan.IncidentID != incidentID {
		return empty, errors.New(
			"response plan incident mismatch",
		)
	}

	if record.Version != req.ExpectedVersion {
		return empty, response.ErrVersionConflict
	}

	if record.Status != response.StatusPendingApproval {
		return empty, response.ErrPlanNotPending
	}

	status := response.StatusRejected
	reason := strings.TrimSpace(req.Reason)

	if req.Decision == response.DecisionApprove {
		status = response.StatusApproved

		var staleReason string

		if incidentVersion != record.Plan.IncidentVersion {
			staleReason = "incident version changed"
		} else {
			planner, err := response.NewPlanner(
				txIncidentSource{tx: tx},
				r.engine,
				r.modelVersion,
				r.inventoryVersion,
			)

			if err != nil {
				return empty, fmt.Errorf(
					"initialize review planner: %w",
					err,
				)
			}

			preview, err := planner.Preview(
				ctx,
				response.PreviewRequest{
					IncidentID:      record.Plan.IncidentID,
					ExpectedVersion: record.Plan.IncidentVersion,
					Action:          record.Plan.Action,
				},
			)

			if err != nil {
				return empty, fmt.Errorf(
					"revalidate response plan: %w",
					err,
				)
			}

			staleReason = approvalStaleReason(
				record.Plan,
				preview,
			)
		}

		if staleReason != "" {
			status = response.StatusStale

			reason = fmt.Sprintf(
				"Approval blocked: %s. Reviewer reason: %s",
				staleReason,
				reason,
			)
		}
	}

	const updateQuery = `
        UPDATE response_plans
        SET status = $2,
            version = version + 1,
            reviewed_by = $3,
            review_reason = $4,
            reviewed_at = NOW(),
            updated_at = NOW()
        WHERE id = $1
          AND version = $5
          AND status = 'pending_approval'
    `

	tag, err := tx.Exec(
		ctx,
		updateQuery,
		req.PlanID,
		string(status),
		actorID,
		reason,
		req.ExpectedVersion,
	)

	if err != nil {
		return empty, fmt.Errorf(
			"update response plan: %w", err,
		)
	}

	if tag.RowsAffected() != 1 {
		return empty, response.ErrVersionConflict
	}

	const auditQuery = `
        INSERT INTO response_plan_audit (
            plan_id,
            action,
            actor_id,
            reason,
            plan_version
        )
        VALUES ($1, $2, $3, $4, $5)
    `

	_, err = tx.Exec(
		ctx,
		auditQuery,
		req.PlanID,
		string(status),
		actorID,
		reason,
		req.ExpectedVersion+1,
	)

	if err != nil {
		return empty, fmt.Errorf(
			"record response review audit: %w", err,
		)
	}

	updated, err := loadResponseRecord(
		ctx,
		tx,
		req.PlanID,
	)

	if err != nil {
		return empty, err
	}

	if err := tx.Commit(ctx); err != nil {
		return empty, fmt.Errorf(
			"commit response review: %w", err,
		)
	}

	return updated, nil
}

func approvalStaleReason(
	stored response.Plan,
	current response.PreviewResult,
) string {

	if stored.Mode != "dry_run" ||
		stored.ExecutionAllowed ||
		!stored.RequiresApproval {

		return "stored plan violates dry-run restrictions"
	}

	if !current.Decision.PlanAllowed ||
		current.Plan == nil {

		return "current policy no longer permits the plan"
	}

	if current.Plan.Mode != "dry_run" ||
		current.Plan.ExecutionAllowed ||
		!current.Plan.RequiresApproval {

		return "current plan violates dry-run restrictions"
	}

	if current.Plan.PolicyVersion != stored.PolicyVersion {
		return "policy version changed"
	}

	if current.Plan.ID != stored.ID {
		return "response plan context changed"
	}

	return ""
}
