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

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

type ResponseRepository struct {
	pool             *pgxpool.Pool
	engine           *policy.Engine
	modelVersion     string
	inventoryVersion string
}

func NewResponseRepository(
	pool *pgxpool.Pool,
	engine *policy.Engine,
	modelVersion string,
	inventoryVersion string,
) (*ResponseRepository, error) {

	if pool == nil || engine == nil {
		return nil, fmt.Errorf(
			"response repository dependencies required",
		)
	}

	if strings.TrimSpace(modelVersion) == "" ||
		strings.TrimSpace(inventoryVersion) == "" {
		return nil, fmt.Errorf(
			"assessment versions required",
		)
	}

	return &ResponseRepository{
		pool:             pool,
		engine:           engine,
		modelVersion:     modelVersion,
		inventoryVersion: inventoryVersion,
	}, nil
}

type txIncidentSource struct {
	tx pgx.Tx
}

func (s txIncidentSource) GetSummary(
	ctx context.Context,
	incidentID string,
	modelVersion string,
	inventoryVersion string,
) (incident.Summary, error) {

	return getIncidentSummary(
		ctx,
		s.tx,
		incidentID,
		modelVersion,
		inventoryVersion,
	)
}

func (r *ResponseRepository) RequestPlan(
	ctx context.Context,
	req response.PreviewRequest,
	actorID string,
) (response.Submission, error) {

	if strings.TrimSpace(actorID) == "" ||
		strings.TrimSpace(req.IncidentID) == "" ||
		req.ExpectedVersion < 1 {

		return response.Submission{}, fmt.Errorf(
			"invalid response plan request",
		)
	}

	tx, err := r.pool.BeginTx(
		ctx,
		pgx.TxOptions{
			IsoLevel: pgx.ReadCommitted,
		},
	)

	if err != nil {
		return response.Submission{}, err
	}

	defer func() {
		rollbackCtx, cancel := context.WithTimeout(
			context.Background(),
			2*time.Second,
		)
		defer cancel()

		_ = tx.Rollback(rollbackCtx)
	}()

	var version int64

	err = tx.QueryRow(
		ctx,
		`SELECT version
		 FROM incidents
		 WHERE id = $1
		 FOR UPDATE`,
		req.IncidentID,
	).Scan(&version)

	if errors.Is(err, pgx.ErrNoRows) {
		return response.Submission{}, incident.ErrNotFound
	}

	if err != nil {
		return response.Submission{}, err
	}

	if version != req.ExpectedVersion {
		return response.Submission{}, incident.ErrVersionConflict
	}

	planner, err := response.NewPlanner(
		txIncidentSource{tx: tx},
		r.engine,
		r.modelVersion,
		r.inventoryVersion,
	)

	if err != nil {
		return response.Submission{}, err
	}

	preview, err := planner.Preview(ctx, req)

	if err != nil {
		return response.Submission{}, err
	}

	result := response.Submission{
		Decision: preview.Decision,
	}

	if !preview.Decision.PlanAllowed {
		return result, nil
	}

	if preview.Plan == nil {
		return response.Submission{}, fmt.Errorf(
			"allowed preview returned no plan",
		)
	}

	payload, err := json.Marshal(preview.Plan)

	if err != nil {
		return response.Submission{}, err
	}

	_, err = tx.Exec(
		ctx,
		`INSERT INTO response_plans (
			id,
			incident_id,
			incident_version,
			policy_version,
			requested_by,
			plan
		)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb)
		ON CONFLICT (id) DO NOTHING`,
		preview.Plan.ID,
		preview.Plan.IncidentID,
		preview.Plan.IncidentVersion,
		preview.Plan.PolicyVersion,
		actorID,
		string(payload),
	)

	if err != nil {
		return response.Submission{}, fmt.Errorf(
			"persist response plan: %w", err,
		)
	}

	record, err := loadResponseRecord(
		ctx,
		tx,
		preview.Plan.ID,
	)

	if err != nil {
		return response.Submission{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return response.Submission{}, err
	}

	result.Record = &record

	return result, nil
}

func loadResponseRecord(
	ctx context.Context,
	querier summaryQuerier,
	planID string,
) (response.Record, error) {

	var record response.Record
	var payload []byte
	var status string

	err := querier.QueryRow(
		ctx,
		`SELECT
			plan,
			status,
			version,
			requested_by,
			reviewed_by,
			review_reason,
			reviewed_at,
			created_at,
			updated_at
		FROM response_plans
		WHERE id = $1`,
		planID,
	).Scan(
		&payload,
		&status,
		&record.Version,
		&record.RequestedBy,
		&record.ReviewedBy,
		&record.ReviewReason,
		&record.ReviewedAt,
		&record.CreatedAt,
		&record.UpdatedAt,
	)

	if errors.Is(err, pgx.ErrNoRows) {
		return response.Record{}, response.ErrPlanNotFound
	}

	if err != nil {
		return response.Record{}, err
	}

	if err := json.Unmarshal(
		payload,
		&record.Plan,
	); err != nil {

		return response.Record{}, err
	}

	if record.Plan.ID != planID {
		return response.Record{}, fmt.Errorf(
			"stored response plan identity mismatch",
		)
	}

	record.Status = response.Status(status)

	return record, nil
}

func (r *ResponseRepository) Get(
	ctx context.Context,
	planID string,
) (response.Record, error) {

	return loadResponseRecord(
		ctx,
		r.pool,
		planID,
	)
}
