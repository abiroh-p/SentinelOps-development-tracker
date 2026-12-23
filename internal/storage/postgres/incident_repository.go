package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type IncidentRepository struct {
	pool *pgxpool.Pool
}

func NewIncidentRepository(
	pool *pgxpool.Pool,
) *IncidentRepository {
	return &IncidentRepository{
		pool: pool,
	}
}

func (r *IncidentRepository) Transition(
	ctx context.Context,
	req incident.TransitionRequest,
) (incident.State, error) {

	if err := req.Validate(); err != nil {
		return incident.State{}, err
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return incident.State{}, err
	}

	defer func() {
		rollbackCtx, cancel := context.WithTimeout(
			context.Background(),
			2*time.Second,
		)

		defer cancel()
		_ = tx.Rollback(rollbackCtx)
	}()

	var currentStatus string
	var currentVersion int64

	err = tx.QueryRow(
		ctx,
		`SELECT status, version
		 FROM incidents
		 WHERE id = $1
		 FOR UPDATE`,
		req.IncidentID,
	).Scan(
		&currentStatus,
		&currentVersion,
	)

	if errors.Is(err, pgx.ErrNoRows) {
		return incident.State{}, incident.ErrNotFound
	}

	if err != nil {
		return incident.State{}, err
	}

	if currentVersion != req.ExpectedVersion {
		return incident.State{}, incident.ErrVersionConflict
	}

	if !incident.CanTransition(
		incident.Status(currentStatus),
		req.To,
	) {
		return incident.State{}, fmt.Errorf(
			"%w: %s -> %s",
			incident.ErrInvalidTransition,
			currentStatus,
			req.To,
		)
	}

	result := incident.State{
		ID:     req.IncidentID,
		Status: req.To,
	}

	err = tx.QueryRow(
		ctx,
		`UPDATE incidents
		 SET status = $2,
		     version = version + 1,
		     updated_at = NOW()
		 WHERE id = $1
		 RETURNING version, updated_at`,
		req.IncidentID,
		string(req.To),
	).Scan(
		&result.Version,
		&result.UpdatedAt,
	)

	if err != nil {
		return incident.State{}, err
	}

	_, err = tx.Exec(
		ctx,
		`INSERT INTO incident_audit_log (
			incident_id,
			action,
			actor_id,
			previous_status,
			new_status,
			incident_version,
			reason
		)
		VALUES ($1, 'transition', $2, $3, $4, $5, $6)`,
		req.IncidentID,
		req.ActorID,
		currentStatus,
		string(req.To),
		result.Version,
		req.Reason,
	)

	if err != nil {
		return incident.State{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return incident.State{}, err
	}

	return result, nil
}

type summaryQuerier interface {
	QueryRow(
		context.Context,
		string,
		...any,
	) pgx.Row
}

func (r *IncidentRepository) GetSummary(
	ctx context.Context,
	incidentID string,
	modelVersion string,
	inventoryVersion string,
) (incident.Summary, error) {

	return getIncidentSummary(
		ctx,
		r.pool,
		incidentID,
		modelVersion,
		inventoryVersion,
	)
}

func getIncidentSummary(
	ctx context.Context,
	querier summaryQuerier,
	incidentID string,
	modelVersion string,
	inventoryVersion string,
) (incident.Summary, error) {

	const query = `
		SELECT
			i.id,
			i.title,
			i.status,
			i.version,
			i.updated_at,
			i.cluster_id,
			i.namespace,
			i.pod_uid,
			i.container_name,
			MAX(ra.score),
			COUNT(ie.finding_id),
			COUNT(ra.finding_id),
			COALESCE(BOOL_OR(ra.provisional), false)
		FROM incidents i

		LEFT JOIN incident_findings ie
			ON ie.incident_id = i.id

		LEFT JOIN risk_assessments ra
			ON ra.finding_id = ie.finding_id
			AND ra.model_version = $2
			AND ra.inventory_version = $3

		WHERE i.id = $1

		GROUP BY i.id
	`

	var result incident.Summary
	var status string
	var provisional bool

	err := querier.QueryRow(
		ctx,
		query,
		incidentID,
		modelVersion,
		inventoryVersion,
	).Scan(
		&result.ID,
		&result.Title,
		&status,
		&result.Version,
		&result.UpdatedAt,
		&result.Target.ClusterID,
		&result.Target.Namespace,
		&result.Target.PodUID,
		&result.Target.ContainerName,
		&result.Risk.Score,
		&result.Risk.EvidenceCount,
		&result.Risk.AssessedCount,
		&provisional,
	)

	if errors.Is(err, pgx.ErrNoRows) {
		return incident.Summary{}, incident.ErrNotFound
	}

	if err != nil {
		return incident.Summary{}, err
	}

	result.Status = incident.Status(status)

	result.Risk.ModelVersion = modelVersion
	result.Risk.InventoryVersion = inventoryVersion

	result.Risk.Provisional =
		provisional ||
			result.Risk.EvidenceCount == 0 ||
			result.Risk.AssessedCount < result.Risk.EvidenceCount

	if result.Risk.Score == nil {
		result.Risk.Level = "unknown"
	} else {
		result.Risk.Level = risk.LevelForScore(
			*result.Risk.Score,
		)
	}

	return result, nil
}

func (r *IncidentRepository) AddNote(
	ctx context.Context,
	req incident.NoteRequest,
) error {

	if err := req.Validate(); err != nil {
		return err
	}

	const query = `
		WITH locked_incident AS (
			SELECT id, status, version
			FROM incidents
			WHERE id = $1
			FOR UPDATE
		)

		INSERT INTO incident_audit_log (
			incident_id,
			action,
			actor_id,
			previous_status,
			new_status,
			incident_version,
			reason
		)

		SELECT
			id,
			'note',
			$2,
			status,
			status,
			version,
			$3
		FROM locked_incident
	`

	result, err := r.pool.Exec(
		ctx,
		query,
		req.IncidentID,
		req.ActorID,
		req.Note,
	)

	if err != nil {
		return err
	}

	if result.RowsAffected() == 0 {
		return incident.ErrNotFound
	}

	return nil
}

func (r *IncidentRepository) ListRecent(
	ctx context.Context,
) ([]incident.ListItem, error) {

	rows, err := r.pool.Query(ctx, `
		SELECT
			id, title, status, version, updated_at
		FROM incidents
		ORDER BY created_at DESC, id
		LIMIT 50
	`)

	if err != nil {
		return nil, err
	}

	defer rows.Close()

	items := make([]incident.ListItem, 0)

	for rows.Next() {
		var item incident.ListItem
		var status string

		err := rows.Scan(
			&item.ID,
			&item.Title,
			&status,
			&item.Version,
			&item.UpdatedAt,
		)

		if err != nil {
			return nil, err
		}

		item.Status = incident.Status(status)

		items = append(items, item)
	}

	return items, rows.Err()
}

func (r *IncidentRepository) ListAudit(
	ctx context.Context,
	incidentID string,
) ([]incident.AuditEntry, error) {

	var exists bool

	err := r.pool.QueryRow(
		ctx,
		`SELECT EXISTS (
			SELECT 1 FROM incidents WHERE id = $1
		)`,
		incidentID,
	).Scan(&exists)

	if err != nil {
		return nil, err
	}

	if !exists {
		return nil, incident.ErrNotFound
	}

	rows, err := r.pool.Query(
		ctx,
		`SELECT
			id,
			incident_id,
			action,
			actor_id,
			previous_status,
			new_status,
			incident_version,
			reason,
			occurred_at
		FROM incident_audit_log
		WHERE incident_id = $1
		ORDER BY id DESC
		LIMIT 100`,
		incidentID,
	)

	if err != nil {
		return nil, err
	}

	defer rows.Close()

	entries := make([]incident.AuditEntry, 0)

	for rows.Next() {
		var entry incident.AuditEntry

		err := rows.Scan(
			&entry.ID,
			&entry.IncidentID,
			&entry.Action,
			&entry.ActorID,
			&entry.PreviousStatus,
			&entry.NewStatus,
			&entry.IncidentVersion,
			&entry.Reason,
			&entry.OccurredAt,
		)

		if err != nil {
			return nil, err
		}

		entries = append(entries, entry)
	}

	return entries, rows.Err()
}
