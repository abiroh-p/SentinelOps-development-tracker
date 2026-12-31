package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/asset"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type DetectionWorker struct {
	pool     *pgxpool.Pool
	engine   *detection.Engine
	registry *asset.Registry
	logger   *slog.Logger
}

func NewDetectionWorker(
	pool *pgxpool.Pool,
	engine *detection.Engine,
	registry *asset.Registry,
	logger *slog.Logger,
) *DetectionWorker {
	return &DetectionWorker{
		pool:     pool,
		engine:   engine,
		registry: registry,
		logger:   logger,
	}
}

func (w *DetectionWorker) ProcessOne(
	ctx context.Context,
) (bool, error) {

	tx, err := w.pool.BeginTx(
		ctx,
		pgx.TxOptions{
			IsoLevel: pgx.ReadCommitted,
		},
	)

	if err != nil {
		return false, fmt.Errorf(
			"begin detection transaction: %w", err,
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

	const claimQuery = `
    SELECT j.event_id, e.payload, j.attempts
    FROM detection_jobs j
    JOIN security_events e
        ON e.id = j.event_id
    WHERE j.status = 'pending'
      AND j.next_attempt_at <= NOW()
    ORDER BY j.next_attempt_at, j.created_at, j.event_id
    LIMIT 1
    FOR UPDATE OF j SKIP LOCKED
`

	var eventID string
	var payload []byte
	var attempts int

	err = tx.QueryRow(
		ctx,
		claimQuery,
	).Scan(
		&eventID,
		&payload,
		&attempts,
	)

	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf(
			"claim detection job: %w", err,
		)
	}

	var securityEvent event.Event

	if err := json.Unmarshal(
		payload,
		&securityEvent,
	); err != nil {
		return w.failJob(
			ctx,
			tx,
			eventID,
			"invalid_event_payload",
		)
	}

	if securityEvent.ID != eventID {
		return w.failJob(
			ctx,
			tx,
			eventID,
			"event_id_mismatch",
		)
	}

	findings, err := w.engine.Evaluate(
		securityEvent,
		time.Now().UTC(),
	)

	if err != nil {
		return w.failJob(
			ctx,
			tx,
			eventID,
			"event_evaluation_failed",
		)
	}

	savepoint, err := tx.Begin(ctx)

	if err != nil {
		return false, fmt.Errorf(
			"create detection savepoint: %w", err,
		)
	}

	var resolution asset.Resolution

	if len(findings) > 0 {

		resolution, err = resolveEventAssetContext(
			ctx,
			savepoint,
			securityEvent,
			w.registry,
		)

		if err != nil {

			if rollbackErr := savepoint.Rollback(ctx); rollbackErr != nil {
				return false, fmt.Errorf(
					"rollback asset resolution savepoint: %w",
					rollbackErr,
				)
			}

			w.logger.Warn(
				"Asset context database lookup failed",
				"event_id", eventID,
			)

			return w.scheduleRetry(
				ctx,
				tx,
				eventID,
				attempts,
			)
		}
	}

	scored := make(
		[]scoredFinding,
		0,
		len(findings),
	)

	for _, finding := range findings {

		assessment, err := risk.Assess(
			finding,
			securityEvent,
			resolution.Context,
		)

		if err != nil {

			if rollbackErr := savepoint.Rollback(ctx); rollbackErr != nil {
				return false, fmt.Errorf(
					"rollback risk assessment savepoint: %w",
					rollbackErr,
				)
			}

			return w.failJob(
				ctx,
				tx,
				eventID,
				"risk_assessment_failed",
			)
		}

		scored = append(
			scored,
			scoredFinding{
				finding:    finding,
				assessment: assessment,
			},
		)
	}

	if err := persistJobResult(
		ctx,
		savepoint,
		eventID,
		scored,
		resolution,
		securityEvent,
	); err != nil {

		if rollbackErr := savepoint.Rollback(ctx); rollbackErr != nil {
			return false, fmt.Errorf(
				"rollback detection savepoint: %w",
				rollbackErr,
			)
		}

		return w.scheduleRetry(
			ctx,
			tx,
			eventID,
			attempts,
		)
	}

	if err := savepoint.Commit(ctx); err != nil {
		return false, fmt.Errorf(
			"release detection savepoint: %w", err,
		)
	}

	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf(
			"commit detection transaction: %w", err,
		)
	}

	w.logger.Info(
		"Detection job completed",
		"event_id", eventID,
		"findings", len(findings),
	)

	return true, nil
}

func insertFinding(
	ctx context.Context,
	tx pgx.Tx,
	finding detection.Finding,
) error {

	const query = `
        INSERT INTO detection_findings (
            id,
            event_id,
            rule_id,
            rule_version,
            title,
            description,
            severity,
            detected_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (id) DO NOTHING
    `

	_, err := tx.Exec(
		ctx,
		query,
		finding.ID,
		finding.EventID,
		finding.RuleID,
		finding.RuleVersion,
		finding.Title,
		finding.Description,
		string(finding.Severity),
		finding.DetectedAt,
	)

	if err != nil {
		return fmt.Errorf(
			"insert detection finding: %w", err,
		)
	}

	return nil
}

func (w *DetectionWorker) failJob(
	ctx context.Context,
	tx pgx.Tx,
	eventID string,
	reason string,
) (bool, error) {

	_, err := tx.Exec(
		ctx,
		`UPDATE detection_jobs
         SET status = 'failed',
             attempts = attempts + 1,
             finished_at = NOW(),
             failure_reason = $2
         WHERE event_id = $1`,
		eventID,
		reason,
	)

	if err != nil {
		return false, fmt.Errorf(
			"mark detection job failed: %w", err,
		)
	}

	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf(
			"commit failed detection job: %w", err,
		)
	}

	w.logger.Warn(
		"Detection job failed",
		"event_id", eventID,
		"reason", reason,
	)

	return true, nil
}

func (w *DetectionWorker) Run(
	ctx context.Context,
) {

	w.logger.Info("Detection worker started")

	defer w.logger.Info(
		"Detection worker stopped",
	)

	for {
		if ctx.Err() != nil {
			return
		}

		jobCtx, cancel := context.WithTimeout(
			ctx,
			5*time.Second,
		)

		processed, err := w.ProcessOne(jobCtx)

		cancel()

		if ctx.Err() != nil {
			return
		}

		if err != nil {
			w.logger.Error(
				"Detection transaction failed",
			)
		}

		if processed && err == nil {
			continue
		}

		select {
		case <-ctx.Done():
			return

		case <-time.After(time.Second):
		}
	}
}

func persistJobResult(
	ctx context.Context,
	tx pgx.Tx,
	eventID string,
	scored []scoredFinding,
	resolution asset.Resolution,
	securityEvent event.Event,
) error {

	for _, item := range scored {
		if err := insertFinding(
			ctx,
			tx,
			item.finding,
		); err != nil {
			return err
		}

		if err := insertRiskAssessment(
			ctx,
			tx,
			item.assessment,
			resolution,
		); err != nil {
			return err
		}
	}

	if err := correlateAndPersist(
		ctx,
		tx,
		securityEvent,
		scored,
	); err != nil {
		return err
	}

	_, err := tx.Exec(
		ctx,
		`UPDATE detection_jobs
         SET status = 'completed',
             attempts = attempts + 1,
             finished_at = NOW(),
             failure_reason = NULL
         WHERE event_id = $1`,
		eventID,
	)

	if err != nil {
		return fmt.Errorf(
			"complete detection job: %w", err,
		)
	}

	return nil
}

const maxAttempts = 5

func retryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}

	if attempt > 4 {
		attempt = 4
	}

	return time.Duration(1<<attempt) * time.Second
}

func (w *DetectionWorker) scheduleRetry(
	ctx context.Context,
	tx pgx.Tx,
	eventID string,
	previousAttempts int,
) (bool, error) {

	attempt := previousAttempts + 1

	status := "pending"

	var finishedAt *time.Time

	if attempt >= maxAttempts {
		status = "failed"

		now := time.Now().UTC()
		finishedAt = &now
	}

	delaySeconds := int(
		retryDelay(attempt).Seconds(),
	)

	const query = `
        UPDATE detection_jobs
        SET status = $2,
            attempts = $3,
            next_attempt_at =
                NOW() + $4::integer * INTERVAL '1 second',
            failure_reason = $5,
            finished_at = $6
        WHERE event_id = $1
    `

	_, err := tx.Exec(
		ctx,
		query,
		eventID,
		status,
		attempt,
		delaySeconds,
		"finding_persistence_failed",
		finishedAt,
	)

	if err != nil {
		return false, fmt.Errorf(
			"schedule detection retry: %w", err,
		)
	}

	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf(
			"commit detection retry: %w", err,
		)
	}

	w.logger.Warn(
		"Detection job processing failed",
		"event_id", eventID,
		"attempt", attempt,
		"status", status,
	)

	return true, nil

}
