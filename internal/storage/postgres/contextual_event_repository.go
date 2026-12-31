package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
)

var snapshotBoundEventIDPattern = regexp.MustCompile(
	`^[0-9a-f]{64}$`,
)

func (r *EventRepository) SaveWithRuntimeAsset(
	ctx context.Context,
	e event.Event,
	snapshot kube.RuntimeAssetSnapshot,
) (bool, error) {

	if !snapshotBoundEventIDPattern.MatchString(e.ID) {
		return false, fmt.Errorf(
			"invalid native event fingerprint",
		)
	}

	if err := kube.ValidateRuntimeAssetForEvent(
		e,
		snapshot,
	); err != nil {

		return false, fmt.Errorf(
			"invalid event asset association: %w", err,
		)
	}

	payload, err := json.Marshal(e)

	if err != nil {
		return false, fmt.Errorf(
			"encode contextual event: %w", err,
		)
	}

	tx, err := r.pool.Begin(ctx)

	if err != nil {
		return false, fmt.Errorf(
			"begin contextual event transaction: %w", err,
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

	snapshotID, _, err := saveRuntimeAssetSnapshot(
		ctx,
		tx,
		snapshot,
	)

	if err != nil {
		return false, fmt.Errorf(
			"insert associated asset snapshot: %w", err,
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
			payload,
			runtime_asset_snapshot_id
		)
		VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11::jsonb, $12
		)
		ON CONFLICT (id) DO NOTHING
	`

	result, err := tx.Exec(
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
		snapshotID,
	)

	if err != nil {
		return false, fmt.Errorf(
			"insert contextual event: %w", err,
		)
	}

	if result.RowsAffected() == 0 {

		// Preserve the original event and its asset association.
		// Roll back any new snapshot from this duplicate attempt.

		if err := tx.Rollback(ctx); err != nil {
			return false, fmt.Errorf(
				"rollback duplicate contextual event: %w", err,
			)
		}

		return false, nil
	}

	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf(
			"commit contextual event: %w", err,
		)
	}

	return true, nil
}
