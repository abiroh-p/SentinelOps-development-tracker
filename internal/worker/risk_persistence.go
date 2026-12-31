package worker

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/asset"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
)

type scoredFinding struct {
	finding    detection.Finding
	assessment risk.Assessment
}

func insertRiskAssessment(
	ctx context.Context,
	tx pgx.Tx,
	assessment risk.Assessment,
	resolution asset.Resolution,
) error {

	contextJSON, err := json.Marshal(
		resolution.Context,
	)

	if err != nil {
		return fmt.Errorf(
			"encode asset context: %w", err,
		)
	}

	factorsJSON, err := json.Marshal(
		assessment.Factors,
	)

	if err != nil {
		return fmt.Errorf(
			"encode risk factors: %w", err,
		)
	}

	missingJSON, err := json.Marshal(
		assessment.MissingContext,
	)

	if err != nil {
		return fmt.Errorf(
			"encode missing context: %w", err,
		)
	}

	const query = `
        INSERT INTO risk_assessments (
            finding_id,
            model_version,
            inventory_version,
            asset_id,
            asset_matched,
            resolution_reason,
            score,
            raw_score,
            risk_level,
            provisional,
            asset_context,
            factors,
            missing_context,
            runtime_asset_snapshot_id
        )
        VALUES (
            $1, $2, $3, NULLIF($4::text, ''),
            $5, $6, $7, $8, $9, $10,
            $11::jsonb, $12::jsonb, $13::jsonb, NULLIF($14::text, '')
        )
        ON CONFLICT (
            finding_id,
            model_version,
            inventory_version
        ) DO NOTHING
    `

	_, err = tx.Exec(
		ctx,
		query,
		assessment.FindingID,
		assessment.ModelVersion,
		resolution.InventoryVersion,
		resolution.AssetID,
		resolution.Matched,
		resolution.Reason,
		assessment.Score,
		assessment.RawScore,
		assessment.Level,
		assessment.Provisional,
		string(contextJSON),
		string(factorsJSON),
		string(missingJSON),
		resolution.RuntimeAssetSnapshotID,
	)

	if err != nil {
		return fmt.Errorf(
			"insert risk assessment: %w", err,
		)
	}

	return nil
}
