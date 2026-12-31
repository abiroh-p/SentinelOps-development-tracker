package worker

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/asset"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage/postgres"
)

func resolveEventAssetContext(
	ctx context.Context,
	tx pgx.Tx,
	e event.Event,
	registry *asset.Registry,
) (asset.Resolution, error) {

	// Retain existing inventory behavior for non-native events.

	if e.Source != "kubearmor-native" {
		return registry.Resolve(e), nil
	}

	var snapshotID string
	var payload []byte

	err := tx.QueryRow(
		ctx,
		`SELECT
			COALESCE(e.runtime_asset_snapshot_id, ''),
			COALESCE(s.payload, 'null'::jsonb)
		 FROM security_events e
		 LEFT JOIN runtime_asset_snapshots s
		    ON s.id = e.runtime_asset_snapshot_id
		 WHERE e.id = $1`,
		e.ID,
	).Scan(
		&snapshotID,
		&payload,
	)

	if err != nil {
		return asset.Resolution{}, fmt.Errorf(
			"load associated runtime asset: %w", err,
		)
	}

	return resolveNativeRuntimeAsset(
		e,
		snapshotID,
		payload,
		registry.Version(),
	), nil
}

func resolveNativeRuntimeAsset(
	e event.Event,
	snapshotID string,
	payload []byte,
	inventoryVersion string,
) asset.Resolution {

	result := asset.Resolution{
		InventoryVersion: inventoryVersion,

		Reason: "runtime asset snapshot unavailable",

		Context: risk.AssetContext{
			Criticality:    risk.CriticalityUnknown,
			Privileged:     risk.StateUnknown,
			PublicExposure: risk.StateUnknown,
			SensitiveData:  risk.StateUnknown,
		},
	}

	if snapshotID == "" {
		return result
	}

	snapshot, err := postgres.DecodeRuntimeAssetSnapshot(
		snapshotID,
		payload,
	)

	if err != nil {

		result.Reason = "runtime asset snapshot integrity validation failed"

		return result
	}

	if err := kube.ValidateRuntimeAssetForEvent(
		e,
		snapshot,
	); err != nil {

		result.Reason = "runtime asset snapshot association validation failed"

		return result
	}

	identity, err := json.Marshal(
		[]string{
			snapshot.ClusterUID,
			snapshot.NamespaceUID,
			snapshot.PodUID,
			snapshot.ContainerName,
		},
	)

	if err != nil {

		result.Reason = "runtime asset identity encoding failed"

		return result
	}

	digest := sha256.Sum256(
		append(
			[]byte("sentinelops:runtime-asset-identity:v1\x00"),
			identity...,
		),
	)

	result.AssetID = fmt.Sprintf(
		"runtime:%x",
		digest,
	)

	result.RuntimeAssetSnapshotID = snapshotID
	result.Matched = true

	result.Reason = "identity-verified runtime asset snapshot"

	result.Context = snapshot.RiskContext

	return result
}
