package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
)

var runtimeContainerIDPattern = regexp.MustCompile(
	`^containerd://[0-9a-f]{64}$`,
)

type RuntimeAssetSnapshotRepository struct {
	pool *pgxpool.Pool
}

func NewRuntimeAssetSnapshotRepository(
	pool *pgxpool.Pool,
) *RuntimeAssetSnapshotRepository {

	return &RuntimeAssetSnapshotRepository{
		pool: pool,
	}
}

func encodeRuntimeAssetSnapshot(
	snapshot kube.RuntimeAssetSnapshot,
) (string, []byte, error) {

	if snapshot.SchemaVersion != "1.1" {
		return "", nil, fmt.Errorf(
			"unsupported asset snapshot schema",
		)
	}

	fields := []string{
		snapshot.ClusterID,
		snapshot.ClusterUID,
		snapshot.Namespace,
		snapshot.NamespaceUID,
		snapshot.PodName,
		snapshot.PodUID,
		snapshot.ContainerName,
		snapshot.NodeName,
		snapshot.ResourceVersion,
		snapshot.Image,
	}

	for _, value := range fields {
		if value == "" ||
			strings.TrimSpace(value) != value ||
			len(value) > 1024 {

			return "", nil, fmt.Errorf(
				"invalid asset snapshot metadata",
			)
		}
	}

	if !runtimeContainerIDPattern.MatchString(
		snapshot.ContainerID,
	) {
		return "", nil, fmt.Errorf(
			"invalid runtime container identity",
		)
	}

	if snapshot.CapturedAt.IsZero() ||
		snapshot.EventObservedAt.IsZero() ||
		snapshot.EventObservedAt.After(
			snapshot.CapturedAt.Add(5*time.Second),
		) {

		return "", nil, fmt.Errorf(
			"invalid snapshot timestamps",
		)
	}

	expectedPrivileged := risk.StateNo

	if snapshot.Posture.Privileged {
		expectedPrivileged = risk.StateYes
	}

	if snapshot.RiskContext.Privileged != expectedPrivileged ||
		snapshot.RiskContext.Criticality != risk.CriticalityUnknown ||
		snapshot.RiskContext.PublicExposure != risk.StateUnknown ||
		snapshot.RiskContext.SensitiveData != risk.StateUnknown {

		return "", nil, fmt.Errorf(
			"invalid discovered risk context",
		)
	}

	snapshot.CapturedAt = snapshot.CapturedAt.UTC()
	snapshot.EventObservedAt = snapshot.EventObservedAt.UTC()

	payload, err := json.Marshal(snapshot)

	if err != nil {
		return "", nil, fmt.Errorf(
			"encode asset snapshot: %w", err,
		)
	}

	if len(payload) > 1<<20 {
		return "", nil, fmt.Errorf(
			"asset snapshot exceeds size limit",
		)
	}

	hasher := sha256.New()

	hasher.Write(
		[]byte("sentinelops:runtime-asset-snapshot:v1\x00"),
	)

	hasher.Write(payload)

	id := hex.EncodeToString(hasher.Sum(nil))

	return id, payload, nil
}

type runtimeAssetExecutor interface {
	Exec(
		context.Context,
		string,
		...any,
	) (pgconn.CommandTag, error)
}

func (r *RuntimeAssetSnapshotRepository) Save(
	ctx context.Context,
	snapshot kube.RuntimeAssetSnapshot,
) (string, bool, error) {

	return saveRuntimeAssetSnapshot(
		ctx,
		r.pool,
		snapshot,
	)
}

func saveRuntimeAssetSnapshot(
	ctx context.Context,
	executor runtimeAssetExecutor,
	snapshot kube.RuntimeAssetSnapshot,
) (string, bool, error) {

	id, payload, err := encodeRuntimeAssetSnapshot(
		snapshot,
	)

	if err != nil {
		return "", false, err
	}

	const query = `
		INSERT INTO runtime_asset_snapshots (
			id,
			schema_version,
			cluster_id,
			cluster_uid,
			namespace,
			namespace_uid,
			pod_name,
			pod_uid,
			container_name,
			container_id,
			resource_version,
			captured_at,
			event_observed_at,
			payload
		)
		VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8, $9, $10, $11, $12, $13, $14::jsonb
		)
		ON CONFLICT (id) DO NOTHING
	`

	result, err := executor.Exec(
		ctx,
		query,
		id,
		snapshot.SchemaVersion,
		snapshot.ClusterID,
		snapshot.ClusterUID,
		snapshot.Namespace,
		snapshot.NamespaceUID,
		snapshot.PodName,
		snapshot.PodUID,
		snapshot.ContainerName,
		snapshot.ContainerID,
		snapshot.ResourceVersion,
		snapshot.CapturedAt,
		snapshot.EventObservedAt,
		string(payload),
	)

	if err != nil {
		return "", false, fmt.Errorf(
			"persist asset snapshot: %w", err,
		)
	}

	return id, result.RowsAffected() == 1, nil
}

func (r *RuntimeAssetSnapshotRepository) Get(
	ctx context.Context,
	id string,
) (kube.RuntimeAssetSnapshot, error) {

	var payload []byte

	err := r.pool.QueryRow(
		ctx,
		`SELECT payload
		 FROM runtime_asset_snapshots
		 WHERE id = $1`,
		id,
	).Scan(&payload)

	if err != nil {
		return kube.RuntimeAssetSnapshot{}, fmt.Errorf(
			"retrieve asset snapshot: %w", err,
		)
	}

	return DecodeRuntimeAssetSnapshot(id, payload)
}

func DecodeRuntimeAssetSnapshot(
	id string,
	payload []byte,
) (kube.RuntimeAssetSnapshot, error) {

	var snapshot kube.RuntimeAssetSnapshot

	if err := json.Unmarshal(payload, &snapshot); err != nil {
		return kube.RuntimeAssetSnapshot{}, fmt.Errorf(
			"decode stored asset snapshot: %w", err,
		)
	}

	actualID, _, err := encodeRuntimeAssetSnapshot(
		snapshot,
	)

	if err != nil {
		return kube.RuntimeAssetSnapshot{}, err
	}

	if actualID != id {
		return kube.RuntimeAssetSnapshot{}, fmt.Errorf(
			"asset snapshot content integrity mismatch",
		)
	}

	return snapshot, nil
}
