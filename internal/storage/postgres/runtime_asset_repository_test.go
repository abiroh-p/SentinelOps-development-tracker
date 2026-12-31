package postgres

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
)

func runtimeAssetRepositoryFixture() kube.RuntimeAssetSnapshot {

	now := time.Now().UTC().Truncate(time.Microsecond)

	return kube.RuntimeAssetSnapshot{
		SchemaVersion: "1.1",

		ClusterID:       "asset-test-cluster",
		ClusterUID:      "test-cluster-uid",
		Namespace:       "runtime-test",
		NamespaceUID:    "test-namespace-uid",
		PodName:         "runtime-probe",
		PodUID:          "test-pod-uid",
		ContainerName:   "probe",
		ContainerID:     "containerd://" + strings.Repeat("a", 64),
		NodeName:        "test-node",
		ResourceVersion: "100",

		Image: "busybox:1.37.0",

		CapturedAt:      now,
		EventObservedAt: now.Add(-time.Second),

		RiskContext: risk.AssetContext{
			Criticality:    risk.CriticalityUnknown,
			Privileged:     risk.StateNo,
			PublicExposure: risk.StateUnknown,
			SensitiveData:  risk.StateUnknown,
		},
	}
}

func TestRuntimeAssetSnapshotIdentity(t *testing.T) {

	snapshot := runtimeAssetRepositoryFixture()

	id1, _, err := encodeRuntimeAssetSnapshot(snapshot)

	if err != nil {
		t.Fatal(err)
	}

	id2, _, err := encodeRuntimeAssetSnapshot(snapshot)

	if err != nil {
		t.Fatal(err)
	}

	if id1 != id2 {
		t.Fatal("snapshot identity is not deterministic")
	}

	snapshot.CapturedAt =
		snapshot.CapturedAt.Add(time.Second)

	id3, _, err := encodeRuntimeAssetSnapshot(snapshot)

	if err != nil {
		t.Fatal(err)
	}

	if id1 == id3 {
		t.Fatal("new observation did not produce a new ID")
	}
}

func TestRuntimeAssetSnapshotRejectInvalidContext(t *testing.T) {

	snapshot := runtimeAssetRepositoryFixture()

	snapshot.RiskContext.Criticality =
		risk.CriticalityCritical

	_, _, err := encodeRuntimeAssetSnapshot(snapshot)

	if err == nil {
		t.Fatal("unverified business classification accepted")
	}

	snapshot = runtimeAssetRepositoryFixture()

	snapshot.RiskContext.Privileged = risk.StateYes

	_, _, err = encodeRuntimeAssetSnapshot(snapshot)

	if err == nil {
		t.Fatal("inconsistent privilege context accepted")
	}
}

func TestRuntimeAssetSnapshotRepository(t *testing.T) {

	databaseURL := os.Getenv(
		"SENTINELOPS_WORKER_TEST_DATABASE_URL",
	)

	if databaseURL == "" {
		t.Skip("worker test database not configured")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Second,
	)
	defer cancel()

	pool, err := NewPool(ctx, databaseURL)

	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(pool.Close)

	var databaseName string

	err = pool.QueryRow(
		ctx,
		"SELECT current_database()",
	).Scan(&databaseName)

	if err != nil {
		t.Fatal(err)
	}

	if databaseName != "sentinelops_worker_test" {
		t.Fatal("refusing to run outside test database")
	}

	snapshot := runtimeAssetRepositoryFixture()

	var token [16]byte

	if _, err := rand.Read(token[:]); err != nil {
		t.Fatal(err)
	}

	snapshot.ClusterID = fmt.Sprintf(
		"asset-test-%x", token,
	)

	t.Cleanup(func() {

		cleanupCtx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cancel()

		_, err := pool.Exec(
			cleanupCtx,
			`DELETE FROM runtime_asset_snapshots
			 WHERE cluster_id = $1`,
			snapshot.ClusterID,
		)

		if err != nil {
			t.Errorf("cleanup failed: %v", err)
		}
	})

	repository := NewRuntimeAssetSnapshotRepository(pool)

	id, inserted, err := repository.Save(ctx, snapshot)

	if err != nil {
		t.Fatal(err)
	}

	if !inserted {
		t.Fatal("snapshot was not inserted")
	}

	duplicateID, inserted, err := repository.Save(
		ctx,
		snapshot,
	)

	if err != nil {
		t.Fatal(err)
	}

	if inserted || duplicateID != id {
		t.Fatal("duplicate snapshot was not deduplicated")
	}

	stored, err := repository.Get(ctx, id)

	if err != nil {
		t.Fatal(err)
	}

	if stored.PodUID != snapshot.PodUID ||
		stored.ContainerID != snapshot.ContainerID ||
		stored.RiskContext != snapshot.RiskContext {

		t.Fatal("stored asset context differs from input")
	}

	// A new discovery must preserve the earlier snapshot.

	snapshot.CapturedAt =
		snapshot.CapturedAt.Add(time.Second)

	newID, inserted, err := repository.Save(
		ctx,
		snapshot,
	)

	if err != nil {
		t.Fatal(err)
	}

	if !inserted || newID == id {
		t.Fatal("new observation was not persisted")
	}

	var total int

	err = pool.QueryRow(
		ctx,
		`SELECT COUNT(*)
		 FROM runtime_asset_snapshots
		 WHERE cluster_id = $1`,
		snapshot.ClusterID,
	).Scan(&total)

	if err != nil {
		t.Fatal(err)
	}

	if total != 2 {
		t.Fatalf("expected two snapshots, got %d", total)
	}

	t.Log("PASS: Snapshot persistence, deduplication and history")
}
