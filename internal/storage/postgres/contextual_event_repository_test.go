package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

func TestContextualEventRepository(t *testing.T) {

	databaseURL := os.Getenv(
		"SENTINELOPS_CONTEXT_TEST_DATABASE_URL",
	)

	if databaseURL == "" {
		t.Skip("contextual test database not configured")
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

	if databaseName != "sentinelops_context_test" {
		t.Fatal("refusing to run outside contextual test database")
	}

	snapshot := runtimeAssetRepositoryFixture()

	var token [16]byte

	if _, err := rand.Read(token[:]); err != nil {
		t.Fatal(err)
	}

	snapshot.ClusterID = fmt.Sprintf(
		"context-test-%x", token,
	)

	e := event.Event{
		ID: fmt.Sprintf(
			"%x",
			sha256.Sum256([]byte(snapshot.ClusterID)),
		),

		SchemaVersion: "1.0",

		Timestamp:  snapshot.EventObservedAt,
		IngestedAt: snapshot.CapturedAt,

		Source:    "kubearmor-native",
		Category:  event.CategoryProcess,
		Severity:  event.SeverityInfo,
		ClusterID: snapshot.ClusterID,
		Action:    "exec",
		Outcome:   event.OutcomeAllowed,
		Resource:  "/bin/echo",

		Workload: &event.Workload{
			Namespace:     snapshot.Namespace,
			PodName:       snapshot.PodName,
			PodUID:        snapshot.PodUID,
			ContainerName: snapshot.ContainerName,
			NodeName:      snapshot.NodeName,
		},

		Attributes: map[string]string{
			"cluster_uid":           snapshot.ClusterUID,
			"namespace_uid":         snapshot.NamespaceUID,
			"container_id":          snapshot.ContainerID,
			"pod_resource_version":  snapshot.ResourceVersion,
			"identity_status":       "current_container_match",
			"provenance":            "native_runtime",
			"sensor_authentication": "unverified",
			"source_stream":         "logs",
		},
	}

	t.Cleanup(func() {

		cleanupCtx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)

		defer cancel()

		if _, err := pool.Exec(
			cleanupCtx,
			`DELETE FROM security_events
			 WHERE cluster_id = $1`,
			snapshot.ClusterID,
		); err != nil {

			t.Errorf("event cleanup failed: %v", err)
		}

		if _, err := pool.Exec(
			cleanupCtx,
			`DELETE FROM runtime_asset_snapshots
			 WHERE cluster_id = $1`,
			snapshot.ClusterID,
		); err != nil {

			t.Errorf("snapshot cleanup failed: %v", err)
		}
	})

	repository := NewEventRepository(pool)

	inserted, err := repository.SaveWithRuntimeAsset(
		ctx,
		e,
		snapshot,
	)

	if err != nil {
		t.Fatal(err)
	}

	if !inserted {
		t.Fatal("contextual event was not inserted")
	}

	var snapshotID string
	var jobQueued bool

	err = pool.QueryRow(
		ctx,
		`SELECT
			e.runtime_asset_snapshot_id,
			EXISTS (
				SELECT 1
				FROM detection_jobs j
				WHERE j.event_id = e.id
				AND j.status = 'pending'
			)
		 FROM security_events e
		 JOIN runtime_asset_snapshots s
		    ON s.id = e.runtime_asset_snapshot_id
		 WHERE e.id = $1`,
		e.ID,
	).Scan(&snapshotID, &jobQueued)

	if err != nil {
		t.Fatal(err)
	}

	if snapshotID == "" || !jobQueued {
		t.Fatal("snapshot association or detection job missing")
	}

	t.Log("PASS: Event, snapshot and detection job committed")

	// Duplicate delivery with a newly discovered snapshot.

	duplicateSnapshot := snapshot

	duplicateSnapshot.CapturedAt =
		snapshot.CapturedAt.Add(time.Millisecond)

	inserted, err = repository.SaveWithRuntimeAsset(
		ctx,
		e,
		duplicateSnapshot,
	)

	if err != nil {
		t.Fatal(err)
	}

	if inserted {
		t.Fatal("duplicate contextual event inserted")
	}

	var currentSnapshotID string

	err = pool.QueryRow(
		ctx,
		`SELECT runtime_asset_snapshot_id
		 FROM security_events
		 WHERE id = $1`,
		e.ID,
	).Scan(&currentSnapshotID)

	if err != nil {
		t.Fatal(err)
	}

	if currentSnapshotID != snapshotID {
		t.Fatal("duplicate changed original asset association")
	}

	var snapshotCount int

	err = pool.QueryRow(
		ctx,
		`SELECT COUNT(*)
		 FROM runtime_asset_snapshots
		 WHERE cluster_id = $1`,
		snapshot.ClusterID,
	).Scan(&snapshotCount)

	if err != nil {
		t.Fatal(err)
	}

	if snapshotCount != 1 {
		t.Fatalf(
			"orphan snapshot detected: count=%d",
			snapshotCount,
		)
	}

	t.Log("PASS: Duplicate event did not create orphan snapshot")

	// Controlled database rejection after snapshot insertion.

	failedEvent := e

	failedEvent.ID = fmt.Sprintf(
		"%x",
		sha256.Sum256([]byte(snapshot.ClusterID+"-failure")),
	)

	failedEvent.Message = "invalid\x00jsonb"

	failedSnapshot := snapshot

	failedSnapshot.CapturedAt =
		snapshot.CapturedAt.Add(2 * time.Millisecond)

	_, err = repository.SaveWithRuntimeAsset(
		ctx,
		failedEvent,
		failedSnapshot,
	)

	if err == nil {
		t.Fatal("expected contextual persistence failure")
	}

	var failedEventCount int

	err = pool.QueryRow(
		ctx,
		`SELECT COUNT(*)
		 FROM security_events
		 WHERE id = $1`,
		failedEvent.ID,
	).Scan(&failedEventCount)

	if err != nil {
		t.Fatal(err)
	}

	err = pool.QueryRow(
		ctx,
		`SELECT COUNT(*)
		 FROM runtime_asset_snapshots
		 WHERE cluster_id = $1`,
		snapshot.ClusterID,
	).Scan(&snapshotCount)

	if err != nil {
		t.Fatal(err)
	}

	if failedEventCount != 0 || snapshotCount != 1 {
		t.Fatal("failed transaction left partial data")
	}

	t.Log("PASS: Failed persistence left no partial records")
}
