package worker

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/asset"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection/rules"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage/postgres"
)

func TestIncidentLifecycleIntegration(t *testing.T) {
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

	pool, err := postgres.NewPool(ctx, databaseURL)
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
		t.Fatal("refusing to run on non-test database")
	}

	var pending int

	err = pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM detection_jobs
		WHERE status = 'pending'
	`).Scan(&pending)

	if err != nil {
		t.Fatal(err)
	}

	if pending != 0 {
		t.Fatal("test database contains pending jobs")
	}

	engine, err := rules.LoadFile(
		"../../configs/detection-rules.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	registry, err := asset.LoadFile(
		"../../configs/asset-inventory.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(
		slog.NewJSONHandler(io.Discard, nil),
	)

	worker := NewDetectionWorker(
		pool,
		engine,
		registry,
		logger,
	)

	raw, err := os.ReadFile(
		"../../tests/fixtures/kubearmor-process.json",
	)

	if err != nil {
		t.Fatal(err)
	}

	normalizer := &normalization.KubeArmorNormalizer{
		ClusterID: "sentinelops-lab",
	}

	now := time.Now().UTC()

	shell, err := normalizer.Normalize(raw, now)
	if err != nil {
		t.Fatal(err)
	}

	var token [16]byte

	if _, err := rand.Read(token[:]); err != nil {
		t.Fatal(err)
	}

	prefix := fmt.Sprintf("incident-test-%x", token)

	shell.ID = prefix + "-shell"
	shell.Workload.PodUID = prefix
	shell.Timestamp = now.Add(-time.Minute)

	file := shell

	file.ID = prefix + "-file"
	file.Category = event.CategoryFile
	file.Action = "read"
	file.Resource = "/etc/shadow"
	file.Timestamp = shell.Timestamp.Add(30 * time.Second)

	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cancel()

		_, err := pool.Exec(
			cleanupCtx,
			`DELETE FROM security_events
			 WHERE id IN ($1, $2)`,
			shell.ID,
			file.ID,
		)

		if err != nil {
			t.Error(err)
		}
	})

	eventRepository := postgres.NewEventRepository(pool)

	// Deliver file evidence first to verify
	// out-of-order event correlation.
	for _, e := range []event.Event{file, shell} {
		inserted, err := eventRepository.Save(ctx, e)

		if err != nil || !inserted {
			t.Fatalf("event insertion failed: %v", err)
		}

		processed, err := worker.ProcessOne(ctx)

		if err != nil || !processed {
			t.Fatalf("job processing failed: %v", err)
		}
	}

	var incidentID string

	err = pool.QueryRow(ctx, `
		SELECT id
		FROM incidents
		WHERE pod_uid = $1
	`, prefix).Scan(&incidentID)

	if err != nil {
		t.Fatal(err)
	}

	t.Log("PASS: out-of-order events correlated")

	repository := postgres.NewIncidentRepository(pool)

	summary, err := repository.GetSummary(
		ctx,
		incidentID,
		"1.0",
		"lab-v1",
	)

	if err != nil {
		t.Fatal(err)
	}

	if summary.Status != incident.StatusOpen ||
		summary.Version != 1 {
		t.Fatal("incorrect initial incident state")
	}

	if summary.Risk.EvidenceCount != 2 ||
		summary.Risk.AssessedCount != 2 {
		t.Fatal("incorrect incident evidence count")
	}

	if summary.Risk.Score == nil ||
		*summary.Risk.Score != 50 ||
		!summary.Risk.Provisional {
		t.Fatal("incorrect incident risk assessment")
	}

	t.Log("PASS: incident-level risk aggregation")

	// Reject an invalid state transition.
	_, err = repository.Transition(
		ctx,
		incident.TransitionRequest{
			IncidentID:      incidentID,
			ExpectedVersion: 1,
			To:              incident.StatusContained,
			ActorID:         "test-analyst",
			Reason:          "Invalid direct containment",
		},
	)

	if !errors.Is(err, incident.ErrInvalidTransition) {
		t.Fatalf("expected invalid transition, got %v", err)
	}

	t.Log("PASS: invalid transition rejected")

	state, err := repository.Transition(
		ctx,
		incident.TransitionRequest{
			IncidentID:      incidentID,
			ExpectedVersion: 1,
			To:              incident.StatusInvestigating,
			ActorID:         "test-analyst",
			Reason:          "Investigate correlated evidence",
		},
	)

	if err != nil {
		t.Fatal(err)
	}

	if state.Version != 2 ||
		state.Status != incident.StatusInvestigating {
		t.Fatal("incorrect transitioned state")
	}

	t.Log("PASS: incident transition persisted")

	// Attempt a stale version update.
	_, err = repository.Transition(
		ctx,
		incident.TransitionRequest{
			IncidentID:      incidentID,
			ExpectedVersion: 1,
			To:              incident.StatusResolved,
			ActorID:         "another-analyst",
			Reason:          "Stale incident update",
		},
	)

	if !errors.Is(err, incident.ErrVersionConflict) {
		t.Fatalf("expected version conflict, got %v", err)
	}

	t.Log("PASS: stale update rejected")

	err = repository.AddNote(
		ctx,
		incident.NoteRequest{
			IncidentID: incidentID,
			ActorID:    "test-analyst",
			Note:       "Review application process ancestry.",
		},
	)

	if err != nil {
		t.Fatal(err)
	}

	var auditCount int

	err = pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM incident_audit_log
		WHERE incident_id = $1
	`, incidentID).Scan(&auditCount)

	if err != nil {
		t.Fatal(err)
	}

	if auditCount != 3 {
		t.Fatalf(
			"expected 3 audit records, got %d",
			auditCount,
		)
	}

	t.Log("PASS: analyst note and audit trail persisted")
}
