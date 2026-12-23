package postgres

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

func TestEventRepositorySave(t *testing.T) {
	databaseURL := os.Getenv(
		"SENTINELOPS_TEST_DATABASE_URL",
	)

	if databaseURL == "" {
		t.Skip("test database URL not configured")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)

	defer cancel()

	pool, err := NewPool(ctx, databaseURL)

	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(pool.Close)

	repository := NewEventRepository(pool)

	var randomID [16]byte

	if _, err := rand.Read(randomID[:]); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)

	e := event.Event{
		ID: fmt.Sprintf(
			"integration-%x", randomID,
		),

		SchemaVersion: "1.0",
		Timestamp:     now,
		IngestedAt:    now,
		Source:        "kubearmor",
		Category:      event.CategoryProcess,
		Severity:      event.SeverityHigh,
		ClusterID:     "test-cluster",
		Action:        "exec",
		Outcome:       event.OutcomeAllowed,
		Resource:      "/bin/sh",

		Workload: &event.Workload{
			Namespace: "default",
			PodName:   "integration-test-pod",
		},
	}

	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)

		defer cancel()

		_, err := pool.Exec(
			cleanupCtx,
			"DELETE FROM security_events WHERE id = $1",
			e.ID,
		)

		if err != nil {
			t.Errorf("cleanup failed: %v", err)
		}
	})

	inserted, err := repository.Save(ctx, e)

	if err != nil {
		t.Fatal(err)
	}

	if !inserted {
		t.Fatal("expected new event insertion")
	}

	inserted, err = repository.Save(ctx, e)

	if err != nil {
		t.Fatal(err)
	}

	if inserted {
		t.Fatal("duplicate event was inserted")
	}

	var count int

	err = pool.QueryRow(
		ctx,
		"SELECT COUNT(*) FROM security_events WHERE id = $1",
		e.ID,
	).Scan(&count)

	if err != nil {
		t.Fatal(err)
	}

	if count != 1 {
		t.Errorf(
			"expected 1 stored event, got %d", count,
		)
	}

	var storedID string

	err = pool.QueryRow(
		ctx,
		`SELECT payload->>'id'
         FROM security_events
         WHERE id = $1`,
		e.ID,
	).Scan(&storedID)

	if err != nil {
		t.Fatal(err)
	}

	if storedID != e.ID {
		t.Error("stored JSON payload contains incorrect ID")
	}
}
