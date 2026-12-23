package worker

import (
	"context"
	"crypto/rand"
	"fmt"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/asset"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection/rules"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"
)

func TestDetectionWorkerReliability(t *testing.T) {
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

	err = pool.QueryRow(
		ctx,
		`SELECT COUNT(*)
         FROM detection_jobs
         WHERE status = 'pending'`,
	).Scan(&pending)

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

	logger := slog.New(
		slog.NewJSONHandler(io.Discard, nil),
	)

	registry, err := asset.LoadFile(
		"../../configs/asset-inventory.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	worker := NewDetectionWorker(
		pool,
		engine,
		registry,
		logger,
	)

	normalizer := &normalization.KubeArmorNormalizer{
		ClusterID: "sentinelops-lab",
	}

	raw, err := os.ReadFile(
		"../../tests/fixtures/kubearmor-process.json",
	)

	if err != nil {
		t.Fatal(err)
	}

	e, err := normalizer.Normalize(
		raw,
		time.Now().UTC(),
	)

	if err != nil {
		t.Fatal(err)
	}

	var token [16]byte

	if _, err := rand.Read(token[:]); err != nil {
		t.Fatal(err)
	}

	e.ID = fmt.Sprintf("worker-test-%x", token)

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

	repository := postgres.NewEventRepository(pool)

	inserted, err := repository.Save(ctx, e)

	if err != nil {
		t.Fatal(err)
	}

	if !inserted {
		t.Fatal("event was not inserted")
	}

	processed, err := worker.ProcessOne(ctx)

	if err != nil {
		t.Fatal(err)
	}

	if !processed {
		t.Fatal("expected detection job processing")
	}

	var status string
	var attempts int

	err = pool.QueryRow(
		ctx,
		`SELECT status, attempts
         FROM detection_jobs
         WHERE event_id = $1`,
		e.ID,
	).Scan(&status, &attempts)

	if err != nil {
		t.Fatal(err)
	}

	if status != "completed" || attempts != 1 {
		t.Fatalf(
			"unexpected job state: %s, attempts=%d",
			status,
			attempts,
		)
	}

	var findings int

	err = pool.QueryRow(
		ctx,
		`SELECT COUNT(*)
         FROM detection_findings
         WHERE event_id = $1`,
		e.ID,
	).Scan(&findings)

	if err != nil {
		t.Fatal(err)
	}

	if findings != 1 {
		t.Fatalf(
			"expected one finding, got %d",
			findings,
		)
	}
	var score int
	var level string
	var provisional bool

	err = pool.QueryRow(
		ctx,
		`SELECT
			ra.score,
			ra.risk_level,
			ra.provisional
		FROM risk_assessments ra
		JOIN detection_findings f
			ON f.id = ra.finding_id
		WHERE f.event_id = $1`,
		e.ID,
	).Scan(
		&score,
		&level,
		&provisional,
	)

	if err != nil {
		t.Fatal(err)
	}

	if score != 85 ||
		level != "critical" ||
		provisional {

		t.Fatalf(
			"unexpected risk assessment: %d/%s/%v",
			score,
			level,
			provisional,
		)
	}

	t.Log("PASS: contextual risk assessment persisted")

	processed, err = worker.ProcessOne(ctx)

	if err != nil {
		t.Fatal(err)
	}

	if processed {
		t.Fatal("completed job was processed again")
	}
	verifyRetryAndConcurrency(t, ctx, pool, e)
}

func TestRetryDelay(t *testing.T) {
	tests := []struct {
		attempt int
		want    time.Duration
	}{
		{1, 2 * time.Second},
		{2, 4 * time.Second},
		{3, 8 * time.Second},
		{4, 16 * time.Second},
		{5, 16 * time.Second},
	}

	for _, tt := range tests {
		got := retryDelay(tt.attempt)

		if got != tt.want {
			t.Errorf(
				"attempt %d: expected %v, got %v",
				tt.attempt,
				tt.want,
				got,
			)
		}
	}
}

type probeRule struct{}

func (probeRule) Metadata() detection.RuleMetadata {
	return detection.RuleMetadata{
		ID:          "TEST-001",
		Version:     "1.0",
		Name:        "Test detection rule",
		Description: "Used to verify transactional rollback.",
		Severity:    event.SeverityInfo,
	}
}

func (probeRule) Match(e event.Event) bool {
	return true
}

func verifyRetryAndConcurrency(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	e event.Event,
) {
	t.Helper()

	e.ID += "-retry"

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
			t.Error(err)
		}
	})

	engine, err := detection.NewEngine(
		probeRule{},
		rules.UnexpectedShellRule{},
	)

	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(
		slog.NewJSONHandler(io.Discard, nil),
	)

	registry, err := asset.LoadFile(
		"../../configs/asset-inventory.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	worker := NewDetectionWorker(
		pool,
		engine,
		registry,
		logger,
	)

	repository := postgres.NewEventRepository(pool)

	inserted, err := repository.Save(ctx, e)

	if err != nil || !inserted {
		t.Fatalf("event insertion failed: %v", err)
	}

	// Introduce an intentional database failure.

	_, err = pool.Exec(ctx, `
		ALTER TABLE detection_findings
		ADD CONSTRAINT test_reject_finding
		CHECK (rule_id <> 'SOP-001') NOT VALID
	`)

	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cancel()

		_, err := pool.Exec(cleanupCtx, `
			ALTER TABLE detection_findings
			DROP CONSTRAINT IF EXISTS test_reject_finding
		`)

		if err != nil {
			t.Error(err)
		}
	})

	processed, err := worker.ProcessOne(ctx)

	if err != nil || !processed {
		t.Fatalf("retry processing failed: %v", err)
	}

	var status string
	var attempts int
	var count int
	var riskCount int

	// Verify that the failed job is scheduled for retry.

	err = pool.QueryRow(ctx, `
		SELECT status, attempts
		FROM detection_jobs
		WHERE event_id = $1
	`, e.ID).Scan(&status, &attempts)

	if err != nil {
		t.Fatal(err)
	}

	if status != "pending" || attempts != 1 {
		t.Fatalf(
			"expected pending retry, got %s/%d",
			status,
			attempts,
		)
	}

	// Verify that partial findings were rolled back.

	err = pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM detection_findings
		WHERE event_id = $1
	`, e.ID).Scan(&count)

	if err != nil {
		t.Fatal(err)
	}

	if count != 0 {
		t.Fatal("partial findings were not rolled back")
	}

	// Verify that partial risk assessments were rolled back.

	err = pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM risk_assessments ra
		JOIN detection_findings f
			ON f.id = ra.finding_id
		WHERE f.event_id = $1
	`, e.ID).Scan(&riskCount)

	if err != nil {
		t.Fatal(err)
	}

	if riskCount != 0 {
		t.Fatal("partial risk assessments were not rolled back")
	}

	t.Log("PASS: failure scheduled a retry")
	t.Log("PASS: partial findings rolled back")
	t.Log("PASS: partial risk assessments rolled back")

	// Verify that the worker respects the retry schedule.

	_, err = pool.Exec(ctx, `
		UPDATE detection_jobs
		SET next_attempt_at = NOW() + INTERVAL '1 hour'
		WHERE event_id = $1
	`, e.ID)

	if err != nil {
		t.Fatal(err)
	}

	processed, err = worker.ProcessOne(ctx)

	if err != nil || processed {
		t.Fatal("worker processed a job before its retry time")
	}

	t.Log("PASS: retry scheduling respected")

	// Remove the intentionally introduced failure.

	_, err = pool.Exec(ctx, `
		ALTER TABLE detection_findings
		DROP CONSTRAINT test_reject_finding
	`)

	if err != nil {
		t.Fatal(err)
	}

	// Make the job immediately eligible for retry.

	_, err = pool.Exec(ctx, `
		UPDATE detection_jobs
		SET next_attempt_at = NOW()
		WHERE event_id = $1
	`, e.ID)

	if err != nil {
		t.Fatal(err)
	}

	// Verify that locked jobs are skipped.

	tx, err := pool.Begin(ctx)

	if err != nil {
		t.Fatal(err)
	}

	defer tx.Rollback(context.Background())

	var lockedID string

	err = tx.QueryRow(ctx, `
		SELECT event_id
		FROM detection_jobs
		WHERE event_id = $1
		FOR UPDATE
	`, e.ID).Scan(&lockedID)

	if err != nil {
		t.Fatal(err)
	}

	processed, err = worker.ProcessOne(ctx)

	if err != nil || processed {
		t.Fatal("worker attempted to claim a locked job")
	}

	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	t.Log("PASS: locked job skipped")
	t.Log("PASS: transaction rollback released job lock")

	// Verify concurrent processing.

	type result struct {
		processed bool
		err       error
	}

	results := make(chan result, 2)
	start := make(chan struct{})

	for i := 0; i < 2; i++ {
		go func() {
			<-start

			processed, err := worker.ProcessOne(ctx)

			results <- result{
				processed: processed,
				err:       err,
			}
		}()
	}

	close(start)

	successful := 0

	for i := 0; i < 2; i++ {
		r := <-results

		if r.err != nil {
			t.Fatal(r.err)
		}

		if r.processed {
			successful++
		}
	}

	if successful != 1 {
		t.Fatalf(
			"expected exactly one worker to process the job, got %d",
			successful,
		)
	}

	// Verify that exactly two findings were persisted.

	err = pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM detection_findings
		WHERE event_id = $1
	`, e.ID).Scan(&count)

	if err != nil {
		t.Fatal(err)
	}

	if count != 2 {
		t.Fatalf("expected 2 findings, got %d", count)
	}

	// Verify the final job status and attempt count.

	err = pool.QueryRow(ctx, `
		SELECT status, attempts
		FROM detection_jobs
		WHERE event_id = $1
	`, e.ID).Scan(&status, &attempts)

	if err != nil {
		t.Fatal(err)
	}

	if status != "completed" || attempts != 2 {
		t.Fatalf(
			"unexpected final job state: %s/%d",
			status,
			attempts,
		)
	}

	// Verify that exactly two risk assessments were persisted.

	err = pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM risk_assessments ra
		JOIN detection_findings f
			ON f.id = ra.finding_id
		WHERE f.event_id = $1
	`, e.ID).Scan(&riskCount)

	if err != nil {
		t.Fatal(err)
	}

	if riskCount != 2 {
		t.Fatalf(
			"expected 2 risk assessments, got %d",
			riskCount,
		)
	}

	t.Log("PASS: exactly 2 risk assessments persisted")
	t.Log("PASS: concurrent workers prevented duplicate processing")
	t.Log("PASS: failed job recovered successfully")
}
