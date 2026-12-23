package worker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/execution"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage/postgres"
)

type testSimulationRunner func(
	context.Context,
	execution.Request,
) (execution.Receipt, error)

func (f testSimulationRunner) Simulate(
	ctx context.Context,
	req execution.Request,
) (execution.Receipt, error) {
	return f(ctx, req)
}

func verifySimulationWorkerLifecycle(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	planID string,
	planVersion int64,
) {
	t.Helper()

	var databaseName string

	err := pool.QueryRow(
		ctx,
		"SELECT current_database()",
	).Scan(&databaseName)

	if err != nil {
		t.Fatal(err)
	}

	if databaseName != "sentinelops_worker_test" {
		t.Fatal("refusing to modify non-test database")
	}

	repository := postgres.NewSimulationJobRepository(pool)

	req := execution.Request{
		PlanID:          planID,
		ExpectedVersion: planVersion,
	}

	jobID := execution.SimulationID(
		planID,
		planVersion,
	)

	previousJob, err := repository.Get(ctx, jobID)

	if err != nil {
		t.Fatal(err)
	}

	if previousJob.Receipt == nil ||
		previousJob.Status != execution.JobSimulated {

		t.Fatal("expected previous simulation receipt")
	}

	successReceipt := *previousJob.Receipt

	logger := slog.New(
		slog.NewJSONHandler(io.Discard, nil),
	)

	reset := func() {
		t.Helper()

		tag, err := pool.Exec(
			ctx,
			`DELETE FROM simulation_jobs
			 WHERE id = $1
			   AND status IN ('simulated', 'blocked', 'failed')`,
			jobID,
		)

		if err != nil {
			t.Fatal(err)
		}

		if tag.RowsAffected() != 1 {
			t.Fatal("expected one terminal fixture job")
		}

		_, err = repository.Enqueue(
			ctx,
			req,
			"integration-test",
		)

		if err != nil {
			t.Fatal(err)
		}
	}

	newWorker := func(
		runner testSimulationRunner,
	) *SimulationWorker {
		t.Helper()

		w, err := NewSimulationWorker(
			repository,
			runner,
			"integration-worker",
			logger,
		)

		if err != nil {
			t.Fatal(err)
		}

		return w
	}

	process := func(w *SimulationWorker) execution.Job {
		t.Helper()

		processed, err := w.ProcessOne(ctx)

		if err != nil {
			t.Fatal(err)
		}

		if !processed {
			t.Fatal("expected job processing")
		}

		job, err := repository.Get(ctx, jobID)

		if err != nil {
			t.Fatal(err)
		}

		return job
	}

	// Scenario 1: retry and attempt exhaustion.
	reset()

	retryWorker := newWorker(
		func(
			context.Context,
			execution.Request,
		) (execution.Receipt, error) {
			return execution.Receipt{},
				errors.New("temporary service unavailable")
		},
	)

	for attempt := 1; attempt <= execution.MaxAttempts; attempt++ {
		job := process(retryWorker)

		if job.Attempts != attempt {
			t.Fatalf("unexpected attempt: %d", job.Attempts)
		}

		if attempt == execution.MaxAttempts {
			if job.Status != execution.JobFailed ||
				job.FinishedAt == nil {

				t.Fatal("attempt exhaustion did not fail job")
			}

			break
		}

		if job.Status != execution.JobPending ||
			job.LeaseOwner != nil ||
			job.FinishedAt != nil {

			t.Fatal("invalid retry state")
		}

		delay := job.NextAttemptAt.Sub(job.UpdatedAt)
		expected := execution.RetryDelay(attempt)

		if delay < expected-time.Second ||
			delay > expected+time.Second {

			t.Fatalf("unexpected retry delay: %v", delay)
		}

		// Confirm a scheduled retry cannot be claimed early.
		_, claimed, err := repository.Claim(
			ctx,
			"early-worker",
			30*time.Second,
		)

		if err != nil || claimed {
			t.Fatalf("retry claimed prematurely: %v", err)
		}

		// Test-only fast-forward of the scheduled retry.
		_, err = pool.Exec(
			ctx,
			`UPDATE simulation_jobs
			 SET next_attempt_at =
			     clock_timestamp() - INTERVAL '1 second'
			 WHERE id = $1 AND status = 'pending'`,
			jobID,
		)

		if err != nil {
			t.Fatal(err)
		}
	}

	processed, err := retryWorker.ProcessOne(ctx)

	if err != nil || processed {
		t.Fatal("exhausted job was processed again")
	}

	var retries, failures int

	err = pool.QueryRow(
		ctx,
		`SELECT
		    COUNT(*) FILTER (
		        WHERE action = 'retry_scheduled'
		    ),
		    COUNT(*) FILTER (
		        WHERE action = 'failed'
		    )
		 FROM simulation_job_audit
		 WHERE job_id = $1`,
		jobID,
	).Scan(&retries, &failures)

	if err != nil {
		t.Fatal(err)
	}

	if retries != 4 || failures != 1 {
		t.Fatal("unexpected retry audit history")
	}

	t.Log("PASS: bounded retries and exponential backoff")
	t.Log("PASS: terminal failure after five attempts")

	// Scenario 2: policy denial must not retry.
	reset()

	blockedWorker := newWorker(
		func(
			context.Context,
			execution.Request,
		) (execution.Receipt, error) {
			return execution.Receipt{},
				execution.ErrStalePlan
		},
	)

	blocked := process(blockedWorker)

	if blocked.Status != execution.JobBlocked ||
		blocked.Attempts != 1 ||
		blocked.FinishedAt == nil ||
		blocked.FailureReason == nil ||
		*blocked.FailureReason != string(execution.FailurePlan) {

		t.Fatal("stale response plan was not blocked")
	}

	t.Log("PASS: authorization failures are not retried")

	// Scenario 3: expired lease exhaustion.
	reset()

	for attempt := 1; attempt <= execution.MaxAttempts; attempt++ {
		lease, claimed, err := repository.Claim(
			ctx,
			"crash-test-worker",
			30*time.Second,
		)

		if err != nil {
			t.Fatal(err)
		}

		if !claimed || lease.Job.ID != jobID {
			t.Fatal("expected fixture job claim")
		}

		_, err = pool.Exec(
			ctx,
			`UPDATE simulation_jobs
			 SET leased_until =
			     clock_timestamp() - INTERVAL '1 second'
			 WHERE id = $1`,
			jobID,
		)

		if err != nil {
			t.Fatal(err)
		}

		job, recovered, err := repository.RecoverExpired(
			ctx,
			"recovery-worker",
		)

		if err != nil {
			t.Fatal(err)
		}

		if !recovered || job.ID != jobID {
			t.Fatal("expected expired fixture recovery")
		}

		want := execution.JobPending

		if attempt == execution.MaxAttempts {
			want = execution.JobFailed
		}

		if job.Status != want || job.Attempts != attempt {
			t.Fatal("unexpected lease recovery result")
		}
	}

	t.Log("PASS: repeated lease expiration is bounded")

	// Scenario 4: successful worker execution.
	reset()

	successWorker := newWorker(
		func(
			_ context.Context,
			actual execution.Request,
		) (execution.Receipt, error) {

			if actual.PlanID != req.PlanID ||
				actual.ExpectedVersion != req.ExpectedVersion {

				return execution.Receipt{},
					execution.ErrInvalidRequest
			}

			successReceipt.CompletedAt = time.Now().UTC()

			return successReceipt, nil
		},
	)

	completed := process(successWorker)

	if completed.Status != execution.JobSimulated ||
		completed.Receipt == nil ||
		completed.Attempts != 1 ||
		completed.Receipt.MutationPerformed ||
		completed.Receipt.ContainmentVerified {

		t.Fatal("worker failed to persist simulation receipt")
	}

	t.Log("PASS: background worker completes simulation job")

	entries, err := repository.ListAudit(ctx, jobID)

	if err != nil {
		t.Fatal(err)
	}

	expectedActions := []string{
		"queued",
		"claimed",
		"simulated",
	}

	if len(entries) != len(expectedActions) {
		t.Fatalf("unexpected audit count: %d", len(entries))
	}

	for i, entry := range entries {
		if entry.Action != expectedActions[i] ||
			entry.JobVersion != int64(i+1) ||
			entry.JobID != jobID {

			t.Fatalf("unexpected audit entry: %+v", entry)
		}
	}

	t.Log("PASS: simulation audit repository verified")

}
