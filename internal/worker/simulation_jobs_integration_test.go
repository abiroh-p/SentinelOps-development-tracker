package worker

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/execution"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage/postgres"
)

func verifySimulationEnqueueDenied(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	plan response.Record,
) {

	t.Helper()

	repository := postgres.NewSimulationJobRepository(pool)

	_, err := repository.Enqueue(
		ctx,
		execution.Request{
			PlanID:          plan.Plan.ID,
			ExpectedVersion: plan.Version,
		},
		"test-requester",
	)

	if !errors.Is(err, execution.ErrPlanNotApproved) {
		t.Fatalf(
			"expected unapproved plan rejection, got %v",
			err,
		)
	}

	var count int

	err = pool.QueryRow(
		ctx,
		`SELECT COUNT(*)
         FROM simulation_jobs
         WHERE plan_id = $1`,
		plan.Plan.ID,
	).Scan(&count)

	if err != nil {
		t.Fatal(err)
	}

	if count != 0 {
		t.Fatal("unapproved plan generated a job")
	}

	t.Log("PASS: unapproved plan enqueue rejected")
}

func verifySimulationJobEnqueue(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	approved response.Record,
) {

	t.Helper()

	repository := postgres.NewSimulationJobRepository(pool)

	req := execution.Request{
		PlanID:          approved.Plan.ID,
		ExpectedVersion: approved.Version,
	}

	outdated := req
	outdated.ExpectedVersion--

	_, err := repository.Enqueue(
		ctx,
		outdated,
		"test-requester",
	)

	if !errors.Is(err, response.ErrVersionConflict) {
		t.Fatalf(
			"expected plan version conflict, got %v",
			err,
		)
	}

	_, err = repository.Enqueue(ctx, req, "")

	if !errors.Is(err, execution.ErrInvalidActor) {
		t.Fatalf(
			"expected invalid requester, got %v",
			err,
		)
	}

	type result struct {
		job execution.Job
		err error
	}

	results := make(chan result, 2)
	start := make(chan struct{})

	for _, actor := range []string{
		"simulation-requester-a",
		"simulation-requester-b",
	} {
		go func(actor string) {
			<-start

			job, err := repository.Enqueue(
				ctx,
				req,
				actor,
			)

			results <- result{
				job: job,
				err: err,
			}
		}(actor)
	}

	close(start)

	var jobs []execution.Job

	for i := 0; i < 2; i++ {
		select {
		case outcome := <-results:
			if outcome.err != nil {
				t.Errorf(
					"enqueue failed: %v",
					outcome.err,
				)
			} else {
				jobs = append(jobs, outcome.job)
			}

		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}

	if len(jobs) != 2 {
		t.Fatal("expected two successful enqueue responses")
	}

	job := jobs[0]

	if job.ID != jobs[1].ID {
		t.Fatal("concurrent requests created different jobs")
	}

	if job.RequestedBy != jobs[1].RequestedBy {
		t.Fatal("original requester identity changed")
	}

	expectedID := execution.SimulationID(
		approved.Plan.ID,
		approved.Version,
	)

	if job.ID != expectedID ||
		job.Status != execution.JobPending ||
		job.Mode != execution.ModeSimulation ||
		job.Version != 1 ||
		job.Attempts != 0 ||
		job.Receipt != nil ||
		job.LeaseOwner != nil {

		t.Fatalf(
			"unexpected initial job: %+v",
			job,
		)
	}

	retrieved, err := repository.Get(ctx, job.ID)

	if err != nil {
		t.Fatal(err)
	}

	if retrieved.ID != job.ID ||
		retrieved.Status != execution.JobPending {

		t.Fatal("unexpected persisted job")
	}

	var jobCount int

	err = pool.QueryRow(
		ctx,
		`SELECT COUNT(*)
         FROM simulation_jobs
         WHERE plan_id = $1
           AND plan_version = $2`,
		req.PlanID,
		req.ExpectedVersion,
	).Scan(&jobCount)

	if err != nil {
		t.Fatal(err)
	}

	if jobCount != 1 {
		t.Fatalf(
			"expected one persisted job, got %d",
			jobCount,
		)
	}

	var auditCount int

	err = pool.QueryRow(
		ctx,
		`SELECT COUNT(*)
         FROM simulation_job_audit
         WHERE job_id = $1
           AND action = 'queued'
           AND job_version = 1
           AND actor_id = $2`,
		job.ID,
		job.RequestedBy,
	).Scan(&auditCount)

	if err != nil {
		t.Fatal(err)
	}

	if auditCount != 1 {
		t.Fatalf(
			"expected one enqueue audit, got %d",
			auditCount,
		)
	}

	t.Log("PASS: simulation job enqueue is transactional and idempotent")
}
