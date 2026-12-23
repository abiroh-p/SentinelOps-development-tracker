package worker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/execution"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage/postgres"
)

func verifySimulationLeaseLifecycle(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	planID string,
	planVersion int64,
) {
	t.Helper()

	repository := postgres.NewSimulationJobRepository(pool)

	jobID := execution.SimulationID(
		planID,
		planVersion,
	)

	type claimResult struct {
		lease   execution.Lease
		claimed bool
		err     error
	}

	results := make(chan claimResult, 2)
	start := make(chan struct{})

	for _, id := range []string{
		"worker-a",
		"worker-b",
	} {
		go func(workerID string) {
			<-start

			lease, claimed, err := repository.Claim(
				ctx,
				workerID,
				30*time.Second,
			)

			results <- claimResult{
				lease:   lease,
				claimed: claimed,
				err:     err,
			}
		}(id)
	}

	close(start)

	var firstLease execution.Lease
	claimCount := 0

	for i := 0; i < 2; i++ {
		result := <-results

		if result.err != nil {
			t.Fatal(result.err)
		}

		if result.claimed {
			firstLease = result.lease
			claimCount++
		}
	}

	if claimCount != 1 {
		t.Fatalf(
			"expected one successful claim, got %d",
			claimCount,
		)
	}

	if firstLease.Job.ID != jobID ||
		firstLease.Job.Status != execution.JobRunning ||
		firstLease.Job.Version != 2 ||
		firstLease.Job.Attempts != 1 {

		t.Fatal("unexpected first lease state")
	}

	t.Log("PASS: concurrent claims produce one owner")

	_, recovered, err := repository.RecoverExpired(
		ctx,
		"recovery-worker",
	)

	if err != nil || recovered {
		t.Fatalf("active lease incorrectly recovered: %v", err)
	}

	t.Log("PASS: active lease protected")

	simulator := &execution.Simulator{}

	receipt, err := simulator.Simulate(
		ctx,
		execution.Command{
			SimulationID: jobID,
			PlanID:       planID,
			PlanVersion:  planVersion,
			Action:       policy.ActionIsolatePod,
			Target: kube.VerifiedTarget{
				ClusterID:       "sentinelops-lab",
				Namespace:       "payments",
				NamespaceUID:    "test-namespace-uid",
				PodName:         "payment-api-demo",
				PodUID:          "demo-pod-001",
				ContainerName:   "payment-api",
				ResourceVersion: "1",
				VerifiedAt:      time.Now().UTC(),
			},
		},
	)

	if err != nil {
		t.Fatal(err)
	}

	wrongLease := firstLease
	wrongLease.Token = strings.Repeat("0", 64)

	_, err = repository.Complete(
		ctx,
		wrongLease,
		receipt,
	)

	if !errors.Is(err, execution.ErrLeaseLost) {
		t.Fatalf("expected fencing rejection, got %v", err)
	}

	t.Log("PASS: incorrect fencing token rejected")

	// Test-only fault injection in the isolated test database.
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

	_, err = repository.Complete(
		ctx,
		firstLease,
		receipt,
	)

	if !errors.Is(err, execution.ErrLeaseLost) {
		t.Fatalf("expired lease accepted: %v", err)
	}

	t.Log("PASS: expired worker cannot complete")

	job, recovered, err := repository.RecoverExpired(
		ctx,
		"recovery-worker",
	)

	if err != nil {
		t.Fatal(err)
	}

	if !recovered ||
		job.ID != jobID ||
		job.Status != execution.JobPending ||
		job.Version != 3 ||
		job.Attempts != 1 ||
		job.LeaseOwner != nil ||
		job.LeasedUntil != nil {

		t.Fatal("unexpected recovered job state")
	}

	t.Log("PASS: expired lease recovered")

	secondLease, claimed, err := repository.Claim(
		ctx,
		"replacement-worker",
		30*time.Second,
	)

	if err != nil {
		t.Fatal(err)
	}

	if !claimed ||
		secondLease.Job.ID != jobID ||
		secondLease.Job.Version != 4 ||
		secondLease.Job.Attempts != 2 ||
		secondLease.Token == firstLease.Token {

		t.Fatal("unexpected replacement lease")
	}

	t.Log("PASS: recovered job reclaimed with new token")

	_, err = repository.Complete(
		ctx,
		firstLease,
		receipt,
	)

	if !errors.Is(err, execution.ErrLeaseLost) {
		t.Fatalf("stale worker completion accepted: %v", err)
	}

	t.Log("PASS: stale worker fenced out")

	completed, err := repository.Complete(
		ctx,
		secondLease,
		receipt,
	)

	if err != nil {
		t.Fatal(err)
	}

	if completed.Status != execution.JobSimulated ||
		completed.Version != 5 ||
		completed.Attempts != 2 ||
		completed.Receipt == nil ||
		completed.Receipt.MutationPerformed ||
		completed.Receipt.ContainmentVerified ||
		completed.LeaseOwner != nil ||
		completed.LeasedUntil != nil ||
		completed.FinishedAt == nil {

		t.Fatal("unexpected completed job state")
	}

	t.Log("PASS: simulation receipt persisted")

	_, claimed, err = repository.Claim(
		ctx,
		"another-worker",
		30*time.Second,
	)

	if err != nil || claimed {
		t.Fatalf("completed job reclaimed: %v", err)
	}

	rows, err := pool.Query(
		ctx,
		`SELECT action, job_version
		 FROM simulation_job_audit
		 WHERE job_id = $1
		 ORDER BY job_version`,
		jobID,
	)

	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()

	expected := []string{
		"queued",
		"claimed",
		"lease_expired",
		"claimed",
		"simulated",
	}

	index := 0

	for rows.Next() {
		var action string
		var version int64

		if err := rows.Scan(&action, &version); err != nil {
			t.Fatal(err)
		}

		if index >= len(expected) ||
			action != expected[index] ||
			version != int64(index+1) {

			t.Fatalf(
				"unexpected audit entry: %s/%d",
				action,
				version,
			)
		}

		index++
	}

	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	if index != len(expected) {
		t.Fatalf("expected five audit entries, got %d", index)
	}

	t.Log("PASS: complete lease lifecycle audit verified")
}
