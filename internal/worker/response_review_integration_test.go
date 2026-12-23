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

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/asset"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection/rules"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage/postgres"
)

func TestResponseReviewIntegration(t *testing.T) {
	databaseURL := os.Getenv(
		"SENTINELOPS_WORKER_TEST_DATABASE_URL",
	)

	if databaseURL == "" {
		t.Skip("worker test database not configured")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		60*time.Second,
	)
	defer cancel()

	pool, err := postgres.NewPool(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(pool.Close)

	// Never run this test against the application database.
	var databaseName string

	err = pool.QueryRow(
		ctx,
		"SELECT current_database()",
	).Scan(&databaseName)

	if err != nil {
		t.Fatal(err)
	}

	if databaseName != "sentinelops_worker_test" {
		t.Fatal("refusing to run against non-test database")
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

	registry, err := asset.LoadFile(
		"../../configs/asset-inventory.yaml",
	)
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(
		slog.NewJSONHandler(io.Discard, nil),
	)

	detectionWorker := NewDetectionWorker(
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

	now := time.Now().UTC()

	processEvent, err := normalizer.Normalize(raw, now)
	if err != nil {
		t.Fatal(err)
	}

	var token [16]byte

	if _, err := rand.Read(token[:]); err != nil {
		t.Fatal(err)
	}

	processEvent.ID = fmt.Sprintf(
		"response-test-process-%x", token,
	)

	processEvent.Timestamp = now.Add(-2 * time.Second)

	// Create a second synthetic normalized event for correlation.
	fileEvent := processEvent

	fileEvent.ID = fmt.Sprintf(
		"response-test-file-%x", token,
	)

	fileEvent.Timestamp = now.Add(-time.Second)
	fileEvent.Category = event.CategoryFile
	fileEvent.Action = "read"
	fileEvent.Resource = "/etc/shadow"
	fileEvent.Message = "Synthetic sensitive file access"
	fileEvent.Attributes = nil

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
			processEvent.ID,
			fileEvent.ID,
		)

		if err != nil {
			t.Errorf("event cleanup failed: %v", err)
		}
	})

	eventRepository := postgres.NewEventRepository(pool)

	for _, securityEvent := range []event.Event{
		processEvent,
		fileEvent,
	} {
		inserted, err := eventRepository.Save(
			ctx,
			securityEvent,
		)

		if err != nil {
			t.Fatal(err)
		}

		if !inserted {
			t.Fatal("expected event insertion")
		}

		processed, err := detectionWorker.ProcessOne(ctx)

		if err != nil {
			t.Fatal(err)
		}

		if !processed {
			t.Fatal("expected detection job processing")
		}
	}

	// Locate the incident containing both test events.
	var incidentID string

	err = pool.QueryRow(
		ctx,
		`SELECT DISTINCT i.id
         FROM incidents i
         JOIN incident_findings ip
             ON ip.incident_id = i.id
         JOIN detection_findings fp
             ON fp.id = ip.finding_id
         JOIN incident_findings ifile
             ON ifile.incident_id = i.id
         JOIN detection_findings ff
             ON ff.id = ifile.finding_id
         WHERE fp.event_id = $1
           AND ff.event_id = $2`,
		processEvent.ID,
		fileEvent.ID,
	).Scan(&incidentID)

	if err != nil {
		t.Fatalf("locate correlated incident: %v", err)
	}

	t.Log("PASS: correlated incident created")

	// Prepare the incident for response planning.
	// This is test fixture setup, not an incident lifecycle test.
	var incidentVersion int64

	err = pool.QueryRow(
		ctx,
		`UPDATE incidents
         SET status = 'investigating',
             version = version + 1,
             updated_at = NOW()
         WHERE id = $1
           AND status = 'open'
         RETURNING version`,
		incidentID,
	).Scan(&incidentVersion)

	if err != nil {
		t.Fatal(err)
	}

	incidentRepository := postgres.NewIncidentRepository(pool)

	summary, err := incidentRepository.GetSummary(
		ctx,
		incidentID,
		risk.ModelVersion,
		registry.Version(),
	)

	if err != nil {
		t.Fatal(err)
	}

	if summary.Risk.Score == nil ||
		*summary.Risk.Score != 85 ||
		summary.Risk.Provisional {

		t.Fatalf(
			"unexpected incident risk: %+v",
			summary.Risk,
		)
	}

	t.Log("PASS: incident has non-provisional critical risk")

	const requester = "test-requester"
	const reviewer = "test-reviewer"

	newRepo := func(
		t *testing.T,
		version string,
	) *postgres.ResponseRepository {
		t.Helper()

		policyEngine, err := policy.NewEngine(
			policy.Config{
				Version: version,
				MinRisk: 75,
				AllowedScopes: []policy.Scope{
					{
						ClusterID: "sentinelops-lab",
						Namespace: "payments",
					},
				},
			},
		)

		if err != nil {
			t.Fatal(err)
		}

		repository, err := postgres.NewResponseRepository(
			pool,
			policyEngine,
			risk.ModelVersion,
			registry.Version(),
		)

		if err != nil {
			t.Fatal(err)
		}

		return repository
	}

	request := response.PreviewRequest{
		IncidentID:      incidentID,
		ExpectedVersion: incidentVersion,
		Action:          policy.ActionIsolatePod,
	}

	newPlan := func(
		t *testing.T,
		repository *postgres.ResponseRepository,
	) response.Record {
		t.Helper()

		submission, err := repository.RequestPlan(
			ctx,
			request,
			requester,
		)

		if err != nil {
			t.Fatal(err)
		}

		if !submission.Decision.PlanAllowed ||
			submission.Record == nil {

			t.Fatalf(
				"response plan denied: %+v",
				submission.Decision,
			)
		}

		record := *submission.Record

		if record.Status != response.StatusPendingApproval ||
			record.Version != 1 ||
			record.Plan.ExecutionAllowed {

			t.Fatalf("unexpected initial plan state: %+v", record)
		}

		return record
	}

	checkAudit := func(
		t *testing.T,
		planID string,
		status response.Status,
	) {
		t.Helper()

		var total, requested, reviewed int

		err := pool.QueryRow(
			ctx,
			`SELECT
                COUNT(*),
                COUNT(*) FILTER (
                    WHERE action = 'requested'
                      AND actor_id = $2
                      AND plan_version = 1
                ),
                COUNT(*) FILTER (
                    WHERE action = $3
                      AND actor_id = $4
                      AND plan_version = 2
                )
             FROM response_plan_audit
             WHERE plan_id = $1`,
			planID,
			requester,
			string(status),
			reviewer,
		).Scan(
			&total,
			&requested,
			&reviewed,
		)

		if err != nil {
			t.Fatal(err)
		}

		auditRepository := newRepo(t, "1.0")

		entries, err := auditRepository.ListAudit(
			ctx,
			planID,
		)

		if err != nil {
			t.Fatal(err)
		}

		if len(entries) != 2 {
			t.Fatalf(
				"expected two audit entries, got %d",
				len(entries),
			)
		}

		if entries[0].Action != string(status) ||
			entries[0].PlanVersion != 2 ||
			entries[0].ActorID != reviewer ||
			entries[1].Action != "requested" ||
			entries[1].PlanVersion != 1 ||
			entries[1].ActorID != requester {

			t.Fatalf("unexpected audit history: %+v", entries)
		}

		if total != 2 || requested != 1 || reviewed != 1 {
			t.Fatalf(
				"unexpected audit counts: total=%d requested=%d reviewed=%d",
				total,
				requested,
				reviewed,
			)
		}
	}

	checkReviewed := func(
		t *testing.T,
		record response.Record,
		expected response.Status,
	) {
		t.Helper()

		if record.Status != expected ||
			record.Version != 2 ||
			record.ReviewedBy == nil ||
			*record.ReviewedBy != reviewer ||
			record.Plan.ExecutionAllowed ||
			record.Plan.Mode != "dry_run" {

			t.Fatalf("unexpected reviewed plan: %+v", record)
		}

		checkAudit(t, record.Plan.ID, expected)
	}

	t.Run("approval_and_duplicate_request", func(t *testing.T) {
		repository := newRepo(t, "1.0")
		plan := newPlan(t, repository)

		verifySimulationEnqueueDenied(t, ctx, pool, plan)

		duplicate := newPlan(t, repository)

		if duplicate.Plan.ID != plan.Plan.ID {
			t.Fatal("duplicate request created a different plan")
		}

		req := response.ReviewRequest{
			PlanID:          plan.Plan.ID,
			ExpectedVersion: plan.Version,
			Decision:        response.DecisionApprove,
			Reason:          "Verified incident evidence",
		}

		approved, err := repository.Review(
			ctx, req, reviewer,
		)

		if err != nil {
			t.Fatal(err)
		}

		checkReviewed(t, approved, response.StatusApproved)

		verifySimulationJobEnqueue(t, ctx, pool, approved)
		verifySimulationLeaseLifecycle(
			t,
			ctx,
			pool,
			approved.Plan.ID,
			approved.Version,
		)
		verifySimulationWorkerLifecycle(t, ctx, pool, approved.Plan.ID, approved.Version)

		// Version 1 is no longer valid.
		_, err = repository.Review(ctx, req, reviewer)

		if !errors.Is(err, response.ErrVersionConflict) {
			t.Fatalf("expected version conflict, got %v", err)
		}

		// Even the correct version cannot review a terminal plan.
		req.ExpectedVersion = approved.Version

		_, err = repository.Review(ctx, req, reviewer)

		if !errors.Is(err, response.ErrPlanNotPending) {
			t.Fatalf("expected plan not pending, got %v", err)
		}

		checkAudit(t, plan.Plan.ID, response.StatusApproved)
	})

	t.Run("rejection", func(t *testing.T) {
		repository := newRepo(t, "1.1")
		plan := newPlan(t, repository)

		rejected, err := repository.Review(
			ctx,
			response.ReviewRequest{
				PlanID:          plan.Plan.ID,
				ExpectedVersion: plan.Version,
				Decision:        response.DecisionReject,
				Reason:          "Containment not appropriate",
			},
			reviewer,
		)

		if err != nil {
			t.Fatal(err)
		}

		checkReviewed(t, rejected, response.StatusRejected)
	})

	t.Run("stale_policy", func(t *testing.T) {
		original := newRepo(t, "1.2")
		plan := newPlan(t, original)

		current := newRepo(t, "1.3")

		stale, err := current.Review(
			ctx,
			response.ReviewRequest{
				PlanID:          plan.Plan.ID,
				ExpectedVersion: plan.Version,
				Decision:        response.DecisionApprove,
				Reason:          "Review after policy update",
			},
			reviewer,
		)

		if err != nil {
			t.Fatal(err)
		}

		checkReviewed(t, stale, response.StatusStale)
	})

	t.Run("concurrent_reviews", func(t *testing.T) {
		repository := newRepo(t, "1.4")
		plan := newPlan(t, repository)

		type result struct {
			record response.Record
			err    error
		}

		results := make(chan result, 2)
		start := make(chan struct{})

		for _, decision := range []response.ReviewDecision{
			response.DecisionApprove,
			response.DecisionReject,
		} {
			go func(decision response.ReviewDecision) {
				<-start

				record, err := repository.Review(
					ctx,
					response.ReviewRequest{
						PlanID:          plan.Plan.ID,
						ExpectedVersion: plan.Version,
						Decision:        decision,
						Reason:          "Concurrent analyst review",
					},
					reviewer,
				)

				results <- result{record: record, err: err}
			}(decision)
		}

		close(start)

		var successes, conflicts int
		var winner response.Record

		for i := 0; i < 2; i++ {
			select {
			case outcome := <-results:
				if outcome.err == nil {
					successes++
					winner = outcome.record
				} else if errors.Is(
					outcome.err,
					response.ErrVersionConflict,
				) {
					conflicts++
				} else {
					t.Errorf("unexpected review error: %v", outcome.err)
				}

			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}

		if successes != 1 || conflicts != 1 {
			t.Fatalf(
				"expected one success and one conflict, got %d/%d",
				successes,
				conflicts,
			)
		}

		if winner.Status != response.StatusApproved &&
			winner.Status != response.StatusRejected {
			t.Fatalf("unexpected winner status: %s", winner.Status)
		}

		checkReviewed(t, winner, winner.Status)
	})

	t.Run("audit_failure_rollback", func(t *testing.T) {
		repository := newRepo(t, "1.5")
		plan := newPlan(t, repository)

		// Inject a database failure only in the isolated test DB.
		_, err := pool.Exec(
			ctx,
			`ALTER TABLE response_plan_audit
             ADD CONSTRAINT sentinelops_test_block_approval
             CHECK (action <> 'approved') NOT VALID`,
		)

		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(
				context.Background(),
				5*time.Second,
			)
			defer cancel()

			_, err := pool.Exec(
				cleanupCtx,
				`ALTER TABLE response_plan_audit
                 DROP CONSTRAINT sentinelops_test_block_approval`,
			)

			if err != nil {
				t.Errorf("constraint cleanup failed: %v", err)
			}
		})

		_, err = repository.Review(
			ctx,
			response.ReviewRequest{
				PlanID:          plan.Plan.ID,
				ExpectedVersion: plan.Version,
				Decision:        response.DecisionApprove,
				Reason:          "Test audit rollback",
			},
			reviewer,
		)

		var pgErr *pgconn.PgError

		if !errors.As(err, &pgErr) ||
			pgErr.ConstraintName != "sentinelops_test_block_approval" {

			t.Fatalf("expected injected audit failure, got %v", err)
		}

		record, err := repository.Get(ctx, plan.Plan.ID)
		if err != nil {
			t.Fatal(err)
		}

		if record.Status != response.StatusPendingApproval ||
			record.Version != 1 ||
			record.ReviewedBy != nil {

			t.Fatal("failed audit did not roll back the review")
		}

		var count int

		err = pool.QueryRow(
			ctx,
			`SELECT COUNT(*)
             FROM response_plan_audit
             WHERE plan_id = $1`,
			plan.Plan.ID,
		).Scan(&count)

		if err != nil {
			t.Fatal(err)
		}

		if count != 1 {
			t.Fatalf("unexpected audit count after rollback: %d", count)
		}
	})

	t.Run("stale_incident", func(t *testing.T) {
		repository := newRepo(t, "1.6")
		plan := newPlan(t, repository)

		// Simulate an incident lifecycle change after plan creation.
		_, err := pool.Exec(
			ctx,
			`UPDATE incidents
             SET status = 'resolved',
                 version = version + 1,
                 updated_at = NOW()
             WHERE id = $1`,
			incidentID,
		)

		if err != nil {
			t.Fatal(err)
		}

		stale, err := repository.Review(
			ctx,
			response.ReviewRequest{
				PlanID:          plan.Plan.ID,
				ExpectedVersion: plan.Version,
				Decision:        response.DecisionApprove,
				Reason:          "Review after incident change",
			},
			reviewer,
		)

		if err != nil {
			t.Fatal(err)
		}

		checkReviewed(t, stale, response.StatusStale)
	})

	t.Log("PASS: response review integration tests completed")
}
