package response

import (
	"context"
	"errors"
	"testing"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
)

type mockIncidentSource struct {
	summary incident.Summary
	err     error
}

func (m *mockIncidentSource) GetSummary(
	ctx context.Context,
	incidentID string,
	modelVersion string,
	inventoryVersion string,
) (incident.Summary, error) {
	return m.summary, m.err
}

func testSummary() incident.Summary {
	score := 85

	return incident.Summary{
		State: incident.State{
			ID:      "incident-001",
			Version: 2,
			Status:  incident.StatusInvestigating,
		},

		Title: "Suspected workload compromise",

		Target: incident.WorkloadTarget{
			ClusterID:     "sentinelops-lab",
			Namespace:     "payments",
			PodUID:        "demo-pod-001",
			ContainerName: "payment-api",
		},

		Risk: incident.RiskSummary{
			Score:            &score,
			Level:            "critical",
			EvidenceCount:    2,
			AssessedCount:    2,
			ModelVersion:     "1.0",
			InventoryVersion: "lab-v1",
		},
	}
}

func newTestPlanner(
	t *testing.T,
	source IncidentSource,
) *Planner {
	t.Helper()

	engine, err := policy.NewEngine(policy.Config{
		Version: "1.0",
		MinRisk: 75,
		AllowedScopes: []policy.Scope{
			{
				ClusterID: "sentinelops-lab",
				Namespace: "payments",
			},
		},
	})

	if err != nil {
		t.Fatal(err)
	}

	planner, err := NewPlanner(
		source,
		engine,
		"1.0",
		"lab-v1",
	)

	if err != nil {
		t.Fatal(err)
	}

	return planner
}

func TestPreviewAllowed(t *testing.T) {
	source := &mockIncidentSource{
		summary: testSummary(),
	}

	planner := newTestPlanner(t, source)

	result, err := planner.Preview(
		context.Background(),
		PreviewRequest{
			IncidentID:      "incident-001",
			ExpectedVersion: 2,
			Action:          policy.ActionIsolatePod,
		},
	)

	if err != nil {
		t.Fatal(err)
	}

	if !result.Decision.PlanAllowed ||
		result.Plan == nil {
		t.Fatal("expected remediation plan")
	}

	if result.Plan.Mode != "dry_run" ||
		result.Plan.ExecutionAllowed {
		t.Fatal("live execution must be disabled")
	}

	if !result.Plan.RequiresApproval {
		t.Fatal("approval must be required")
	}

	if result.Plan.Target.PodUID != "demo-pod-001" {
		t.Fatal("incorrect remediation target")
	}

	if len(result.Plan.Verification) == 0 ||
		len(result.Plan.Rollback) == 0 {
		t.Fatal("missing verification or rollback")
	}
}

func TestPreviewDenied(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*incident.Summary)
	}{
		{
			"provisional assessment",
			func(s *incident.Summary) {
				s.Risk.Provisional = true
			},
		},
		{
			"protected namespace",
			func(s *incident.Summary) {
				s.Target.Namespace = "kube-system"
			},
		},
		{
			"resolved incident",
			func(s *incident.Summary) {
				s.Status = incident.StatusResolved
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			summary := testSummary()

			tt.mutate(&summary)

			planner := newTestPlanner(
				t,
				&mockIncidentSource{summary: summary},
			)

			result, err := planner.Preview(
				context.Background(),
				PreviewRequest{
					IncidentID:      "incident-001",
					ExpectedVersion: 2,
					Action:          policy.ActionIsolatePod,
				},
			)

			if err != nil {
				t.Fatal(err)
			}

			if result.Decision.PlanAllowed ||
				result.Plan != nil {
				t.Fatal("unauthorized plan generated")
			}
		})
	}
}

func TestStaleIncidentVersion(t *testing.T) {
	planner := newTestPlanner(
		t,
		&mockIncidentSource{
			summary: testSummary(),
		},
	)

	_, err := planner.Preview(
		context.Background(),
		PreviewRequest{
			IncidentID:      "incident-001",
			ExpectedVersion: 1,
			Action:          policy.ActionIsolatePod,
		},
	)

	if !errors.Is(err, incident.ErrVersionConflict) {
		t.Fatalf(
			"expected version conflict, got %v",
			err,
		)
	}
}

func TestDeterministicPlanID(t *testing.T) {
	source := &mockIncidentSource{
		summary: testSummary(),
	}

	planner := newTestPlanner(t, source)

	req := PreviewRequest{
		IncidentID:      "incident-001",
		ExpectedVersion: 2,
		Action:          policy.ActionIsolatePod,
	}

	first, err := planner.Preview(
		context.Background(),
		req,
	)

	if err != nil {
		t.Fatal(err)
	}

	second, err := planner.Preview(
		context.Background(),
		req,
	)

	if err != nil {
		t.Fatal(err)
	}

	if first.Plan == nil || second.Plan == nil {
		t.Fatal("expected remediation plans")
	}

	if first.Plan.ID != second.Plan.ID {
		t.Fatal("plan IDs should be deterministic")
	}

	source.summary.Version = 3
	req.ExpectedVersion = 3

	third, err := planner.Preview(
		context.Background(),
		req,
	)

	if err != nil {
		t.Fatal(err)
	}

	if third.Plan == nil {
		t.Fatal("expected updated plan")
	}

	if third.Plan.ID == first.Plan.ID {
		t.Fatal("incident version must affect plan identity")
	}
}
