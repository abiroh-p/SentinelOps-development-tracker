package policy

import (
	"testing"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
)

func testRequest() Request {
	score := 85

	return Request{
		IncidentID:      "incident-test-001",
		IncidentVersion: 2,
		IncidentStatus:  incident.StatusInvestigating,

		Action: ActionIsolatePod,
		DryRun: true,

		Risk: incident.RiskSummary{
			Score:            &score,
			Level:            "critical",
			EvidenceCount:    2,
			AssessedCount:    2,
			Provisional:      false,
			ModelVersion:     "1.0",
			InventoryVersion: "lab-v1",
		},

		Target: Target{
			ClusterID:     "sentinelops-lab",
			Namespace:     "payments",
			PodUID:        "demo-pod-001",
			ContainerName: "payment-api",
		},
	}
}

func testEngine(t *testing.T) *Engine {
	t.Helper()

	engine, err := NewEngine(Config{
		Version: "1.0",
		MinRisk: 75,

		AllowedScopes: []Scope{
			{
				ClusterID: "sentinelops-lab",
				Namespace: "payments",
			},
		},
	})

	if err != nil {
		t.Fatal(err)
	}

	return engine
}

func TestPolicyEvaluate(t *testing.T) {
	engine := testEngine(t)

	tests := []struct {
		name       string
		mutate     func(*Request)
		want       bool
		wantReason string
	}{
		{
			"valid dry run",
			func(r *Request) {},
			true,
			"dry_run_plan_permitted",
		},
		{
			"live execution",
			func(r *Request) {
				r.DryRun = false
			},
			false,
			"live_execution_disabled",
		},
		{
			"low risk",
			func(r *Request) {
				score := 50
				r.Risk.Score = &score
			},
			false,
			"risk_below_threshold",
		},
		{
			"unknown risk",
			func(r *Request) {
				r.Risk.Score = nil
			},
			false,
			"risk_score_unavailable",
		},
		{
			"provisional risk",
			func(r *Request) {
				r.Risk.Provisional = true
			},
			false,
			"provisional_risk_assessment",
		},
		{
			"protected namespace",
			func(r *Request) {
				r.Target.Namespace = "kube-system"
			},
			false,
			"protected_namespace",
		},
		{
			"unapproved cluster",
			func(r *Request) {
				r.Target.ClusterID = "another-cluster"
			},
			false,
			"workload_scope_not_permitted",
		},
		{
			"resolved incident",
			func(r *Request) {
				r.IncidentStatus = incident.StatusResolved
			},
			false,
			"incident_not_investigating",
		},
		{
			"incomplete identity",
			func(r *Request) {
				r.Target.PodUID = ""
			},
			false,
			"incomplete_workload_identity",
		},
		{
			"unsupported action",
			func(r *Request) {
				r.Action = "delete_pod"
			},
			false,
			"unsupported_response_action",
		},
		{
			"incomplete assessments",
			func(r *Request) {
				r.Risk.AssessedCount = 1
			},
			false,
			"incomplete_risk_assessment",
		},
		{
			"insufficient evidence",
			func(r *Request) {
				r.Risk.EvidenceCount = 1
				r.Risk.AssessedCount = 1
			},
			false,
			"insufficient_evidence",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := testRequest()

			tt.mutate(&req)

			result := engine.Evaluate(req)

			if result.PlanAllowed != tt.want {
				t.Fatalf(
					"expected plan allowed=%v, got %v",
					tt.want,
					result.PlanAllowed,
				)
			}

			if result.ExecutionAllowed {
				t.Fatal("live execution must never be permitted")
			}

			found := false

			for _, reason := range result.Reasons {
				if reason == tt.wantReason {
					found = true
					break
				}
			}

			if !found {
				t.Fatalf(
					"expected reason %q, got %v",
					tt.wantReason,
					result.Reasons,
				)
			}
		})
	}
}

func TestInvalidPolicyConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		config Config
	}{
		{
			"missing version",
			Config{
				MinRisk: 75,
			},
		},
		{
			"unsafe threshold",
			Config{
				Version: "1.0",
				MinRisk: 10,
			},
		},
		{
			"empty scope",
			Config{
				Version: "1.0",
				MinRisk: 75,
			},
		},
		{
			"protected namespace",
			Config{
				Version: "1.0",
				MinRisk: 75,
				AllowedScopes: []Scope{
					{
						ClusterID: "sentinelops-lab",
						Namespace: "kube-system",
					},
				},
			},
		},
		{
			"wildcard namespace",
			Config{
				Version: "1.0",
				MinRisk: 75,
				AllowedScopes: []Scope{
					{
						ClusterID: "sentinelops-lab",
						Namespace: "*",
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewEngine(tt.config)

			if err == nil {
				t.Fatal("expected invalid policy error")
			}
		})
	}
}
