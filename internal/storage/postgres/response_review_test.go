package postgres

import (
	"testing"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

func TestApprovalStaleReason(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*response.Plan, *response.PreviewResult)
		stale  bool
	}{
		{
			name: "unchanged valid plan",
		},
		{
			name: "policy denied",
			modify: func(p *response.Plan, c *response.PreviewResult) {
				c.Decision.PlanAllowed = false
			},
			stale: true,
		},
		{
			name: "missing current plan",
			modify: func(p *response.Plan, c *response.PreviewResult) {
				c.Plan = nil
			},
			stale: true,
		},
		{
			name: "changed policy version",
			modify: func(p *response.Plan, c *response.PreviewResult) {
				c.Plan.PolicyVersion = "2.0"
			},
			stale: true,
		},
		{
			name: "changed plan context",
			modify: func(p *response.Plan, c *response.PreviewResult) {
				c.Plan.ID = "different-plan"
			},
			stale: true,
		},
		{
			name: "stored plan allows execution",
			modify: func(p *response.Plan, c *response.PreviewResult) {
				p.ExecutionAllowed = true
			},
			stale: true,
		},
		{
			name: "current plan allows execution",
			modify: func(p *response.Plan, c *response.PreviewResult) {
				c.Plan.ExecutionAllowed = true
			},
			stale: true,
		},
		{
			name: "approval requirement removed",
			modify: func(p *response.Plan, c *response.PreviewResult) {
				c.Plan.RequiresApproval = false
			},
			stale: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stored := response.Plan{
				ID:               "plan-001",
				PolicyVersion:    "1.0",
				Mode:             "dry_run",
				ExecutionAllowed: false,
				RequiresApproval: true,
			}

			current := stored

			preview := response.PreviewResult{
				Decision: policy.Decision{
					PlanAllowed: true,
				},
				Plan: &current,
			}

			if tt.modify != nil {
				tt.modify(&stored, &preview)
			}

			reason := approvalStaleReason(
				stored,
				preview,
			)

			if tt.stale && reason == "" {
				t.Fatal("expected stale plan")
			}

			if !tt.stale && reason != "" {
				t.Fatalf("unexpected stale reason: %s", reason)
			}
		})
	}
}
