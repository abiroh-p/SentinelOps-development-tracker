package response

import (
	"errors"
	"strings"
	"testing"
)

func TestReviewRequestValidate(t *testing.T) {
	valid := ReviewRequest{
		PlanID:          "plan-001",
		ExpectedVersion: 1,
		Decision:        DecisionApprove,
		Reason:          "Reviewed incident evidence",
	}

	tests := []struct {
		name   string
		modify func(*ReviewRequest)
		valid  bool
	}{
		{
			name:  "valid approval",
			valid: true,
		},
		{
			name: "valid rejection",
			modify: func(r *ReviewRequest) {
				r.Decision = DecisionReject
			},
			valid: true,
		},
		{
			name: "missing plan ID",
			modify: func(r *ReviewRequest) {
				r.PlanID = ""
			},
		},
		{
			name: "invalid version",
			modify: func(r *ReviewRequest) {
				r.ExpectedVersion = 0
			},
		},
		{
			name: "unsupported decision",
			modify: func(r *ReviewRequest) {
				r.Decision = "execute"
			},
		},
		{
			name: "missing reason",
			modify: func(r *ReviewRequest) {
				r.Reason = ""
			},
		},
		{
			name: "whitespace reason",
			modify: func(r *ReviewRequest) {
				r.Reason = "   "
			},
		},
		{
			name: "oversized reason",
			modify: func(r *ReviewRequest) {
				r.Reason = strings.Repeat("a", 1001)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := valid

			if tt.modify != nil {
				tt.modify(&req)
			}

			err := req.Validate()

			if tt.valid {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}

			if !errors.Is(err, ErrInvalidReview) {
				t.Fatalf("expected invalid review, got %v", err)
			}
		})
	}
}
