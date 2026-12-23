package incident

import "testing"

func TestCanTransition(t *testing.T) {
	tests := []struct {
		name string
		from Status
		to   Status
		want bool
	}{
		{"start investigation", StatusOpen, StatusInvestigating, true},
		{"direct containment", StatusOpen, StatusContained, false},
		{"direct resolution", StatusOpen, StatusResolved, false},
		{"contain investigated", StatusInvestigating, StatusContained, true},
		{"resolve contained", StatusContained, StatusResolved, true},
		{"mark false positive", StatusOpen, StatusFalsePositive, true},
		{"reopen resolved", StatusResolved, StatusInvestigating, true},
		{"reopen false positive", StatusFalsePositive, StatusInvestigating, true},
		{"same state", StatusOpen, StatusOpen, false},
		{"invalid source", Status("invalid"), StatusOpen, false},
		{"invalid destination", StatusOpen, Status("invalid"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CanTransition(tt.from, tt.to)

			if got != tt.want {
				t.Fatalf(
					"%s -> %s: expected %v, got %v",
					tt.from,
					tt.to,
					tt.want,
					got,
				)
			}
		})
	}
}

func TestTransitionRequestValidation(t *testing.T) {
	valid := TransitionRequest{
		IncidentID:      "incident-001",
		ExpectedVersion: 1,
		To:              StatusInvestigating,
		ActorID:         "analyst-001",
		Reason:          "Review correlated findings",
	}

	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*TransitionRequest)
	}{
		{"missing incident", func(r *TransitionRequest) {
			r.IncidentID = ""
		}},
		{"invalid version", func(r *TransitionRequest) {
			r.ExpectedVersion = 0
		}},
		{"missing actor", func(r *TransitionRequest) {
			r.ActorID = ""
		}},
		{"missing reason", func(r *TransitionRequest) {
			r.Reason = ""
		}},
		{"invalid status", func(r *TransitionRequest) {
			r.To = "invalid"
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := valid
			tt.mutate(&req)

			if err := req.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
