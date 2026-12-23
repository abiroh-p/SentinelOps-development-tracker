package risk

import (
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

func testInput() (detection.Finding, event.Event) {
	now := time.Date(
		2026, time.December, 23,
		0, 0, 0, 0, time.UTC,
	)

	e := event.Event{
		ID:            "evt-test-001",
		SchemaVersion: "1.0",
		Timestamp:     now,
		IngestedAt:    now,
		Source:        "kubearmor",
		Category:      event.CategoryProcess,
		Severity:      event.SeverityHigh,
		Action:        "exec",
		Outcome:       event.OutcomeAllowed,
		Resource:      "/bin/sh",

		Workload: &event.Workload{
			Namespace:     "payments",
			PodName:       "payment-api",
			ContainerName: "payment-api",
		},
	}

	finding := detection.Finding{
		ID:          "finding-test-001",
		EventID:     e.ID,
		RuleID:      "SOP-001",
		RuleVersion: "1.0",
		Title:       "Unexpected shell execution",
		Severity:    event.SeverityHigh,
		DetectedAt:  now,
	}

	return finding, e
}

func TestAssess(t *testing.T) {
	tests := []struct {
		name        string
		severity    event.Severity
		outcome     event.Outcome
		asset       AssetContext
		wantScore   int
		wantLevel   string
		provisional bool
	}{
		{
			name:     "critical payment workload",
			severity: event.SeverityHigh,
			outcome:  event.OutcomeAllowed,
			asset: AssetContext{
				Criticality:    CriticalityCritical,
				Privileged:     StateYes,
				PublicExposure: StateYes,
				SensitiveData:  StateYes,
			},
			wantScore: 85,
			wantLevel: "critical",
		},
		{
			name:     "blocked development workload",
			severity: event.SeverityHigh,
			outcome:  event.OutcomeBlocked,
			asset: AssetContext{
				Criticality:    CriticalityLow,
				Privileged:     StateNo,
				PublicExposure: StateNo,
				SensitiveData:  StateNo,
			},
			wantScore: 30,
			wantLevel: "medium",
		},
		{
			name:     "maximum risk",
			severity: event.SeverityCritical,
			outcome:  event.OutcomeAllowed,
			asset: AssetContext{
				Criticality:    CriticalityCritical,
				Privileged:     StateYes,
				PublicExposure: StateYes,
				SensitiveData:  StateYes,
			},
			wantScore: 100,
			wantLevel: "critical",
		},
		{
			name:     "minimum risk clamped",
			severity: event.SeverityInfo,
			outcome:  event.OutcomeBlocked,
			asset: AssetContext{
				Criticality:    CriticalityLow,
				Privileged:     StateNo,
				PublicExposure: StateNo,
				SensitiveData:  StateNo,
			},
			wantScore: 0,
			wantLevel: "low",
		},
		{
			name:        "missing asset context",
			severity:    event.SeverityHigh,
			outcome:     event.OutcomeAllowed,
			asset:       AssetContext{},
			wantScore:   50,
			wantLevel:   "high",
			provisional: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			finding, e := testInput()

			finding.Severity = tt.severity
			e.Outcome = tt.outcome

			result, err := Assess(
				finding,
				e,
				tt.asset,
			)

			if err != nil {
				t.Fatal(err)
			}

			if result.Score != tt.wantScore {
				t.Errorf(
					"expected score %d, got %d",
					tt.wantScore,
					result.Score,
				)
			}

			if result.Level != tt.wantLevel {
				t.Errorf(
					"expected level %s, got %s",
					tt.wantLevel,
					result.Level,
				)
			}

			if result.Provisional != tt.provisional {
				t.Error("incorrect provisional status")
			}

			total := 0

			for _, factor := range result.Factors {
				total += factor.Points
			}

			if total != result.RawScore {
				t.Error("risk factor breakdown mismatch")
			}
		})
	}
}

func TestMissingContext(t *testing.T) {
	finding, e := testInput()

	result, err := Assess(
		finding,
		e,
		AssetContext{},
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(result.MissingContext) != 4 {
		t.Fatalf(
			"expected 4 missing context fields, got %d",
			len(result.MissingContext),
		)
	}

	if !result.Provisional {
		t.Fatal("assessment should be provisional")
	}
}

func TestInvalidAssessment(t *testing.T) {
	finding, e := testInput()

	t.Run("event ID mismatch", func(t *testing.T) {
		invalid := finding
		invalid.EventID = "different-event"

		_, err := Assess(invalid, e, AssetContext{})

		if err == nil {
			t.Fatal("expected event mismatch error")
		}
	})

	t.Run("invalid criticality", func(t *testing.T) {
		_, err := Assess(
			finding,
			e,
			AssetContext{
				Criticality: "invalid",
			},
		)

		if err == nil {
			t.Fatal("expected criticality error")
		}
	})

	t.Run("invalid privilege state", func(t *testing.T) {
		_, err := Assess(
			finding,
			e,
			AssetContext{
				Privileged: "invalid",
			},
		)

		if err == nil {
			t.Fatal("expected invalid state error")
		}
	})
}

func TestRiskLevelBoundaries(t *testing.T) {
	tests := []struct {
		score int
		want  string
	}{
		{0, "low"},
		{24, "low"},
		{25, "medium"},
		{49, "medium"},
		{50, "high"},
		{74, "high"},
		{75, "critical"},
		{100, "critical"},
	}

	for _, tt := range tests {
		if got := riskLevel(tt.score); got != tt.want {
			t.Errorf(
				"score %d: expected %s, got %s",
				tt.score,
				tt.want,
				got,
			)
		}
	}
}
