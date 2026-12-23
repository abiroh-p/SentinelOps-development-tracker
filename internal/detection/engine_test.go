package detection_test

import (
	"os"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection/rules"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
)

func testEvent(t *testing.T) event.Event {
	t.Helper()

	raw, err := os.ReadFile(
		"../../tests/fixtures/kubearmor-process.json",
	)

	if err != nil {
		t.Fatal(err)
	}

	normalizer := &normalization.KubeArmorNormalizer{
		ClusterID: "test-cluster",
	}

	e, err := normalizer.Normalize(
		raw,
		time.Now().UTC(),
	)

	if err != nil {
		t.Fatal(err)
	}

	return e
}

func TestUnexpectedShellDetection(t *testing.T) {
	engine, err := detection.NewEngine(
		rules.UnexpectedShellRule{},
	)

	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*event.Event)
		want   int
	}{
		{
			name:   "unexpected shell execution",
			mutate: func(e *event.Event) {},
			want:   1,
		},
		{
			name: "bash execution",
			mutate: func(e *event.Event) {
				e.Resource = "/bin/bash"
			},
			want: 1,
		},
		{
			name: "normal application process",
			mutate: func(e *event.Event) {
				e.Resource = "/usr/bin/python3"
			},
			want: 0,
		},
		{
			name: "blocked shell",
			mutate: func(e *event.Event) {
				e.Outcome = event.OutcomeBlocked
			},
			want: 0,
		},
		{
			name: "different namespace",
			mutate: func(e *event.Event) {
				e.Workload.Namespace = "default"
			},
			want: 0,
		},
		{
			name: "different container",
			mutate: func(e *event.Event) {
				e.Workload.ContainerName = "debugger"
			},
			want: 0,
		},
		{
			name: "missing workload context",
			mutate: func(e *event.Event) {
				e.Workload = nil
			},
			want: 0,
		},
		{
			name: "different category",
			mutate: func(e *event.Event) {
				e.Category = event.CategoryFile
			},
			want: 0,
		},
		{
			name: "different action",
			mutate: func(e *event.Event) {
				e.Action = "read"
			},
			want: 0,
		},
		{
			name: "unknown outcome",
			mutate: func(e *event.Event) {
				e.Outcome = event.OutcomeUnknown
			},
			want: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := testEvent(t)

			tt.mutate(&e)

			findings, err := engine.Evaluate(
				e,
				time.Now().UTC(),
			)

			if err != nil {
				t.Fatal(err)
			}

			if len(findings) != tt.want {
				t.Fatalf(
					"expected %d findings, got %d",
					tt.want,
					len(findings),
				)
			}
		})
	}
}

func TestDeterministicFindingID(t *testing.T) {
	engine, err := detection.NewEngine(
		rules.UnexpectedShellRule{},
	)

	if err != nil {
		t.Fatal(err)
	}

	e := testEvent(t)

	now := time.Now().UTC()

	first, err := engine.Evaluate(e, now)

	if err != nil {
		t.Fatal(err)
	}

	second, err := engine.Evaluate(
		e,
		now.Add(time.Second),
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(first) != 1 || len(second) != 1 {
		t.Fatal("expected one finding per evaluation")
	}

	if first[0].ID != second[0].ID {
		t.Fatal("finding IDs should be deterministic")
	}

	if first[0].EventID != e.ID {
		t.Error("incorrect event reference")
	}

	if first[0].RuleID != "SOP-001" {
		t.Error("incorrect rule reference")
	}

	if first[0].Severity != event.SeverityHigh {
		t.Error("incorrect finding severity")
	}
}

func TestDuplicateRuleRegistration(t *testing.T) {
	_, err := detection.NewEngine(
		rules.UnexpectedShellRule{},
		rules.UnexpectedShellRule{},
	)

	if err == nil {
		t.Fatal("expected duplicate rule error")
	}
}

func TestInvalidEvent(t *testing.T) {
	engine, err := detection.NewEngine(
		rules.UnexpectedShellRule{},
	)

	if err != nil {
		t.Fatal(err)
	}

	e := testEvent(t)
	e.ID = ""

	_, err = engine.Evaluate(
		e,
		time.Now().UTC(),
	)

	if err == nil {
		t.Fatal("expected event validation error")
	}
}
