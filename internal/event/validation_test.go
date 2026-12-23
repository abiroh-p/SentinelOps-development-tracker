package event

import (
	"strings"
	"testing"
	"time"
)

func validEvent() Event {
	now := time.Date(
		2026, time.December, 23,
		0, 0, 0, 0, time.UTC,
	)

	return Event{
		ID:            "evt-test-001",
		SchemaVersion: "1.0",
		Timestamp:     now,
		IngestedAt:    now,
		Source:        "kubearmor",
		Category:      CategoryProcess,
		Severity:      SeverityHigh,
		Action:        "exec",
		Outcome:       OutcomeAllowed,
		ClusterID:     "test-cluster",
		Workload: &Workload{
			Namespace: "default",
			PodName:   "test-pod",
		},
	}
}

func TestEventValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Event)
		want   string
	}{
		{
			name:   "valid event",
			mutate: func(e *Event) {},
		},
		{
			name: "missing ID",
			mutate: func(e *Event) {
				e.ID = ""
			},
			want: "id is required",
		},
		{
			name: "whitespace ID",
			mutate: func(e *Event) {
				e.ID = "   "
			},
			want: "id is required",
		},
		{
			name: "missing source",
			mutate: func(e *Event) {
				e.Source = ""
			},
			want: "source is required",
		},
		{
			name: "invalid severity",
			mutate: func(e *Event) {
				e.Severity = Severity("extreme")
			},
			want: "invalid severity",
		},
		{
			name: "invalid category",
			mutate: func(e *Event) {
				e.Category = Category("invalid")
			},
			want: "invalid category",
		},
		{
			name: "invalid outcome",
			mutate: func(e *Event) {
				e.Outcome = Outcome("invalid")
			},
			want: "invalid outcome",
		},
		{
			name: "unsupported schema",
			mutate: func(e *Event) {
				e.SchemaVersion = "99.0"
			},
			want: "unsupported schema version",
		},
		{
			name: "missing timestamp",
			mutate: func(e *Event) {
				e.Timestamp = time.Time{}
			},
			want: "timestamp is required",
		},
		{
			name: "missing ingestion timestamp",
			mutate: func(e *Event) {
				e.IngestedAt = time.Time{}
			},
			want: "ingested_at is required",
		},
		{
			name: "missing action",
			mutate: func(e *Event) {
				e.Action = ""
			},
			want: "action is required",
		},
		{
			name: "missing workload namespace",
			mutate: func(e *Event) {
				e.Workload.Namespace = ""
			},
			want: "workload namespace is required",
		},
		{
			name: "missing pod name",
			mutate: func(e *Event) {
				e.Workload.PodName = ""
			},
			want: "workload pod name is required",
		},
		{
			name: "event without workload",
			mutate: func(e *Event) {
				e.Workload = nil
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := validEvent()
			tt.mutate(&e)

			err := e.Validate()

			if tt.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}

			if err == nil {
				t.Fatal("expected validation error")
			}

			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf(
					"expected %q, got %v",
					tt.want, err,
				)
			}
		})
	}
}

func TestEventValidateMultipleErrors(t *testing.T) {
	e := validEvent()

	e.ID = ""
	e.Source = ""
	e.Severity = Severity("invalid")

	err := e.Validate()

	if err == nil {
		t.Fatal("expected validation errors")
	}

	expected := []string{
		"id is required",
		"source is required",
		"invalid severity",
	}

	for _, message := range expected {
		if !strings.Contains(err.Error(), message) {
			t.Errorf("missing error: %s", message)
		}
	}
}
