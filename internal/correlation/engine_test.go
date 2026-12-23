package correlation

import (
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

func testEvidence(
	id string,
	ruleID string,
	timestamp time.Time,
) Evidence {

	e := event.Event{
		ID:            "event-" + id,
		SchemaVersion: "1.0",
		Timestamp:     timestamp,
		IngestedAt:    timestamp,
		Source:        "kubearmor",
		Severity:      event.SeverityHigh,
		ClusterID:     "sentinelops-lab",
		Outcome:       event.OutcomeAllowed,

		Workload: &event.Workload{
			Namespace:     "payments",
			PodName:       "payment-api-demo",
			PodUID:        "demo-pod-001",
			ContainerName: "payment-api",
		},
	}

	if ruleID == "SOP-001" {
		e.Category = event.CategoryProcess
		e.Action = "exec"
		e.Resource = "/bin/sh"
	} else {
		e.Category = event.CategoryFile
		e.Action = "read"
		e.Resource = "/etc/shadow"
	}

	return Evidence{
		Event: e,
		Finding: detection.Finding{
			ID:          "finding-" + id,
			EventID:     e.ID,
			RuleID:      ruleID,
			RuleVersion: "1.0",
			Severity:    event.SeverityHigh,
			DetectedAt:  timestamp,
		},
	}
}

func TestCorrelation(t *testing.T) {

	now := time.Date(
		2026, time.December, 23,
		0, 0, 0, 0, time.UTC,
	)

	tests := []struct {
		name   string
		delay  time.Duration
		mutate func(*Evidence, *Evidence)
		want   int
	}{
		{
			"valid sequence",
			2 * time.Minute,
			func(a, b *Evidence) {},
			1,
		},
		{
			"exact window boundary",
			5 * time.Minute,
			func(a, b *Evidence) {},
			1,
		},
		{
			"outside correlation window",
			6 * time.Minute,
			func(a, b *Evidence) {},
			0,
		},
		{
			"reversed event sequence",
			-time.Minute,
			func(a, b *Evidence) {},
			0,
		},
		{
			"same timestamp",
			0,
			func(a, b *Evidence) {},
			0,
		},
		{
			"different pod UID",
			time.Minute,
			func(a, b *Evidence) {
				b.Event.Workload.PodUID = "another-pod"
			},
			0,
		},
		{
			"different cluster",
			time.Minute,
			func(a, b *Evidence) {
				b.Event.ClusterID = "another-cluster"
			},
			0,
		},
		{
			"missing pod UID",
			time.Minute,
			func(a, b *Evidence) {
				b.Event.Workload.PodUID = ""
			},
			0,
		},
		{
			"blocked file access",
			time.Minute,
			func(a, b *Evidence) {
				b.Event.Outcome = event.OutcomeBlocked
			},
			0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			shell := testEvidence(
				"shell",
				"SOP-001",
				now,
			)

			file := testEvidence(
				"file",
				"SOP-002",
				now.Add(tt.delay),
			)

			tt.mutate(&shell, &file)

			candidates, err := Correlate(
				[]Evidence{shell, file},
			)

			if err != nil {
				t.Fatal(err)
			}

			if len(candidates) != tt.want {
				t.Fatalf(
					"expected %d candidates, got %d",
					tt.want,
					len(candidates),
				)
			}
		})
	}
}

func TestCorrelationDeterminism(t *testing.T) {
	now := time.Now().UTC()

	shell := testEvidence(
		"shell",
		"SOP-001",
		now,
	)

	file := testEvidence(
		"file",
		"SOP-002",
		now.Add(time.Minute),
	)

	first, err := Correlate(
		[]Evidence{shell, file},
	)

	if err != nil {
		t.Fatal(err)
	}

	second, err := Correlate(
		[]Evidence{file, shell, file},
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(first) != 1 || len(second) != 1 {
		t.Fatal("expected exactly one candidate")
	}

	if first[0].ID != second[0].ID {
		t.Fatal("candidate identity is not deterministic")
	}

	if len(second[0].FindingIDs) != 2 {
		t.Fatal("expected two distinct findings")
	}

	if second[0].FindingIDs[0] != shell.Finding.ID ||
		second[0].FindingIDs[1] != file.Finding.ID {

		t.Fatal("incorrect evidence sequence")
	}
}
