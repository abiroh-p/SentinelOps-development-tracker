package normalization

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

func TestKubeArmorNormalize(t *testing.T) {
	raw, err := os.ReadFile(
		"../../tests/fixtures/kubearmor-process.json",
	)

	if err != nil {
		t.Fatal(err)
	}

	normalizer := &KubeArmorNormalizer{
		ClusterID: "test-cluster",
	}

	receivedAt := time.Date(
		2026, time.December, 23,
		0, 0, 2, 0, time.UTC,
	)

	result, err := normalizer.Normalize(
		raw, receivedAt,
	)

	if err != nil {
		t.Fatal(err)
	}

	if result.Source != "kubearmor" {
		t.Errorf("unexpected source: %s", result.Source)
	}

	if result.Category != event.CategoryProcess {
		t.Errorf("unexpected category: %s", result.Category)
	}

	if result.Severity != event.SeverityHigh {
		t.Errorf("unexpected severity: %s", result.Severity)
	}

	if result.Outcome != event.OutcomeAllowed {
		t.Errorf("unexpected outcome: %s", result.Outcome)
	}

	if result.ClusterID != "test-cluster" {
		t.Errorf("unexpected cluster: %s", result.ClusterID)
	}

	if result.Workload == nil ||
		result.Workload.Namespace != "payments" {
		t.Error("incorrect workload context")
	}

	if !result.IngestedAt.Equal(receivedAt) {
		t.Error("incorrect ingestion timestamp")
	}

	second, err := normalizer.Normalize(
		raw, receivedAt.Add(time.Second),
	)

	if err != nil {
		t.Fatal(err)
	}

	if result.ID != second.ID {
		t.Error("event ID should be deterministic")
	}
}

func TestKubeArmorNormalizeInvalid(t *testing.T) {
	raw, err := os.ReadFile(
		"../../tests/fixtures/kubearmor-process.json",
	)

	if err != nil {
		t.Fatal(err)
	}

	normalizer := &KubeArmorNormalizer{
		ClusterID: "test-cluster",
	}

	tests := []struct {
		name  string
		field string
		value string
	}{
		{"missing ID", "event_id", ""},
		{"invalid timestamp", "timestamp", "invalid"},
		{"invalid severity", "severity", "extreme"},
		{"invalid operation", "operation", "invalid"},
		{"invalid result", "result", "invalid"},
		{"missing namespace", "namespace", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var payload map[string]any

			if err := json.Unmarshal(raw, &payload); err != nil {
				t.Fatal(err)
			}

			payload[tt.field] = tt.value

			modified, err := json.Marshal(payload)

			if err != nil {
				t.Fatal(err)
			}

			_, err = normalizer.Normalize(
				modified, time.Now().UTC(),
			)

			if err == nil {
				t.Fatal("expected normalization error")
			}
		})
	}

	_, err = normalizer.Normalize(
		[]byte("invalid JSON"),
		time.Now().UTC(),
	)

	if err == nil {
		t.Fatal("expected JSON decoding error")
	}
}
