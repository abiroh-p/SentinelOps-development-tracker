package main

import (
	"encoding/json"
	"log/slog"
	"os"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

func main() {
	logger := slog.New(
		slog.NewJSONHandler(os.Stderr, nil),
	)

	logger.Info("SentinelOps starting")

	now := time.Now().UTC()

	e := event.Event{
		ID:            "evt-demo-001",
		SchemaVersion: "1.0",
		Timestamp:     now,
		IngestedAt:    now,

		Source:   "kubearmor",
		Category: event.CategoryProcess,
		Severity: event.SeverityHigh,

		ClusterID: "sentinelops-lab",

		Workload: &event.Workload{
			Namespace:     "payments",
			PodName:       "payment-api-demo",
			ContainerName: "payment-api",
		},

		Action:   "exec",
		Outcome:  event.OutcomeAllowed,
		Resource: "/bin/sh",
		Message:  "Unexpected shell execution",

		Attributes: map[string]string{
			"parent_process": "/usr/bin/python3",
		},
	}

	if err := e.Validate(); err != nil {
		logger.Error("Event validation failed",
			"error", err,
		)
		os.Exit(1)
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")

	if err := encoder.Encode(e); err != nil {
		logger.Error("Failed to encode event", "error", err)
		os.Exit(1)
	}
}
