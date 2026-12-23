package rules

import (
	"path"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

type UnexpectedShellRule struct{}

var _ detection.Rule = UnexpectedShellRule{}

func (r UnexpectedShellRule) Metadata() detection.RuleMetadata {
	return detection.RuleMetadata{
		ID:          "SOP-001",
		Version:     "1.0",
		Name:        "Unexpected shell execution",
		Description: "A shell executed inside the monitored payment application container.",
		Severity:    event.SeverityHigh,
	}
}

func (r UnexpectedShellRule) Match(e event.Event) bool {
	if e.Category != event.CategoryProcess {
		return false
	}

	if e.Action != "exec" {
		return false
	}

	if e.Outcome != event.OutcomeAllowed {
		return false
	}

	if e.Workload == nil {
		return false
	}

	if e.Workload.Namespace != "payments" {
		return false
	}

	if e.Workload.ContainerName != "payment-api" {
		return false
	}

	executable := path.Base(e.Resource)

	switch executable {
	case "sh", "bash", "dash", "ash", "zsh", "ksh":
		return true
	default:
		return false
	}
}
