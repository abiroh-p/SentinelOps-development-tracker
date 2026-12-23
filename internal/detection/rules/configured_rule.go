package rules

import (
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

type ConfiguredRule struct {
	config RuleConfig
}

var _ detection.Rule = ConfiguredRule{}

func (r ConfiguredRule) Metadata() detection.RuleMetadata {
	return detection.RuleMetadata{
		ID:          r.config.ID,
		Version:     r.config.Version,
		Name:        r.config.Name,
		Description: r.config.Description,
		Severity:    r.config.Severity,
	}
}

func (r ConfiguredRule) Match(e event.Event) bool {
	if len(r.config.Conditions) == 0 {
		return false
	}

	for _, condition := range r.config.Conditions {
		if !evaluateCondition(e, condition) {
			return false
		}
	}

	return true
}
