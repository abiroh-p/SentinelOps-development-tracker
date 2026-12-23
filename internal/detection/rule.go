package detection

import (
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

type RuleMetadata struct {
	ID          string
	Version     string
	Name        string
	Description string
	Severity    event.Severity
}

type Rule interface {
	Metadata() RuleMetadata
	Match(e event.Event) bool
}
