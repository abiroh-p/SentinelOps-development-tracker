package detection

import (
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

type Finding struct {
	ID          string         `json:"id"`
	EventID     string         `json:"event_id"`
	RuleID      string         `json:"rule_id"`
	RuleVersion string         `json:"rule_version"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Severity    event.Severity `json:"severity"`
	DetectedAt  time.Time      `json:"detected_at"`
}
