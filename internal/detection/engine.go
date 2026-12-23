package detection

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

type Engine struct {
	rules []Rule
}

func NewEngine(rules ...Rule) (*Engine, error) {
	seen := make(map[string]bool)

	for _, rule := range rules {
		if rule == nil {
			return nil, fmt.Errorf("nil detection rule")
		}

		metadata := rule.Metadata()

		if strings.TrimSpace(metadata.ID) == "" {
			return nil, fmt.Errorf("rule ID is required")
		}

		if strings.TrimSpace(metadata.Version) == "" {
			return nil, fmt.Errorf("rule version is required")
		}

		if strings.TrimSpace(metadata.Name) == "" {
			return nil, fmt.Errorf("rule name is required")
		}

		if !metadata.Severity.Valid() {
			return nil, fmt.Errorf("invalid rule severity")
		}

		if seen[metadata.ID] {
			return nil, fmt.Errorf(
				"duplicate rule ID: %s",
				metadata.ID,
			)
		}

		seen[metadata.ID] = true
	}

	return &Engine{
		rules: append([]Rule(nil), rules...),
	}, nil
}

func (e *Engine) Evaluate(
	securityEvent event.Event,
	detectedAt time.Time,
) ([]Finding, error) {

	if err := securityEvent.Validate(); err != nil {
		return nil, fmt.Errorf(
			"invalid security event: %w", err,
		)
	}

	if detectedAt.IsZero() {
		return nil, fmt.Errorf(
			"detection timestamp is required",
		)
	}

	findings := make([]Finding, 0)

	for _, rule := range e.rules {
		if !rule.Match(securityEvent) {
			continue
		}

		metadata := rule.Metadata()

		identity := fmt.Sprintf(
			"%q/%q/%q",
			securityEvent.ID,
			metadata.ID,
			metadata.Version,
		)

		hash := sha256.Sum256([]byte(identity))

		findings = append(findings, Finding{
			ID:          fmt.Sprintf("%x", hash),
			EventID:     securityEvent.ID,
			RuleID:      metadata.ID,
			RuleVersion: metadata.Version,
			Title:       metadata.Name,
			Description: metadata.Description,
			Severity:    metadata.Severity,
			DetectedAt:  detectedAt.UTC(),
		})
	}

	return findings, nil
}
