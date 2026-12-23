package risk

import (
	"fmt"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

const ModelVersion = "1.0"

func severityPoints(s event.Severity) int {
	switch s {
	case event.SeverityInfo:
		return 5
	case event.SeverityLow:
		return 15
	case event.SeverityMedium:
		return 30
	case event.SeverityHigh:
		return 40
	case event.SeverityCritical:
		return 55
	default:
		return 0
	}
}

func outcomePoints(o event.Outcome) int {
	switch o {
	case event.OutcomeAllowed:
		return 10
	case event.OutcomeBlocked:
		return -10
	case event.OutcomeFailed:
		return -5
	default:
		return 0
	}
}

func riskLevel(score int) string {
	switch {
	case score >= 75:
		return "critical"
	case score >= 50:
		return "high"
	case score >= 25:
		return "medium"
	default:
		return "low"
	}
}

func Assess(
	finding detection.Finding,
	e event.Event,
	asset AssetContext,
) (Assessment, error) {

	if err := e.Validate(); err != nil {
		return Assessment{}, fmt.Errorf(
			"invalid event: %w", err,
		)
	}

	if finding.ID == "" {
		return Assessment{}, fmt.Errorf(
			"finding ID is required",
		)
	}

	if finding.EventID != e.ID {
		return Assessment{}, fmt.Errorf(
			"finding and event ID mismatch",
		)
	}

	if !finding.Severity.Valid() {
		return Assessment{}, fmt.Errorf(
			"invalid finding severity",
		)
	}

	result := Assessment{
		FindingID:      finding.ID,
		EventID:        e.ID,
		ModelVersion:   ModelVersion,
		Factors:        make([]Factor, 0),
		MissingContext: make([]string, 0),
	}

	addFactor := func(
		name string,
		points int,
		reason string,
	) {
		result.RawScore += points

		result.Factors = append(
			result.Factors,
			Factor{
				Name:   name,
				Points: points,
				Reason: reason,
			},
		)
	}

	markUnknown := func(name string) {
		result.MissingContext = append(
			result.MissingContext,
			name,
		)

		addFactor(name, 0, "context unavailable")
	}

	if finding.Severity == event.SeverityUnknown {
		markUnknown("finding_severity")
	} else {
		addFactor(
			"finding_severity",
			severityPoints(finding.Severity),
			string(finding.Severity),
		)
	}

	if e.Outcome == event.OutcomeUnknown {
		markUnknown("execution_outcome")
	} else {
		addFactor(
			"execution_outcome",
			outcomePoints(e.Outcome),
			string(e.Outcome),
		)
	}

	switch asset.Criticality {
	case CriticalityLow:
		addFactor("asset_criticality", 0, "low")

	case CriticalityMedium:
		addFactor("asset_criticality", 5, "medium")

	case CriticalityHigh:
		addFactor("asset_criticality", 10, "high")

	case CriticalityCritical:
		addFactor("asset_criticality", 15, "critical")

	case "", CriticalityUnknown:
		markUnknown("asset_criticality")

	default:
		return Assessment{}, fmt.Errorf(
			"invalid asset criticality",
		)
	}

	states := []struct {
		name   string
		state  State
		points int
	}{
		{"privileged_container", asset.Privileged, 10},
		{"public_exposure", asset.PublicExposure, 5},
		{"sensitive_data", asset.SensitiveData, 5},
	}

	for _, factor := range states {
		switch factor.state {
		case StateYes:
			addFactor(
				factor.name,
				factor.points,
				"confirmed present",
			)

		case StateNo:
			addFactor(
				factor.name,
				0,
				"confirmed absent",
			)

		case "", StateUnknown:
			markUnknown(factor.name)

		default:
			return Assessment{}, fmt.Errorf(
				"invalid state for %s",
				factor.name,
			)
		}
	}

	result.Score = result.RawScore

	if result.Score < 0 {
		result.Score = 0
	}

	if result.Score > 100 {
		result.Score = 100
	}

	result.Level = riskLevel(result.Score)

	result.Provisional =
		len(result.MissingContext) > 0

	return result, nil
}

func LevelForScore(score int) string {
	return riskLevel(score)
}
