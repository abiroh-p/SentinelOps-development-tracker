package event

import (
	"errors"
	"strings"
)

func (e Event) Validate() error {
	var errs []error

	if strings.TrimSpace(e.ID) == "" {
		errs = append(errs, errors.New("id is required"))
	}

	if e.SchemaVersion != "1.0" {
		errs = append(errs, errors.New("unsupported schema version"))
	}

	if e.Timestamp.IsZero() {
		errs = append(errs, errors.New("timestamp is required"))
	}

	if e.IngestedAt.IsZero() {
		errs = append(errs, errors.New("ingested_at is required"))
	}

	if strings.TrimSpace(e.Source) == "" {
		errs = append(errs, errors.New("source is required"))
	}

	if !e.Category.Valid() {
		errs = append(errs, errors.New("invalid category"))
	}

	if !e.Severity.Valid() {
		errs = append(errs, errors.New("invalid severity"))
	}

	if strings.TrimSpace(e.Action) == "" {
		errs = append(errs, errors.New("action is required"))
	}

	if !e.Outcome.Valid() {
		errs = append(errs, errors.New("invalid outcome"))
	}

	if e.Workload != nil {
		if strings.TrimSpace(e.Workload.Namespace) == "" {
			errs = append(errs, errors.New("workload namespace is required"))
		}

		if strings.TrimSpace(e.Workload.PodName) == "" {
			errs = append(errs, errors.New("workload pod name is required"))
		}
	}

	return errors.Join(errs...)
}

func (s Severity) Valid() bool {
	switch s {
	case SeverityUnknown,
		SeverityInfo,
		SeverityLow,
		SeverityMedium,
		SeverityHigh,
		SeverityCritical:
		return true
	default:
		return false
	}
}

func (c Category) Valid() bool {
	switch c {
	case CategoryProcess,
		CategoryFile,
		CategoryNetwork,
		CategoryVulnerability,
		CategoryPolicy,
		CategoryIdentity:
		return true
	default:
		return false
	}
}

func (o Outcome) Valid() bool {
	switch o {
	case OutcomeAllowed,
		OutcomeBlocked,
		OutcomeFailed,
		OutcomeUnknown:
		return true
	default:
		return false
	}
}
