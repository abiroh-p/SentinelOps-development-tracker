package correlation

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

const (
	RuleID      = "COR-001"
	RuleVersion = "1.0"

	TimeWindow  = 5 * time.Minute
	MaxEvidence = 10000
)

type record struct {
	FindingID string
	EventID   string
	RuleID    string
	Timestamp time.Time
	Identity  WorkloadIdentity
}

func resolveIdentity(
	e event.Event,
) (WorkloadIdentity, bool) {

	if e.Workload == nil {
		return WorkloadIdentity{}, false
	}

	identity := WorkloadIdentity{
		ClusterID:     e.ClusterID,
		Namespace:     e.Workload.Namespace,
		PodUID:        e.Workload.PodUID,
		ContainerName: e.Workload.ContainerName,
	}

	if identity.ClusterID == "" ||
		identity.Namespace == "" ||
		identity.PodUID == "" ||
		identity.ContainerName == "" {

		return WorkloadIdentity{}, false
	}

	return identity, true
}

func Correlate(
	evidence []Evidence,
) ([]Candidate, error) {

	if len(evidence) > MaxEvidence {
		return nil, fmt.Errorf(
			"correlation batch exceeds maximum size",
		)
	}

	records := make([]record, 0, len(evidence))

	seen := make(map[string]record)

	for _, item := range evidence {

		if err := item.Event.Validate(); err != nil {
			return nil, fmt.Errorf(
				"invalid correlation event: %w", err,
			)
		}

		if item.Finding.ID == "" ||
			item.Finding.EventID != item.Event.ID {

			return nil, fmt.Errorf(
				"invalid finding-event relationship",
			)
		}

		if item.Finding.RuleVersion != "1.0" {
			continue
		}

		switch item.Finding.RuleID {
		case "SOP-001":
			if item.Event.Category != event.CategoryProcess ||
				item.Event.Action != "exec" ||
				item.Event.Outcome != event.OutcomeAllowed {
				continue
			}

		case "SOP-002":
			if item.Event.Category != event.CategoryFile ||
				item.Event.Action != "read" ||
				item.Event.Outcome != event.OutcomeAllowed {
				continue
			}

		default:
			continue
		}

		identity, exists := resolveIdentity(
			item.Event,
		)

		if !exists {
			continue
		}

		r := record{
			FindingID: item.Finding.ID,
			EventID:   item.Event.ID,
			RuleID:    item.Finding.RuleID,
			Timestamp: item.Event.Timestamp.UTC(),
			Identity:  identity,
		}

		if previous, exists := seen[r.FindingID]; exists {
			if previous != r {
				return nil, fmt.Errorf(
					"conflicting duplicate finding",
				)
			}

			continue
		}

		seen[r.FindingID] = r

		records = append(records, r)
	}

	return correlateRecords(records), nil
}

func correlateRecords(
	records []record,
) []Candidate {

	sort.Slice(records, func(i, j int) bool {
		a := records[i]
		b := records[j]

		if a.Timestamp.Equal(b.Timestamp) {

			// Process file findings before shell findings
			// when timestamps are identical.
			if a.RuleID != b.RuleID {
				return a.RuleID > b.RuleID
			}

			return a.FindingID < b.FindingID
		}

		return a.Timestamp.Before(b.Timestamp)
	})

	latestShell := make(
		map[WorkloadIdentity]record,
	)

	candidates := make([]Candidate, 0)

	for _, current := range records {

		if current.RuleID == "SOP-001" {
			latestShell[current.Identity] = current
			continue
		}

		previous, exists := latestShell[current.Identity]

		if !exists {
			continue
		}

		elapsed := current.Timestamp.Sub(
			previous.Timestamp,
		)

		if elapsed <= 0 || elapsed > TimeWindow {
			continue
		}

		if previous.EventID == current.EventID {
			continue
		}

		identity := fmt.Sprintf(
			"%q/%q/%q",
			RuleID,
			RuleVersion,
			current.FindingID,
		)

		hash := sha256.Sum256(
			[]byte(identity),
		)

		candidates = append(
			candidates,
			Candidate{
				ID:          fmt.Sprintf("%x", hash),
				RuleID:      RuleID,
				RuleVersion: RuleVersion,
				Title:       "Suspected workload compromise",
				Workload:    current.Identity,

				WindowStart: previous.Timestamp,
				WindowEnd:   current.Timestamp,

				FindingIDs: []string{
					previous.FindingID,
					current.FindingID,
				},

				EventIDs: []string{
					previous.EventID,
					current.EventID,
				},
			},
		)
	}

	return candidates
}
