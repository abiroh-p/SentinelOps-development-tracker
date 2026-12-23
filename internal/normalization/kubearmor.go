package normalization

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

type KubeArmorPayload struct {
	EventID       string `json:"event_id"`
	Timestamp     string `json:"timestamp"`
	Namespace     string `json:"namespace"`
	PodName       string `json:"pod_name"`
	PodUID        string `json:"pod_uid"`
	ContainerName string `json:"container_name"`
	NodeName      string `json:"node_name"`
	Operation     string `json:"operation"`
	Action        string `json:"action"`
	Resource      string `json:"resource"`
	Severity      string `json:"severity"`
	Result        string `json:"result"`
	Message       string `json:"message"`
	ParentProcess string `json:"parent_process"`
}

type KubeArmorNormalizer struct {
	ClusterID string
}

var _ Normalizer = (*KubeArmorNormalizer)(nil)

func (n *KubeArmorNormalizer) Source() string {
	return "kubearmor"
}

func (n *KubeArmorNormalizer) Normalize(
	raw []byte,
	receivedAt time.Time,
) (event.Event, error) {

	if strings.TrimSpace(n.ClusterID) == "" {
		return event.Event{}, fmt.Errorf("cluster ID is required")
	}

	var payload KubeArmorPayload

	if err := json.Unmarshal(raw, &payload); err != nil {
		return event.Event{}, fmt.Errorf(
			"decode kubearmor payload: %w", err,
		)
	}

	if strings.TrimSpace(payload.EventID) == "" {
		return event.Event{}, fmt.Errorf(
			"source event ID is required",
		)
	}

	timestamp, err := time.Parse(
		time.RFC3339Nano,
		payload.Timestamp,
	)

	if err != nil {
		return event.Event{}, fmt.Errorf(
			"parse event timestamp: %w", err,
		)
	}

	category := event.Category(
		strings.ToLower(payload.Operation),
	)

	severity := event.Severity(
		strings.ToLower(payload.Severity),
	)

	var outcome event.Outcome

	switch strings.ToLower(payload.Result) {
	case "passed":
		outcome = event.OutcomeAllowed

	case "blocked":
		outcome = event.OutcomeBlocked

	case "failed":
		outcome = event.OutcomeFailed

	case "unknown":
		outcome = event.OutcomeUnknown

	default:
		return event.Event{}, fmt.Errorf(
			"unsupported kubearmor result",
		)
	}

	identity := fmt.Sprintf(
		"%q/%q/%q",
		n.Source(),
		n.ClusterID,
		payload.EventID,
	)

	hash := sha256.Sum256([]byte(identity))

	normalized := event.Event{
		ID:            fmt.Sprintf("%x", hash),
		SchemaVersion: "1.0",
		Timestamp:     timestamp.UTC(),
		IngestedAt:    receivedAt.UTC(),

		Source:    n.Source(),
		Category:  category,
		Severity:  severity,
		ClusterID: n.ClusterID,

		Workload: &event.Workload{
			Namespace:     payload.Namespace,
			PodName:       payload.PodName,
			PodUID:        payload.PodUID,
			ContainerName: payload.ContainerName,
			NodeName:      payload.NodeName,
		},

		Action:   payload.Action,
		Outcome:  outcome,
		Resource: payload.Resource,
		Message:  payload.Message,

		Attributes: map[string]string{
			"source_event_id": payload.EventID,
			"parent_process":  payload.ParentProcess,
		},
	}

	if err := normalized.Validate(); err != nil {
		return event.Event{}, fmt.Errorf(
			"validate normalized event: %w", err,
		)
	}

	return normalized, nil
}
