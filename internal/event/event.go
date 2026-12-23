package event

import "time"

type Severity string

const (
	SeverityUnknown  Severity = "unknown"
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

type Category string

const (
	CategoryProcess       Category = "process"
	CategoryFile          Category = "file"
	CategoryNetwork       Category = "network"
	CategoryVulnerability Category = "vulnerability"
	CategoryPolicy        Category = "policy"
	CategoryIdentity      Category = "identity"
)

type Outcome string

const (
	OutcomeAllowed Outcome = "allowed"
	OutcomeBlocked Outcome = "blocked"
	OutcomeFailed  Outcome = "failed"
	OutcomeUnknown Outcome = "unknown"
)

type Workload struct {
	Namespace     string `json:"namespace"`
	PodName       string `json:"pod_name"`
	PodUID        string `json:"pod_uid,omitempty"`
	ContainerName string `json:"container_name,omitempty"`
	NodeName      string `json:"node_name,omitempty"`
}

type Event struct {
	ID            string    `json:"id"`
	SchemaVersion string    `json:"schema_version"`
	Timestamp     time.Time `json:"timestamp"`
	IngestedAt    time.Time `json:"ingested_at"`

	Source   string   `json:"source"`
	Category Category `json:"category"`
	Severity Severity `json:"severity"`

	ClusterID string    `json:"cluster_id,omitempty"`
	Workload  *Workload `json:"workload,omitempty"`

	Action   string  `json:"action"`
	Outcome  Outcome `json:"outcome"`
	Resource string  `json:"resource,omitempty"`
	Message  string  `json:"message,omitempty"`

	Attributes map[string]string `json:"attributes,omitempty"`
}
