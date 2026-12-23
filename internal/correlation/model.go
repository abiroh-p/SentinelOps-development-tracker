package correlation

import (
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

type WorkloadIdentity struct {
	ClusterID     string `json:"cluster_id"`
	Namespace     string `json:"namespace"`
	PodUID        string `json:"pod_uid"`
	ContainerName string `json:"container_name"`
}

type Evidence struct {
	Finding detection.Finding
	Event   event.Event
}

type Candidate struct {
	ID          string           `json:"id"`
	RuleID      string           `json:"rule_id"`
	RuleVersion string           `json:"rule_version"`
	Title       string           `json:"title"`
	Workload    WorkloadIdentity `json:"workload"`

	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`

	FindingIDs []string `json:"finding_ids"`
	EventIDs   []string `json:"event_ids"`
}
