package policy

import (
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
)

type Action string

const (
	ActionIsolatePod Action = "isolate_pod"
)

type Scope struct {
	ClusterID string `json:"cluster_id"`
	Namespace string `json:"namespace"`
}

type Target struct {
	ClusterID     string `json:"cluster_id"`
	Namespace     string `json:"namespace"`
	PodUID        string `json:"pod_uid"`
	ContainerName string `json:"container_name"`
}

type Config struct {
	Version       string
	MinRisk       int
	AllowedScopes []Scope
}

type Request struct {
	IncidentID      string
	IncidentVersion int64
	IncidentStatus  incident.Status

	Risk   incident.RiskSummary
	Target Target
	Action Action
	DryRun bool
}

type Decision struct {
	PolicyVersion        string   `json:"policy_version"`
	PlanAllowed          bool     `json:"plan_allowed"`
	ExecutionAllowed     bool     `json:"execution_allowed"`
	LiveApprovalRequired bool     `json:"live_approval_required"`
	Reasons              []string `json:"reasons"`
}
