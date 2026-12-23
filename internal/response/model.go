package response

import (
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
)

type PreviewRequest struct {
	IncidentID      string        `json:"incident_id"`
	ExpectedVersion int64         `json:"expected_version"`
	Action          policy.Action `json:"action"`
}

type Step struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type Plan struct {
	ID              string        `json:"id"`
	IncidentID      string        `json:"incident_id"`
	IncidentVersion int64         `json:"incident_version"`
	PolicyVersion   string        `json:"policy_version"`
	Action          policy.Action `json:"action"`
	Target          policy.Target `json:"target"`

	Risk incident.RiskSummary `json:"risk"`

	Mode             string `json:"mode"`
	ExecutionAllowed bool   `json:"execution_allowed"`
	RequiresApproval bool   `json:"requires_approval"`
	Strategy         string `json:"strategy"`

	RequiredCapabilities []string `json:"required_capabilities"`
	Preconditions        []Step   `json:"preconditions"`
	ProposedActions      []Step   `json:"proposed_actions"`
	Verification         []Step   `json:"verification"`
	Rollback             []Step   `json:"rollback"`

	CreatedAt time.Time `json:"created_at"`
}

type PreviewResult struct {
	Decision policy.Decision `json:"decision"`
	Plan     *Plan           `json:"plan,omitempty"`
}

type Status string

const (
	StatusPendingApproval Status = "pending_approval"
	StatusApproved        Status = "approved"
	StatusRejected        Status = "rejected"
	StatusStale           Status = "stale"
)

type Record struct {
	Plan Plan `json:"plan"`

	Status  Status `json:"status"`
	Version int64  `json:"version"`

	RequestedBy  string     `json:"requested_by"`
	ReviewedBy   *string    `json:"reviewed_by"`
	ReviewReason *string    `json:"review_reason"`
	ReviewedAt   *time.Time `json:"reviewed_at"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Submission struct {
	Decision policy.Decision `json:"decision"`
	Record   *Record         `json:"record,omitempty"`
}
