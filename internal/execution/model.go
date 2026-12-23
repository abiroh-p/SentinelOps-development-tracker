package execution

import (
	"errors"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
)

const (
	ModeSimulation  = "simulation"
	StatusSimulated = "simulated"
)

var (
	ErrInvalidConfiguration = errors.New("invalid execution configuration")
	ErrInvalidRequest       = errors.New("invalid simulation request")
	ErrInvalidPlan          = errors.New("invalid dry-run response plan")
	ErrPlanNotApproved      = errors.New("response plan is not approved")
	ErrStalePlan            = errors.New("response plan is stale")
	ErrVerificationMismatch = errors.New("verified workload does not match plan")
	ErrInvalidCommand       = errors.New("invalid simulation command")
	ErrInvalidReceipt       = errors.New("invalid simulation receipt")
)

type Request struct {
	PlanID          string `json:"plan_id"`
	ExpectedVersion int64  `json:"expected_version"`
}

type Command struct {
	SimulationID string
	PlanID       string
	PlanVersion  int64
	Action       policy.Action
	Target       kube.VerifiedTarget
}

type Receipt struct {
	SimulationID        string              `json:"simulation_id"`
	PlanID              string              `json:"plan_id"`
	PlanVersion         int64               `json:"plan_version"`
	Action              policy.Action       `json:"action"`
	Target              kube.VerifiedTarget `json:"target"`
	Mode                string              `json:"mode"`
	Status              string              `json:"status"`
	MutationPerformed   bool                `json:"mutation_performed"`
	ContainmentVerified bool                `json:"containment_verified"`
	CompletedAt         time.Time           `json:"completed_at"`
}
