package execution

import (
	"errors"
	"time"
)

type JobStatus string

const (
	JobPending   JobStatus = "pending"
	JobRunning   JobStatus = "running"
	JobSimulated JobStatus = "simulated"
	JobBlocked   JobStatus = "blocked"
	JobFailed    JobStatus = "failed"
)

const MaxAttempts = 5

var (
	ErrJobNotFound  = errors.New("simulation job not found")
	ErrInvalidActor = errors.New("invalid simulation requester")
)

type Job struct {
	ID            string     `json:"id"`
	PlanID        string     `json:"plan_id"`
	PlanVersion   int64      `json:"plan_version"`
	Mode          string     `json:"mode"`
	Status        JobStatus  `json:"status"`
	Version       int64      `json:"version"`
	Attempts      int        `json:"attempts"`
	RequestedBy   string     `json:"requested_by"`
	NextAttemptAt time.Time  `json:"next_attempt_at"`
	LeaseOwner    *string    `json:"lease_owner,omitempty"`
	LeasedUntil   *time.Time `json:"leased_until,omitempty"`
	Receipt       *Receipt   `json:"receipt,omitempty"`
	FailureReason *string    `json:"failure_reason,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

// SimulationID exposes the existing deterministic ID generator.
func SimulationID(planID string, version int64) string {
	return simulationID(planID, version)
}
