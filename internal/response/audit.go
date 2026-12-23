package response

import "time"

type AuditEntry struct {
	ID          int64     `json:"id"`
	PlanID      string    `json:"plan_id"`
	Action      string    `json:"action"`
	ActorID     string    `json:"actor_id"`
	Reason      string    `json:"reason"`
	PlanVersion int64     `json:"plan_version"`
	OccurredAt  time.Time `json:"occurred_at"`
}
