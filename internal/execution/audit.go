package execution

import "time"

type AuditEntry struct {
	ID         int64     `json:"id"`
	JobID      string    `json:"job_id"`
	Action     string    `json:"action"`
	ActorID    string    `json:"actor_id"`
	Reason     string    `json:"reason"`
	JobVersion int64     `json:"job_version"`
	Attempt    int       `json:"attempt"`
	OccurredAt time.Time `json:"occurred_at"`
}
