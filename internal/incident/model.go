package incident

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

type Status string

const (
	StatusOpen          Status = "open"
	StatusInvestigating Status = "investigating"
	StatusContained     Status = "contained"
	StatusResolved      Status = "resolved"
	StatusFalsePositive Status = "false_positive"
)

var (
	ErrNotFound          = errors.New("incident not found")
	ErrInvalidTransition = errors.New("invalid incident transition")
	ErrVersionConflict   = errors.New("incident version conflict")
)

func (s Status) Valid() bool {
	switch s {
	case StatusOpen,
		StatusInvestigating,
		StatusContained,
		StatusResolved,
		StatusFalsePositive:
		return true
	default:
		return false
	}
}

type State struct {
	ID        string    `json:"id"`
	Status    Status    `json:"status"`
	Version   int64     `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
}

type TransitionRequest struct {
	IncidentID      string
	ExpectedVersion int64
	To              Status
	ActorID         string
	Reason          string
}

func (r TransitionRequest) Validate() error {
	if strings.TrimSpace(r.IncidentID) == "" {
		return fmt.Errorf("incident ID is required")
	}

	if r.ExpectedVersion < 1 {
		return fmt.Errorf("invalid expected version")
	}

	if !r.To.Valid() {
		return fmt.Errorf("invalid target status")
	}

	if strings.TrimSpace(r.ActorID) == "" {
		return fmt.Errorf("actor ID is required")
	}

	if strings.TrimSpace(r.Reason) == "" {
		return fmt.Errorf("transition reason is required")
	}

	if len(r.Reason) > 2048 {
		return fmt.Errorf("transition reason is too long")
	}

	return nil
}

type RiskSummary struct {
	Score            *int   `json:"score"`
	Level            string `json:"level"`
	EvidenceCount    int    `json:"evidence_count"`
	AssessedCount    int    `json:"assessed_count"`
	Provisional      bool   `json:"provisional"`
	ModelVersion     string `json:"model_version"`
	InventoryVersion string `json:"inventory_version"`
}

type Summary struct {
	State

	Title  string         `json:"title"`
	Target WorkloadTarget `json:"target"`
	Risk   RiskSummary    `json:"risk"`
}

type NoteRequest struct {
	IncidentID string
	ActorID    string
	Note       string
}

func (r NoteRequest) Validate() error {
	if strings.TrimSpace(r.IncidentID) == "" {
		return fmt.Errorf("incident ID is required")
	}

	if strings.TrimSpace(r.ActorID) == "" {
		return fmt.Errorf("actor ID is required")
	}

	if strings.TrimSpace(r.Note) == "" {
		return fmt.Errorf("note is required")
	}

	if len(r.Note) > 2048 {
		return fmt.Errorf("note is too long")
	}

	return nil
}

type ListItem struct {
	State
	Title string `json:"title"`
}

type AuditEntry struct {
	ID              int64     `json:"id"`
	IncidentID      string    `json:"incident_id"`
	Action          string    `json:"action"`
	ActorID         string    `json:"actor_id"`
	PreviousStatus  *string   `json:"previous_status"`
	NewStatus       string    `json:"new_status"`
	IncidentVersion int64     `json:"incident_version"`
	Reason          string    `json:"reason"`
	OccurredAt      time.Time `json:"occurred_at"`
}

type WorkloadTarget struct {
	ClusterID     string `json:"cluster_id"`
	Namespace     string `json:"namespace"`
	PodUID        string `json:"pod_uid"`
	ContainerName string `json:"container_name"`
}
