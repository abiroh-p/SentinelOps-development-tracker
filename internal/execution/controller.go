package execution

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

type PlanSource interface {
	Get(
		context.Context,
		string,
	) (response.Record, error)
}

type Previewer interface {
	Preview(
		context.Context,
		response.PreviewRequest,
	) (response.PreviewResult, error)
}

type WorkloadVerifier interface {
	Verify(
		context.Context,
		policy.Target,
	) (kube.VerifiedTarget, error)
}

type Controller struct {
	plans    PlanSource
	planner  Previewer
	verifier WorkloadVerifier
	backend  SimulationBackend
}

func NewController(
	plans PlanSource,
	planner Previewer,
	verifier WorkloadVerifier,
	backend SimulationBackend,
) (*Controller, error) {

	if plans == nil ||
		planner == nil ||
		verifier == nil ||
		backend == nil {

		return nil, ErrInvalidConfiguration
	}

	return &Controller{
		plans:    plans,
		planner:  planner,
		verifier: verifier,
		backend:  backend,
	}, nil
}

func (c *Controller) Simulate(
	ctx context.Context,
	req Request,
) (Receipt, error) {

	var empty Receipt

	if strings.TrimSpace(req.PlanID) == "" ||
		req.ExpectedVersion < 1 {

		return empty, ErrInvalidRequest
	}

	ctx, cancel := context.WithTimeout(
		ctx,
		10*time.Second,
	)
	defer cancel()

	// Gate 1: retrieve the persisted response plan.
	record, err := c.plans.Get(
		ctx,
		req.PlanID,
	)

	if err != nil {
		return empty, fmt.Errorf(
			"retrieve response plan: %w", err,
		)
	}

	if record.Version != req.ExpectedVersion {
		return empty, response.ErrVersionConflict
	}

	// Gate 2: verify the recorded approval.
	if record.Status != response.StatusApproved {
		return empty, ErrPlanNotApproved
	}

	if record.ReviewedBy == nil ||
		strings.TrimSpace(*record.ReviewedBy) == "" ||
		record.ReviewedAt == nil ||
		record.ReviewReason == nil ||
		strings.TrimSpace(*record.ReviewReason) == "" {

		return empty, ErrInvalidPlan
	}

	plan := record.Plan

	// Gate 3: enforce dry-run restrictions.
	if plan.ID != req.PlanID ||
		plan.IncidentID == "" ||
		plan.IncidentVersion < 1 ||
		plan.PolicyVersion == "" ||
		plan.Mode != "dry_run" ||
		plan.ExecutionAllowed ||
		!plan.RequiresApproval ||
		plan.Action != policy.ActionIsolatePod {

		return empty, ErrInvalidPlan
	}

	// Gate 4: revalidate the incident and current policy.
	preview, err := c.planner.Preview(
		ctx,
		response.PreviewRequest{
			IncidentID:      plan.IncidentID,
			ExpectedVersion: plan.IncidentVersion,
			Action:          plan.Action,
		},
	)

	if errors.Is(err, incident.ErrVersionConflict) ||
		errors.Is(err, incident.ErrNotFound) {

		return empty, ErrStalePlan
	}

	if err != nil {
		return empty, fmt.Errorf(
			"revalidate response plan: %w", err,
		)
	}

	if !preview.Decision.PlanAllowed ||
		preview.Decision.ExecutionAllowed ||
		!preview.Decision.LiveApprovalRequired ||
		preview.Plan == nil ||
		preview.Plan.ID != plan.ID ||
		preview.Plan.PolicyVersion != plan.PolicyVersion ||
		preview.Plan.IncidentID != plan.IncidentID ||
		preview.Plan.IncidentVersion != plan.IncidentVersion ||
		preview.Plan.Action != plan.Action ||
		preview.Plan.Target != plan.Target ||
		preview.Plan.Mode != "dry_run" ||
		preview.Plan.ExecutionAllowed ||
		!preview.Plan.RequiresApproval {

		return empty, ErrStalePlan
	}

	// Gate 5: verify the actual Kubernetes workload.
	verified, err := c.verifier.Verify(
		ctx,
		plan.Target,
	)

	if err != nil {
		return empty, fmt.Errorf(
			"verify response target: %w", err,
		)
	}

	if !completeTarget(verified) ||
		verified.ClusterID != plan.Target.ClusterID ||
		verified.Namespace != plan.Target.Namespace ||
		verified.PodUID != plan.Target.PodUID ||
		verified.ContainerName != plan.Target.ContainerName {

		return empty, ErrVerificationMismatch
	}

	command := Command{
		SimulationID: simulationID(
			plan.ID,
			record.Version,
		),
		PlanID:      plan.ID,
		PlanVersion: record.Version,
		Action:      plan.Action,
		Target:      verified,
	}

	// Gate 6: invoke only the simulation backend.
	receipt, err := c.backend.Simulate(
		ctx,
		command,
	)

	if err != nil {
		return empty, fmt.Errorf(
			"simulate response action: %w", err,
		)
	}

	// Validate the resulting receipt.
	if receipt.SimulationID != command.SimulationID ||
		receipt.PlanID != command.PlanID ||
		receipt.PlanVersion != command.PlanVersion ||
		receipt.Action != command.Action ||
		receipt.Target != command.Target ||
		receipt.Status != StatusSimulated ||
		receipt.Mode != ModeSimulation ||
		receipt.MutationPerformed ||
		receipt.ContainmentVerified ||
		receipt.CompletedAt.IsZero() {

		return empty, ErrInvalidReceipt
	}

	return receipt, nil
}

func simulationID(
	planID string,
	planVersion int64,
) string {

	value := fmt.Sprintf(
		"simulation:%s:%d",
		planID,
		planVersion,
	)

	digest := sha256.Sum256([]byte(value))

	return hex.EncodeToString(digest[:])
}
