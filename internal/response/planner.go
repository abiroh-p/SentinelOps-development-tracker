package response

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
)

type IncidentSource interface {
	GetSummary(
		ctx context.Context,
		incidentID string,
		modelVersion string,
		inventoryVersion string,
	) (incident.Summary, error)
}

type Planner struct {
	source           IncidentSource
	engine           *policy.Engine
	modelVersion     string
	inventoryVersion string
}

func NewPlanner(
	source IncidentSource,
	engine *policy.Engine,
	modelVersion string,
	inventoryVersion string,
) (*Planner, error) {

	if source == nil || engine == nil {
		return nil, fmt.Errorf("planner dependencies are required")
	}

	if strings.TrimSpace(modelVersion) == "" ||
		strings.TrimSpace(inventoryVersion) == "" {

		return nil, fmt.Errorf("assessment versions are required")
	}

	return &Planner{
		source:           source,
		engine:           engine,
		modelVersion:     modelVersion,
		inventoryVersion: inventoryVersion,
	}, nil
}

func (p *Planner) Preview(
	ctx context.Context,
	req PreviewRequest,
) (PreviewResult, error) {

	if strings.TrimSpace(req.IncidentID) == "" {
		return PreviewResult{}, fmt.Errorf(
			"incident ID is required",
		)
	}

	if req.ExpectedVersion < 1 {
		return PreviewResult{}, fmt.Errorf(
			"invalid expected incident version",
		)
	}

	summary, err := p.source.GetSummary(
		ctx,
		req.IncidentID,
		p.modelVersion,
		p.inventoryVersion,
	)

	if err != nil {
		return PreviewResult{}, err
	}

	if summary.ID != req.IncidentID {
		return PreviewResult{}, fmt.Errorf(
			"incident identity mismatch",
		)
	}

	if summary.Version != req.ExpectedVersion {
		return PreviewResult{}, incident.ErrVersionConflict
	}

	if summary.Risk.ModelVersion != p.modelVersion ||
		summary.Risk.InventoryVersion != p.inventoryVersion {

		return PreviewResult{}, fmt.Errorf(
			"assessment version mismatch",
		)
	}

	target := policy.Target{
		ClusterID:     summary.Target.ClusterID,
		Namespace:     summary.Target.Namespace,
		PodUID:        summary.Target.PodUID,
		ContainerName: summary.Target.ContainerName,
	}

	policyRequest := policy.Request{
		IncidentID:      summary.ID,
		IncidentVersion: summary.Version,
		IncidentStatus:  summary.Status,
		Risk:            summary.Risk,
		Target:          target,
		Action:          req.Action,
		DryRun:          true,
	}

	decision := p.engine.Evaluate(policyRequest)

	result := PreviewResult{
		Decision: decision,
	}

	if !decision.PlanAllowed {
		return result, nil
	}

	plan, err := buildIsolationPlan(
		policyRequest,
		decision,
	)

	if err != nil {
		return PreviewResult{}, err
	}

	result.Plan = &plan

	return result, nil
}

func buildIsolationPlan(
	req policy.Request,
	decision policy.Decision,
) (Plan, error) {

	identity := struct {
		IncidentID      string
		IncidentVersion int64
		PolicyVersion   string
		Action          policy.Action
		Target          policy.Target
		Risk            incident.RiskSummary
	}{
		IncidentID:      req.IncidentID,
		IncidentVersion: req.IncidentVersion,
		PolicyVersion:   decision.PolicyVersion,
		Action:          req.Action,
		Target:          req.Target,
		Risk:            req.Risk,
	}

	encoded, err := json.Marshal(identity)

	if err != nil {
		return Plan{}, err
	}

	hash := sha256.Sum256(encoded)

	riskSnapshot := req.Risk

	if req.Risk.Score != nil {
		score := *req.Risk.Score
		riskSnapshot.Score = &score
	}

	plan := Plan{
		ID:              fmt.Sprintf("%x", hash),
		IncidentID:      req.IncidentID,
		IncidentVersion: req.IncidentVersion,
		PolicyVersion:   decision.PolicyVersion,
		Action:          req.Action,
		Target:          req.Target,
		Risk:            riskSnapshot,

		Mode:             "dry_run",
		ExecutionAllowed: false,
		RequiresApproval: true,
		Strategy:         "network_isolation_pending_backend",

		RequiredCapabilities: []string{
			"discover target Pod",
			"inspect effective network policies",
			"apply scoped isolation policy",
			"verify network enforcement",
			"remove SentinelOps-owned isolation policy",
		},

		Preconditions: []Step{
			{
				Name:        "verify_target_identity",
				Description: "Resolve the live Pod and confirm its UID.",
			},
			{
				Name:        "revalidate_incident",
				Description: "Confirm incident version, risk and policy eligibility.",
			},
			{
				Name:        "inspect_network_environment",
				Description: "Determine supported isolation mechanisms and existing policies.",
			},
			{
				Name:        "obtain_approval",
				Description: "Require explicit authorization before live execution.",
			},
		},

		ProposedActions: []Step{
			{
				Name:        "prepare_scoped_isolation",
				Description: "Prepare an isolation policy targeting only the verified Pod.",
			},
			{
				Name:        "apply_authorized_isolation",
				Description: "Apply an approved policy using a verified enforcement backend.",
			},
		},

		Verification: []Step{
			{
				Name:        "verify_target",
				Description: "Confirm the policy applies only to the intended workload.",
			},
			{
				Name:        "verify_network_enforcement",
				Description: "Test the expected ingress and egress restrictions.",
			},
			{
				Name:        "verify_unaffected_workloads",
				Description: "Confirm unrelated workloads retain their expected connectivity.",
			},
		},

		Rollback: []Step{
			{
				Name:        "remove_owned_policy",
				Description: "Remove only the isolation policy created by this response.",
			},
			{
				Name:        "verify_recovery",
				Description: "Confirm expected connectivity and workload health.",
			},
			{
				Name:        "record_recovery",
				Description: "Record the verified recovery result in the audit trail.",
			},
		},

		CreatedAt: time.Now().UTC(),
	}

	return plan, nil
}
