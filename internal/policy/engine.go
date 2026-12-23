package policy

import (
	"fmt"
	"strings"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
)

type Engine struct {
	version string
	minRisk int
	scopes  map[Scope]struct{}
}

func protectedNamespace(namespace string) bool {
	switch namespace {
	case "kube-system",
		"kube-public",
		"kube-node-lease",
		"sentinelops-system":
		return true
	default:
		return false
	}
}

func NewEngine(config Config) (*Engine, error) {
	if strings.TrimSpace(config.Version) == "" {
		return nil, fmt.Errorf("policy version is required")
	}

	if config.MinRisk < 75 || config.MinRisk > 100 {
		return nil, fmt.Errorf(
			"minimum risk must be between 75 and 100",
		)
	}

	if len(config.AllowedScopes) == 0 {
		return nil, fmt.Errorf("allowed scopes are required")
	}

	engine := &Engine{
		version: config.Version,
		minRisk: config.MinRisk,
		scopes:  make(map[Scope]struct{}),
	}

	for _, scope := range config.AllowedScopes {
		if strings.TrimSpace(scope.ClusterID) == "" ||
			strings.TrimSpace(scope.Namespace) == "" {
			return nil, fmt.Errorf("incomplete policy scope")
		}

		if strings.Contains(scope.ClusterID, "*") ||
			strings.Contains(scope.Namespace, "*") {
			return nil, fmt.Errorf("wildcard scopes not permitted")
		}

		if protectedNamespace(scope.Namespace) {
			return nil, fmt.Errorf(
				"protected namespace cannot be permitted",
			)
		}

		if _, exists := engine.scopes[scope]; exists {
			return nil, fmt.Errorf("duplicate policy scope")
		}

		engine.scopes[scope] = struct{}{}
	}

	return engine, nil
}

func (e *Engine) Evaluate(req Request) Decision {

	decision := Decision{
		PolicyVersion:        e.version,
		PlanAllowed:          false,
		ExecutionAllowed:     false,
		LiveApprovalRequired: true,
		Reasons:              make([]string, 0),
	}

	deny := func(reason string) {
		decision.Reasons = append(
			decision.Reasons,
			reason,
		)
	}

	if strings.TrimSpace(req.IncidentID) == "" {
		deny("missing_incident_id")
	}

	if req.IncidentVersion < 1 {
		deny("invalid_incident_version")
	}

	if req.IncidentStatus != incident.StatusInvestigating {
		deny("incident_not_investigating")
	}

	if req.Action != ActionIsolatePod {
		deny("unsupported_response_action")
	}

	if !req.DryRun {
		deny("live_execution_disabled")
	}

	if req.Risk.Score == nil {
		deny("risk_score_unavailable")
	} else {
		if *req.Risk.Score < 0 ||
			*req.Risk.Score > 100 {
			deny("invalid_risk_score")
		} else if *req.Risk.Score < e.minRisk {
			deny("risk_below_threshold")
		}
	}

	if req.Risk.Provisional {
		deny("provisional_risk_assessment")
	}

	if req.Risk.EvidenceCount < 2 {
		deny("insufficient_evidence")
	}

	if req.Risk.AssessedCount != req.Risk.EvidenceCount {
		deny("incomplete_risk_assessment")
	}

	if strings.TrimSpace(req.Risk.ModelVersion) == "" ||
		strings.TrimSpace(req.Risk.InventoryVersion) == "" {
		deny("missing_assessment_provenance")
	}

	target := req.Target

	if strings.TrimSpace(target.ClusterID) == "" ||
		strings.TrimSpace(target.Namespace) == "" ||
		strings.TrimSpace(target.PodUID) == "" ||
		strings.TrimSpace(target.ContainerName) == "" {
		deny("incomplete_workload_identity")
	}

	if protectedNamespace(target.Namespace) {
		deny("protected_namespace")
	}

	scope := Scope{
		ClusterID: target.ClusterID,
		Namespace: target.Namespace,
	}

	if _, allowed := e.scopes[scope]; !allowed {
		deny("workload_scope_not_permitted")
	}

	if len(decision.Reasons) > 0 {
		return decision
	}

	decision.PlanAllowed = true

	decision.Reasons = append(
		decision.Reasons,
		"dry_run_plan_permitted",
	)

	return decision
}
