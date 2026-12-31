package execution

import (
	"strings"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

func (r Request) Validate() error {
	if strings.TrimSpace(r.PlanID) == "" ||
		r.ExpectedVersion < 1 {

		return ErrInvalidRequest
	}

	return nil
}

func ValidateApprovedPlan(
	req Request,
	record response.Record,
) error {

	if err := req.Validate(); err != nil {
		return err
	}

	if record.Version != req.ExpectedVersion {
		return response.ErrVersionConflict
	}

	if record.Status != response.StatusApproved {
		return ErrPlanNotApproved
	}

	if record.ReviewedBy == nil ||
		strings.TrimSpace(*record.ReviewedBy) == "" ||
		record.ReviewedAt == nil ||
		record.ReviewedAt.IsZero() ||
		record.ReviewReason == nil ||
		strings.TrimSpace(*record.ReviewReason) == "" {

		return ErrInvalidPlan
	}

	plan := record.Plan

	if plan.ID != req.PlanID ||
		plan.IncidentID == "" ||
		plan.IncidentVersion < 1 ||
		plan.PolicyVersion == "" ||
		plan.Mode != "dry_run" ||
		plan.ExecutionAllowed ||
		!plan.RequiresApproval ||
		plan.Action != policy.ActionIsolatePod {

		return ErrInvalidPlan
	}

	return nil
}
