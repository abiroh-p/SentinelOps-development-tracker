package response

import (
	"errors"
	"fmt"
	"strings"
)

type ReviewDecision string

const (
	DecisionApprove ReviewDecision = "approve"
	DecisionReject  ReviewDecision = "reject"
)

var ErrInvalidReview = errors.New("invalid response plan review")

type ReviewRequest struct {
	PlanID          string         `json:"-"`
	ExpectedVersion int64          `json:"expected_version"`
	Decision        ReviewDecision `json:"decision"`
	Reason          string         `json:"reason"`
}

func (r ReviewRequest) Validate() error {
	if strings.TrimSpace(r.PlanID) == "" {
		return fmt.Errorf("%w: plan ID is required", ErrInvalidReview)
	}

	if r.ExpectedVersion < 1 {
		return fmt.Errorf("%w: invalid expected version", ErrInvalidReview)
	}

	switch r.Decision {
	case DecisionApprove, DecisionReject:
	default:
		return fmt.Errorf("%w: unsupported decision", ErrInvalidReview)
	}

	reason := strings.TrimSpace(r.Reason)

	if reason == "" {
		return fmt.Errorf("%w: review reason is required", ErrInvalidReview)
	}

	if len(reason) > 1000 {
		return fmt.Errorf("%w: review reason is too long", ErrInvalidReview)
	}

	return nil
}
