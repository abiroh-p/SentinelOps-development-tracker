package execution

import (
	"context"
	"errors"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

type FailureCode string

const (
	FailureTemporary FailureCode = "temporary_failure"
	FailureTimeout   FailureCode = "simulation_timeout"
	FailurePlan      FailureCode = "plan_authorization_denied"
	FailureTarget    FailureCode = "workload_verification_denied"
	FailureContract  FailureCode = "invalid_simulation_contract"
)

var ErrInvalidFailure = errors.New(
	"invalid simulation failure",
)

func ClassifyFailure(err error) FailureCode {
	switch {
	case err == nil:
		return ""

	case errors.Is(err, context.DeadlineExceeded):
		return FailureTimeout

	case errors.Is(err, response.ErrPlanNotFound),
		errors.Is(err, ErrPlanNotApproved),
		errors.Is(err, ErrStalePlan),
		errors.Is(err, ErrInvalidPlan):

		return FailurePlan

	case errors.Is(err, ErrVerificationMismatch),
		errors.Is(err, kube.ErrWrongCluster),
		errors.Is(err, kube.ErrNamespaceDenied),
		errors.Is(err, kube.ErrNamespaceInactive),
		errors.Is(err, kube.ErrTargetNotFound),
		errors.Is(err, kube.ErrTargetChanged),
		errors.Is(err, kube.ErrTargetNotReady),
		errors.Is(err, kube.ErrContainerNotFound),
		errors.Is(err, kube.ErrLookupLimit):

		return FailureTarget

	case errors.Is(err, ErrInvalidConfiguration),
		errors.Is(err, ErrInvalidRequest),
		errors.Is(err, ErrInvalidCommand),
		errors.Is(err, ErrInvalidReceipt),
		errors.Is(err, kube.ErrInvalidBinding),
		errors.Is(err, kube.ErrInvalidTarget):

		return FailureContract

	default:
		return FailureTemporary
	}
}

func (code FailureCode) Outcome(
	attempt int,
) (JobStatus, error) {

	if attempt < 1 || attempt > MaxAttempts {
		return "", ErrInvalidFailure
	}

	switch code {
	case FailureTemporary, FailureTimeout:
		if attempt >= MaxAttempts {
			return JobFailed, nil
		}
		return JobPending, nil

	case FailurePlan, FailureTarget:
		return JobBlocked, nil

	case FailureContract:
		return JobFailed, nil

	default:
		return "", ErrInvalidFailure
	}
}

func RetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}

	if attempt > 4 {
		attempt = 4
	}

	return time.Duration(1<<attempt) * time.Second
}
