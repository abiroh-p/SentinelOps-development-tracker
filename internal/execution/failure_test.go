package execution

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
)

func TestClassifyFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want FailureCode
	}{
		{
			"temporary error",
			errors.New("connection unavailable"),
			FailureTemporary,
		},
		{
			"timeout",
			context.DeadlineExceeded,
			FailureTimeout,
		},
		{
			"stale plan",
			ErrStalePlan,
			FailurePlan,
		},
		{
			"unapproved plan",
			ErrPlanNotApproved,
			FailurePlan,
		},
		{
			"wrong cluster",
			kube.ErrWrongCluster,
			FailureTarget,
		},
		{
			"target changed",
			fmt.Errorf(
				"verification failed: %w",
				kube.ErrTargetChanged,
			),
			FailureTarget,
		},
		{
			"invalid receipt",
			ErrInvalidReceipt,
			FailureContract,
		},
		{
			"nil error",
			nil,
			"",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := ClassifyFailure(test.err)

			if got != test.want {
				t.Fatalf(
					"expected %s, got %s",
					test.want,
					got,
				)
			}
		})
	}
}

func TestSimulationFailureOutcome(t *testing.T) {
	for attempt := 1; attempt <= MaxAttempts; attempt++ {
		status, err := FailureTemporary.Outcome(attempt)

		if err != nil {
			t.Fatal(err)
		}

		want := JobPending

		if attempt == MaxAttempts {
			want = JobFailed
		}

		if status != want {
			t.Fatalf(
				"attempt %d: expected %s, got %s",
				attempt,
				want,
				status,
			)
		}
	}

	for _, code := range []FailureCode{
		FailurePlan,
		FailureTarget,
	} {
		status, err := code.Outcome(1)

		if err != nil || status != JobBlocked {
			t.Fatalf("expected blocked: %s/%v", status, err)
		}
	}

	status, err := FailureContract.Outcome(1)

	if err != nil || status != JobFailed {
		t.Fatalf("expected failed: %s/%v", status, err)
	}

	_, err = FailureCode("unknown").Outcome(1)

	if !errors.Is(err, ErrInvalidFailure) {
		t.Fatal("unknown failure code accepted")
	}
}

func TestSimulationRetryBackoff(t *testing.T) {
	expected := []time.Duration{
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		16 * time.Second,
	}

	for i, delay := range expected {
		got := RetryDelay(i + 1)

		if got != delay {
			t.Fatalf(
				"attempt %d: expected %v, got %v",
				i+1,
				delay,
				got,
			)
		}
	}
}
