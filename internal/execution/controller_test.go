package execution

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

type simulationStub struct {
	record       response.Record
	preview      response.PreviewResult
	target       kube.VerifiedTarget
	previewErr   error
	verifyErr    error
	badReceipt   bool
	backendCalls int
}

func (s *simulationStub) Get(
	ctx context.Context,
	id string,
) (response.Record, error) {

	return s.record, nil
}

func (s *simulationStub) Preview(
	ctx context.Context,
	req response.PreviewRequest,
) (response.PreviewResult, error) {

	return s.preview, s.previewErr
}

func (s *simulationStub) Verify(
	ctx context.Context,
	target policy.Target,
) (kube.VerifiedTarget, error) {

	return s.target, s.verifyErr
}

func (s *simulationStub) Simulate(
	ctx context.Context,
	command Command,
) (Receipt, error) {

	s.backendCalls++

	receipt, err := (Simulator{}).Simulate(
		ctx,
		command,
	)

	if s.badReceipt {
		receipt.MutationPerformed = true
	}

	return receipt, err
}

func newSimulationStub() *simulationStub {
	now := time.Now().UTC()
	reviewer := "test-reviewer"
	reason := "Approved controlled simulation"

	target := policy.Target{
		ClusterID:     "sentinelops-lab",
		Namespace:     "payments",
		PodUID:        "pod-uid-001",
		ContainerName: "payment-api",
	}

	plan := response.Plan{
		ID:               "plan-001",
		IncidentID:       "incident-001",
		IncidentVersion:  2,
		PolicyVersion:    "1.0",
		Action:           policy.ActionIsolatePod,
		Target:           target,
		Mode:             "dry_run",
		ExecutionAllowed: false,
		RequiresApproval: true,
	}

	currentPlan := plan

	return &simulationStub{
		record: response.Record{
			Plan:         plan,
			Status:       response.StatusApproved,
			Version:      2,
			ReviewedBy:   &reviewer,
			ReviewReason: &reason,
			ReviewedAt:   &now,
		},
		preview: response.PreviewResult{
			Decision: policy.Decision{
				PlanAllowed:          true,
				ExecutionAllowed:     false,
				LiveApprovalRequired: true,
			},
			Plan: &currentPlan,
		},
		target: kube.VerifiedTarget{
			ClusterID:       target.ClusterID,
			Namespace:       target.Namespace,
			NamespaceUID:    "namespace-uid-001",
			PodName:         "payment-api-demo",
			PodUID:          target.PodUID,
			ContainerName:   target.ContainerName,
			ResourceVersion: "100",
			VerifiedAt:      now,
		},
	}
}

func TestSimulationController(t *testing.T) {
	verificationErr := errors.New(
		"Kubernetes API unavailable",
	)

	tests := []struct {
		name         string
		modify       func(*simulationStub)
		wantErr      error
		backendCalls int
	}{
		{
			name:         "valid approved simulation",
			backendCalls: 1,
		},
		{
			name: "pending approval",
			modify: func(s *simulationStub) {
				s.record.Status = response.StatusPendingApproval
			},
			wantErr: ErrPlanNotApproved,
		},
		{
			name: "rejected plan",
			modify: func(s *simulationStub) {
				s.record.Status = response.StatusRejected
			},
			wantErr: ErrPlanNotApproved,
		},
		{
			name: "outdated plan version",
			modify: func(s *simulationStub) {
				s.record.Version = 3
			},
			wantErr: response.ErrVersionConflict,
		},
		{
			name: "missing reviewer",
			modify: func(s *simulationStub) {
				s.record.ReviewedBy = nil
			},
			wantErr: ErrInvalidPlan,
		},
		{
			name: "live execution flag enabled",
			modify: func(s *simulationStub) {
				s.record.Plan.ExecutionAllowed = true
			},
			wantErr: ErrInvalidPlan,
		},
		{
			name: "incident changed",
			modify: func(s *simulationStub) {
				s.previewErr = incident.ErrVersionConflict
			},
			wantErr: ErrStalePlan,
		},
		{
			name: "policy denies current plan",
			modify: func(s *simulationStub) {
				s.preview.Decision.PlanAllowed = false
			},
			wantErr: ErrStalePlan,
		},
		{
			name: "policy version changed",
			modify: func(s *simulationStub) {
				s.preview.Plan.PolicyVersion = "2.0"
			},
			wantErr: ErrStalePlan,
		},
		{
			name: "plan identity changed",
			modify: func(s *simulationStub) {
				s.preview.Plan.ID = "new-plan"
			},
			wantErr: ErrStalePlan,
		},
		{
			name: "verified pod identity mismatch",
			modify: func(s *simulationStub) {
				s.target.PodUID = "replacement-pod"
			},
			wantErr: ErrVerificationMismatch,
		},
		{
			name: "verified container mismatch",
			modify: func(s *simulationStub) {
				s.target.ContainerName = "different-container"
			},
			wantErr: ErrVerificationMismatch,
		},
		{
			name: "workload verification unavailable",
			modify: func(s *simulationStub) {
				s.verifyErr = verificationErr
			},
			wantErr: verificationErr,
		},
		{
			name: "backend reports a mutation",
			modify: func(s *simulationStub) {
				s.badReceipt = true
			},
			wantErr:      ErrInvalidReceipt,
			backendCalls: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stub := newSimulationStub()

			if tt.modify != nil {
				tt.modify(stub)
			}

			controller, err := NewController(
				stub,
				stub,
				stub,
				stub,
			)

			if err != nil {
				t.Fatal(err)
			}

			receipt, err := controller.Simulate(
				context.Background(),
				Request{
					PlanID:          "plan-001",
					ExpectedVersion: 2,
				},
			)

			if stub.backendCalls != tt.backendCalls {
				t.Fatalf(
					"expected %d backend calls, got %d",
					tt.backendCalls,
					stub.backendCalls,
				)
			}

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf(
						"expected %v, got %v",
						tt.wantErr,
						err,
					)
				}

				if receipt.SimulationID != "" {
					t.Fatal("failed simulation returned a receipt")
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if receipt.Status != StatusSimulated ||
				receipt.Mode != ModeSimulation ||
				receipt.MutationPerformed ||
				receipt.ContainmentVerified {

				t.Fatalf(
					"unexpected simulation receipt: %+v",
					receipt,
				)
			}
		})
	}
}

func TestStableSimulationID(t *testing.T) {
	stub := newSimulationStub()

	controller, err := NewController(
		stub,
		stub,
		stub,
		Simulator{},
	)

	if err != nil {
		t.Fatal(err)
	}

	req := Request{
		PlanID:          "plan-001",
		ExpectedVersion: 2,
	}

	first, err := controller.Simulate(
		context.Background(),
		req,
	)

	if err != nil {
		t.Fatal(err)
	}

	second, err := controller.Simulate(
		context.Background(),
		req,
	)

	if err != nil {
		t.Fatal(err)
	}

	if first.SimulationID != second.SimulationID {
		t.Fatal("simulation identity is not deterministic")
	}
}

func TestSimulatorRejectsInvalidCommand(t *testing.T) {
	_, err := (Simulator{}).Simulate(
		context.Background(),
		Command{},
	)

	if !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("unexpected error: %v", err)
	}
}
