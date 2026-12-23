package execution

import (
	"context"
	"strings"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
)

// SimulationBackend must not modify Kubernetes resources.
type SimulationBackend interface {
	Simulate(
		context.Context,
		Command,
	) (Receipt, error)
}

// Simulator deliberately has no Kubernetes write client.
type Simulator struct{}

func (Simulator) Simulate(
	ctx context.Context,
	command Command,
) (Receipt, error) {

	var empty Receipt

	if err := ctx.Err(); err != nil {
		return empty, err
	}

	if strings.TrimSpace(command.SimulationID) == "" ||
		strings.TrimSpace(command.PlanID) == "" ||
		command.PlanVersion < 1 ||
		command.Action != policy.ActionIsolatePod ||
		!completeTarget(command.Target) {

		return empty, ErrInvalidCommand
	}

	return Receipt{
		SimulationID:        command.SimulationID,
		PlanID:              command.PlanID,
		PlanVersion:         command.PlanVersion,
		Action:              command.Action,
		Target:              command.Target,
		Mode:                ModeSimulation,
		Status:              StatusSimulated,
		MutationPerformed:   false,
		ContainmentVerified: false,
		CompletedAt:         time.Now().UTC(),
	}, nil
}

func completeTarget(target kube.VerifiedTarget) bool {
	return target.ClusterID != "" &&
		target.Namespace != "" &&
		target.NamespaceUID != "" &&
		target.PodName != "" &&
		target.PodUID != "" &&
		target.ContainerName != "" &&
		target.ResourceVersion != "" &&
		!target.VerifiedAt.IsZero()
}
