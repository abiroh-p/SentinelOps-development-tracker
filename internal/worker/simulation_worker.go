package worker

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/execution"
)

const (
	simulationLeaseDuration = 30 * time.Second
	simulationRunTimeout    = 10 * time.Second
	simulationCycleTimeout  = 25 * time.Second
	simulationPollInterval  = time.Second
)

type SimulationQueue interface {
	Claim(
		context.Context,
		string,
		time.Duration,
	) (execution.Lease, bool, error)

	RecoverExpired(
		context.Context,
		string,
	) (execution.Job, bool, error)

	Complete(
		context.Context,
		execution.Lease,
		execution.Receipt,
	) (execution.Job, error)

	Fail(
		context.Context,
		execution.Lease,
		execution.FailureCode,
	) (execution.Job, error)
}

type SimulationRunner interface {
	Simulate(
		context.Context,
		execution.Request,
	) (execution.Receipt, error)
}

type SimulationWorker struct {
	queue    SimulationQueue
	runner   SimulationRunner
	workerID string
	logger   *slog.Logger
}

func NewSimulationWorker(
	queue SimulationQueue,
	runner SimulationRunner,
	workerID string,
	logger *slog.Logger,
) (*SimulationWorker, error) {

	if queue == nil ||
		runner == nil ||
		logger == nil ||
		strings.TrimSpace(workerID) == "" ||
		len(workerID) > 128 {

		return nil, execution.ErrInvalidConfiguration
	}

	return &SimulationWorker{
		queue:    queue,
		runner:   runner,
		workerID: workerID,
		logger:   logger,
	}, nil
}

func (w *SimulationWorker) ProcessOne(
	ctx context.Context,
) (bool, error) {

	ctx, cancel := context.WithTimeout(
		ctx,
		simulationCycleTimeout,
	)
	defer cancel()

	recoveredJob, recovered, err :=
		w.queue.RecoverExpired(ctx, w.workerID)

	if err != nil {
		return false, err
	}

	if recovered {
		w.logger.Warn(
			"Expired simulation lease recovered",
			"job_id", recoveredJob.ID,
			"status", recoveredJob.Status,
			"attempts", recoveredJob.Attempts,
		)

		return true, nil
	}

	lease, claimed, err := w.queue.Claim(
		ctx,
		w.workerID,
		simulationLeaseDuration,
	)

	if err != nil {
		return false, err
	}

	if !claimed {
		return false, nil
	}

	runCtx, stopRun := context.WithTimeout(
		ctx,
		simulationRunTimeout,
	)

	receipt, runErr := w.runner.Simulate(
		runCtx,
		execution.Request{
			PlanID:          lease.Job.PlanID,
			ExpectedVersion: lease.Job.PlanVersion,
		},
	)

	stopRun()

	// On shutdown or cycle timeout, leave the job leased.
	// Another worker can recover it after expiration.
	if ctx.Err() != nil {
		return false, ctx.Err()
	}

	if runErr != nil {
		return w.persistFailure(ctx, lease, runErr)
	}

	job, err := w.queue.Complete(
		ctx,
		lease,
		receipt,
	)

	if errors.Is(err, execution.ErrInvalidReceipt) {
		return w.persistFailure(ctx, lease, err)
	}

	if err != nil {
		return false, err
	}

	w.logger.Info(
		"Simulation job completed",
		"job_id", job.ID,
		"plan_id", job.PlanID,
		"attempts", job.Attempts,
		"status", job.Status,
	)

	return true, nil
}

func (w *SimulationWorker) persistFailure(
	ctx context.Context,
	lease execution.Lease,
	runErr error,
) (bool, error) {

	code := execution.ClassifyFailure(runErr)

	job, err := w.queue.Fail(
		ctx,
		lease,
		code,
	)

	if err != nil {
		return false, err
	}

	w.logger.Warn(
		"Simulation execution unsuccessful",
		"job_id", job.ID,
		"status", job.Status,
		"attempts", job.Attempts,
		"reason", code,
	)

	return true, nil
}

func (w *SimulationWorker) Run(
	ctx context.Context,
) {
	w.logger.Info(
		"Simulation worker started",
		"worker_id", w.workerID,
	)

	defer w.logger.Info(
		"Simulation worker stopped",
		"worker_id", w.workerID,
	)

	for ctx.Err() == nil {
		processed, err := w.ProcessOne(ctx)

		if ctx.Err() != nil {
			return
		}

		if err != nil {
			w.logger.Warn(
				"Simulation job processing error",
				"worker_id", w.workerID,
				"lease_lost",
				errors.Is(err, execution.ErrLeaseLost),
			)
		}

		if processed && err == nil {
			continue
		}

		select {
		case <-ctx.Done():
			return

		case <-time.After(simulationPollInterval):
		}
	}
}
