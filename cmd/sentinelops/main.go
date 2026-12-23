package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/api"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/asset"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection/rules"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage/postgres"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/worker"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	logger := slog.New(
		slog.NewJSONHandler(os.Stdout, nil),
	)

	if err := run(logger); err != nil {
		logger.Error(
			"SentinelOps failed",
			"error", err,
		)

		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)

	defer stop()

	databaseURL := os.Getenv("DATABASE_URL")

	if databaseURL == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}

	startupCtx, cancel := context.WithTimeout(
		ctx,
		5*time.Second,
	)

	pool, err := postgres.NewPool(
		startupCtx,
		databaseURL,
	)

	cancel()

	if err != nil {
		return fmt.Errorf("database initialization failed")
	}

	defer pool.Close()

	logger.Info("Database connection established")

	ruleFile := os.Getenv("SENTINELOPS_RULE_FILE")

	if ruleFile == "" {
		ruleFile = "configs/detection-rules.yaml"
	}

	detectionEngine, err := rules.LoadFile(ruleFile)

	if err != nil {
		return fmt.Errorf(
			"initialize detection engine: %w", err,
		)
	}

	logger.Info("Detection rules loaded")
	inventoryFile := os.Getenv(
		"SENTINELOPS_ASSET_FILE",
	)

	if inventoryFile == "" {
		inventoryFile = "configs/asset-inventory.yaml"
	}

	assetRegistry, err := asset.LoadFile(
		inventoryFile,
	)

	if err != nil {
		return fmt.Errorf(
			"initialize asset inventory: %w", err,
		)
	}

	logger.Info(
		"Asset inventory loaded",
		"inventory_version", assetRegistry.Version(),
	)

	detectionWorker := worker.NewDetectionWorker(
		pool,
		detectionEngine,
		assetRegistry,
		logger,
	)

	workerCtx, stopWorker := context.WithCancel(ctx)

	workerDone := make(chan struct{})

	go func() {
		defer close(workerDone)

		detectionWorker.Run(workerCtx)
	}()

	defer func() {
		stopWorker()
		<-workerDone
	}()

	repository := postgres.NewEventRepository(pool)

	normalizer := &normalization.KubeArmorNormalizer{
		ClusterID: "sentinelops-lab",
	}

	application := api.NewServer(
		logger,
		normalizer,
		repository,
		pool.Ping,
	)
	incidentRepository := postgres.NewIncidentRepository(pool)

	incidentHandler, err := api.NewIncidentHandler(
		incidentRepository,
		os.Getenv("SENTINELOPS_ADMIN_TOKEN"),
		risk.ModelVersion,
		assetRegistry.Version(),
	)

	if err != nil {
		return fmt.Errorf(
			"initialize incident API: %w", err,
		)
	}

	incidentRoutes := incidentHandler.Routes()

	responsePolicy, err := policy.NewEngine(
		policy.Config{
			Version: "1.0",
			MinRisk: 75,
			AllowedScopes: []policy.Scope{
				{
					ClusterID: "sentinelops-lab",
					Namespace: "payments",
				},
			},
		},
	)

	if err != nil {
		return fmt.Errorf(
			"initialize response policy: %w", err,
		)
	}

	responseRepository, err := postgres.NewResponseRepository(
		pool,
		responsePolicy,
		risk.ModelVersion,
		assetRegistry.Version(),
	)

	if err != nil {
		return fmt.Errorf(
			"initialize response repository: %w", err,
		)
	}

	responseHandler, err := api.NewResponseHandler(
		responseRepository,
		os.Getenv("SENTINELOPS_ADMIN_TOKEN"),
	)

	if err != nil {
		return fmt.Errorf(
			"initialize response API: %w", err,
		)
	}

	responseRoutes := responseHandler.Routes()

	mux := http.NewServeMux()

	mux.Handle(
		"/api/v1/incidents/{id}/response-plans",
		responseRoutes,
	)

	mux.Handle(
		"/api/v1/response-plans/",
		responseRoutes,
	)

	mux.Handle(
		"/api/v1/incidents",
		incidentRoutes,
	)

	mux.Handle(
		"/api/v1/incidents/",
		incidentRoutes,
	)

	mux.Handle(
		"/",
		application.Routes(),
	)

	server := &http.Server{
		Addr:              "127.0.0.1:8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	serverErrors := make(chan error, 1)

	go func() {
		logger.Info(
			"SentinelOps API starting",
			"address", server.Addr,
		)

		serverErrors <- server.ListenAndServe()
	}()

	select {
	case err := <-serverErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}

		return nil

	case <-ctx.Done():
		logger.Info("Shutdown signal received")
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)

	defer shutdownCancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		_ = server.Close()

		return fmt.Errorf(
			"graceful shutdown failed: %w",
			err,
		)
	}

	logger.Info("SentinelOps stopped gracefully")

	return nil
}
