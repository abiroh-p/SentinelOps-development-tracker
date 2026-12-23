package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/asset"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/execution"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage/postgres"
)

func run() error {
	planID := flag.String(
		"plan-id",
		"",
		"Approved response plan ID",
	)

	planVersion := flag.Int64(
		"expected-version",
		2,
		"Expected response plan version",
	)

	kubeconfig := flag.String(
		"kubeconfig",
		"",
		"Read-only Kubernetes configuration",
	)

	contextName := flag.String(
		"context",
		"",
		"Kubernetes context",
	)

	clusterUID := flag.String(
		"system-namespace-uid",
		"",
		"Trusted cluster identity anchor",
	)

	flag.Parse()

	databaseURL := os.Getenv("DATABASE_URL")

	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}

	inventoryPath := os.Getenv(
		"SENTINELOPS_ASSET_FILE",
	)

	if inventoryPath == "" {
		inventoryPath = "configs/asset-inventory.yaml"
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		20*time.Second,
	)
	defer cancel()

	pool, err := postgres.NewPool(ctx, databaseURL)

	if err != nil {
		return errors.New("database initialization failed")
	}

	defer pool.Close()

	registry, err := asset.LoadFile(inventoryPath)

	if err != nil {
		return fmt.Errorf(
			"load asset inventory: %w", err,
		)
	}

	policyEngine, err := policy.NewEngine(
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
		return err
	}

	incidentRepository := postgres.NewIncidentRepository(pool)

	responseRepository, err := postgres.NewResponseRepository(
		pool,
		policyEngine,
		risk.ModelVersion,
		registry.Version(),
	)

	if err != nil {
		return err
	}

	planner, err := response.NewPlanner(
		incidentRepository,
		policyEngine,
		risk.ModelVersion,
		registry.Version(),
	)

	if err != nil {
		return err
	}

	verifier, err := kube.NewFromKubeconfig(
		*kubeconfig,
		*contextName,
		kube.Binding{
			ClusterID:          "sentinelops-lab",
			SystemNamespaceUID: *clusterUID,
			AllowedNamespaces:  []string{"payments"},
		},
	)

	if err != nil {
		return err
	}

	controller, err := execution.NewController(
		responseRepository,
		planner,
		verifier,
		execution.Simulator{},
	)

	if err != nil {
		return err
	}

	receipt, err := controller.Simulate(
		ctx,
		execution.Request{
			PlanID:          *planID,
			ExpectedVersion: *planVersion,
		},
	)

	if err != nil {
		return fmt.Errorf(
			"simulation denied: %w", err,
		)
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")

	return encoder.Encode(receipt)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
