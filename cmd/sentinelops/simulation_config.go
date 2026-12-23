package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type simulationConfig struct {
	Enabled    bool
	Kubeconfig string
	Context    string
	ClusterUID string
	WorkerID   string
}

func loadSimulationConfig() (simulationConfig, error) {
	switch os.Getenv("SENTINELOPS_SIMULATION_ENABLED") {

	case "", "false":
		return simulationConfig{}, nil

	case "true":
		// Explicitly enabled.

	default:
		return simulationConfig{}, fmt.Errorf(
			"SENTINELOPS_SIMULATION_ENABLED must be true or false",
		)
	}

	cfg := simulationConfig{
		Enabled: true,
		Kubeconfig: os.Getenv(
			"SENTINELOPS_READER_KUBECONFIG",
		),
		Context: os.Getenv(
			"SENTINELOPS_READER_CONTEXT",
		),
		ClusterUID: os.Getenv(
			"SENTINELOPS_SYSTEM_NAMESPACE_UID",
		),
		WorkerID: os.Getenv(
			"SENTINELOPS_SIMULATION_WORKER_ID",
		),
	}

	if !filepath.IsAbs(cfg.Kubeconfig) {
		return simulationConfig{}, fmt.Errorf(
			"an explicit absolute reader kubeconfig path is required",
		)
	}

	if strings.TrimSpace(cfg.Context) == "" ||
		strings.TrimSpace(cfg.ClusterUID) == "" {

		return simulationConfig{}, fmt.Errorf(
			"Kubernetes reader context and cluster identity are required",
		)
	}

	if cfg.WorkerID == "" {
		hostname, err := os.Hostname()

		if err != nil {
			return simulationConfig{}, fmt.Errorf(
				"determine simulation worker identity",
			)
		}

		cfg.WorkerID = fmt.Sprintf(
			"simulation-%s-%d",
			hostname,
			os.Getpid(),
		)
	}

	if strings.TrimSpace(cfg.WorkerID) == "" ||
		len(cfg.WorkerID) > 128 {

		return simulationConfig{}, fmt.Errorf(
			"invalid simulation worker identity",
		)
	}

	return cfg, nil
}
