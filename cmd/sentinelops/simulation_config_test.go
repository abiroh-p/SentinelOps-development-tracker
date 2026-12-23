package main

import "testing"

func TestSimulationConfiguration(t *testing.T) {
	t.Setenv("SENTINELOPS_SIMULATION_ENABLED", "")
	t.Setenv("SENTINELOPS_READER_KUBECONFIG", "")
	t.Setenv("SENTINELOPS_READER_CONTEXT", "")
	t.Setenv("SENTINELOPS_SYSTEM_NAMESPACE_UID", "")
	t.Setenv("SENTINELOPS_SIMULATION_WORKER_ID", "")

	t.Run("disabled by default", func(t *testing.T) {
		cfg, err := loadSimulationConfig()

		if err != nil || cfg.Enabled {
			t.Fatal("simulation must be disabled by default")
		}
	})

	t.Run("invalid enabled value", func(t *testing.T) {
		t.Setenv("SENTINELOPS_SIMULATION_ENABLED", "yes")

		if _, err := loadSimulationConfig(); err == nil {
			t.Fatal("invalid boolean accepted")
		}
	})

	t.Run("enabled without explicit identity", func(t *testing.T) {
		t.Setenv("SENTINELOPS_SIMULATION_ENABLED", "true")

		if _, err := loadSimulationConfig(); err == nil {
			t.Fatal("missing identity accepted")
		}
	})

	t.Run("valid configuration", func(t *testing.T) {
		t.Setenv("SENTINELOPS_SIMULATION_ENABLED", "true")
		t.Setenv("SENTINELOPS_READER_KUBECONFIG", "/tmp/reader.kubeconfig")
		t.Setenv("SENTINELOPS_READER_CONTEXT", "sentinelops-reader")
		t.Setenv("SENTINELOPS_SYSTEM_NAMESPACE_UID", "test-cluster-uid")
		t.Setenv("SENTINELOPS_SIMULATION_WORKER_ID", "test-worker")

		cfg, err := loadSimulationConfig()

		if err != nil {
			t.Fatal(err)
		}

		if !cfg.Enabled ||
			cfg.WorkerID != "test-worker" ||
			cfg.Context != "sentinelops-reader" {

			t.Fatal("unexpected simulation configuration")
		}
	})
}
