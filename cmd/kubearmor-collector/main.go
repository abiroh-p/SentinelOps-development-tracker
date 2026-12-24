package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/collector/kubearmor"
)

func main() {
	var config kubearmor.Config

	address := flag.String(
		"address",
		"127.0.0.1:33267",
		"KubeArmor relay address",
	)

	allowInsecure := flag.Bool(
		"allow-insecure-local-lab",
		false,
		"Allow plaintext gRPC over loopback",
	)

	flag.StringVar(
		&config.ClusterID,
		"cluster-id",
		"",
		"Configured cluster identifier",
	)

	flag.StringVar(
		&config.ClusterUID,
		"cluster-uid",
		"",
		"Trusted cluster identity anchor",
	)

	flag.StringVar(
		&config.Namespace,
		"namespace",
		"runtime-test",
		"Namespace scope",
	)

	flag.StringVar(
		&config.Pod,
		"pod",
		"runtime-probe",
		"Pod scope",
	)

	flag.Parse()

	logger := slog.New(
		slog.NewJSONHandler(os.Stderr, nil),
	)

	if err := execute(
		config,
		*address,
		*allowInsecure,
		logger,
	); err != nil {

		logger.Error("Collector terminated")

		os.Exit(1)
	}
}

func execute(
	config kubearmor.Config,
	address string,
	allowInsecure bool,
	logger *slog.Logger,
) error {

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	source, err := kubearmor.NewGRPCSource(
		address,
		allowInsecure,
	)

	if err != nil {
		return err
	}

	defer source.Close()

	collector, err := kubearmor.NewCollector(
		config,
		source,
		os.Stdout,
		logger,
	)

	if err != nil {
		return err
	}

	logger.Info("KubeArmor collector started")

	err = collector.Run(ctx)

	logger.Info(
		"KubeArmor collector stopped",
		"stats",
		collector.Stats(),
	)

	return err
}
