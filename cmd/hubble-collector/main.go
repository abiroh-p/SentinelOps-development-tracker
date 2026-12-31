package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/collector/hubble"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

func run() error {

	var cfg hubble.StreamConfig

	flag.StringVar(
		&cfg.Address,
		"address",
		"127.0.0.1:34245",
		"Relay address",
	)

	flag.StringVar(&cfg.ServerName, "server-name", "", "TLS server identity")
	flag.StringVar(&cfg.CAFile, "ca", "", "trusted CA")
	flag.StringVar(&cfg.CertFile, "cert", "", "client certificate")
	flag.StringVar(&cfg.KeyFile, "key", "", "client private key")
	flag.StringVar(&cfg.ClusterID, "cluster-id", "", "configured cluster ID")
	flag.StringVar(&cfg.ClusterUID, "cluster-uid", "", "configured cluster UID")
	flag.StringVar(&cfg.Namespace, "namespace", "", "authorized namespace")
	flag.Uint64Var(&cfg.Count, "count", 0, "maximum flows; zero is unlimited")

	timeout := flag.Duration(
		"timeout",
		0,
		"maximum capture duration",
	)

	flag.Parse()

	if *timeout < 0 {
		return errors.New("timeout must not be negative")
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)

	defer stop()

	if *timeout > 0 {

		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, *timeout)

		defer cancel()
	}

	logger := slog.New(
		slog.NewJSONHandler(os.Stderr, nil),
	)

	err := hubble.Collect(
		ctx,
		cfg,
		os.Stdout,
		logger,
	)

	if errors.Is(err, context.Canceled) ||
		(cfg.Count == 0 && errors.Is(err, context.DeadlineExceeded)) {

		return nil
	}

	return err
}

func main() {

	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
