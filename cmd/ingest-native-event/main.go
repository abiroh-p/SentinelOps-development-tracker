package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/ingestion"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage/postgres"
)

func run() error {
	kubeconfig := flag.String(
		"kubeconfig", "", "restricted kubeconfig path",
	)

	contextName := flag.String(
		"context", "", "Kubernetes context",
	)

	clusterID := flag.String(
		"cluster-id", "", "trusted cluster identifier",
	)

	clusterUID := flag.String(
		"cluster-uid", "", "trusted cluster UID",
	)

	namespace := flag.String(
		"namespace", "", "authorized namespace",
	)

	podName := flag.String(
		"pod", "", "authorized pod",
	)

	allowLocalLab := flag.Bool(
		"allow-local-lab",
		false,
		"explicitly authorize local laboratory ingestion",
	)

	streamMode := flag.Bool(
		"stream",
		false,
		"process newline-delimited native events continuously",
	)

	flag.Parse()

	if !*allowLocalLab {
		return errors.New(
			"explicit local laboratory authorization required",
		)
	}

	if *kubeconfig == "" ||
		*contextName == "" ||
		*clusterID == "" ||
		*clusterUID == "" ||
		*namespace == "" ||
		*podName == "" {

		return errors.New(
			"explicit workload scope and cluster binding required",
		)
	}

	databaseURL := os.Getenv(
		"SENTINELOPS_NATIVE_DATABASE_URL",
	)

	if databaseURL == "" {
		return errors.New(
			"native ingestion database URL not configured",
		)
	}

	config, err := pgxpool.ParseConfig(databaseURL)

	if err != nil {
		return errors.New(
			"invalid database configuration",
		)
	}

	// Initial native ingestion is limited to the existing
	// local SentinelOps laboratory database.
	if config.ConnConfig.Host != "127.0.0.1" ||
		config.ConnConfig.Port != 5432 ||
		config.ConnConfig.Database != "sentinelops" ||
		len(config.ConnConfig.Fallbacks) != 0 {

		return errors.New(
			"refusing non-laboratory database connection",
		)
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)

	defer stop()

	setupCtx, cancelSetup := context.WithTimeout(
		ctx,
		20*time.Second,
	)

	defer cancelSetup()

	pool, err := postgres.NewPool(
		setupCtx,
		databaseURL,
	)

	if err != nil {
		return errors.New(
			"initialize local database connection failed",
		)
	}

	defer pool.Close()

	var databaseName string

	if err := pool.QueryRow(
		setupCtx,
		"SELECT current_database()",
	).Scan(&databaseName); err != nil ||
		databaseName != "sentinelops" {

		return errors.New(
			"database identity verification failed",
		)
	}

	verifier, err := kube.NewFromKubeconfig(
		*kubeconfig,
		*contextName,
		kube.Binding{
			ClusterID:          *clusterID,
			SystemNamespaceUID: *clusterUID,
			AllowedNamespaces:  []string{*namespace},
		},
	)

	if err != nil {
		return fmt.Errorf(
			"initialize identity verifier: %w",
			err,
		)
	}

	normalizer := &normalization.NativeKubeArmorNormalizer{
		Resolver: verifier,
	}

	repository := postgres.NewEventRepository(pool)

	service, err := ingestion.NewNativeIngestionService(
		normalizer,
		repository,
		ingestion.NativeIngestionScope{
			ClusterID:  *clusterID,
			ClusterUID: *clusterUID,
			Namespace:  *namespace,
			PodName:    *podName,
		},
	)

	if err != nil {
		return err
	}

	cancelSetup()

	if *streamMode {
		return runNativeStream(ctx, service)
	}

	const maxInputSize = 1 << 20

	stopInput := context.AfterFunc(ctx, func() {
		_ = os.Stdin.Close()
	})

	defer stopInput()

	raw, err := io.ReadAll(
		io.LimitReader(os.Stdin, maxInputSize+1),
	)

	if err != nil ||
		len(raw) == 0 ||
		len(raw) > maxInputSize {

		return errors.New("invalid native event input")
	}

	receipt, err := service.Ingest(
		ctx,
		raw,
	)

	if err != nil {
		if errors.Is(
			err,
			ingestion.ErrNativePersistence,
		) {
			return ingestion.ErrNativePersistence
		}

		return err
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
