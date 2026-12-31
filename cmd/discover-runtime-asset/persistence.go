package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage/postgres"
)

type runtimeAssetPersistenceReceipt struct {
	SnapshotID string `json:"snapshot_id"`
	Status     string `json:"status"`

	Snapshot kube.RuntimeAssetSnapshot `json:"snapshot"`
}

func parseAssetDatabaseURL(
	databaseURL string,
) (*pgxpool.Config, error) {

	parsed, err := url.Parse(databaseURL)

	if err != nil ||
		parsed.Scheme != "postgresql" ||
		parsed.Host != "127.0.0.1:5432" ||
		parsed.Path != "/sentinelops" ||
		parsed.RawQuery != "sslmode=disable" ||
		parsed.Fragment != "" ||
		parsed.User == nil {

		return nil, errors.New(
			"explicit local SentinelOps database URL required",
		)
	}

	password, present := parsed.User.Password()

	if parsed.User.Username() == "" ||
		!present ||
		password == "" {

		return nil, errors.New(
			"explicit database credentials required",
		)
	}

	config, err := pgxpool.ParseConfig(databaseURL)

	if err != nil {
		return nil, errors.New(
			"invalid asset database configuration",
		)
	}

	if config.ConnConfig.Host != "127.0.0.1" ||
		config.ConnConfig.Port != 5432 ||
		config.ConnConfig.Database != "sentinelops" ||
		config.ConnConfig.TLSConfig != nil ||
		len(config.ConnConfig.Fallbacks) != 0 {

		return nil, errors.New(
			"asset database is outside local lab scope",
		)
	}

	config.MaxConns = 2
	config.MinConns = 0

	config.ConnConfig.ConnectTimeout = 3 * time.Second

	return config, nil
}

func persistRuntimeAsset(
	snapshot kube.RuntimeAssetSnapshot,
) (runtimeAssetPersistenceReceipt, error) {

	databaseURL := os.Getenv(
		"SENTINELOPS_ASSET_DATABASE_URL",
	)

	if databaseURL == "" {
		return runtimeAssetPersistenceReceipt{}, errors.New(
			"asset database URL required",
		)
	}

	config, err := parseAssetDatabaseURL(databaseURL)

	if err != nil {
		return runtimeAssetPersistenceReceipt{}, err
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)

	defer cancel()

	pool, err := pgxpool.NewWithConfig(ctx, config)

	if err != nil {
		return runtimeAssetPersistenceReceipt{}, errors.New(
			"initialize asset database connection failed",
		)
	}

	defer pool.Close()

	var databaseName string

	err = pool.QueryRow(
		ctx,
		"SELECT current_database()",
	).Scan(&databaseName)

	if err != nil || databaseName != "sentinelops" {
		return runtimeAssetPersistenceReceipt{}, errors.New(
			"asset database identity verification failed",
		)
	}

	repository := postgres.NewRuntimeAssetSnapshotRepository(
		pool,
	)

	id, inserted, err := repository.Save(
		ctx,
		snapshot,
	)

	if err != nil {
		return runtimeAssetPersistenceReceipt{}, fmt.Errorf(
			"asset persistence failed: %w", err,
		)
	}

	status := "created"

	if !inserted {
		status = "duplicate"
	}

	return runtimeAssetPersistenceReceipt{
		SnapshotID: id,
		Status:     status,
		Snapshot:   snapshot,
	}, nil
}
