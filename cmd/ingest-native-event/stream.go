package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/ingestion"
)

type streamResult struct {
	stats ingestion.NativeStreamStats
	err   error
}

func runNativeStream(
	ctx context.Context,
	service *ingestion.NativeIngestionService,
) error {

	processor, err := ingestion.NewNativeStreamProcessor(
		service,
		os.Stdout,
	)

	if err != nil {
		return err
	}

	fmt.Fprintln(
		os.Stderr,
		"SentinelOps native ingestion stream started",
	)

	done := make(chan streamResult, 1)

	go func() {
		stats, err := processor.Run(
			ctx,
			os.Stdin,
		)

		done <- streamResult{
			stats: stats,
			err:   err,
		}
	}()

	var result streamResult

	select {
	case result = <-done:

	case <-ctx.Done():
		// Attempt to interrupt any blocked input read.
		_ = os.Stdin.Close()

		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()

		select {
		case result = <-done:

		case <-timer.C:
			return errors.New(
				"native stream shutdown timed out",
			)
		}
	}

	summary := struct {
		Phase string `json:"phase"`
		ingestion.NativeStreamStats
	}{
		Phase:             "stream_summary",
		NativeStreamStats: result.stats,
	}

	if err := json.NewEncoder(os.Stderr).Encode(
		summary,
	); err != nil {

		return fmt.Errorf(
			"write stream summary: %w",
			err,
		)
	}

	return result.err
}
