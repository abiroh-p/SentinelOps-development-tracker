package ingestion

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	maxNativeStreamLine = 1 << 20
	maxNativeAttempts   = 3
)

type NativeIngestor interface {
	Ingest(
		context.Context,
		[]byte,
	) (NativeIngestReceipt, error)
}

type NativeStreamStats struct {
	Received      uint64 `json:"received"`
	Created       uint64 `json:"created"`
	Duplicates    uint64 `json:"duplicates"`
	Retries       uint64 `json:"retries"`
	Failed        uint64 `json:"failed"`
	ReceiptErrors uint64 `json:"receipt_errors"`
}

type NativeStreamProcessor struct {
	ingestor NativeIngestor
	receipts io.Writer

	wait func(context.Context, time.Duration) error
}

func NewNativeStreamProcessor(
	ingestor NativeIngestor,
	receipts io.Writer,
) (*NativeStreamProcessor, error) {

	if ingestor == nil || receipts == nil {
		return nil, errors.New(
			"invalid native stream dependencies",
		)
	}

	return &NativeStreamProcessor{
		ingestor: ingestor,
		receipts: receipts,
		wait:     waitNativeRetry,
	}, nil
}

// Run processes newline-delimited JSON envelopes sequentially.
//
// The caller must interrupt or close a blocking input reader
// when the context is cancelled.
func (p *NativeStreamProcessor) Run(
	ctx context.Context,
	input io.Reader,
) (NativeStreamStats, error) {

	var stats NativeStreamStats

	if input == nil {
		return stats, errors.New(
			"native stream input required",
		)
	}

	scanner := bufio.NewScanner(input)

	scanner.Buffer(
		make([]byte, 64*1024),
		maxNativeStreamLine+2,
	)

	encoder := json.NewEncoder(p.receipts)

	for {
		if err := ctx.Err(); err != nil {
			return stats, err
		}

		if !scanner.Scan() {
			if err := ctx.Err(); err != nil {
				return stats, err
			}

			if err := scanner.Err(); err != nil {
				return stats, fmt.Errorf(
					"read native stream: %w",
					err,
				)
			}

			return stats, nil
		}

		raw := bytes.TrimSpace(scanner.Bytes())

		if len(raw) == 0 {
			continue
		}

		stats.Received++

		if len(raw) > maxNativeStreamLine {
			stats.Failed++

			return stats, errors.New(
				"native stream event exceeds size limit",
			)
		}

		receipt, err := p.ingestWithRetry(
			ctx,
			raw,
			&stats,
		)

		if err != nil {
			stats.Failed++

			return stats, fmt.Errorf(
				"native stream event %d: %w",
				stats.Received,
				err,
			)
		}

		if !validNativeFingerprint(receipt.EventID) {
			stats.Failed++

			return stats, errors.New(
				"invalid native ingestion receipt ID",
			)
		}

		switch receipt.Status {
		case NativeCreated:
			stats.Created++

		case NativeDuplicate:
			stats.Duplicates++

		default:
			stats.Failed++

			return stats, errors.New(
				"unsupported native receipt status",
			)
		}

		if err := encoder.Encode(receipt); err != nil {
			stats.ReceiptErrors++

			return stats, fmt.Errorf(
				"write native ingestion receipt: %w",
				err,
			)
		}
	}
}

func (p *NativeStreamProcessor) ingestWithRetry(
	ctx context.Context,
	raw []byte,
	stats *NativeStreamStats,
) (NativeIngestReceipt, error) {

	var empty NativeIngestReceipt

	for attempt := 1; attempt <= maxNativeAttempts; attempt++ {

		if err := ctx.Err(); err != nil {
			return empty, err
		}

		receipt, err := p.ingestor.Ingest(
			ctx,
			raw,
		)

		if err == nil {
			return receipt, nil
		}

		// Only retry persistence failures. Invalid identity,
		// malformed telemetry and scope violations fail closed.
		if !errors.Is(err, ErrNativePersistence) ||
			attempt == maxNativeAttempts {

			return empty, err
		}

		delay := time.Duration(
			1<<(attempt-1),
		) * time.Second

		if err := p.wait(ctx, delay); err != nil {
			return empty, err
		}

		stats.Retries++
	}

	return empty, errors.New(
		"native ingestion attempts exhausted",
	)
}

func waitNativeRetry(
	ctx context.Context,
	delay time.Duration,
) error {

	timer := time.NewTimer(delay)

	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()

	case <-timer.C:
		return nil
	}
}
