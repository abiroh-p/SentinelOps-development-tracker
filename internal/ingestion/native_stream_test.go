package ingestion

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type nativeIngestorFunc func(
	context.Context,
	[]byte,
) (NativeIngestReceipt, error)

func (f nativeIngestorFunc) Ingest(
	ctx context.Context,
	raw []byte,
) (NativeIngestReceipt, error) {

	return f(ctx, raw)
}

func TestNativeStreamSuccess(t *testing.T) {
	calls := 0

	ingestor := nativeIngestorFunc(
		func(
			_ context.Context,
			_ []byte,
		) (NativeIngestReceipt, error) {

			calls++

			status := NativeCreated

			if calls == 2 {
				status = NativeDuplicate
			}

			return NativeIngestReceipt{
				EventID: strings.Repeat("a", 64),
				Status:  status,
			}, nil
		},
	)

	var output strings.Builder

	processor, err := NewNativeStreamProcessor(
		ingestor,
		&output,
	)

	if err != nil {
		t.Fatal(err)
	}

	stats, err := processor.Run(
		context.Background(),
		strings.NewReader("{}\n{}\n"),
	)

	if err != nil {
		t.Fatal(err)
	}

	if stats.Received != 2 ||
		stats.Created != 1 ||
		stats.Duplicates != 1 ||
		stats.Failed != 0 {

		t.Fatalf("unexpected statistics: %+v", stats)
	}

	decoder := json.NewDecoder(
		strings.NewReader(output.String()),
	)

	var first, second NativeIngestReceipt

	if err := decoder.Decode(&first); err != nil {
		t.Fatal(err)
	}

	if err := decoder.Decode(&second); err != nil {
		t.Fatal(err)
	}

	if first.Status != NativeCreated ||
		second.Status != NativeDuplicate {

		t.Fatal("unexpected ingestion receipts")
	}
}

func TestNativeStreamPersistenceRetry(t *testing.T) {
	calls := 0

	ingestor := nativeIngestorFunc(
		func(
			context.Context,
			[]byte,
		) (NativeIngestReceipt, error) {

			calls++

			if calls < 3 {
				return NativeIngestReceipt{},
					ErrNativePersistence
			}

			return NativeIngestReceipt{
				EventID: strings.Repeat("b", 64),
				Status:  NativeCreated,
			}, nil
		},
	)

	var output strings.Builder

	processor, err := NewNativeStreamProcessor(
		ingestor,
		&output,
	)

	if err != nil {
		t.Fatal(err)
	}

	var delays []time.Duration

	processor.wait = func(
		_ context.Context,
		delay time.Duration,
	) error {

		delays = append(delays, delay)

		return nil
	}

	stats, err := processor.Run(
		context.Background(),
		strings.NewReader("{}\n"),
	)

	if err != nil {
		t.Fatal(err)
	}

	if calls != 3 ||
		stats.Retries != 2 ||
		stats.Created != 1 ||
		stats.Failed != 0 {

		t.Fatalf("unexpected retry result: %+v", stats)
	}

	if len(delays) != 2 ||
		delays[0] != time.Second ||
		delays[1] != 2*time.Second {

		t.Fatalf("unexpected retry delays: %v", delays)
	}
}

func TestNativeStreamRetryExhausted(t *testing.T) {
	calls := 0

	ingestor := nativeIngestorFunc(
		func(
			context.Context,
			[]byte,
		) (NativeIngestReceipt, error) {

			calls++

			return NativeIngestReceipt{},
				ErrNativePersistence
		},
	)

	var output strings.Builder

	processor, err := NewNativeStreamProcessor(
		ingestor,
		&output,
	)

	if err != nil {
		t.Fatal(err)
	}

	processor.wait = func(
		context.Context,
		time.Duration,
	) error {
		return nil
	}

	stats, err := processor.Run(
		context.Background(),
		strings.NewReader("{}\n{}\n"),
	)

	if !errors.Is(err, ErrNativePersistence) {
		t.Fatalf("unexpected error: %v", err)
	}

	if calls != 3 ||
		stats.Received != 1 ||
		stats.Retries != 2 ||
		stats.Failed != 1 ||
		output.Len() != 0 {

		t.Fatalf("unexpected failure statistics: %+v", stats)
	}
}

func TestNativeStreamNormalizationFailure(t *testing.T) {
	calls := 0

	ingestor := nativeIngestorFunc(
		func(
			context.Context,
			[]byte,
		) (NativeIngestReceipt, error) {

			calls++

			return NativeIngestReceipt{},
				ErrNativeNormalization
		},
	)

	var output strings.Builder

	processor, err := NewNativeStreamProcessor(
		ingestor,
		&output,
	)

	if err != nil {
		t.Fatal(err)
	}

	stats, err := processor.Run(
		context.Background(),
		strings.NewReader("{}\n{}\n"),
	)

	if !errors.Is(err, ErrNativeNormalization) {
		t.Fatalf("unexpected error: %v", err)
	}

	if calls != 1 ||
		stats.Retries != 0 ||
		stats.Failed != 1 ||
		output.Len() != 0 {

		t.Fatalf("unexpected statistics: %+v", stats)
	}
}

func TestNativeStreamOversizedInput(t *testing.T) {
	ingestor := nativeIngestorFunc(
		func(
			context.Context,
			[]byte,
		) (NativeIngestReceipt, error) {

			t.Fatal("oversized input reached ingestion")

			return NativeIngestReceipt{}, nil
		},
	)

	var output strings.Builder

	processor, err := NewNativeStreamProcessor(
		ingestor,
		&output,
	)

	if err != nil {
		t.Fatal(err)
	}

	_, err = processor.Run(
		context.Background(),
		strings.NewReader(
			strings.Repeat(
				"x",
				maxNativeStreamLine+100,
			)+"\n",
		),
	)

	if err == nil {
		t.Fatal("oversized input accepted")
	}
}

type nativeReceiptFailWriter struct{}

func (nativeReceiptFailWriter) Write(
	_ []byte,
) (int, error) {

	return 0, errors.New("receipt output unavailable")
}

func TestNativeStreamReceiptFailure(t *testing.T) {
	ingestor := nativeIngestorFunc(
		func(
			context.Context,
			[]byte,
		) (NativeIngestReceipt, error) {

			return NativeIngestReceipt{
				EventID: strings.Repeat("c", 64),
				Status:  NativeCreated,
			}, nil
		},
	)

	processor, err := NewNativeStreamProcessor(
		ingestor,
		nativeReceiptFailWriter{},
	)

	if err != nil {
		t.Fatal(err)
	}

	stats, err := processor.Run(
		context.Background(),
		strings.NewReader("{}\n"),
	)

	if err == nil {
		t.Fatal("receipt output failure ignored")
	}

	if stats.Created != 1 ||
		stats.ReceiptErrors != 1 {

		t.Fatalf("unexpected statistics: %+v", stats)
	}
}

func TestNativeStreamCancelled(t *testing.T) {
	ingestor := nativeIngestorFunc(
		func(
			context.Context,
			[]byte,
		) (NativeIngestReceipt, error) {

			t.Fatal("ingestion called after cancellation")

			return NativeIngestReceipt{}, nil
		},
	)

	var output strings.Builder

	processor, err := NewNativeStreamProcessor(
		ingestor,
		&output,
	)

	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	_, err = processor.Run(
		ctx,
		strings.NewReader("{}\n"),
	)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}
