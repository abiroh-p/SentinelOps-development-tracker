package kubearmor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"testing"
	"time"

	pb "github.com/kubearmor/KubeArmor/protobuf"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type sourceFunc func(
	context.Context,
	Stream,
) (ReceiveFunc, error)

func (f sourceFunc) Subscribe(
	ctx context.Context,
	stream Stream,
) (ReceiveFunc, error) {
	return f(ctx, stream)
}

func testCollector(
	t *testing.T,
	source Source,
	output io.Writer,
) *Collector {

	t.Helper()

	c, err := NewCollector(
		Config{
			ClusterID:  "test-cluster",
			ClusterUID: "test-uid",
			Namespace:  "runtime-test",
			Pod:        "runtime-probe",
		},
		source,
		output,
		slog.New(
			slog.NewJSONHandler(io.Discard, nil),
		),
	)

	if err != nil {
		t.Fatal(err)
	}

	return c
}

func TestReconnectAndFiltering(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)
	defer cancel()

	calls := 0
	receives := 0

	source := sourceFunc(
		func(
			context.Context,
			Stream,
		) (ReceiveFunc, error) {

			calls++

			switch calls {
			case 1:
				return nil, status.Error(
					codes.Unavailable,
					"test disconnect",
				)

			case 2:
				return func() (RuntimeEvent, error) {
					return nil, io.EOF
				}, nil

			default:
				return func() (RuntimeEvent, error) {
					receives++

					switch receives {
					case 1:
						return &pb.Alert{
							NamespaceName: "other-namespace",
							PodName:       "unrelated-pod",
						}, nil

					case 2:
						return &pb.Alert{
							NamespaceName: "runtime-test",
							PodName:       "runtime-probe",
							PolicyName:    "test-policy",
							Action:        "Audit",
						}, nil

					default:
						return nil, io.EOF
					}
				}, nil
			}
		},
	)

	var output bytes.Buffer

	c := testCollector(t, source, &output)

	var delays []time.Duration

	c.wait = func(
		ctx context.Context,
		delay time.Duration,
	) error {

		delays = append(delays, delay)

		if len(delays) == 3 {
			cancel()
			return ctx.Err()
		}

		return nil
	}

	if err := c.runStream(ctx, Alerts); err != nil {
		t.Fatal(err)
	}

	expected := []time.Duration{
		time.Second,
		2 * time.Second,
		time.Second,
	}

	if !reflect.DeepEqual(delays, expected) {
		t.Fatalf("unexpected backoff: %v", delays)
	}

	stats := c.Stats()

	if stats.Received != 2 ||
		stats.Filtered != 1 ||
		stats.Emitted != 1 ||
		stats.Reconnects != 3 {

		t.Fatalf("unexpected statistics: %+v", stats)
	}

	var record Envelope

	if err := json.Unmarshal(
		output.Bytes(),
		&record,
	); err != nil {
		t.Fatal(err)
	}

	if record.Stream != Alerts ||
		record.Source != "kubearmor" {

		t.Fatal("invalid event envelope")
	}
}

func TestPermanentAuthenticationFailure(t *testing.T) {
	source := sourceFunc(
		func(
			context.Context,
			Stream,
		) (ReceiveFunc, error) {

			return nil, status.Error(
				codes.PermissionDenied,
				"test denied",
			)
		},
	)

	c := testCollector(t, source, io.Discard)

	if err := c.runStream(
		context.Background(),
		Alerts,
	); err == nil {

		t.Fatal("expected permanent authentication failure")
	}

	if c.Stats().Reconnects != 0 {
		t.Fatal("permanent failure was retried")
	}
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write(
	[]byte,
) (int, error) {
	return 0, w.err
}

func TestOutputFailure(t *testing.T) {
	sinkError := errors.New("output unavailable")

	source := sourceFunc(
		func(
			context.Context,
			Stream,
		) (ReceiveFunc, error) {

			return func() (RuntimeEvent, error) {
				return &pb.Alert{
					NamespaceName: "runtime-test",
					PodName:       "runtime-probe",
				}, nil
			}, nil
		},
	)

	c := testCollector(
		t,
		source,
		failingWriter{err: sinkError},
	)

	err := c.runStream(
		context.Background(),
		Alerts,
	)

	if !errors.Is(err, sinkError) {
		t.Fatalf("expected output failure: %v", err)
	}

	if c.Stats().Emitted != 0 ||
		c.Stats().Reconnects != 0 {

		t.Fatal("incorrect output failure handling")
	}
}

type notifyingWriter struct {
	buffer bytes.Buffer
	notify chan struct{}
}

func (w *notifyingWriter) Write(
	data []byte,
) (int, error) {

	n, err := w.buffer.Write(data)

	w.notify <- struct{}{}

	return n, err
}

func TestConcurrentStreamsAndShutdown(t *testing.T) {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	source := sourceFunc(
		func(
			ctx context.Context,
			stream Stream,
		) (ReceiveFunc, error) {

			sent := false

			return func() (RuntimeEvent, error) {
				if sent {
					<-ctx.Done()
					return nil, ctx.Err()
				}

				sent = true

				if stream == Alerts {
					return &pb.Alert{
						NamespaceName: "runtime-test",
						PodName:       "runtime-probe",
					}, nil
				}

				return &pb.Log{
					NamespaceName: "runtime-test",
					PodName:       "runtime-probe",
				}, nil
			}, nil
		},
	)

	output := &notifyingWriter{
		notify: make(chan struct{}, 2),
	}

	c := testCollector(t, source, output)

	done := make(chan error, 1)

	go func() {
		done <- c.Run(ctx)
	}()

	for i := 0; i < 2; i++ {
		select {
		case <-output.notify:
		case <-ctx.Done():
			t.Fatal("both streams did not emit")
		}
	}

	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}

	case <-time.After(2 * time.Second):
		t.Fatal("collector failed to stop")
	}

	decoder := json.NewDecoder(
		&output.buffer,
	)

	seen := make(map[Stream]bool)

	for i := 0; i < 2; i++ {
		var record Envelope

		if err := decoder.Decode(&record); err != nil {
			t.Fatal(err)
		}

		seen[record.Stream] = true
	}

	if !seen[Alerts] || !seen[Logs] {
		t.Fatal("missing event stream")
	}

	if c.Stats().Emitted != 2 {
		t.Fatal("unexpected emitted count")
	}
}

func TestBackoffCap(t *testing.T) {
	delay := time.Second

	expected := []time.Duration{
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}

	for _, want := range expected {
		delay = nextBackoff(delay)

		if delay != want {
			t.Fatalf("expected %v, got %v", want, delay)
		}
	}
}

func TestRejectUnsafeRelayAddress(t *testing.T) {
	for _, address := range []string{
		"0.0.0.0:33267",
		"10.210.0.74:32767",
		"example.com:32767",
		"127.0.0.1:99999",
	} {
		_, err := NewGRPCSource(address, true)

		if err == nil {
			t.Fatalf("unsafe address accepted: %s", address)
		}
	}

	_, err := NewGRPCSource(
		"127.0.0.1:33267",
		false,
	)

	if err == nil {
		t.Fatal("implicit plaintext permission accepted")
	}
}
