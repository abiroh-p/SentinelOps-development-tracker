package kubearmor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	initialBackoff = time.Second
	maxBackoff     = 30 * time.Second
)

type Config struct {
	ClusterID  string
	ClusterUID string
	Namespace  string
	Pod        string
}

type Envelope struct {
	SchemaVersion string          `json:"schema_version"`
	Source        string          `json:"source"`
	ClusterID     string          `json:"cluster_id"`
	ClusterUID    string          `json:"cluster_uid"`
	Stream        Stream          `json:"stream"`
	ReceivedAt    time.Time       `json:"received_at"`
	Event         json.RawMessage `json:"event"`
}

type Stats struct {
	Received   uint64 `json:"received"`
	Filtered   uint64 `json:"filtered"`
	Emitted    uint64 `json:"emitted"`
	Reconnects uint64 `json:"reconnects"`
}

type Collector struct {
	config Config
	source Source
	logger *slog.Logger

	outputMu sync.Mutex
	encoder  *json.Encoder

	received   atomic.Uint64
	filtered   atomic.Uint64
	emitted    atomic.Uint64
	reconnects atomic.Uint64

	wait func(context.Context, time.Duration) error
}

func NewCollector(
	config Config,
	source Source,
	output io.Writer,
	logger *slog.Logger,
) (*Collector, error) {

	if source == nil ||
		output == nil ||
		logger == nil {

		return nil, errors.New("invalid collector dependencies")
	}

	if strings.TrimSpace(config.ClusterID) == "" ||
		strings.TrimSpace(config.ClusterUID) == "" ||
		strings.TrimSpace(config.Namespace) == "" ||
		strings.TrimSpace(config.Pod) == "" {

		return nil, errors.New(
			"explicit cluster identity and workload scope required",
		)
	}

	return &Collector{
		config:  config,
		source:  source,
		logger:  logger,
		encoder: json.NewEncoder(output),
		wait:    waitContext,
	}, nil
}

func (c *Collector) Stats() Stats {
	return Stats{
		Received:   c.received.Load(),
		Filtered:   c.filtered.Load(),
		Emitted:    c.emitted.Load(),
		Reconnects: c.reconnects.Load(),
	}
}

func (c *Collector) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	streams := []Stream{Alerts, Logs}

	results := make(chan error, len(streams))

	for _, stream := range streams {
		go func(s Stream) {
			results <- c.runStream(ctx, s)
		}(stream)
	}

	var firstError error

	for range streams {
		err := <-results

		if err != nil && firstError == nil {
			firstError = err
			cancel()
		}
	}

	return firstError
}

func (c *Collector) runStream(
	ctx context.Context,
	stream Stream,
) error {

	delay := initialBackoff

	for ctx.Err() == nil {
		receive, err := c.source.Subscribe(
			ctx,
			stream,
		)

		if err == nil {
			if receive == nil {
				return errors.New(
					"source returned invalid subscription",
				)
			}

			c.logger.Info(
				"Collector subscription opened",
				"stream", stream,
			)

			for ctx.Err() == nil {
				e, receiveErr := receive()

				if receiveErr != nil {
					err = receiveErr
					break
				}

				if e == nil {
					return errors.New(
						"source returned nil event",
					)
				}

				receivedAt := time.Now().UTC()

				// Reset backoff after successful reception.
				delay = initialBackoff

				c.received.Add(1)

				if e.GetNamespaceName() != c.config.Namespace ||
					e.GetPodName() != c.config.Pod {

					c.filtered.Add(1)
					continue
				}

				if emitErr := c.emit(
					ctx,
					stream,
					e,
					receivedAt,
				); emitErr != nil {

					if ctx.Err() != nil {
						return nil
					}

					return fmt.Errorf(
						"collector output failed: %w",
						emitErr,
					)
				}

				c.emitted.Add(1)
			}
		}

		if ctx.Err() != nil {
			return nil
		}

		if !retryable(err) {
			return fmt.Errorf(
				"permanent %s subscription failure: %w",
				stream,
				err,
			)
		}

		c.reconnects.Add(1)

		c.logger.Warn(
			"Collector stream disconnected",
			"stream", stream,
			"grpc_code", status.Code(err).String(),
			"retry_delay", delay.String(),
		)

		if err := c.wait(ctx, delay); err != nil {
			if ctx.Err() != nil {
				return nil
			}

			return err
		}

		delay = nextBackoff(delay)
	}

	return nil
}

func (c *Collector) emit(
	ctx context.Context,
	stream Stream,
	event RuntimeEvent,
	receivedAt time.Time,
) error {

	marshal := protojson.MarshalOptions{
		UseProtoNames: true,
	}

	payload, err := marshal.Marshal(event)

	if err != nil {
		return err
	}

	record := Envelope{
		SchemaVersion: "1.0",
		Source:        "kubearmor",
		ClusterID:     c.config.ClusterID,
		ClusterUID:    c.config.ClusterUID,
		Stream:        stream,
		ReceivedAt:    receivedAt,
		Event:         json.RawMessage(payload),
	}

	c.outputMu.Lock()
	defer c.outputMu.Unlock()

	if ctx.Err() != nil {
		return ctx.Err()
	}

	return c.encoder.Encode(record)
}

func retryable(err error) bool {
	if errors.Is(err, io.EOF) {
		return true
	}

	switch status.Code(err) {
	case codes.Unavailable,
		codes.DeadlineExceeded,
		codes.ResourceExhausted,
		codes.Aborted,
		codes.Internal,
		codes.Unknown,
		codes.Canceled:

		return true

	default:
		return false
	}
}

func nextBackoff(current time.Duration) time.Duration {
	if current >= maxBackoff/2 {
		return maxBackoff
	}

	return current * 2
}

func waitContext(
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
