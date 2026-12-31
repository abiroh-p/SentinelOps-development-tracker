package hubble

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/api/v1/observer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type StreamConfig struct {
	Address    string
	ServerName string
	CAFile     string
	CertFile   string
	KeyFile    string
	ClusterID  string
	ClusterUID string
	Namespace  string
	Count      uint64
}

func newFlowRequest(
	namespace string,
	since time.Time,
) *observer.GetFlowsRequest {

	return &observer.GetFlowsRequest{
		Follow: true,
		Since:  timestamppb.New(since.UTC()),
		Whitelist: []*flow.FlowFilter{
			{
				SourcePod:      []string{namespace + "/"},
				DestinationPod: []string{namespace + "/"},
			},
		},
	}
}

func nextRetryDelay(current time.Duration) time.Duration {

	next := current * 2

	if next > 30*time.Second {
		return 30 * time.Second
	}

	return next
}

func retryable(err error) bool {

	if errors.Is(err, io.EOF) {
		return true
	}

	switch status.Code(err) {

	case codes.Unavailable,
		codes.DeadlineExceeded,
		codes.ResourceExhausted,
		codes.Canceled:

		return true

	default:
		return false
	}
}

func Collect(
	ctx context.Context,
	cfg StreamConfig,
	output io.Writer,
	logger *slog.Logger,
) error {

	host, _, err := net.SplitHostPort(cfg.Address)

	if err != nil || host != "127.0.0.1" {
		return errors.New(
			"loopback Relay address required",
		)
	}

	if strings.TrimSpace(cfg.ClusterID) == "" ||
		strings.TrimSpace(cfg.ClusterUID) == "" ||
		strings.TrimSpace(cfg.Namespace) == "" {

		return errors.New(
			"explicit cluster binding and namespace required",
		)
	}

	if strings.ContainsAny(cfg.Namespace, "/ \t\n") {
		return errors.New("invalid namespace scope")
	}

	tlsConfig, err := NewRelayTLSConfig(
		cfg.CAFile,
		cfg.CertFile,
		cfg.KeyFile,
		cfg.ServerName,
	)

	if err != nil {
		return err
	}

	conn, err := grpc.NewClient(
		cfg.Address,
		grpc.WithTransportCredentials(
			credentials.NewTLS(tlsConfig),
		),
	)

	if err != nil {
		return fmt.Errorf("initialize Relay client: %w", err)
	}

	defer conn.Close()

	client := observer.NewObserverClient(conn)

	statusCtx, cancelStatus := context.WithTimeout(
		ctx,
		10*time.Second,
	)

	var remote peer.Peer

	_, err = client.ServerStatus(
		statusCtx,
		&observer.ServerStatusRequest{},
		grpc.Peer(&remote),
	)

	cancelStatus()

	if err != nil {
		return fmt.Errorf("Relay connectivity check: %w", err)
	}

	tlsInfo, ok := remote.AuthInfo.(credentials.TLSInfo)

	if !ok || len(tlsInfo.State.VerifiedChains) == 0 {
		return errors.New("verified TLS transport required")
	}

	logger.Info(
		"Hubble Relay authenticated",
		"server_name", cfg.ServerName,
		"namespace", cfg.Namespace,
	)

	encoder := json.NewEncoder(output)

	var collected uint64

	delay := time.Second

	defer func() {
		logger.Info(
			"Hubble collector stopped",
			"flows", collected,
		)
	}()

	for {

		if ctx.Err() != nil {
			return ctx.Err()
		}

		streamCtx, cancelStream := context.WithCancel(ctx)

		request := newFlowRequest(
			cfg.Namespace,
			time.Now().UTC(),
		)

		stream, streamErr := client.GetFlows(
			streamCtx,
			request,
		)

		if streamErr == nil {

			logger.Info(
				"Hubble flow subscription opened",
				"namespace", cfg.Namespace,
			)

			for {

				response, err := stream.Recv()

				if err != nil {
					streamErr = err
					break
				}

				if lost := response.GetLostEvents(); lost != nil {

					logger.Warn(
						"Hubble reported lost events",
						"node", response.GetNodeName(),
						"source", lost.GetSource().String(),
						"count", lost.GetNumEventsLost(),
					)

					continue
				}

				if response.GetNodeStatus() != nil {

					logger.Info(
						"Hubble node status received",
						"node", response.GetNodeName(),
					)

					continue
				}

				envelope, err := WrapResponse(
					response,
					cfg.ClusterID,
					cfg.ClusterUID,
					cfg.Namespace,
				)

				if err != nil {

					logger.Warn(
						"Hubble flow rejected",
						"reason", err.Error(),
					)

					continue
				}

				envelope.CaptureMode = "live_grpc"

				envelope.TransportAuthentication =
					"relay_tls_verified"

				if err := encoder.Encode(envelope); err != nil {

					cancelStream()

					return fmt.Errorf(
						"write Hubble envelope: %w", err,
					)
				}

				collected++
				delay = time.Second

				if cfg.Count > 0 && collected >= cfg.Count {

					cancelStream()

					return nil
				}
			}
		}

		cancelStream()

		if ctx.Err() != nil {
			return ctx.Err()
		}

		if !retryable(streamErr) {
			return fmt.Errorf(
				"Hubble stream failed: %w", streamErr,
			)
		}

		logger.Warn(
			"Hubble stream disconnected",
			"grpc_code", status.Code(streamErr).String(),
			"error", streamErr.Error(),
			"retry_delay", delay.String(),
			"possible_observation_gap", true,
		)

		timer := time.NewTimer(delay)

		select {

		case <-ctx.Done():

			timer.Stop()

			return ctx.Err()

		case <-timer.C:
		}

		delay = nextRetryDelay(delay)
	}
}
