package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	pb "github.com/kubearmor/KubeArmor/protobuf"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type config struct {
	address       string
	clusterID     string
	clusterUID    string
	namespace     string
	pod           string
	stream        string
	policy        string
	operation     string
	resource      string
	count         int
	timeout       time.Duration
	allowInsecure bool
}

type runtimeEvent interface {
	proto.Message

	GetNamespaceName() string
	GetPodName() string
	GetOperation() string
	GetResource() string
}

type envelope struct {
	SchemaVersion string          `json:"schema_version"`
	Source        string          `json:"source"`
	ClusterID     string          `json:"cluster_id"`
	ClusterUID    string          `json:"cluster_uid"`
	Stream        string          `json:"stream"`
	ReceivedAt    time.Time       `json:"received_at"`
	Event         json.RawMessage `json:"event"`
}

func validate(c config) error {
	if !c.allowInsecure {
		return errors.New(
			"explicit local-lab insecure transport permission required",
		)
	}

	host, _, err := net.SplitHostPort(c.address)

	if err != nil {
		return errors.New("invalid relay address")
	}

	ip := net.ParseIP(host)

	if ip == nil || !ip.IsLoopback() {
		return errors.New(
			"plaintext relay connection restricted to loopback",
		)
	}

	if strings.TrimSpace(c.clusterID) == "" ||
		strings.TrimSpace(c.clusterUID) == "" ||
		strings.TrimSpace(c.namespace) == "" ||
		strings.TrimSpace(c.pod) == "" {

		return errors.New(
			"cluster identity and workload scope are required",
		)
	}

	if c.stream != "alerts" &&
		c.stream != "logs" {

		return errors.New("unsupported event stream")
	}

	if c.stream == "logs" && c.policy != "" {
		return errors.New(
			"policy filtering requires the alerts stream",
		)
	}

	if c.count < 1 || c.count > 1000 {
		return errors.New("count must be between 1 and 1000")
	}

	if c.timeout <= 0 || c.timeout > 5*time.Minute {
		return errors.New("invalid capture timeout")
	}

	return nil
}

func matches(c config, e runtimeEvent) bool {
	if e.GetNamespaceName() != c.namespace ||
		e.GetPodName() != c.pod {

		return false
	}

	if c.operation != "" &&
		e.GetOperation() != c.operation {

		return false
	}

	if c.resource != "" &&
		e.GetResource() != c.resource {

		return false
	}

	if c.policy != "" {
		alert, ok := e.(interface {
			GetPolicyName() string
		})

		if !ok || alert.GetPolicyName() != c.policy {
			return false
		}
	}

	return true
}

func capture(
	ctx context.Context,
	c config,
	recv func() (runtimeEvent, error),
	output io.Writer,
) error {

	encoder := json.NewEncoder(output)

	marshal := protojson.MarshalOptions{
		UseProtoNames: true,
	}

	captured := 0

	for captured < c.count {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf(
				"capture stopped after %d events: %w",
				captured,
				err,
			)
		}

		e, err := recv()

		if err != nil {
			return fmt.Errorf(
				"stream ended after %d events: %w",
				captured,
				err,
			)
		}

		if !matches(c, e) {
			continue
		}

		data, err := marshal.Marshal(e)

		if err != nil {
			return err
		}

		record := envelope{
			SchemaVersion: "1.0",
			Source:        "kubearmor",
			ClusterID:     c.clusterID,
			ClusterUID:    c.clusterUID,
			Stream:        c.stream,
			ReceivedAt:    time.Now().UTC(),
			Event:         json.RawMessage(data),
		}

		if err := encoder.Encode(record); err != nil {
			return err
		}

		captured++
	}

	return nil
}

func run(
	ctx context.Context,
	c config,
	output io.Writer,
) error {

	if err := validate(c); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(
		ctx,
		c.timeout,
	)
	defer cancel()

	connection, err := grpc.NewClient(
		c.address,
		grpc.WithTransportCredentials(
			insecure.NewCredentials(),
		),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(1<<20),
		),
	)

	if err != nil {
		return err
	}

	defer connection.Close()

	client := pb.NewLogServiceClient(connection)

	request := &pb.RequestMessage{
		Filter: "all",
	}

	switch c.stream {
	case "alerts":
		stream, err := client.WatchAlerts(
			ctx,
			request,
		)

		if err != nil {
			return err
		}

		fmt.Fprintln(
			os.Stderr,
			"Watching KubeArmor alerts",
		)

		return capture(
			ctx,
			c,
			func() (runtimeEvent, error) {
				return stream.Recv()
			},
			output,
		)

	case "logs":
		stream, err := client.WatchLogs(
			ctx,
			request,
		)

		if err != nil {
			return err
		}

		fmt.Fprintln(
			os.Stderr,
			"Watching KubeArmor runtime logs",
		)

		return capture(
			ctx,
			c,
			func() (runtimeEvent, error) {
				return stream.Recv()
			},
			output,
		)
	}

	return errors.New("unsupported stream")
}

func main() {
	var c config

	flag.StringVar(
		&c.address,
		"address",
		"127.0.0.1:33267",
		"KubeArmor relay address",
	)

	flag.StringVar(
		&c.clusterID,
		"cluster-id",
		"",
		"Configured cluster identifier",
	)

	flag.StringVar(
		&c.clusterUID,
		"cluster-uid",
		"",
		"Expected cluster identity anchor",
	)

	flag.StringVar(
		&c.namespace,
		"namespace",
		"runtime-test",
		"Namespace filter",
	)

	flag.StringVar(
		&c.pod,
		"pod",
		"runtime-probe",
		"Pod filter",
	)

	flag.StringVar(
		&c.stream,
		"stream",
		"alerts",
		"alerts or logs",
	)

	flag.StringVar(
		&c.policy,
		"policy",
		"",
		"Optional policy name filter",
	)

	flag.StringVar(
		&c.operation,
		"operation",
		"",
		"Optional operation filter",
	)

	flag.StringVar(
		&c.resource,
		"resource",
		"",
		"Optional exact resource filter",
	)

	flag.IntVar(
		&c.count,
		"count",
		1,
		"Number of matching events to capture",
	)

	flag.DurationVar(
		&c.timeout,
		"timeout",
		60*time.Second,
		"Maximum capture duration",
	)

	flag.BoolVar(
		&c.allowInsecure,
		"allow-insecure-local-lab",
		false,
		"Permit plaintext gRPC over loopback for lab testing",
	)

	flag.Parse()

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	if err := run(ctx, c, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
