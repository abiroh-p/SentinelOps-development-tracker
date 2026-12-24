package kubearmor

import (
	"context"
	"errors"
	"net"
	"strconv"

	pb "github.com/kubearmor/KubeArmor/protobuf"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type Stream string

const (
	Alerts Stream = "alerts"
	Logs   Stream = "logs"
)

type RuntimeEvent interface {
	proto.Message

	GetNamespaceName() string
	GetPodName() string
}

type ReceiveFunc func() (RuntimeEvent, error)

type Source interface {
	Subscribe(
		context.Context,
		Stream,
	) (ReceiveFunc, error)
}

type GRPCSource struct {
	connection *grpc.ClientConn
	client     pb.LogServiceClient
}

func NewGRPCSource(
	address string,
	allowInsecure bool,
) (*GRPCSource, error) {

	if !allowInsecure {
		return nil, errors.New(
			"explicit local-lab transport permission required",
		)
	}

	host, port, err := net.SplitHostPort(address)

	if err != nil {
		return nil, errors.New("invalid relay address")
	}

	ip := net.ParseIP(host)

	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New(
			"plaintext relay transport restricted to loopback",
		)
	}

	portNumber, err := strconv.Atoi(port)

	if err != nil ||
		portNumber < 1 ||
		portNumber > 65535 {

		return nil, errors.New("invalid relay port")
	}

	connection, err := grpc.NewClient(
		address,
		grpc.WithTransportCredentials(
			insecure.NewCredentials(),
		),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(1<<20),
		),
	)

	if err != nil {
		return nil, err
	}

	return &GRPCSource{
		connection: connection,
		client: pb.NewLogServiceClient(
			connection,
		),
	}, nil
}

func (s *GRPCSource) Subscribe(
	ctx context.Context,
	stream Stream,
) (ReceiveFunc, error) {

	request := &pb.RequestMessage{
		Filter: "all",
	}

	switch stream {
	case Alerts:
		subscription, err := s.client.WatchAlerts(
			ctx,
			request,
		)

		if err != nil {
			return nil, err
		}

		return func() (RuntimeEvent, error) {
			return subscription.Recv()
		}, nil

	case Logs:
		subscription, err := s.client.WatchLogs(
			ctx,
			request,
		)

		if err != nil {
			return nil, err
		}

		return func() (RuntimeEvent, error) {
			return subscription.Recv()
		}, nil

	default:
		return nil, status.Error(
			codes.InvalidArgument,
			"unsupported stream",
		)
	}
}

func (s *GRPCSource) Close() error {
	return s.connection.Close()
}
