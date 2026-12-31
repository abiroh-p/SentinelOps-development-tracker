package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/collector/hubble"
	"github.com/cilium/cilium/api/v1/observer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/encoding/protojson"
)

func run() error {

	address := flag.String(
		"address", "127.0.0.1:34245", "Relay address",
	)

	serverName := flag.String(
		"server-name", "", "expected TLS server identity",
	)

	caFile := flag.String(
		"ca", "", "trusted CA certificate",
	)

	certFile := flag.String(
		"cert", "", "collector TLS certificate",
	)

	keyFile := flag.String(
		"key", "", "collector TLS private key",
	)

	noClientCertificate := flag.Bool(
		"test-no-client-cert",
		false,
		"omit client certificate for negative lab test",
	)

	flag.Parse()

	host, _, err := net.SplitHostPort(*address)

	if err != nil || host != "127.0.0.1" {
		return errors.New(
			"explicit loopback Relay address required for this lab CLI",
		)
	}

	tlsConfig, err := hubble.NewRelayTLSConfig(
		*caFile,
		*certFile,
		*keyFile,
		*serverName,
	)

	if err != nil {
		return err
	}

	if *noClientCertificate {
		tlsConfig.Certificates = nil
	}

	conn, err := grpc.NewClient(
		*address,
		grpc.WithTransportCredentials(
			credentials.NewTLS(tlsConfig),
		),
	)

	if err != nil {
		return fmt.Errorf(
			"initialize gRPC client: %w", err,
		)
	}

	defer conn.Close()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)

	defer cancel()

	client := observer.NewObserverClient(conn)

	var remote peer.Peer

	response, err := client.ServerStatus(
		ctx,
		&observer.ServerStatusRequest{},
		grpc.Peer(&remote),
	)

	if err != nil {
		return fmt.Errorf(
			"Relay status request failed: %w", err,
		)
	}

	info, ok := remote.AuthInfo.(credentials.TLSInfo)

	if !ok || len(info.State.VerifiedChains) == 0 {
		return errors.New(
			"verified TLS connection required",
		)
	}

	payload, err := protojson.MarshalOptions{
		UseProtoNames: true,
	}.Marshal(response)

	if err != nil {
		return err
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")

	return encoder.Encode(struct {
		Status                    string          `json:"status"`
		ServerName                string          `json:"server_name"`
		TLSVersion                string          `json:"tls_version"`
		ServerCertificateVerified bool            `json:"server_certificate_verified"`
		RelayStatus               json.RawMessage `json:"relay_status"`
	}{
		Status:                    "connected",
		ServerName:                *serverName,
		TLSVersion:                tls.VersionName(info.State.Version),
		ServerCertificateVerified: true,
		RelayStatus:               payload,
	})
}

func main() {

	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
