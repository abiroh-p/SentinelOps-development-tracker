package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/collector/hubble"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
)

const maxInputSize = 1 << 20

func run() error {
	kubeconfig := flag.String(
		"kubeconfig", "", "restricted network reader kubeconfig",
	)

	contextName := flag.String(
		"context", "", "Kubernetes context",
	)

	clusterID := flag.String(
		"cluster-id", "", "trusted cluster identifier",
	)

	clusterUID := flag.String(
		"cluster-uid", "", "trusted kube-system namespace UID",
	)

	namespace := flag.String(
		"namespace", "", "authorized network telemetry namespace",
	)

	flag.Parse()

	for _, value := range []string{
		*kubeconfig,
		*contextName,
		*clusterID,
		*clusterUID,
		*namespace,
	} {
		if strings.TrimSpace(value) == "" {
			return errors.New(
				"explicit kubeconfig, context, cluster binding and namespace required",
			)
		}
	}

	raw, err := io.ReadAll(
		io.LimitReader(os.Stdin, maxInputSize+1),
	)

	if err != nil {
		return errors.New("could not read Hubble envelope")
	}

	if len(raw) > maxInputSize {
		return errors.New("Hubble envelope exceeds input limit")
	}

	var envelope hubble.Envelope

	if err := json.Unmarshal(raw, &envelope); err != nil {
		return errors.New("invalid Hubble envelope")
	}

	if envelope.SchemaVersion != "1.0" ||
		envelope.Source != "hubble" {

		return errors.New("unsupported Hubble envelope")
	}

	if envelope.ClusterID != *clusterID ||
		envelope.ClusterUID != *clusterUID {

		return errors.New("cluster identity mismatch")
	}

	if envelope.CaptureMode != "live_grpc" ||
		envelope.TransportAuthentication != "relay_tls_verified" ||
		envelope.SensorAuth != "unverified" {

		return errors.New("unexpected telemetry provenance")
	}

	response, err := hubble.DecodeResponse(envelope.Response)

	if err != nil {
		return fmt.Errorf("decode Hubble response: %w", err)
	}

	canonical, err := hubble.WrapResponse(
		response,
		*clusterID,
		*clusterUID,
		*namespace,
	)

	if err != nil {
		return fmt.Errorf("validate Hubble response: %w", err)
	}

	if envelope.FlowUUID != canonical.FlowUUID ||
		envelope.NodeName != canonical.NodeName ||
		!envelope.ObservedAt.Equal(canonical.ObservedAt) {

		return errors.New("Hubble envelope metadata mismatch")
	}

	flow := response.GetFlow()

	if flow == nil ||
		flow.GetSource() == nil ||
		flow.GetDestination() == nil ||
		flow.GetIP() == nil {

		return errors.New("incomplete network observation")
	}

	source := flow.GetSource()
	destination := flow.GetDestination()
	ip := flow.GetIP()

	observation := kube.NetworkObservation{
		ClusterID:  envelope.ClusterID,
		ClusterUID: envelope.ClusterUID,
		NodeName:   envelope.NodeName,
		ObservedAt: envelope.ObservedAt,

		Source: kube.NetworkEndpointObservation{
			Namespace:        source.GetNamespace(),
			PodName:          source.GetPodName(),
			IP:               ip.GetSource(),
			EndpointID:       source.GetID(),
			SecurityIdentity: source.GetIdentity(),
		},

		Destination: kube.NetworkEndpointObservation{
			Namespace:        destination.GetNamespace(),
			PodName:          destination.GetPodName(),
			IP:               ip.GetDestination(),
			EndpointID:       destination.GetID(),
			SecurityIdentity: destination.GetIdentity(),
		},
	}

	verifier, err := kube.NewNetworkFromKubeconfig(
		*kubeconfig,
		*contextName,
		kube.Binding{
			ClusterID:          *clusterID,
			SystemNamespaceUID: *clusterUID,
			AllowedNamespaces:  []string{*namespace},
		},
	)

	if err != nil {
		return fmt.Errorf("initialize network verifier: %w", err)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)

	defer cancel()

	identity, err := verifier.Resolve(ctx, observation)

	if err != nil {
		return fmt.Errorf("network identity resolution denied: %w", err)
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")

	return encoder.Encode(identity)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
