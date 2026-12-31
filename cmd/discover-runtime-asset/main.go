package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/collector/kubearmor"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
)

const maxInputSize = 1 << 20

type nativeEvent struct {
	UpdatedTime   string `json:"UpdatedTime"`
	NamespaceName string `json:"NamespaceName"`
	PodName       string `json:"PodName"`
	HostName      string `json:"HostName"`
	ContainerName string `json:"ContainerName"`
	ContainerID   string `json:"ContainerID"`
}

func run() error {
	kubeconfig := flag.String(
		"kubeconfig", "", "restricted kubeconfig path",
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
		"namespace", "", "authorized telemetry namespace",
	)

	persist := flag.Bool(
		"persist-local-lab",
		false,
		"persist verified asset snapshot to local database",
	)

	flag.Parse()

	if *kubeconfig == "" ||
		*contextName == "" ||
		*clusterID == "" ||
		*clusterUID == "" ||
		*namespace == "" {

		return errors.New(
			"explicit kubeconfig, context, cluster binding and namespace required",
		)
	}

	raw, err := io.ReadAll(
		io.LimitReader(os.Stdin, maxInputSize+1),
	)

	if err != nil {
		return errors.New("could not read runtime event")
	}

	if len(raw) > maxInputSize {
		return errors.New("runtime event exceeds input limit")
	}

	var envelope kubearmor.Envelope

	if err := json.Unmarshal(raw, &envelope); err != nil {
		return errors.New("invalid runtime envelope")
	}

	if envelope.SchemaVersion != "1.0" ||
		envelope.Source != "kubearmor" ||
		(string(envelope.Stream) != "alerts" &&
			string(envelope.Stream) != "logs") {

		return errors.New("unsupported runtime envelope")
	}

	var native nativeEvent

	if err := json.Unmarshal(envelope.Event, &native); err != nil {
		return errors.New("invalid native runtime event")
	}

	observedAt, err := time.Parse(
		time.RFC3339Nano,
		native.UpdatedTime,
	)

	if err != nil {
		return errors.New("invalid runtime event timestamp")
	}

	verifier, err := kube.NewFromKubeconfig(
		*kubeconfig,
		*contextName,
		kube.Binding{
			ClusterID:          *clusterID,
			SystemNamespaceUID: *clusterUID,
			AllowedNamespaces:  []string{*namespace},
		},
	)

	if err != nil {
		return fmt.Errorf(
			"initialize Kubernetes verifier: %w", err,
		)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)

	defer cancel()

	snapshot, err := verifier.DiscoverRuntimeAsset(
		ctx,
		kube.RuntimeObservation{
			ClusterID:     envelope.ClusterID,
			ClusterUID:    envelope.ClusterUID,
			Namespace:     native.NamespaceName,
			PodName:       native.PodName,
			NodeName:      native.HostName,
			ContainerName: native.ContainerName,
			ContainerID:   native.ContainerID,
			ObservedAt:    observedAt,
		},
	)

	if err != nil {
		return fmt.Errorf("asset discovery denied: %w", err)
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")

	if *persist {

		receipt, err := persistRuntimeAsset(snapshot)

		if err != nil {
			return err
		}

		return encoder.Encode(receipt)
	}

	return encoder.Encode(snapshot)

}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
