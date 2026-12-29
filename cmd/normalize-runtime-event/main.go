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

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
)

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
		"cluster-uid", "", "trusted Kubernetes cluster UID",
	)

	namespace := flag.String(
		"namespace", "", "authorized namespace",
	)

	flag.Parse()

	if *kubeconfig == "" ||
		*contextName == "" ||
		*clusterID == "" ||
		*clusterUID == "" ||
		*namespace == "" {

		return errors.New(
			"explicit cluster binding and kubeconfig required",
		)
	}

	const maxInput = 1 << 20

	raw, err := io.ReadAll(
		io.LimitReader(os.Stdin, maxInput+1),
	)

	if err != nil {
		return errors.New("read native event failed")
	}

	if len(raw) == 0 || len(raw) > maxInput {
		return errors.New("invalid input size")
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
			"initialize verifier: %w", err,
		)
	}

	normalizer := normalization.NativeKubeArmorNormalizer{
		Resolver: verifier,
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)

	defer cancel()

	result, err := normalizer.Normalize(
		ctx,
		raw,
		time.Now().UTC(),
	)

	if err != nil {
		return fmt.Errorf(
			"normalization failed: %w", err,
		)
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")

	return encoder.Encode(result)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
