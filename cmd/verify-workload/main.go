package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
)

func run() error {
	kubeconfig := flag.String(
		"kubeconfig",
		"",
		"Path to the trusted read-only kubeconfig",
	)

	contextName := flag.String(
		"context",
		"",
		"Kubernetes context",
	)

	clusterUID := flag.String(
		"system-namespace-uid",
		"",
		"Expected kube-system namespace UID",
	)

	clusterID := flag.String(
		"cluster-id",
		"sentinelops-lab",
		"Target cluster ID",
	)

	namespace := flag.String(
		"namespace",
		"payments",
		"Target namespace",
	)

	podUID := flag.String(
		"pod-uid",
		"",
		"Target pod UID",
	)

	container := flag.String(
		"container",
		"payment-api",
		"Target container name",
	)

	flag.Parse()

	verifier, err := kube.NewFromKubeconfig(
		*kubeconfig,
		*contextName,
		kube.Binding{
			ClusterID:          "sentinelops-lab",
			SystemNamespaceUID: *clusterUID,
			AllowedNamespaces:  []string{"payments"},
		},
	)

	if err != nil {
		return fmt.Errorf(
			"initialize verifier: %w", err,
		)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()

	result, err := verifier.Verify(
		ctx,
		policy.Target{
			ClusterID:     *clusterID,
			Namespace:     *namespace,
			PodUID:        *podUID,
			ContainerName: *container,
		},
	)

	if err != nil {
		return fmt.Errorf(
			"verification denied: %w", err,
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
