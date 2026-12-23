package kube

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/clientcmd"
)

type kubernetesReader struct {
	client coreclient.CoreV1Interface
}

func (r *kubernetesReader) GetNamespace(
	ctx context.Context,
	name string,
) (*corev1.Namespace, error) {

	return r.client.Namespaces().Get(
		ctx,
		name,
		metav1.GetOptions{},
	)
}

func (r *kubernetesReader) ListPods(
	ctx context.Context,
	namespace string,
	options metav1.ListOptions,
) (*corev1.PodList, error) {

	return r.client.Pods(namespace).List(
		ctx,
		options,
	)
}

func (r *kubernetesReader) GetPod(
	ctx context.Context,
	namespace string,
	name string,
) (*corev1.Pod, error) {

	return r.client.Pods(namespace).Get(
		ctx,
		name,
		metav1.GetOptions{},
	)
}

func NewFromKubeconfig(
	kubeconfigPath string,
	contextName string,
	binding Binding,
) (*Verifier, error) {

	if strings.TrimSpace(kubeconfigPath) == "" ||
		strings.TrimSpace(contextName) == "" {

		return nil, errors.New(
			"explicit kubeconfig path and context are required",
		)
	}

	loadingRules := &clientcmd.ClientConfigLoadingRules{
		ExplicitPath: kubeconfigPath,
	}

	overrides := &clientcmd.ConfigOverrides{
		CurrentContext: contextName,
	}

	config, err := clientcmd.
		NewNonInteractiveDeferredLoadingClientConfig(
			loadingRules,
			overrides,
		).ClientConfig()

	if err != nil {
		return nil, fmt.Errorf(
			"load Kubernetes client configuration: %w", err,
		)
	}

	endpoint, err := url.Parse(config.Host)

	if err != nil ||
		endpoint.Scheme != "https" ||
		endpoint.Host == "" ||
		config.TLSClientConfig.Insecure {

		return nil, errors.New(
			"verified HTTPS Kubernetes endpoint is required",
		)
	}

	config.Timeout = 3 * time.Second
	config.QPS = 5
	config.Burst = 10

	config.UserAgent = "sentinelops-workload-verifier/1.0"

	client, err := coreclient.NewForConfig(config)

	if err != nil {
		return nil, fmt.Errorf(
			"initialize Kubernetes client: %w", err,
		)
	}

	return NewVerifier(
		&kubernetesReader{
			client: client,
		},
		binding,
	)
}
