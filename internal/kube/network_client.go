package kube

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/clientcmd"
)

var ciliumEndpointGVR = schema.GroupVersionResource{
	Group:    "cilium.io",
	Version:  "v2",
	Resource: "ciliumendpoints",
}

type networkKubernetesReader struct {
	*kubernetesReader
	endpoints dynamic.Interface
}

func (r *networkKubernetesReader) GetCiliumEndpoint(
	ctx context.Context,
	namespace string,
	name string,
) (*unstructured.Unstructured, error) {

	return r.endpoints.
		Resource(ciliumEndpointGVR).
		Namespace(namespace).
		Get(ctx, name, metav1.GetOptions{})
}

func NewNetworkFromKubeconfig(
	kubeconfigPath string,
	contextName string,
	binding Binding,
) (*NetworkVerifier, error) {

	if strings.TrimSpace(kubeconfigPath) == "" ||
		strings.TrimSpace(contextName) == "" {

		return nil, errors.New(
			"explicit kubeconfig and context required",
		)
	}

	config, err := clientcmd.
		NewNonInteractiveDeferredLoadingClientConfig(
			&clientcmd.ClientConfigLoadingRules{
				ExplicitPath: kubeconfigPath,
			},
			&clientcmd.ConfigOverrides{
				CurrentContext: contextName,
			},
		).ClientConfig()

	if err != nil {
		return nil, fmt.Errorf("load network reader configuration: %w", err)
	}

	endpoint, err := url.Parse(config.Host)

	if err != nil ||
		endpoint.Scheme != "https" ||
		endpoint.Host == "" ||
		config.TLSClientConfig.Insecure {

		return nil, errors.New(
			"verified HTTPS Kubernetes endpoint required",
		)
	}

	if config.TLSClientConfig.CAFile == "" &&
		len(config.TLSClientConfig.CAData) == 0 {

		return nil, errors.New("explicit Kubernetes CA required")
	}

	config.Timeout = 3 * time.Second
	config.QPS = 5
	config.Burst = 10
	config.UserAgent = "sentinelops-network-verifier/1.0"

	core, err := coreclient.NewForConfig(config)

	if err != nil {
		return nil, fmt.Errorf("initialize core reader: %w", err)
	}

	endpoints, err := dynamic.NewForConfig(config)

	if err != nil {
		return nil, fmt.Errorf("initialize endpoint reader: %w", err)
	}

	return NewNetworkVerifier(
		&networkKubernetesReader{
			kubernetesReader: &kubernetesReader{
				client: core,
			},
			endpoints: endpoints,
		},
		binding,
	)
}
