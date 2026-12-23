package kube

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
)

var (
	ErrInvalidBinding    = errors.New("invalid cluster binding")
	ErrInvalidTarget     = errors.New("invalid workload target")
	ErrWrongCluster      = errors.New("cluster identity mismatch")
	ErrNamespaceDenied   = errors.New("namespace is not authorized")
	ErrNamespaceInactive = errors.New("namespace is not active")
	ErrTargetNotFound    = errors.New("target pod not found")
	ErrTargetChanged     = errors.New("target pod identity changed")
	ErrTargetNotReady    = errors.New("target workload is not running")
	ErrContainerNotFound = errors.New("target container not found")
	ErrLookupLimit       = errors.New("pod lookup limit exceeded")
)

const (
	pageSize = 100
	maxPages = 10
)

type Binding struct {
	ClusterID          string
	SystemNamespaceUID string
	AllowedNamespaces  []string
}

// Reader deliberately exposes only read operations.
type Reader interface {
	GetNamespace(
		context.Context,
		string,
	) (*corev1.Namespace, error)

	ListPods(
		context.Context,
		string,
		metav1.ListOptions,
	) (*corev1.PodList, error)

	GetPod(
		context.Context,
		string,
		string,
	) (*corev1.Pod, error)
}

type VerifiedTarget struct {
	ClusterID       string    `json:"cluster_id"`
	Namespace       string    `json:"namespace"`
	NamespaceUID    string    `json:"namespace_uid"`
	PodName         string    `json:"pod_name"`
	PodUID          string    `json:"pod_uid"`
	ContainerName   string    `json:"container_name"`
	ResourceVersion string    `json:"resource_version"`
	VerifiedAt      time.Time `json:"verified_at"`
}

type Verifier struct {
	reader             Reader
	clusterID          string
	systemNamespaceUID string
	allowedNamespaces  map[string]struct{}
}

func NewVerifier(
	reader Reader,
	binding Binding,
) (*Verifier, error) {

	if reader == nil ||
		strings.TrimSpace(binding.ClusterID) == "" ||
		strings.TrimSpace(binding.SystemNamespaceUID) == "" ||
		len(binding.AllowedNamespaces) == 0 {

		return nil, ErrInvalidBinding
	}

	allowed := make(map[string]struct{})

	for _, namespace := range binding.AllowedNamespaces {
		if strings.TrimSpace(namespace) == "" ||
			namespace != strings.TrimSpace(namespace) ||
			protectedNamespace(namespace) {

			return nil, ErrInvalidBinding
		}

		allowed[namespace] = struct{}{}
	}

	return &Verifier{
		reader:             reader,
		clusterID:          binding.ClusterID,
		systemNamespaceUID: binding.SystemNamespaceUID,
		allowedNamespaces:  allowed,
	}, nil
}

func protectedNamespace(namespace string) bool {
	switch namespace {
	case "kube-system",
		"kube-public",
		"kube-node-lease",
		"sentinelops-system":
		return true
	default:
		return false
	}
}

func (v *Verifier) Verify(
	ctx context.Context,
	target policy.Target,
) (VerifiedTarget, error) {

	var empty VerifiedTarget

	if strings.TrimSpace(target.ClusterID) == "" ||
		strings.TrimSpace(target.Namespace) == "" ||
		strings.TrimSpace(target.PodUID) == "" ||
		strings.TrimSpace(target.ContainerName) == "" {

		return empty, ErrInvalidTarget
	}

	if target.ClusterID != v.clusterID {
		return empty, ErrWrongCluster
	}

	if _, allowed := v.allowedNamespaces[target.Namespace]; !allowed {
		return empty, ErrNamespaceDenied
	}

	ctx, cancel := context.WithTimeout(
		ctx,
		5*time.Second,
	)
	defer cancel()

	if err := ctx.Err(); err != nil {
		return empty, err
	}

	// Verify the preconfigured cluster identity anchor.
	systemNamespace, err := v.reader.GetNamespace(
		ctx,
		"kube-system",
	)

	if err != nil {
		return empty, fmt.Errorf(
			"verify cluster identity: %w", err,
		)
	}

	if systemNamespace == nil ||
		systemNamespace.Name != "kube-system" ||
		string(systemNamespace.UID) != v.systemNamespaceUID ||
		systemNamespace.DeletionTimestamp != nil {

		return empty, ErrWrongCluster
	}

	namespace, err := v.reader.GetNamespace(
		ctx,
		target.Namespace,
	)

	if err != nil {
		return empty, fmt.Errorf(
			"retrieve target namespace: %w", err,
		)
	}

	if namespace == nil ||
		namespace.Name != target.Namespace ||
		namespace.UID == "" ||
		namespace.DeletionTimestamp != nil ||
		namespace.Status.Phase != corev1.NamespaceActive {

		return empty, ErrNamespaceInactive
	}

	// The incident currently stores the pod UID, not its name.
	continuation := ""

	for page := 0; page < maxPages; page++ {
		pods, err := v.reader.ListPods(
			ctx,
			target.Namespace,
			metav1.ListOptions{
				Limit:    pageSize,
				Continue: continuation,
			},
		)

		if err != nil {
			return empty, fmt.Errorf(
				"list target namespace pods: %w", err,
			)
		}

		if pods == nil {
			return empty, errors.New("empty Kubernetes list response")
		}

		for _, pod := range pods.Items {
			if string(pod.UID) != target.PodUID {
				continue
			}

			if pod.Namespace != target.Namespace ||
				pod.Name == "" {

				return empty, ErrTargetChanged
			}

			// Re-fetch the selected pod to detect replacement.
			return v.verifyCurrentPod(
				ctx,
				target,
				string(namespace.UID),
				pod.Name,
			)
		}

		if pods.Continue == "" {
			return empty, ErrTargetNotFound
		}

		if pods.Continue == continuation {
			return empty, ErrLookupLimit
		}

		continuation = pods.Continue
	}

	return empty, ErrLookupLimit
}

func (v *Verifier) verifyCurrentPod(
	ctx context.Context,
	target policy.Target,
	namespaceUID string,
	podName string,
) (VerifiedTarget, error) {

	var empty VerifiedTarget

	pod, err := v.reader.GetPod(
		ctx,
		target.Namespace,
		podName,
	)

	if apierrors.IsNotFound(err) {
		return empty, ErrTargetChanged
	}

	if err != nil {
		return empty, fmt.Errorf(
			"retrieve current pod: %w", err,
		)
	}

	if pod == nil ||
		pod.Name != podName ||
		pod.Namespace != target.Namespace ||
		string(pod.UID) != target.PodUID {

		return empty, ErrTargetChanged
	}

	if pod.DeletionTimestamp != nil ||
		pod.Status.Phase != corev1.PodRunning ||
		pod.ResourceVersion == "" {

		return empty, ErrTargetNotReady
	}

	containerFound := false

	for _, container := range pod.Spec.Containers {
		if container.Name == target.ContainerName {
			containerFound = true
			break
		}
	}

	if !containerFound {
		return empty, ErrContainerNotFound
	}

	containerRunning := false

	for _, status := range pod.Status.ContainerStatuses {
		if status.Name == target.ContainerName &&
			status.State.Running != nil {

			containerRunning = true
			break
		}
	}

	if !containerRunning {
		return empty, ErrTargetNotReady
	}

	return VerifiedTarget{
		ClusterID:       target.ClusterID,
		Namespace:       target.Namespace,
		NamespaceUID:    namespaceUID,
		PodName:         pod.Name,
		PodUID:          string(pod.UID),
		ContainerName:   target.ContainerName,
		ResourceVersion: pod.ResourceVersion,
		VerifiedAt:      time.Now().UTC(),
	}, nil
}
