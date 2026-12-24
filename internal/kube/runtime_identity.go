package kube

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"
)

var (
	ErrInvalidRuntimeObservation = errors.New(
		"invalid runtime observation",
	)

	ErrRuntimeContainerMismatch = errors.New(
		"runtime container identity mismatch",
	)

	ErrRuntimeEventTime = errors.New(
		"runtime event timestamp is incompatible with current workload",
	)
)

const runtimeClockTolerance = 5 * time.Second

// RuntimeObservation contains workload identifiers reported
// by a runtime telemetry source.
type RuntimeObservation struct {
	ClusterID     string
	ClusterUID    string
	Namespace     string
	PodName       string
	NodeName      string
	ContainerName string
	ContainerID   string
	ObservedAt    time.Time
}

// RuntimeIdentity describes a matching Kubernetes workload
// at the time of the identity lookup.
//
// It does not authenticate the originating telemetry sensor
// or authorize remediation.
type RuntimeIdentity struct {
	VerifiedTarget

	ClusterUID         string    `json:"cluster_uid"`
	NodeName           string    `json:"node_name"`
	ContainerID        string    `json:"container_id"`
	ContainerStartedAt time.Time `json:"container_started_at"`
	ObservedAt         time.Time `json:"observed_at"`
}

func validRuntimeContainerID(id string) bool {
	if len(id) != 64 ||
		id != strings.ToLower(id) {
		return false
	}

	_, err := hex.DecodeString(id)

	return err == nil
}

func (o RuntimeObservation) validate() error {
	if strings.TrimSpace(o.ClusterID) == "" ||
		strings.TrimSpace(o.ClusterUID) == "" ||
		len(validation.IsDNS1123Label(o.Namespace)) != 0 ||
		len(validation.IsDNS1123Subdomain(o.PodName)) != 0 ||
		len(validation.IsDNS1123Subdomain(o.NodeName)) != 0 ||
		len(validation.IsDNS1123Label(o.ContainerName)) != 0 ||
		!validRuntimeContainerID(o.ContainerID) ||
		o.ObservedAt.IsZero() {

		return ErrInvalidRuntimeObservation
	}

	if o.ObservedAt.After(
		time.Now().UTC().Add(runtimeClockTolerance),
	) {
		return ErrRuntimeEventTime
	}

	return nil
}

// ResolveRuntimeIdentity associates telemetry with a current
// Kubernetes container using exact workload identity checks.
func (v *Verifier) ResolveRuntimeIdentity(
	ctx context.Context,
	observation RuntimeObservation,
) (RuntimeIdentity, error) {

	var empty RuntimeIdentity

	if err := observation.validate(); err != nil {
		return empty, err
	}

	if observation.ClusterID != v.clusterID ||
		observation.ClusterUID != v.systemNamespaceUID {

		return empty, ErrWrongCluster
	}

	if _, allowed :=
		v.allowedNamespaces[observation.Namespace]; !allowed {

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

	systemNamespace, err := v.reader.GetNamespace(
		ctx,
		"kube-system",
	)

	if err != nil {
		return empty, fmt.Errorf(
			"verify runtime cluster: %w", err,
		)
	}

	if systemNamespace == nil ||
		systemNamespace.Name != "kube-system" ||
		string(systemNamespace.UID) != v.systemNamespaceUID ||
		systemNamespace.DeletionTimestamp != nil ||
		systemNamespace.Status.Phase != corev1.NamespaceActive {

		return empty, ErrWrongCluster
	}

	namespace, err := v.reader.GetNamespace(
		ctx,
		observation.Namespace,
	)

	if err != nil {
		return empty, fmt.Errorf(
			"retrieve runtime namespace: %w", err,
		)
	}

	if namespace == nil ||
		namespace.Name != observation.Namespace ||
		namespace.UID == "" ||
		namespace.DeletionTimestamp != nil ||
		namespace.Status.Phase != corev1.NamespaceActive {

		return empty, ErrNamespaceInactive
	}

	pod, err := v.reader.GetPod(
		ctx,
		observation.Namespace,
		observation.PodName,
	)

	if apierrors.IsNotFound(err) {
		return empty, ErrTargetNotFound
	}

	if err != nil {
		return empty, fmt.Errorf(
			"retrieve runtime pod: %w", err,
		)
	}

	if pod == nil ||
		pod.Name != observation.PodName ||
		pod.Namespace != observation.Namespace ||
		pod.UID == "" ||
		pod.Spec.NodeName != observation.NodeName {

		return empty, ErrTargetChanged
	}

	if pod.DeletionTimestamp != nil ||
		pod.Status.Phase != corev1.PodRunning ||
		pod.ResourceVersion == "" {

		return empty, ErrTargetNotReady
	}

	containerFound := false

	for _, container := range pod.Spec.Containers {
		if container.Name == observation.ContainerName {
			containerFound = true
			break
		}
	}

	if !containerFound {
		return empty, ErrContainerNotFound
	}

	for _, status := range pod.Status.ContainerStatuses {
		if status.Name != observation.ContainerName {
			continue
		}

		// The initial implementation explicitly supports
		// our containerd-based Kubernetes lab.
		if status.ContainerID !=
			"containerd://"+observation.ContainerID {

			return empty, ErrRuntimeContainerMismatch
		}

		if status.State.Running == nil ||
			status.State.Running.StartedAt.IsZero() {

			return empty, ErrTargetNotReady
		}

		startedAt := status.State.Running.StartedAt.Time

		if namespace.CreationTimestamp.IsZero() ||
			pod.CreationTimestamp.IsZero() ||
			observation.ObservedAt.Before(
				namespace.CreationTimestamp.Time,
			) ||
			observation.ObservedAt.Before(
				pod.CreationTimestamp.Time,
			) ||
			observation.ObservedAt.Before(startedAt) {

			return empty, ErrRuntimeEventTime
		}

		if err := ctx.Err(); err != nil {
			return empty, err
		}

		return RuntimeIdentity{
			VerifiedTarget: VerifiedTarget{
				ClusterID:       v.clusterID,
				Namespace:       namespace.Name,
				NamespaceUID:    string(namespace.UID),
				PodName:         pod.Name,
				PodUID:          string(pod.UID),
				ContainerName:   status.Name,
				ResourceVersion: pod.ResourceVersion,
				VerifiedAt:      time.Now().UTC(),
			},

			ClusterUID:         v.systemNamespaceUID,
			NodeName:           pod.Spec.NodeName,
			ContainerID:        status.ContainerID,
			ContainerStartedAt: startedAt.UTC(),
			ObservedAt:         observation.ObservedAt.UTC(),
		}, nil
	}

	return empty, ErrContainerNotFound
}
