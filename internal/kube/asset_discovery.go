package kube

import (
	"context"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
)

var ErrAssetSnapshotChanged = errors.New(
	"workload identity changed during asset discovery",
)

type RuntimeAssetSnapshot struct {
	SchemaVersion string `json:"schema_version"`

	ClusterID       string `json:"cluster_id"`
	ClusterUID      string `json:"cluster_uid"`
	Namespace       string `json:"namespace"`
	NamespaceUID    string `json:"namespace_uid"`
	PodName         string `json:"pod_name"`
	PodUID          string `json:"pod_uid"`
	ContainerName   string `json:"container_name"`
	ContainerID     string `json:"container_id"`
	NodeName        string `json:"node_name"`
	ResourceVersion string `json:"resource_version"`

	Image   string `json:"image"`
	ImageID string `json:"image_id"`

	CapturedAt      time.Time `json:"captured_at"`
	EventObservedAt time.Time `json:"event_observed_at"`

	Posture RuntimeAssetPosture `json:"posture"`

	RiskContext risk.AssetContext `json:"risk_context"`
}

type RuntimeAssetPosture struct {
	SecurityConfiguration RuntimeSecurityConfiguration `json:"security_configuration"`

	Privileged bool `json:"privileged"`

	HostNetwork bool `json:"host_network"`
	HostPID     bool `json:"host_pid"`
	HostIPC     bool `json:"host_ipc"`

	AllowPrivilegeEscalation *bool `json:"allow_privilege_escalation"`
	ReadOnlyRootFilesystem   *bool `json:"read_only_root_filesystem"`

	ServiceAccountName string `json:"service_account_name"`

	AutomountServiceAccountToken *bool `json:"automount_service_account_token"`
}

func (v *Verifier) DiscoverRuntimeAsset(
	ctx context.Context,
	observation RuntimeObservation,
) (RuntimeAssetSnapshot, error) {

	ctx, cancel := context.WithTimeout(
		ctx,
		10*time.Second,
	)
	defer cancel()

	identity, err := v.ResolveRuntimeIdentity(
		ctx,
		observation,
	)

	if err != nil {
		return RuntimeAssetSnapshot{}, fmt.Errorf(
			"resolve asset identity: %w", err,
		)
	}

	pod, err := v.reader.GetPod(
		ctx,
		identity.Namespace,
		identity.PodName,
	)

	if err != nil {
		return RuntimeAssetSnapshot{}, fmt.Errorf(
			"read verified workload: %w", err,
		)
	}

	snapshot := RuntimeAssetSnapshot{
		SchemaVersion:   "1.1",
		ClusterID:       identity.ClusterID,
		ClusterUID:      string(identity.ClusterUID),
		Namespace:       identity.Namespace,
		NamespaceUID:    string(identity.NamespaceUID),
		PodName:         identity.PodName,
		PodUID:          string(identity.PodUID),
		ContainerName:   identity.ContainerName,
		ContainerID:     identity.ContainerID,
		NodeName:        identity.NodeName,
		ResourceVersion: identity.ResourceVersion,
		EventObservedAt: observation.ObservedAt,
	}

	snapshot, err = projectRuntimeAsset(pod, snapshot)

	if err != nil {
		return RuntimeAssetSnapshot{}, err
	}

	snapshot.CapturedAt = time.Now().UTC()

	return snapshot, nil
}

func projectRuntimeAsset(
	pod *corev1.Pod,
	snapshot RuntimeAssetSnapshot,
) (RuntimeAssetSnapshot, error) {

	if pod == nil ||
		pod.Namespace != snapshot.Namespace ||
		pod.Name != snapshot.PodName ||
		string(pod.UID) != snapshot.PodUID ||
		pod.ResourceVersion != snapshot.ResourceVersion ||
		pod.Spec.NodeName != snapshot.NodeName ||
		pod.DeletionTimestamp != nil ||
		pod.Status.Phase != corev1.PodRunning {

		return RuntimeAssetSnapshot{}, ErrAssetSnapshotChanged
	}

	if pod.Spec.OS != nil &&
		pod.Spec.OS.Name != corev1.Linux {

		return RuntimeAssetSnapshot{}, fmt.Errorf(
			"unsupported workload operating system",
		)
	}

	var container *corev1.Container

	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == snapshot.ContainerName {
			container = &pod.Spec.Containers[i]
			break
		}
	}

	if container == nil {
		return RuntimeAssetSnapshot{}, ErrAssetSnapshotChanged
	}

	var status *corev1.ContainerStatus

	for i := range pod.Status.ContainerStatuses {
		if pod.Status.ContainerStatuses[i].Name == snapshot.ContainerName {
			status = &pod.Status.ContainerStatuses[i]
			break
		}
	}

	if status == nil ||
		status.ContainerID != snapshot.ContainerID ||
		status.State.Running == nil {

		return RuntimeAssetSnapshot{}, ErrAssetSnapshotChanged
	}

	snapshot.Image = container.Image
	snapshot.ImageID = status.ImageID

	posture := RuntimeAssetPosture{
		HostNetwork: pod.Spec.HostNetwork,
		HostPID:     pod.Spec.HostPID,
		HostIPC:     pod.Spec.HostIPC,

		ServiceAccountName: pod.Spec.ServiceAccountName,

		AutomountServiceAccountToken: pod.Spec.AutomountServiceAccountToken,
	}

	if sc := container.SecurityContext; sc != nil {

		posture.Privileged =
			sc.Privileged != nil && *sc.Privileged

		posture.AllowPrivilegeEscalation =
			sc.AllowPrivilegeEscalation

		posture.ReadOnlyRootFilesystem =
			sc.ReadOnlyRootFilesystem
	}

	privileged := risk.StateNo

	if posture.Privileged {
		privileged = risk.StateYes
	}

	posture.SecurityConfiguration =
		extractRuntimeSecurityConfiguration(pod, container)

	snapshot.Posture = posture

	snapshot.RiskContext = risk.AssetContext{
		Criticality:    risk.CriticalityUnknown,
		Privileged:     privileged,
		PublicExposure: risk.StateUnknown,
		SensitiveData:  risk.StateUnknown,
	}

	return snapshot, nil
}
