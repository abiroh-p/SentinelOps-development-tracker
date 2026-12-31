package kube

import (
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
)

func runtimeAssetTestFixture() (
	*corev1.Pod,
	RuntimeAssetSnapshot,
) {

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "runtime-probe",
			Namespace:       "runtime-test",
			UID:             "test-pod-uid",
			ResourceVersion: "100",
		},

		Spec: corev1.PodSpec{
			NodeName:           "test-node",
			ServiceAccountName: "default",

			Containers: []corev1.Container{
				{
					Name:  "probe",
					Image: "busybox:1.37.0",
				},
			},
		},

		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,

			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name:        "probe",
					ContainerID: "containerd://test-container",
					ImageID:     "test-image-id",

					State: corev1.ContainerState{
						Running: &corev1.ContainerStateRunning{},
					},
				},
			},
		},
	}

	snapshot := RuntimeAssetSnapshot{
		SchemaVersion:   "1.0",
		ClusterID:       "sentinelops-containment",
		ClusterUID:      "test-cluster-uid",
		Namespace:       "runtime-test",
		NamespaceUID:    "test-namespace-uid",
		PodName:         "runtime-probe",
		PodUID:          "test-pod-uid",
		ContainerName:   "probe",
		ContainerID:     "containerd://test-container",
		NodeName:        "test-node",
		ResourceVersion: "100",
	}

	return pod, snapshot
}

func TestRuntimeAssetDefaultConfiguration(t *testing.T) {

	pod, snapshot := runtimeAssetTestFixture()

	result, err := projectRuntimeAsset(pod, snapshot)

	if err != nil {
		t.Fatal(err)
	}

	if result.RiskContext.Privileged != risk.StateNo {
		t.Fatal("expected non-privileged configuration")
	}

	if result.RiskContext.Criticality != risk.CriticalityUnknown ||
		result.RiskContext.PublicExposure != risk.StateUnknown ||
		result.RiskContext.SensitiveData != risk.StateUnknown {

		t.Fatal("unknown business context was incorrectly inferred")
	}

	if result.Image != "busybox:1.37.0" {
		t.Fatal("incorrect image")
	}

	if result.Posture.AllowPrivilegeEscalation != nil {
		t.Fatal("unexpected inferred privilege escalation setting")
	}
}

func TestRuntimeAssetPrivilegedConfiguration(t *testing.T) {

	pod, snapshot := runtimeAssetTestFixture()

	privileged := true

	pod.Spec.Containers[0].SecurityContext =
		&corev1.SecurityContext{
			Privileged: &privileged,
		}

	result, err := projectRuntimeAsset(pod, snapshot)

	if err != nil {
		t.Fatal(err)
	}

	if result.RiskContext.Privileged != risk.StateYes {
		t.Fatal("expected privileged context")
	}
}

func TestRuntimeAssetRejectChangedIdentity(t *testing.T) {

	tests := []struct {
		name   string
		mutate func(*corev1.Pod)
	}{
		{
			name: "pod UID changed",
			mutate: func(p *corev1.Pod) {
				p.UID = "replacement-pod"
			},
		},
		{
			name: "resource version changed",
			mutate: func(p *corev1.Pod) {
				p.ResourceVersion = "101"
			},
		},
		{
			name: "container restarted",
			mutate: func(p *corev1.Pod) {
				p.Status.ContainerStatuses[0].ContainerID =
					"containerd://replacement"
			},
		},
		{
			name: "container stopped",
			mutate: func(p *corev1.Pod) {
				p.Status.ContainerStatuses[0].State.Running = nil
			},
		},
		{
			name: "pod not running",
			mutate: func(p *corev1.Pod) {
				p.Status.Phase = corev1.PodPending
			},
		},
		{
			name: "container missing",
			mutate: func(p *corev1.Pod) {
				p.Spec.Containers = nil
			},
		},
		{
			name: "wrong node",
			mutate: func(p *corev1.Pod) {
				p.Spec.NodeName = "different-node"
			},
		},
	}

	for _, tt := range tests {

		t.Run(tt.name, func(t *testing.T) {

			pod, snapshot := runtimeAssetTestFixture()

			tt.mutate(pod)

			_, err := projectRuntimeAsset(pod, snapshot)

			if !errors.Is(err, ErrAssetSnapshotChanged) {
				t.Fatalf(
					"expected identity rejection, got %v",
					err,
				)
			}
		})
	}
}
