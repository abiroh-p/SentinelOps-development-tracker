package kube

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type runtimeTestReader struct {
	systemNamespace *corev1.Namespace
	namespace       *corev1.Namespace
	pod             *corev1.Pod
	listCalls       int
}

func (r *runtimeTestReader) GetNamespace(
	_ context.Context,
	name string,
) (*corev1.Namespace, error) {

	if name == "kube-system" {
		return r.systemNamespace, nil
	}

	return r.namespace, nil
}

func (r *runtimeTestReader) GetPod(
	_ context.Context,
	_, _ string,
) (*corev1.Pod, error) {

	return r.pod, nil
}

func (r *runtimeTestReader) ListPods(
	_ context.Context,
	_ string,
	_ metav1.ListOptions,
) (*corev1.PodList, error) {

	r.listCalls++

	return nil, errors.New(
		"runtime resolver must not list pods",
	)
}

func newRuntimeFixture() (
	RuntimeObservation,
	*runtimeTestReader,
) {

	now := time.Now().UTC()

	containerID := strings.Repeat("a", 64)

	observation := RuntimeObservation{
		ClusterID:     "sentinelops-containment",
		ClusterUID:    "cluster-uid",
		Namespace:     "runtime-test",
		PodName:       "runtime-probe",
		NodeName:      "lab-node",
		ContainerName: "probe",
		ContainerID:   containerID,
		ObservedAt:    now.Add(-30 * time.Second),
	}

	reader := &runtimeTestReader{
		systemNamespace: &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: "kube-system",
				UID:  "cluster-uid",
			},

			Status: corev1.NamespaceStatus{
				Phase: corev1.NamespaceActive,
			},
		},

		namespace: &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: "runtime-test",
				UID:  "namespace-uid",

				CreationTimestamp: metav1.NewTime(
					now.Add(-10 * time.Minute),
				),
			},

			Status: corev1.NamespaceStatus{
				Phase: corev1.NamespaceActive,
			},
		},

		pod: &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "runtime-probe",
				Namespace:       "runtime-test",
				UID:             "pod-uid",
				ResourceVersion: "1234",

				CreationTimestamp: metav1.NewTime(
					now.Add(-5 * time.Minute),
				),
			},

			Spec: corev1.PodSpec{
				NodeName: "lab-node",

				Containers: []corev1.Container{
					{Name: "probe"},
				},
			},

			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,

				ContainerStatuses: []corev1.ContainerStatus{
					{
						Name: "probe",

						ContainerID: "containerd://" +
							containerID,

						State: corev1.ContainerState{
							Running: &corev1.ContainerStateRunning{
								StartedAt: metav1.NewTime(
									now.Add(-time.Minute),
								),
							},
						},
					},
				},
			},
		},
	}

	return observation, reader
}

func TestResolveRuntimeIdentity(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*RuntimeObservation, *runtimeTestReader)
		want   error
	}{
		{
			name: "valid observation",
		},
		{
			name: "wrong cluster ID",
			mutate: func(o *RuntimeObservation, _ *runtimeTestReader) {
				o.ClusterID = "other-cluster"
			},
			want: ErrWrongCluster,
		},
		{
			name: "wrong observed cluster UID",
			mutate: func(o *RuntimeObservation, _ *runtimeTestReader) {
				o.ClusterUID = "other-uid"
			},
			want: ErrWrongCluster,
		},
		{
			name: "wrong actual cluster UID",
			mutate: func(_ *RuntimeObservation, r *runtimeTestReader) {
				r.systemNamespace.UID = "other-uid"
			},
			want: ErrWrongCluster,
		},
		{
			name: "unauthorized namespace",
			mutate: func(o *RuntimeObservation, _ *runtimeTestReader) {
				o.Namespace = "kube-system"
			},
			want: ErrNamespaceDenied,
		},
		{
			name: "terminating namespace",
			mutate: func(_ *RuntimeObservation, r *runtimeTestReader) {
				r.namespace.Status.Phase = corev1.NamespaceTerminating
			},
			want: ErrNamespaceInactive,
		},
		{
			name: "wrong node",
			mutate: func(o *RuntimeObservation, _ *runtimeTestReader) {
				o.NodeName = "other-node"
			},
			want: ErrTargetChanged,
		},
		{
			name: "wrong container ID",
			mutate: func(o *RuntimeObservation, _ *runtimeTestReader) {
				o.ContainerID = strings.Repeat("b", 64)
			},
			want: ErrRuntimeContainerMismatch,
		},
		{
			name: "truncated container ID",
			mutate: func(o *RuntimeObservation, _ *runtimeTestReader) {
				o.ContainerID = "abc123"
			},
			want: ErrInvalidRuntimeObservation,
		},
		{
			name: "invalid container ID encoding",
			mutate: func(o *RuntimeObservation, _ *runtimeTestReader) {
				o.ContainerID = strings.Repeat("z", 64)
			},
			want: ErrInvalidRuntimeObservation,
		},
		{
			name: "container restarted",
			mutate: func(_ *RuntimeObservation, r *runtimeTestReader) {
				r.pod.Status.ContainerStatuses[0].ContainerID =
					"containerd://" + strings.Repeat("c", 64)
			},
			want: ErrRuntimeContainerMismatch,
		},
		{
			name: "missing container",
			mutate: func(o *RuntimeObservation, _ *runtimeTestReader) {
				o.ContainerName = "missing"
			},
			want: ErrContainerNotFound,
		},
		{
			name: "container not running",
			mutate: func(_ *RuntimeObservation, r *runtimeTestReader) {
				r.pod.Status.ContainerStatuses[0].State.Running = nil
			},
			want: ErrTargetNotReady,
		},
		{
			name: "terminating pod",
			mutate: func(_ *RuntimeObservation, r *runtimeTestReader) {
				now := metav1.Now()
				r.pod.DeletionTimestamp = &now
			},
			want: ErrTargetNotReady,
		},
		{
			name: "event before container startup",
			mutate: func(o *RuntimeObservation, _ *runtimeTestReader) {
				o.ObservedAt = time.Now().Add(-2 * time.Minute)
			},
			want: ErrRuntimeEventTime,
		},
		{
			name: "event before namespace creation",
			mutate: func(o *RuntimeObservation, r *runtimeTestReader) {
				r.namespace.CreationTimestamp = metav1.NewTime(
					o.ObservedAt.Add(time.Second),
				)
			},
			want: ErrRuntimeEventTime,
		},
		{
			name: "missing timestamp",
			mutate: func(o *RuntimeObservation, _ *runtimeTestReader) {
				o.ObservedAt = time.Time{}
			},
			want: ErrInvalidRuntimeObservation,
		},
		{
			name: "future timestamp",
			mutate: func(o *RuntimeObservation, _ *runtimeTestReader) {
				o.ObservedAt = time.Now().Add(time.Hour)
			},
			want: ErrRuntimeEventTime,
		},
		{
			name: "unsupported runtime",
			mutate: func(_ *RuntimeObservation, r *runtimeTestReader) {
				r.pod.Status.ContainerStatuses[0].ContainerID =
					"cri-o://" + strings.Repeat("a", 64)
			},
			want: ErrRuntimeContainerMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			observation, reader := newRuntimeFixture()

			if tt.mutate != nil {
				tt.mutate(&observation, reader)
			}

			verifier, err := NewVerifier(
				reader,
				Binding{
					ClusterID: "sentinelops-containment",

					SystemNamespaceUID: "cluster-uid",

					AllowedNamespaces: []string{
						"runtime-test",
					},
				},
			)

			if err != nil {
				t.Fatal(err)
			}

			result, err := verifier.ResolveRuntimeIdentity(
				context.Background(),
				observation,
			)

			if !errors.Is(err, tt.want) {
				t.Fatalf(
					"got error %v, expected %v",
					err, tt.want,
				)
			}

			if reader.listCalls != 0 {
				t.Fatal("unexpected pod listing")
			}

			if tt.want != nil {
				if result.PodUID != "" {
					t.Fatal(
						"failed lookup returned a pod UID",
					)
				}

				return
			}

			if result.PodUID != "pod-uid" ||
				result.NamespaceUID != "namespace-uid" ||
				result.ClusterUID != "cluster-uid" ||
				result.NodeName != "lab-node" ||
				result.ContainerName != "probe" ||
				result.ContainerID != reader.pod.Status.ContainerStatuses[0].ContainerID ||
				result.VerifiedAt.IsZero() ||
				result.ContainerStartedAt.IsZero() ||
				!result.ObservedAt.Equal(observation.ObservedAt) {

				t.Fatalf(
					"unexpected identity: %+v",
					result,
				)
			}
		})
	}
}
