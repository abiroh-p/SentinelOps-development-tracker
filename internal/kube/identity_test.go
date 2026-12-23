package kube

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
)

type fakeReader struct {
	namespaces map[string]*corev1.Namespace
	pages      map[string]*corev1.PodList
	pod        *corev1.Pod
	listErr    error
}

func (f *fakeReader) GetNamespace(
	ctx context.Context,
	name string,
) (*corev1.Namespace, error) {

	namespace, exists := f.namespaces[name]

	if !exists {
		return nil, errors.New("namespace not found")
	}

	return namespace, nil
}

func (f *fakeReader) ListPods(
	ctx context.Context,
	namespace string,
	options metav1.ListOptions,
) (*corev1.PodList, error) {

	if f.listErr != nil {
		return nil, f.listErr
	}

	page, exists := f.pages[options.Continue]

	if !exists {
		return nil, errors.New("unexpected continuation token")
	}

	return page, nil
}

func (f *fakeReader) GetPod(
	ctx context.Context,
	namespace string,
	name string,
) (*corev1.Pod, error) {

	return f.pod, nil
}

func newFakeReader() *fakeReader {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "payment-api",
			Namespace:       "payments",
			UID:             "pod-uid-001",
			ResourceVersion: "42",
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "payment-api"},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name: "payment-api",
					State: corev1.ContainerState{
						Running: &corev1.ContainerStateRunning{},
					},
				},
			},
		},
	}

	return &fakeReader{
		namespaces: map[string]*corev1.Namespace{
			"kube-system": {
				ObjectMeta: metav1.ObjectMeta{
					Name: "kube-system",
					UID:  "system-namespace-uid",
				},
			},
			"payments": {
				ObjectMeta: metav1.ObjectMeta{
					Name: "payments",
					UID:  "payments-namespace-uid",
				},
				Status: corev1.NamespaceStatus{
					Phase: corev1.NamespaceActive,
				},
			},
		},
		pages: map[string]*corev1.PodList{
			"": {
				Items: []corev1.Pod{
					*pod.DeepCopy(),
				},
			},
		},
		pod: pod,
	}
}

func TestVerifyWorkload(t *testing.T) {
	backendError := errors.New(
		"Kubernetes API unavailable",
	)

	tests := []struct {
		name    string
		modify  func(*fakeReader, *policy.Target)
		wantErr error
	}{
		{
			name: "valid workload",
		},
		{
			name: "incorrect cluster ID",
			modify: func(f *fakeReader, target *policy.Target) {
				target.ClusterID = "other-cluster"
			},
			wantErr: ErrWrongCluster,
		},
		{
			name: "incorrect cluster identity anchor",
			modify: func(f *fakeReader, target *policy.Target) {
				f.namespaces["kube-system"].UID = "other-system-uid"
			},
			wantErr: ErrWrongCluster,
		},
		{
			name: "unauthorized namespace",
			modify: func(f *fakeReader, target *policy.Target) {
				target.Namespace = "default"
			},
			wantErr: ErrNamespaceDenied,
		},
		{
			name: "protected namespace",
			modify: func(f *fakeReader, target *policy.Target) {
				target.Namespace = "kube-system"
			},
			wantErr: ErrNamespaceDenied,
		},
		{
			name: "terminating namespace",
			modify: func(f *fakeReader, target *policy.Target) {
				f.namespaces["payments"].Status.Phase =
					corev1.NamespaceTerminating
			},
			wantErr: ErrNamespaceInactive,
		},
		{
			name: "missing pod UID",
			modify: func(f *fakeReader, target *policy.Target) {
				target.PodUID = ""
			},
			wantErr: ErrInvalidTarget,
		},
		{
			name: "pod does not exist",
			modify: func(f *fakeReader, target *policy.Target) {
				f.pages[""].Items = nil
			},
			wantErr: ErrTargetNotFound,
		},
		{
			name: "pod replacement after lookup",
			modify: func(f *fakeReader, target *policy.Target) {
				f.pod.UID = "replacement-pod-uid"
			},
			wantErr: ErrTargetChanged,
		},
		{
			name: "pod terminating",
			modify: func(f *fakeReader, target *policy.Target) {
				now := metav1.Now()
				f.pod.DeletionTimestamp = &now
			},
			wantErr: ErrTargetNotReady,
		},
		{
			name: "pod not running",
			modify: func(f *fakeReader, target *policy.Target) {
				f.pod.Status.Phase = corev1.PodPending
			},
			wantErr: ErrTargetNotReady,
		},
		{
			name: "container not present",
			modify: func(f *fakeReader, target *policy.Target) {
				target.ContainerName = "unknown-container"
			},
			wantErr: ErrContainerNotFound,
		},
		{
			name: "container not running",
			modify: func(f *fakeReader, target *policy.Target) {
				f.pod.Status.ContainerStatuses = nil
			},
			wantErr: ErrTargetNotReady,
		},
		{
			name: "API unavailable",
			modify: func(f *fakeReader, target *policy.Target) {
				f.listErr = backendError
			},
			wantErr: backendError,
		},
		{
			name: "paginated workload lookup",
			modify: func(f *fakeReader, target *policy.Target) {
				f.pages["next"] = f.pages[""]

				f.pages[""] = &corev1.PodList{
					ListMeta: metav1.ListMeta{
						Continue: "next",
					},
				}
			},
		},
		{
			name: "pagination fails closed",
			modify: func(f *fakeReader, target *policy.Target) {
				page := &corev1.PodList{
					ListMeta: metav1.ListMeta{
						Continue: "next",
					},
				}

				f.pages[""] = page
				f.pages["next"] = page
			},
			wantErr: ErrLookupLimit,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := newFakeReader()

			target := policy.Target{
				ClusterID:     "sentinelops-lab",
				Namespace:     "payments",
				PodUID:        "pod-uid-001",
				ContainerName: "payment-api",
			}

			if tt.modify != nil {
				tt.modify(reader, &target)
			}

			verifier, err := NewVerifier(
				reader,
				Binding{
					ClusterID:          "sentinelops-lab",
					SystemNamespaceUID: "system-namespace-uid",
					AllowedNamespaces:  []string{"payments"},
				},
			)

			if err != nil {
				t.Fatal(err)
			}

			verified, err := verifier.Verify(
				context.Background(),
				target,
			)

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf(
						"expected %v, got %v",
						tt.wantErr,
						err,
					)
				}

				if verified.PodUID != "" {
					t.Fatal("failed verification returned a target")
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if verified.PodUID != target.PodUID ||
				verified.PodName != "payment-api" ||
				verified.ContainerName != target.ContainerName ||
				verified.NamespaceUID != "payments-namespace-uid" ||
				verified.ResourceVersion != "42" {

				t.Fatalf(
					"unexpected verified target: %+v",
					verified,
				)
			}
		})
	}
}

func TestInvalidClusterBinding(t *testing.T) {
	_, err := NewVerifier(
		newFakeReader(),
		Binding{
			ClusterID:          "sentinelops-lab",
			SystemNamespaceUID: "system-namespace-uid",
			AllowedNamespaces:  []string{"kube-system"},
		},
	)

	if !errors.Is(err, ErrInvalidBinding) {
		t.Fatalf(
			"expected invalid cluster binding, got %v",
			err,
		)
	}
}

func TestExplicitKubeconfigRequired(t *testing.T) {
	_, err := NewFromKubeconfig(
		"",
		"",
		Binding{},
	)

	if err == nil {
		t.Fatal("expected explicit kubeconfig requirement")
	}
}
