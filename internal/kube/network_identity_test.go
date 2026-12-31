package kube

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

func networkFixture() (
	*corev1.Pod,
	*unstructured.Unstructured,
	NetworkEndpointObservation,
	time.Time,
) {

	created := metav1.NewTime(
		time.Now().UTC().Add(-time.Hour).Truncate(time.Second),
	)

	observedAt := time.Now().UTC().Add(-time.Second)

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "probe",
			Namespace:         "containment-test",
			UID:               types.UID("pod-uid-001"),
			ResourceVersion:   "100",
			CreationTimestamp: created,
		},
		Spec: corev1.PodSpec{
			NodeName: "lab-node",
		},
		Status: corev1.PodStatus{
			Phase:     corev1.PodRunning,
			HostIP:    "172.19.0.3",
			StartTime: &created,
			PodIPs: []corev1.PodIP{
				{IP: "10.210.0.175"},
			},
		},
	}

	endpoint := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"status": map[string]interface{}{
				"id":    int64(57),
				"state": "ready",
				"identity": map[string]interface{}{
					"id": int64(2729),
				},
				"networking": map[string]interface{}{
					"node": "172.19.0.3",
					"addressing": []interface{}{
						map[string]interface{}{
							"ipv4": "10.210.0.175",
						},
					},
				},
			},
		},
	}

	endpoint.SetName("probe")
	endpoint.SetNamespace("containment-test")
	endpoint.SetUID(types.UID("endpoint-uid-001"))
	endpoint.SetResourceVersion("101")
	endpoint.SetCreationTimestamp(created)

	endpoint.SetOwnerReferences(
		[]metav1.OwnerReference{
			{
				APIVersion: "v1",
				Kind:       "Pod",
				Name:       pod.Name,
				UID:        pod.UID,
			},
		},
	)

	observation := NetworkEndpointObservation{
		Namespace:        "containment-test",
		PodName:          "probe",
		IP:               "10.210.0.175",
		EndpointID:       57,
		SecurityIdentity: 2729,
	}

	return pod, endpoint, observation, observedAt
}

func TestNetworkEndpointIdentity(t *testing.T) {

	pod, endpoint, observation, observedAt := networkFixture()

	err := verifyNetworkEndpoint(
		pod,
		endpoint,
		observation,
		"lab-node",
		observedAt,
	)

	if err != nil {
		t.Fatal(err)
	}
}

func TestNetworkEndpointRejections(t *testing.T) {

	tests := []struct {
		name   string
		change func(
			*corev1.Pod,
			*unstructured.Unstructured,
			*NetworkEndpointObservation,
		)
	}{
		{
			name: "incorrect endpoint ID",
			change: func(p *corev1.Pod, e *unstructured.Unstructured, o *NetworkEndpointObservation) {
				o.EndpointID = 999
			},
		},
		{
			name: "incorrect security identity",
			change: func(p *corev1.Pod, e *unstructured.Unstructured, o *NetworkEndpointObservation) {
				o.SecurityIdentity = 999
			},
		},
		{
			name: "incorrect workload IP",
			change: func(p *corev1.Pod, e *unstructured.Unstructured, o *NetworkEndpointObservation) {
				o.IP = "10.210.0.99"
			},
		},
		{
			name: "incorrect Pod ownership",
			change: func(p *corev1.Pod, e *unstructured.Unstructured, o *NetworkEndpointObservation) {
				p.UID = types.UID("replacement-pod")
			},
		},
		{
			name: "different node",
			change: func(p *corev1.Pod, e *unstructured.Unstructured, o *NetworkEndpointObservation) {
				p.Spec.NodeName = "other-node"
			},
		},
		{
			name: "host network workload",
			change: func(p *corev1.Pod, e *unstructured.Unstructured, o *NetworkEndpointObservation) {
				p.Spec.HostNetwork = true
			},
		},
		{
			name: "missing owner",
			change: func(p *corev1.Pod, e *unstructured.Unstructured, o *NetworkEndpointObservation) {
				e.SetOwnerReferences(nil)
			},
		},
		{
			name: "incorrect endpoint node IP",
			change: func(p *corev1.Pod, e *unstructured.Unstructured, o *NetworkEndpointObservation) {
				p.Status.HostIP = "172.19.0.10"
			},
		},
	}

	for _, tt := range tests {

		t.Run(tt.name, func(t *testing.T) {

			pod, endpoint, observation, observedAt := networkFixture()

			tt.change(pod, endpoint, &observation)

			if err := verifyNetworkEndpoint(
				pod,
				endpoint,
				observation,
				"lab-node",
				observedAt,
			); err == nil {

				t.Fatal("invalid network identity accepted")
			}
		})
	}
}

func TestNetworkObservationFreshness(t *testing.T) {

	now := time.Now().UTC()

	tests := []struct {
		name      string
		timestamp time.Time
		wantError bool
	}{
		{"fresh", now.Add(-time.Second), false},
		{"stale", now.Add(-time.Minute), true},
		{"future", now.Add(time.Minute), true},
		{"missing", time.Time{}, true},
	}

	for _, tt := range tests {

		t.Run(tt.name, func(t *testing.T) {

			err := validateNetworkTime(tt.timestamp, now)

			if (err != nil) != tt.wantError {
				t.Fatalf("unexpected validation result: %v", err)
			}
		})
	}
}
