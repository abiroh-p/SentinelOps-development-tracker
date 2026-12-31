package kube

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

func runtimeAssetBindingFixture() (
	event.Event,
	RuntimeAssetSnapshot,
) {

	_, snapshot := runtimeAssetTestFixture()

	now := time.Now().UTC()

	snapshot.SchemaVersion = "1.1"
	snapshot.CapturedAt = now
	snapshot.EventObservedAt = now.Add(-2 * time.Second)

	snapshot.ContainerID =
		"containerd://" + strings.Repeat("a", 64)

	e := event.Event{
		ID:            strings.Repeat("b", 64),
		SchemaVersion: "1.0",

		Timestamp:  snapshot.EventObservedAt,
		IngestedAt: now.Add(-time.Second),

		Source:    "kubearmor-native",
		Category:  event.CategoryProcess,
		Severity:  event.SeverityInfo,
		ClusterID: snapshot.ClusterID,
		Action:    "exec",
		Outcome:   event.OutcomeAllowed,
		Resource:  "/bin/echo",

		Workload: &event.Workload{
			Namespace:     snapshot.Namespace,
			PodName:       snapshot.PodName,
			PodUID:        snapshot.PodUID,
			ContainerName: snapshot.ContainerName,
			NodeName:      snapshot.NodeName,
		},

		Attributes: map[string]string{
			"cluster_uid":           snapshot.ClusterUID,
			"namespace_uid":         snapshot.NamespaceUID,
			"container_id":          snapshot.ContainerID,
			"pod_resource_version":  snapshot.ResourceVersion,
			"identity_status":       "current_container_match",
			"provenance":            "native_runtime",
			"sensor_authentication": "unverified",
		},
	}

	return e, snapshot
}

func TestRuntimeAssetEventBindingValid(t *testing.T) {

	e, snapshot := runtimeAssetBindingFixture()

	if err := ValidateRuntimeAssetForEvent(
		e,
		snapshot,
	); err != nil {

		t.Fatal(err)
	}
}

func TestRuntimeAssetEventBindingRejectMismatch(t *testing.T) {

	tests := []struct {
		name string

		mutate func(
			*event.Event,
			*RuntimeAssetSnapshot,
		)
	}{
		{
			name: "wrong cluster UID",
			mutate: func(e *event.Event, s *RuntimeAssetSnapshot) {
				s.ClusterUID = "incorrect-cluster"
			},
		},
		{
			name: "wrong Pod UID",
			mutate: func(e *event.Event, s *RuntimeAssetSnapshot) {
				s.PodUID = "replacement-pod"
			},
		},
		{
			name: "container restarted",
			mutate: func(e *event.Event, s *RuntimeAssetSnapshot) {
				s.ContainerID =
					"containerd://" + strings.Repeat("c", 64)
			},
		},
		{
			name: "resource version changed",
			mutate: func(e *event.Event, s *RuntimeAssetSnapshot) {
				s.ResourceVersion = "101"
			},
		},
		{
			name: "synthetic event rejected",
			mutate: func(e *event.Event, s *RuntimeAssetSnapshot) {
				e.Source = "kubearmor"
			},
		},
		{
			name: "missing verified identity",
			mutate: func(e *event.Event, s *RuntimeAssetSnapshot) {
				delete(e.Attributes, "identity_status")
			},
		},
		{
			name: "event timestamp mismatch",
			mutate: func(e *event.Event, s *RuntimeAssetSnapshot) {
				s.EventObservedAt =
					s.EventObservedAt.Add(time.Second)
			},
		},
	}

	for _, tt := range tests {

		t.Run(tt.name, func(t *testing.T) {

			e, snapshot := runtimeAssetBindingFixture()

			tt.mutate(&e, &snapshot)

			err := ValidateRuntimeAssetForEvent(
				e,
				snapshot,
			)

			if !errors.Is(
				err,
				ErrRuntimeAssetEventMismatch,
			) {

				t.Fatalf(
					"expected identity mismatch, got %v",
					err,
				)
			}
		})
	}
}

func TestRuntimeAssetEventBindingRejectStaleContext(t *testing.T) {

	e, snapshot := runtimeAssetBindingFixture()

	e.Timestamp = snapshot.CapturedAt.Add(-time.Minute)
	snapshot.EventObservedAt = e.Timestamp

	err := ValidateRuntimeAssetForEvent(
		e,
		snapshot,
	)

	if !errors.Is(err, ErrRuntimeAssetContextStale) {
		t.Fatalf("expected stale context rejection, got %v", err)
	}
}
