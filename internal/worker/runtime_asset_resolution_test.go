package worker

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
)

func runtimeAssetResolutionFixture(
	t *testing.T,
) (event.Event, string, []byte) {

	t.Helper()

	now := time.Now().UTC()

	snapshot := kube.RuntimeAssetSnapshot{
		SchemaVersion:   "1.1",
		ClusterID:       "test-cluster",
		ClusterUID:      "test-cluster-uid",
		Namespace:       "runtime-test",
		NamespaceUID:    "test-namespace-uid",
		PodName:         "runtime-probe",
		PodUID:          "test-pod-uid",
		ContainerName:   "probe",
		ContainerID:     "containerd://" + strings.Repeat("a", 64),
		NodeName:        "test-node",
		ResourceVersion: "100",

		Image: "busybox:1.37.0",

		CapturedAt:      now,
		EventObservedAt: now.Add(-time.Second),

		RiskContext: risk.AssetContext{
			Criticality:    risk.CriticalityUnknown,
			Privileged:     risk.StateNo,
			PublicExposure: risk.StateUnknown,
			SensitiveData:  risk.StateUnknown,
		},
	}

	e := event.Event{
		ID:            strings.Repeat("b", 64),
		SchemaVersion: "1.0",
		Timestamp:     snapshot.EventObservedAt,
		IngestedAt:    snapshot.CapturedAt,
		Source:        "kubearmor-native",
		Category:      event.CategoryProcess,
		Severity:      event.SeverityLow,
		ClusterID:     snapshot.ClusterID,
		Action:        "exec",
		Outcome:       event.OutcomeAllowed,
		Resource:      "/bin/sh",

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
			"provenance":            "native_runtime",
			"identity_status":       "current_container_match",
			"sensor_authentication": "unverified",
			"source_stream":         "logs",
		},
	}

	payload, err := json.Marshal(snapshot)

	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(
		append(
			[]byte("sentinelops:runtime-asset-snapshot:v1\x00"),
			payload...,
		),
	)

	return e, fmt.Sprintf("%x", digest), payload
}

func TestRuntimeAssetResolutionValid(t *testing.T) {

	e, id, payload := runtimeAssetResolutionFixture(t)

	result := resolveNativeRuntimeAsset(
		e,
		id,
		payload,
		"test-inventory",
	)

	if !result.Matched ||
		result.AssetID == "" ||
		result.RuntimeAssetSnapshotID != id {

		t.Fatal("valid runtime asset was not resolved")
	}

	if result.Context.Privileged != risk.StateNo {
		t.Fatal("privilege context was not resolved")
	}

	if result.Context.Criticality != risk.CriticalityUnknown ||
		result.Context.PublicExposure != risk.StateUnknown ||
		result.Context.SensitiveData != risk.StateUnknown {

		t.Fatal("unknown business context was lost")
	}
}

func TestRuntimeAssetResolutionUnavailable(t *testing.T) {

	e, _, _ := runtimeAssetResolutionFixture(t)

	result := resolveNativeRuntimeAsset(
		e,
		"",
		nil,
		"test-inventory",
	)

	if result.Matched ||
		result.RuntimeAssetSnapshotID != "" ||
		result.Context.Privileged != risk.StateUnknown {

		t.Fatal("unavailable context was incorrectly resolved")
	}
}

func TestRuntimeAssetResolutionIntegrityFailure(t *testing.T) {

	e, id, _ := runtimeAssetResolutionFixture(t)

	result := resolveNativeRuntimeAsset(
		e,
		id,
		[]byte("{}"),
		"test-inventory",
	)

	if result.Matched ||
		result.Context.Privileged != risk.StateUnknown {

		t.Fatal("invalid stored snapshot was accepted")
	}
}

func TestRuntimeAssetResolutionIdentityMismatch(t *testing.T) {

	e, id, payload := runtimeAssetResolutionFixture(t)

	e.Workload.PodUID = "replacement-pod"

	result := resolveNativeRuntimeAsset(
		e,
		id,
		payload,
		"test-inventory",
	)

	if result.Matched ||
		result.RuntimeAssetSnapshotID != "" ||
		result.Context.Privileged != risk.StateUnknown {

		t.Fatal("mismatched snapshot was accepted")
	}
}
