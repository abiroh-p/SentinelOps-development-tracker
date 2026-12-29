package normalization

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/collector/kubearmor"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
)

type runtimeResolverFunc func(
	context.Context,
	kube.RuntimeObservation,
) (kube.RuntimeIdentity, error)

func (f runtimeResolverFunc) ResolveRuntimeIdentity(
	ctx context.Context,
	o kube.RuntimeObservation,
) (kube.RuntimeIdentity, error) {
	return f(ctx, o)
}

func nativeTestResolver(
	_ context.Context,
	o kube.RuntimeObservation,
) (kube.RuntimeIdentity, error) {

	return kube.RuntimeIdentity{
		VerifiedTarget: kube.VerifiedTarget{
			ClusterID:       o.ClusterID,
			Namespace:       o.Namespace,
			NamespaceUID:    "namespace-uid",
			PodName:         o.PodName,
			PodUID:          "pod-uid",
			ContainerName:   o.ContainerName,
			ResourceVersion: "1234",
			VerifiedAt:      o.ObservedAt.Add(2 * time.Second),
		},
		ClusterUID:         o.ClusterUID,
		NodeName:           o.NodeName,
		ContainerID:        "containerd://" + o.ContainerID,
		ContainerStartedAt: o.ObservedAt.Add(-time.Minute),
		ObservedAt:         o.ObservedAt,
	}, nil
}

func nativeFixture(
	t *testing.T,
	stream string,
) (kubearmor.Envelope, time.Time) {

	t.Helper()

	observedAt := time.Date(
		2026, 12, 24, 13, 25, 39, 111002000,
		time.UTC,
	)

	payload := map[string]any{
		"UpdatedTime": observedAt.Format(time.RFC3339Nano),

		"NamespaceName": "runtime-test",
		"PodName":       "runtime-probe",
		"HostName":      "lab-node",
		"ContainerName": "probe",
		"ContainerID":   strings.Repeat("a", 64),
		"Result":        "Passed",
	}

	switch stream {
	case "alerts":
		payload["Type"] = "MatchedPolicy"
		payload["Operation"] = "File"
		payload["Resource"] = "/etc/hostname"
		payload["ProcessName"] = "/bin/cat"
		payload["PolicyName"] = "sentinelops-audit-hostname-read"
		payload["Severity"] = "2"
		payload["Action"] = "Audit"

		payload["EventData"] = map[string]string{
			"Syscall": "SYS_OPENAT",
			"Flags":   "O_RDONLY",
		}

	case "logs":
		payload["Type"] = "ContainerLog"
		payload["Operation"] = "Process"
		payload["ProcessName"] = "/bin/echo"
		payload["Resource"] = "/bin/echo LAB_COMMAND_ARGUMENT"

		payload["EventData"] = map[string]string{
			"Syscall": "SYS_EXECVE",
		}
	}

	raw, err := json.Marshal(payload)

	if err != nil {
		t.Fatal(err)
	}

	return kubearmor.Envelope{
		SchemaVersion: "1.0",
		Source:        "kubearmor",
		ClusterID:     "sentinelops-containment",
		ClusterUID:    "cluster-uid",
		Stream:        kubearmor.Stream(stream),
		ReceivedAt:    observedAt.Add(time.Second),
		Event:         raw,
	}, observedAt.Add(3 * time.Second)
}

func encodeNativeEnvelope(
	t *testing.T,
	envelope kubearmor.Envelope,
) []byte {

	t.Helper()

	raw, err := json.Marshal(envelope)

	if err != nil {
		t.Fatal(err)
	}

	return raw
}

func TestNativeNormalizeAudit(t *testing.T) {
	envelope, ingestedAt := nativeFixture(t, "alerts")

	n := NativeKubeArmorNormalizer{
		Resolver: runtimeResolverFunc(nativeTestResolver),
	}

	result, err := n.Normalize(
		context.Background(),
		encodeNativeEnvelope(t, envelope),
		ingestedAt,
	)

	if err != nil {
		t.Fatal(err)
	}

	if result.Source != NativeKubeArmorSource ||
		result.Category != event.CategoryFile ||
		result.Action != "open_read" ||
		result.Resource != "/etc/hostname" ||
		result.Severity != event.SeverityLow ||
		result.Outcome != event.OutcomeAllowed {

		t.Fatalf("unexpected event: %+v", result)
	}

	if result.Workload == nil ||
		result.Workload.PodUID != "pod-uid" {

		t.Fatal("missing verified Pod UID")
	}

	if result.Attributes["policy_action"] != "Audit" ||
		result.Attributes["sensor_authentication"] != "unverified" ||
		result.Attributes["identity_status"] != "current_container_match" {

		t.Fatal("incorrect provenance attributes")
	}
}

func TestNativeNormalizeProcess(t *testing.T) {
	envelope, ingestedAt := nativeFixture(t, "logs")

	n := NativeKubeArmorNormalizer{
		Resolver: runtimeResolverFunc(nativeTestResolver),
	}

	result, err := n.Normalize(
		context.Background(),
		encodeNativeEnvelope(t, envelope),
		ingestedAt,
	)

	if err != nil {
		t.Fatal(err)
	}

	if result.Category != event.CategoryProcess ||
		result.Action != "exec" ||
		result.Resource != "/bin/echo" ||
		result.Severity != event.SeverityInfo ||
		result.Outcome != event.OutcomeAllowed {

		t.Fatalf("unexpected process event: %+v", result)
	}

	raw, err := json.Marshal(result)

	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(
		string(raw),
		"LAB_COMMAND_ARGUMENT",
	) {
		t.Fatal("command arguments leaked into normalized event")
	}
}

func TestNativeEventIDStability(t *testing.T) {
	envelope, ingestedAt := nativeFixture(t, "logs")

	n := NativeKubeArmorNormalizer{
		Resolver: runtimeResolverFunc(nativeTestResolver),
	}

	first, err := n.Normalize(
		context.Background(),
		encodeNativeEnvelope(t, envelope),
		ingestedAt,
	)

	if err != nil {
		t.Fatal(err)
	}

	// A redelivery happens at a different receipt time.
	envelope.ReceivedAt = envelope.ReceivedAt.Add(
		time.Minute,
	)

	second, err := n.Normalize(
		context.Background(),
		encodeNativeEnvelope(t, envelope),
		ingestedAt.Add(time.Minute),
	)

	if err != nil {
		t.Fatal(err)
	}

	if first.ID != second.ID {
		t.Fatal("redelivery changed event fingerprint")
	}

	var payload map[string]any

	if err := json.Unmarshal(
		envelope.Event,
		&payload,
	); err != nil {
		t.Fatal(err)
	}

	payload["Resource"] = "/bin/echo DIFFERENT_EVENT"

	envelope.Event, err = json.Marshal(payload)

	if err != nil {
		t.Fatal(err)
	}

	third, err := n.Normalize(
		context.Background(),
		encodeNativeEnvelope(t, envelope),
		ingestedAt.Add(time.Minute),
	)

	if err != nil {
		t.Fatal(err)
	}

	if first.ID == third.ID {
		t.Fatal("different native events have identical IDs")
	}
}

func TestNativeIdentityFailure(t *testing.T) {
	envelope, ingestedAt := nativeFixture(t, "alerts")

	denied := errors.New("identity lookup denied")

	n := NativeKubeArmorNormalizer{
		Resolver: runtimeResolverFunc(
			func(
				context.Context,
				kube.RuntimeObservation,
			) (kube.RuntimeIdentity, error) {
				return kube.RuntimeIdentity{}, denied
			},
		),
	}

	result, err := n.Normalize(
		context.Background(),
		encodeNativeEnvelope(t, envelope),
		ingestedAt,
	)

	if !errors.Is(err, denied) {
		t.Fatalf("unexpected error: %v", err)
	}

	if result.ID != "" || result.Workload != nil {
		t.Fatal("failed identity lookup emitted event")
	}
}

func TestNativeWrongResolvedIdentity(t *testing.T) {
	envelope, ingestedAt := nativeFixture(t, "alerts")

	n := NativeKubeArmorNormalizer{
		Resolver: runtimeResolverFunc(
			func(
				ctx context.Context,
				o kube.RuntimeObservation,
			) (kube.RuntimeIdentity, error) {

				identity, err := nativeTestResolver(ctx, o)
				identity.ContainerID = "wrong-container"

				return identity, err
			},
		),
	}

	result, err := n.Normalize(
		context.Background(),
		encodeNativeEnvelope(t, envelope),
		ingestedAt,
	)

	if err == nil || result.ID != "" {
		t.Fatal("mismatched identity accepted")
	}
}

func TestNativeSeverityMapping(t *testing.T) {
	tests := map[string]event.Severity{
		"":   event.SeverityUnknown,
		"0":  event.SeverityUnknown,
		"1":  event.SeverityLow,
		"2":  event.SeverityLow,
		"3":  event.SeverityMedium,
		"5":  event.SeverityMedium,
		"6":  event.SeverityHigh,
		"8":  event.SeverityHigh,
		"9":  event.SeverityCritical,
		"10": event.SeverityCritical,
		"11": event.SeverityUnknown,
	}

	for value, want := range tests {
		if got := nativeSeverity("alerts", value); got != want {
			t.Errorf(
				"severity %q: got %s, want %s",
				value, got, want,
			)
		}
	}

	if nativeSeverity("logs", "10") != event.SeverityInfo {
		t.Fatal("ordinary telemetry assigned alert severity")
	}
}

func TestNativeOutcomeMapping(t *testing.T) {
	tests := []struct {
		stream string
		result string
		action string
		want   event.Outcome
	}{
		{"alerts", "Passed", "Audit", event.OutcomeAllowed},
		{"alerts", "Passed", "Block", event.OutcomeAllowed},
		{"logs", "Passed", "", event.OutcomeAllowed},

		{"alerts", "Blocked", "Block", event.OutcomeBlocked},
		{"alerts", "Blocked", "Audit", event.OutcomeUnknown},

		{"alerts", "Permission denied", "Block", event.OutcomeFailed},
		{"logs", "Operation not permitted", "", event.OutcomeFailed},
		{"alerts", "unexpected", "Audit", event.OutcomeUnknown},
	}

	for _, tt := range tests {
		if got := nativeOutcome(
			tt.stream, tt.result, tt.action,
		); got != tt.want {

			t.Errorf(
				"%+v: got %s",
				tt, got,
			)
		}
	}
}

func TestNativeOpenAction(t *testing.T) {
	tests := map[string]string{
		"O_RDONLY":           "open_read",
		"O_RDONLY|O_CLOEXEC": "open_read",
		"O_WRONLY":           "open_write",
		"O_RDWR":             "open_read_write",
		"O_RDONLY|O_PATH":    "open",
		"":                   "open",
	}

	for flags, want := range tests {
		if got := nativeOpenAction(flags); got != want {
			t.Errorf(
				"%s: got %s, want %s",
				flags, got, want,
			)
		}
	}
}
