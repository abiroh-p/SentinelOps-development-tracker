package rules

import (
	"strings"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

func nativeRuleFixture() event.Event {
	now := time.Now().UTC()

	return event.Event{
		ID:            strings.Repeat("a", 64),
		SchemaVersion: "1.0",
		Timestamp:     now,
		IngestedAt:    now,

		Source:    "kubearmor-native",
		Category:  event.CategoryFile,
		Severity:  event.SeverityLow,
		ClusterID: "sentinelops-containment",

		Workload: &event.Workload{
			Namespace:     "runtime-test",
			PodName:       "runtime-probe",
			PodUID:        "pod-uid",
			ContainerName: "probe",
			NodeName:      "lab-node",
		},

		Action:   "open_read",
		Outcome:  event.OutcomeAllowed,
		Resource: "/etc/hostname",

		Attributes: map[string]string{
			"policy_name":           "sentinelops-audit-hostname-read",
			"policy_action":         "Audit",
			"source_stream":         "alerts",
			"provenance":            "native_runtime",
			"identity_status":       "current_container_match",
			"sensor_authentication": "unverified",
			"syscall":               "SYS_OPENAT",
		},
	}
}

func makeNativeShellEvent(e *event.Event) {
	e.Category = event.CategoryProcess
	e.Severity = event.SeverityInfo
	e.Action = "exec"
	e.Resource = "/bin/sh"

	e.Attributes["source_stream"] = "logs"
	e.Attributes["syscall"] = "SYS_EXECVE"

	delete(e.Attributes, "policy_name")
	delete(e.Attributes, "policy_action")
}

func TestNativeRuleAttributes(t *testing.T) {
	e := nativeRuleFixture()

	condition := Condition{
		Field:    "attributes.policy_name",
		Operator: "eq",
		Values: []string{
			"sentinelops-audit-hostname-read",
		},
	}

	if err := condition.Validate(); err != nil {
		t.Fatal(err)
	}

	if !evaluateCondition(e, condition) {
		t.Fatal("expected policy attribute match")
	}

	delete(e.Attributes, "policy_name")

	if evaluateCondition(e, condition) {
		t.Fatal("missing attribute matched")
	}

	condition.Field = "attributes.arbitrary_secret"

	if err := condition.Validate(); err == nil {
		t.Fatal("unsupported attribute accepted")
	}
}

func TestNativeRuleProfile(t *testing.T) {
	engine, err := LoadFile(
		"../../../configs/detection-rules-runtime-lab.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*event.Event)
		want   string
	}{
		{
			name: "native audit alert",
			want: "RT-LAB-001",
		},
		{
			name:   "native shell execution",
			mutate: makeNativeShellEvent,
			want:   "RT-LAB-002",
		},
		{
			name: "ordinary shared library access",
			mutate: func(e *event.Event) {
				e.Resource = "/lib/libc.so.6"
				e.Attributes["source_stream"] = "logs"
				e.Severity = event.SeverityInfo
				delete(e.Attributes, "policy_name")
				delete(e.Attributes, "policy_action")
			},
		},
		{
			name: "ordinary echo execution",
			mutate: func(e *event.Event) {
				makeNativeShellEvent(e)
				e.Resource = "/bin/echo"
			},
		},
		{
			name: "ordinary hostname file access",
			mutate: func(e *event.Event) {
				e.Attributes["source_stream"] = "logs"
				delete(e.Attributes, "policy_name")
				delete(e.Attributes, "policy_action")
			},
		},
		{
			name: "different policy",
			mutate: func(e *event.Event) {
				e.Attributes["policy_name"] = "other-policy"
			},
		},
		{
			name: "incorrect policy action",
			mutate: func(e *event.Event) {
				e.Attributes["policy_action"] = "Block"
			},
		},
		{
			name: "missing identity verification",
			mutate: func(e *event.Event) {
				delete(e.Attributes, "identity_status")
			},
		},
		{
			name: "wrong cluster",
			mutate: func(e *event.Event) {
				e.ClusterID = "different-cluster"
			},
		},
		{
			name: "wrong namespace",
			mutate: func(e *event.Event) {
				e.Workload.Namespace = "other-namespace"
			},
		},
		{
			name: "wrong pod",
			mutate: func(e *event.Event) {
				e.Workload.PodName = "other-pod"
			},
		},
		{
			name: "wrong container",
			mutate: func(e *event.Event) {
				e.Workload.ContainerName = "other-container"
			},
		},
		{
			name: "synthetic source rejected by native rules",
			mutate: func(e *event.Event) {
				e.Source = "kubearmor"
			},
		},
		{
			name: "legacy shell rule remains functional",
			mutate: func(e *event.Event) {
				makeNativeShellEvent(e)

				e.Source = "kubearmor"
				e.ClusterID = "sentinelops-lab"
				e.Workload.Namespace = "payments"
				e.Workload.ContainerName = "payment-api"
			},
			want: "SOP-001",
		},
		{
			name: "legacy file rule remains functional",
			mutate: func(e *event.Event) {
				e.Source = "kubearmor"
				e.ClusterID = "sentinelops-lab"
				e.Workload.Namespace = "payments"
				e.Workload.ContainerName = "payment-api"
				e.Resource = "/etc/shadow"
				e.Action = "read"
			},
			want: "SOP-002",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := nativeRuleFixture()

			if tt.mutate != nil {
				tt.mutate(&e)
			}

			findings, err := engine.Evaluate(
				e,
				time.Now().UTC(),
			)

			if err != nil {
				t.Fatal(err)
			}

			if tt.want == "" {
				if len(findings) != 0 {
					t.Fatalf(
						"unexpected findings: %+v",
						findings,
					)
				}

				return
			}

			if len(findings) != 1 {
				t.Fatalf(
					"expected one finding, got %d",
					len(findings),
				)
			}

			if findings[0].RuleID != tt.want {
				t.Fatalf(
					"expected rule %s, got %s",
					tt.want,
					findings[0].RuleID,
				)
			}
		})
	}
}
