package asset_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/asset"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection/rules"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
)

func fixtureEvent(t *testing.T) event.Event {
	t.Helper()

	raw, err := os.ReadFile(
		"../../tests/fixtures/kubearmor-process.json",
	)

	if err != nil {
		t.Fatal(err)
	}

	normalizer := &normalization.KubeArmorNormalizer{
		ClusterID: "sentinelops-lab",
	}

	e, err := normalizer.Normalize(
		raw,
		time.Now().UTC(),
	)

	if err != nil {
		t.Fatal(err)
	}

	return e
}

func TestAssetResolution(t *testing.T) {
	registry, err := asset.LoadFile(
		"../../configs/asset-inventory.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*event.Event)
		want   bool
	}{
		{
			"exact workload match",
			func(e *event.Event) {},
			true,
		},
		{
			"different cluster",
			func(e *event.Event) {
				e.ClusterID = "another-cluster"
			},
			false,
		},
		{
			"different namespace",
			func(e *event.Event) {
				e.Workload.Namespace = "default"
			},
			false,
		},
		{
			"different pod UID",
			func(e *event.Event) {
				e.Workload.PodUID = "different-uid"
			},
			false,
		},
		{
			"different container",
			func(e *event.Event) {
				e.Workload.ContainerName = "debugger"
			},
			false,
		},
		{
			"missing pod UID",
			func(e *event.Event) {
				e.Workload.PodUID = ""
			},
			false,
		},
		{
			"missing workload",
			func(e *event.Event) {
				e.Workload = nil
			},
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := fixtureEvent(t)

			tt.mutate(&e)

			result := registry.Resolve(e)

			if result.Matched != tt.want {
				t.Fatalf(
					"expected match=%v, got %v",
					tt.want,
					result.Matched,
				)
			}

			if !tt.want &&
				result.Context.Criticality != risk.CriticalityUnknown {

				t.Error("unmatched asset received known context")
			}
		})
	}
}

func TestContextualRiskAssessment(t *testing.T) {
	registry, err := asset.LoadFile(
		"../../configs/asset-inventory.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	engine, err := rules.LoadFile(
		"../../configs/detection-rules.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	e := fixtureEvent(t)

	findings, err := engine.Evaluate(
		e,
		time.Now().UTC(),
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 1 {
		t.Fatal("expected one detection finding")
	}

	// Untrusted incoming event attributes must
	// not override our inventory metadata.

	e.Attributes["privileged"] = "no"
	e.Attributes["criticality"] = "low"

	resolution := registry.Resolve(e)

	if !resolution.Matched {
		t.Fatal("expected asset inventory match")
	}

	assessment, err := risk.Assess(
		findings[0],
		e,
		resolution.Context,
	)

	if err != nil {
		t.Fatal(err)
	}

	if assessment.Score != 85 {
		t.Fatalf(
			"expected risk score 85, got %d",
			assessment.Score,
		)
	}

	if assessment.Provisional {
		t.Fatal("expected complete risk assessment")
	}

	t.Logf(
		"Asset: %s, Risk: %d, Level: %s",
		resolution.AssetID,
		assessment.Score,
		assessment.Level,
	)
}

func TestUnknownAssetAssessment(t *testing.T) {
	registry, err := asset.LoadFile(
		"../../configs/asset-inventory.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	engine, err := rules.LoadFile(
		"../../configs/detection-rules.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	e := fixtureEvent(t)

	e.Workload.PodUID = "unknown-pod"

	findings, err := engine.Evaluate(
		e,
		time.Now().UTC(),
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 1 {
		t.Fatal("expected one finding")
	}

	resolution := registry.Resolve(e)

	assessment, err := risk.Assess(
		findings[0],
		e,
		resolution.Context,
	)

	if err != nil {
		t.Fatal(err)
	}

	if resolution.Matched {
		t.Fatal("unexpected asset match")
	}

	if !assessment.Provisional {
		t.Fatal("unknown asset must produce provisional assessment")
	}

	if assessment.Score != 50 {
		t.Fatalf(
			"expected score 50, got %d",
			assessment.Score,
		)
	}

	if len(assessment.MissingContext) != 4 {
		t.Fatal("incorrect missing context count")
	}
}

func TestInvalidInventory(t *testing.T) {
	raw, err := os.ReadFile(
		"../../configs/asset-inventory.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	valid := string(raw)

	tests := []struct {
		name   string
		config string
	}{
		{
			"invalid criticality",
			strings.Replace(
				valid,
				"criticality: critical",
				"criticality: extreme",
				1,
			),
		},
		{
			"missing pod UID",
			strings.Replace(
				valid,
				"pod_uid: demo-pod-001",
				`pod_uid: ""`,
				1,
			),
		},
		{
			"unknown configuration field",
			strings.Replace(
				valid,
				"privileged:",
				"privilaged:",
				1,
			),
		},
		{
			"duplicate asset ID",
			strings.Replace(
				valid,
				"id: development-api-demo",
				"id: payment-api-demo",
				1,
			),
		},
		{
			"multiple documents",
			valid + "\n---\nassets: []\n",
		},
		{
			"empty configuration",
			"",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := asset.LoadRegistry(
				strings.NewReader(tt.config),
			)

			if err == nil {
				t.Fatal("expected invalid inventory error")
			}
		})
	}
}
