package rules_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection/rules"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
)

func TestConfiguredRule(t *testing.T) {
	engine, err := rules.LoadFile(
		"../../../configs/detection-rules.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(
		"../../../tests/fixtures/kubearmor-process.json",
	)

	if err != nil {
		t.Fatal(err)
	}

	normalizer := &normalization.KubeArmorNormalizer{
		ClusterID: "test-cluster",
	}

	now := time.Now().UTC()

	e, err := normalizer.Normalize(raw, now)

	if err != nil {
		t.Fatal(err)
	}

	findings, err := engine.Evaluate(e, now)

	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 1 {
		t.Fatalf(
			"expected one finding, got %d",
			len(findings),
		)
	}

	if findings[0].RuleID != "SOP-001" {
		t.Error("incorrect detection rule")
	}

	if findings[0].Severity != event.SeverityHigh {
		t.Error("incorrect finding severity")
	}

	e.Outcome = event.OutcomeBlocked

	findings, err = engine.Evaluate(e, now)

	if err != nil {
		t.Fatal(err)
	}

	if len(findings) != 0 {
		t.Fatal("blocked execution should not match")
	}
}

func TestRuleEquivalence(t *testing.T) {
	configured, err := rules.LoadFile(
		"../../../configs/detection-rules.yaml",
	)

	if err != nil {
		t.Fatal(err)
	}

	hardcoded, err := detection.NewEngine(
		rules.UnexpectedShellRule{},
	)

	if err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(
		"../../../tests/fixtures/kubearmor-process.json",
	)

	if err != nil {
		t.Fatal(err)
	}

	normalizer := &normalization.KubeArmorNormalizer{
		ClusterID: "test-cluster",
	}

	tests := []struct {
		name   string
		mutate func(*event.Event)
	}{
		{
			"shell execution",
			func(e *event.Event) {},
		},
		{
			"normal process",
			func(e *event.Event) {
				e.Resource = "/usr/bin/python3"
			},
		},
		{
			"blocked shell",
			func(e *event.Event) {
				e.Outcome = event.OutcomeBlocked
			},
		},
		{
			"different namespace",
			func(e *event.Event) {
				e.Workload.Namespace = "default"
			},
		},
		{
			"missing workload",
			func(e *event.Event) {
				e.Workload = nil
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Now().UTC()

			e, err := normalizer.Normalize(raw, now)

			if err != nil {
				t.Fatal(err)
			}

			tt.mutate(&e)

			first, err := hardcoded.Evaluate(e, now)

			if err != nil {
				t.Fatal(err)
			}

			second, err := configured.Evaluate(e, now)

			if err != nil {
				t.Fatal(err)
			}

			if len(first) != len(second) {
				t.Fatal("detection behavior differs")
			}

			for i := range first {
				if first[i].ID != second[i].ID {
					t.Error("finding IDs differ")
				}
			}
		})
	}
}

func TestInvalidRuleConfigurations(t *testing.T) {
	raw, err := os.ReadFile(
		"../../../configs/detection-rules.yaml",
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
			"unknown YAML field",
			strings.Replace(
				valid, "severity:", "severty:", 1,
			),
		},
		{
			"invalid operator",
			strings.Replace(
				valid, "operator: eq", "operator: invalid", 1,
			),
		},
		{
			"invalid field",
			strings.Replace(
				valid, "field: category", "field: invalid", 1,
			),
		},
		{
			"invalid severity",
			strings.Replace(
				valid, "severity: high", "severity: extreme", 1,
			),
		},
		{
			"invalid schema",
			strings.Replace(
				valid,
				`schema_version: "1.0"`,
				`schema_version: "99.0"`,
				1,
			),
		},
		{
			"multiple documents",
			valid + "\n---\nrules: []\n",
		},
		{
			"empty rules",
			"schema_version: '1.0'\nrules: []\n",
		},
		{
			"empty config",
			"",
		},
		{
			"oversized config",
			strings.Repeat("x", (1<<20)+1),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := rules.LoadEngine(
				strings.NewReader(tt.config),
			)

			if err == nil {
				t.Fatal("expected configuration error")
			}
		})
	}
}
