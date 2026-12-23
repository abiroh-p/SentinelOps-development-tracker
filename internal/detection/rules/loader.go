package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/detection"
)

const maxConfigSize = 1 << 20

func LoadEngine(reader io.Reader) (*detection.Engine, error) {
	raw, err := io.ReadAll(
		io.LimitReader(reader, maxConfigSize+1),
	)

	if err != nil {
		return nil, fmt.Errorf(
			"read rule configuration: %w", err,
		)
	}

	if len(raw) > maxConfigSize {
		return nil, fmt.Errorf(
			"rule configuration too large",
		)
	}

	decoder := yaml.NewDecoder(
		bytes.NewReader(raw),
	)

	decoder.KnownFields(true)

	var config RuleSetConfig

	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf(
			"decode rule configuration: %w", err,
		)
	}

	var extra any

	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf(
			"expected exactly one YAML document",
		)
	}

	if config.SchemaVersion != "1.0" {
		return nil, fmt.Errorf(
			"unsupported rule schema version",
		)
	}

	if len(config.Rules) == 0 {
		return nil, fmt.Errorf(
			"at least one rule is required",
		)
	}

	loadedRules := make(
		[]detection.Rule,
		0,
		len(config.Rules),
	)

	for i, ruleConfig := range config.Rules {
		if err := ruleConfig.Validate(); err != nil {
			return nil, fmt.Errorf(
				"rule %d (%s): %w",
				i+1,
				ruleConfig.ID,
				err,
			)
		}

		loadedRules = append(
			loadedRules,
			ConfiguredRule{
				config: ruleConfig,
			},
		)
	}

	return detection.NewEngine(loadedRules...)
}

func LoadFile(filename string) (*detection.Engine, error) {
	file, err := os.Open(filename)

	if err != nil {
		return nil, fmt.Errorf(
			"open rule file: %w", err,
		)
	}

	defer file.Close()

	return LoadEngine(file)
}
