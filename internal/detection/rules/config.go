package rules

import (
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

type Condition struct {
	Field    string   `yaml:"field"`
	Operator string   `yaml:"operator"`
	Values   []string `yaml:"values"`
}

type RuleConfig struct {
	ID          string         `yaml:"id"`
	Version     string         `yaml:"version"`
	Name        string         `yaml:"name"`
	Description string         `yaml:"description"`
	Severity    event.Severity `yaml:"severity"`
	Conditions  []Condition    `yaml:"conditions"`
}

type RuleSetConfig struct {
	SchemaVersion string       `yaml:"schema_version"`
	Rules         []RuleConfig `yaml:"rules"`
}
