package rules

import (
	"fmt"
	"strings"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

func supportedField(field string) bool {
	switch field {
	case "source",
		"category",
		"severity",
		"action",
		"outcome",
		"cluster_id",
		"resource",
		"resource.basename",
		"workload.namespace",
		"workload.pod_name",
		"workload.container_name":
		return true

	default:
		_, supported := nativeAttributeKey(field)
		return supported
	}
}

func (c Condition) Validate() error {
	if !supportedField(c.Field) {
		return fmt.Errorf(
			"unsupported field: %s", c.Field,
		)
	}

	switch c.Operator {
	case "eq":
		if len(c.Values) != 1 {
			return fmt.Errorf(
				"eq requires exactly one value",
			)
		}

	case "in":
		if len(c.Values) == 0 {
			return fmt.Errorf(
				"in requires at least one value",
			)
		}

	default:
		return fmt.Errorf(
			"unsupported operator: %s",
			c.Operator,
		)
	}

	for _, value := range c.Values {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf(
				"condition value cannot be empty",
			)
		}

		switch c.Field {
		case "category":
			if !event.Category(value).Valid() {
				return fmt.Errorf("invalid category value")
			}

		case "severity":
			if !event.Severity(value).Valid() {
				return fmt.Errorf("invalid severity value")
			}

		case "outcome":
			if !event.Outcome(value).Valid() {
				return fmt.Errorf("invalid outcome value")
			}
		}
	}

	return nil
}

func (r RuleConfig) Validate() error {
	if strings.TrimSpace(r.ID) == "" {
		return fmt.Errorf("rule ID is required")
	}

	if strings.TrimSpace(r.Version) == "" {
		return fmt.Errorf("rule version is required")
	}

	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("rule name is required")
	}

	if strings.TrimSpace(r.Description) == "" {
		return fmt.Errorf("rule description is required")
	}

	if !r.Severity.Valid() {
		return fmt.Errorf("invalid rule severity")
	}

	if len(r.Conditions) == 0 {
		return fmt.Errorf(
			"rule must have at least one condition",
		)
	}

	for i, condition := range r.Conditions {
		if err := condition.Validate(); err != nil {
			return fmt.Errorf(
				"condition %d: %w",
				i+1,
				err,
			)
		}
	}

	return nil
}
