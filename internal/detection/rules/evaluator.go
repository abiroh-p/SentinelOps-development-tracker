package rules

import (
	"path"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

func resolveField(
	e event.Event,
	field string,
) (string, bool) {

	switch field {
	case "source":
		return e.Source, true

	case "category":
		return string(e.Category), true

	case "severity":
		return string(e.Severity), true

	case "action":
		return e.Action, true

	case "outcome":
		return string(e.Outcome), true

	case "cluster_id":
		return e.ClusterID, e.ClusterID != ""

	case "resource":
		return e.Resource, e.Resource != ""

	case "resource.basename":
		if e.Resource == "" {
			return "", false
		}

		return path.Base(e.Resource), true

	case "workload.namespace":
		if e.Workload == nil {
			return "", false
		}

		return e.Workload.Namespace, true

	case "workload.pod_name":
		if e.Workload == nil {
			return "", false
		}

		return e.Workload.PodName, true

	case "workload.container_name":
		if e.Workload == nil ||
			e.Workload.ContainerName == "" {
			return "", false
		}

		return e.Workload.ContainerName, true

	default:
		key, supported := nativeAttributeKey(field)

		if !supported {
			return "", false
		}

		value, exists := e.Attributes[key]

		return value, exists && value != ""
	}
}

func evaluateCondition(
	e event.Event,
	condition Condition,
) bool {

	actual, exists := resolveField(
		e,
		condition.Field,
	)

	if !exists {
		return false
	}

	switch condition.Operator {
	case "eq":
		return len(condition.Values) == 1 &&
			actual == condition.Values[0]

	case "in":
		for _, expected := range condition.Values {
			if actual == expected {
				return true
			}
		}

		return false

	default:
		return false
	}
}
