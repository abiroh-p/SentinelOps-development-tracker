package asset

import (
	"fmt"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
	"strings"
)

type Asset struct {
	ID            string `yaml:"id"`
	ClusterID     string `yaml:"cluster_id"`
	Namespace     string `yaml:"namespace"`
	PodUID        string `yaml:"pod_uid"`
	ContainerName string `yaml:"container_name"`

	Criticality    risk.Criticality `yaml:"criticality"`
	Privileged     risk.State       `yaml:"privileged"`
	PublicExposure risk.State       `yaml:"public_exposure"`
	SensitiveData  risk.State       `yaml:"sensitive_data"`
}

type InventoryConfig struct {
	SchemaVersion    string  `yaml:"schema_version"`
	InventoryVersion string  `yaml:"inventory_version"`
	Assets           []Asset `yaml:"assets"`
}

type Identity struct {
	ClusterID     string
	Namespace     string
	PodUID        string
	ContainerName string
}

func (a Asset) Identity() Identity {
	return Identity{
		ClusterID:     a.ClusterID,
		Namespace:     a.Namespace,
		PodUID:        a.PodUID,
		ContainerName: a.ContainerName,
	}
}

func (a Asset) RiskContext() risk.AssetContext {
	return risk.AssetContext{
		Criticality:    a.Criticality,
		Privileged:     a.Privileged,
		PublicExposure: a.PublicExposure,
		SensitiveData:  a.SensitiveData,
	}
}

func (a Asset) Validate() error {
	required := []struct {
		name  string
		value string
	}{
		{"asset ID", a.ID},
		{"cluster ID", a.ClusterID},
		{"namespace", a.Namespace},
		{"pod UID", a.PodUID},
		{"container name", a.ContainerName},
	}

	for _, field := range required {
		trimmed := strings.TrimSpace(field.value)

		if trimmed == "" || trimmed != field.value {
			return fmt.Errorf(
				"invalid or missing %s",
				field.name,
			)
		}
	}

	switch a.Criticality {
	case risk.CriticalityUnknown,
		risk.CriticalityLow,
		risk.CriticalityMedium,
		risk.CriticalityHigh,
		risk.CriticalityCritical:

	default:
		return fmt.Errorf("invalid asset criticality")
	}

	states := []struct {
		name  string
		value risk.State
	}{
		{"privileged", a.Privileged},
		{"public exposure", a.PublicExposure},
		{"sensitive data", a.SensitiveData},
	}

	for _, state := range states {
		switch state.value {
		case risk.StateYes,
			risk.StateNo,
			risk.StateUnknown:

		default:
			return fmt.Errorf(
				"invalid state for %s",
				state.name,
			)
		}
	}

	return nil
}
