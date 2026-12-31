package asset

import (
	"fmt"
	"strings"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/risk"
)

type Registry struct {
	version string
	assets  map[Identity]Asset
}

type Resolution struct {
	RuntimeAssetSnapshotID string

	AssetID          string
	InventoryVersion string
	Matched          bool
	Reason           string
	Context          risk.AssetContext
}

func NewRegistry(
	config InventoryConfig,
) (*Registry, error) {

	if config.SchemaVersion != "1.0" {
		return nil, fmt.Errorf(
			"unsupported inventory schema version",
		)
	}

	if strings.TrimSpace(config.InventoryVersion) == "" {
		return nil, fmt.Errorf(
			"inventory version is required",
		)
	}

	if len(config.Assets) == 0 {
		return nil, fmt.Errorf(
			"inventory contains no assets",
		)
	}

	registry := &Registry{
		version: config.InventoryVersion,
		assets:  make(map[Identity]Asset),
	}

	ids := make(map[string]bool)

	for _, a := range config.Assets {
		if err := a.Validate(); err != nil {
			return nil, fmt.Errorf(
				"asset %s: %w", a.ID, err,
			)
		}

		if ids[a.ID] {
			return nil, fmt.Errorf(
				"duplicate asset ID: %s",
				a.ID,
			)
		}

		identity := a.Identity()

		if _, exists := registry.assets[identity]; exists {
			return nil, fmt.Errorf(
				"duplicate workload identity",
			)
		}

		registry.assets[identity] = a

		ids[a.ID] = true
	}

	return registry, nil
}

func (r *Registry) Resolve(e event.Event) Resolution {
	result := Resolution{
		InventoryVersion: r.version,
		Context: risk.AssetContext{
			Criticality:    risk.CriticalityUnknown,
			Privileged:     risk.StateUnknown,
			PublicExposure: risk.StateUnknown,
			SensitiveData:  risk.StateUnknown,
		},
	}

	if e.Workload == nil {
		result.Reason = "workload context unavailable"
		return result
	}

	identity := Identity{
		ClusterID:     e.ClusterID,
		Namespace:     e.Workload.Namespace,
		PodUID:        e.Workload.PodUID,
		ContainerName: e.Workload.ContainerName,
	}

	if identity.ClusterID == "" ||
		identity.Namespace == "" ||
		identity.PodUID == "" ||
		identity.ContainerName == "" {

		result.Reason = "incomplete workload identity"
		return result
	}

	matched, exists := r.assets[identity]

	if !exists {
		result.Reason = "asset not found"
		return result
	}

	result.AssetID = matched.ID
	result.Matched = true
	result.Reason = "exact identity match"
	result.Context = matched.RiskContext()

	return result
}

func (r *Registry) Version() string {
	return r.version
}
