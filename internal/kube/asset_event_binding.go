package kube

import (
	"errors"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

const (
	runtimeAssetMaxEventAge          = 30 * time.Second
	runtimeAssetMaxIngestionDistance = 30 * time.Second
	runtimeAssetClockSkew            = 5 * time.Second
)

var ErrRuntimeAssetEventMismatch = errors.New(
	"runtime asset snapshot does not match event",
)

var ErrRuntimeAssetContextStale = errors.New(
	"runtime asset context outside freshness window",
)

func ValidateRuntimeAssetForEvent(
	e event.Event,
	snapshot RuntimeAssetSnapshot,
) error {

	if err := e.Validate(); err != nil {
		return ErrRuntimeAssetEventMismatch
	}

	if e.Source != "kubearmor-native" ||
		e.Workload == nil ||
		snapshot.SchemaVersion != "1.1" {

		return ErrRuntimeAssetEventMismatch
	}

	if e.Attributes["provenance"] != "native_runtime" ||
		e.Attributes["identity_status"] != "current_container_match" {

		return ErrRuntimeAssetEventMismatch
	}

	if snapshot.ClusterID != e.ClusterID ||
		snapshot.Namespace != e.Workload.Namespace ||
		snapshot.PodName != e.Workload.PodName ||
		snapshot.PodUID != e.Workload.PodUID ||
		snapshot.ContainerName != e.Workload.ContainerName ||
		snapshot.NodeName != e.Workload.NodeName {

		return ErrRuntimeAssetEventMismatch
	}

	attributes := []struct {
		key   string
		value string
	}{
		{
			key:   "cluster_uid",
			value: snapshot.ClusterUID,
		},
		{
			key:   "namespace_uid",
			value: snapshot.NamespaceUID,
		},
		{
			key:   "container_id",
			value: snapshot.ContainerID,
		},
		{
			key:   "pod_resource_version",
			value: snapshot.ResourceVersion,
		},
	}

	for _, attribute := range attributes {

		if attribute.value == "" ||
			e.Attributes[attribute.key] != attribute.value {

			return ErrRuntimeAssetEventMismatch
		}
	}

	if snapshot.EventObservedAt.IsZero() ||
		!snapshot.EventObservedAt.Equal(e.Timestamp) {

		return ErrRuntimeAssetEventMismatch
	}

	if snapshot.CapturedAt.IsZero() {
		return ErrRuntimeAssetContextStale
	}

	eventAge := snapshot.CapturedAt.Sub(e.Timestamp)

	if eventAge < -runtimeAssetClockSkew ||
		eventAge > runtimeAssetMaxEventAge {

		return ErrRuntimeAssetContextStale
	}

	ingestionDistance := snapshot.CapturedAt.Sub(
		e.IngestedAt,
	)

	if ingestionDistance < -runtimeAssetMaxIngestionDistance ||
		ingestionDistance > runtimeAssetMaxIngestionDistance {

		return ErrRuntimeAssetContextStale
	}

	return nil
}
