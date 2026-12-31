package ingestion

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage"
)

const nativeAssetDiscoveryTimeout = 2 * time.Second

type NativeAssetContextStatus string

const (
	NativeAssetAttached    NativeAssetContextStatus = "attached"
	NativeAssetUnavailable NativeAssetContextStatus = "unavailable"
	NativeAssetStale       NativeAssetContextStatus = "stale"
	NativeAssetMismatch    NativeAssetContextStatus = "identity_mismatch"
	NativeAssetUnchanged   NativeAssetContextStatus = "unchanged"
)

type NativeAssetDiscoverer interface {
	DiscoverRuntimeAsset(
		context.Context,
		kube.RuntimeObservation,
	) (kube.RuntimeAssetSnapshot, error)
}

type ContextualNativeEventRepository interface {
	storage.EventRepository

	SaveWithRuntimeAsset(
		context.Context,
		event.Event,
		kube.RuntimeAssetSnapshot,
	) (bool, error)
}

func NewContextualNativeIngestionService(
	normalizer NativeEventNormalizer,
	repository ContextualNativeEventRepository,
	scope NativeIngestionScope,
	discoverer NativeAssetDiscoverer,
) (*NativeIngestionService, error) {

	if discoverer == nil {
		return nil, ErrInvalidNativeIngestionConfig
	}

	service, err := NewNativeIngestionService(
		normalizer,
		repository,
		scope,
	)

	if err != nil {
		return nil, err
	}

	service.assetDiscoverer = discoverer
	service.contextualRepository = repository

	return service, nil
}

func (s *NativeIngestionService) persistNativeEvent(
	ctx context.Context,
	e event.Event,
) (bool, NativeAssetContextStatus, error) {

	// Preserve existing behavior when enrichment is disabled.

	if s.assetDiscoverer == nil {

		inserted, err := s.repository.Save(ctx, e)

		return inserted, "", err
	}

	fallback := func(
		status NativeAssetContextStatus,
	) (bool, NativeAssetContextStatus, error) {

		if err := ctx.Err(); err != nil {
			return false, "", err
		}

		inserted, err := s.repository.Save(ctx, e)

		if err == nil && !inserted {
			status = NativeAssetUnchanged
		}

		return inserted, status, err
	}

	// Leave sufficient time for database persistence.

	if deadline, exists := ctx.Deadline(); exists {

		if time.Until(deadline) <= 4*time.Second {
			return fallback(NativeAssetUnavailable)
		}
	}

	containerID, found := strings.CutPrefix(
		e.Attributes["container_id"],
		"containerd://",
	)

	if !found || e.Workload == nil {
		return fallback(NativeAssetMismatch)
	}

	observation := kube.RuntimeObservation{
		ClusterID:     e.ClusterID,
		ClusterUID:    e.Attributes["cluster_uid"],
		Namespace:     e.Workload.Namespace,
		PodName:       e.Workload.PodName,
		NodeName:      e.Workload.NodeName,
		ContainerName: e.Workload.ContainerName,
		ContainerID:   containerID,
		ObservedAt:    e.Timestamp,
	}

	discoveryCtx, cancel := context.WithTimeout(
		ctx,
		nativeAssetDiscoveryTimeout,
	)

	snapshot, err := s.assetDiscoverer.DiscoverRuntimeAsset(
		discoveryCtx,
		observation,
	)

	discoveryErr := discoveryCtx.Err()

	cancel()

	if err != nil || discoveryErr != nil {
		return fallback(NativeAssetUnavailable)
	}

	if err := kube.ValidateRuntimeAssetForEvent(
		e,
		snapshot,
	); err != nil {

		if errors.Is(err, kube.ErrRuntimeAssetContextStale) {
			return fallback(NativeAssetStale)
		}

		return fallback(NativeAssetMismatch)
	}

	inserted, err := s.contextualRepository.SaveWithRuntimeAsset(
		ctx,
		e,
		snapshot,
	)

	if err != nil {
		return false, "", err
	}

	if !inserted {
		return false, NativeAssetUnchanged, nil
	}

	return true, NativeAssetAttached, nil
}
