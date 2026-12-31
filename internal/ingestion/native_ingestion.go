package ingestion

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage"
)

var (
	ErrInvalidNativeIngestionConfig = errors.New(
		"invalid native ingestion configuration",
	)

	ErrNativeNormalization = errors.New(
		"native event normalization failed",
	)

	ErrNativeEventRejected = errors.New(
		"native event rejected by ingestion validation",
	)

	ErrNativePersistence = errors.New(
		"native event persistence failed",
	)
)

const nativeIngestTimeout = 10 * time.Second

type NativeEventNormalizer interface {
	Normalize(
		context.Context,
		[]byte,
		time.Time,
	) (event.Event, error)
}

type NativeIngestionScope struct {
	ClusterID  string
	ClusterUID string
	Namespace  string
	PodName    string
}

type NativeIngestStatus string

const (
	NativeCreated   NativeIngestStatus = "created"
	NativeDuplicate NativeIngestStatus = "duplicate"
)

type NativeIngestReceipt struct {
	AssetContextStatus NativeAssetContextStatus `json:"asset_context_status,omitempty"`

	EventID string             `json:"event_id"`
	Status  NativeIngestStatus `json:"status"`
}

type NativeIngestionService struct {
	assetDiscoverer      NativeAssetDiscoverer
	contextualRepository ContextualNativeEventRepository

	normalizer NativeEventNormalizer
	repository storage.EventRepository
	scope      NativeIngestionScope
}

func NewNativeIngestionService(
	normalizer NativeEventNormalizer,
	repository storage.EventRepository,
	scope NativeIngestionScope,
) (*NativeIngestionService, error) {

	if normalizer == nil || repository == nil {
		return nil, ErrInvalidNativeIngestionConfig
	}

	for _, value := range []string{
		scope.ClusterID,
		scope.ClusterUID,
		scope.Namespace,
		scope.PodName,
	} {
		if strings.TrimSpace(value) == "" ||
			value != strings.TrimSpace(value) {

			return nil, ErrInvalidNativeIngestionConfig
		}
	}

	return &NativeIngestionService{
		normalizer: normalizer,
		repository: repository,
		scope:      scope,
	}, nil
}

func (s *NativeIngestionService) Ingest(
	ctx context.Context,
	raw []byte,
) (NativeIngestReceipt, error) {

	var empty NativeIngestReceipt

	ctx, cancel := context.WithTimeout(
		ctx,
		nativeIngestTimeout,
	)

	defer cancel()

	if err := ctx.Err(); err != nil {
		return empty, err
	}

	normalized, err := s.normalizer.Normalize(
		ctx,
		raw,
		time.Now().UTC(),
	)

	if err != nil {
		return empty, fmt.Errorf(
			"%w: %w",
			ErrNativeNormalization,
			err,
		)
	}

	if err := s.validateNativeEvent(
		normalized,
	); err != nil {

		return empty, err
	}

	if err := ctx.Err(); err != nil {
		return empty, err
	}

	inserted, contextStatus, err := s.persistNativeEvent(
		ctx,
		normalized,
	)

	if err != nil {
		return empty, fmt.Errorf(
			"%w: %w",
			ErrNativePersistence,
			err,
		)
	}

	status := NativeDuplicate

	if inserted {
		status = NativeCreated
	}

	return NativeIngestReceipt{
		EventID:            normalized.ID,
		AssetContextStatus: contextStatus,
		Status:             status,
	}, nil
}

func validNativeFingerprint(value string) bool {
	if len(value) != 64 ||
		value != strings.ToLower(value) {
		return false
	}

	_, err := hex.DecodeString(value)

	return err == nil
}

func (s *NativeIngestionService) validateNativeEvent(
	e event.Event,
) error {

	if err := e.Validate(); err != nil {
		return fmt.Errorf(
			"%w: %w",
			ErrNativeEventRejected,
			err,
		)
	}

	if e.Source != normalization.NativeKubeArmorSource ||
		!validNativeFingerprint(e.ID) {

		return fmt.Errorf(
			"%w: invalid native source or fingerprint",
			ErrNativeEventRejected,
		)
	}

	if e.Category != event.CategoryProcess &&
		e.Category != event.CategoryFile {

		return fmt.Errorf(
			"%w: unsupported native category",
			ErrNativeEventRejected,
		)
	}

	if e.Workload == nil ||
		e.Workload.PodUID == "" ||
		e.Workload.ContainerName == "" ||
		e.Workload.NodeName == "" {

		return fmt.Errorf(
			"%w: incomplete workload identity",
			ErrNativeEventRejected,
		)
	}

	if e.ClusterID != s.scope.ClusterID ||
		e.Attributes["cluster_uid"] != s.scope.ClusterUID ||
		e.Workload.Namespace != s.scope.Namespace ||
		e.Workload.PodName != s.scope.PodName {

		return fmt.Errorf(
			"%w: event outside authorized ingestion scope",
			ErrNativeEventRejected,
		)
	}

	if e.Attributes["provenance"] != "native_runtime" ||
		e.Attributes["identity_status"] != "current_container_match" ||
		e.Attributes["sensor_authentication"] != "unverified" ||
		e.Attributes["namespace_uid"] == "" ||
		e.Attributes["pod_resource_version"] == "" {

		return fmt.Errorf(
			"%w: invalid native provenance",
			ErrNativeEventRejected,
		)
	}

	containerID, found := strings.CutPrefix(
		e.Attributes["container_id"],
		"containerd://",
	)

	if !found || !validNativeFingerprint(containerID) {
		return fmt.Errorf(
			"%w: invalid container identity",
			ErrNativeEventRejected,
		)
	}

	stream := e.Attributes["source_stream"]

	if stream != "alerts" && stream != "logs" {
		return fmt.Errorf(
			"%w: invalid native stream",
			ErrNativeEventRejected,
		)
	}

	return nil
}
