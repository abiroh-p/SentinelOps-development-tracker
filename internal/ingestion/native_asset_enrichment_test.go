package ingestion

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
)

type contextualTestNormalizer struct {
	e event.Event
}

func (n contextualTestNormalizer) Normalize(
	context.Context,
	[]byte,
	time.Time,
) (event.Event, error) {

	return n.e, nil
}

type contextualTestRepository struct {
	plainCalls      int
	contextualCalls int
	inserted        bool
	contextualErr   error
}

func (r *contextualTestRepository) Save(
	context.Context,
	event.Event,
) (bool, error) {

	r.plainCalls++

	return r.inserted, nil
}

func (r *contextualTestRepository) SaveWithRuntimeAsset(
	context.Context,
	event.Event,
	kube.RuntimeAssetSnapshot,
) (bool, error) {

	r.contextualCalls++

	return r.inserted, r.contextualErr
}

type contextualTestDiscoverer struct {
	snapshot kube.RuntimeAssetSnapshot
	err      error
}

func (d contextualTestDiscoverer) DiscoverRuntimeAsset(
	context.Context,
	kube.RuntimeObservation,
) (kube.RuntimeAssetSnapshot, error) {

	return d.snapshot, d.err
}

func contextualIngestionFixture() (
	event.Event,
	kube.RuntimeAssetSnapshot,
	NativeIngestionScope,
) {

	now := time.Now().UTC()

	snapshot := kube.RuntimeAssetSnapshot{
		SchemaVersion:   "1.1",
		ClusterID:       "test-cluster",
		ClusterUID:      "test-cluster-uid",
		Namespace:       "runtime-test",
		NamespaceUID:    "test-namespace-uid",
		PodName:         "runtime-probe",
		PodUID:          "test-pod-uid",
		ContainerName:   "probe",
		ContainerID:     "containerd://" + strings.Repeat("a", 64),
		NodeName:        "test-node",
		ResourceVersion: "100",
		CapturedAt:      now,
		EventObservedAt: now.Add(-time.Second),
	}

	e := event.Event{
		ID:            strings.Repeat("b", 64),
		SchemaVersion: "1.0",
		Timestamp:     snapshot.EventObservedAt,
		IngestedAt:    now,
		Source:        "kubearmor-native",
		Category:      event.CategoryProcess,
		Severity:      event.SeverityInfo,
		ClusterID:     snapshot.ClusterID,
		Action:        "exec",
		Outcome:       event.OutcomeAllowed,
		Resource:      "/bin/echo",

		Workload: &event.Workload{
			Namespace:     snapshot.Namespace,
			PodName:       snapshot.PodName,
			PodUID:        snapshot.PodUID,
			ContainerName: snapshot.ContainerName,
			NodeName:      snapshot.NodeName,
		},

		Attributes: map[string]string{
			"cluster_uid":           snapshot.ClusterUID,
			"namespace_uid":         snapshot.NamespaceUID,
			"container_id":          snapshot.ContainerID,
			"pod_resource_version":  snapshot.ResourceVersion,
			"provenance":            "native_runtime",
			"identity_status":       "current_container_match",
			"sensor_authentication": "unverified",
			"source_stream":         "logs",
		},
	}

	scope := NativeIngestionScope{
		ClusterID:  snapshot.ClusterID,
		ClusterUID: snapshot.ClusterUID,
		Namespace:  snapshot.Namespace,
		PodName:    snapshot.PodName,
	}

	return e, snapshot, scope
}

func TestContextualNativeIngestion(t *testing.T) {

	tests := []struct {
		name string

		discoveryErr error
		databaseErr  error
		mismatch     bool
		stale        bool
		duplicate    bool

		expectedStatus NativeAssetContextStatus

		plainCalls      int
		contextualCalls int
	}{
		{
			name: "verified snapshot attached",

			expectedStatus:  NativeAssetAttached,
			contextualCalls: 1,
		},
		{
			name: "discovery failure preserves event",

			discoveryErr: errors.New("discovery unavailable"),

			expectedStatus: NativeAssetUnavailable,
			plainCalls:     1,
		},
		{
			name: "identity mismatch preserves event",

			mismatch: true,

			expectedStatus: NativeAssetMismatch,
			plainCalls:     1,
		},
		{
			name: "stale context preserves event",

			stale: true,

			expectedStatus: NativeAssetStale,
			plainCalls:     1,
		},
		{
			name: "duplicate leaves association unchanged",

			duplicate: true,

			expectedStatus:  NativeAssetUnchanged,
			contextualCalls: 1,
		},
		{
			name: "transaction failure does not fall back",

			databaseErr: errors.New("database failure"),

			contextualCalls: 1,
		},
	}

	for _, tt := range tests {

		t.Run(tt.name, func(t *testing.T) {

			e, snapshot, scope :=
				contextualIngestionFixture()

			if tt.mismatch {
				snapshot.PodUID = "replacement-pod"
			}

			if tt.stale {

				e.Timestamp =
					snapshot.CapturedAt.Add(-time.Minute)

				snapshot.EventObservedAt = e.Timestamp
			}

			repository := &contextualTestRepository{
				inserted:      !tt.duplicate,
				contextualErr: tt.databaseErr,
			}

			service, err := NewContextualNativeIngestionService(
				contextualTestNormalizer{e: e},
				repository,
				scope,
				contextualTestDiscoverer{
					snapshot: snapshot,
					err:      tt.discoveryErr,
				},
			)

			if err != nil {
				t.Fatal(err)
			}

			receipt, err := service.Ingest(
				context.Background(),
				[]byte("{}"),
			)

			if repository.plainCalls != tt.plainCalls ||
				repository.contextualCalls != tt.contextualCalls {

				t.Fatal("unexpected repository operation")
			}

			if tt.databaseErr != nil {

				if !errors.Is(err, ErrNativePersistence) {
					t.Fatalf("expected persistence error, got %v", err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if receipt.AssetContextStatus != tt.expectedStatus {
				t.Fatalf(
					"unexpected enrichment status: %s",
					receipt.AssetContextStatus,
				)
			}

			if tt.duplicate && receipt.Status != NativeDuplicate {
				t.Fatal("incorrect duplicate status")
			}

			if !tt.duplicate && receipt.Status != NativeCreated {
				t.Fatal("incorrect created status")
			}
		})
	}
}
