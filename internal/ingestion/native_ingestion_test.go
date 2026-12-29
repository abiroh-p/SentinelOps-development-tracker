package ingestion

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
)

type nativeNormalizerFunc func(
	context.Context,
	[]byte,
	time.Time,
) (event.Event, error)

func (f nativeNormalizerFunc) Normalize(
	ctx context.Context,
	raw []byte,
	now time.Time,
) (event.Event, error) {

	return f(ctx, raw, now)
}

type nativeStoreFunc func(
	context.Context,
	event.Event,
) (bool, error)

func (f nativeStoreFunc) Save(
	ctx context.Context,
	e event.Event,
) (bool, error) {

	return f(ctx, e)
}

func nativeTestScope() NativeIngestionScope {
	return NativeIngestionScope{
		ClusterID:  "sentinelops-containment",
		ClusterUID: "cluster-uid",
		Namespace:  "runtime-test",
		PodName:    "runtime-probe",
	}
}

func nativeTestEvent(now time.Time) event.Event {
	return event.Event{
		ID:            strings.Repeat("a", 64),
		SchemaVersion: "1.0",
		Timestamp:     now.Add(-time.Second),
		IngestedAt:    now,

		Source:    normalization.NativeKubeArmorSource,
		Category:  event.CategoryProcess,
		Severity:  event.SeverityInfo,
		ClusterID: "sentinelops-containment",

		Workload: &event.Workload{
			Namespace:     "runtime-test",
			PodName:       "runtime-probe",
			PodUID:        "pod-uid",
			ContainerName: "probe",
			NodeName:      "lab-node",
		},

		Action:   "exec",
		Outcome:  event.OutcomeAllowed,
		Resource: "/bin/echo",

		Attributes: map[string]string{
			"provenance":            "native_runtime",
			"identity_status":       "current_container_match",
			"sensor_authentication": "unverified",
			"cluster_uid":           "cluster-uid",
			"namespace_uid":         "namespace-uid",
			"pod_resource_version":  "1234",
			"source_stream":         "logs",
			"container_id":          "containerd://" + strings.Repeat("b", 64),
		},
	}
}

func TestNativeIngestion(t *testing.T) {
	normalizeFailure := errors.New(
		"identity verification failed",
	)

	storageFailure := errors.New(
		"database unavailable",
	)

	tests := []struct {
		name            string
		mutate          func(*event.Event)
		normalizerError error
		storageError    error
		inserted        bool
		wantError       error
		wantStatus      NativeIngestStatus
		wantStoreCalls  int
	}{
		{
			name:           "new event",
			inserted:       true,
			wantStatus:     NativeCreated,
			wantStoreCalls: 1,
		},
		{
			name:           "duplicate event",
			inserted:       false,
			wantStatus:     NativeDuplicate,
			wantStoreCalls: 1,
		},
		{
			name:            "normalization failure",
			normalizerError: normalizeFailure,
			wantError:       ErrNativeNormalization,
		},
		{
			name:           "database failure",
			storageError:   storageFailure,
			wantError:      ErrNativePersistence,
			wantStoreCalls: 1,
		},
		{
			name: "synthetic source rejected",
			mutate: func(e *event.Event) {
				e.Source = "kubearmor"
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "wrong cluster",
			mutate: func(e *event.Event) {
				e.ClusterID = "other-cluster"
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "wrong cluster UID",
			mutate: func(e *event.Event) {
				e.Attributes["cluster_uid"] = "wrong-uid"
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "wrong namespace",
			mutate: func(e *event.Event) {
				e.Workload.Namespace = "payments"
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "wrong pod",
			mutate: func(e *event.Event) {
				e.Workload.PodName = "other-pod"
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "missing pod UID",
			mutate: func(e *event.Event) {
				e.Workload.PodUID = ""
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "missing workload",
			mutate: func(e *event.Event) {
				e.Workload = nil
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "missing container identity",
			mutate: func(e *event.Event) {
				delete(e.Attributes, "container_id")
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "malformed fingerprint",
			mutate: func(e *event.Event) {
				e.ID = "invalid-fingerprint"
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "unverified workload identity",
			mutate: func(e *event.Event) {
				e.Attributes["identity_status"] = "unknown"
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "unsupported sensor trust claim",
			mutate: func(e *event.Event) {
				e.Attributes["sensor_authentication"] = "authenticated"
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "unsupported category",
			mutate: func(e *event.Event) {
				e.Category = event.CategoryNetwork
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "unsupported stream",
			mutate: func(e *event.Event) {
				e.Attributes["source_stream"] = "messages"
			},
			wantError: ErrNativeEventRejected,
		},
		{
			name: "invalid event schema",
			mutate: func(e *event.Event) {
				e.SchemaVersion = "unsupported"
			},
			wantError: ErrNativeEventRejected,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			storeCalls := 0

			normalizer := nativeNormalizerFunc(
				func(
					_ context.Context,
					_ []byte,
					now time.Time,
				) (event.Event, error) {

					if tt.normalizerError != nil {
						return event.Event{}, tt.normalizerError
					}

					e := nativeTestEvent(now)

					if tt.mutate != nil {
						tt.mutate(&e)
					}

					return e, nil
				},
			)

			repository := nativeStoreFunc(
				func(
					_ context.Context,
					e event.Event,
				) (bool, error) {

					storeCalls++

					if err := e.Validate(); err != nil {
						t.Fatal(err)
					}

					return tt.inserted, tt.storageError
				},
			)

			service, err := NewNativeIngestionService(
				normalizer,
				repository,
				nativeTestScope(),
			)

			if err != nil {
				t.Fatal(err)
			}

			receipt, err := service.Ingest(
				context.Background(),
				[]byte(`{"test":"native-envelope"}`),
			)

			if !errors.Is(err, tt.wantError) {
				t.Fatalf(
					"got error %v, expected %v",
					err, tt.wantError,
				)
			}

			if storeCalls != tt.wantStoreCalls {
				t.Fatalf(
					"store calls=%d, expected=%d",
					storeCalls,
					tt.wantStoreCalls,
				)
			}

			if tt.wantError != nil {
				if receipt.EventID != "" {
					t.Fatal(
						"failed ingestion returned successful receipt",
					)
				}

				return
			}

			if receipt.EventID != strings.Repeat("a", 64) ||
				receipt.Status != tt.wantStatus {

				t.Fatalf(
					"unexpected receipt: %+v",
					receipt,
				)
			}
		})
	}
}

func TestNativeIngestionCanceled(t *testing.T) {
	normalizer := nativeNormalizerFunc(
		func(
			context.Context,
			[]byte,
			time.Time,
		) (event.Event, error) {

			t.Fatal("normalizer called after cancellation")

			return event.Event{}, nil
		},
	)

	repository := nativeStoreFunc(
		func(
			context.Context,
			event.Event,
		) (bool, error) {

			t.Fatal("repository called after cancellation")

			return false, nil
		},
	)

	service, err := NewNativeIngestionService(
		normalizer,
		repository,
		nativeTestScope(),
	)

	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	_, err = service.Ingest(
		ctx,
		[]byte("{}"),
	)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

func TestNativeIngestionInvalidConfig(t *testing.T) {
	_, err := NewNativeIngestionService(
		nil,
		nil,
		NativeIngestionScope{},
	)

	if !errors.Is(
		err,
		ErrInvalidNativeIngestionConfig,
	) {
		t.Fatalf("unexpected error: %v", err)
	}
}
