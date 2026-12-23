package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
)

type mockRepository struct {
	events map[string]event.Event
	err    error
}

func (m *mockRepository) Save(
	ctx context.Context,
	e event.Event,
) (bool, error) {

	if m.err != nil {
		return false, m.err
	}

	if _, exists := m.events[e.ID]; exists {
		return false, nil
	}

	m.events[e.ID] = e

	return true, nil
}

func TestServerRoutes(t *testing.T) {
	logger := slog.New(
		slog.NewJSONHandler(io.Discard, nil),
	)

	normalizer := &normalization.KubeArmorNormalizer{
		ClusterID: "test-cluster",
	}

	repository := &mockRepository{
		events: make(map[string]event.Event),
	}

	ready := func(ctx context.Context) error {
		return nil
	}

	handler := NewServer(
		logger,
		normalizer,
		repository,
		ready,
	).Routes()

	fixture, err := os.ReadFile(
		"../../tests/fixtures/kubearmor-process.json",
	)

	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name        string
		method      string
		path        string
		contentType string
		body        []byte
		wantStatus  int
	}{
		{
			name:       "health",
			method:     "GET",
			path:       "/healthz",
			wantStatus: 200,
		},
		{
			name:       "readiness",
			method:     "GET",
			path:       "/readyz",
			wantStatus: 200,
		},
		{
			name:        "new event",
			method:      "POST",
			path:        "/api/v1/events/kubearmor",
			contentType: "application/json",
			body:        fixture,
			wantStatus:  201,
		},
		{
			name:        "duplicate event",
			method:      "POST",
			path:        "/api/v1/events/kubearmor",
			contentType: "application/json",
			body:        fixture,
			wantStatus:  200,
		},
		{
			name:        "invalid event",
			method:      "POST",
			path:        "/api/v1/events/kubearmor",
			contentType: "application/json",
			body:        []byte(`{"invalid": true}`),
			wantStatus:  400,
		},
		{
			name:        "invalid content type",
			method:      "POST",
			path:        "/api/v1/events/kubearmor",
			contentType: "text/plain",
			body:        fixture,
			wantStatus:  415,
		},
		{
			name:        "oversized body",
			method:      "POST",
			path:        "/api/v1/events/kubearmor",
			contentType: "application/json",
			body:        make([]byte, maxBodySize+1),
			wantStatus:  413,
		},
		{
			name:       "unsupported method",
			method:     "GET",
			path:       "/api/v1/events/kubearmor",
			wantStatus: 405,
		},
		{
			name:       "unknown endpoint",
			method:     "GET",
			path:       "/unknown",
			wantStatus: 404,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(
				tt.method,
				tt.path,
				bytes.NewReader(tt.body),
			)

			if tt.contentType != "" {
				req.Header.Set(
					"Content-Type",
					tt.contentType,
				)
			}

			recorder := httptest.NewRecorder()

			handler.ServeHTTP(recorder, req)

			if recorder.Code != tt.wantStatus {
				t.Errorf(
					"expected status %d, got %d",
					tt.wantStatus,
					recorder.Code,
				)
			}
		})
	}

	if len(repository.events) != 1 {
		t.Errorf(
			"expected one stored event, got %d",
			len(repository.events),
		)
	}
}

func TestDatabaseUnavailable(t *testing.T) {
	logger := slog.New(
		slog.NewJSONHandler(io.Discard, nil),
	)

	normalizer := &normalization.KubeArmorNormalizer{
		ClusterID: "test-cluster",
	}

	repository := &mockRepository{
		err: errors.New("database unavailable"),
	}

	ready := func(ctx context.Context) error {
		return errors.New("database unavailable")
	}

	handler := NewServer(
		logger,
		normalizer,
		repository,
		ready,
	).Routes()

	fixture, err := os.ReadFile(
		"../../tests/fixtures/kubearmor-process.json",
	)

	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(
		"POST",
		"/api/v1/events/kubearmor",
		bytes.NewReader(fixture),
	)

	req.Header.Set(
		"Content-Type",
		"application/json",
	)

	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)

	if recorder.Code != 503 {
		t.Errorf(
			"expected 503, got %d",
			recorder.Code,
		)
	}

	req = httptest.NewRequest("GET", "/readyz", nil)

	recorder = httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)

	if recorder.Code != 503 {
		t.Errorf(
			"expected readiness failure, got %d",
			recorder.Code,
		)
	}

	req = httptest.NewRequest("GET", "/healthz", nil)

	recorder = httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)

	if recorder.Code != 200 {
		t.Errorf(
			"expected service to remain alive, got %d",
			recorder.Code,
		)
	}
}
