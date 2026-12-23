package api

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/storage"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/normalization"
)

const maxBodySize = 1 << 20 // 1 MiB

type Server struct {
	logger     *slog.Logger
	normalizer normalization.Normalizer
	repository storage.EventRepository
	readiness  func(context.Context) error
}

func NewServer(
	logger *slog.Logger,
	normalizer normalization.Normalizer,
	repository storage.EventRepository,
	readiness func(context.Context) error,
) *Server {

	return &Server{
		logger:     logger,
		normalizer: normalizer,
		repository: repository,
		readiness:  readiness,
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", s.health)

	mux.HandleFunc("GET /readyz", s.ready)

	mux.HandleFunc(
		"POST /api/v1/events/kubearmor",
		s.ingestEvent,
	)

	return mux
}

func (s *Server) writeJSON(
	w http.ResponseWriter,
	status int,
	data any,
) {
	w.Header().Set(
		"Content-Type",
		"application/json",
	)

	w.WriteHeader(status)

	if err := json.NewEncoder(w).Encode(data); err != nil {
		s.logger.Error(
			"Failed to encode response",
			"error", err,
		)
	}
}

func (s *Server) health(
	w http.ResponseWriter,
	r *http.Request,
) {
	s.writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "sentinelops-core",
	})
}

func (s *Server) ingestEvent(
	w http.ResponseWriter,
	r *http.Request,
) {
	receivedAt := time.Now().UTC()

	mediaType, _, err := mime.ParseMediaType(
		r.Header.Get("Content-Type"),
	)

	if err != nil || mediaType != "application/json" {
		s.writeJSON(
			w,
			http.StatusUnsupportedMediaType,
			map[string]string{
				"error": "application/json is required",
			},
		)
		return
	}

	r.Body = http.MaxBytesReader(
		w,
		r.Body,
		maxBodySize,
	)

	defer r.Body.Close()

	raw, err := io.ReadAll(r.Body)

	if err != nil {
		var sizeErr *http.MaxBytesError

		if errors.As(err, &sizeErr) {
			s.writeJSON(
				w,
				http.StatusRequestEntityTooLarge,
				map[string]string{
					"error": "request body too large",
				},
			)
			return
		}

		s.writeJSON(
			w,
			http.StatusBadRequest,
			map[string]string{
				"error": "unable to read request body",
			},
		)
		return
	}

	normalized, err := s.normalizer.Normalize(
		raw,
		receivedAt,
	)

	if err != nil {
		s.logger.Warn(
			"Rejected security event",
			"source", s.normalizer.Source(),
		)

		s.writeJSON(
			w,
			http.StatusBadRequest,
			map[string]string{
				"error": "invalid security event",
			},
		)
		return
	}

	s.logger.Info(
		"Security event normalized",
		"event_id", normalized.ID,
		"source", normalized.Source,
		"severity", normalized.Severity,
		"category", normalized.Category,
	)

	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)

	defer cancel()

	inserted, err := s.repository.Save(
		ctx,
		normalized,
	)

	if err != nil {
		s.logger.Error(
			"Failed to persist security event",
			"event_id", normalized.ID,
			"source", normalized.Source,
		)

		s.writeJSON(
			w,
			http.StatusServiceUnavailable,
			map[string]string{
				"error": "event storage unavailable",
			},
		)

		return
	}

	if !inserted {
		s.logger.Info(
			"Duplicate security event ignored",
			"event_id", normalized.ID,
		)

		s.writeJSON(
			w,
			http.StatusOK,
			map[string]string{
				"status":   "duplicate",
				"event_id": normalized.ID,
			},
		)

		return
	}

	s.logger.Info(
		"Security event persisted",
		"event_id", normalized.ID,
		"source", normalized.Source,
		"severity", normalized.Severity,
		"category", normalized.Category,
	)

	s.writeJSON(
		w,
		http.StatusCreated,
		map[string]string{
			"status":   "created",
			"event_id": normalized.ID,
		},
	)
}

func (s *Server) ready(
	w http.ResponseWriter,
	r *http.Request,
) {
	ctx, cancel := context.WithTimeout(
		r.Context(),
		2*time.Second,
	)

	defer cancel()

	if err := s.readiness(ctx); err != nil {
		s.writeJSON(
			w,
			http.StatusServiceUnavailable,
			map[string]string{
				"status":   "not_ready",
				"database": "unavailable",
			},
		)

		return
	}

	s.writeJSON(
		w,
		http.StatusOK,
		map[string]string{
			"status":   "ready",
			"database": "available",
		},
	)
}
