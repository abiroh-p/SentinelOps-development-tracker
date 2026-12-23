package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
)

type IncidentService interface {
	ListRecent(context.Context) ([]incident.ListItem, error)

	GetSummary(
		context.Context,
		string,
		string,
		string,
	) (incident.Summary, error)

	ListAudit(
		context.Context,
		string,
	) ([]incident.AuditEntry, error)

	Transition(
		context.Context,
		incident.TransitionRequest,
	) (incident.State, error)

	AddNote(
		context.Context,
		incident.NoteRequest,
	) error
}

type IncidentHandler struct {
	service          IncidentService
	auth             *tokenAuth
	modelVersion     string
	inventoryVersion string
}

func NewIncidentHandler(
	service IncidentService,
	token string,
	modelVersion string,
	inventoryVersion string,
) (*IncidentHandler, error) {

	auth, err := newTokenAuth(token)
	if err != nil {
		return nil, err
	}

	return &IncidentHandler{
		service:          service,
		auth:             auth,
		modelVersion:     modelVersion,
		inventoryVersion: inventoryVersion,
	}, nil
}

func (h *IncidentHandler) Routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc(
		"GET /api/v1/incidents",
		h.list,
	)

	mux.HandleFunc(
		"GET /api/v1/incidents/{id}",
		h.summary,
	)

	mux.HandleFunc(
		"GET /api/v1/incidents/{id}/audit",
		h.audit,
	)

	mux.HandleFunc(
		"POST /api/v1/incidents/{id}/transitions",
		h.transition,
	)

	mux.HandleFunc(
		"POST /api/v1/incidents/{id}/notes",
		h.note,
	)

	return h.auth.Protect(mux)
}

func writeIncidentJSON(
	w http.ResponseWriter,
	status int,
	data any,
) {
	w.Header().Set(
		"Content-Type",
		"application/json",
	)

	w.WriteHeader(status)

	_ = json.NewEncoder(w).Encode(data)
}

func writeIncidentError(
	w http.ResponseWriter,
	err error,
) {
	status := http.StatusServiceUnavailable
	message := "incident service unavailable"

	switch {
	case errors.Is(err, incident.ErrNotFound):
		status = http.StatusNotFound
		message = "incident not found"

	case errors.Is(err, incident.ErrVersionConflict):
		status = http.StatusConflict
		message = "incident version conflict"

	case errors.Is(err, incident.ErrInvalidTransition):
		status = http.StatusConflict
		message = "invalid incident transition"
	}

	writeIncidentJSON(
		w,
		status,
		map[string]string{"error": message},
	)
}

func (h *IncidentHandler) list(
	w http.ResponseWriter,
	r *http.Request,
) {
	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)
	defer cancel()

	items, err := h.service.ListRecent(ctx)

	if err != nil {
		writeIncidentError(w, err)
		return
	}

	writeIncidentJSON(w, http.StatusOK, items)
}

func (h *IncidentHandler) summary(
	w http.ResponseWriter,
	r *http.Request,
) {
	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)
	defer cancel()

	result, err := h.service.GetSummary(
		ctx,
		r.PathValue("id"),
		h.modelVersion,
		h.inventoryVersion,
	)

	if err != nil {
		writeIncidentError(w, err)
		return
	}

	writeIncidentJSON(w, http.StatusOK, result)
}

func (h *IncidentHandler) audit(
	w http.ResponseWriter,
	r *http.Request,
) {
	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)
	defer cancel()

	entries, err := h.service.ListAudit(
		ctx,
		r.PathValue("id"),
	)

	if err != nil {
		writeIncidentError(w, err)
		return
	}

	writeIncidentJSON(w, http.StatusOK, entries)
}

func decodeIncidentRequest(
	w http.ResponseWriter,
	r *http.Request,
	target any,
) bool {

	mediaType, _, err := mime.ParseMediaType(
		r.Header.Get("Content-Type"),
	)

	if err != nil || mediaType != "application/json" {
		writeIncidentJSON(
			w,
			http.StatusUnsupportedMediaType,
			map[string]string{
				"error": "application/json required",
			},
		)
		return false
	}

	r.Body = http.MaxBytesReader(
		w,
		r.Body,
		16<<10,
	)
	defer r.Body.Close()

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	err = decoder.Decode(target)

	if err == nil {
		var extra any

		err = decoder.Decode(&extra)

		if errors.Is(err, io.EOF) {
			return true
		}
	}

	var sizeErr *http.MaxBytesError

	if errors.As(err, &sizeErr) {
		writeIncidentJSON(
			w,
			http.StatusRequestEntityTooLarge,
			map[string]string{
				"error": "request too large",
			},
		)
		return false
	}

	writeIncidentJSON(
		w,
		http.StatusBadRequest,
		map[string]string{
			"error": "invalid JSON request",
		},
	)

	return false
}

func (h *IncidentHandler) transition(
	w http.ResponseWriter,
	r *http.Request,
) {

	var input struct {
		ExpectedVersion int64           `json:"expected_version"`
		Status          incident.Status `json:"status"`
		Reason          string          `json:"reason"`
	}

	if !decodeIncidentRequest(w, r, &input) {
		return
	}

	req := incident.TransitionRequest{
		IncidentID:      r.PathValue("id"),
		ExpectedVersion: input.ExpectedVersion,
		To:              input.Status,
		ActorID:         "local-admin",
		Reason:          input.Reason,
	}

	if err := req.Validate(); err != nil {
		writeIncidentJSON(
			w,
			http.StatusBadRequest,
			map[string]string{"error": err.Error()},
		)
		return
	}

	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)
	defer cancel()

	result, err := h.service.Transition(ctx, req)

	if err != nil {
		writeIncidentError(w, err)
		return
	}

	writeIncidentJSON(w, http.StatusOK, result)
}

func (h *IncidentHandler) note(
	w http.ResponseWriter,
	r *http.Request,
) {

	var input struct {
		Note string `json:"note"`
	}

	if !decodeIncidentRequest(w, r, &input) {
		return
	}

	req := incident.NoteRequest{
		IncidentID: r.PathValue("id"),
		ActorID:    "local-admin",
		Note:       input.Note,
	}

	if err := req.Validate(); err != nil {
		writeIncidentJSON(
			w,
			http.StatusBadRequest,
			map[string]string{"error": err.Error()},
		)
		return
	}

	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)
	defer cancel()

	if err := h.service.AddNote(ctx, req); err != nil {
		writeIncidentError(w, err)
		return
	}

	writeIncidentJSON(
		w,
		http.StatusCreated,
		map[string]string{
			"status": "note_added",
		},
	)
}
