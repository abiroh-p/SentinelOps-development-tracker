package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

type ResponseService interface {
	RequestPlan(
		context.Context,
		response.PreviewRequest,
		string,
	) (response.Submission, error)

	Get(
		context.Context,
		string,
	) (response.Record, error)

	Review(
		context.Context,
		response.ReviewRequest,
		string,
	) (response.Record, error)

	ListAudit(
		context.Context,
		string,
	) ([]response.AuditEntry, error)
}

type ResponseHandler struct {
	service ResponseService
	auth    *tokenAuth
}

func NewResponseHandler(
	service ResponseService,
	token string,
) (*ResponseHandler, error) {

	if service == nil {
		return nil, fmt.Errorf("response service is required")
	}

	auth, err := newTokenAuth(token)

	if err != nil {
		return nil, err
	}

	return &ResponseHandler{
		service: service,
		auth:    auth,
	}, nil
}

func (h *ResponseHandler) Routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc(
		"POST /api/v1/incidents/{id}/response-plans",
		h.requestPlan,
	)

	mux.HandleFunc(
		"GET /api/v1/response-plans/{id}",
		h.getPlan,
	)

	mux.HandleFunc(
		"POST /api/v1/response-plans/{id}/reviews",
		h.review,
	)

	mux.HandleFunc(
		"GET /api/v1/response-plans/{id}/audit",
		h.audit,
	)

	return h.auth.Protect(mux)
}

func (h *ResponseHandler) requestPlan(
	w http.ResponseWriter,
	r *http.Request,
) {

	var input struct {
		ExpectedVersion int64         `json:"expected_version"`
		Action          policy.Action `json:"action"`
	}

	if !decodeIncidentRequest(w, r, &input) {
		return
	}

	if input.ExpectedVersion < 1 ||
		input.Action != policy.ActionIsolatePod {

		writeIncidentJSON(
			w,
			http.StatusBadRequest,
			map[string]string{
				"error": "invalid version or unsupported action",
			},
		)
		return
	}

	req := response.PreviewRequest{
		IncidentID:      r.PathValue("id"),
		ExpectedVersion: input.ExpectedVersion,
		Action:          input.Action,
	}

	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)
	defer cancel()

	result, err := h.service.RequestPlan(
		ctx,
		req,
		"local-admin",
	)

	if err != nil {
		writeResponseError(w, err)
		return
	}

	if !result.Decision.PlanAllowed {
		writeIncidentJSON(
			w,
			http.StatusForbidden,
			result,
		)
		return
	}

	if result.Record == nil {
		writeResponseError(
			w,
			errors.New("missing response plan record"),
		)
		return
	}

	writeIncidentJSON(w, http.StatusOK, result)
}

func (h *ResponseHandler) getPlan(
	w http.ResponseWriter,
	r *http.Request,
) {

	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)
	defer cancel()

	record, err := h.service.Get(
		ctx,
		r.PathValue("id"),
	)

	if err != nil {
		writeResponseError(w, err)
		return
	}

	writeIncidentJSON(w, http.StatusOK, record)
}

func (h *ResponseHandler) review(
	w http.ResponseWriter,
	r *http.Request,
) {

	var req response.ReviewRequest

	if !decodeIncidentRequest(w, r, &req) {
		return
	}

	req.PlanID = r.PathValue("id")

	if err := req.Validate(); err != nil {
		writeIncidentJSON(
			w,
			http.StatusBadRequest,
			map[string]string{
				"error": err.Error(),
			},
		)
		return
	}

	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)
	defer cancel()

	record, err := h.service.Review(
		ctx,
		req,
		"local-admin",
	)

	if err != nil {
		writeResponseError(w, err)
		return
	}

	writeIncidentJSON(w, http.StatusOK, record)
}

func (h *ResponseHandler) audit(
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
		writeResponseError(w, err)
		return
	}

	writeIncidentJSON(w, http.StatusOK, entries)
}

func writeResponseError(
	w http.ResponseWriter,
	err error,
) {

	status := http.StatusServiceUnavailable
	message := "response service unavailable"

	switch {
	case errors.Is(err, incident.ErrNotFound):
		status = http.StatusNotFound
		message = "incident not found"

	case errors.Is(err, response.ErrPlanNotFound):
		status = http.StatusNotFound
		message = "response plan not found"

	case errors.Is(err, incident.ErrVersionConflict):
		status = http.StatusConflict
		message = "incident version conflict"

	case errors.Is(err, response.ErrVersionConflict):
		status = http.StatusConflict
		message = "response plan version conflict"

	case errors.Is(err, response.ErrPlanNotPending):
		status = http.StatusConflict
		message = "response plan is not pending approval"

	case errors.Is(err, response.ErrInvalidReview):
		status = http.StatusBadRequest
		message = "invalid response review"
	}

	writeIncidentJSON(
		w,
		status,
		map[string]string{
			"error": message,
		},
	)
}
