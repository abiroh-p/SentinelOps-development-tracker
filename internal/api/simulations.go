package api

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/execution"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

type SimulationService interface {
	Enqueue(
		context.Context,
		execution.Request,
		string,
	) (execution.Job, error)

	Get(
		context.Context,
		string,
	) (execution.Job, error)

	ListAudit(
		context.Context,
		string,
	) ([]execution.AuditEntry, error)
}

type SimulationHandler struct {
	service SimulationService
	auth    *tokenAuth
}

func NewSimulationHandler(
	service SimulationService,
	token string,
) (*SimulationHandler, error) {

	if service == nil {
		return nil, execution.ErrInvalidConfiguration
	}

	auth, err := newTokenAuth(token)

	if err != nil {
		return nil, err
	}

	return &SimulationHandler{
		service: service,
		auth:    auth,
	}, nil
}

func (h *SimulationHandler) Routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc(
		"POST /api/v1/response-plans/{id}/simulations",
		h.enqueue,
	)

	mux.HandleFunc(
		"GET /api/v1/simulation-jobs/{id}",
		h.get,
	)

	mux.HandleFunc(
		"GET /api/v1/simulation-jobs/{id}/audit",
		h.audit,
	)

	return h.auth.Protect(mux)
}

func validSimulationResourceID(id string) bool {
	if len(id) != 64 ||
		id != strings.ToLower(id) {

		return false
	}

	_, err := hex.DecodeString(id)

	return err == nil
}

func writeSimulationError(
	w http.ResponseWriter,
	err error,
) {
	status := http.StatusInternalServerError
	message := "simulation operation failed"

	switch {
	case errors.Is(err, execution.ErrInvalidRequest):
		status = http.StatusBadRequest
		message = "invalid simulation request"

	case errors.Is(err, response.ErrPlanNotFound),
		errors.Is(err, execution.ErrJobNotFound):

		status = http.StatusNotFound
		message = "resource not found"

	case errors.Is(err, execution.ErrPlanNotApproved),
		errors.Is(err, execution.ErrInvalidPlan):

		status = http.StatusForbidden
		message = "response plan not authorized for simulation"

	case errors.Is(err, execution.ErrStalePlan),
		errors.Is(err, response.ErrVersionConflict):

		status = http.StatusConflict
		message = "response plan version conflict"

	case errors.Is(err, context.DeadlineExceeded):
		status = http.StatusServiceUnavailable
		message = "simulation service temporarily unavailable"
	}

	writeIncidentJSON(
		w,
		status,
		map[string]string{
			"error": message,
		},
	)
}

func (h *SimulationHandler) enqueue(
	w http.ResponseWriter,
	r *http.Request,
) {
	planID := r.PathValue("id")

	if !validSimulationResourceID(planID) {
		writeSimulationError(
			w,
			execution.ErrInvalidRequest,
		)
		return
	}

	var body struct {
		ExpectedVersion int64 `json:"expected_version"`
	}

	if !decodeIncidentRequest(w, r, &body) {
		return
	}

	req := execution.Request{
		PlanID:          planID,
		ExpectedVersion: body.ExpectedVersion,
	}

	if err := req.Validate(); err != nil {
		writeSimulationError(w, err)
		return
	}

	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)
	defer cancel()

	job, err := h.service.Enqueue(
		ctx,
		req,
		"local-admin",
	)

	if err != nil {
		writeSimulationError(w, err)
		return
	}

	w.Header().Set(
		"Location",
		"/api/v1/simulation-jobs/"+job.ID,
	)

	status := http.StatusOK

	if job.Status == execution.JobPending ||
		job.Status == execution.JobRunning {

		status = http.StatusAccepted
	}

	writeIncidentJSON(w, status, job)
}

func (h *SimulationHandler) get(
	w http.ResponseWriter,
	r *http.Request,
) {
	jobID := r.PathValue("id")

	if !validSimulationResourceID(jobID) {
		writeSimulationError(
			w,
			execution.ErrInvalidRequest,
		)
		return
	}

	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)
	defer cancel()

	job, err := h.service.Get(
		ctx,
		jobID,
	)

	if err != nil {
		writeSimulationError(w, err)
		return
	}

	writeIncidentJSON(
		w,
		http.StatusOK,
		job,
	)
}

func (h *SimulationHandler) audit(
	w http.ResponseWriter,
	r *http.Request,
) {
	jobID := r.PathValue("id")

	if !validSimulationResourceID(jobID) {
		writeSimulationError(
			w,
			execution.ErrInvalidRequest,
		)
		return
	}

	ctx, cancel := context.WithTimeout(
		r.Context(),
		3*time.Second,
	)
	defer cancel()

	entries, err := h.service.ListAudit(
		ctx,
		jobID,
	)

	if err != nil {
		writeSimulationError(w, err)
		return
	}

	writeIncidentJSON(
		w,
		http.StatusOK,
		entries,
	)
}
