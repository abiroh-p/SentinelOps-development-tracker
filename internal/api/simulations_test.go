package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/execution"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

type simulationServiceStub struct {
	job          execution.Job
	enqueueErr   error
	getErr       error
	enqueueCalls int
	lastRequest  execution.Request
	lastActor    string
}

func (s *simulationServiceStub) Enqueue(
	_ context.Context,
	req execution.Request,
	actorID string,
) (execution.Job, error) {

	s.enqueueCalls++
	s.lastRequest = req
	s.lastActor = actorID

	return s.job, s.enqueueErr
}

func (s *simulationServiceStub) Get(
	_ context.Context,
	_ string,
) (execution.Job, error) {

	return s.job, s.getErr
}

func (s *simulationServiceStub) ListAudit(
	_ context.Context,
	_ string,
) ([]execution.AuditEntry, error) {

	return []execution.AuditEntry{
		{
			ID:         1,
			JobID:      s.job.ID,
			Action:     "queued",
			ActorID:    "local-admin",
			JobVersion: 1,
		},
	}, nil
}

func TestSimulationAPI(t *testing.T) {
	token := strings.Repeat("a", 64)
	planID := strings.Repeat("b", 64)

	jobID := execution.SimulationID(
		planID,
		2,
	)

	service := &simulationServiceStub{
		job: execution.Job{
			ID:          jobID,
			PlanID:      planID,
			PlanVersion: 2,
			Mode:        "simulation",
			Status:      execution.JobPending,
			Version:     1,
		},
	}

	handler, err := NewSimulationHandler(
		service,
		token,
	)

	if err != nil {
		t.Fatal(err)
	}

	routes := handler.Routes()

	send := func(
		method string,
		path string,
		body string,
		authToken string,
	) *httptest.ResponseRecorder {

		req := httptest.NewRequest(
			method,
			path,
			strings.NewReader(body),
		)

		req.Header.Set(
			"Content-Type",
			"application/json",
		)

		if authToken != "" {
			req.Header.Set(
				"Authorization",
				"Bearer "+authToken,
			)
		}

		recorder := httptest.NewRecorder()

		routes.ServeHTTP(
			recorder,
			req,
		)

		return recorder
	}

	enqueuePath := "/api/v1/response-plans/" +
		planID + "/simulations"

	jobPath := "/api/v1/simulation-jobs/" +
		jobID

	t.Run("authentication required", func(t *testing.T) {
		result := send(
			http.MethodPost,
			enqueuePath,
			`{"expected_version":2}`,
			"",
		)

		if result.Code != http.StatusUnauthorized {
			t.Fatalf("unexpected status: %d", result.Code)
		}

		if service.enqueueCalls != 0 {
			t.Fatal("unauthenticated request reached service")
		}
	})

	t.Run("unknown fields rejected", func(t *testing.T) {
		result := send(
			http.MethodPost,
			enqueuePath,
			`{"expected_version":2,"actor_id":"attacker"}`,
			token,
		)

		if result.Code != http.StatusBadRequest {
			t.Fatalf("unexpected status: %d", result.Code)
		}

		if service.enqueueCalls != 0 {
			t.Fatal("invalid request reached service")
		}
	})

	t.Run("invalid version", func(t *testing.T) {
		result := send(
			http.MethodPost,
			enqueuePath,
			`{"expected_version":0}`,
			token,
		)

		if result.Code != http.StatusBadRequest {
			t.Fatalf("unexpected status: %d", result.Code)
		}
	})

	t.Run("enqueue approved plan", func(t *testing.T) {
		result := send(
			http.MethodPost,
			enqueuePath,
			`{"expected_version":2}`,
			token,
		)

		if result.Code != http.StatusAccepted {
			t.Fatalf(
				"unexpected response: %d %s",
				result.Code,
				result.Body.String(),
			)
		}

		if service.lastActor != "local-admin" ||
			service.lastRequest.PlanID != planID ||
			service.lastRequest.ExpectedVersion != 2 {

			t.Fatal("incorrect server-derived request")
		}

		if result.Header().Get("Location") != jobPath {
			t.Fatal("incorrect job location")
		}

		var job execution.Job

		if err := json.Unmarshal(
			result.Body.Bytes(),
			&job,
		); err != nil {
			t.Fatal(err)
		}

		if job.ID != jobID {
			t.Fatal("incorrect simulation job")
		}

		if strings.Contains(
			result.Body.String(),
			"lease_token",
		) {
			t.Fatal("lease token exposed")
		}
	})

	t.Run("unapproved response plan", func(t *testing.T) {
		service.enqueueErr = execution.ErrPlanNotApproved
		defer func() {
			service.enqueueErr = nil
		}()

		result := send(
			http.MethodPost,
			enqueuePath,
			`{"expected_version":2}`,
			token,
		)

		if result.Code != http.StatusForbidden {
			t.Fatalf("unexpected status: %d", result.Code)
		}
	})

	t.Run("stale response plan", func(t *testing.T) {
		service.enqueueErr = execution.ErrStalePlan
		defer func() {
			service.enqueueErr = nil
		}()

		result := send(
			http.MethodPost,
			enqueuePath,
			`{"expected_version":2}`,
			token,
		)

		if result.Code != http.StatusConflict {
			t.Fatalf("unexpected status: %d", result.Code)
		}
	})

	t.Run("missing response plan", func(t *testing.T) {
		service.enqueueErr = response.ErrPlanNotFound
		defer func() {
			service.enqueueErr = nil
		}()

		result := send(
			http.MethodPost,
			enqueuePath,
			`{"expected_version":2}`,
			token,
		)

		if result.Code != http.StatusNotFound {
			t.Fatalf("unexpected status: %d", result.Code)
		}
	})

	t.Run("get job unauthorized", func(t *testing.T) {
		result := send(
			http.MethodGet,
			jobPath,
			"",
			"",
		)

		if result.Code != http.StatusUnauthorized {
			t.Fatalf("unexpected status: %d", result.Code)
		}
	})

	t.Run("get job", func(t *testing.T) {
		result := send(
			http.MethodGet,
			jobPath,
			"",
			token,
		)

		if result.Code != http.StatusOK {
			t.Fatalf("unexpected status: %d", result.Code)
		}
	})

	t.Run("job not found", func(t *testing.T) {
		service.getErr = execution.ErrJobNotFound
		defer func() {
			service.getErr = nil
		}()

		result := send(
			http.MethodGet,
			jobPath,
			"",
			token,
		)

		if result.Code != http.StatusNotFound {
			t.Fatalf("unexpected status: %d", result.Code)
		}
	})

	t.Run("audit authentication required", func(t *testing.T) {
		result := send(
			http.MethodGet,
			jobPath+"/audit",
			"",
			"",
		)

		if result.Code != http.StatusUnauthorized {
			t.Fatalf("unexpected status: %d", result.Code)
		}
	})

	t.Run("get audit", func(t *testing.T) {
		result := send(
			http.MethodGet,
			jobPath+"/audit",
			"",
			token,
		)

		if result.Code != http.StatusOK {
			t.Fatalf("unexpected status: %d", result.Code)
		}

		var entries []execution.AuditEntry

		if err := json.Unmarshal(
			result.Body.Bytes(),
			&entries,
		); err != nil {
			t.Fatal(err)
		}

		if len(entries) != 1 ||
			entries[0].Action != "queued" {

			t.Fatal("unexpected audit response")
		}
	})
}
