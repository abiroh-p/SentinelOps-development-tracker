package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/incident"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/policy"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/response"
)

type responseServiceStub struct {
	called string
	id     string
	actor  string
	err    error
	deny   bool
	stale  bool
}

func (s *responseServiceStub) RequestPlan(
	ctx context.Context,
	req response.PreviewRequest,
	actor string,
) (response.Submission, error) {

	s.called = "request"
	s.id = req.IncidentID
	s.actor = actor

	if s.err != nil {
		return response.Submission{}, s.err
	}

	result := response.Submission{
		Decision: policy.Decision{
			PlanAllowed: !s.deny,
		},
	}

	if s.deny {
		return result, nil
	}

	result.Record = &response.Record{
		Plan: response.Plan{
			ID:               "plan-demo",
			IncidentID:       req.IncidentID,
			Mode:             "dry_run",
			RequiresApproval: true,
		},
		Status:  response.StatusPendingApproval,
		Version: 1,
	}

	return result, nil
}

func (s *responseServiceStub) Get(
	ctx context.Context,
	id string,
) (response.Record, error) {

	s.called = "get"
	s.id = id

	return response.Record{
		Plan: response.Plan{
			ID:   id,
			Mode: "dry_run",
		},
		Status:  response.StatusPendingApproval,
		Version: 1,
	}, s.err
}

func (s *responseServiceStub) Review(
	ctx context.Context,
	req response.ReviewRequest,
	actor string,
) (response.Record, error) {

	s.called = "review"
	s.id = req.PlanID
	s.actor = actor

	status := response.StatusApproved

	if req.Decision == response.DecisionReject {
		status = response.StatusRejected
	}

	if s.stale {
		status = response.StatusStale
	}

	return response.Record{
		Plan: response.Plan{
			ID:   req.PlanID,
			Mode: "dry_run",
		},
		Status:  status,
		Version: 2,
	}, s.err
}

func (s *responseServiceStub) ListAudit(
	ctx context.Context,
	id string,
) ([]response.AuditEntry, error) {

	s.called = "audit"
	s.id = id

	return []response.AuditEntry{
		{
			ID:          1,
			PlanID:      id,
			Action:      "requested",
			ActorID:     "local-admin",
			PlanVersion: 1,
		},
	}, s.err
}

func TestResponseAuthentication(t *testing.T) {
	token := strings.Repeat("a", 64)

	tests := []struct {
		method string
		path   string
	}{
		{
			"POST",
			"/api/v1/incidents/incident-demo/response-plans",
		},
		{
			"GET",
			"/api/v1/response-plans/plan-demo",
		},
		{
			"POST",
			"/api/v1/response-plans/plan-demo/reviews",
		},
		{
			"GET",
			"/api/v1/response-plans/plan-demo/audit",
		},
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			for _, authorization := range []string{
				"",
				"Bearer invalid-token",
			} {
				service := &responseServiceStub{}

				handler, err := NewResponseHandler(
					service,
					token,
				)

				if err != nil {
					t.Fatal(err)
				}

				req := httptest.NewRequest(
					tt.method,
					tt.path,
					nil,
				)

				if authorization != "" {
					req.Header.Set(
						"Authorization",
						authorization,
					)
				}

				recorder := httptest.NewRecorder()

				handler.Routes().ServeHTTP(
					recorder,
					req,
				)

				if recorder.Code != http.StatusUnauthorized {
					t.Fatalf(
						"expected 401, got %d",
						recorder.Code,
					)
				}

				if service.called != "" {
					t.Fatal("unauthorized request reached service")
				}
			}
		})
	}
}

func TestResponseHandler(t *testing.T) {
	token := strings.Repeat("a", 64)

	createPath := "/api/v1/incidents/incident-demo/response-plans"
	planPath := "/api/v1/response-plans/plan-demo"
	reviewPath := planPath + "/reviews"

	createBody := `{"expected_version":2,"action":"isolate_pod"}`

	reviewBody := `{
		"expected_version":1,
		"decision":"approve",
		"reason":"Verified incident evidence"
	}`

	tests := []struct {
		name   string
		method string
		path   string
		body   string
		status int
		called string
		err    error
		deny   bool
		stale  bool
	}{
		{
			name:   "request response plan",
			method: "POST",
			path:   createPath,
			body:   createBody,
			status: 200,
			called: "request",
		},
		{
			name:   "policy denied",
			method: "POST",
			path:   createPath,
			body:   createBody,
			status: 403,
			called: "request",
			deny:   true,
		},
		{
			name:   "invalid version",
			method: "POST",
			path:   createPath,
			body:   `{"expected_version":0,"action":"isolate_pod"}`,
			status: 400,
		},
		{
			name:   "unsupported action",
			method: "POST",
			path:   createPath,
			body:   `{"expected_version":2,"action":"delete_pod"}`,
			status: 400,
		},
		{
			name:   "forged workload target",
			method: "POST",
			path:   createPath,
			body:   `{"expected_version":2,"action":"isolate_pod","target":{}}`,
			status: 400,
		},
		{
			name:   "get response plan",
			method: "GET",
			path:   planPath,
			status: 200,
			called: "get",
		},
		{
			name:   "plan not found",
			method: "GET",
			path:   planPath,
			status: 404,
			called: "get",
			err:    response.ErrPlanNotFound,
		},
		{
			name:   "approve plan",
			method: "POST",
			path:   reviewPath,
			body:   reviewBody,
			status: 200,
			called: "review",
		},
		{
			name:   "reject plan",
			method: "POST",
			path:   reviewPath,
			body:   `{"expected_version":1,"decision":"reject","reason":"Not appropriate"}`,
			status: 200,
			called: "review",
		},
		{
			name:   "stale plan",
			method: "POST",
			path:   reviewPath,
			body:   reviewBody,
			status: 200,
			called: "review",
			stale:  true,
		},
		{
			name:   "forged actor",
			method: "POST",
			path:   reviewPath,
			body:   `{"expected_version":1,"decision":"approve","reason":"test","actor_id":"other-admin"}`,
			status: 400,
		},
		{
			name:   "missing review reason",
			method: "POST",
			path:   reviewPath,
			body:   `{"expected_version":1,"decision":"approve"}`,
			status: 400,
		},
		{
			name:   "review version conflict",
			method: "POST",
			path:   reviewPath,
			body:   reviewBody,
			status: 409,
			called: "review",
			err:    response.ErrVersionConflict,
		},
		{
			name:   "already reviewed",
			method: "POST",
			path:   reviewPath,
			body:   reviewBody,
			status: 409,
			called: "review",
			err:    response.ErrPlanNotPending,
		},
		{
			name:   "incident version conflict",
			method: "POST",
			path:   createPath,
			body:   createBody,
			status: 409,
			called: "request",
			err:    incident.ErrVersionConflict,
		},
		{
			name:   "retrieve audit",
			method: "GET",
			path:   planPath + "/audit",
			status: 200,
			called: "audit",
		},
		{
			name:   "backend unavailable",
			method: "GET",
			path:   planPath,
			status: 503,
			called: "get",
			err:    errors.New("internal database detail"),
		},
		{
			name:   "oversized JSON body",
			method: "POST",
			path:   createPath,
			body:   strings.Repeat(" ", 17<<10),
			status: 413,
		},
		{
			name:   "multiple JSON objects",
			method: "POST",
			path:   createPath,
			body:   createBody + "{}",
			status: 400,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := &responseServiceStub{
				err:   tt.err,
				deny:  tt.deny,
				stale: tt.stale,
			}

			handler, err := NewResponseHandler(
				service,
				token,
			)

			if err != nil {
				t.Fatal(err)
			}

			req := httptest.NewRequest(
				tt.method,
				tt.path,
				strings.NewReader(tt.body),
			)

			req.Header.Set(
				"Authorization",
				"Bearer "+token,
			)

			req.Header.Set(
				"Content-Type",
				"application/json",
			)

			recorder := httptest.NewRecorder()

			handler.Routes().ServeHTTP(
				recorder,
				req,
			)

			if recorder.Code != tt.status {
				t.Fatalf(
					"expected %d, got %d: %s",
					tt.status,
					recorder.Code,
					recorder.Body.String(),
				)
			}

			if service.called != tt.called {
				t.Fatalf(
					"expected service call %q, got %q",
					tt.called,
					service.called,
				)
			}

			if service.called == "request" {
				if service.id != "incident-demo" {
					t.Fatal("incorrect incident ID")
				}
			} else if service.called != "" {
				if service.id != "plan-demo" {
					t.Fatal("incorrect response plan ID")
				}
			}

			if tt.called == "request" ||
				tt.called == "review" {

				if service.actor != "local-admin" {
					t.Fatal("incorrect actor identity")
				}
			}

			if tt.stale &&
				!strings.Contains(
					recorder.Body.String(),
					`"status":"stale"`,
				) {

				t.Fatal("expected stale response record")
			}

			if strings.Contains(
				recorder.Body.String(),
				"internal database detail",
			) {
				t.Fatal("internal database error leaked")
			}
		})
	}
}
