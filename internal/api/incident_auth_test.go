package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIncidentAuthentication(t *testing.T) {
	token := strings.Repeat("a", 64)

	auth, err := newTokenAuth(token)

	if err != nil {
		t.Fatal(err)
	}

	called := false

	handler := auth.Protect(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			},
		),
	)

	tests := []struct {
		name   string
		header string
		want   int
	}{
		{"missing token", "", 401},
		{"wrong token", "Bearer invalid", 401},
		{"wrong scheme", "Basic " + token, 401},
		{"valid token", "Bearer " + token, 200},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called = false

			req := httptest.NewRequest(
				"GET",
				"/api/v1/incidents",
				nil,
			)

			if tt.header != "" {
				req.Header.Set(
					"Authorization",
					tt.header,
				)
			}

			recorder := httptest.NewRecorder()

			handler.ServeHTTP(recorder, req)

			if recorder.Code != tt.want {
				t.Fatalf(
					"expected %d, got %d",
					tt.want,
					recorder.Code,
				)
			}

			if called != (tt.want == 200) {
				t.Fatal("incorrect authentication enforcement")
			}
		})
	}
}

func TestInvalidAdminToken(t *testing.T) {
	_, err := newTokenAuth("short-token")

	if err == nil {
		t.Fatal("expected invalid token error")
	}
}
