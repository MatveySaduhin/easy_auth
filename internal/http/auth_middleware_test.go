package httptransport

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MatveySaduhin/easy_auth/internal/security"
)

func TestAuthenticateWithoutAuthorizationHeader(t *testing.T) {
	validator := &fakeAccessTokenValidator{}
	nextCalled := false
	handler := authenticate(validator, func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/protected", nil)

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}

	if nextCalled {
		t.Fatal("next handler was called")
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "unauthorized")
}

func TestAuthenticateWithInvalidToken(t *testing.T) {
	validator := &fakeAccessTokenValidator{err: errors.New("invalid token")}
	nextCalled := false
	handler := authenticate(validator, func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/protected", nil)
	request.Header.Set("Authorization", "Bearer invalid-token")

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}

	if nextCalled {
		t.Fatal("next handler was called")
	}

	if validator.token != "invalid-token" {
		t.Fatalf("ParseAccessToken() token = %q, want %q", validator.token, "invalid-token")
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "unauthorized")
}

func TestAuthenticateAcceptsBearerSchemeCaseInsensitively(t *testing.T) {
	validator := &fakeAccessTokenValidator{
		claims: security.AccessClaims{
			SessionID: "session-1",
		},
		subject: "user-1",
	}
	nextCalled := false
	handler := authenticate(validator, func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/protected", nil)
	request.Header.Set("Authorization", "bearer valid-token")

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}

	if !nextCalled {
		t.Fatal("next handler was not called")
	}

	if validator.token != "valid-token" {
		t.Fatalf("ParseAccessToken() token = %q, want %q", validator.token, "valid-token")
	}
}

func TestMeEndpointWithValidAuthenticatedContext(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authHandler := NewAuthHandler(nil, logger)
	validator := &fakeAccessTokenValidator{
		claims: security.AccessClaims{
			SessionID: "session-1",
		},
		subject: "user-1",
	}
	router := NewRouter(logger, authHandler, validator)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}

	var response meResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if response.UserID != "user-1" {
		t.Fatalf("response user ID = %q, want %q", response.UserID, "user-1")
	}

	if response.SessionID != "session-1" {
		t.Fatalf("response session ID = %q, want %q", response.SessionID, "session-1")
	}

	if validator.token != "valid-token" {
		t.Fatalf("ParseAccessToken() token = %q, want %q", validator.token, "valid-token")
	}
}

type fakeAccessTokenValidator struct {
	token   string
	err     error
	claims  security.AccessClaims
	subject string
}

func (v *fakeAccessTokenValidator) ParseAccessToken(token string) (security.AccessClaims, error) {
	v.token = token

	if v.err != nil {
		return security.AccessClaims{}, v.err
	}

	claims := v.claims
	claims.Subject = v.subject

	return claims, nil
}

func assertErrorResponse(t *testing.T, body []byte, code string) {
	t.Helper()

	var response map[string]string
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("decode error response: %v", err)
	}

	if response["error"] != code {
		t.Fatalf("error code = %q, want %q", response["error"], code)
	}
}
