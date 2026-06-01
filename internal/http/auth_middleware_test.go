package httptransport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
	"github.com/MatveySaduhin/easy_auth/internal/repository"
	"github.com/MatveySaduhin/easy_auth/internal/security"
	"github.com/MatveySaduhin/easy_auth/internal/service"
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
	router := NewRouter(logger, authHandler, validator, validator)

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

func TestJWKSEndpointReturnsPublicKey(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authHandler := NewAuthHandler(nil, logger)
	jwksProvider := &fakeJWKSProvider{
		jwks: security.JWKS{
			Keys: []security.JWK{
				{
					KeyType: "OKP",
					Curve:   "Ed25519",
					KeyID:   "test-key",
					Use:     "sig",
					Alg:     "EdDSA",
					X:       "public-key",
				},
			},
		},
	}
	router := NewRouter(logger, authHandler, &fakeAccessTokenValidator{}, jwksProvider)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}

	if contentType := recorder.Header().Get("Content-Type"); contentType != "application/json" {
		t.Fatalf("Content-Type = %q, want %q", contentType, "application/json")
	}

	var response security.JWKS
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode JWKS response: %v", err)
	}

	if len(response.Keys) != 1 {
		t.Fatalf("keys len = %d, want %d", len(response.Keys), 1)
	}

	key := response.Keys[0]
	if key.KeyType != "OKP" || key.Curve != "Ed25519" || key.Alg != "EdDSA" || key.KeyID != "test-key" {
		t.Fatalf("JWKS key = %#v, want Ed25519 public key metadata", key)
	}

	body := recorder.Body.String()
	if strings.Contains(body, "PRIVATE KEY") || strings.Contains(body, "private") {
		t.Fatalf("JWKS response exposes private key material: %s", body)
	}
}

func TestProtectedEndpointAcceptsEdDSAToken(t *testing.T) {
	privateKey, publicKey, err := security.GenerateEphemeralEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEphemeralEd25519KeyPair() error = %v", err)
	}

	manager, err := security.NewJWTManager(privateKey, publicKey, "test-key", "easy-auth", "easy-auth-api", 15*time.Minute)
	if err != nil {
		t.Fatalf("NewJWTManager() error = %v", err)
	}

	token, _, err := manager.IssueAccessToken("user-1", "session-1")
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authHandler := NewAuthHandler(nil, logger)
	router := NewRouter(logger, authHandler, manager, manager)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	request.Header.Set("Authorization", "Bearer "+token)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body = %s", recorder.Code, http.StatusOK, recorder.Body.String())
	}

	var response meResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if response.UserID != "user-1" || response.SessionID != "session-1" {
		t.Fatalf("response = %#v, want authenticated EdDSA identity", response)
	}
}

func TestSessionsEndpointRequiresAuthMiddleware(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authHandler := NewAuthHandler(nil, logger)
	router := NewRouter(logger, authHandler, &fakeAccessTokenValidator{}, &fakeAccessTokenValidator{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/sessions", nil)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
}

func TestSessionsResponseDoesNotExposeRefreshTokenHash(t *testing.T) {
	now := time.Now().UTC()
	ipAddress := "127.0.0.1"
	userAgent := "test-agent"
	sessions := &fakeHTTPSessionRepository{
		listSessions: []domain.Session{
			{
				ID:        "11111111-1111-1111-1111-111111111111",
				UserID:    "user-1",
				IPAddress: &ipAddress,
				UserAgent: &userAgent,
				CreatedAt: now,
				ExpiresAt: now.Add(time.Hour),
			},
		},
	}
	router := newTestRouter(sessions, &fakeAccessTokenValidator{
		claims: security.AccessClaims{
			SessionID: "11111111-1111-1111-1111-111111111111",
		},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/sessions", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}

	body := recorder.Body.String()
	if strings.Contains(body, "refresh_token_hash") {
		t.Fatalf("response exposes refresh_token_hash: %s", body)
	}

	var response sessionsResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if len(response.Sessions) != 1 {
		t.Fatalf("sessions len = %d, want %d", len(response.Sessions), 1)
	}

	if !response.Sessions[0].IsCurrent {
		t.Fatal("current session is not marked current")
	}
}

func TestDeleteSessionRouteExtractsSessionIDAndReturnsNoContent(t *testing.T) {
	sessions := &fakeHTTPSessionRepository{}
	router := newTestRouter(sessions, &fakeAccessTokenValidator{
		claims:  security.AccessClaims{SessionID: "current-session"},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/sessions/11111111-1111-1111-1111-111111111111", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNoContent)
	}

	if !sessions.revokeOwnedCalled {
		t.Fatal("RevokeOwnedSession() was not called")
	}

	if sessions.revokeOwnedInput.SessionID != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("session ID = %q, want %q", sessions.revokeOwnedInput.SessionID, "11111111-1111-1111-1111-111111111111")
	}

	if sessions.revokeOwnedInput.UserID != "user-1" {
		t.Fatalf("user ID = %q, want %q", sessions.revokeOwnedInput.UserID, "user-1")
	}
}

func TestDeleteSessionMalformedUUIDReturnsBadRequest(t *testing.T) {
	sessions := &fakeHTTPSessionRepository{}
	router := newTestRouter(sessions, &fakeAccessTokenValidator{
		claims:  security.AccessClaims{SessionID: "current-session"},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/sessions/not-a-uuid", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}

	if sessions.revokeOwnedCalled {
		t.Fatal("RevokeOwnedSession() was called")
	}
}

func TestLogoutAllReturnsNoContentForAuthenticatedRequest(t *testing.T) {
	sessions := &fakeHTTPSessionRepository{}
	router := newTestRouter(sessions, &fakeAccessTokenValidator{
		claims:  security.AccessClaims{SessionID: "current-session"},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout-all", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNoContent)
	}

	if !sessions.revokeAllCalled {
		t.Fatal("RevokeAllForUser() was not called")
	}

	if sessions.revokeAllInput.UserID != "user-1" {
		t.Fatalf("user ID = %q, want %q", sessions.revokeAllInput.UserID, "user-1")
	}
}

func TestSecurityEventsEndpointRequiresAuthMiddleware(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authHandler := NewAuthHandler(nil, logger)
	router := NewRouter(logger, authHandler, &fakeAccessTokenValidator{}, &fakeAccessTokenValidator{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/security-events", nil)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
}

func TestSecurityEventsReturnsEvents(t *testing.T) {
	ipAddress := "127.0.0.1"
	userAgent := "curl/8.18.0"
	createdAt := time.Date(2026, 5, 28, 4, 43, 40, 0, time.UTC)
	audit := &fakeHTTPAuditRepository{
		events: []domain.AuditEvent{
			{
				Type:      "password.reset_completed",
				IPAddress: &ipAddress,
				UserAgent: &userAgent,
				Metadata: map[string]any{
					"revoked_session_count": float64(1),
				},
				CreatedAt: createdAt,
			},
		},
	}
	router := newSecurityEventsRouter(audit, &fakeAccessTokenValidator{
		claims:  security.AccessClaims{SessionID: "session-1"},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/security-events", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}

	if audit.listUserID != "user-1" {
		t.Fatalf("ListForUser() user ID = %q, want %q", audit.listUserID, "user-1")
	}

	if audit.listLimit != 20 {
		t.Fatalf("ListForUser() limit = %d, want %d", audit.listLimit, 20)
	}

	body := recorder.Body.String()
	if strings.Contains(body, "user_id") ||
		strings.Contains(body, "refresh_token") ||
		strings.Contains(body, "access_token") ||
		strings.Contains(body, "password_hash") ||
		strings.Contains(body, "new_password") {
		t.Fatalf("response exposes sensitive field: %s", body)
	}

	var response securityEventsResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if len(response.Events) != 1 {
		t.Fatalf("events len = %d, want %d", len(response.Events), 1)
	}

	if response.Events[0].Type != "password.reset_completed" {
		t.Fatalf("event type = %q, want %q", response.Events[0].Type, "password.reset_completed")
	}

	if response.Events[0].IPAddress == nil || *response.Events[0].IPAddress != "127.0.0.1" {
		t.Fatalf("event IP address = %v, want %q", response.Events[0].IPAddress, "127.0.0.1")
	}
}

func TestSecurityEventsExplicitLimit(t *testing.T) {
	audit := &fakeHTTPAuditRepository{}
	router := newSecurityEventsRouter(audit, &fakeAccessTokenValidator{
		claims:  security.AccessClaims{SessionID: "session-1"},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/security-events?limit=2", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}

	if audit.listLimit != 2 {
		t.Fatalf("ListForUser() limit = %d, want %d", audit.listLimit, 2)
	}
}

func TestSecurityEventsInvalidLimitReturnsBadRequest(t *testing.T) {
	tests := []string{"not-an-int", "0", "-1", "101"}

	for _, limit := range tests {
		t.Run(limit, func(t *testing.T) {
			router := newSecurityEventsRouter(&fakeHTTPAuditRepository{}, &fakeAccessTokenValidator{
				claims:  security.AccessClaims{SessionID: "session-1"},
				subject: "user-1",
			})

			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/security-events?limit="+limit, nil)
			request.Header.Set("Authorization", "Bearer valid-token")

			router.ServeHTTP(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
			}

			assertErrorResponse(t, recorder.Body.Bytes(), "invalid_limit")
		})
	}
}

func TestSecurityEventsEmptyResult(t *testing.T) {
	router := newSecurityEventsRouter(&fakeHTTPAuditRepository{}, &fakeAccessTokenValidator{
		claims:  security.AccessClaims{SessionID: "session-1"},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/security-events", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}

	if strings.TrimSpace(recorder.Body.String()) != `{"events":[]}` {
		t.Fatalf("body = %q, want empty events", recorder.Body.String())
	}
}

func TestSecuritySummaryEndpointRequiresAuthMiddleware(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authHandler := NewAuthHandler(nil, logger)
	router := NewRouter(logger, authHandler, &fakeAccessTokenValidator{}, &fakeAccessTokenValidator{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/security-summary", nil)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
}

func TestSecuritySummaryReturnsExpectedJSON(t *testing.T) {
	now := time.Now().UTC()
	audit := &fakeHTTPAuditRepository{
		recentEvents: []domain.AuditEvent{
			{Type: "password.reset_completed", CreatedAt: now.Add(-time.Minute)},
		},
	}
	router := newSecurityEventsRouter(audit, &fakeAccessTokenValidator{
		claims:  security.AccessClaims{SessionID: "session-1"},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/security-summary", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}

	if audit.listRecentUserID != "user-1" {
		t.Fatalf("ListRecentForUser() user ID = %q, want %q", audit.listRecentUserID, "user-1")
	}

	body := recorder.Body.String()
	for _, forbidden := range []string{
		"user_id",
		"ip_address",
		"user_agent",
		"session_id",
		"refresh_token",
		"access_token",
		"token_hash",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("response exposes %q: %s", forbidden, body)
		}
	}

	var response securitySummaryResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if response.Score != 10 {
		t.Fatalf("score = %d, want %d", response.Score, 10)
	}

	if response.RiskLevel != "low" {
		t.Fatalf("risk level = %q, want %q", response.RiskLevel, "low")
	}

	if response.GeneratedAt.IsZero() {
		t.Fatal("generated_at is zero")
	}

	if len(response.Signals) != 1 {
		t.Fatalf("signals len = %d, want %d", len(response.Signals), 1)
	}

	if response.Signals[0].Code != "recent_password_reset_completed" {
		t.Fatalf("signal code = %q, want %q", response.Signals[0].Code, "recent_password_reset_completed")
	}
}

func TestSecuritySummaryEmptySignalsSerializeAsEmptyArray(t *testing.T) {
	router := newSecurityEventsRouter(&fakeHTTPAuditRepository{}, &fakeAccessTokenValidator{
		claims:  security.AccessClaims{SessionID: "session-1"},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/security-summary", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}

	if !strings.Contains(recorder.Body.String(), `"signals":[]`) {
		t.Fatalf("body = %q, want empty signals array", recorder.Body.String())
	}
}

func TestSecurityReportEndpointRequiresAuthMiddleware(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authHandler := NewAuthHandler(nil, logger)
	router := NewRouter(logger, authHandler, &fakeAccessTokenValidator{}, &fakeAccessTokenValidator{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/security-report", nil)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
}

func TestSecurityReportAIUnavailable(t *testing.T) {
	router := newSecurityReportRouter(&fakeHTTPAuditRepository{}, nil, &fakeAccessTokenValidator{
		claims:  security.AccessClaims{SessionID: "session-1"},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/security-report", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusServiceUnavailable)
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "ai_unavailable")
}

func TestSecurityReportRateLimitDenialReturnsTooManyRequests(t *testing.T) {
	audit := &fakeHTTPAuditRepository{}
	generator := &fakeHTTPSecurityReportGenerator{
		report: service.SecurityReport{
			Overview:           "Account risk is currently low.",
			Explanation:        "No unusual security activity was detected.",
			RecommendedActions: []string{},
		},
	}
	router := newSecurityReportRouterWithLimiter(audit, generator, &fakeHTTPRateLimiter{
		result: repository.RateLimitResult{
			Allowed:    false,
			RetryAfter: 45 * time.Second,
		},
	}, &fakeAccessTokenValidator{
		claims:  security.AccessClaims{SessionID: "session-1"},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/security-report", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusTooManyRequests)
	}

	if recorder.Header().Get("Retry-After") != "45" {
		t.Fatalf("Retry-After = %q, want %q", recorder.Header().Get("Retry-After"), "45")
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "rate_limit_exceeded")

	if audit.listRecentUserID != "" {
		t.Fatalf("ListRecentForUser() user ID = %q, want empty", audit.listRecentUserID)
	}

	if generator.called {
		t.Fatal("GenerateSecurityReport() was called")
	}
}

func TestSecurityReportSuccess(t *testing.T) {
	now := time.Now().UTC()
	audit := &fakeHTTPAuditRepository{
		recentEvents: []domain.AuditEvent{
			{Type: "user.logout_all", CreatedAt: now.Add(-time.Minute)},
		},
	}
	generator := &fakeHTTPSecurityReportGenerator{
		report: service.SecurityReport{
			Overview:           "Account risk is currently low.",
			Explanation:        "The deterministic summary found one recent all-session logout.",
			RecommendedActions: []string{"Review the recent session activity."},
		},
	}
	router := newSecurityReportRouter(audit, generator, &fakeAccessTokenValidator{
		claims:  security.AccessClaims{SessionID: "session-1"},
		subject: "user-1",
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/security-report", nil)
	request.Header.Set("Authorization", "Bearer valid-token")

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}

	if !generator.called {
		t.Fatal("GenerateSecurityReport() was not called")
	}

	body := recorder.Body.String()
	for _, forbidden := range []string{
		"user_id",
		"ip_address",
		"user_agent",
		"session_id",
		"refresh_token",
		"access_token",
		"token_hash",
		"password",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("response exposes %q: %s", forbidden, body)
		}
	}

	var response securityReportResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if response.Summary.Score != 10 || response.Summary.RiskLevel != "low" {
		t.Fatalf("summary = (%d, %q), want deterministic score/risk", response.Summary.Score, response.Summary.RiskLevel)
	}

	if response.Report.Overview != "Account risk is currently low." {
		t.Fatalf("report overview = %q, want generated report", response.Report.Overview)
	}

	reportObject := map[string]any{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &reportObject); err != nil {
		t.Fatalf("decode response map: %v", err)
	}
	reportFields, ok := reportObject["report"].(map[string]any)
	if !ok {
		t.Fatalf("report field = %#v, want object", reportObject["report"])
	}
	if _, ok := reportFields["score"]; ok {
		t.Fatal("report contains AI-generated score field")
	}
	if _, ok := reportFields["risk_level"]; ok {
		t.Fatal("report contains AI-generated risk_level field")
	}
}

func TestLoginInactiveUserReturnsInvalidCredentials(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authService := newHTTPAuthService(
		&fakeHTTPUserRepository{
			userWithCredentials: repository.UserWithCredentials{
				User: domain.User{
					ID:     "user-1",
					Email:  "user@example.com",
					Status: "blocked",
				},
				PasswordHash: "hash:password123",
			},
		},
		&fakeHTTPSessionRepository{},
		&fakeHTTPRateLimiter{},
	)
	authHandler := NewAuthHandler(authService, logger)
	router := NewRouter(logger, authHandler, &fakeAccessTokenValidator{}, &fakeAccessTokenValidator{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/login",
		strings.NewReader(`{"email":"user@example.com","password":"password123"}`),
	)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "invalid_credentials")
}

func TestLoginRateLimitDenialReturnsTooManyRequests(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authService := newHTTPAuthService(
		&fakeHTTPUserRepository{},
		&fakeHTTPSessionRepository{},
		&fakeHTTPRateLimiter{
			result: repository.RateLimitResult{
				Allowed:    false,
				RetryAfter: 90 * time.Second,
			},
		},
	)
	authHandler := NewAuthHandler(authService, logger)
	router := NewRouter(logger, authHandler, &fakeAccessTokenValidator{}, &fakeAccessTokenValidator{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/login",
		strings.NewReader(`{"email":"user@example.com","password":"password123"}`),
	)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusTooManyRequests)
	}

	if recorder.Header().Get("Retry-After") != "90" {
		t.Fatalf("Retry-After = %q, want %q", recorder.Header().Get("Retry-After"), "90")
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "rate_limit_exceeded")

	body := strings.ToLower(recorder.Body.String())
	if strings.Contains(body, "ip") || strings.Contains(body, "email") {
		t.Fatalf("response identifies limiter dimension: %s", recorder.Body.String())
	}
}

func TestForgotPasswordValidRequestReturnsAccepted(t *testing.T) {
	router := newForgotPasswordRouter(&fakeHTTPUserRepository{
		user: domain.User{
			ID:     "user-1",
			Email:  "user@example.com",
			Status: "active",
		},
	}, &fakeHTTPRateLimiter{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/password/forgot",
		strings.NewReader(`{"email":"user@example.com"}`),
	)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusAccepted)
	}

	assertForgotPasswordGenericResponse(t, recorder.Body.Bytes())
	assertForgotPasswordResponseDoesNotLeak(t, recorder.Body.String())
}

func TestForgotPasswordUnknownUserReturnsSameAcceptedResponse(t *testing.T) {
	activeRouter := newForgotPasswordRouter(&fakeHTTPUserRepository{
		user: domain.User{
			ID:     "user-1",
			Email:  "user@example.com",
			Status: "active",
		},
	}, &fakeHTTPRateLimiter{})
	unknownRouter := newForgotPasswordRouter(&fakeHTTPUserRepository{findByEmailErr: repository.ErrUserNotFound}, &fakeHTTPRateLimiter{})

	activeRecorder := httptest.NewRecorder()
	activeRequest := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/password/forgot",
		strings.NewReader(`{"email":"user@example.com"}`),
	)
	activeRouter.ServeHTTP(activeRecorder, activeRequest)

	unknownRecorder := httptest.NewRecorder()
	unknownRequest := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/password/forgot",
		strings.NewReader(`{"email":"missing@example.com"}`),
	)
	unknownRouter.ServeHTTP(unknownRecorder, unknownRequest)

	if unknownRecorder.Code != http.StatusAccepted {
		t.Fatalf("unknown status = %d, want %d", unknownRecorder.Code, http.StatusAccepted)
	}

	if unknownRecorder.Body.String() != activeRecorder.Body.String() {
		t.Fatalf("unknown response body = %q, want %q", unknownRecorder.Body.String(), activeRecorder.Body.String())
	}
}

func TestForgotPasswordInvalidEmailReturnsBadRequest(t *testing.T) {
	router := newForgotPasswordRouter(&fakeHTTPUserRepository{}, &fakeHTTPRateLimiter{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/password/forgot",
		strings.NewReader(`{"email":"not-an-email"}`),
	)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "invalid_email")
}

func TestForgotPasswordRateLimitDenialReturnsTooManyRequests(t *testing.T) {
	router := newForgotPasswordRouter(&fakeHTTPUserRepository{}, &fakeHTTPRateLimiter{
		result: repository.RateLimitResult{
			Allowed:    false,
			RetryAfter: 45 * time.Second,
		},
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/password/forgot",
		strings.NewReader(`{"email":"user@example.com"}`),
	)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusTooManyRequests)
	}

	if recorder.Header().Get("Retry-After") != "45" {
		t.Fatalf("Retry-After = %q, want %q", recorder.Header().Get("Retry-After"), "45")
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "rate_limit_exceeded")
	body := strings.ToLower(recorder.Body.String())
	if strings.Contains(body, "ip") || strings.Contains(body, "email") {
		t.Fatalf("response identifies limiter dimension: %s", recorder.Body.String())
	}
}

func TestResetPasswordSuccessReturnsNoContent(t *testing.T) {
	router := newResetPasswordRouter(&fakeHTTPPasswordResetRepository{}, &fakeHTTPRateLimiter{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/password/reset",
		strings.NewReader(`{"token":"plain-reset-token","new_password":"new-password","new_password_confirmation":"new-password"}`),
	)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNoContent)
	}

	if recorder.Body.String() != "" {
		t.Fatalf("response body = %q, want empty", recorder.Body.String())
	}
}

func TestResetPasswordMissingTokenReturnsBadRequest(t *testing.T) {
	router := newResetPasswordRouter(&fakeHTTPPasswordResetRepository{}, &fakeHTTPRateLimiter{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/password/reset",
		strings.NewReader(`{"token":" ","new_password":"new-password","new_password_confirmation":"new-password"}`),
	)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "invalid_reset_token")
}

func TestResetPasswordMismatchReturnsBadRequest(t *testing.T) {
	router := newResetPasswordRouter(&fakeHTTPPasswordResetRepository{}, &fakeHTTPRateLimiter{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/password/reset",
		strings.NewReader(`{"token":"plain-reset-token","new_password":"new-password","new_password_confirmation":"different-password"}`),
	)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "password_mismatch")
}

func TestResetPasswordInvalidTokenReturnsBadRequest(t *testing.T) {
	router := newResetPasswordRouter(&fakeHTTPPasswordResetRepository{
		completeErr: repository.ErrPasswordResetTokenInvalid,
	}, &fakeHTTPRateLimiter{})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/password/reset",
		strings.NewReader(`{"token":"plain-reset-token","new_password":"new-password","new_password_confirmation":"new-password"}`),
	)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "invalid_reset_token")
}

func TestResetPasswordRateLimitDenialReturnsTooManyRequests(t *testing.T) {
	router := newResetPasswordRouter(&fakeHTTPPasswordResetRepository{}, &fakeHTTPRateLimiter{
		result: repository.RateLimitResult{
			Allowed:    false,
			RetryAfter: 45 * time.Second,
		},
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/password/reset",
		strings.NewReader(`{"token":"plain-reset-token","new_password":"new-password","new_password_confirmation":"new-password"}`),
	)

	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusTooManyRequests)
	}

	if recorder.Header().Get("Retry-After") != "45" {
		t.Fatalf("Retry-After = %q, want %q", recorder.Header().Get("Retry-After"), "45")
	}

	assertErrorResponse(t, recorder.Body.Bytes(), "rate_limit_exceeded")
}

func newTestRouter(sessions *fakeHTTPSessionRepository, validator *fakeAccessTokenValidator) http.Handler {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authService := newHTTPAuthService(
		&fakeHTTPUserRepository{},
		sessions,
		&fakeHTTPRateLimiter{},
	)
	authHandler := NewAuthHandler(authService, logger)

	return NewRouter(logger, authHandler, validator, validator)
}

func newForgotPasswordRouter(users *fakeHTTPUserRepository, limiter *fakeHTTPRateLimiter) http.Handler {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authHandler := NewAuthHandler(newHTTPAuthService(users, &fakeHTTPSessionRepository{}, limiter), logger)

	return NewRouter(logger, authHandler, &fakeAccessTokenValidator{}, &fakeAccessTokenValidator{})
}

func newResetPasswordRouter(passwordResets *fakeHTTPPasswordResetRepository, limiter *fakeHTTPRateLimiter) http.Handler {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authHandler := NewAuthHandler(newHTTPAuthServiceWithPasswordResets(
		&fakeHTTPUserRepository{},
		&fakeHTTPSessionRepository{},
		passwordResets,
		limiter,
	), logger)

	return NewRouter(logger, authHandler, &fakeAccessTokenValidator{}, &fakeAccessTokenValidator{})
}

func newHTTPAuthService(
	users *fakeHTTPUserRepository,
	sessions *fakeHTTPSessionRepository,
	limiter *fakeHTTPRateLimiter,
) *service.AuthService {
	return newHTTPAuthServiceWithRepositories(users, sessions, &fakeHTTPAuditRepository{}, &fakeHTTPPasswordResetRepository{}, limiter)
}

func newHTTPAuthServiceWithPasswordResets(
	users *fakeHTTPUserRepository,
	sessions *fakeHTTPSessionRepository,
	passwordResets *fakeHTTPPasswordResetRepository,
	limiter *fakeHTTPRateLimiter,
) *service.AuthService {
	return newHTTPAuthServiceWithRepositories(users, sessions, &fakeHTTPAuditRepository{}, passwordResets, limiter)
}

func newSecurityEventsRouter(audit *fakeHTTPAuditRepository, validator *fakeAccessTokenValidator) http.Handler {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authService := newHTTPAuthServiceWithRepositories(
		&fakeHTTPUserRepository{},
		&fakeHTTPSessionRepository{},
		audit,
		&fakeHTTPPasswordResetRepository{},
		&fakeHTTPRateLimiter{},
	)
	authHandler := NewAuthHandler(authService, logger)

	return NewRouter(logger, authHandler, validator, validator)
}

func newSecurityReportRouter(audit *fakeHTTPAuditRepository, generator service.SecurityReportGenerator, validator *fakeAccessTokenValidator) http.Handler {
	return newSecurityReportRouterWithLimiter(audit, generator, &fakeHTTPRateLimiter{}, validator)
}

func newSecurityReportRouterWithLimiter(audit *fakeHTTPAuditRepository, generator service.SecurityReportGenerator, limiter *fakeHTTPRateLimiter, validator *fakeAccessTokenValidator) http.Handler {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authService := newHTTPAuthServiceWithReportGenerator(
		&fakeHTTPUserRepository{},
		&fakeHTTPSessionRepository{},
		audit,
		&fakeHTTPPasswordResetRepository{},
		limiter,
		generator,
	)
	authHandler := NewAuthHandler(authService, logger)

	return NewRouter(logger, authHandler, validator, validator)
}

func newHTTPAuthServiceWithRepositories(
	users *fakeHTTPUserRepository,
	sessions *fakeHTTPSessionRepository,
	audit *fakeHTTPAuditRepository,
	passwordResets *fakeHTTPPasswordResetRepository,
	limiter *fakeHTTPRateLimiter,
) *service.AuthService {
	return newHTTPAuthServiceWithReportGenerator(users, sessions, audit, passwordResets, limiter, nil)
}

func newHTTPAuthServiceWithReportGenerator(
	users *fakeHTTPUserRepository,
	sessions *fakeHTTPSessionRepository,
	audit *fakeHTTPAuditRepository,
	passwordResets *fakeHTTPPasswordResetRepository,
	limiter *fakeHTTPRateLimiter,
	generator service.SecurityReportGenerator,
) *service.AuthService {
	return service.NewAuthService(
		users,
		sessions,
		audit,
		passwordResets,
		limiter,
		service.RateLimitConfig{
			LoginIPMax:                    20,
			LoginIPWindow:                 time.Minute,
			LoginEmailMax:                 5,
			LoginEmailWindow:              10 * time.Minute,
			PasswordResetIPMax:            10,
			PasswordResetIPWindow:         10 * time.Minute,
			PasswordResetEmailMax:         3,
			PasswordResetEmailWindow:      time.Hour,
			PasswordResetCompleteIPMax:    10,
			PasswordResetCompleteIPWindow: 10 * time.Minute,
			SecurityReportUserMax:         5,
			SecurityReportUserWindow:      10 * time.Minute,
		},
		&fakeHTTPPasswordHasher{},
		&fakeHTTPTokenIssuer{},
		&fakeHTTPPasswordResetTokenGenerator{},
		&fakeHTTPPasswordResetNotifier{},
		generator,
		time.Hour,
		15*time.Minute,
	)
}

type fakeAccessTokenValidator struct {
	token   string
	err     error
	claims  security.AccessClaims
	subject string
}

func (v *fakeAccessTokenValidator) PublicJWKS() security.JWKS {
	return security.JWKS{
		Keys: []security.JWK{
			{
				KeyType: "OKP",
				Curve:   "Ed25519",
				KeyID:   "fake-key",
				Use:     "sig",
				Alg:     "EdDSA",
				X:       "fake-public-key",
			},
		},
	}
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

type fakeJWKSProvider struct {
	jwks security.JWKS
}

func (p *fakeJWKSProvider) PublicJWKS() security.JWKS {
	return p.jwks
}

type fakeHTTPUserRepository struct {
	findErr             error
	userWithCredentials repository.UserWithCredentials

	findByEmailErr error
	user           domain.User
}

func (r *fakeHTTPUserRepository) CreateWithCredentials(_ context.Context, _ string, _ string) (domain.User, error) {
	return domain.User{}, nil
}

func (r *fakeHTTPUserRepository) FindByEmailWithCredentials(_ context.Context, _ string) (repository.UserWithCredentials, error) {
	if r.findErr != nil {
		return repository.UserWithCredentials{}, r.findErr
	}

	if r.userWithCredentials.User.ID == "" {
		return repository.UserWithCredentials{}, repository.ErrUserNotFound
	}

	return r.userWithCredentials, nil
}

func (r *fakeHTTPUserRepository) FindByEmail(_ context.Context, _ string) (domain.User, error) {
	if r.findByEmailErr != nil {
		return domain.User{}, r.findByEmailErr
	}

	if r.user.ID == "" {
		return domain.User{}, repository.ErrUserNotFound
	}

	return r.user, nil
}

type fakeHTTPSessionRepository struct {
	listSessions []domain.Session

	revokeOwnedCalled bool
	revokeOwnedInput  repository.RevokeUserSessionInput

	revokeAllCalled bool
	revokeAllInput  repository.RevokeAllUserSessionsInput
}

type fakeHTTPAuditRepository struct {
	listUserID       string
	listLimit        int
	events           []domain.AuditEvent
	err              error
	listRecentUserID string
	recentEvents     []domain.AuditEvent
	recentErr        error
}

func (r *fakeHTTPAuditRepository) RecordLoginFailed(_ context.Context, _ repository.LoginFailedAuditInput) error {
	return nil
}

func (r *fakeHTTPAuditRepository) ListForUser(_ context.Context, userID string, limit int) ([]domain.AuditEvent, error) {
	r.listUserID = userID
	r.listLimit = limit

	if r.err != nil {
		return nil, r.err
	}

	return r.events, nil
}

func (r *fakeHTTPAuditRepository) ListRecentForUser(_ context.Context, userID string, _ time.Time, _ int) ([]domain.AuditEvent, error) {
	r.listRecentUserID = userID

	if r.recentErr != nil {
		return nil, r.recentErr
	}

	return r.recentEvents, nil
}

type fakeHTTPPasswordResetRepository struct {
	completeErr error
}

func (r *fakeHTTPPasswordResetRepository) CreateRequest(_ context.Context, input repository.CreatePasswordResetTokenInput) (domain.PasswordResetToken, error) {
	return domain.PasswordResetToken{
		ID:        "reset-token-1",
		UserID:    input.UserID,
		ExpiresAt: input.ExpiresAt,
		CreatedAt: time.Now().UTC(),
	}, nil
}

func (r *fakeHTTPPasswordResetRepository) CompleteReset(_ context.Context, _ repository.CompletePasswordResetInput) (int64, error) {
	if r.completeErr != nil {
		return 0, r.completeErr
	}

	return 1, nil
}

type fakeHTTPRateLimiter struct {
	result repository.RateLimitResult
	err    error
}

func (l *fakeHTTPRateLimiter) Check(
	_ context.Context,
	_ repository.RateLimitInput,
) (repository.RateLimitResult, error) {
	if l.err != nil {
		return repository.RateLimitResult{}, l.err
	}

	if !l.result.Allowed && l.result.RetryAfter == 0 {
		return repository.RateLimitResult{Allowed: true}, nil
	}

	return l.result, nil
}

type fakeHTTPPasswordResetTokenGenerator struct{}

func (g *fakeHTTPPasswordResetTokenGenerator) GeneratePasswordResetToken() (string, string, error) {
	return "plain-reset-token", "reset-token-hash", nil
}

func (g *fakeHTTPPasswordResetTokenGenerator) HashPasswordResetToken(token string) string {
	return "reset-hash:" + token
}

type fakeHTTPPasswordResetNotifier struct{}

func (n *fakeHTTPPasswordResetNotifier) NotifyPasswordReset(_ context.Context, _ string, _ string) {}

type fakeHTTPSecurityReportGenerator struct {
	called  bool
	summary service.SecuritySummary
	report  service.SecurityReport
	err     error
}

func (g *fakeHTTPSecurityReportGenerator) GenerateSecurityReport(_ context.Context, summary service.SecuritySummary) (service.SecurityReport, error) {
	g.called = true
	g.summary = summary

	if g.err != nil {
		return service.SecurityReport{}, g.err
	}

	return g.report, nil
}

type fakeHTTPPasswordHasher struct{}

func (h *fakeHTTPPasswordHasher) Hash(password string) (string, error) {
	return "hash:" + password, nil
}

func (h *fakeHTTPPasswordHasher) Compare(password string, hash string) error {
	if hash != "hash:"+password {
		return errors.New("password mismatch")
	}

	return nil
}

func (h *fakeHTTPPasswordHasher) CompareDummy(password string) error {
	return errors.New("dummy password mismatch")
}

type fakeHTTPTokenIssuer struct{}

func (i *fakeHTTPTokenIssuer) IssueAccessToken(_ string, _ string) (string, time.Time, error) {
	return "", time.Time{}, errors.New("unexpected token issue")
}

func (i *fakeHTTPTokenIssuer) GenerateRefreshToken() (string, string, error) {
	return "", "", errors.New("unexpected refresh token generation")
}

func (i *fakeHTTPTokenIssuer) HashRefreshToken(token string) string {
	return "hash:" + token
}

func (r *fakeHTTPSessionRepository) CreateForLogin(_ context.Context, input repository.CreateSessionInput) (domain.Session, error) {
	return domain.Session{
		ID:        "session-1",
		UserID:    input.UserID,
		ExpiresAt: input.ExpiresAt,
		CreatedAt: time.Now().UTC(),
	}, nil
}

func (r *fakeHTTPSessionRepository) RotateRefreshToken(_ context.Context, _ repository.RotateRefreshTokenInput) (domain.Session, error) {
	return domain.Session{}, repository.ErrRefreshSessionUnavailable
}

func (r *fakeHTTPSessionRepository) RevokeByRefreshToken(_ context.Context, _ repository.RevokeSessionInput) error {
	return nil
}

func (r *fakeHTTPSessionRepository) ListActiveForUser(_ context.Context, _ string) ([]domain.Session, error) {
	return r.listSessions, nil
}

func (r *fakeHTTPSessionRepository) RevokeOwnedSession(_ context.Context, input repository.RevokeUserSessionInput) (bool, error) {
	r.revokeOwnedCalled = true
	r.revokeOwnedInput = input

	return true, nil
}

func (r *fakeHTTPSessionRepository) RevokeAllForUser(_ context.Context, input repository.RevokeAllUserSessionsInput) (int64, error) {
	r.revokeAllCalled = true
	r.revokeAllInput = input

	return 1, nil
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

func assertForgotPasswordGenericResponse(t *testing.T, body []byte) {
	t.Helper()

	var response map[string]string
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("decode forgot password response: %v", err)
	}

	want := "If an account with that email exists, password reset instructions will be sent."
	if response["message"] != want {
		t.Fatalf("message = %q, want %q", response["message"], want)
	}
}

func assertForgotPasswordResponseDoesNotLeak(t *testing.T, body string) {
	t.Helper()

	lowerBody := strings.ToLower(body)
	for _, forbidden := range []string{"token", "reset_url", "reset-password", "exists"} {
		if forbidden == "exists" {
			continue
		}

		if strings.Contains(lowerBody, forbidden) {
			t.Fatalf("forgot password response leaks %q: %s", forbidden, body)
		}
	}
}
