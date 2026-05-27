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

func TestSessionsEndpointRequiresAuthMiddleware(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authHandler := NewAuthHandler(nil, logger)
	router := NewRouter(logger, authHandler, &fakeAccessTokenValidator{})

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

func TestLoginInactiveUserReturnsInvalidCredentials(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authService := service.NewAuthService(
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
		&fakeHTTPAuditRepository{},
		&fakeHTTPLoginRateLimiter{},
		service.LoginRateLimitConfig{
			IPMax:       20,
			IPWindow:    time.Minute,
			EmailMax:    5,
			EmailWindow: 10 * time.Minute,
		},
		&fakeHTTPPasswordHasher{},
		&fakeHTTPTokenIssuer{},
		time.Hour,
	)
	authHandler := NewAuthHandler(authService, logger)
	router := NewRouter(logger, authHandler, &fakeAccessTokenValidator{})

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
	authService := service.NewAuthService(
		&fakeHTTPUserRepository{},
		&fakeHTTPSessionRepository{},
		&fakeHTTPAuditRepository{},
		&fakeHTTPLoginRateLimiter{
			result: repository.LoginRateLimitResult{
				Allowed:    false,
				RetryAfter: 90 * time.Second,
			},
		},
		service.LoginRateLimitConfig{
			IPMax:       20,
			IPWindow:    time.Minute,
			EmailMax:    5,
			EmailWindow: 10 * time.Minute,
		},
		&fakeHTTPPasswordHasher{},
		&fakeHTTPTokenIssuer{},
		time.Hour,
	)
	authHandler := NewAuthHandler(authService, logger)
	router := NewRouter(logger, authHandler, &fakeAccessTokenValidator{})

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

func newTestRouter(sessions *fakeHTTPSessionRepository, validator *fakeAccessTokenValidator) http.Handler {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authService := service.NewAuthService(
		&fakeHTTPUserRepository{},
		sessions,
		&fakeHTTPAuditRepository{},
		&fakeHTTPLoginRateLimiter{},
		service.LoginRateLimitConfig{
			IPMax:       20,
			IPWindow:    time.Minute,
			EmailMax:    5,
			EmailWindow: 10 * time.Minute,
		},
		nil,
		nil,
		time.Hour,
	)
	authHandler := NewAuthHandler(authService, logger)

	return NewRouter(logger, authHandler, validator)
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

type fakeHTTPUserRepository struct {
	findErr             error
	userWithCredentials repository.UserWithCredentials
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

type fakeHTTPSessionRepository struct {
	listSessions []domain.Session

	revokeOwnedCalled bool
	revokeOwnedInput  repository.RevokeUserSessionInput

	revokeAllCalled bool
	revokeAllInput  repository.RevokeAllUserSessionsInput
}

type fakeHTTPAuditRepository struct{}

func (r *fakeHTTPAuditRepository) RecordLoginFailed(_ context.Context, _ repository.LoginFailedAuditInput) error {
	return nil
}

type fakeHTTPLoginRateLimiter struct {
	result repository.LoginRateLimitResult
	err    error
}

func (l *fakeHTTPLoginRateLimiter) CheckLogin(
	_ context.Context,
	_ repository.LoginRateLimitInput,
) (repository.LoginRateLimitResult, error) {
	if l.err != nil {
		return repository.LoginRateLimitResult{}, l.err
	}

	if !l.result.Allowed && l.result.RetryAfter == 0 {
		return repository.LoginRateLimitResult{Allowed: true}, nil
	}

	return l.result, nil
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
