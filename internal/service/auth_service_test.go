package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
	"github.com/MatveySaduhin/easy_auth/internal/repository"
)

func TestAuthServiceRegisterSuccess(t *testing.T) {
	users := &fakeUserRepository{}
	svc := newTestAuthService(users, &fakeSessionRepository{}, &fakePasswordHasher{}, &fakeTokenIssuer{})

	user, err := svc.Register(context.Background(), RegisterInput{
		Email:    " USER@Example.COM ",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	if user.ID != "user-1" {
		t.Fatalf("Register() user ID = %q, want %q", user.ID, "user-1")
	}

	if users.createEmail != "user@example.com" {
		t.Fatalf("CreateWithCredentials() email = %q, want %q", users.createEmail, "user@example.com")
	}

	if users.createPasswordHash != "hash:password123" {
		t.Fatalf("CreateWithCredentials() password hash = %q, want %q", users.createPasswordHash, "hash:password123")
	}
}

func TestAuthServiceRegisterInvalidEmail(t *testing.T) {
	users := &fakeUserRepository{}
	hasher := &fakePasswordHasher{}
	svc := newTestAuthService(users, &fakeSessionRepository{}, hasher, &fakeTokenIssuer{})

	_, err := svc.Register(context.Background(), RegisterInput{
		Email:    "not an email",
		Password: "password123",
	})
	if !errors.Is(err, ErrInvalidEmail) {
		t.Fatalf("Register() error = %v, want %v", err, ErrInvalidEmail)
	}

	if users.createCalled {
		t.Fatal("CreateWithCredentials() was called")
	}

	if hasher.hashCalled {
		t.Fatal("Hash() was called")
	}
}

func TestAuthServiceLoginSuccess(t *testing.T) {
	users := &fakeUserRepository{
		userWithCredentials: repository.UserWithCredentials{
			User: domain.User{
				ID:     "user-1",
				Email:  "user@example.com",
				Status: "active",
			},
			PasswordHash: "hash:password123",
		},
	}
	sessions := &fakeSessionRepository{}
	tokens := &fakeTokenIssuer{}
	audit := &fakeAuditRepository{}
	limiter := &fakeLoginRateLimiter{}
	svc := newTestAuthServiceWithAuditAndLimiter(users, sessions, audit, limiter, &fakePasswordHasher{}, tokens)

	result, err := svc.Login(context.Background(), LoginInput{
		Email:     "USER@example.com",
		Password:  "password123",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	if result.AccessToken != "access:user-1:session-1" {
		t.Fatalf("Login() access token = %q, want %q", result.AccessToken, "access:user-1:session-1")
	}

	if result.RefreshToken != "refresh-token" {
		t.Fatalf("Login() refresh token = %q, want %q", result.RefreshToken, "refresh-token")
	}

	if result.SessionID != "session-1" {
		t.Fatalf("Login() session ID = %q, want %q", result.SessionID, "session-1")
	}

	if users.findEmail != "user@example.com" {
		t.Fatalf("FindByEmailWithCredentials() email = %q, want %q", users.findEmail, "user@example.com")
	}

	assertLoginRateLimitChecks(t, limiter, "127.0.0.1", "user@example.com")

	if sessions.createInput.RefreshTokenHash != "hash:refresh-token" {
		t.Fatalf("CreateForLogin() refresh hash = %q, want %q", sessions.createInput.RefreshTokenHash, "hash:refresh-token")
	}

	if sessions.createInput.IPAddress != "127.0.0.1" || sessions.createInput.UserAgent != "test-agent" {
		t.Fatalf("CreateForLogin() client context = (%q, %q), want (%q, %q)",
			sessions.createInput.IPAddress,
			sessions.createInput.UserAgent,
			"127.0.0.1",
			"test-agent",
		)
	}

	if !sessions.createInput.ExpiresAt.After(time.Now().UTC()) {
		t.Fatalf("CreateForLogin() expires at = %v, want future time", sessions.createInput.ExpiresAt)
	}

	if tokens.issueUserID != "user-1" || tokens.issueSessionID != "session-1" {
		t.Fatalf("IssueAccessToken() args = (%q, %q), want (%q, %q)",
			tokens.issueUserID,
			tokens.issueSessionID,
			"user-1",
			"session-1",
		)
	}

	if audit.recordLoginFailedCalled {
		t.Fatal("RecordLoginFailed() was called")
	}
}

func TestAuthServiceLoginInvalidCredentials(t *testing.T) {
	users := &fakeUserRepository{findErr: repository.ErrUserNotFound}
	sessions := &fakeSessionRepository{}
	tokens := &fakeTokenIssuer{}
	audit := &fakeAuditRepository{}
	svc := newTestAuthServiceWithAudit(users, sessions, audit, &fakePasswordHasher{}, tokens)

	_, err := svc.Login(context.Background(), LoginInput{
		Email:     "missing@example.com",
		Password:  "password123",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Login() error = %v, want %v", err, ErrInvalidCredentials)
	}

	if sessions.createCalled {
		t.Fatal("CreateForLogin() was called")
	}

	if tokens.generateCalled {
		t.Fatal("GenerateRefreshToken() was called")
	}

	if !svc.hasher.(*fakePasswordHasher).compareDummyCalled {
		t.Fatal("CompareDummy() was not called")
	}

	assertLoginFailedAudit(t, audit, nil, "127.0.0.1", "test-agent")
	assertAuditDoesNotContainPlaintextPassword(t, audit, "password123")
}

func TestAuthServiceLoginIPRateLimitDenied(t *testing.T) {
	users := &fakeUserRepository{}
	sessions := &fakeSessionRepository{}
	tokens := &fakeTokenIssuer{}
	audit := &fakeAuditRepository{}
	hasher := &fakePasswordHasher{}
	limiter := &fakeLoginRateLimiter{
		results: []repository.RateLimitResult{
			{
				Allowed:    false,
				RetryAfter: 30 * time.Second,
			},
		},
	}
	svc := newTestAuthServiceWithAuditAndLimiter(users, sessions, audit, limiter, hasher, tokens)

	_, err := svc.Login(context.Background(), LoginInput{
		Email:     "user@example.com",
		Password:  "password123",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})

	var rateLimitErr RateLimitError
	if !errors.As(err, &rateLimitErr) {
		t.Fatalf("Login() error = %v, want RateLimitError", err)
	}

	if rateLimitErr.RetryAfter != 30*time.Second {
		t.Fatalf("RateLimitError retry after = %v, want %v", rateLimitErr.RetryAfter, 30*time.Second)
	}

	if users.findEmail != "" {
		t.Fatalf("FindByEmailWithCredentials() email = %q, want empty", users.findEmail)
	}

	if hasher.compareCalled {
		t.Fatal("Compare() was called")
	}

	if hasher.compareDummyCalled {
		t.Fatal("CompareDummy() was called")
	}

	if audit.recordLoginFailedCalled {
		t.Fatal("RecordLoginFailed() was called")
	}

	if sessions.createCalled {
		t.Fatal("CreateForLogin() was called")
	}

	if tokens.generateCalled {
		t.Fatal("GenerateRefreshToken() was called")
	}

	if len(limiter.inputs) != 1 {
		t.Fatalf("rate limiter calls = %d, want %d", len(limiter.inputs), 1)
	}

	if limiter.inputs[0].Scope != repository.RateLimitScopeIP {
		t.Fatalf("rate limiter scope = %q, want %q", limiter.inputs[0].Scope, repository.RateLimitScopeIP)
	}
}

func TestAuthServiceLoginEmailRateLimitDenied(t *testing.T) {
	users := &fakeUserRepository{}
	sessions := &fakeSessionRepository{}
	tokens := &fakeTokenIssuer{}
	audit := &fakeAuditRepository{}
	hasher := &fakePasswordHasher{}
	limiter := &fakeLoginRateLimiter{
		results: []repository.RateLimitResult{
			{Allowed: true},
			{
				Allowed:    false,
				RetryAfter: 2 * time.Minute,
			},
		},
	}
	svc := newTestAuthServiceWithAuditAndLimiter(users, sessions, audit, limiter, hasher, tokens)

	_, err := svc.Login(context.Background(), LoginInput{
		Email:     "USER@example.com",
		Password:  "password123",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})

	var rateLimitErr RateLimitError
	if !errors.As(err, &rateLimitErr) {
		t.Fatalf("Login() error = %v, want RateLimitError", err)
	}

	if rateLimitErr.RetryAfter != 2*time.Minute {
		t.Fatalf("RateLimitError retry after = %v, want %v", rateLimitErr.RetryAfter, 2*time.Minute)
	}

	if users.findEmail != "" {
		t.Fatalf("FindByEmailWithCredentials() email = %q, want empty", users.findEmail)
	}

	if hasher.compareCalled {
		t.Fatal("Compare() was called")
	}

	if hasher.compareDummyCalled {
		t.Fatal("CompareDummy() was called")
	}

	if audit.recordLoginFailedCalled {
		t.Fatal("RecordLoginFailed() was called")
	}

	if sessions.createCalled {
		t.Fatal("CreateForLogin() was called")
	}

	if tokens.generateCalled {
		t.Fatal("GenerateRefreshToken() was called")
	}

	if len(limiter.inputs) != 2 {
		t.Fatalf("rate limiter calls = %d, want %d", len(limiter.inputs), 2)
	}

	if limiter.inputs[1].Scope != repository.RateLimitScopeEmail {
		t.Fatalf("email limiter scope = %q, want %q", limiter.inputs[1].Scope, repository.RateLimitScopeEmail)
	}

	if limiter.inputs[1].Identifier == "user@example.com" {
		t.Fatal("email limiter identifier contains plaintext email")
	}

	if limiter.inputs[1].Identifier != hashRateLimitIdentifier("user@example.com") {
		t.Fatalf("email limiter identifier = %q, want email hash", limiter.inputs[1].Identifier)
	}
}

func TestAuthServiceLoginWrongPassword(t *testing.T) {
	users := &fakeUserRepository{
		userWithCredentials: repository.UserWithCredentials{
			User: domain.User{
				ID:     "user-1",
				Email:  "user@example.com",
				Status: "active",
			},
			PasswordHash: "hash:password123",
		},
	}
	sessions := &fakeSessionRepository{}
	tokens := &fakeTokenIssuer{}
	audit := &fakeAuditRepository{}
	svc := newTestAuthServiceWithAudit(users, sessions, audit, &fakePasswordHasher{
		compareErr: errors.New("password mismatch"),
	}, tokens)

	_, err := svc.Login(context.Background(), LoginInput{
		Email:     "user@example.com",
		Password:  "wrong-password",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Login() error = %v, want %v", err, ErrInvalidCredentials)
	}

	if sessions.createCalled {
		t.Fatal("CreateForLogin() was called")
	}

	if tokens.generateCalled {
		t.Fatal("GenerateRefreshToken() was called")
	}

	userID := "user-1"
	assertLoginFailedAudit(t, audit, &userID, "127.0.0.1", "test-agent")
	assertAuditDoesNotContainPlaintextPassword(t, audit, "wrong-password")
}

func TestAuthServiceLoginInactiveUserRecordsFailedAudit(t *testing.T) {
	users := &fakeUserRepository{
		userWithCredentials: repository.UserWithCredentials{
			User: domain.User{
				ID:     "user-1",
				Email:  "user@example.com",
				Status: "blocked",
			},
			PasswordHash: "hash:password123",
		},
	}
	sessions := &fakeSessionRepository{}
	tokens := &fakeTokenIssuer{}
	audit := &fakeAuditRepository{}
	svc := newTestAuthServiceWithAudit(users, sessions, audit, &fakePasswordHasher{}, tokens)

	_, err := svc.Login(context.Background(), LoginInput{
		Email:     "user@example.com",
		Password:  "password123",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Login() error = %v, want %v", err, ErrInvalidCredentials)
	}

	if sessions.createCalled {
		t.Fatal("CreateForLogin() was called")
	}

	if tokens.generateCalled {
		t.Fatal("GenerateRefreshToken() was called")
	}

	hasher := svc.hasher.(*fakePasswordHasher)
	if !hasher.compareCalled {
		t.Fatal("Compare() was not called")
	}

	if hasher.comparePassword != "password123" {
		t.Fatalf("Compare() password = %q, want %q", hasher.comparePassword, "password123")
	}

	if hasher.compareHash != "hash:password123" {
		t.Fatalf("Compare() hash = %q, want %q", hasher.compareHash, "hash:password123")
	}

	userID := "user-1"
	assertLoginFailedAudit(t, audit, &userID, "127.0.0.1", "test-agent")
	assertAuditDoesNotContainPlaintextPassword(t, audit, "password123")
}

func TestAuthServiceRefreshSuccess(t *testing.T) {
	sessions := &fakeSessionRepository{}
	tokens := &fakeTokenIssuer{}
	svc := newTestAuthService(&fakeUserRepository{}, sessions, &fakePasswordHasher{}, tokens)

	result, err := svc.Refresh(context.Background(), RefreshInput{
		RefreshToken: "current-refresh",
		IPAddress:    "127.0.0.1",
		UserAgent:    "test-agent",
	})
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}

	if result.AccessToken != "access:user-1:session-1" {
		t.Fatalf("Refresh() access token = %q, want %q", result.AccessToken, "access:user-1:session-1")
	}

	if result.RefreshToken != "refresh-token" {
		t.Fatalf("Refresh() refresh token = %q, want %q", result.RefreshToken, "refresh-token")
	}

	if result.SessionID != "session-1" {
		t.Fatalf("Refresh() session ID = %q, want %q", result.SessionID, "session-1")
	}

	if sessions.rotateInput.CurrentTokenHash != "hash:current-refresh" {
		t.Fatalf("RotateRefreshToken() current hash = %q, want %q", sessions.rotateInput.CurrentTokenHash, "hash:current-refresh")
	}

	if sessions.rotateInput.NewTokenHash != "hash:refresh-token" {
		t.Fatalf("RotateRefreshToken() new hash = %q, want %q", sessions.rotateInput.NewTokenHash, "hash:refresh-token")
	}

	if sessions.rotateInput.IPAddress != "127.0.0.1" || sessions.rotateInput.UserAgent != "test-agent" {
		t.Fatalf("RotateRefreshToken() client context = (%q, %q), want (%q, %q)",
			sessions.rotateInput.IPAddress,
			sessions.rotateInput.UserAgent,
			"127.0.0.1",
			"test-agent",
		)
	}

	if tokens.issueUserID != "user-1" || tokens.issueSessionID != "session-1" {
		t.Fatalf("IssueAccessToken() args = (%q, %q), want (%q, %q)",
			tokens.issueUserID,
			tokens.issueSessionID,
			"user-1",
			"session-1",
		)
	}
}

func TestAuthServiceRefreshInvalidToken(t *testing.T) {
	sessions := &fakeSessionRepository{rotateErr: repository.ErrRefreshSessionUnavailable}
	tokens := &fakeTokenIssuer{}
	svc := newTestAuthService(&fakeUserRepository{}, sessions, &fakePasswordHasher{}, tokens)

	_, err := svc.Refresh(context.Background(), RefreshInput{
		RefreshToken: "invalid-refresh",
	})
	if !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatalf("Refresh() error = %v, want %v", err, ErrInvalidRefreshToken)
	}

	if tokens.issueCalled {
		t.Fatal("IssueAccessToken() was called")
	}
}

func TestAuthServiceLogoutSuccess(t *testing.T) {
	sessions := &fakeSessionRepository{}
	svc := newTestAuthService(&fakeUserRepository{}, sessions, &fakePasswordHasher{}, &fakeTokenIssuer{})

	err := svc.Logout(context.Background(), LogoutInput{
		RefreshToken: "refresh-token",
		IPAddress:    "127.0.0.1",
		UserAgent:    "test-agent",
	})
	if err != nil {
		t.Fatalf("Logout() error = %v", err)
	}

	if sessions.revokeInput.RefreshTokenHash != "hash:refresh-token" {
		t.Fatalf("RevokeByRefreshToken() hash = %q, want %q", sessions.revokeInput.RefreshTokenHash, "hash:refresh-token")
	}

	if sessions.revokeInput.IPAddress != "127.0.0.1" || sessions.revokeInput.UserAgent != "test-agent" {
		t.Fatalf("RevokeByRefreshToken() client context = (%q, %q), want (%q, %q)",
			sessions.revokeInput.IPAddress,
			sessions.revokeInput.UserAgent,
			"127.0.0.1",
			"test-agent",
		)
	}
}

func TestAuthServiceLogoutEmptyRefreshToken(t *testing.T) {
	sessions := &fakeSessionRepository{}
	svc := newTestAuthService(&fakeUserRepository{}, sessions, &fakePasswordHasher{}, &fakeTokenIssuer{})

	err := svc.Logout(context.Background(), LogoutInput{
		RefreshToken: " ",
	})
	if !errors.Is(err, ErrRefreshTokenRequired) {
		t.Fatalf("Logout() error = %v, want %v", err, ErrRefreshTokenRequired)
	}

	if sessions.revokeCalled {
		t.Fatal("RevokeByRefreshToken() was called")
	}
}

func TestAuthServiceListSessionsMarksCurrentSession(t *testing.T) {
	now := time.Now().UTC()
	ipAddress := "127.0.0.1"
	userAgent := "test-agent"
	lastUsedAt := now.Add(-time.Minute)
	sessions := &fakeSessionRepository{
		listSessions: []domain.Session{
			{
				ID:         "session-2",
				UserID:     "user-1",
				IPAddress:  &ipAddress,
				UserAgent:  &userAgent,
				CreatedAt:  now,
				LastUsedAt: &lastUsedAt,
				ExpiresAt:  now.Add(time.Hour),
			},
			{
				ID:        "session-1",
				UserID:    "user-1",
				CreatedAt: now.Add(-time.Hour),
				ExpiresAt: now.Add(time.Hour),
			},
		},
	}
	svc := newTestAuthService(&fakeUserRepository{}, sessions, &fakePasswordHasher{}, &fakeTokenIssuer{})

	result, err := svc.ListSessions(context.Background(), ListSessionsInput{
		UserID:           "user-1",
		CurrentSessionID: "session-2",
	})
	if err != nil {
		t.Fatalf("ListSessions() error = %v", err)
	}

	if sessions.listUserID != "user-1" {
		t.Fatalf("ListActiveForUser() user ID = %q, want %q", sessions.listUserID, "user-1")
	}

	if len(result) != 2 {
		t.Fatalf("ListSessions() len = %d, want %d", len(result), 2)
	}

	if !result[0].IsCurrent {
		t.Fatal("ListSessions() first session is not marked current")
	}

	if result[1].IsCurrent {
		t.Fatal("ListSessions() second session is marked current")
	}

	if result[0].IPAddress == nil || *result[0].IPAddress != "127.0.0.1" {
		t.Fatalf("ListSessions() IP address = %v, want %q", result[0].IPAddress, "127.0.0.1")
	}

	if result[0].UserAgent == nil || *result[0].UserAgent != "test-agent" {
		t.Fatalf("ListSessions() user agent = %v, want %q", result[0].UserAgent, "test-agent")
	}

	if result[0].LastUsedAt == nil || !result[0].LastUsedAt.Equal(lastUsedAt) {
		t.Fatalf("ListSessions() last used at = %v, want %v", result[0].LastUsedAt, lastUsedAt)
	}

	if result[1].IPAddress != nil || result[1].UserAgent != nil || result[1].LastUsedAt != nil {
		t.Fatal("ListSessions() nullable fields for second session are not nil")
	}
}

func TestAuthServiceRevokeSession(t *testing.T) {
	sessions := &fakeSessionRepository{revokeOwnedResult: true}
	svc := newTestAuthService(&fakeUserRepository{}, sessions, &fakePasswordHasher{}, &fakeTokenIssuer{})

	err := svc.RevokeSession(context.Background(), RevokeSessionInput{
		UserID:    "user-1",
		SessionID: "session-1",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})
	if err != nil {
		t.Fatalf("RevokeSession() error = %v", err)
	}

	if !sessions.revokeOwnedCalled {
		t.Fatal("RevokeOwnedSession() was not called")
	}

	if sessions.revokeOwnedInput.UserID != "user-1" || sessions.revokeOwnedInput.SessionID != "session-1" {
		t.Fatalf("RevokeOwnedSession() identity = (%q, %q), want (%q, %q)",
			sessions.revokeOwnedInput.UserID,
			sessions.revokeOwnedInput.SessionID,
			"user-1",
			"session-1",
		)
	}

	if sessions.revokeOwnedInput.IPAddress != "127.0.0.1" || sessions.revokeOwnedInput.UserAgent != "test-agent" {
		t.Fatalf("RevokeOwnedSession() client context = (%q, %q), want (%q, %q)",
			sessions.revokeOwnedInput.IPAddress,
			sessions.revokeOwnedInput.UserAgent,
			"127.0.0.1",
			"test-agent",
		)
	}
}

func TestAuthServiceLogoutAll(t *testing.T) {
	sessions := &fakeSessionRepository{revokeAllCount: 2}
	svc := newTestAuthService(&fakeUserRepository{}, sessions, &fakePasswordHasher{}, &fakeTokenIssuer{})

	err := svc.LogoutAll(context.Background(), LogoutAllInput{
		UserID:    "user-1",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})
	if err != nil {
		t.Fatalf("LogoutAll() error = %v", err)
	}

	if !sessions.revokeAllCalled {
		t.Fatal("RevokeAllForUser() was not called")
	}

	if sessions.revokeAllInput.UserID != "user-1" {
		t.Fatalf("RevokeAllForUser() user ID = %q, want %q", sessions.revokeAllInput.UserID, "user-1")
	}

	if sessions.revokeAllInput.IPAddress != "127.0.0.1" || sessions.revokeAllInput.UserAgent != "test-agent" {
		t.Fatalf("RevokeAllForUser() client context = (%q, %q), want (%q, %q)",
			sessions.revokeAllInput.IPAddress,
			sessions.revokeAllInput.UserAgent,
			"127.0.0.1",
			"test-agent",
		)
	}
}

func TestAuthServiceForgotPasswordActiveUser(t *testing.T) {
	users := &fakeUserRepository{
		userByEmail: domain.User{
			ID:     "user-1",
			Email:  "user@example.com",
			Status: "active",
		},
	}
	passwordResets := &fakePasswordResetRepository{}
	resetTokens := &fakePasswordResetTokenGenerator{
		token:     "plain-reset-token",
		tokenHash: "reset-token-hash",
	}
	notifier := &fakePasswordResetNotifier{}
	limiter := &fakeLoginRateLimiter{}
	svc := newTestAuthServiceWithPasswordReset(users, passwordResets, limiter, resetTokens, notifier)

	err := svc.ForgotPassword(context.Background(), ForgotPasswordInput{
		Email:     "USER@example.com",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})
	if err != nil {
		t.Fatalf("ForgotPassword() error = %v", err)
	}

	assertPasswordResetRateLimitChecks(t, limiter, "127.0.0.1", "user@example.com")

	if users.findByEmail != "user@example.com" {
		t.Fatalf("FindByEmail() email = %q, want %q", users.findByEmail, "user@example.com")
	}

	if !passwordResets.createCalled {
		t.Fatal("CreateRequest() was not called")
	}

	if passwordResets.createInput.UserID != "user-1" {
		t.Fatalf("CreateRequest() user ID = %q, want %q", passwordResets.createInput.UserID, "user-1")
	}

	if passwordResets.createInput.TokenHash != "reset-token-hash" {
		t.Fatalf("CreateRequest() token hash = %q, want %q", passwordResets.createInput.TokenHash, "reset-token-hash")
	}

	if passwordResets.createInput.TokenHash == "plain-reset-token" {
		t.Fatal("CreateRequest() received plaintext reset token")
	}

	if passwordResets.createInput.IPAddress != "127.0.0.1" || passwordResets.createInput.UserAgent != "test-agent" {
		t.Fatalf("CreateRequest() client context = (%q, %q), want (%q, %q)",
			passwordResets.createInput.IPAddress,
			passwordResets.createInput.UserAgent,
			"127.0.0.1",
			"test-agent",
		)
	}

	if passwordResets.createInput.AuditMetadata["delivery"] != "dev_log" {
		t.Fatalf("CreateRequest() audit delivery = %q, want %q", passwordResets.createInput.AuditMetadata["delivery"], "dev_log")
	}

	if !passwordResets.createInput.ExpiresAt.After(time.Now().UTC()) {
		t.Fatalf("CreateRequest() expires at = %v, want future time", passwordResets.createInput.ExpiresAt)
	}

	if !notifier.called {
		t.Fatal("NotifyPasswordReset() was not called")
	}

	if notifier.token != "plain-reset-token" {
		t.Fatalf("NotifyPasswordReset() token = %q, want plaintext reset token", notifier.token)
	}

	if notifier.email != "user@example.com" {
		t.Fatalf("NotifyPasswordReset() email = %q, want normalized email", notifier.email)
	}
}

func TestAuthServiceForgotPasswordUnknownUser(t *testing.T) {
	users := &fakeUserRepository{findByEmailErr: repository.ErrUserNotFound}
	passwordResets := &fakePasswordResetRepository{}
	notifier := &fakePasswordResetNotifier{}
	svc := newTestAuthServiceWithPasswordReset(
		users,
		passwordResets,
		&fakeLoginRateLimiter{},
		&fakePasswordResetTokenGenerator{},
		notifier,
	)

	err := svc.ForgotPassword(context.Background(), ForgotPasswordInput{
		Email:     "missing@example.com",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})
	if err != nil {
		t.Fatalf("ForgotPassword() error = %v", err)
	}

	if passwordResets.createCalled {
		t.Fatal("CreateRequest() was called")
	}

	if notifier.called {
		t.Fatal("NotifyPasswordReset() was called")
	}
}

func TestAuthServiceForgotPasswordInactiveUser(t *testing.T) {
	users := &fakeUserRepository{
		userByEmail: domain.User{
			ID:     "user-1",
			Email:  "user@example.com",
			Status: "blocked",
		},
	}
	passwordResets := &fakePasswordResetRepository{}
	notifier := &fakePasswordResetNotifier{}
	svc := newTestAuthServiceWithPasswordReset(
		users,
		passwordResets,
		&fakeLoginRateLimiter{},
		&fakePasswordResetTokenGenerator{},
		notifier,
	)

	err := svc.ForgotPassword(context.Background(), ForgotPasswordInput{
		Email:     "user@example.com",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})
	if err != nil {
		t.Fatalf("ForgotPassword() error = %v", err)
	}

	if passwordResets.createCalled {
		t.Fatal("CreateRequest() was called")
	}

	if notifier.called {
		t.Fatal("NotifyPasswordReset() was called")
	}
}

func TestAuthServiceForgotPasswordIPRateLimitDenied(t *testing.T) {
	users := &fakeUserRepository{}
	passwordResets := &fakePasswordResetRepository{}
	notifier := &fakePasswordResetNotifier{}
	resetTokens := &fakePasswordResetTokenGenerator{}
	limiter := &fakeLoginRateLimiter{
		results: []repository.RateLimitResult{
			{
				Allowed:    false,
				RetryAfter: 30 * time.Second,
			},
		},
	}
	svc := newTestAuthServiceWithPasswordReset(users, passwordResets, limiter, resetTokens, notifier)

	err := svc.ForgotPassword(context.Background(), ForgotPasswordInput{
		Email:     "user@example.com",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})

	var rateLimitErr RateLimitError
	if !errors.As(err, &rateLimitErr) {
		t.Fatalf("ForgotPassword() error = %v, want RateLimitError", err)
	}

	if users.findByEmail != "" {
		t.Fatalf("FindByEmail() email = %q, want empty", users.findByEmail)
	}

	if resetTokens.called {
		t.Fatal("GeneratePasswordResetToken() was called")
	}

	if passwordResets.createCalled {
		t.Fatal("CreateRequest() was called")
	}

	if notifier.called {
		t.Fatal("NotifyPasswordReset() was called")
	}
}

func TestAuthServiceForgotPasswordEmailRateLimitDenied(t *testing.T) {
	users := &fakeUserRepository{}
	passwordResets := &fakePasswordResetRepository{}
	notifier := &fakePasswordResetNotifier{}
	resetTokens := &fakePasswordResetTokenGenerator{}
	limiter := &fakeLoginRateLimiter{
		results: []repository.RateLimitResult{
			{Allowed: true},
			{
				Allowed:    false,
				RetryAfter: 2 * time.Minute,
			},
		},
	}
	svc := newTestAuthServiceWithPasswordReset(users, passwordResets, limiter, resetTokens, notifier)

	err := svc.ForgotPassword(context.Background(), ForgotPasswordInput{
		Email:     "USER@example.com",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})

	var rateLimitErr RateLimitError
	if !errors.As(err, &rateLimitErr) {
		t.Fatalf("ForgotPassword() error = %v, want RateLimitError", err)
	}

	if users.findByEmail != "" {
		t.Fatalf("FindByEmail() email = %q, want empty", users.findByEmail)
	}

	if resetTokens.called {
		t.Fatal("GeneratePasswordResetToken() was called")
	}

	if passwordResets.createCalled {
		t.Fatal("CreateRequest() was called")
	}

	if notifier.called {
		t.Fatal("NotifyPasswordReset() was called")
	}

	if limiter.inputs[1].Identifier == "user@example.com" {
		t.Fatal("email limiter identifier contains plaintext email")
	}
}

func TestAuthServiceResetPasswordSuccess(t *testing.T) {
	passwordResets := &fakePasswordResetRepository{}
	limiter := &fakeLoginRateLimiter{}
	hasher := &fakePasswordHasher{}
	tokens := &fakeTokenIssuer{}
	resetTokens := &fakePasswordResetTokenGenerator{}
	notifier := &fakePasswordResetNotifier{}
	sessions := &fakeSessionRepository{}
	svc := NewAuthService(
		&fakeUserRepository{},
		sessions,
		&fakeAuditRepository{},
		passwordResets,
		limiter,
		testRateLimitConfig(),
		hasher,
		tokens,
		resetTokens,
		notifier,
		nil,
		time.Hour,
		15*time.Minute,
	)

	err := svc.ResetPassword(context.Background(), ResetPasswordInput{
		Token:                   "plain-reset-token",
		NewPassword:             "new-password",
		NewPasswordConfirmation: "new-password",
		IPAddress:               "127.0.0.1",
		UserAgent:               "test-agent",
	})
	if err != nil {
		t.Fatalf("ResetPassword() error = %v", err)
	}

	assertPasswordResetCompleteRateLimitCheck(t, limiter, "127.0.0.1")

	if !hasher.hashCalled {
		t.Fatal("Hash() was not called")
	}

	if passwordResets.completeInput.TokenHash != "reset-hash:plain-reset-token" {
		t.Fatalf("CompleteReset() token hash = %q, want %q", passwordResets.completeInput.TokenHash, "reset-hash:plain-reset-token")
	}

	if passwordResets.completeInput.TokenHash == "plain-reset-token" {
		t.Fatal("CompleteReset() received plaintext reset token")
	}

	if passwordResets.completeInput.NewPasswordHash != "hash:new-password" {
		t.Fatalf("CompleteReset() password hash = %q, want %q", passwordResets.completeInput.NewPasswordHash, "hash:new-password")
	}

	if passwordResets.completeInput.NewPasswordHash == "new-password" {
		t.Fatal("CompleteReset() received plaintext new password")
	}

	if passwordResets.completeInput.IPAddress != "127.0.0.1" || passwordResets.completeInput.UserAgent != "test-agent" {
		t.Fatalf("CompleteReset() client context = (%q, %q), want (%q, %q)",
			passwordResets.completeInput.IPAddress,
			passwordResets.completeInput.UserAgent,
			"127.0.0.1",
			"test-agent",
		)
	}

	if tokens.generateCalled {
		t.Fatal("GenerateRefreshToken() was called")
	}

	if tokens.issueCalled {
		t.Fatal("IssueAccessToken() was called")
	}

	if sessions.createCalled {
		t.Fatal("CreateForLogin() was called")
	}

	if notifier.called {
		t.Fatal("NotifyPasswordReset() was called")
	}
}

func TestAuthServiceResetPasswordMismatch(t *testing.T) {
	passwordResets := &fakePasswordResetRepository{}
	hasher := &fakePasswordHasher{}
	svc := newTestAuthServiceWithPasswordReset(
		&fakeUserRepository{},
		passwordResets,
		&fakeLoginRateLimiter{},
		&fakePasswordResetTokenGenerator{},
		&fakePasswordResetNotifier{},
	)
	svc.hasher = hasher

	err := svc.ResetPassword(context.Background(), ResetPasswordInput{
		Token:                   "plain-reset-token",
		NewPassword:             "new-password",
		NewPasswordConfirmation: "different-password",
		IPAddress:               "127.0.0.1",
	})
	if !errors.Is(err, ErrPasswordMismatch) {
		t.Fatalf("ResetPassword() error = %v, want %v", err, ErrPasswordMismatch)
	}

	if hasher.hashCalled {
		t.Fatal("Hash() was called")
	}

	if passwordResets.completeCalled {
		t.Fatal("CompleteReset() was called")
	}
}

func TestAuthServiceResetPasswordWeakPassword(t *testing.T) {
	passwordResets := &fakePasswordResetRepository{}
	hasher := &fakePasswordHasher{}
	svc := newTestAuthServiceWithPasswordReset(
		&fakeUserRepository{},
		passwordResets,
		&fakeLoginRateLimiter{},
		&fakePasswordResetTokenGenerator{},
		&fakePasswordResetNotifier{},
	)
	svc.hasher = hasher

	err := svc.ResetPassword(context.Background(), ResetPasswordInput{
		Token:                   "plain-reset-token",
		NewPassword:             "short",
		NewPasswordConfirmation: "short",
		IPAddress:               "127.0.0.1",
	})
	if !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("ResetPassword() error = %v, want %v", err, ErrWeakPassword)
	}

	if hasher.hashCalled {
		t.Fatal("Hash() was called")
	}

	if passwordResets.completeCalled {
		t.Fatal("CompleteReset() was called")
	}
}

func TestAuthServiceResetPasswordInvalidToken(t *testing.T) {
	passwordResets := &fakePasswordResetRepository{completeErr: repository.ErrPasswordResetTokenInvalid}
	svc := newTestAuthServiceWithPasswordReset(
		&fakeUserRepository{},
		passwordResets,
		&fakeLoginRateLimiter{},
		&fakePasswordResetTokenGenerator{},
		&fakePasswordResetNotifier{},
	)

	err := svc.ResetPassword(context.Background(), ResetPasswordInput{
		Token:                   "plain-reset-token",
		NewPassword:             "new-password",
		NewPasswordConfirmation: "new-password",
		IPAddress:               "127.0.0.1",
	})
	if !errors.Is(err, ErrInvalidPasswordResetToken) {
		t.Fatalf("ResetPassword() error = %v, want %v", err, ErrInvalidPasswordResetToken)
	}
}

func TestAuthServiceResetPasswordRateLimitDenied(t *testing.T) {
	passwordResets := &fakePasswordResetRepository{}
	hasher := &fakePasswordHasher{}
	limiter := &fakeLoginRateLimiter{
		results: []repository.RateLimitResult{
			{
				Allowed:    false,
				RetryAfter: 30 * time.Second,
			},
		},
	}
	svc := newTestAuthServiceWithPasswordReset(
		&fakeUserRepository{},
		passwordResets,
		limiter,
		&fakePasswordResetTokenGenerator{},
		&fakePasswordResetNotifier{},
	)
	svc.hasher = hasher

	err := svc.ResetPassword(context.Background(), ResetPasswordInput{
		Token:                   "plain-reset-token",
		NewPassword:             "new-password",
		NewPasswordConfirmation: "new-password",
		IPAddress:               "127.0.0.1",
	})

	var rateLimitErr RateLimitError
	if !errors.As(err, &rateLimitErr) {
		t.Fatalf("ResetPassword() error = %v, want RateLimitError", err)
	}

	if hasher.hashCalled {
		t.Fatal("Hash() was called")
	}

	if passwordResets.completeCalled {
		t.Fatal("CompleteReset() was called")
	}
}

func TestAuthServiceListSecurityEvents(t *testing.T) {
	ipAddress := "127.0.0.1"
	userAgent := "curl/8.18.0"
	createdAt := time.Date(2026, 5, 28, 4, 43, 40, 0, time.FixedZone("test", 4*60*60))
	audit := &fakeAuditRepository{
		listEvents: []domain.AuditEvent{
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
	svc := newTestAuthServiceWithAudit(
		&fakeUserRepository{},
		&fakeSessionRepository{},
		audit,
		&fakePasswordHasher{},
		&fakeTokenIssuer{},
	)

	result, err := svc.ListSecurityEvents(context.Background(), ListSecurityEventsInput{
		UserID: "user-1",
		Limit:  25,
	})
	if err != nil {
		t.Fatalf("ListSecurityEvents() error = %v", err)
	}

	if audit.listUserID != "user-1" {
		t.Fatalf("ListForUser() user ID = %q, want %q", audit.listUserID, "user-1")
	}

	if audit.listLimit != 25 {
		t.Fatalf("ListForUser() limit = %d, want %d", audit.listLimit, 25)
	}

	if len(result) != 1 {
		t.Fatalf("ListSecurityEvents() len = %d, want %d", len(result), 1)
	}

	if result[0].Type != "password.reset_completed" {
		t.Fatalf("event type = %q, want %q", result[0].Type, "password.reset_completed")
	}

	if result[0].IPAddress == nil || *result[0].IPAddress != "127.0.0.1" {
		t.Fatalf("event IP address = %v, want %q", result[0].IPAddress, "127.0.0.1")
	}

	if result[0].UserAgent == nil || *result[0].UserAgent != "curl/8.18.0" {
		t.Fatalf("event user agent = %v, want %q", result[0].UserAgent, "curl/8.18.0")
	}

	if result[0].Metadata["revoked_session_count"] != float64(1) {
		t.Fatalf("event metadata = %v, want revoked session count 1", result[0].Metadata)
	}

	if result[0].CreatedAt.Location() != time.UTC {
		t.Fatalf("event created at location = %v, want UTC", result[0].CreatedAt.Location())
	}
}

func TestAuthServiceListSecuritySummary(t *testing.T) {
	now := time.Date(2026, 5, 28, 6, 0, 0, 0, time.UTC)
	audit := &fakeAuditRepository{
		listRecentEvents: []domain.AuditEvent{
			{
				Type:      eventPasswordResetCompleted,
				CreatedAt: now.Add(-time.Minute),
			},
		},
	}
	svc := newTestAuthServiceWithAudit(
		&fakeUserRepository{},
		&fakeSessionRepository{},
		audit,
		&fakePasswordHasher{},
		&fakeTokenIssuer{},
	)
	svc.now = func() time.Time { return now }

	summary, err := svc.ListSecuritySummary(context.Background(), ListSecuritySummaryInput{
		UserID: "user-1",
	})
	if err != nil {
		t.Fatalf("ListSecuritySummary() error = %v", err)
	}

	if audit.listRecentUserID != "user-1" {
		t.Fatalf("ListRecentForUser() user ID = %q, want %q", audit.listRecentUserID, "user-1")
	}

	if !audit.listRecentSince.Equal(now.Add(-securitySummaryLookback)) {
		t.Fatalf("ListRecentForUser() since = %v, want %v", audit.listRecentSince, now.Add(-securitySummaryLookback))
	}

	if audit.listRecentLimit != securitySummaryMaxEvents {
		t.Fatalf("ListRecentForUser() limit = %d, want %d", audit.listRecentLimit, securitySummaryMaxEvents)
	}

	if summary.GeneratedAt != now {
		t.Fatalf("GeneratedAt = %v, want %v", summary.GeneratedAt, now)
	}

	if summary.Score != 10 {
		t.Fatalf("score = %d, want %d", summary.Score, 10)
	}

	if summary.Signals[0].Code != "recent_password_reset_completed" {
		t.Fatalf("signal code = %q, want %q", summary.Signals[0].Code, "recent_password_reset_completed")
	}
}

func TestAuthServiceListSecuritySummaryReportsTruncatedEvents(t *testing.T) {
	now := time.Date(2026, 5, 28, 6, 0, 0, 0, time.UTC)
	audit := &fakeAuditRepository{
		listRecentEvents: make([]domain.AuditEvent, securitySummaryMaxEvents),
	}
	svc := newTestAuthServiceWithAudit(
		&fakeUserRepository{},
		&fakeSessionRepository{},
		audit,
		&fakePasswordHasher{},
		&fakeTokenIssuer{},
	)
	svc.now = func() time.Time { return now }

	summary, err := svc.ListSecuritySummary(context.Background(), ListSecuritySummaryInput{
		UserID: "user-1",
	})
	if err != nil {
		t.Fatalf("ListSecuritySummary() error = %v", err)
	}

	if !summary.EventsTruncated {
		t.Fatal("EventsTruncated = false, want true")
	}
}

func TestAuthServiceGenerateSecurityReportSuccess(t *testing.T) {
	now := time.Date(2026, 5, 28, 6, 0, 0, 0, time.UTC)
	audit := &fakeAuditRepository{
		listRecentEvents: []domain.AuditEvent{
			{
				Type:      eventPasswordResetCompleted,
				CreatedAt: now.Add(-time.Minute),
			},
		},
	}
	generator := &fakeSecurityReportGenerator{
		report: SecurityReport{
			Overview:           "Risk is low.",
			Explanation:        "One recent password reset was completed.",
			RecommendedActions: []string{"Review recent account activity."},
		},
	}
	limiter := &fakeLoginRateLimiter{}
	svc := newTestAuthServiceWithAuditAndLimiter(
		&fakeUserRepository{},
		&fakeSessionRepository{},
		audit,
		limiter,
		&fakePasswordHasher{},
		&fakeTokenIssuer{},
	)
	svc.now = func() time.Time { return now }
	svc.reportGenerator = generator

	summary, report, err := svc.GenerateSecurityReport(context.Background(), ListSecuritySummaryInput{
		UserID: "user-1",
	})
	if err != nil {
		t.Fatalf("GenerateSecurityReport() error = %v", err)
	}

	if audit.listRecentUserID != "user-1" {
		t.Fatalf("ListRecentForUser() user ID = %q, want %q", audit.listRecentUserID, "user-1")
	}

	assertSecurityReportRateLimitCheck(t, limiter, "user-1")

	if !generator.called {
		t.Fatal("GenerateSecurityReport() was not called")
	}

	if generator.summary.Score != summary.Score || generator.summary.RiskLevel != summary.RiskLevel {
		t.Fatalf("generator summary = (%d, %q), want (%d, %q)",
			generator.summary.Score,
			generator.summary.RiskLevel,
			summary.Score,
			summary.RiskLevel,
		)
	}

	if summary.Score != 10 || summary.RiskLevel != "low" {
		t.Fatalf("summary = (%d, %q), want unchanged deterministic score/risk", summary.Score, summary.RiskLevel)
	}

	if report.Overview != "Risk is low." {
		t.Fatalf("report overview = %q, want %q", report.Overview, "Risk is low.")
	}

	generatorInput, err := json.Marshal(generator.summary)
	if err != nil {
		t.Fatalf("marshal generator summary: %v", err)
	}
	forbidden := []string{"user-1", "127.0.0.1", "test-agent", "session-1", "refresh-token", "access-token", "token-hash"}
	for _, value := range forbidden {
		if strings.Contains(string(generatorInput), value) {
			t.Fatalf("generator input contains forbidden value %q: %s", value, generatorInput)
		}
	}
}

func TestAuthServiceGenerateSecurityReportRateLimitDenied(t *testing.T) {
	audit := &fakeAuditRepository{}
	generator := &fakeSecurityReportGenerator{}
	limiter := &fakeLoginRateLimiter{
		results: []repository.RateLimitResult{
			{
				Allowed:    false,
				RetryAfter: 30 * time.Second,
			},
		},
	}
	svc := newTestAuthServiceWithAuditAndLimiter(
		&fakeUserRepository{},
		&fakeSessionRepository{},
		audit,
		limiter,
		&fakePasswordHasher{},
		&fakeTokenIssuer{},
	)
	svc.reportGenerator = generator

	_, _, err := svc.GenerateSecurityReport(context.Background(), ListSecuritySummaryInput{
		UserID: "user-1",
	})

	var rateLimitErr RateLimitError
	if !errors.As(err, &rateLimitErr) {
		t.Fatalf("GenerateSecurityReport() error = %v, want RateLimitError", err)
	}

	if rateLimitErr.RetryAfter != 30*time.Second {
		t.Fatalf("RateLimitError retry after = %v, want %v", rateLimitErr.RetryAfter, 30*time.Second)
	}

	assertSecurityReportRateLimitCheck(t, limiter, "user-1")

	if audit.listRecentUserID != "" {
		t.Fatalf("ListRecentForUser() user ID = %q, want empty", audit.listRecentUserID)
	}

	if generator.called {
		t.Fatal("GenerateSecurityReport() was called")
	}
}

func TestAuthServiceGenerateSecurityReportUnavailableWithoutGenerator(t *testing.T) {
	svc := newTestAuthServiceWithAudit(
		&fakeUserRepository{},
		&fakeSessionRepository{},
		&fakeAuditRepository{},
		&fakePasswordHasher{},
		&fakeTokenIssuer{},
	)

	_, _, err := svc.GenerateSecurityReport(context.Background(), ListSecuritySummaryInput{
		UserID: "user-1",
	})
	if !errors.Is(err, ErrAIUnavailable) {
		t.Fatalf("GenerateSecurityReport() error = %v, want %v", err, ErrAIUnavailable)
	}
}

func TestAuthServiceGenerateSecurityReportMapsGeneratorFailure(t *testing.T) {
	svc := newTestAuthServiceWithAudit(
		&fakeUserRepository{},
		&fakeSessionRepository{},
		&fakeAuditRepository{},
		&fakePasswordHasher{},
		&fakeTokenIssuer{},
	)
	svc.reportGenerator = &fakeSecurityReportGenerator{err: errors.New("ollama unavailable")}

	_, _, err := svc.GenerateSecurityReport(context.Background(), ListSecuritySummaryInput{
		UserID: "user-1",
	})
	if !errors.Is(err, ErrAIUnavailable) {
		t.Fatalf("GenerateSecurityReport() error = %v, want %v", err, ErrAIUnavailable)
	}
}

func newTestAuthService(
	users repository.UserRepository,
	sessions repository.SessionRepository,
	hasher PasswordHasher,
	tokens TokenIssuer,
) *AuthService {
	return newTestAuthServiceWithAudit(users, sessions, &fakeAuditRepository{}, hasher, tokens)
}

func newTestAuthServiceWithAudit(
	users repository.UserRepository,
	sessions repository.SessionRepository,
	audit repository.AuditRepository,
	hasher PasswordHasher,
	tokens TokenIssuer,
) *AuthService {
	return newTestAuthServiceWithAuditAndLimiter(users, sessions, audit, &fakeLoginRateLimiter{}, hasher, tokens)
}

func newTestAuthServiceWithAuditAndLimiter(
	users repository.UserRepository,
	sessions repository.SessionRepository,
	audit repository.AuditRepository,
	limiter *fakeLoginRateLimiter,
	hasher PasswordHasher,
	tokens TokenIssuer,
) *AuthService {
	return NewAuthService(
		users,
		sessions,
		audit,
		&fakePasswordResetRepository{},
		limiter,
		testRateLimitConfig(),
		hasher,
		tokens,
		&fakePasswordResetTokenGenerator{},
		&fakePasswordResetNotifier{},
		nil,
		time.Hour,
		15*time.Minute,
	)
}

func newTestAuthServiceWithPasswordReset(
	users repository.UserRepository,
	passwordResets repository.PasswordResetRepository,
	limiter *fakeLoginRateLimiter,
	resetTokens PasswordResetTokenGenerator,
	notifier *fakePasswordResetNotifier,
) *AuthService {
	return NewAuthService(
		users,
		&fakeSessionRepository{},
		&fakeAuditRepository{},
		passwordResets,
		limiter,
		testRateLimitConfig(),
		&fakePasswordHasher{},
		&fakeTokenIssuer{},
		resetTokens,
		notifier,
		nil,
		time.Hour,
		15*time.Minute,
	)
}

func testRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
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
	}
}

type fakePasswordResetRepository struct {
	createCalled   bool
	createInput    repository.CreatePasswordResetTokenInput
	createErr      error
	completeCalled bool
	completeInput  repository.CompletePasswordResetInput
	completeErr    error
}

func (r *fakePasswordResetRepository) CreateRequest(_ context.Context, input repository.CreatePasswordResetTokenInput) (domain.PasswordResetToken, error) {
	r.createCalled = true
	r.createInput = input

	if r.createErr != nil {
		return domain.PasswordResetToken{}, r.createErr
	}

	return domain.PasswordResetToken{
		ID:        "reset-token-1",
		UserID:    input.UserID,
		ExpiresAt: input.ExpiresAt,
		CreatedAt: time.Now().UTC(),
	}, nil
}

func (r *fakePasswordResetRepository) CompleteReset(_ context.Context, input repository.CompletePasswordResetInput) (int64, error) {
	r.completeCalled = true
	r.completeInput = input

	if r.completeErr != nil {
		return 0, r.completeErr
	}

	return 2, nil
}

type fakePasswordResetTokenGenerator struct {
	called    bool
	token     string
	tokenHash string
	err       error
}

func (g *fakePasswordResetTokenGenerator) GeneratePasswordResetToken() (string, string, error) {
	g.called = true

	if g.err != nil {
		return "", "", g.err
	}

	if g.token == "" {
		g.token = "plain-reset-token"
	}

	if g.tokenHash == "" {
		g.tokenHash = "reset-token-hash"
	}

	return g.token, g.tokenHash, nil
}

func (g *fakePasswordResetTokenGenerator) HashPasswordResetToken(token string) string {
	return "reset-hash:" + token
}

type fakePasswordResetNotifier struct {
	called bool
	email  string
	token  string
}

func (n *fakePasswordResetNotifier) NotifyPasswordReset(_ context.Context, email string, token string) {
	n.called = true
	n.email = email
	n.token = token
}

type fakeSecurityReportGenerator struct {
	called  bool
	summary SecuritySummary
	report  SecurityReport
	err     error
}

func (g *fakeSecurityReportGenerator) GenerateSecurityReport(_ context.Context, summary SecuritySummary) (SecurityReport, error) {
	g.called = true
	g.summary = summary

	if g.err != nil {
		return SecurityReport{}, g.err
	}

	return g.report, nil
}

type fakeUserRepository struct {
	createCalled       bool
	createEmail        string
	createPasswordHash string
	createErr          error

	findEmail           string
	findErr             error
	userWithCredentials repository.UserWithCredentials

	findByEmail    string
	findByEmailErr error
	userByEmail    domain.User
}

func (r *fakeUserRepository) CreateWithCredentials(_ context.Context, email string, passwordHash string) (domain.User, error) {
	r.createCalled = true
	r.createEmail = email
	r.createPasswordHash = passwordHash

	if r.createErr != nil {
		return domain.User{}, r.createErr
	}

	return domain.User{
		ID:     "user-1",
		Email:  email,
		Status: "active",
	}, nil
}

func (r *fakeUserRepository) FindByEmailWithCredentials(_ context.Context, email string) (repository.UserWithCredentials, error) {
	r.findEmail = email

	if r.findErr != nil {
		return repository.UserWithCredentials{}, r.findErr
	}

	return r.userWithCredentials, nil
}

func (r *fakeUserRepository) FindByEmail(_ context.Context, email string) (domain.User, error) {
	r.findByEmail = email

	if r.findByEmailErr != nil {
		return domain.User{}, r.findByEmailErr
	}

	return r.userByEmail, nil
}

type fakeSessionRepository struct {
	createCalled bool
	createInput  repository.CreateSessionInput
	createErr    error

	rotateInput repository.RotateRefreshTokenInput
	rotateErr   error

	revokeCalled bool
	revokeInput  repository.RevokeSessionInput
	revokeErr    error

	listUserID   string
	listSessions []domain.Session
	listErr      error

	revokeOwnedCalled bool
	revokeOwnedInput  repository.RevokeUserSessionInput
	revokeOwnedResult bool
	revokeOwnedErr    error

	revokeAllCalled bool
	revokeAllInput  repository.RevokeAllUserSessionsInput
	revokeAllCount  int64
	revokeAllErr    error
}

func (r *fakeSessionRepository) CreateForLogin(_ context.Context, input repository.CreateSessionInput) (domain.Session, error) {
	r.createCalled = true
	r.createInput = input

	if r.createErr != nil {
		return domain.Session{}, r.createErr
	}

	return domain.Session{
		ID:        "session-1",
		UserID:    input.UserID,
		ExpiresAt: input.ExpiresAt,
		CreatedAt: time.Now().UTC(),
	}, nil
}

func (r *fakeSessionRepository) RotateRefreshToken(_ context.Context, input repository.RotateRefreshTokenInput) (domain.Session, error) {
	r.rotateInput = input

	if r.rotateErr != nil {
		return domain.Session{}, r.rotateErr
	}

	return domain.Session{
		ID:        "session-1",
		UserID:    "user-1",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		CreatedAt: time.Now().UTC(),
	}, nil
}

func (r *fakeSessionRepository) RevokeByRefreshToken(_ context.Context, input repository.RevokeSessionInput) error {
	r.revokeCalled = true
	r.revokeInput = input

	return r.revokeErr
}

func (r *fakeSessionRepository) ListActiveForUser(_ context.Context, userID string) ([]domain.Session, error) {
	r.listUserID = userID

	if r.listErr != nil {
		return nil, r.listErr
	}

	return r.listSessions, nil
}

func (r *fakeSessionRepository) RevokeOwnedSession(_ context.Context, input repository.RevokeUserSessionInput) (bool, error) {
	r.revokeOwnedCalled = true
	r.revokeOwnedInput = input

	return r.revokeOwnedResult, r.revokeOwnedErr
}

func (r *fakeSessionRepository) RevokeAllForUser(_ context.Context, input repository.RevokeAllUserSessionsInput) (int64, error) {
	r.revokeAllCalled = true
	r.revokeAllInput = input

	return r.revokeAllCount, r.revokeAllErr
}

type fakeAuditRepository struct {
	recordLoginFailedCalled bool
	loginFailedInput        repository.LoginFailedAuditInput
	recordLoginFailedErr    error
	listUserID              string
	listLimit               int
	listEvents              []domain.AuditEvent
	listErr                 error
	listRecentUserID        string
	listRecentSince         time.Time
	listRecentLimit         int
	listRecentEvents        []domain.AuditEvent
	listRecentErr           error
}

func (r *fakeAuditRepository) RecordLoginFailed(_ context.Context, input repository.LoginFailedAuditInput) error {
	r.recordLoginFailedCalled = true
	r.loginFailedInput = input

	return r.recordLoginFailedErr
}

func (r *fakeAuditRepository) ListForUser(_ context.Context, userID string, limit int) ([]domain.AuditEvent, error) {
	r.listUserID = userID
	r.listLimit = limit

	if r.listErr != nil {
		return nil, r.listErr
	}

	return r.listEvents, nil
}

func (r *fakeAuditRepository) ListRecentForUser(_ context.Context, userID string, since time.Time, limit int) ([]domain.AuditEvent, error) {
	r.listRecentUserID = userID
	r.listRecentSince = since
	r.listRecentLimit = limit

	if r.listRecentErr != nil {
		return nil, r.listRecentErr
	}

	return r.listRecentEvents, nil
}

func assertLoginFailedAudit(
	t *testing.T,
	audit *fakeAuditRepository,
	wantUserID *string,
	wantIPAddress string,
	wantUserAgent string,
) {
	t.Helper()

	if !audit.recordLoginFailedCalled {
		t.Fatal("RecordLoginFailed() was not called")
	}

	if wantUserID == nil {
		if audit.loginFailedInput.UserID != nil {
			t.Fatalf("RecordLoginFailed() user ID = %q, want nil", *audit.loginFailedInput.UserID)
		}
	} else {
		if audit.loginFailedInput.UserID == nil {
			t.Fatalf("RecordLoginFailed() user ID = nil, want %q", *wantUserID)
		}

		if *audit.loginFailedInput.UserID != *wantUserID {
			t.Fatalf("RecordLoginFailed() user ID = %q, want %q", *audit.loginFailedInput.UserID, *wantUserID)
		}
	}

	if audit.loginFailedInput.IPAddress != wantIPAddress {
		t.Fatalf("RecordLoginFailed() IP address = %q, want %q", audit.loginFailedInput.IPAddress, wantIPAddress)
	}

	if audit.loginFailedInput.UserAgent != wantUserAgent {
		t.Fatalf("RecordLoginFailed() user agent = %q, want %q", audit.loginFailedInput.UserAgent, wantUserAgent)
	}

	if len(audit.loginFailedInput.Metadata) != 1 {
		t.Fatalf("RecordLoginFailed() metadata len = %d, want 1", len(audit.loginFailedInput.Metadata))
	}

	if audit.loginFailedInput.Metadata["reason"] != "invalid_credentials" {
		t.Fatalf("RecordLoginFailed() reason = %q, want %q", audit.loginFailedInput.Metadata["reason"], "invalid_credentials")
	}
}

func assertAuditDoesNotContainPlaintextPassword(t *testing.T, audit *fakeAuditRepository, password string) {
	t.Helper()

	if audit.loginFailedInput.IPAddress == password {
		t.Fatal("RecordLoginFailed() IP address contains plaintext password")
	}

	if audit.loginFailedInput.UserAgent == password {
		t.Fatal("RecordLoginFailed() user agent contains plaintext password")
	}

	if audit.loginFailedInput.UserID != nil && *audit.loginFailedInput.UserID == password {
		t.Fatal("RecordLoginFailed() user ID contains plaintext password")
	}

	for key, value := range audit.loginFailedInput.Metadata {
		if key == password || value == password || key == "password" {
			t.Fatal("RecordLoginFailed() metadata contains plaintext password")
		}
	}
}

func assertLoginRateLimitChecks(
	t *testing.T,
	limiter *fakeLoginRateLimiter,
	wantIPAddress string,
	wantEmail string,
) {
	t.Helper()

	if len(limiter.inputs) != 2 {
		t.Fatalf("rate limiter calls = %d, want %d", len(limiter.inputs), 2)
	}

	ipInput := limiter.inputs[0]
	if ipInput.Action != repository.RateLimitActionLogin {
		t.Fatalf("IP limiter action = %q, want %q", ipInput.Action, repository.RateLimitActionLogin)
	}

	if ipInput.Scope != repository.RateLimitScopeIP {
		t.Fatalf("IP limiter scope = %q, want %q", ipInput.Scope, repository.RateLimitScopeIP)
	}

	if ipInput.Identifier != wantIPAddress {
		t.Fatalf("IP limiter identifier = %q, want %q", ipInput.Identifier, wantIPAddress)
	}

	if ipInput.Max != 20 {
		t.Fatalf("IP limiter max = %d, want %d", ipInput.Max, 20)
	}

	if ipInput.Window != time.Minute {
		t.Fatalf("IP limiter window = %v, want %v", ipInput.Window, time.Minute)
	}

	emailInput := limiter.inputs[1]
	if emailInput.Action != repository.RateLimitActionLogin {
		t.Fatalf("email limiter action = %q, want %q", emailInput.Action, repository.RateLimitActionLogin)
	}

	if emailInput.Scope != repository.RateLimitScopeEmail {
		t.Fatalf("email limiter scope = %q, want %q", emailInput.Scope, repository.RateLimitScopeEmail)
	}

	if emailInput.Identifier == wantEmail {
		t.Fatal("email limiter identifier contains plaintext email")
	}

	if emailInput.Identifier != hashRateLimitIdentifier(wantEmail) {
		t.Fatalf("email limiter identifier = %q, want email hash", emailInput.Identifier)
	}

	if emailInput.Max != 5 {
		t.Fatalf("email limiter max = %d, want %d", emailInput.Max, 5)
	}

	if emailInput.Window != 10*time.Minute {
		t.Fatalf("email limiter window = %v, want %v", emailInput.Window, 10*time.Minute)
	}
}

func assertPasswordResetRateLimitChecks(
	t *testing.T,
	limiter *fakeLoginRateLimiter,
	wantIPAddress string,
	wantEmail string,
) {
	t.Helper()

	if len(limiter.inputs) != 2 {
		t.Fatalf("rate limiter calls = %d, want %d", len(limiter.inputs), 2)
	}

	ipInput := limiter.inputs[0]
	if ipInput.Action != repository.RateLimitActionPasswordReset {
		t.Fatalf("IP limiter action = %q, want %q", ipInput.Action, repository.RateLimitActionPasswordReset)
	}

	if ipInput.Scope != repository.RateLimitScopeIP {
		t.Fatalf("IP limiter scope = %q, want %q", ipInput.Scope, repository.RateLimitScopeIP)
	}

	if ipInput.Identifier != wantIPAddress {
		t.Fatalf("IP limiter identifier = %q, want %q", ipInput.Identifier, wantIPAddress)
	}

	if ipInput.Max != 10 {
		t.Fatalf("IP limiter max = %d, want %d", ipInput.Max, 10)
	}

	if ipInput.Window != 10*time.Minute {
		t.Fatalf("IP limiter window = %v, want %v", ipInput.Window, 10*time.Minute)
	}

	emailInput := limiter.inputs[1]
	if emailInput.Action != repository.RateLimitActionPasswordReset {
		t.Fatalf("email limiter action = %q, want %q", emailInput.Action, repository.RateLimitActionPasswordReset)
	}

	if emailInput.Scope != repository.RateLimitScopeEmail {
		t.Fatalf("email limiter scope = %q, want %q", emailInput.Scope, repository.RateLimitScopeEmail)
	}

	if emailInput.Identifier == wantEmail {
		t.Fatal("email limiter identifier contains plaintext email")
	}

	if emailInput.Identifier != hashRateLimitIdentifier(wantEmail) {
		t.Fatalf("email limiter identifier = %q, want email hash", emailInput.Identifier)
	}

	if emailInput.Max != 3 {
		t.Fatalf("email limiter max = %d, want %d", emailInput.Max, 3)
	}

	if emailInput.Window != time.Hour {
		t.Fatalf("email limiter window = %v, want %v", emailInput.Window, time.Hour)
	}
}

func assertPasswordResetCompleteRateLimitCheck(
	t *testing.T,
	limiter *fakeLoginRateLimiter,
	wantIPAddress string,
) {
	t.Helper()

	if len(limiter.inputs) != 1 {
		t.Fatalf("rate limiter calls = %d, want %d", len(limiter.inputs), 1)
	}

	input := limiter.inputs[0]
	if input.Action != repository.RateLimitActionPasswordResetComplete {
		t.Fatalf("rate limiter action = %q, want %q", input.Action, repository.RateLimitActionPasswordResetComplete)
	}

	if input.Scope != repository.RateLimitScopeIP {
		t.Fatalf("rate limiter scope = %q, want %q", input.Scope, repository.RateLimitScopeIP)
	}

	if input.Identifier != wantIPAddress {
		t.Fatalf("rate limiter identifier = %q, want %q", input.Identifier, wantIPAddress)
	}

	if input.Max != 10 {
		t.Fatalf("rate limiter max = %d, want %d", input.Max, 10)
	}

	if input.Window != 10*time.Minute {
		t.Fatalf("rate limiter window = %v, want %v", input.Window, 10*time.Minute)
	}
}

func assertSecurityReportRateLimitCheck(
	t *testing.T,
	limiter *fakeLoginRateLimiter,
	wantUserID string,
) {
	t.Helper()

	if len(limiter.inputs) != 1 {
		t.Fatalf("rate limiter calls = %d, want %d", len(limiter.inputs), 1)
	}

	input := limiter.inputs[0]
	if input.Action != repository.RateLimitActionSecurityReport {
		t.Fatalf("rate limiter action = %q, want %q", input.Action, repository.RateLimitActionSecurityReport)
	}

	if input.Scope != repository.RateLimitScopeUser {
		t.Fatalf("rate limiter scope = %q, want %q", input.Scope, repository.RateLimitScopeUser)
	}

	if input.Identifier != wantUserID {
		t.Fatalf("rate limiter identifier = %q, want %q", input.Identifier, wantUserID)
	}

	if input.Max != 5 {
		t.Fatalf("rate limiter max = %d, want %d", input.Max, 5)
	}

	if input.Window != 10*time.Minute {
		t.Fatalf("rate limiter window = %v, want %v", input.Window, 10*time.Minute)
	}
}

type fakeLoginRateLimiter struct {
	inputs  []repository.RateLimitInput
	results []repository.RateLimitResult
	err     error
}

func (l *fakeLoginRateLimiter) Check(_ context.Context, input repository.RateLimitInput) (repository.RateLimitResult, error) {
	l.inputs = append(l.inputs, input)

	if l.err != nil {
		return repository.RateLimitResult{}, l.err
	}

	if len(l.results) > 0 {
		result := l.results[0]
		l.results = l.results[1:]
		return result, nil
	}

	return repository.RateLimitResult{Allowed: true}, nil
}

type fakePasswordHasher struct {
	hashCalled         bool
	compareCalled      bool
	comparePassword    string
	compareHash        string
	compareErr         error
	compareDummyCalled bool
	compareDummyInput  string
}

func (h *fakePasswordHasher) Hash(password string) (string, error) {
	h.hashCalled = true
	return "hash:" + password, nil
}

func (h *fakePasswordHasher) Compare(password string, hash string) error {
	h.compareCalled = true
	h.comparePassword = password
	h.compareHash = hash

	if h.compareErr != nil {
		return h.compareErr
	}

	if hash != "hash:"+password {
		return errors.New("password mismatch")
	}

	return nil
}

func (h *fakePasswordHasher) CompareDummy(password string) error {
	h.compareDummyCalled = true
	h.compareDummyInput = password

	return errors.New("dummy password mismatch")
}

type fakeTokenIssuer struct {
	generateCalled bool
	issueCalled    bool
	issueUserID    string
	issueSessionID string
}

func (i *fakeTokenIssuer) IssueAccessToken(userID string, sessionID string) (string, time.Time, error) {
	i.issueCalled = true
	i.issueUserID = userID
	i.issueSessionID = sessionID

	return "access:" + userID + ":" + sessionID, time.Now().UTC().Add(15 * time.Minute), nil
}

func (i *fakeTokenIssuer) GenerateRefreshToken() (string, string, error) {
	i.generateCalled = true
	return "refresh-token", "hash:refresh-token", nil
}

func (i *fakeTokenIssuer) HashRefreshToken(token string) string {
	return "hash:" + token
}
