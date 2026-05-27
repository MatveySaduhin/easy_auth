package service

import (
	"context"
	"errors"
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
	svc := newTestAuthService(users, sessions, &fakePasswordHasher{}, tokens)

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
}

func TestAuthServiceLoginInvalidCredentials(t *testing.T) {
	users := &fakeUserRepository{findErr: repository.ErrUserNotFound}
	sessions := &fakeSessionRepository{}
	tokens := &fakeTokenIssuer{}
	svc := newTestAuthService(users, sessions, &fakePasswordHasher{}, tokens)

	_, err := svc.Login(context.Background(), LoginInput{
		Email:    "missing@example.com",
		Password: "password123",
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
	svc := newTestAuthService(users, sessions, &fakePasswordHasher{
		compareErr: errors.New("password mismatch"),
	}, tokens)

	_, err := svc.Login(context.Background(), LoginInput{
		Email:    "user@example.com",
		Password: "wrong-password",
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

func newTestAuthService(
	users repository.UserRepository,
	sessions repository.SessionRepository,
	hasher PasswordHasher,
	tokens TokenIssuer,
) *AuthService {
	return NewAuthService(users, sessions, hasher, tokens, time.Hour)
}

type fakeUserRepository struct {
	createCalled       bool
	createEmail        string
	createPasswordHash string
	createErr          error

	findEmail           string
	findErr             error
	userWithCredentials repository.UserWithCredentials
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

type fakeSessionRepository struct {
	createCalled bool
	createInput  repository.CreateSessionInput
	createErr    error

	rotateInput repository.RotateRefreshTokenInput
	rotateErr   error

	revokeCalled bool
	revokeInput  repository.RevokeSessionInput
	revokeErr    error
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

type fakePasswordHasher struct {
	hashCalled bool
	compareErr error
}

func (h *fakePasswordHasher) Hash(password string) (string, error) {
	h.hashCalled = true
	return "hash:" + password, nil
}

func (h *fakePasswordHasher) Compare(password string, hash string) error {
	if h.compareErr != nil {
		return h.compareErr
	}

	if hash != "hash:"+password {
		return errors.New("password mismatch")
	}

	return nil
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
