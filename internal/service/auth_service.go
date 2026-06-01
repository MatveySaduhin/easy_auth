package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
	"github.com/MatveySaduhin/easy_auth/internal/notification"
	"github.com/MatveySaduhin/easy_auth/internal/repository"
)

var (
	ErrInvalidEmail              = errors.New("invalid email")
	ErrWeakPassword              = errors.New("weak password")
	ErrInvalidCredentials        = errors.New("invalid credentials")
	ErrInvalidRefreshToken       = errors.New("invalid refresh token")
	ErrRefreshTokenRequired      = errors.New("refresh token required")
	ErrInvalidPasswordResetToken = errors.New("invalid password reset token")
	ErrPasswordMismatch          = errors.New("password mismatch")
	ErrAIUnavailable             = errors.New("ai unavailable")
)

type RateLimitError struct {
	RetryAfter time.Duration
}

func (e RateLimitError) Error() string {
	return "rate limit exceeded"
}

type PasswordHasher interface {
	Hash(password string) (string, error)
	Compare(password string, hash string) error
	CompareDummy(password string) error
}

type TokenIssuer interface {
	IssueAccessToken(userID string, sessionID string) (string, time.Time, error)
	GenerateRefreshToken() (string, string, error)
	HashRefreshToken(token string) string
}

type PasswordResetTokenGenerator interface {
	GeneratePasswordResetToken() (string, string, error)
	HashPasswordResetToken(token string) string
}

type SecurityReportGenerator interface {
	GenerateSecurityReport(ctx context.Context, summary SecuritySummary) (SecurityReport, error)
}

type AuthService struct {
	users                 repository.UserRepository
	sessions              repository.SessionRepository
	audit                 repository.AuditRepository
	passwordResets        repository.PasswordResetRepository
	limiter               repository.RateLimiter
	rateLimit             RateLimitConfig
	hasher                PasswordHasher
	tokens                TokenIssuer
	passwordResetTokens   PasswordResetTokenGenerator
	passwordResetNotifier notification.PasswordResetNotifier
	reportGenerator       SecurityReportGenerator
	refreshTTL            time.Duration
	passwordResetTTL      time.Duration
	now                   func() time.Time
}

type RateLimitConfig struct {
	LoginIPMax                    int
	LoginIPWindow                 time.Duration
	LoginEmailMax                 int
	LoginEmailWindow              time.Duration
	PasswordResetIPMax            int
	PasswordResetIPWindow         time.Duration
	PasswordResetEmailMax         int
	PasswordResetEmailWindow      time.Duration
	PasswordResetCompleteIPMax    int
	PasswordResetCompleteIPWindow time.Duration
	SecurityReportUserMax         int
	SecurityReportUserWindow      time.Duration
}

type RegisterInput struct {
	Email    string
	Password string
}

type LoginInput struct {
	Email     string
	Password  string
	IPAddress string
	UserAgent string
}

type RefreshInput struct {
	RefreshToken string
	IPAddress    string
	UserAgent    string
}

type LogoutInput struct {
	RefreshToken string
	IPAddress    string
	UserAgent    string
}

type ForgotPasswordInput struct {
	Email     string
	IPAddress string
	UserAgent string
}

type ResetPasswordInput struct {
	Token                   string
	NewPassword             string
	NewPasswordConfirmation string
	IPAddress               string
	UserAgent               string
}

type ListSessionsInput struct {
	UserID           string
	CurrentSessionID string
}

type RevokeSessionInput struct {
	UserID    string
	SessionID string
	IPAddress string
	UserAgent string
}

type LogoutAllInput struct {
	UserID    string
	IPAddress string
	UserAgent string
}

type ListSecurityEventsInput struct {
	UserID string
	Limit  int
}

type LoginResult struct {
	AccessToken     string
	RefreshToken    string
	AccessExpiresAt time.Time
	SessionID       string
}

type SessionInfo struct {
	ID         string
	IPAddress  *string
	UserAgent  *string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	ExpiresAt  time.Time
	IsCurrent  bool
}

type SecurityEventInfo struct {
	Type      string
	IPAddress *string
	UserAgent *string
	Metadata  map[string]any
	CreatedAt time.Time
}

func NewAuthService(
	users repository.UserRepository,
	sessions repository.SessionRepository,
	audit repository.AuditRepository,
	passwordResets repository.PasswordResetRepository,
	limiter repository.RateLimiter,
	rateLimit RateLimitConfig,
	hasher PasswordHasher,
	tokens TokenIssuer,
	passwordResetTokens PasswordResetTokenGenerator,
	passwordResetNotifier notification.PasswordResetNotifier,
	reportGenerator SecurityReportGenerator,
	refreshTTL time.Duration,
	passwordResetTTL time.Duration,
) *AuthService {
	return &AuthService{
		users:                 users,
		sessions:              sessions,
		audit:                 audit,
		passwordResets:        passwordResets,
		limiter:               limiter,
		rateLimit:             rateLimit,
		hasher:                hasher,
		tokens:                tokens,
		passwordResetTokens:   passwordResetTokens,
		passwordResetNotifier: passwordResetNotifier,
		reportGenerator:       reportGenerator,
		refreshTTL:            refreshTTL,
		passwordResetTTL:      passwordResetTTL,
		now:                   time.Now,
	}
}

func (s *AuthService) Register(ctx context.Context, input RegisterInput) (domain.User, error) {
	email, err := normalizeEmail(input.Email)
	if err != nil {
		return domain.User{}, err
	}

	if err := validatePassword(input.Password); err != nil {
		return domain.User{}, err
	}

	passwordHash, err := s.hasher.Hash(input.Password)
	if err != nil {
		return domain.User{}, fmt.Errorf("hash password: %w", err)
	}

	user, err := s.users.CreateWithCredentials(ctx, email, passwordHash)
	if err != nil {
		return domain.User{}, err
	}

	return user, nil
}

func (s *AuthService) Login(ctx context.Context, input LoginInput) (LoginResult, error) {
	if err := s.checkRateLimit(ctx, repository.RateLimitActionLogin, repository.RateLimitScopeIP, input.IPAddress, s.rateLimit.LoginIPMax, s.rateLimit.LoginIPWindow); err != nil {
		return LoginResult{}, err
	}

	email, err := normalizeEmail(input.Email)
	if err != nil {
		return LoginResult{}, ErrInvalidCredentials
	}

	emailIdentifier := hashRateLimitIdentifier(email)
	if err := s.checkRateLimit(ctx, repository.RateLimitActionLogin, repository.RateLimitScopeEmail, emailIdentifier, s.rateLimit.LoginEmailMax, s.rateLimit.LoginEmailWindow); err != nil {
		return LoginResult{}, err
	}

	userCredentials, err := s.users.FindByEmailWithCredentials(ctx, email)
	if err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			_ = s.hasher.CompareDummy(input.Password)

			if err := s.recordLoginFailed(ctx, nil, input); err != nil {
				return LoginResult{}, err
			}

			return LoginResult{}, ErrInvalidCredentials
		}

		return LoginResult{}, err
	}

	if userCredentials.User.Status != "active" {
		_ = s.hasher.Compare(input.Password, userCredentials.PasswordHash)

		if err := s.recordLoginFailed(ctx, &userCredentials.User.ID, input); err != nil {
			return LoginResult{}, err
		}

		return LoginResult{}, ErrInvalidCredentials
	}

	if err := s.hasher.Compare(input.Password, userCredentials.PasswordHash); err != nil {
		if err := s.recordLoginFailed(ctx, &userCredentials.User.ID, input); err != nil {
			return LoginResult{}, err
		}

		return LoginResult{}, ErrInvalidCredentials
	}

	refreshToken, refreshTokenHash, err := s.tokens.GenerateRefreshToken()
	if err != nil {
		return LoginResult{}, fmt.Errorf("generate refresh token: %w", err)
	}

	session, err := s.sessions.CreateForLogin(ctx, repository.CreateSessionInput{
		UserID:           userCredentials.User.ID,
		RefreshTokenHash: refreshTokenHash,
		IPAddress:        input.IPAddress,
		UserAgent:        input.UserAgent,
		ExpiresAt:        time.Now().UTC().Add(s.refreshTTL),
	})
	if err != nil {
		return LoginResult{}, err
	}

	accessToken, accessExpiresAt, err := s.tokens.IssueAccessToken(
		userCredentials.User.ID,
		session.ID,
	)
	if err != nil {
		return LoginResult{}, fmt.Errorf("issue access token: %w", err)
	}

	return LoginResult{
		AccessToken:     accessToken,
		RefreshToken:    refreshToken,
		AccessExpiresAt: accessExpiresAt,
		SessionID:       session.ID,
	}, nil
}

func (s *AuthService) ForgotPassword(ctx context.Context, input ForgotPasswordInput) error {
	if err := s.checkRateLimit(ctx, repository.RateLimitActionPasswordReset, repository.RateLimitScopeIP, input.IPAddress, s.rateLimit.PasswordResetIPMax, s.rateLimit.PasswordResetIPWindow); err != nil {
		return err
	}

	email, err := normalizeEmail(input.Email)
	if err != nil {
		return ErrInvalidEmail
	}

	emailIdentifier := hashRateLimitIdentifier(email)
	if err := s.checkRateLimit(ctx, repository.RateLimitActionPasswordReset, repository.RateLimitScopeEmail, emailIdentifier, s.rateLimit.PasswordResetEmailMax, s.rateLimit.PasswordResetEmailWindow); err != nil {
		return err
	}

	user, err := s.users.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			return nil
		}

		return err
	}

	if user.Status != "active" {
		return nil
	}

	plainToken, tokenHash, err := s.passwordResetTokens.GeneratePasswordResetToken()
	if err != nil {
		return fmt.Errorf("generate password reset token: %w", err)
	}

	_, err = s.passwordResets.CreateRequest(ctx, repository.CreatePasswordResetTokenInput{
		UserID:    user.ID,
		TokenHash: tokenHash,
		ExpiresAt: time.Now().UTC().Add(s.passwordResetTTL),
		IPAddress: input.IPAddress,
		UserAgent: input.UserAgent,
		AuditMetadata: map[string]string{
			"delivery": "dev_log",
		},
	})
	if err != nil {
		return err
	}

	s.passwordResetNotifier.NotifyPasswordReset(ctx, email, plainToken)

	return nil
}

func (s *AuthService) ResetPassword(ctx context.Context, input ResetPasswordInput) error {
	if err := s.checkRateLimit(ctx, repository.RateLimitActionPasswordResetComplete, repository.RateLimitScopeIP, input.IPAddress, s.rateLimit.PasswordResetCompleteIPMax, s.rateLimit.PasswordResetCompleteIPWindow); err != nil {
		return err
	}

	if strings.TrimSpace(input.Token) == "" {
		return ErrInvalidPasswordResetToken
	}

	if input.NewPassword != input.NewPasswordConfirmation {
		return ErrPasswordMismatch
	}

	if err := validatePassword(input.NewPassword); err != nil {
		return err
	}

	newPasswordHash, err := s.hasher.Hash(input.NewPassword)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	tokenHash := s.passwordResetTokens.HashPasswordResetToken(input.Token)
	_, err = s.passwordResets.CompleteReset(ctx, repository.CompletePasswordResetInput{
		TokenHash:       tokenHash,
		NewPasswordHash: newPasswordHash,
		IPAddress:       input.IPAddress,
		UserAgent:       input.UserAgent,
	})
	if err != nil {
		if errors.Is(err, repository.ErrPasswordResetTokenInvalid) {
			return ErrInvalidPasswordResetToken
		}

		return err
	}

	return nil
}

func (s *AuthService) Refresh(ctx context.Context, input RefreshInput) (LoginResult, error) {
	if strings.TrimSpace(input.RefreshToken) == "" {
		return LoginResult{}, ErrInvalidRefreshToken
	}

	currentTokenHash := s.tokens.HashRefreshToken(input.RefreshToken)

	newRefreshToken, newRefreshTokenHash, err := s.tokens.GenerateRefreshToken()
	if err != nil {
		return LoginResult{}, fmt.Errorf("generate rotated refresh token: %w", err)
	}

	session, err := s.sessions.RotateRefreshToken(ctx, repository.RotateRefreshTokenInput{
		CurrentTokenHash: currentTokenHash,
		NewTokenHash:     newRefreshTokenHash,
		IPAddress:        input.IPAddress,
		UserAgent:        input.UserAgent,
	})
	if err != nil {
		if errors.Is(err, repository.ErrRefreshSessionUnavailable) {
			return LoginResult{}, ErrInvalidRefreshToken
		}

		return LoginResult{}, err
	}

	accessToken, accessExpiresAt, err := s.tokens.IssueAccessToken(
		session.UserID,
		session.ID,
	)
	if err != nil {
		return LoginResult{}, fmt.Errorf("issue refreshed access token: %w", err)
	}

	return LoginResult{
		AccessToken:     accessToken,
		RefreshToken:    newRefreshToken,
		AccessExpiresAt: accessExpiresAt,
		SessionID:       session.ID,
	}, nil
}

func (s *AuthService) Logout(ctx context.Context, input LogoutInput) error {
	if strings.TrimSpace(input.RefreshToken) == "" {
		return ErrRefreshTokenRequired
	}

	refreshTokenHash := s.tokens.HashRefreshToken(input.RefreshToken)

	err := s.sessions.RevokeByRefreshToken(ctx, repository.RevokeSessionInput{
		RefreshTokenHash: refreshTokenHash,
		IPAddress:        input.IPAddress,
		UserAgent:        input.UserAgent,
	})

	if err != nil {
		return fmt.Errorf("revoke refresh session: %w", err)
	}

	return nil
}

func (s *AuthService) ListSessions(ctx context.Context, input ListSessionsInput) ([]SessionInfo, error) {
	sessions, err := s.sessions.ListActiveForUser(ctx, input.UserID)
	if err != nil {
		return nil, err
	}

	result := make([]SessionInfo, 0, len(sessions))
	for _, session := range sessions {
		info := SessionInfo{
			ID:        session.ID,
			CreatedAt: session.CreatedAt,
			ExpiresAt: session.ExpiresAt,
			IsCurrent: session.ID == input.CurrentSessionID,
		}

		info.IPAddress = session.IPAddress
		info.UserAgent = session.UserAgent
		info.LastUsedAt = session.LastUsedAt

		result = append(result, info)
	}

	return result, nil
}

func (s *AuthService) RevokeSession(ctx context.Context, input RevokeSessionInput) error {
	_, err := s.sessions.RevokeOwnedSession(ctx, repository.RevokeUserSessionInput{
		UserID:    input.UserID,
		SessionID: input.SessionID,
		IPAddress: input.IPAddress,
		UserAgent: input.UserAgent,
	})
	if err != nil {
		return fmt.Errorf("revoke owned session: %w", err)
	}

	return nil
}

func (s *AuthService) LogoutAll(ctx context.Context, input LogoutAllInput) error {
	_, err := s.sessions.RevokeAllForUser(ctx, repository.RevokeAllUserSessionsInput{
		UserID:    input.UserID,
		IPAddress: input.IPAddress,
		UserAgent: input.UserAgent,
	})
	if err != nil {
		return fmt.Errorf("revoke all user sessions: %w", err)
	}

	return nil
}

func (s *AuthService) ListSecurityEvents(ctx context.Context, input ListSecurityEventsInput) ([]SecurityEventInfo, error) {
	events, err := s.audit.ListForUser(ctx, input.UserID, input.Limit)
	if err != nil {
		return nil, err
	}

	result := make([]SecurityEventInfo, 0, len(events))
	for _, event := range events {
		result = append(result, SecurityEventInfo{
			Type:      event.Type,
			IPAddress: event.IPAddress,
			UserAgent: event.UserAgent,
			Metadata:  event.Metadata,
			CreatedAt: event.CreatedAt.UTC(),
		})
	}

	return result, nil
}

func (s *AuthService) recordLoginFailed(ctx context.Context, userID *string, input LoginInput) error {
	return s.audit.RecordLoginFailed(ctx, repository.LoginFailedAuditInput{
		UserID:    userID,
		IPAddress: input.IPAddress,
		UserAgent: input.UserAgent,
		Metadata: map[string]string{
			"reason": "invalid_credentials",
		},
	})
}

func (s *AuthService) checkRateLimit(
	ctx context.Context,
	action string,
	scope string,
	identifier string,
	max int,
	window time.Duration,
) error {
	result, err := s.limiter.Check(ctx, repository.RateLimitInput{
		Action:     action,
		Scope:      scope,
		Identifier: identifier,
		Max:        max,
		Window:     window,
	})
	if err != nil {
		return fmt.Errorf("check rate limit: %w", err)
	}

	if !result.Allowed {
		return RateLimitError{RetryAfter: result.RetryAfter}
	}

	return nil
}

func hashRateLimitIdentifier(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func normalizeEmail(email string) (string, error) {
	email = strings.TrimSpace(strings.ToLower(email))

	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email {
		return "", ErrInvalidEmail
	}

	return email, nil
}

func validatePassword(password string) error {
	if len(password) < 8 {
		return ErrWeakPassword
	}

	return nil
}
