package repository

import (
	"context"
	"errors"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
)

var ErrRefreshSessionUnavailable = errors.New("refresh session unavailable")

type CreateSessionInput struct {
	UserID           string
	RefreshTokenHash string
	IPAddress        string
	UserAgent        string
	ExpiresAt        time.Time
}

type RotateRefreshTokenInput struct {
	CurrentTokenHash string
	NewTokenHash     string
	IPAddress        string
	UserAgent        string
}

type RevokeSessionInput struct {
	RefreshTokenHash string
	IPAddress        string
	UserAgent        string
}

type RevokeUserSessionInput struct {
	UserID    string
	SessionID string
	IPAddress string
	UserAgent string
}

type RevokeAllUserSessionsInput struct {
	UserID    string
	IPAddress string
	UserAgent string
}

type SessionRepository interface {
	CreateForLogin(ctx context.Context, input CreateSessionInput) (domain.Session, error)
	RotateRefreshToken(ctx context.Context, input RotateRefreshTokenInput) (domain.Session, error)
	RevokeByRefreshToken(ctx context.Context, input RevokeSessionInput) error
	ListActiveForUser(ctx context.Context, userID string) ([]domain.Session, error)
	RevokeOwnedSession(ctx context.Context, input RevokeUserSessionInput) (bool, error)
	RevokeAllForUser(ctx context.Context, input RevokeAllUserSessionsInput) (int64, error)
}
