package repository

import (
	"context"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
)

type CreateSessionInput struct {
	UserID           string
	RefreshTokenHash string
	IPAddress        string
	UserAgent        string
	ExpiresAt        time.Time
}

type SessionRepository interface {
	CreateForLogin(ctx context.Context, input CreateSessionInput) (domain.Session, error)
}
