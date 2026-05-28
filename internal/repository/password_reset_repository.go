package repository

import (
	"context"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
)

type CreatePasswordResetTokenInput struct {
	UserID        string
	TokenHash     string
	ExpiresAt     time.Time
	IPAddress     string
	UserAgent     string
	AuditMetadata map[string]string
}

type PasswordResetRepository interface {
	CreateRequest(ctx context.Context, input CreatePasswordResetTokenInput) (domain.PasswordResetToken, error)
}
