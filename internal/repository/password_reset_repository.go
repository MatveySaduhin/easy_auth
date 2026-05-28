package repository

import (
	"context"
	"errors"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
)

var ErrPasswordResetTokenInvalid = errors.New("password reset token invalid")

type CreatePasswordResetTokenInput struct {
	UserID        string
	TokenHash     string
	ExpiresAt     time.Time
	IPAddress     string
	UserAgent     string
	AuditMetadata map[string]string
}

type CompletePasswordResetInput struct {
	TokenHash       string
	NewPasswordHash string
	IPAddress       string
	UserAgent       string
}

type PasswordResetRepository interface {
	CreateRequest(ctx context.Context, input CreatePasswordResetTokenInput) (domain.PasswordResetToken, error)
	CompleteReset(ctx context.Context, input CompletePasswordResetInput) (int64, error)
}
